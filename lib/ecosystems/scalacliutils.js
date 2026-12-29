import { readFileSync } from "node:fs";
import { delimiter, join } from "node:path";

import { DEBUG_MODE } from "../core/activity.js";
import { commandOutputText } from "../core/buildLedger.js";
import { getAllFiles, isScanFile, safeSpawnSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { isWin } from "../core/paths.js";
import { isProjectToolingAllowed } from "../core/projectTooling.js";
import { noteBuildToolRateLimit } from "../inventory/buildToolRateLimit.js";
import {
  coordinatesFromSiblingPom,
  splitArtifactFileName,
} from "../inventory/jvmLocalRepos.js";
import { coursierMirrorEnv } from "../inventory/mavenCentralMirror.js";
import { applyPurl, mavenPurl } from "../inventory/purl.js";
import { parseScalaArtifact } from "../inventory/scalaCoords.js";
import { completeComponent } from "./parsers-jvm.js";

// The scala-cli directive syntax, at the top of project.scala or any
// .scala/.sc file: //> using <key> <values...>. The values start with a
// non-blank, so the blanks after the key can be matched in one way only and a
// line that does not match is rejected in linear time.
const DIRECTIVE_REGEX = /^\s*\/\/>\s*using\s+(\S+)\s+(\S.*)$/;
const DEP_KEYS = new Set([
  "dep",
  "deps",
  "dependency",
  "dependencies",
  "test.dep",
  "test.deps",
]);
// The Scala and Scala Native versions are stated once per file but copied
// into the name or properties of every dependency, so only a single version
// token of bounded length is kept: `3`, `2.13.16`, `3.lts`, `0.5.8` or a
// nightly such as `3.7.3-RC1-bin-20250708-9b1a6b0-NIGHTLY`.
const VERSION_VALUE_REGEX = /^\d[\w.+-]{0,63}$/;

/**
 * The first value of a version directive when it is a version. An unquoted
 * list such as `3.3.1, 2.13.12` leaves a comma on its first value.
 *
 * @param {string[]} values Values of the directive
 * @returns {string|null} The version, or null
 */
function directiveVersion(values) {
  const value = values[0].endsWith(",") ? values[0].slice(0, -1) : values[0];
  return VERSION_VALUE_REGEX.test(value) ? value : null;
}

function scalaBinaryVersion(scalaVersion) {
  if (!scalaVersion) {
    return null;
  }
  if (scalaVersion.startsWith("3")) {
    return "3";
  }
  if (scalaVersion.startsWith("2.13")) {
    return "2.13";
  }
  if (scalaVersion.startsWith("2.12")) {
    return "2.12";
  }
  const match = scalaVersion.match(/^2\.(\d+)/);
  return match ? `2.${match[1]}` : null;
}

/**
 * Parse the `//> using` directives of a scala-cli source file.
 *
 * @param {string} sourceFile Path of the source file
 * @returns {{ scalaVersion: string|null, platform: string|null, nativeVersion: string|null, deps: Object[] }}
 *   The declared scala version and platform, and the declared dependencies as
 *   `{ group, artifact, version, cross, test }` entries, where `cross` is
 *   `::`, `:::` or `none`
 */
export function parseScalaCliDirectives(sourceFile) {
  const result = {
    scalaVersion: null,
    platform: null,
    nativeVersion: null,
    deps: [],
  };
  let content;
  try {
    content = readFileSync(sourceFile, "utf-8");
  } catch (_err) {
    return result;
  }
  for (const line of content.split(/\r?\n/)) {
    const match = DIRECTIVE_REGEX.exec(line);
    if (!match) {
      continue;
    }
    const key = match[1].toLowerCase();
    const values = match[2]
      .match(/"[^"]*"|\S+/g)
      ?.map((v) => v.replaceAll('"', ""))
      .filter(Boolean);
    if (!values?.length) {
      continue;
    }
    if (key === "scala") {
      const version = directiveVersion(values);
      if (version) {
        result.scalaVersion = version;
      } else if (DEBUG_MODE) {
        console.log(
          `Skipping the malformed scala-cli scala version in ${sourceFile}`,
        );
      }
    } else if (key === "platform") {
      result.platform = values[0];
    } else if (key === "scalanativeversion" || key === "nativeversion") {
      const version = directiveVersion(values);
      if (version) {
        result.nativeVersion = version;
      } else if (DEBUG_MODE) {
        console.log(
          `Skipping the malformed scala-cli native version in ${sourceFile}`,
        );
      }
    } else if (DEP_KEYS.has(key)) {
      for (const value of values) {
        // group:artifact:version, group::artifact:version (binary version)
        // and group:::artifact:version (full cross version)
        const depMatch = /^([^:]+)(:::|::|:)([^:]+):(.+)$/.exec(value);
        if (depMatch) {
          result.deps.push({
            group: depMatch[1],
            artifact: depMatch[3],
            // The dependency parameters (,url=… ,classifier=… ,exclude=…
            // ,intransitive) follow the version and are not part of it; a
            // url can carry credentials or a signed query string. The comma
            // of a version interval such as [1.0,2.0) is kept.
            version: depMatch[4].replace(/,[A-Za-z].*$/, ""),
            cross: depMatch[2] === ":" ? "none" : depMatch[2],
            test: key.startsWith("test."),
          });
        } else if (DEBUG_MODE) {
          console.log(`Skipping the malformed scala-cli dependency ${value}`);
        }
      }
    }
  }
  return result;
}

/**
 * Build a component for a scala-cli dependency in the sbt purl form: the
 * Scala binary suffix is not part of the name, the platform suffix of the
 * declared platform is, and the Scala binary version is recorded as
 * cdx:scala:compilerVersion.
 *
 * @param {Object} dep Parsed dependency declaration
 * @param {Object} project Directives of the file the dependency was declared in
 * @param {string} sourceFile File the dependency was declared in
 * @returns {Object|null} The component, or null for malformed declarations
 */
export function scalaCliComponent(dep, project, sourceFile) {
  let platformSuffix = "";
  if (project.platform === "scala-js") {
    platformSuffix = "_sjs1";
  } else if (project.platform === "scala-native" && project.nativeVersion) {
    const nativeMatch = project.nativeVersion.match(/^(0\.\d+)/);
    if (nativeMatch) {
      platformSuffix = `_native${nativeMatch[1]}`;
    }
  }
  // `::` lets the tool append the binary suffix, which the sbt form drops;
  // `:::` appends the full Scala version, which the sbt form keeps. A single
  // colon names the published artifact as is, so an explicit `_3` suffix is
  // stripped like the sbt purls do.
  let name = `${dep.artifact}${platformSuffix}`;
  let binaryVersion = scalaBinaryVersion(project.scalaVersion);
  if (dep.cross === ":::" && project.scalaVersion) {
    name = `${name}_${project.scalaVersion}`;
  } else if (dep.cross === "none") {
    const scalaInfo = parseScalaArtifact(dep.artifact);
    name = scalaInfo.purlName;
    binaryVersion = scalaInfo.binaryVersion;
  }
  const component = completeComponent({
    group: dep.group,
    name,
    version: dep.version,
  });
  component.scope = dep.test ? "optional" : undefined;
  component.evidence = {
    identity: {
      field: "purl",
      confidence: 1,
      methods: [
        {
          technique: "manifest-analysis",
          confidence: 1,
          value: sourceFile,
        },
      ],
    },
  };
  // Only the Scala-published artifacts carry the compiler version; a plain
  // Java artifact declared with a single colon does not.
  if (binaryVersion) {
    component.properties = [
      {
        name: "cdx:scala:compilerVersion",
        value: binaryVersion,
      },
    ];
  }
  return component;
}

/**
 * Segments of the repository root of a Coursier cache path, counted from the
 * position directly below the host directory. Corporate repositories keep
 * their group path below a prefix of a known shape and depth, and a repository
 * word that appears deeper, inside the group itself, is never a repository
 * root. The recognised shapes are `maven2`, `maven`, `releases`, `snapshots`
 * and `central` in the first position, Nexus 2 `content/repositories/<name>`
 * and `content/groups/<name>` with an optional `nexus/` in front, Nexus 3
 * `repository/<name>`, Artifactory `artifactory/<name>`, and the
 * `<owner>/<repo>` of GitHub Packages.
 *
 * @param {string[]} segments Path segments of the jar
 * @param {number} hostIndex Index of the host directory segment
 * @returns {number} Index of the first group path segment, or -1 when no
 *   known repository prefix starts directly below the host
 */
function repositoryRootIndex(segments, hostIndex) {
  // Coursier names the host directory `<user>@<host>` for a download made
  // with credentials.
  const host = segments[hostIndex]?.split("@").pop();
  if (host === "maven.pkg.github.com") {
    return hostIndex + 3;
  }
  const first = segments[hostIndex + 1];
  const second = segments[hostIndex + 2];
  const third = segments[hostIndex + 3];
  if (["maven2", "maven", "releases", "snapshots", "central"].includes(first)) {
    return hostIndex + 2;
  }
  // Nexus 2 keeps an optional `nexus` web application path in front.
  if (
    first === "nexus" &&
    second === "content" &&
    ["repositories", "groups"].includes(third)
  ) {
    return hostIndex + 5;
  }
  if (first === "content" && ["repositories", "groups"].includes(second)) {
    return hostIndex + 4;
  }
  if ((first === "repository" || first === "artifactory") && second) {
    return hostIndex + 3;
  }
  return -1;
}

/**
 * Map a jar path of the Coursier cache to its Maven coordinates.
 *
 * Coursier stores a download as `<cache>/v1/<protocol>/[<user>@]<host>/<path>`.
 * The group comes from the `.pom` beside the jar when Coursier downloaded it,
 * which settles corporate mirrors of any layout. Without a `.pom`, the group
 * is read from the path only when a repository prefix of a known shape starts
 * directly below the host directory, so a repository word inside the group
 * path itself never hides where the group begins. Directories of the machine
 * above the cache and the host directory never become the group. A jar whose
 * coordinates stay unknown returns null rather than guessing a group id.
 *
 * @param {string} jarPath Path of a jar in the Coursier cache
 * @returns {{ group: string, name: string, version: string, classifier?: string }|null}
 *   The coordinates, with the classifier of a classified jar
 */
export function coordinatesFromCoursierPath(jarPath) {
  if (!jarPath) {
    return null;
  }
  const segments = jarPath.split(/[\\/]/).filter(Boolean);
  const cacheIndex = segments.findIndex(
    (segment, index) =>
      segment === "v1" && ["http", "https"].includes(segments[index + 1]),
  );
  if (cacheIndex === -1) {
    return null;
  }
  const hostIndex = cacheIndex + 2;
  const version = segments[segments.length - 2];
  const artifactDir = segments[segments.length - 3];
  const fileName = segments[segments.length - 1];
  if (!version || !artifactDir || !fileName?.includes(".")) {
    return null;
  }
  // The POM Coursier cached beside the jar names the group of any repository.
  const pomCoordinates = coordinatesFromSiblingPom(jarPath);
  if (pomCoordinates) {
    return {
      group: pomCoordinates.group,
      name: pomCoordinates.name,
      version: pomCoordinates.version,
      ...(pomCoordinates.classifier
        ? { classifier: pomCoordinates.classifier }
        : {}),
    };
  }
  const groupStart = repositoryRootIndex(segments, hostIndex);
  if (groupStart === -1) {
    return null;
  }
  const jarName = fileName.replace(/\.jar$/, "");
  const split = splitArtifactFileName(fileName, artifactDir, version);
  const name = split
    ? artifactDir
    : jarName.endsWith(`-${version}`)
      ? jarName.slice(0, -`-${version}`.length)
      : artifactDir;
  if (!name || !version) {
    return null;
  }
  const groupSegments = segments.slice(groupStart, segments.length - 3);
  if (!groupSegments.length) {
    return null;
  }
  return {
    group: groupSegments.join("."),
    name,
    version,
    ...(split?.classifier ? { classifier: split.classifier } : {}),
  };
}

function scalaCliCommandArgs() {
  // scala-cli is the standalone tool; the scala runner of the same toolchain
  // wraps it behind --power. Without --server=false the compile goes through
  // a Bloop daemon that outlives the scan. The project is the working
  // directory, so its path never reaches the shell that starts the tool on
  // Windows.
  const compileArgs = ["compile", "--server=false", "--print-class-path", "."];
  const scalaCliProbe = safeSpawnSync(
    "scala-cli",
    ["version", "--cli-version"],
    {
      shell: isWin,
    },
  );
  if (!scalaCliProbe.error && scalaCliProbe.status === 0) {
    return { cmd: "scala-cli", args: compileArgs };
  }
  return { cmd: "scala", args: ["--power", ...compileArgs] };
}

/**
 * Collect the components a scala-cli project declares through its
 * `//> using` directives.
 *
 * Transitive dependencies are added from the class path of
 * `scala-cli compile --print-class-path` when dependency installation is
 * allowed, by mapping the Coursier cache paths back to coordinates.
 *
 * @param {string} dirPath Directory of the scala-cli project
 * @param {Object} options CLI options
 * @returns {Object[]} Component list, empty when the project declares no
 *   scala-cli directives
 */
export function collectScalaCliComponents(dirPath, options = {}) {
  const sourceFiles = [
    join(dirPath, "project.scala"),
    ...getAllFiles(dirPath, "*.scala"),
    ...getAllFiles(dirPath, "*.sc"),
  ].filter((file) => isScanFile(file, dirPath));
  const seenFiles = new Set();
  const projects = [];
  for (const file of sourceFiles) {
    if (seenFiles.has(file)) {
      continue;
    }
    seenFiles.add(file);
    const directives = parseScalaCliDirectives(file);
    if (directives.deps.length || directives.scalaVersion) {
      projects.push({ file, directives });
    }
  }
  if (!projects.length) {
    return [];
  }
  const pkgList = [];
  const seenPurls = new Set();
  const addComponent = (component) => {
    if (component?.purl && !seenPurls.has(component.purl)) {
      seenPurls.add(component.purl);
      pkgList.push(component);
    }
  };
  for (const { file, directives } of projects) {
    for (const dep of directives.deps) {
      addComponent(scalaCliComponent(dep, directives, file));
    }
  }
  if (!pkgList.length) {
    return pkgList;
  }
  // The transitive dependencies of the declared ones come from the class
  // path the tool itself resolves; the compile requires installs to be
  // allowed.
  if (!isProjectToolingAllowed(options)) {
    reportMessage("CDX1212", {}, { ecosystem: "java", subject: dirPath });
    return pkgList;
  }
  const { cmd, args } = scalaCliCommandArgs();
  console.log(`Executing '${cmd} ${args.join(" ")}' in`, dirPath);
  const result = safeSpawnSync(cmd, args, {
    cwd: dirPath,
    shell: isWin,
    maxBuffer: 100 * 1024 * 1024,
    timeout: 600_000,
    env: { ...process.env, ...coursierMirrorEnv() },
  });
  // scala-cli resolves through Coursier, so the class path fails with its
  // downloader message when the repository rate limits the machine.
  noteBuildToolRateLimit("scala-cli", commandOutputText(result), {
    command: `${cmd} ${args.join(" ")}`,
    exitCode: typeof result.status === "number" ? result.status : undefined,
  });
  const classPath = (result.stdout || "")
    .trim()
    .split("\n")
    .filter((line) => line.includes(".jar"))
    .pop();
  if (!classPath) {
    if (DEBUG_MODE) {
      console.log("The scala-cli class path could not be determined.");
    }
    return pkgList;
  }
  for (const jarPath of classPath.split(delimiter)) {
    if (!jarPath.endsWith(".jar")) {
      continue;
    }
    const coordinates = coordinatesFromCoursierPath(jarPath);
    if (!coordinates) {
      thoughtLog(
        `The Maven coordinates of the class path jar ${jarPath} could not be determined, so it is left out of the BOM.`,
      );
      continue;
    }
    const scalaInfo = parseScalaArtifact(coordinates.name);
    const component = completeComponent({
      group: coordinates.group,
      name: scalaInfo.purlName,
      version: coordinates.version,
    });
    if (coordinates.classifier) {
      applyPurl(
        component,
        mavenPurl(coordinates.group, scalaInfo.purlName, coordinates.version, {
          type: "jar",
          classifier: coordinates.classifier,
        }),
      );
    }
    if (scalaInfo.binaryVersion) {
      component.properties = [
        {
          name: "cdx:scala:compilerVersion",
          value: scalaInfo.binaryVersion,
        },
      ];
    }
    addComponent(component);
  }
  return pkgList;
}
