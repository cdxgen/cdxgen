import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import { homedir } from "node:os";
import {
  delimiter as _delimiter,
  basename,
  dirname,
  join,
  relative,
  resolve,
} from "node:path";

import { build, Purl } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  isDryRunError,
  readEnvironmentVariable,
} from "../core/activity.js";
import { commandOutputText } from "../core/buildLedger.js";
import { detachString } from "../core/detachedString.js";
import { isDeno, parseMavenArgs } from "../core/env.js";
import {
  getAllFiles,
  getTmpDir,
  multiChecksumFile,
  readScanFile,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeUnlinkSync,
  safeWriteSync,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { isWin } from "../core/paths.js";
import { registerRunReset } from "../core/runState.js";
import { closeZip, openZip } from "../core/streamZip.js";
import { xml2js } from "../parsers/xml.js";
import { noteBuildToolRateLimit } from "./buildToolRateLimit.js";
import {
  findLocalMavenArtifact,
  inferMavenCoordinatesFromPath,
  mavenLocalRepositories,
  resetJvmLocalRepoCaches,
  splitArtifactFileName,
} from "./jvmLocalRepos.js";
import {
  mavenMirrorSettingsArgs,
  mavenWrapperMirrorEnv,
} from "./mavenCentralMirror.js";
import { pypiBomRef } from "./purl.js";
import { findLicenseId, spdxLicenses } from "./spdx.js";

const jarNSMapping_cache = new Map();

// The largest classes.jar on Google's Maven repository is a few tens of MiB,
// so this bound only stops an archive that claims an implausible size.
const MAX_AAR_INNER_JAR_BYTES = 256 * 1024 * 1024;

// A class is compiled to a file named after it before it is packed, so its
// entry name is no longer than a path. A zip allows a name of 65,535 bytes.
const MAX_JAR_CLASS_NAME_LENGTH = 4096;
// Total length of the class names kept for one jar, which leaves room for
// several hundred thousand classes.
const MAX_JAR_CLASS_NAMES_LENGTH = 16 * 1024 * 1024;
// Total length of the class names kept for all jars of one run. The names are
// held in memory until the BOM is written and are copied into it, and a jar of
// nothing but entry names deflates to almost nothing inside a war, so the
// archives scanned would otherwise set the size of both.
const MAX_RUN_CLASS_NAMES_LENGTH = 128 * 1024 * 1024;
let runClassNamesLength = 0;
let runClassNamesWarned = false;

registerRunReset("deps:jar-class-names", () => {
  runClassNamesLength = 0;
  runClassNamesWarned = false;
});

/**
 * Whether a jar holds sources or javadoc rather than classes.
 *
 * @param {string} jarName Jar file name.
 * @returns {boolean}
 */
export function isDocumentationJar(jarName) {
  return jarName.endsWith("-sources.jar") || jarName.endsWith("-javadoc.jar");
}

/**
 * Size and modification time of a file, used to tell whether a memoised
 * reading of it is still current.
 *
 * @param {string} file File path.
 * @returns {string} Stamp, or an empty string when the file cannot be read.
 */
function jarFileStamp(file) {
  try {
    const stats = statSync(file);
    return `${stats.size}:${stats.mtimeMs}`;
  } catch (_err) {
    return "";
  }
}

/**
 * Build the purl of a jar. Eclipse p2 artifacts mirrored into a Maven
 * repository keep their dedicated purl type qualifiers.
 *
 * @param {string} group groupId.
 * @param {string} name artifactId.
 * @param {string} version Version.
 * @param {string} [classifier] Classifier.
 * @returns {string} Purl string.
 */
function jarPurl(group, name, version, classifier = undefined) {
  let namespace = group || null;
  let type = "jar";
  // See https://github.com/CycloneDX/cyclonedx-maven-plugin/issues/137
  // and https://github.com/cdxgen/cdxgen/pull/510#issuecomment-1702551615
  for (const [prefix, p2Type] of [
    ["p2.osgi.bundle", "osgi-bundle"],
    ["p2.eclipse.plugin", "eclipse-plugin"],
    ["p2.binary", "eclipse-executable"],
    ["p2.org.eclipse.update.feature", "eclipse-feature"],
  ]) {
    if (namespace?.startsWith(prefix)) {
      namespace = prefix;
      type = p2Type;
      break;
    }
  }
  const qualifiers = { type };
  if (classifier) {
    qualifiers.classifier = classifier;
  }
  return new Purl({
    type: "maven",
    namespace,
    name,
    version: version || null,
    qualifiers,
  }).toString();
}

// The largest Maven configuration file read for its options.
const MAX_MAVEN_CONFIG_BYTES = 1024 * 1024;

const MAVEN_FAIL_MODES = {
  "-ff": "fast",
  "--fail-fast": "fast",
  "-fae": "at-end",
  "--fail-at-end": "at-end",
  "-fn": "never",
  "--fail-never": "never",
};

/**
 * Read the arguments in a file of the `.mvn` directory Maven uses for a run,
 * which is the first one at or above the directory it starts in.
 *
 * @param {string} projectDir Directory Maven starts in
 * @param {string} name File name
 * @returns {string[]} Arguments
 */
function readMvnDirArgs(projectDir, name) {
  let dir = resolve(projectDir);
  while (!safeExistsSync(join(dir, ".mvn"))) {
    const parent = dirname(dir);
    if (parent === dir) {
      return [];
    }
    dir = parent;
  }
  return parseMavenArgs(
    readScanFile(
      join(dir, ".mvn", name),
      MAX_MAVEN_CONFIG_BYTES,
      dir,
    )?.toString("utf-8"),
  );
}

/**
 * The options that decide how the end of a Maven run can be read, from every
 * place Maven takes them: MVN_ARGS, MAVEN_ARGS and `.mvn/maven.config`, and
 * for the log file also the Java options.
 *
 * @param {string} projectDir Directory Maven starts in
 * @returns {{failModes: string[], logFile: boolean, quiet: boolean}}
 */
function mavenRunOptions(projectDir) {
  const args = [
    ...parseMavenArgs(readEnvironmentVariable("MVN_ARGS")),
    ...parseMavenArgs(readEnvironmentVariable("MAVEN_ARGS")),
    ...readMvnDirArgs(projectDir, "maven.config"),
  ];
  const javaArgs = [
    ...parseMavenArgs(readEnvironmentVariable("MAVEN_OPTS")),
    ...readMvnDirArgs(projectDir, "jvm.config"),
  ];
  return {
    failModes: args.map((arg) => MAVEN_FAIL_MODES[arg]).filter(Boolean),
    logFile:
      args.some(
        (arg) =>
          arg === "--log-file" ||
          arg.startsWith("--log-file=") ||
          // -l FILE, -lFILE and -l=FILE; -llr is another option
          (arg.startsWith("-l") && arg !== "-llr"),
      ) ||
      args
        .concat(javaArgs)
        .some((arg) => arg.includes("org.slf4j.simpleLogger.logFile=")),
    quiet: args.includes("-q") || args.includes("--quiet"),
  };
}

/**
 * The Maven option that keeps a run going after a module fails. Nothing is
 * added when the user or the project already names a fail mode.
 *
 * `--fail-never` also runs the modules that depend on the failed one, but
 * Maven then exits with 0 and only its output tells of the failure. When that
 * output goes to a log file, `--fail-at-end` is used, which keeps the exit
 * code.
 *
 * @param {string} projectDir Directory Maven starts in
 * @param {string} [mode] Wanted option, `-fn` or `-fae`
 * @returns {string[]} Arguments to add
 */
export function mavenFailModeArgs(projectDir, mode = "-fn") {
  const { failModes, logFile } = mavenRunOptions(projectDir);
  if (failModes.length) {
    return [];
  }
  return [logFile ? "-fae" : mode];
}

/**
 * How a Maven run ended that was started with {@link mavenFailModeArgs}.
 *
 * With `--fail-never` an exit code of 0 proves nothing, so the output must
 * show a success: Maven, its wrapper and mvnd print BUILD SUCCESS, and a quiet
 * run prints no error. A run that shows neither is `unproven`.
 *
 * @param {Object} result Result of the spawned Maven
 * @param {string} projectDir Directory Maven started in
 * @returns {"complete"|"failed"|"unproven"}
 */
export function mavenRunState(result, projectDir) {
  if (result.status !== 0 || result.error) {
    return "failed";
  }
  const { failModes, logFile, quiet } = mavenRunOptions(projectDir);
  const failNever = failModes.length ? failModes.includes("never") : !logFile;
  const output = commandOutputText(result) || "";
  if (!failNever || output.includes("BUILD SUCCESS")) {
    return "complete";
  }
  if (output.includes("ERROR") || output.includes("BUILD FAILURE")) {
    return "failed";
  }
  return quiet && !logFile ? "complete" : "unproven";
}

/**
 * Report that Maven did not copy the dependencies of every module.
 *
 * @param {string} basePath Path to the maven project
 * @param {string} found How many jars were read, such as "3 of 4"
 * @returns {void}
 */
export function reportIncompleteMavenCopy(basePath, found) {
  console.log(
    `Maven could not copy the dependencies of every module in ${basePath}. Jars read for class names: ${found}. Run 'mvn install' there so that the modules can find each other, or pass extra arguments with MVN_ARGS, and scan again.`,
  );
}

/**
 * Whether a jar can be opened and is not empty. A copy or download that was
 * interrupted leaves a file without the directory a zip archive ends with.
 *
 * @param {string} jarFile Path of the jar
 * @returns {Promise<boolean>}
 */
async function isReadableJar(jarFile) {
  let zip;
  try {
    if (!statSync(jarFile).size) {
      return false;
    }
    zip = await openZip(jarFile);
    return (await zip.entriesCount) > 0;
  } catch (err) {
    // Deno may fail with a RangeError on an intact archive, see getJarClasses.
    return isDeno && err?.name === "RangeError";
  } finally {
    await closeZip(zip);
  }
}

/**
 * Read the jars a failed Maven run left in the output directory. A jar the
 * run did not finish is removed first, and so is one whose POM is missing,
 * because its coordinates would have to be guessed from the path.
 *
 * @param {string} outputDir Directory Maven copied to
 * @returns {Promise<Object>} Jar namespace mapping, as collectJarNS returns
 */
async function collectPartialCopy(outputDir) {
  const pomDirs = new Set(
    getAllFiles(outputDir, "**/*.pom").map((pom) => dirname(pom)),
  );
  let usable = 0;
  for (const jarFile of getAllFiles(outputDir, "**/*.{jar,aar}")) {
    if (pomDirs.has(dirname(jarFile)) && (await isReadableJar(jarFile))) {
      usable++;
    } else {
      safeUnlinkSync(jarFile);
    }
  }
  return usable ? await collectJarNS(outputDir) : {};
}

/**
 * Collect maven dependencies
 *
 * Maven resolves a module of the project from the local repository unless the
 * module was packaged in the same run, so in a project that was not installed
 * the copy fails for each module that depends on another one. The run goes on
 * after such a failure: Maven still downloads the other dependencies of the
 * failed module, and {@link collectMavenRepositoryJars} reads them from the
 * local repository. Packaging or compiling the modules first would let Maven
 * copy more by itself, but it runs the project's own build steps and writes to
 * the project directory.
 *
 * @param {string} mavenCmd Maven command to use
 * @param {string} basePath Path to the maven project. Without it Maven is not
 *   run, and only the local repository is read when includeCacheDir is set.
 * @param {boolean} cleanup Remove temporary directories
 * @param {boolean} includeCacheDir Include maven and gradle cache directories
 * @param {Object} [outcome] Receives `incomplete: true` unless Maven is known
 *   to have copied the dependencies of every module, and `rateLimited: true` when its
 *   repository refused further requests. A caller that passes it reports the
 *   loss itself, once it knows what else was found.
 */
export async function collectMvnDependencies(
  mavenCmd,
  basePath,
  cleanup = true,
  includeCacheDir = false,
  outcome = undefined,
) {
  let jarNSMapping = {};
  // MAVEN_CACHE_DIR when set, otherwise the local repository Maven itself
  // uses for this project.
  const MAVEN_CACHE_DIR =
    readEnvironmentVariable("MAVEN_CACHE_DIR") ||
    mavenLocalRepositories({ projectDir: basePath || undefined }).find((repo) =>
      safeExistsSync(repo),
    ) ||
    join(homedir(), ".m2", "repository");
  if (basePath && basePath !== MAVEN_CACHE_DIR) {
    const tempDir = safeMkdtempSync(join(getTmpDir(), "mvn-deps-"));
    try {
      const userArgs = parseMavenArgs(readEnvironmentVariable("MVN_ARGS"));
      // No -U: forcing update checks re-requests every maven-metadata.xml and
      // every artifact Maven already knows is missing, once per module.
      const copyArgs = [
        ...mavenFailModeArgs(basePath),
        "dependency:copy-dependencies",
        `-DoutputDirectory=${tempDir}`,
        "-Dmdep.copyPom=true",
        "-Dmdep.useRepositoryLayout=true",
        "-Dmdep.includeScope=compile",
        `-Dmdep.prependGroupId=${readEnvironmentVariable("MAVEN_PREPEND_GROUP") || "false"}`,
        `-Dmdep.stripVersion=${readEnvironmentVariable("MAVEN_STRIP_VERSION") || "false"}`,
        ...userArgs,
        ...mavenMirrorSettingsArgs(),
      ];
      console.log(`Executing '${mavenCmd} in ${basePath}`);
      const result = safeSpawnSync(mavenCmd, copyArgs, {
        cwd: basePath,
        shell: isWin,
        env: { ...process.env, ...mavenWrapperMirrorEnv() },
      });
      const rateLimited = noteBuildToolRateLimit(
        "maven",
        commandOutputText(result),
        {
          command: `${basename(mavenCmd)} ${copyArgs.join(" ")}`,
          exitCode:
            typeof result.status === "number" ? result.status : undefined,
        },
      );
      // Dry run mode starts no Maven, so there is nothing to read or report.
      if (!isDryRunError(result.error)) {
        const state = rateLimited ? "failed" : mavenRunState(result, basePath);
        if (state !== "complete") {
          jarNSMapping = await collectPartialCopy(tempDir);
          if (state === "failed" && !rateLimited) {
            // Maven prints its errors to the standard output, in between a
            // line for each download.
            for (const chunk of [
              DEBUG_MODE ? result.stdout : undefined,
              result.stderr,
              result.error,
            ]) {
              if (chunk) {
                console.error(redactPackageManagerOutput(chunk));
              }
            }
          }
          if (outcome) {
            outcome.incomplete = true;
            outcome.rateLimited = rateLimited;
          } else if (state === "failed" && !rateLimited) {
            reportIncompleteMavenCopy(
              basePath,
              `${Object.keys(jarNSMapping).length}`,
            );
          }
        } else {
          jarNSMapping = await collectJarNS(tempDir);
        }
      }
    } finally {
      if (cleanup && tempDir?.startsWith(getTmpDir())) {
        safeRmSync(tempDir, { recursive: true, force: true, maxRetries: 3 });
      }
    }
  }
  if (includeCacheDir || basePath === MAVEN_CACHE_DIR) {
    // slow operation. The project's own dependencies, copied above, take
    // precedence over the rest of the cache.
    jarNSMapping = {
      ...(await collectJarNS(MAVEN_CACHE_DIR)),
      ...jarNSMapping,
    };
  }
  return jarNSMapping;
}

/**
 * Read the jars of resolved packages from the user's own caches. Only the jar
 * of each package is read; the rest of a cache is never walked.
 *
 * @param {Object[]} pkgList Packages with purl, group, name and version
 * @param {Object} known Jar namespace mapping already collected. Packages it
 *   covers are skipped.
 * @param {Function} locateJar Returns the path of a package's jar, or nothing
 * @returns {Promise<Object>} Jar namespace mapping keyed by package purl
 */
export async function collectComponentJars(pkgList, known, locateJar) {
  const nsMapping = {};
  // The coordinates come from the scanned project, and the path lookup takes
  // `org..example` or `./name` to the jar of `org.example:name`. A jar speaks
  // for the first package that names it; its class list is not copied to
  // every other spelling of its coordinates.
  const mappedJars = new Set();
  // A symbolic link to a jar is that jar.
  const realJarPath = (jarPath) => {
    try {
      return realpathSync.native(jarPath);
    } catch (_err) {
      return jarPath;
    }
  };
  for (const pkg of pkgList || []) {
    // Applications are the build's own projects, which no cache holds.
    if (
      !pkg?.purl ||
      !pkg.group ||
      !pkg.name ||
      !pkg.version ||
      pkg.type === "application" ||
      known[pkg.purl] ||
      nsMapping[pkg.purl]
    ) {
      continue;
    }
    const jarPath = await locateJar(pkg);
    if (!jarPath) {
      continue;
    }
    const jarFile = realJarPath(jarPath);
    if (mappedJars.has(jarFile)) {
      continue;
    }
    mappedJars.add(jarFile);
    const [entry] = Object.values(await collectJarNS(jarPath));
    if (entry) {
      nsMapping[pkg.purl] = entry;
    }
  }
  return nsMapping;
}

/**
 * Read the jars of Maven components that a run of
 * {@link collectMvnDependencies} did not copy, from the local repository Maven
 * downloaded them to.
 *
 * @param {Object[]} components Components of the BOM
 * @param {Object} [known] Jar namespace mapping already collected
 * @param {Object} [opts]
 * @param {string} [opts.projectDir] Project directory, for `.mvn/maven.config`
 * @returns {Promise<Object>} Jar namespace mapping keyed by component purl
 */
export async function collectMavenRepositoryJars(
  components,
  known = {},
  { projectDir } = {},
) {
  // A lookup made before Maven ran may have remembered a jar as missing.
  resetJvmLocalRepoCaches();
  return collectComponentJars(components, known, async (pkg) => {
    const qualifiers = mavenQualifiers(pkg);
    if (!qualifiers) {
      return undefined;
    }
    const jarPath = findLocalMavenArtifact(pkg.group, pkg.name, pkg.version, {
      classifier: qualifiers.classifier,
      extension: qualifiers.type === "aar" ? "aar" : "jar",
      projectDir,
    })?.jarPath;
    return jarPath && (await isReadableJar(jarPath)) ? jarPath : undefined;
  });
}

// Packaging types whose artifact is a jar or an Android library.
const JAR_TYPES = new Set([
  "aar",
  "bundle",
  "ejb",
  "ejb-client",
  "jar",
  "maven-plugin",
  "test-jar",
]);

/**
 * Count the libraries whose jar was read, among those that have one. The
 * modules of the project are not libraries: they have no jar before the
 * project is built.
 *
 * @param {Object[]} components Components of the BOM
 * @param {Object} jarNSMapping Jar namespace mapping
 * @param {Iterable<string>} [pomFiles] The POMs of the project's modules
 * @returns {{found: number, total: number}}
 */
export function countMavenJarsRead(components, jarNSMapping, pomFiles = []) {
  const modules = new Map();
  for (const pomFile of pomFiles) {
    let pom;
    try {
      pom = parsePomXml(
        readScanFile(pomFile, MAX_POM_BYTES)?.toString("utf-8"),
      );
    } catch (_err) {
      // A POM that cannot be parsed names no module.
    }
    if (pom?.artifactId) {
      const key = `${pom.groupId}:${pom.artifactId}`;
      modules.set(key, [...(modules.get(key) || []), pom.version]);
    }
  }
  // A version such as ${revision} is known to Maven only.
  const isModule = (pkg) =>
    modules
      .get(`${pkg.group}:${pkg.name}`)
      ?.some(
        (version) =>
          !version || version.includes("${") || version === pkg.version,
      );
  const purls = new Set();
  for (const pkg of components || []) {
    const qualifiers =
      pkg.type === "application" ? undefined : mavenQualifiers(pkg);
    if (
      qualifiers &&
      JAR_TYPES.has(qualifiers.type || "jar") &&
      !["sources", "javadoc"].includes(qualifiers.classifier) &&
      !isModule(pkg)
    ) {
      purls.add(pkg.purl);
    }
  }
  let found = 0;
  for (const purl of purls) {
    if (jarNSMapping[purl]) {
      found++;
    }
  }
  return { found, total: purls.size };
}

/**
 * The purl qualifiers of a Maven component.
 *
 * @param {Object} pkg Component with a purl
 * @returns {Object|undefined} Qualifiers, or undefined for another purl type
 */
function mavenQualifiers(pkg) {
  if (!pkg?.purl?.startsWith("pkg:maven/")) {
    return undefined;
  }
  try {
    return Purl.parse(pkg.purl).qualifiers || {};
  } catch (_err) {
    return undefined;
  }
}

/**
 * Find the directories that hold exactly one POM, counting the directories
 * below them, in a single walk.
 *
 * @param {string} rootDir Directory to walk
 *
 * @returns {Map<string, string|null>} The directories that hold a POM, as paths relative to rootDir ("." for itself), with that POM, or null when they hold several
 */
function findSolePoms(rootDir) {
  const solePoms = new Map();
  for (const pom of getAllFiles(rootDir, "**/*.pom")) {
    let dir = relative(rootDir, pom);
    do {
      dir = dirname(dir);
      // The directories above one that holds several hold several too
      if (solePoms.get(dir) === null) {
        break;
      }
      solePoms.set(dir, solePoms.has(dir) ? null : pom);
    } while (dir !== ".");
  }
  return solePoms;
}

// The largest POM read next to a jar.
const MAX_POM_BYTES = 16 * 1024 * 1024;

/**
 * Method to collect class names from all jars and Android libraries in a
 * directory
 *
 * @param {string} jarPath Path containing jars, or a single jar or aar file
 * @param {object} pomPathMap Map containing jar to pom names. Required to successfully parse gradle cache.
 *
 * @return object containing jar name and class list
 */
export async function collectJarNS(jarPath, pomPathMap = {}) {
  const jarNSMapping = {};
  const env = {
    ...process.env,
  };
  // jar command usually would not be available in the PATH for windows
  if (isWin && env.JAVA_HOME) {
    env.PATH = `${env.PATH || env.Path}${_delimiter}${join(
      env.JAVA_HOME,
      "bin",
    )}`;
  }
  // Parse jar files to get class names
  const jarFiles = /\.(jar|aar)$/i.test(jarPath)
    ? [jarPath]
    : getAllFiles(jarPath, "**/*.{jar,aar}");
  // The walks made in search of a POM, by the directory walked
  const pomSearches = new Map();
  if (jarFiles?.length) {
    for (const jf of jarFiles) {
      const jarName = basename(jf);
      const isAar = jarName.toLowerCase().endsWith(".aar");
      // Sources and javadoc jars hold no runtime classes. Reading them would
      // attach their hashes to the main artifact's purl.
      if (isDocumentationJar(jarName)) {
        continue;
      }
      // Only the extension is replaced, never a match earlier in the path.
      const toPom = (file) => `${file.slice(0, -".jar".length)}.pom`;
      let pomname = pomPathMap[toPom(jarName)] || toPom(jf);
      let pomData;
      let purl;
      let manifestLicenses;
      // In some cases, the pom name might be slightly different to the jar name
      if (!safeExistsSync(pomname)) {
        let searchDir = dirname(jf);
        // in case of gradle, there would be hash directory that is different for jar vs pom
        // so we need to start search from a level up
        if (
          searchDir.includes(join(".gradle", "caches")) ||
          // A copied cache, or one reached through GRADLE_CACHE_DIR, keeps
          // the files-2.1 directory without the .gradle parent.
          searchDir.split(/[\\/]/).includes("files-2.1")
        ) {
          searchDir = join(searchDir, "..");
        }
        // One walk of jarPath answers for every directory in it, however
        // many jars they hold: a walk for each jar would read a directory of
        // n jars n times. Only a lone jar, and the level up when it leaves
        // jarPath, are searched where they are.
        const walkDir = relative(jarPath, searchDir).startsWith("..")
          ? searchDir
          : jarPath;
        if (!pomSearches.has(walkDir)) {
          pomSearches.set(walkDir, findSolePoms(walkDir));
        }
        pomname =
          pomSearches.get(walkDir).get(relative(walkDir, searchDir) || ".") ||
          pomname;
      }
      // A POM that is a link out of the directory, or no regular file, counts as
      // missing.
      const pomText = readScanFile(
        pomname,
        MAX_POM_BYTES,
        relative(jarPath, pomname).startsWith("..") || jarPath === jf
          ? undefined
          : jarPath,
      )?.toString("utf-8");
      if (pomText !== undefined) {
        // TODO: Replace with parsePom which contains pomPurl
        pomData = parsePomXml(pomText);
        if (pomData) {
          purl = jarPurl(
            pomData.groupId,
            pomData.artifactId,
            pomData.version,
            pomData.version
              ? splitArtifactFileName(
                  jarName,
                  pomData.artifactId,
                  pomData.version,
                )?.classifier
              : undefined,
          );
        }
      } else {
        const coordinates = inferMavenCoordinatesFromPath(jf);
        // An aar gets the same type=jar purl the Gradle dependency tree gives
        // it, so the two entries merge into one component.
        if (coordinates && ["jar", "aar"].includes(coordinates.extension)) {
          purl = jarPurl(
            coordinates.group,
            coordinates.name,
            coordinates.version,
            coordinates.classifier,
          );
        }
        // No POM sits beside this jar, but the jar carries its own Maven
        // descriptor, so its metadata and manifest licence are read here,
        // before any remote lookup. Only a jar whose path names its
        // coordinates is read: they choose its descriptor, and an entry
        // without a purl never becomes a component. An aar keeps no
        // descriptor of its own; its POM sits beside it in the cache.
        if (purl && !isAar) {
          const embedded = await readEmbeddedJarMetadata(jf, coordinates);
          if (embedded?.pomXml) {
            try {
              pomData = parsePomXml(embedded.pomXml);
            } catch (_err) {
              pomData = undefined;
            }
          }
          if (embedded?.manifestLicenses?.length) {
            manifestLicenses = embedded.manifestLicenses;
          }
        }
      }
      // If we have a hit from the cache, use it. The entry is reused only
      // for the same file, unchanged, so a rebuilt SNAPSHOT is read again.
      const fileStamp = jarFileStamp(jf);
      const cached = purl ? jarNSMapping_cache.get(purl) : undefined;
      if (cached && cached.jarFile === jf && cached.stamp === fileStamp) {
        jarNSMapping[purl] = cached.entry;
      } else {
        if (DEBUG_MODE) {
          console.log(`Parsing ${jf}`);
        }
        const [nsList, hashValues] = await Promise.all([
          // An aar is hashed as published, over the aar file itself; its
          // classes come from the jars it holds.
          isAar ? getAarClasses(jf) : getJarClasses(jf),
          multiChecksumFile(["md5", "sha1", "sha256", "sha512"], jf).catch(
            () => undefined,
          ),
        ]);
        let hashes;
        if (hashValues) {
          hashes = [
            { alg: "MD5", content: hashValues["md5"] },
            { alg: "SHA-1", content: hashValues["sha1"] },
            { alg: "SHA-256", content: hashValues["sha256"] },
            { alg: "SHA-512", content: hashValues["sha512"] },
          ];
        }
        jarNSMapping[purl || jf] = {
          jarFile: jf,
          pom: pomData,
          namespaces: nsList,
          hashes,
          ...(manifestLicenses?.length ? { manifestLicenses } : {}),
        };
        // Retain in the global cache to speed up future lookups
        if (purl) {
          jarNSMapping_cache.set(purl, {
            jarFile: jf,
            stamp: fileStamp,
            entry: jarNSMapping[purl],
          });
        }
      }
    }
    if (!jarNSMapping) {
      console.log(`Unable to determine class names for the jars in ${jarPath}`);
    }
  } else {
    console.log(
      `${jarPath} did not contain any jars or aar files. Try building the project to improve the BOM precision.`,
    );
  }
  return jarNSMapping;
}

/**
 * The jar namespace map entries of components a jar scan produced, in the
 * shape {@link collectJarNS} writes (`{ namespaces: string[] }`), from their
 * `internal:Namespaces` properties. The scan reads each jar from a temporary
 * copy, so no `jarFile` is recorded. Purls `existing` already maps keep the
 * entry they have, which names the jar it was read from.
 *
 * @param {Object[]} components Components with `internal:Namespaces` properties
 * @param {Object} [existing] Jar namespace map already collected
 * @returns {Object} New entries keyed by purl
 */
export function namespaceMappingOfComponents(components, existing = {}) {
  const mapping = {};
  for (const component of components || []) {
    if (!component?.purl || existing[component.purl]) {
      continue;
    }
    const namespaces = (component.properties || [])
      .filter((property) => property.name === "internal:Namespaces")
      .flatMap((property) => String(property.value || "").split("\n"))
      .map((namespace) => namespace.trim())
      .filter(Boolean);
    if (namespaces.length) {
      mapping[component.purl] = { namespaces: [...new Set(namespaces)] };
    }
  }
  return mapping;
}

/**
 * Convert a JAR namespace mapping (produced by {@link collectJarNS}) into an array
 * of CycloneDX package component objects.
 *
 * Each entry in the mapping is resolved to a component with name, group, version,
 * purl, hashes, namespace properties, and source file evidence.
 *
 * @param {Object} jarNSMapping Map of purl string to `{ jarFile, pom, namespaces, hashes }`
 * @returns {Promise<Object[]>} Array of component objects derived from the JAR mapping
 */
export async function convertJarNSToPackages(jarNSMapping) {
  const pkgList = [];
  for (const purl of Object.keys(jarNSMapping)) {
    let { jarFile, pom, namespaces, hashes } = jarNSMapping[purl];
    if (!pom) {
      pom = {};
    }
    let purlObj;
    try {
      purlObj = Purl.parse(purl);
    } catch (_e) {
      // ignore
      purlObj = {};
    }
    const name = pom.artifactId || purlObj.name;
    if (!name) {
      console.warn(
        `Unable to identify the metadata for ${purl}. This will be skipped.`,
      );
      continue;
    }
    const apackage = {
      name,
      group: pom.groupId || purlObj.namespace || "",
      version: pom.version || purlObj.version,
      description: (pom.description || "").trim(),
      purl,
      "bom-ref": decodeURIComponent(purl),
      hashes,
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.3,
          methods: [
            {
              technique: "filename",
              confidence: 0.3,
              value: jarFile,
            },
          ],
        },
      },
      properties: [
        {
          name: "internal:SrcFile",
          value: jarFile,
        },
        {
          name: "internal:Namespaces",
          value: namespaces.join("\n"),
        },
      ],
    };
    if (pom.url) {
      apackage["homepage"] = { url: pom.url };
    }
    if (pom.scm) {
      apackage["repository"] = { url: pom.scm };
    }
    pkgList.push(apackage);
  }
  return pkgList;
}

/**
 * Deprecated function to parse pom.xml. Use parsePom instead.
 *
 * @deprecated
 * @param pomXmlData XML contents
 * @returns {Object} Parent component data
 */
export function parsePomXml(pomXmlData) {
  if (!pomXmlData) {
    return undefined;
  }
  const project = xml2js(pomXmlData, {
    compact: true,
    spaces: 4,
    textKey: "_",
    attributesKey: "$",
    commentKey: "value",
  }).project;
  if (project) {
    let version = project.version ? project.version._ : undefined;
    if (!version && project.parent) {
      version = project.parent.version._;
    }
    let groupId = project.groupId ? project.groupId._ : undefined;
    if (!groupId && project.parent) {
      groupId = project.parent.groupId._;
    }
    return {
      artifactId: project.artifactId ? project.artifactId._ : "",
      groupId,
      version,
      description: project.description ? project.description._ : "",
      url: project.url ? project.url._ : "",
      scm: project.scm?.url ? project.scm.url._ : "",
      licenses: project.licenses?.license,
      organization: project.organization,
    };
  }
  return undefined;
}

/**
 * Parse a JAR MANIFEST.MF file and return its key-value pairs as an object.
 *
 * @param {string} jarMetadata Raw text contents of a MANIFEST.MF file
 * @returns {Object} Key-value pairs extracted from the manifest
 */
export function parseJarManifest(jarMetadata) {
  const metadata = {};
  if (!jarMetadata) {
    return metadata;
  }
  // Manifests wrap at 72 bytes: a line that starts with a single space
  // continues the header above it.
  let name;
  for (const rawLine of jarMetadata.split("\n")) {
    const l = rawLine.replaceAll("\r", "");
    // The sections after an empty line describe single files and packages, such
    // as the version of a specification, and not the jar.
    if (!l && Object.keys(metadata).length) {
      break;
    }
    if (l.startsWith(" ")) {
      if (name !== undefined) {
        metadata[name] += detachString(l.slice(1));
      }
      continue;
    }
    name = undefined;
    const at = l.indexOf(": ");
    if (at > 0) {
      name = l.slice(0, at);
      metadata[name] = detachString(l.slice(at + 2));
    }
  }
  return metadata;
}

/**
 * Determine whether a manifest candidate looks like a namespace-qualified identifier.
 *
 * @param {string} candidate Manifest field value
 * @returns {boolean} True when candidate appears namespace-qualified
 */
function isQualifiedJarNamespace(candidate) {
  return (
    !!candidate &&
    !candidate.includes(" ") &&
    (candidate.includes(".") || candidate.includes("-"))
  );
}

/**
 * Select the most reliable group candidate from JAR manifest metadata.
 *
 * @param {Object} jarMetadata Parsed MANIFEST.MF key-value map
 * @returns {string} Best group candidate, or empty string if none exists
 */
export function inferJarGroupFromManifest(jarMetadata = {}) {
  // Keep this ordered from most to least namespace-qualified manifest fields.
  // Extension-Name is intentionally lower priority due to inconsistent usage.
  const qualifiedCandidates = [
    jarMetadata["Bundle-SymbolicName"],
    jarMetadata["Automatic-Module-Name"],
    jarMetadata["Implementation-Title"],
    jarMetadata["Extension-Name"],
  ];
  for (const candidate of qualifiedCandidates) {
    if (isQualifiedJarNamespace(candidate)) {
      return candidate;
    }
  }
  return (
    jarMetadata["Implementation-Vendor-Id"] ||
    jarMetadata["Bundle-Vendor"] ||
    jarMetadata["Extension-Name"] ||
    ""
  );
}

/**
 * Trim group suffix that duplicates the artifact name for compound artifact names.
 *
 * @param {string} group Group candidate
 * @param {string} name Artifact name candidate
 * @returns {string} Adjusted group
 */
export function trimJarGroupSuffix(group, name) {
  if (!group || !name || group.startsWith("javax")) {
    return group;
  }
  // Only trim when the artifact name contains a separator (hyphen or dot).
  if (!name.includes("-") && !name.includes(".")) {
    return group;
  }
  const lowerName = name.toLowerCase();
  const dottedName = lowerName.replace(/-/g, ".");
  const dottedSuffix = `.${dottedName}`;
  if (group.endsWith(dottedSuffix)) {
    return group.slice(0, -dottedSuffix.length);
  }
  const lowerSuffix = `.${lowerName}`;
  if (group.endsWith(lowerSuffix)) {
    return group.slice(0, -lowerSuffix.length);
  }
  return group;
}

/**
 * Parse a Maven pom.properties file and return its key-value pairs as an object.
 *
 * @param {string} pomProperties Raw text contents of a pom.properties file
 * @returns {Object} Key-value pairs extracted from the properties file
 */
export function parsePomProperties(pomProperties) {
  const properties = {};
  if (!pomProperties) {
    return properties;
  }
  pomProperties.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "");
    if (l.includes("=")) {
      const separatorIndex = l.indexOf("=");
      if (separatorIndex !== -1) {
        properties[l.slice(0, separatorIndex)] = detachString(
          l.slice(separatorIndex + 1),
        );
      }
    }
  });
  return properties;
}
/**
 * Method to get pom properties from maven directory
 *
 * A shaded or fat jar carries a `pom.properties` for every artifact folded
 * into it. When the jar's file name is known, the descriptor whose
 * `artifactId-version` (or `artifactId`) starts the file name is the jar's
 * own; otherwise the first descriptor that can be the jar's own is used.
 *
 * @param {string} mavenDir Path to maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 *
 * @return array with pom properties
 */
export function getPomPropertiesFromMavenDir(mavenDir, jarName = undefined) {
  return selectEmbeddedDescriptor(mavenDir, jarName)?.properties ?? {};
}

/**
 * Every Maven descriptor of an extracted jar that is not the jar's own.
 *
 * maven-shade-plugin keeps the `META-INF/maven/<group>/<artifact>/pom.properties`
 * of every artifact folded into the archive, so an uber-JAR names the
 * libraries bundled into it even when nothing else about them survives. A
 * caller that already read the jar's own descriptor with
 * {@link getPomPropertiesFromMavenDir} uses this to report the rest.
 *
 * @param {string} mavenDir Path to the extracted META-INF/maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 * @returns {Array<{file: string, properties: Object}>} Descriptors with
 *   complete coordinates, the jar's own left out
 */
export function getEmbeddedMavenDescriptors(mavenDir, jarName = undefined) {
  if (!safeExistsSync(mavenDir) || !lstatSync(mavenDir).isDirectory()) {
    return [];
  }
  const pomPropertiesFiles = getAllFiles(mavenDir, "**/pom.properties").sort();
  const chosen = selectEmbeddedDescriptor(mavenDir, jarName);
  const descriptors = [];
  for (const file of pomPropertiesFiles) {
    if (chosen && file === chosen.file) {
      continue;
    }
    let properties;
    try {
      properties = parsePomProperties(
        readFileSync(file, { encoding: "utf-8" }),
      );
    } catch (_err) {
      continue;
    }
    if (properties.groupId && properties.artifactId && properties.version) {
      descriptors.push({ file, properties });
    }
  }
  return descriptors;
}

/**
 * Choose the embedded Maven descriptor of one jar from every descriptor an
 * extracted `META-INF/maven` directory holds.
 *
 * @param {string} mavenDir Path to the extracted META-INF/maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 * @returns {{file: string, properties: Object}|undefined} The chosen
 *   descriptor, or undefined when the directory holds none of the jar's own.
 */
function selectEmbeddedDescriptor(mavenDir, jarName = undefined) {
  if (!safeExistsSync(mavenDir) || !lstatSync(mavenDir).isDirectory()) {
    return undefined;
  }
  const pomPropertiesFiles = getAllFiles(mavenDir, "**/pom.properties").sort();
  if (!pomPropertiesFiles?.length) {
    return undefined;
  }
  const candidates = pomPropertiesFiles.map((f) => ({
    file: f,
    properties: parsePomProperties(readFileSync(f, { encoding: "utf-8" })),
  }));
  return chooseDescriptorByFileName(candidates, jarName);
}

/**
 * Whether a descriptor can be that of the jar itself. A jar built with Gradle
 * has none of its own, but it can hold those of the libraries copied into it,
 * as `kafka-clients-4.4.0.jar` holds the one of commons-net 3.13.0. A file name
 * with a version agrees with its own descriptor in the artifact or the version.
 * One without a version, such as `start.jar` of jetty-start, tells nothing.
 *
 * @param {Object} properties Properties of the descriptor
 * @param {string} stem File name of the jar without its extension
 * @returns {boolean}
 */
function canBeOwnDescriptor({ artifactId, version }, stem) {
  const at = stem.search(/-\d+(?:[._-]|$)/);
  if (at < 1 || !artifactId || !version || stem === artifactId) {
    return true;
  }
  const fileVersion = stem.slice(at + 1);
  return (
    (stem.startsWith(`${artifactId}-`) &&
      /^\d/.test(stem.slice(artifactId.length + 1))) ||
    // A file name can have the group before the artifact.
    stem.slice(0, at).endsWith(`.${artifactId}`) ||
    `${stem}-`.includes(`-${version}-`) ||
    (version.includes(".") && fileVersion.startsWith(`${version}.`)) ||
    version.startsWith(`${fileVersion}-`)
  );
}

/**
 * Choose the descriptor that belongs to the jar itself by the jar's file name.
 *
 * @param {Array<{file: string, properties: Object}>} all Descriptors in the
 *   order of their paths
 * @param {string} [jarName] File name of the jar
 * @returns {{file: string, properties: Object}|undefined} The chosen
 *   descriptor, which is the first one when the file name has no version and
 *   does not decide, or undefined when all of them are those of other jars
 */
function chooseDescriptorByFileName(all, jarName = undefined) {
  const stem = (jarName ?? "").replace(/\.(?:[aejknw]ar|[hj]pi)$/, "");
  const candidates = all.filter(({ properties }) =>
    canBeOwnDescriptor(properties, stem),
  );
  if (candidates.length > 1 && stem) {
    const exact = candidates.find(
      (c) =>
        c.properties.artifactId &&
        c.properties.version &&
        (stem === `${c.properties.artifactId}-${c.properties.version}` ||
          stem.startsWith(
            `${c.properties.artifactId}-${c.properties.version}-`,
          )),
    );
    if (exact) {
      return exact;
    }
    // The longest matching artifactId wins: netty-common-4.1.jar belongs to
    // netty-common, not to an embedded netty descriptor.
    const byName = candidates
      .filter(
        (c) =>
          c.properties.artifactId &&
          (stem === c.properties.artifactId ||
            stem.startsWith(`${c.properties.artifactId}-`)),
      )
      .sort(
        (a, b) =>
          b.properties.artifactId.length - a.properties.artifactId.length,
      );
    if (
      byName.length === 1 ||
      (byName.length > 1 &&
        byName[0].properties.artifactId.length >
          byName[1].properties.artifactId.length)
    ) {
      return byName[0];
    }
    // The modules of a product have its version too, as the ten in
    // `ehcache-3.12.0-jakarta.jar`, and none of them is the jar.
    if (!byName.length && /-\d/.test(stem)) {
      const name = stem.slice(0, stem.search(/-\d/));
      return candidates.find(({ properties: { artifactId } }) =>
        name.endsWith(`.${artifactId}`),
      );
    }
  }
  return candidates[0];
}

/** Per-entry size bounds for the Maven descriptor files read out of a jar.
 * The jar is untrusted input: its declared entry sizes are a cheap early
 * exit, and `readZipEntryBounded` holds each entry to the bound as it is
 * inflated, so an archive that expands without bound is never read whole. */
const EMBEDDED_POM_PROPERTIES_LIMIT = 64 * 1024;
const EMBEDDED_POM_XML_LIMIT = 1024 * 1024;
const EMBEDDED_MANIFEST_LIMIT = 256 * 1024;
/** A shaded jar can fold in thousands of descriptors; reading a bounded
 * number keeps a hostile archive from turning one zip listing into
 * unbounded work. */
const EMBEDDED_DESCRIPTOR_LIMIT = 500;

/**
 * Read a file, refusing anything larger than the bound, so a jar whose
 * descriptor declares a huge size is never fully read.
 *
 * @param {string} file File path.
 * @param {number} limit Size bound in bytes.
 * @returns {string|undefined} File contents, or undefined when missing or too large.
 */
function readBoundedFile(file, limit) {
  try {
    if (!safeExistsSync(file) || statSync(file).size > limit) {
      return undefined;
    }
    return readFileSync(file, { encoding: "utf-8" });
  } catch (_err) {
    return undefined;
  }
}

/**
 * Read a zip entry, giving up once more than `limit` bytes have come out of
 * the inflater. The size an entry declares is the archive's own claim, and
 * node-stream-zip does not hold an entry to it when bit 3 of the entry's
 * flags is set, which is how Java tools write archives, so testing the
 * declared size before reading is not a bound by itself. Leaving the loop
 * early destroys the stream, which stops the inflater.
 *
 * @param {Object} zip An open node-stream-zip async archive.
 * @param {string} entryName Entry name.
 * @param {number} limit Size bound in bytes.
 * @param {{read: number}} [progress] Receives the number of bytes that came
 *   out, also when the entry is given up.
 * @returns {Promise<Buffer|undefined>} Entry contents, or undefined when larger than the bound.
 */
export async function readZipEntryBounded(
  zip,
  entryName,
  limit,
  progress = { read: 0 },
) {
  const chunks = [];
  let total = 0;
  for await (const chunk of await zip.stream(entryName)) {
    total += chunk.length;
    progress.read = total;
    if (total > limit) {
      return undefined;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/**
 * The name of a `pom.properties` that a zip holds below `META-INF/maven` in a
 * directory of its own, as in `agent/META-INF/maven/<group>/<artifact>/`. A Java
 * agent keeps its libraries this way. Such a descriptor names a library inside
 * the jar and never the jar itself.
 */
const DEEP_DESCRIPTOR =
  /^(?!META-INF\/maven\/).+\/META-INF\/maven\/.+\/pom\.properties$/;

/**
 * Read the coordinates of the libraries whose descriptors are deeper in a jar.
 * They are read from the archive and not from the directory it was extracted
 * to, because that directory can hold files of other archives.
 *
 * @param {Object} zip An open node-stream-zip async archive.
 * @returns {Promise<Array<{file: string, properties: Object}>>} Descriptors
 *   with complete coordinates, in the order of their names
 */
export async function readDeepMavenDescriptors(zip) {
  const names = Object.values(await zip.entries())
    .filter((entry) => !entry.isDirectory && DEEP_DESCRIPTOR.test(entry.name))
    .map((entry) => entry.name)
    .sort()
    .slice(0, EMBEDDED_DESCRIPTOR_LIMIT);
  const descriptors = [];
  for (const file of names) {
    let data;
    try {
      data = await readZipEntryBounded(
        zip,
        file,
        EMBEDDED_POM_PROPERTIES_LIMIT,
      );
    } catch (_err) {
      // A damaged entry hides only its own library.
      continue;
    }
    const properties = parsePomProperties(data?.toString("utf8"));
    const { groupId, artifactId, version } = properties;
    // A template still holds the placeholders of its build.
    if (
      groupId &&
      artifactId &&
      version &&
      !`${groupId}${artifactId}${version}`.includes("${")
    ) {
      descriptors.push({ file, properties });
    }
  }
  return descriptors;
}

/**
 * Split a manifest header value on a separator that is not inside double
 * quotes. Quoted strings hold commas and semicolons of their own, as in
 * `description="Apache License, Version 2.0"`.
 *
 * @param {string} value Header value.
 * @param {string} separator One character.
 * @returns {string[]} The parts, quotes kept.
 */
function splitOutsideQuotes(value, separator) {
  const parts = [];
  let current = "";
  let quoted = false;
  for (const ch of value) {
    if (ch === '"') {
      quoted = !quoted;
    } else if (ch === separator && !quoted) {
      parts.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

/**
 * Trim a manifest value and remove one pair of surrounding double quotes.
 *
 * @param {string} value Value.
 * @returns {string} The bare value.
 */
function unquoteManifestValue(value) {
  const trimmed = value.trim();
  return trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')
    ? trimmed.slice(1, -1).trim()
    : trimmed;
}

/**
 * The licences a MANIFEST.MF `Bundle-License` value names. The value is a
 * comma-separated list; each item is an SPDX id, a licence name or a URL,
 * optionally followed by `;link=` and `;description=` attributes, and any
 * part may be quoted. Each item is mapped through findLicenseId; an item it
 * cannot map is replaced by its `link` URL when one is given, which the
 * licence URL lookup resolves later. `<<EXTERNAL>>` names no licence.
 *
 * @param {string} value Raw Bundle-License value.
 * @returns {string[]} Licence ids, names or URLs, without duplicates.
 */
export function parseManifestLicenseList(value) {
  if (!value || typeof value !== "string") {
    return [];
  }
  const licenses = [];
  for (const clause of splitOutsideQuotes(value, ",")) {
    const [rawName, ...attributes] = splitOutsideQuotes(clause, ";");
    const name = unquoteManifestValue(rawName);
    if (!name || name === "<<EXTERNAL>>") {
      continue;
    }
    let link;
    for (const attribute of attributes) {
      const at = attribute.indexOf("=");
      if (at > 0 && attribute.slice(0, at).trim() === "link") {
        link = unquoteManifestValue(attribute.slice(at + 1));
      }
    }
    const id = findLicenseId(name);
    const mapped = id !== name || spdxLicenses.includes(name);
    const license = mapped ? id : link?.startsWith("http") ? link : name;
    if (license && !licenses.includes(license)) {
      licenses.push(license);
    }
  }
  return licenses;
}

/**
 * The Maven descriptor a jar carries for itself, read from an extracted
 * `META-INF/maven` directory: the pom.properties that names the jar's own
 * coordinates and the pom.xml stored beside it.
 *
 * @param {string} mavenDir Path to the extracted META-INF/maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 * @returns {{properties: Object, pomXml?: string}|undefined} The chosen
 *   descriptor, with its pom.xml text when one is stored beside it.
 */
export function readEmbeddedMavenDescriptor(mavenDir, jarName = undefined) {
  const selected = selectEmbeddedDescriptor(mavenDir, jarName);
  if (!selected) {
    return undefined;
  }
  const pomXml = readBoundedFile(
    join(dirname(selected.file), "pom.xml"),
    EMBEDDED_POM_XML_LIMIT,
  );
  return pomXml
    ? { properties: selected.properties, pomXml }
    : { properties: selected.properties };
}

/**
 * Choose the descriptor of the jar itself from the descriptors held inside
 * its zip: the one whose pom.properties names the jar's own group and
 * artifact, the matching version first. A shaded jar holds many descriptors
 * whose coordinates belong to the folded-in artifacts, so when none matches,
 * nothing is chosen rather than a dependency's descriptor.
 *
 * @param {Array<{name: string, properties: Object}>} descriptors Descriptors found in the zip.
 * @param {{group: string, name: string, version: string}} coordinates The jar's own coordinates.
 * @returns {{name: string, properties: Object}|undefined}
 */
function chooseZipDescriptor(descriptors, coordinates) {
  if (!coordinates?.group || !coordinates.name) {
    return undefined;
  }
  const byCoordinates = descriptors.filter(
    (d) =>
      d.properties.groupId === coordinates.group &&
      d.properties.artifactId === coordinates.name,
  );
  const byVersion = byCoordinates.find(
    (d) => coordinates.version && d.properties.version === coordinates.version,
  );
  return byVersion || byCoordinates[0];
}

/**
 * The Maven descriptor and manifest licence a jar carries for itself, read
 * from its zip without extracting it. Entry names are only matched and
 * paired, never used as paths, and each entry is read only under a size
 * bound, because the archive is untrusted input.
 *
 * @param {string} jarFile Path to the jar.
 * @param {{group: string, name: string, version: string}} coordinates The jar's own coordinates, which choose its descriptor.
 * @returns {Promise<{properties?: Object, pomXml?: string, manifestLicenses?: string[]}|undefined>}
 */
export async function readEmbeddedJarMetadata(jarFile, coordinates) {
  let zip;
  try {
    zip = await openZip(jarFile);
    const entries = await zip.entries();
    const decoder = new TextDecoder("utf-8");
    const descriptors = [];
    const pomEntries = new Map();
    let manifestEntry;
    for (const entry of Object.values(entries)) {
      if (entry.isDirectory) {
        continue;
      }
      if (
        !manifestEntry &&
        entry.name === "META-INF/MANIFEST.MF" &&
        entry.size <= EMBEDDED_MANIFEST_LIMIT
      ) {
        manifestEntry = entry;
        continue;
      }
      if (!entry.name.startsWith("META-INF/maven/")) {
        continue;
      }
      if (entry.name.endsWith("/pom.properties")) {
        if (
          descriptors.length >= EMBEDDED_DESCRIPTOR_LIMIT ||
          entry.size > EMBEDDED_POM_PROPERTIES_LIMIT
        ) {
          continue;
        }
        const data = await readZipEntryBounded(
          zip,
          entry.name,
          EMBEDDED_POM_PROPERTIES_LIMIT,
        );
        if (!data) {
          continue;
        }
        const text = decoder.decode(data);
        descriptors.push({
          name: entry.name,
          properties: parsePomProperties(text),
        });
      } else if (entry.name.endsWith("/pom.xml")) {
        const dir = entry.name.slice(0, -"pom.xml".length);
        if (!pomEntries.has(dir)) {
          pomEntries.set(dir, entry);
        }
      }
    }
    const chosen = chooseZipDescriptor(descriptors, coordinates);
    const result = {};
    if (chosen) {
      result.properties = chosen.properties;
      const dir = chosen.name.slice(0, -"pom.properties".length);
      const pomEntry = pomEntries.get(dir);
      if (pomEntry && pomEntry.size <= EMBEDDED_POM_XML_LIMIT) {
        const pomXml = await readZipEntryBounded(
          zip,
          pomEntry.name,
          EMBEDDED_POM_XML_LIMIT,
        );
        if (pomXml) {
          result.pomXml = decoder.decode(pomXml);
        }
      }
    }
    if (manifestEntry) {
      const manifestData = await readZipEntryBounded(
        zip,
        manifestEntry.name,
        EMBEDDED_MANIFEST_LIMIT,
      );
      if (manifestData) {
        const manifest = parseJarManifest(decoder.decode(manifestData));
        const licenses = parseManifestLicenseList(manifest["Bundle-License"]);
        if (licenses.length) {
          result.manifestLicenses = licenses;
        }
      }
    }
    return chosen || manifestEntry ? result : undefined;
  } catch (_err) {
    return undefined;
  } finally {
    await closeZip(zip);
  }
}

// Bounds for the archives readJarIdentity opens. The directory of an archive is
// held in memory while it is read, so its size is checked first. A thousand
// entries take less than 100 KB there.
const MAX_ZIP_DIRECTORY_BYTES = 64 * 1024 * 1024;
const ZIP_END_RECORD_BYTES = 22;
const MAX_ZIP_COMMENT_BYTES = 65535;

/**
 * Whether an entry of an archive is in a directory where web and Spring Boot
 * applications keep their libraries.
 *
 * @param {string} entryName Name of the entry
 * @returns {boolean}
 */
export function isApplicationLibraryEntry(entryName) {
  return /^(?:WEB|BOOT)-INF\/lib\//.test(entryName);
}

/**
 * Whether the directory of a zip archive is small enough to be read. An
 * archive in the zip64 form, which needs more than 4 GB or more than 65535
 * entries, is not read.
 *
 * @param {string} zipFile Path to the archive
 * @returns {boolean}
 */
function hasBoundedZipDirectory(zipFile) {
  let fd;
  try {
    fd = openSync(zipFile, "r");
    const size = fstatSync(fd).size;
    const length = Math.min(size, ZIP_END_RECORD_BYTES + MAX_ZIP_COMMENT_BYTES);
    const tail = Buffer.alloc(length);
    const read = readSync(fd, tail, 0, length, size - length);
    const at = tail
      .subarray(0, read)
      .lastIndexOf("PK\u0005\u0006", undefined, "latin1");
    return (
      at !== -1 &&
      at + ZIP_END_RECORD_BYTES <= read &&
      tail.readUInt32LE(at + 12) <= MAX_ZIP_DIRECTORY_BYTES
    );
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

/** Directories of an archive that hold class files under their own root. */
const CLASS_ROOT =
  /^(?:(?:WEB|BOOT)-INF\/classes\/|META-INF\/versions\/\d+\/|classes\/)/;

/**
 * Add the Java package of a class file, as a dotted name with its parents,
 * since a Maven groupId is usually a parent of the packages it holds.
 *
 * @param {string} entry Name of the class file in its archive
 * @param {Set<string>} packages Set the packages are added to
 */
export function addClassPackage(entry, packages) {
  let path = entry.replace(CLASS_ROOT, "");
  let at = path.lastIndexOf("/");
  while (at > 0) {
    path = path.slice(0, at);
    const dotted = path.replaceAll("/", ".");
    if (packages.has(dotted)) {
      break;
    }
    packages.add(dotted);
    at = path.lastIndexOf("/");
  }
}

/**
 * Read what a Java archive says about its own identity, straight from the
 * archive and without extracting it: the Maven descriptors, the manifest and
 * the names of the archives it holds. Every entry is read under a size bound,
 * because the archive is untrusted input.
 *
 * @param {string} jarFile Path to the archive
 * @param {string} [jarName] File name of the archive, which tells its own
 *   Maven descriptor from those of the libraries folded into it
 * @returns {Promise<{own?: Object, embedded: Object[], manifest: Object, packages: Set<string>, hasClasses: boolean, nestedJars: string[]}|undefined>}
 *   the properties of the archive's own descriptor, those of the others, the
 *   manifest, the packages of its classes, whether it holds any, and the entry names of nested jars;
 *   undefined when the archive cannot be read
 */
export async function readJarIdentity(jarFile, jarName = basename(jarFile)) {
  if (!hasBoundedZipDirectory(jarFile)) {
    return undefined;
  }
  let zip;
  try {
    zip = await openZip(jarFile);
    const descriptors = [];
    const nestedJars = [];
    let manifest = {};
    const packages = new Set();
    let hasClasses = false;
    for (const entry of Object.values(await zip.entries())) {
      if (entry.isDirectory) {
        continue;
      }
      if (entry.name.endsWith(".class")) {
        hasClasses = true;
        addClassPackage(entry.name, packages);
      } else if (entry.name === "META-INF/MANIFEST.MF") {
        const data = await readZipEntryBounded(
          zip,
          entry.name,
          EMBEDDED_MANIFEST_LIMIT,
        );
        manifest = parseJarManifest(data?.toString("utf8"));
      } else if (
        entry.name.startsWith("META-INF/maven/") &&
        entry.name.endsWith("/pom.properties") &&
        descriptors.length < EMBEDDED_DESCRIPTOR_LIMIT
      ) {
        const data = await readZipEntryBounded(
          zip,
          entry.name,
          EMBEDDED_POM_PROPERTIES_LIMIT,
        );
        const properties = parsePomProperties(data?.toString("utf8"));
        if (properties.groupId && properties.artifactId && properties.version) {
          descriptors.push({ file: entry.name, properties });
        }
      } else if (
        entry.name.endsWith(".jar") &&
        nestedJars.length < EMBEDDED_DESCRIPTOR_LIMIT
      ) {
        nestedJars.push(entry.name);
      }
    }
    descriptors.sort((a, b) =>
      a.file < b.file ? -1 : a.file > b.file ? 1 : 0,
    );
    const own = descriptors.length
      ? chooseDescriptorByFileName(descriptors, jarName)
      : undefined;
    descriptors.push(...(await readDeepMavenDescriptors(zip)));
    return {
      own: own?.properties,
      embedded: descriptors.filter((d) => d !== own).map((d) => d.properties),
      manifest,
      packages,
      hasClasses,
      nestedJars,
    };
  } catch (_err) {
    return undefined;
  } finally {
    await closeZip(zip);
  }
}

/**
 * Copy one entry of an archive to a file, giving up when more than `limit`
 * bytes come out of it.
 *
 * @param {string} zipFile Path to the archive
 * @param {string} entryName Name of the entry
 * @param {string} target File to write
 * @param {number} limit Size bound in bytes
 * @returns {Promise<{copied: boolean, read: number}>} Whether the entry was
 *   copied, and how many bytes were unpacked for it
 */
export async function copyZipEntry(zipFile, entryName, target, limit) {
  const progress = { read: 0 };
  let zip;
  try {
    zip = await openZip(zipFile);
    const data = await readZipEntryBounded(zip, entryName, limit, progress);
    if (data?.length) {
      safeWriteSync(target, data);
      return { copied: true, read: progress.read };
    }
    return { copied: false, read: progress.read };
  } catch (_err) {
    return { copied: false, read: progress.read };
  } finally {
    await closeZip(zip);
  }
}

/**
 * Read the first file entry of a zip archive whose name ends with
 * `filePattern`. The archive is untrusted input: an entry that declares more
 * than `maxEntryBytes`, or that inflates to more, is not returned.
 *
 * @param {string} zipFile Zip file to read
 * @param {string} filePattern File pattern
 * @param {string} contentEncoding Encoding. Defaults to utf-8
 * @param {number} [maxEntryBytes] Uncompressed size bound of the entry.
 *   Defaults to 5 MiB
 *
 * @returns {Promise<string|undefined>} File contents
 */
export async function readZipEntry(
  zipFile,
  filePattern,
  contentEncoding = "utf-8",
  maxEntryBytes = 5 * 1024 * 1024,
) {
  /** @type {string|undefined} */
  let retData;
  let zip;
  try {
    zip = await openZip(zipFile);
    const entriesCount = await zip.entriesCount;
    if (!entriesCount) {
      return undefined;
    }
    const entries = await zip.entries();
    for (const entry of Object.values(entries)) {
      if (entry.isDirectory) {
        continue;
      }
      if (entry.name.endsWith(filePattern)) {
        const fileData =
          entry.size > maxEntryBytes
            ? undefined
            : await readZipEntryBounded(zip, entry.name, maxEntryBytes);
        if (!fileData) {
          thoughtLog(
            `Not reading ${entry.name} in ${zipFile}: it is larger than ${maxEntryBytes} bytes.`,
          );
          break;
        }
        let decoder;
        try {
          let enc = contentEncoding;
          if (enc) {
            const lower = enc.toLowerCase();
            if (lower === "ucs2" || lower === "ucs-2") {
              enc = "utf-16le";
            }
          }
          decoder = new TextDecoder(enc);
        } catch (_err) {
          decoder = new TextDecoder("utf-8");
        }
        retData = decoder.decode(Buffer.from(fileData));
        break;
      }
    }
  } catch (e) {
    console.log(e);
  } finally {
    await closeZip(zip);
  }
  return retData;
}

/**
 * Read every zip entry whose name contains `pathFragment`. Unlike
 * `readZipEntry`, which returns the first matching entry, this enumerates all
 * matches — needed for PEP 770, where a distribution may carry several SBOM
 * documents under `<dist>.dist-info/sboms/`, in a directory whose name is
 * prefixed by the distribution stem and so is not known in advance.
 *
 * Entries that declare more than `maxEntryBytes` are skipped without being
 * decompressed, and entries that inflate to more are abandoned at the limit,
 * because a wheel is untrusted input and may expand without bound. Every
 * entry read is held until the walk is over, and a repetitive entry deflates
 * to a few kilobytes, so the number of entries is not limited by the size of
 * the archive either: the walk stops once the entries read come to more than
 * `maxTotalBytes`.
 *
 * @param {string} zipFile Path to a zip archive (e.g. a wheel)
 * @param {string} pathFragment Substring an entry name must contain
 * @param {Object} [opts] Options
 * @param {string} [opts.contentEncoding] Text encoding. Defaults to utf-8
 * @param {number} [opts.maxEntryBytes] Per-entry uncompressed size bound
 * @param {number} [opts.maxTotalBytes] Bound on the uncompressed size of all
 *   the entries read. Defaults to four times `maxEntryBytes`
 * @returns {Promise<Array<{name: string, data: string}>>} Matching entries
 */
export async function readZipEntriesMatching(
  zipFile,
  pathFragment,
  {
    contentEncoding = "utf-8",
    maxEntryBytes = 5 * 1024 * 1024,
    maxTotalBytes = 4 * maxEntryBytes,
  } = {},
) {
  const results = [];
  let totalBytes = 0;
  let zip;
  try {
    zip = await openZip(zipFile);
    const entries = await zip.entries();
    let decoder;
    try {
      const lower = String(contentEncoding).toLowerCase();
      decoder = new TextDecoder(
        lower === "ucs2" || lower === "ucs-2" ? "utf-16le" : contentEncoding,
      );
    } catch (_err) {
      decoder = new TextDecoder("utf-8");
    }
    for (const entry of Object.values(entries)) {
      if (entry.isDirectory) {
        continue;
      }
      if (pathFragment && !entry.name.includes(pathFragment)) {
        continue;
      }
      if (entry.size > maxEntryBytes) {
        if (DEBUG_MODE) {
          console.log(
            `Skipping ${entry.name} in ${zipFile}: ${entry.size} bytes exceeds the ${maxEntryBytes} byte limit.`,
          );
        }
        continue;
      }
      if (totalBytes + entry.size > maxTotalBytes) {
        console.warn(
          `cdxgen: not reading further entries matching ${pathFragment} in ${zipFile} (more than ${maxTotalBytes} bytes in total).`,
        );
        break;
      }
      const fileData = await readZipEntryBounded(
        zip,
        entry.name,
        maxEntryBytes,
      );
      if (!fileData) {
        if (DEBUG_MODE) {
          console.log(
            `Skipping ${entry.name} in ${zipFile}: it inflates to more than the ${maxEntryBytes} byte limit.`,
          );
        }
        continue;
      }
      totalBytes += fileData.length;
      if (totalBytes > maxTotalBytes) {
        console.warn(
          `cdxgen: not reading further entries matching ${pathFragment} in ${zipFile} (more than ${maxTotalBytes} bytes in total).`,
        );
        break;
      }
      results.push({
        name: entry.name,
        data: decoder.decode(fileData),
      });
    }
  } catch (err) {
    if (DEBUG_MODE) {
      console.log("Unable to read the entries of %s", zipFile, err);
    }
  } finally {
    await closeZip(zip);
  }
  return results;
}

/**
 * The classes and relevant sources among the entry names of a jar, as dotted
 * names. The names come from an untrusted archive and are kept for the whole
 * run, so a name longer than `maxClassNameLength` is skipped and the list ends
 * once the names kept for this jar would exceed `maxClassNamesLength`, or those
 * kept for the run would exceed `maxRunClassNamesLength`.
 *
 * @param {string[]} entryNames Entry names of the jar
 * @param {string} jarFile Jar file the names were read from
 * @param {Object} limits Length bounds
 * @param {number} limits.maxClassNameLength Bound for one entry name
 * @param {number} limits.maxClassNamesLength Bound for the names of this jar
 * @param {number} limits.maxRunClassNamesLength Bound for the names of the run
 *
 * @returns {string[]} Classes and sources matching certain known patterns
 */
function jarEntryClassNames(entryNames, jarFile, limits) {
  const retList = [];
  let totalLength = 0;
  for (const name of entryNames) {
    if (
      name.length <= limits.maxClassNameLength &&
      (name.includes(".class") ||
        name.includes(".java") ||
        name.includes(".scala") ||
        name.includes(".groovy") ||
        name.includes(".kt")) &&
      !name.includes("-INF") &&
      !name.includes("module-info")
    ) {
      if (
        totalLength + name.length > limits.maxClassNamesLength ||
        runClassNamesLength + totalLength + name.length >
          limits.maxRunClassNamesLength
      ) {
        if (!runClassNamesWarned) {
          runClassNamesWarned = true;
          console.warn(
            `Not listing all the class names of ${jarFile} and later jars: the names kept exceed the limits of ${limits.maxClassNamesLength} characters for a jar and ${limits.maxRunClassNamesLength} for a run.`,
          );
        }
        break;
      }
      totalLength += name.length;
      retList.push(
        name
          .replaceAll("\r", "")
          .replace(/\.(class|java|kt|scala|groovy)$/, "")
          .replace(/\/$/, "")
          // Not replace(/\//g, "."): V8 keeps that result as a chain of one
          // piece per match, about 32 bytes of heap for every slash, for as
          // long as the name is held. A joined string is flat.
          .split("/")
          .join("."),
      );
    }
  }
  runClassNamesLength += totalLength;
  return retList;
}

/**
 * Method to get the classes and relevant sources in a jar file
 *
 * @param {string} jarFile Jar file to read
 * @param {Object} [opts] Options
 * @param {number} [opts.maxClassNameLength] Longest entry name listed.
 *   Defaults to 4096 characters.
 * @param {number} [opts.maxClassNamesLength] Total length of the names listed
 *   for this jar. Defaults to 16 MiB.
 * @param {number} [opts.maxRunClassNamesLength] Total length of the names
 *   listed for all jars of the run. Defaults to 128 MiB.
 *
 * @returns List of classes and sources matching certain known patterns
 */
export async function getJarClasses(jarFile, opts = {}) {
  const limits = {
    maxClassNameLength: opts.maxClassNameLength ?? MAX_JAR_CLASS_NAME_LENGTH,
    maxClassNamesLength: opts.maxClassNamesLength ?? MAX_JAR_CLASS_NAMES_LENGTH,
    maxRunClassNamesLength:
      opts.maxRunClassNamesLength ?? MAX_RUN_CLASS_NAMES_LENGTH,
  };
  const retList = [];
  let zip;
  try {
    zip = await openZip(jarFile);
    const entriesCount = await zip.entriesCount;
    if (!entriesCount) {
      return [];
    }
    const entries = await zip.entries();
    return jarEntryClassNames(
      Object.values(entries)
        .filter((entry) => !entry.isDirectory)
        .map((entry) => entry.name),
      jarFile,
      limits,
    );
  } catch (e) {
    // node-stream-zip seems to fail on deno with a RangeError.
    // So we fallback to using jar -tf command
    if (e.name === "RangeError") {
      // An absolute path, so that no file name can pass for an option of jar.
      const jarResult = safeSpawnSync("jar", ["-tf", resolve(jarFile)], {
        shell: isWin,
      });
      if (
        jarResult?.stderr?.includes(
          "is not recognized as an internal or external command",
        )
      ) {
        return retList;
      }
      return jarEntryClassNames(
        (jarResult.stdout || "").split("\n"),
        jarFile,
        limits,
      );
    }
  } finally {
    await closeZip(zip);
  }
  return retList;
}

/**
 * Method to get the classes of an Android library. An `.aar` keeps its code
 * in `classes.jar` at its root and any number of further jars under `libs/`,
 * each of which is read in turn.
 *
 * Each inner jar is unpacked to a temporary file, so in dry run mode, which
 * blocks those writes, an aar yields no classes. An inner jar that declares
 * more than `maxInnerJarBytes` uncompressed is skipped without being
 * decompressed, and one that inflates to more is abandoned at the limit,
 * because the whole entry is held in memory while it is copied.
 *
 * @param {string} aarFile Aar file to read
 * @param {Object} [opts] Options
 * @param {number} [opts.maxInnerJarBytes] Uncompressed size bound for each
 *   inner jar. Defaults to 256 MiB.
 *
 * @returns {Promise<string[]>} Sorted class names of every jar inside
 */
export async function getAarClasses(
  aarFile,
  { maxInnerJarBytes = MAX_AAR_INNER_JAR_BYTES } = {},
) {
  const classes = new Set();
  let zip;
  let tempDir;
  try {
    zip = await openZip(aarFile);
    const innerJars = Object.values(await zip.entries())
      .filter(
        (entry) =>
          !entry.isDirectory &&
          (entry.name === "classes.jar" ||
            (entry.name.startsWith("libs/") && entry.name.endsWith(".jar"))),
      )
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of innerJars) {
      if (entry.size > maxInnerJarBytes) {
        if (DEBUG_MODE) {
          console.log(
            `Skipping ${entry.name} in ${aarFile}: ${entry.size} bytes exceeds the ${maxInnerJarBytes} byte limit.`,
          );
        }
        continue;
      }
      tempDir ||= safeMkdtempSync(join(getTmpDir(), "aar-classes-"));
      // Entry names use forward slashes on every platform. node-stream-zip
      // rejects names with "..", a backslash or an absolute prefix, so the
      // file stays inside tempDir.
      const innerJar = join(tempDir, ...entry.name.split("/"));
      const data = await readZipEntryBounded(zip, entry.name, maxInnerJarBytes);
      if (!data) {
        if (DEBUG_MODE) {
          console.log(
            `Skipping ${entry.name} in ${aarFile}: it inflates to more than the ${maxInnerJarBytes} byte limit.`,
          );
        }
        continue;
      }
      safeMkdirSync(dirname(innerJar), { recursive: true });
      safeWriteSync(innerJar, data);
      // The write is skipped in dry run mode or without write permission.
      if (!safeExistsSync(innerJar)) {
        continue;
      }
      for (const cls of await getJarClasses(innerJar)) {
        classes.add(cls);
      }
    }
  } catch (err) {
    if (DEBUG_MODE) {
      console.log(`Unable to read the jars inside ${aarFile}: ${err.message}`);
    }
  } finally {
    if (tempDir) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
    await closeZip(zip);
  }
  return [...classes].sort();
}

/**
 * Recursively flatten a Python package's transitive dependencies into the
 * dependencies map and flat package list.
 *
 * @param {Object} dependenciesMap Map of bom-ref to the list of dependent bom-refs, mutated in place
 * @param {Object[]} pkgList Flat list of package component objects, mutated in place
 * @param {string} reqOrSetupFile Path to the requirements.txt or setup.py file used as evidence
 * @param {Object} t Root package object with name, version, and nested dependencies
 * @returns {void}
 */
export function flattenDeps(dependenciesMap, pkgList, reqOrSetupFile, t) {
  const tRef = pypiBomRef(t.name, t.version);
  const dependsOn = [];
  for (const d of t.dependencies) {
    const pkgRef = pypiBomRef(d.name, d.version);
    dependsOn.push(pkgRef);
    if (!dependenciesMap[pkgRef]) {
      dependenciesMap[pkgRef] = [];
    }
    const purlString = build({
      type: "pypi",
      namespace: "" || null,
      name: d.name,
      version: d.version || null,
    });
    const apkg = {
      name: d.name,
      version: d.version,
      purl: purlString,
      "bom-ref": decodeURIComponent(purlString),
    };
    if (reqOrSetupFile) {
      apkg.properties = [
        {
          name: "internal:SrcFile",
          value: reqOrSetupFile,
        },
      ];
      apkg.evidence = {
        identity: {
          field: "purl",
          confidence: 0.8,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.8,
              value: reqOrSetupFile,
            },
          ],
        },
      };
    }
    pkgList.push(apkg);
    // Recurse and flatten
    if (d.dependencies && d.dependencies) {
      flattenDeps(dependenciesMap, pkgList, reqOrSetupFile, d);
    }
  }
  dependenciesMap[tRef] = (dependenciesMap[tRef] || [])
    .concat(dependsOn)
    .sort();
}

/**
 * Comparator function for sorting CycloneDX component objects.
 *
 * Compares components by `bom-ref`, then `purl`, then `name`, using locale-aware
 * string comparison on the first available key.
 *
 * @param {Object|string} a First component to compare
 * @param {Object|string} b Second component to compare
 * @returns {number} Negative, zero, or positive integer as required by Array.sort
 */
export function componentSorter(a, b) {
  if (a && b) {
    for (const k of ["bom-ref", "purl", "name"]) {
      if (a[k] && b[k]) {
        return a[k].localeCompare(b[k]);
      }
    }
  }
  return a.localeCompare(b);
}
