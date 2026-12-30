import "../core/directoryOrder.js";

import { constants, readdirSync, readFileSync } from "node:fs";
import { basename, delimiter, dirname, join, resolve, sep } from "node:path";
import process from "node:process";

import { build } from "@cdxgen/cdx-purl";
import { major, valid } from "semver";

import { isWin } from "../core/paths.js";
import { registerRunReset } from "../core/runState.js";
import {
  readableEntries,
  reportUnparseableFile,
} from "../core/unparseableFile.js";
import {
  coursierCacheDir,
  locateInCoursierCache,
  resetJvmLocalRepoCaches,
} from "../inventory/jvmLocalRepos.js";
import { mayRequest } from "../inventory/lookupGate.js";
import { applyPurl, mavenPurl } from "../inventory/purl.js";
import { parseScalaArtifact } from "../inventory/scalaCoords.js";

/**
 * A lightweight parser for Java .properties files, replacing the properties-reader library.
 * Reads the file, parses key-value pairs separated by '=' or ':', and ignores comments.
 *
 * @param {string} filePath Path to the properties file
 * @param {string} projectPath Project directory the file must resolve inside
 * @returns {{ get: (key: string) => string | null }} An object containing a get method
 */
function propertiesReader(filePath, projectPath) {
  try {
    const content = readScanFile(
      filePath,
      MAX_BUILD_FILE_BYTES,
      projectPath,
    ).toString("utf-8");
    const props = {};
    const lines = content.split(/\r?\n/);
    for (let line of lines) {
      line = line.trim();
      // Skip empty lines and comments starting with '#' or '!'
      if (!line || line.startsWith("#") || line.startsWith("!")) {
        continue;
      }
      const eqIdx = line.indexOf("=");
      const colIdx = line.indexOf(":");
      let sepIdx = -1;
      if (eqIdx !== -1 && colIdx !== -1) {
        sepIdx = Math.min(eqIdx, colIdx);
      } else if (eqIdx !== -1) {
        sepIdx = eqIdx;
      } else if (colIdx !== -1) {
        sepIdx = colIdx;
      }
      if (sepIdx !== -1) {
        const key = line.substring(0, sepIdx).trim();
        const val = line.substring(sepIdx + 1).trim();
        props[key] = val;
      }
    }
    return {
      get: (key) => props[key] ?? null,
    };
  } catch (_err) {
    return {
      get: () => null,
    };
  }
}

import {
  cdxgenAgent,
  DEBUG_MODE,
  readEnvironmentVariable,
} from "../core/activity.js";
import {
  getAllFiles,
  isScanFile,
  multiChecksumFile,
  readScanFile,
  safeCopyFileSync,
  safeExistsSync,
  safeSpawnSync,
  safeUnlinkSync,
  safeWriteSync,
} from "../core/fs.js";

/** Largest build.sbt or build.properties read by name. */
const MAX_BUILD_FILE_BYTES = 16 * 1024 * 1024;

/**
 * Returns a default location of the plugins file.
 *
 * @param {string} projectPath Path to the SBT project
 */
export function sbtPluginsPath(projectPath) {
  return join(projectPath, "project", "plugins.sbt");
}

/**
 * Determine the version of SBT used in compilation of this project.
 * By default it looks into a standard SBT location i.e.
 * <path-project>/project/build.properties
 * Returns `null` if the version cannot be determined.
 *
 * @param {string} projectPath Path to the SBT project
 */
export function determineSbtVersion(projectPath) {
  const buildPropFile = join(projectPath, "project", "build.properties");
  if (DEBUG_MODE) {
    console.log("Looking for", buildPropFile);
  }
  if (safeExistsSync(buildPropFile)) {
    const properties = propertiesReader(buildPropFile, projectPath);
    const property = properties.get("sbt.version");
    if (property != null && valid(property)) {
      return property;
    }
  }
  return null;
}

/**
 * Adds a new plugin to the SBT project by amending its plugins list.
 * Only recommended for SBT < 1.2.0 or otherwise use `addPluginSbtFile`
 * parameter.
 * The change manipulates the existing plugins' file by creating a copy of it
 * and returning a path where it is moved to.
 * Once the SBT task is complete one must always call `cleanupPlugin` to remove
 * the modifications made in place.
 *
 * A plugins file that is not a regular file of the project, such as a link out
 * of it, is left alone: a copy would bring its content into the project.
 *
 * @param {string} projectPath Path to the SBT project
 * @param {string} plugin Name of the plugin to add
 * @returns {string|null|undefined} Location of the copy, null when there was no
 *   plugins file, or undefined when nothing was changed
 */
export function addPlugin(projectPath, plugin) {
  const pluginsFile = sbtPluginsPath(projectPath);
  let originalPluginsFile = null;
  if (safeExistsSync(pluginsFile)) {
    if (!isScanFile(pluginsFile, projectPath)) {
      return undefined;
    }
    originalPluginsFile = `${pluginsFile}.cdxgen`;
    safeCopyFileSync(
      pluginsFile,
      originalPluginsFile,
      constants.COPYFILE_FICLONE,
    );
  }

  safeWriteSync(pluginsFile, plugin, { flag: "a" });
  return originalPluginsFile;
}

/**
 * Cleans up modifications to the project's plugins' file made by the
 * `addPlugin` function.
 *
 * @param {string} projectPath Path to the SBT project
 * @param {string} originalPluginsFile Location of the original plugins file, if any
 */
export function cleanupPlugin(projectPath, originalPluginsFile) {
  const pluginsFile = sbtPluginsPath(projectPath);
  if (safeExistsSync(pluginsFile)) {
    if (!originalPluginsFile) {
      // just remove the file, it was never there
      safeUnlinkSync(pluginsFile);
      return !safeExistsSync(pluginsFile);
    }
    // Bring back the original file
    safeCopyFileSync(
      originalPluginsFile,
      pluginsFile,
      constants.COPYFILE_FICLONE,
    );
    safeUnlinkSync(originalPluginsFile);
    return true;
  }
  return false;
}

/**
 * Find the repository URL from the local Coursier cache for a given Maven package.
 *
 * @param {string} group Maven groupId
 * @param {string} name Maven artifactId (original name with suffix if applicable)
 * @param {string} version Package version
 * @returns {string|null} The repository URL or null if not found
 */
export function findCoursierRegistryUrl(group, name, version) {
  return locateInCoursierCache(group, name, version)?.repoUrl || null;
}

/**
 * Test if a given URL exists (returns 2xx/3xx for http/https, or exists on disk for file)
 *
 * @param {string} url URL to test
 * @returns {Promise<boolean>} true if URL exists
 */
export async function testUrlExists(url) {
  if (!url) {
    return false;
  }
  if (url.startsWith("file://")) {
    let localPath = url.substring(7);
    if (process.platform === "win32" && localPath.startsWith("/")) {
      localPath = localPath.substring(1);
    }
    return safeExistsSync(localPath);
  }
  if (!mayRequest([url])) {
    return false;
  }
  try {
    const response = await cdxgenAgent.head(url, {
      timeout: { request: 3000 },
      retry: { limit: 0 },
      followRedirect: true,
    });
    return response.statusCode >= 200 && response.statusCode < 400;
  } catch (_err) {
    return false;
  }
}

/**
 * Find the local jar path in Coursier cache if it exists.
 *
 * @param {string} group Maven groupId
 * @param {string} name Maven artifactId (original name with suffix)
 * @param {string} version Package version
 * @returns {string|null} local jar path or null
 */
export function findLocalJarPath(group, name, version) {
  const location = locateInCoursierCache(group, name, version);
  if (!location) {
    return null;
  }
  // The conventionally named jar is checked first so that the directory only has
  // to be listed for the unusual layouts.
  const conventional = join(location.dir, `${name}-${version}.jar`);
  if (safeExistsSync(conventional)) {
    return conventional;
  }
  let entries;
  try {
    entries = readdirSync(location.dir);
  } catch (_err) {
    return null;
  }
  for (const entry of entries) {
    // A sources or javadoc jar is not the artifact and must not be hashed as if
    // it were.
    if (
      entry.endsWith(".jar") &&
      !entry.endsWith("-sources.jar") &&
      !entry.endsWith("-javadoc.jar")
    ) {
      return join(location.dir, entry);
    }
  }
  return null;
}

// Memoization cache for resolveJarDistribution. The sbt dependency tree
// repeats the same coordinates many times (thousands of lines resolving to a
// few hundred unique packages), and each resolution performs recursive globs
// over the Coursier cache plus jar hashing. Without this cache, parsing a
// large tree performed the same expensive lookups over and over, which could
// take many minutes and appear as a hang. See
// https://github.com/cdxgen/cdxgen/issues/4291
const _jarDistributionCache = new Map();
registerRunReset("sbt:jar-distributions", () => _jarDistributionCache.clear());

/**
 * A copy of a memoised distribution for one caller. The hashes are put on a
 * component, where merging duplicate components appends to the array, and the
 * memo outlives the scan that asked when a server runs several scans at once.
 *
 * @param {Object|null} distribution Memoised distribution, or null for a miss.
 * @returns {Object|null} Distribution that shares nothing with the memo.
 */
function copyJarDistribution(distribution) {
  if (!distribution) {
    return distribution;
  }
  const copy = { ...distribution };
  if (copy.hashes) {
    copy.hashes = copy.hashes.map((hash) => ({ ...hash }));
  }
  return copy;
}

/**
 * Forget every memoised Coursier lookup, including misses. A long-lived
 * process calls this per scan so that artifacts downloaded since the previous
 * scan are found.
 *
 * @returns {void}
 */
export function resetSbtResolutionCaches() {
  _jarDistributionCache.clear();
  resetJvmLocalRepoCaches();
}

/**
 * Resolve the repo/jar download URLs and optional hashes for a Maven coordinate.
 *
 * Looks up the Coursier registry URL for the coordinate and, when the jar is
 * present in the local Coursier cache, computes MD5/SHA-1/SHA-256/SHA-512
 * digests. Results are memoized per coordinate, and every call returns its
 * own copy.
 *
 * @param {string} group Maven groupId.
 * @param {string} name Maven artifactId.
 * @param {string} version Package version.
 * @returns {Promise<{repoUrl: string, jarUrl: string, hashes?: Array<{alg: string, content: string}>}|null>}
 *   Resolved URLs with optional hashes, or null when no registry URL is found.
 */
export async function resolveJarDistribution(group, name, version) {
  const cacheKey = `${coursierCacheDir()}|${group}:${name}:${version}`;
  if (_jarDistributionCache.has(cacheKey)) {
    return copyJarDistribution(_jarDistributionCache.get(cacheKey));
  }
  const repoUrl = findCoursierRegistryUrl(group, name, version);
  if (!repoUrl) {
    _jarDistributionCache.set(cacheKey, null);
    return null;
  }
  const groupPath = group.replace(/\./g, "/");
  const jarUrl = `${repoUrl}/${groupPath}/${name}/${version}/${name}-${version}.jar`;
  const result = { repoUrl, jarUrl };
  const localJarPath = findLocalJarPath(group, name, version);
  if (localJarPath) {
    try {
      const hashValues = await multiChecksumFile(
        ["md5", "sha1", "sha256", "sha512"],
        localJarPath,
      );
      result.hashes = [
        { alg: "MD5", content: hashValues["md5"] },
        { alg: "SHA-1", content: hashValues["sha1"] },
        { alg: "SHA-256", content: hashValues["sha256"] },
        { alg: "SHA-512", content: hashValues["sha512"] },
      ];
    } catch (_err) {
      // ignore
    }
  }
  _jarDistributionCache.set(cacheKey, result);
  return copyJarDistribution(result);
}

/**
 * Parse an sbt dependency tree output file and return the package list and dependency tree.
 *
 * Reads a file produced by the sbt `dependencyTree` command and extracts Maven artifact
 * coordinates, building a hierarchical dependency graph. Evicted packages and ranges are ignored.
 *
 * @param {string} sbtTreeFile Path to the sbt dependency tree output file
 * @param {string} [srcFile] Build definition the tree was resolved from, named as the
 *   identity source of every component. The tree file itself is a temporary file cdxgen
 *   deletes after the scan, and naming it would make the BOM differ between two runs.
 * @returns {{ pkgList: Object[], dependenciesList: Object[] }}
 */
export async function parseSbtTree(sbtTreeFile, srcFile = sbtTreeFile) {
  const pkgList = [];
  const dependenciesList = [];
  const keys_cache = {};
  const level_trees = {};
  const tmpA = readFileSync(sbtTreeFile, { encoding: "utf-8" }).split("\n");
  let last_level = 0;
  let last_purl = "";
  let stack = [];
  let first_purl = "";
  // Depth of the shallowest node whose subtree is being discarded, so that the
  // transitive dependencies of an evicted version are dropped with it rather
  // than being reparented onto whichever node happened to be emitted last.
  let skipBelowLevel = -1;
  for (let l of tmpA) {
    l = l.replaceAll("\r", "");
    if (!l.trim().length) {
      continue;
    }
    let level = 0;
    const tmpB = l.split("+-");
    if (tmpB.length > 1) {
      level = Math.floor(tmpB[0].length / 2);
    } else if (l.trimStart() !== l) {
      // An indented line without a `+-` marker is a cycle back-reference (`#-`)
      // or the blank spacer sbt emits between sibling groups. Neither is a node
      // and neither may disturb the level bookkeeping.
      continue;
    }
    if (skipBelowLevel >= 0) {
      if (level > skipBelowLevel) {
        continue;
      }
      skipBelowLevel = -1;
    }
    // Ignore evicted packages: the version that won the conflict is listed
    // separately, so the evicted node and everything under it is noise.
    // | +-org.scala-lang:scala3-library_3:3.1.3 (evicted by: 3.3.0)
    if (l.includes("(evicted")) {
      skipBelowLevel = level;
      continue;
    }
    let isLibrary = false;
    if (l.endsWith("[S]")) {
      isLibrary = true;
    }
    const pkgLine = tmpB[tmpB.length - 1].split(" ")[0];
    if (!pkgLine.includes(":")) {
      continue;
    }
    // A version range rather than a resolved version, and a coordinate that the
    // ascii graph truncated because it did not fit the configured width, are both
    // unusable. Emitting them would produce a component with a bogus version - or,
    // when the truncation cut into the artifact id, an invalid purl.
    // | | | | | | +-org.eclipse.platform:org.eclipse.equinox.common:[3.15.100,4.0...
    // | | | | | +-com.fasterxml.jackson.module:jackson-module-jakarta-xmlbind-anno..
    if (
      pkgLine.includes(",") ||
      pkgLine.includes("[") ||
      pkgLine.endsWith("..")
    ) {
      skipBelowLevel = level;
      continue;
    }
    const pkgParts = pkgLine.split(":");
    let group = "";
    let name = "";
    let version = "";
    if (pkgParts.length === 3) {
      group = pkgParts[0];
      name = pkgParts[1];
      version = pkgParts[2];
    }
    // A maven purl requires a namespace, so a coordinate that did not yield all
    // three parts is skipped rather than turned into an invalid component.
    if (!group.length || !name.length || !version.length) {
      if (DEBUG_MODE) {
        console.log(pkgLine, "was not parsed correctly!");
      }
      skipBelowLevel = level;
      continue;
    }
    const originalName = name;
    const scalaArtifact = parseScalaArtifact(name);
    const compilerVersion = scalaArtifact.binaryVersion;
    if (compilerVersion) {
      name = scalaArtifact.purlName;
    }
    const distInfo = await resolveJarDistribution(group, originalName, version);
    const qualifiers = { type: "jar" };
    if (distInfo && !distInfo.repoUrl.startsWith("file://")) {
      qualifiers.repository_url = distInfo.repoUrl;
    }
    const purlString = build({
      type: "maven",
      namespace: group || null,
      name: name,
      version: version || null,
      qualifiers: qualifiers || null,
    });
    // The dependency graph has to be keyed on the same string the components use
    // as their `bom-ref`. `repository_url` percent-encodes the `//` of the
    // repository URL, so using the raw purl here left every cached package with a
    // ref that matched no component and the whole tree was dropped downstream.
    // See https://github.com/cdxgen/cdxgen/issues/4291
    const bomRef = decodeURIComponent(purlString);
    // Filter duplicates
    if (!keys_cache[purlString]) {
      const adep = {
        group,
        name,
        version,
        purl: purlString,
        "bom-ref": bomRef,
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            concludedValue: purlString,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: srcFile,
              },
            ],
          },
        },
      };
      if (isLibrary) {
        adep["type"] = "library";
      }
      const props = [];
      if (compilerVersion) {
        props.push({
          name: "cdx:scala:compilerVersion",
          value: compilerVersion,
        });
      }
      if (props.length > 0) {
        adep.properties = props;
      }
      if (distInfo) {
        if (!distInfo.jarUrl.startsWith("file://")) {
          adep.externalReferences = [
            {
              type: "distribution",
              url: distInfo.jarUrl,
            },
          ];
        }
        if (distInfo.hashes) {
          adep.hashes = distInfo.hashes;
        }
      }
      pkgList.push(adep);
      keys_cache[purlString] = true;
    }
    // From here the logic is similar to parsing gradle tree
    if (!level_trees[bomRef]) {
      level_trees[bomRef] = [];
    }
    if (level === 0) {
      first_purl = bomRef;
      stack = [bomRef];
    } else if (last_purl === "") {
      stack.push(bomRef);
    } else if (level > last_level) {
      const cnodes = level_trees[last_purl] || [];
      if (!cnodes.includes(bomRef)) {
        cnodes.push(bomRef);
      }
      level_trees[last_purl] = cnodes;
      if (stack[stack.length - 1] !== bomRef) {
        stack.push(bomRef);
      }
    } else {
      for (let i = 0; i < last_level - level + 1; i++) {
        stack.pop();
      }
      const last_stack =
        stack.length > 0 ? stack[stack.length - 1] : first_purl;
      const cnodes = level_trees[last_stack] || [];
      if (!cnodes.includes(bomRef)) {
        cnodes.push(bomRef);
      }
      level_trees[last_stack] = cnodes;
      stack.push(bomRef);
    }
    last_level = level;
    last_purl = bomRef;
  }
  for (const lk of Object.keys(level_trees)) {
    dependenciesList.push({
      ref: lk,
      dependsOn: [...new Set(level_trees[lk])].sort(),
    });
  }
  return { pkgList, dependenciesList };
}

/**
 * Parse sbt lock file
 *
 * @param {string} pkgLockFile build.sbt.lock file
 */
export async function parseSbtLock(pkgLockFile) {
  const pkgList = [];
  if (safeExistsSync(pkgLockFile)) {
    const lockText = readFileSync(pkgLockFile, { encoding: "utf-8" });
    let lockData;
    try {
      lockData = JSON.parse(lockText);
    } catch (err) {
      reportUnparseableFile(pkgLockFile, "java", err);
    }
    if (lockData?.dependencies) {
      for (const [, pkg] of readableEntries(
        lockData.dependencies,
        pkgLockFile,
        "java",
      )) {
        const integrity =
          pkg.artifacts?.[0]?.hash?.replace("sha1:", "sha1-") || "";
        let compScope;
        if (pkg.configurations) {
          if (pkg.configurations.includes("runtime")) {
            compScope = "required";
          } else {
            compScope = "optional";
          }
        }
        const originalName = pkg.name;
        const scalaArtifact = parseScalaArtifact(originalName);
        const name = scalaArtifact.purlName;
        const compilerVersion = scalaArtifact.binaryVersion;
        const distInfo = await resolveJarDistribution(
          pkg.org,
          originalName,
          pkg.version,
        );
        const props = [
          {
            name: "internal:SrcFile",
            value: pkgLockFile,
          },
        ];
        if (compilerVersion) {
          props.push({
            name: "cdx:scala:compilerVersion",
            value: compilerVersion,
          });
        }
        const qualifiers = { type: "jar" };
        if (distInfo && !distInfo.repoUrl.startsWith("file://")) {
          qualifiers.repository_url = distInfo.repoUrl;
        }
        const purlString = build({
          type: "maven",
          namespace: pkg.org || null,
          name: name,
          version: pkg.version || null,
          qualifiers: qualifiers || null,
        });
        const adep = {
          group: pkg.org,
          name,
          version: pkg.version,
          _integrity: integrity,
          scope: compScope,
          properties: props,
          purl: purlString,
          "bom-ref": decodeURIComponent(purlString),
          evidence: {
            identity: {
              field: "purl",
              confidence: 1,
              concludedValue: purlString,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: pkgLockFile,
                },
              ],
            },
          },
        };
        if (distInfo) {
          if (!distInfo.jarUrl.startsWith("file://")) {
            adep.externalReferences = [
              {
                type: "distribution",
                url: distInfo.jarUrl,
              },
            ];
          }
          if (distInfo.hashes) {
            adep.hashes = distInfo.hashes;
          }
        }
        pkgList.push(adep);
      }
    }
  }
  return pkgList;
}

/**
 * Parse the root build.sbt to extract the aggregate project name, organization, and version.
 *
 * @param {string} projectPath Directory path of the project
 * @returns {{ name: string, group: string, version: string }|null}
 */
export function parseSbtRootProject(projectPath) {
  const buildSbt = join(projectPath, "build.sbt");
  const bytes = readScanFile(buildSbt, MAX_BUILD_FILE_BYTES, projectPath);
  if (!bytes) {
    return null;
  }
  try {
    const content = bytes.toString("utf-8");
    const nameMatch = content.match(/^name\s*:=\s*"([^"]+)"/m);
    const orgMatch = content.match(
      /ThisBuild\s*\/\s*organization\s*:=\s*"([^"]+)"/m,
    );
    const versionMatch = content.match(
      /ThisBuild\s*\/\s*version\s*:=\s*"([^"]+)"/m,
    );
    if (!nameMatch || !versionMatch) {
      return null;
    }
    return {
      name: nameMatch[1],
      group: orgMatch ? orgMatch[1] : "",
      version: versionMatch[1],
    };
  } catch (_err) {
    return null;
  }
}

/**
 * Discover SBT subproject names statically by parsing build.sbt and project files.
 *
 * @param {string} projectPath Directory path of the project
 * @returns {string[]} List of discovered subproject names
 */
export function discoverSbtProjects(projectPath) {
  const projects = new Set();
  // A directory below this build with project/ build files of its own is a
  // separate build, which createJavaBom discovers the same way and scans on
  // its own. The *.sbt files in and below it do not declare projects of this
  // build.
  const buildRoot = resolve(projectPath);
  const nestedBuilds = [
    ...new Set(
      getAllFiles(projectPath, "**/project/{build.properties,*.sbt,*.scala}")
        .map((f) => dirname(dirname(f)))
        .filter((d) => d !== buildRoot && basename(d) !== "project"),
    ),
  ].map((d) => `${d}${sep}`);
  const sbtFiles = getAllFiles(projectPath, "**/*.sbt").filter(
    (f) => !nestedBuilds.some((d) => f.startsWith(d)),
  );
  const scalaFiles = getAllFiles(projectPath, "project/**/*.scala");
  const allFiles = [...sbtFiles, ...scalaFiles];

  const projectRegex =
    /(?:lazy\s+val|val)\s+([a-zA-Z0-9_-]+)\s*=\s*(?:project|Projects\.|(project\s+in))/g;

  for (const file of allFiles) {
    try {
      const content = readFileSync(file, { encoding: "utf-8" });
      let match;
      projectRegex.lastIndex = 0;
      while ((match = projectRegex.exec(content)) !== null) {
        const projName = match[1].trim();
        if (projName && projName !== "root") {
          projects.add(projName);
        }
      }
    } catch (_err) {
      // ignore
    }
  }
  return [...projects];
}

/**
 * Parse the output of the sbt `projects` command to extract the real project
 * identifiers as understood by sbt. This is more accurate than scraping the
 * build files with a regex (see {@link discoverSbtProjects}), since it relies
 * on sbt's own project resolution and therefore avoids false positives from
 * commented-out code, examples or values that merely look like project
 * definitions.
 *
 * A typical `sbt projects` output looks like:
 *
 * ```
 * [info] In file:/path/to/build/
 * [info] 	   * chen
 * [info] 	     platform
 * [info] 	     dataflowengineoss
 * ```
 *
 * The project marked with `*` is the currently selected (usually the
 * aggregating root) project.
 *
 * @param {string} stdout Raw stdout captured from `sbt projects`
 * @returns {{projects: string[], root: string | undefined}} The discovered
 *  project ids and the currently selected (root) project id, if any.
 */
export function parseSbtProjects(stdout) {
  const projects = [];
  let root;
  if (!stdout) {
    return { projects, root };
  }
  const lines = stdout.split(/\r?\n/);
  // Matches lines such as `[info]    * name` or `[info]      name`.
  // The optional `[info]` prefix is stripped first so we can tolerate
  // different sbt log levels/formats.
  const projectLineRegex = /^(\*)?\s*([a-zA-Z0-9_.-]+)\s*$/;
  let inProjectsBlock = false;
  for (const rawLine of lines) {
    // Strip the leading `[info]`/`[warn]` log prefix, if any.
    const line = rawLine.replace(/^\[[a-z]+\]\s?/i, "");
    if (/^In\s+\S+/.test(line.trim())) {
      inProjectsBlock = true;
      continue;
    }
    if (!inProjectsBlock) {
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed) {
      // A blank line terminates the projects listing.
      break;
    }
    const match = projectLineRegex.exec(trimmed);
    if (!match) {
      continue;
    }
    const isCurrent = Boolean(match[1]);
    const projName = match[2];
    if (!projName || projName === "info" || projName === "warn") {
      continue;
    }
    projects.push(projName);
    if (isCurrent) {
      root = projName;
    }
  }
  return { projects, root };
}

/**
 * Whether an sbt version is sbt 2 or later, the release candidates of sbt 2
 * included: `2.0.0-RC12` is below `2.0.0` in semver order.
 *
 * @param {string|null|undefined} sbtVersion Version from project/build.properties
 * @returns {boolean} True for sbt 2.x and later
 */
export function isSbt2Version(sbtVersion) {
  return Boolean(sbtVersion && valid(sbtVersion) && major(sbtVersion) >= 2);
}

/**
 * Quote a path as an sbt command argument. Inside double quotes sbt reads
 * backslash escapes, so the backslashes of a Windows path are escaped, and a
 * path with spaces stays one argument.
 *
 * @param {string} filePath Path to quote
 * @returns {string} The quoted path
 */
function sbtQuotedPath(filePath) {
  return `"${`${filePath}`.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

/**
 * Build the single command line an sbt 2 dependency tree session runs.
 *
 * sbt 2 joins separate command-line arguments into one command line, so the
 * commands are joined with `;` and passed as one argument. sbt 2 ships the
 * dependency tree tasks itself, and `dependencyTree / toFile` became
 * `dependencyTree --out`, so every tree is written to its own file, the
 * extra roots a tree may list included. The trees are not aggregated: the
 * tree of an aggregating root would otherwise be overwritten by the trees of
 * the projects it aggregates. Each tree is scoped to its project, so one
 * unresolvable subproject cannot fail the others.
 *
 * @param {{project?: string, file: string}[]} trees The project id of each
 *   tree, none for the current project, and the file it is written to
 * @returns {string} The `;`-joined command line
 */
export function sbt2DependencyTreeCommand(trees) {
  const commands = [
    "set ThisBuild / asciiGraphWidth := 800",
    "set ThisBuild / dependencyTree / aggregate := false",
  ];
  for (const { project, file } of trees || []) {
    commands.push(
      `${project ? `${project}/` : ""}dependencyTree --out ${sbtQuotedPath(file)}`,
    );
  }
  return commands.join("; ");
}

/**
 * Parse plugins.sbt files to extract sbt plugins as development dependencies.
 *
 * @param {string} projectPath Directory path of the project
 * @returns {Object[]} List of parsed dependency components
 */
export function parseSbtPlugins(projectPath) {
  const plugins = [];
  const pluginFiles = getAllFiles(projectPath, "**/plugins.sbt");

  const pluginRegex =
    /addSbtPlugin\(\s*(["'])([^"'\s]+)\1\s*(%%?)\s*(["'])([^"'\s]+)\4\s*%\s*(["'])([^"'\s]+)\6\s*\)/g;

  for (const file of pluginFiles) {
    try {
      const content = readFileSync(file, { encoding: "utf-8" });
      let match;
      pluginRegex.lastIndex = 0;
      while ((match = pluginRegex.exec(content)) !== null) {
        const group = match[2];
        const name = match[5];
        const version = match[7];
        const purl = mavenPurl(group, name, version, { type: "jar" });

        const adep = {
          group,
          name,
          version,
          scope: "optional",
          properties: [
            {
              name: "cdx:sbt:package:development",
              value: "true",
            },
          ],
          evidence: {
            identity: {
              field: "purl",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: file,
                },
              ],
            },
          },
        };
        if (purl) {
          adep.evidence.identity.concludedValue = purl;
        }
        applyPurl(adep, purl);
        plugins.push(adep);
      }
    } catch (_err) {
      // ignore
    }
  }
  return plugins;
}

/**
 * The sbt launcher jar beside the `sbt.bat` on PATH, or under `SBT_HOME`.
 * `SBT_LAUNCH_JAR` names one directly.
 *
 * @returns {string|undefined} Path of `sbt-launch.jar`
 */
export function sbtLaunchJar() {
  const named = readEnvironmentVariable("SBT_LAUNCH_JAR");
  if (named && safeExistsSync(named)) {
    return named;
  }
  const dirs =
    `${readEnvironmentVariable("PATH") || readEnvironmentVariable("Path") || ""}`
      .split(delimiter)
      .filter(Boolean);
  const sbtHome = readEnvironmentVariable("SBT_HOME");
  if (sbtHome) {
    dirs.unshift(join(sbtHome, "bin"));
  }
  for (const dir of dirs) {
    if (safeExistsSync(join(dir, "sbt.bat"))) {
      const jar = join(dir, "sbt-launch.jar");
      if (safeExistsSync(jar)) {
        return jar;
      }
    }
  }
  return undefined;
}

/**
 * Split sbt arguments written for a POSIX shell into the arguments the shell
 * would pass: whitespace separates them outside quotes, and single or double
 * quotes group words without escapes, so a Windows path keeps its
 * backslashes.
 *
 * @param {string[]} args Shell-quoted argument fragments
 * @returns {string[]} The arguments
 */
export function splitSbtShellArgs(args) {
  const out = [];
  for (const fragment of args) {
    let current = "";
    let quote;
    let started = false;
    for (const ch of `${fragment}`) {
      if (quote) {
        if (ch === quote) {
          quote = undefined;
        } else {
          current += ch;
        }
      } else if (ch === "'" || ch === '"') {
        quote = ch;
        started = true;
      } else if (/\s/.test(ch)) {
        if (started) {
          out.push(current);
          current = "";
          started = false;
        }
      } else {
        current += ch;
        started = true;
      }
    }
    if (started) {
      out.push(current);
    }
  }
  return out;
}

/**
 * The command line that starts sbt from its launcher jar. The options
 * `sbt.bat` handles itself become what it makes of them: `-no-colors` and
 * `-D` properties are JVM options, `-addPluginSbtFile` is sbt's own
 * `--addPluginSbtFile`, and `-batch` and the thin client switches have no
 * meaning there. The JVM options of `SBT_OPTS`, `JAVA_OPTS` and the build's
 * `.jvmopts` are kept.
 *
 * @param {string[]} args Arguments as given to `sbt`
 * @param {string} jar The sbt launcher jar
 * @param {string} [dir] Build directory
 * @returns {{ command: string, args: string[] }}
 */
export function sbtLauncherCommand(args, jar, dir) {
  const jvm = ["-Dfile.encoding=UTF-8", "-Xss4m", "-Dsbt.supershell=false"];
  for (const name of ["JAVA_OPTS", "SBT_OPTS"]) {
    jvm.push(
      ...`${readEnvironmentVariable(name) || ""}`.split(/\s+/).filter(Boolean),
    );
  }
  const jvmopts = dir ? join(dir, ".jvmopts") : undefined;
  if (jvmopts && safeExistsSync(jvmopts)) {
    jvm.push(
      ...readFileSync(jvmopts, "utf-8")
        .split(/\s+/)
        .filter((o) => o && !o.startsWith("#")),
    );
  }
  const commands = [];
  for (const arg of args) {
    if (arg === "-no-colors") {
      jvm.push("-Dsbt.log.noformat=true");
    } else if (arg.startsWith("-D")) {
      jvm.push(arg);
    } else if (arg.startsWith("-J")) {
      jvm.push(arg.slice(2));
    } else if (arg.startsWith("-addPluginSbtFile=")) {
      commands.push(`-${arg}`);
    } else if (!["-batch", "--server", "--client", "-client"].includes(arg)) {
      commands.push(arg);
    }
  }
  const javaHome = readEnvironmentVariable("JAVA_HOME");
  return {
    command: javaHome ? join(javaHome, "bin", "java.exe") : "java.exe",
    args: [...jvm, "-jar", jar, ...commands],
  };
}

/**
 * Run sbt. On Windows, `sbt.bat` parses its arguments as batch syntax, which
 * keeps the POSIX quoting of the commands and mangles quotes inside them, so
 * sbt starts there from its launcher jar with each command one argument.
 * Elsewhere, or without a launcher jar, sbt runs as given.
 *
 * @param {string} sbtCmd sbt executable
 * @param {string[]} args sbt arguments
 * @param {Object} options Spawn options, as for safeSpawnSync
 * @param {boolean} [shellQuoted] Whether the arguments carry POSIX shell quoting
 * @returns {Object} The spawn result
 */
export function sbtSpawnSync(sbtCmd, args, options, shellQuoted = false) {
  const jar =
    isWin && !`${sbtCmd}`.toLowerCase().endsWith(".jar")
      ? sbtLaunchJar()
      : undefined;
  if (!jar) {
    return safeSpawnSync(sbtCmd, args, options);
  }
  const launcher = sbtLauncherCommand(
    shellQuoted ? splitSbtShellArgs(args) : args,
    jar,
    options?.cwd,
  );
  const { cdxgenRawShellArgs: _raw, ...spawnOptions } = options || {};
  return safeSpawnSync(launcher.command, launcher.args, {
    ...spawnOptions,
    shell: false,
  });
}
