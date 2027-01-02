import "../core/directoryOrder.js";

import { Buffer } from "node:buffer";
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import process from "node:process";

import { build } from "@cdxgen/cdx-purl";
import { gte, lte } from "semver";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { readScanFileHead } from "../core/boundedFile.js";
import { commandOutputText, recordDegradation } from "../core/buildLedger.js";
import {
  deferFailOnError,
  isDeferredFailOnError,
} from "../core/deferredExit.js";
import {
  hasAnyProjectType,
  includeMavenTestScope,
  isFeatureEnabled,
  isPackageManagerAllowed,
  PREFER_MAVEN_DEPS_TREE,
  parseMavenArgs,
} from "../core/env.js";
import {
  getAllFiles,
  getTmpDir,
  MAX_BUFFER,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeUnlinkSync,
  safeWriteSync,
} from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { isStandaloneExecutable } from "../core/packagesRoot.js";
import { dirNameStr } from "../core/paths.js";
import {
  isSecureModeActive,
  reportProjectToolingSkipped,
} from "../core/projectTooling.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import {
  extractJarArchive,
  getMvnMetadata,
  reportUnconfirmedJars,
  searchUnansweredJars,
} from "../ecosystems/ecosystems.js";
import {
  applyGradleVerificationMetadata,
  buildGradleCommandArguments,
  buildObjectForGradleModule,
  collectGradleDependencies,
  describeImageToolchain,
  excludeGradleBuildTooling,
  executeParallelGradleProperties,
  findGradleLockfiles,
  findGradleVerificationMetadata,
  findMillDaemons,
  getGradleCommand,
  getMavenCommand,
  getMillCommand,
  getMillVersion,
  gradleArgsFromEnv,
  gradleDependencyTasks,
  gradleVerificationMainArtifact,
  hasGradleInvocationFailure,
  isProjectToolingAllowed,
  loadGradleModulesForReports,
  parseGradleDep,
  parseGradleInfoLogsForUrls,
  parseGradleLockfiles,
  parseGradleProperties,
  parseGradleResolvedDistributions,
  parseGradleVerificationMetadata,
  parseGradleVersionCatalog,
  readGradleRootProjectName,
  reconcileGradleComponents,
  recordGradleInvocationFailure,
  splitOutputByGradleProjects,
  stopMillDaemons,
} from "../ecosystems/gradleutils.js";
import {
  parseModuleBazel,
  parseModuleBazelLock,
} from "../ecosystems/parsers-bazel.js";
import {
  findUnreadMavenPoms,
  MAVEN_MODULE_TREE_STEM,
  parseBazelActionGraph,
  parseBazelSkyframe,
  parseMavenTree,
  parseMavenTreeJson,
  parseMillDependency,
  parsePom,
  parsePomWithLocalParents,
  readMavenModuleTrees,
  resolveReactorPomFiles,
} from "../ecosystems/parsers-jvm.js";
import {
  addPlugin,
  cleanupPlugin,
  determineSbtVersion,
  discoverSbtProjects,
  isSbt2Version,
  parseSbtLock,
  parseSbtProjects,
  parseSbtRootProject,
  parseSbtTree,
  sbt2DependencyTreeCommand,
  sbtSpawnSync,
} from "../ecosystems/sbtutils.js";
import { collectScalaCliComponents } from "../ecosystems/scalacliutils.js";
import { collectScalaJsNpmComponents } from "../ecosystems/scalasem.js";
import { isInVendoredDir } from "../ecosystems/vendoredCode.js";
import { readJarPythonPackages } from "../ecosystems/vendoredPython.js";
import {
  isBuildToolRateLimited,
  noteBuildToolRateLimit,
} from "../inventory/buildToolRateLimit.js";
import {
  collectComponentJars,
  collectJarNS,
  collectMavenRepositoryJars,
  collectMvnDependencies,
  convertJarNSToPackages,
  countMavenJarsRead,
  mavenFailModeArgs,
  namespaceMappingOfComponents,
  reportIncompleteMavenCopy,
} from "../inventory/deps.js";
import { mergeDependencies, trimComponents } from "../inventory/depsUtils.js";
import {
  attachIdentityTools,
  extractToolRefs,
} from "../inventory/evidenceUtils.js";
import { findProjectFiles } from "../inventory/installedPackagePath.js";
import {
  coursierCacheDir,
  findLocalMavenArtifact,
  isMavenCoordinatePath,
  locateInCoursierCache,
  projectSettingsArgs,
} from "../inventory/jvmLocalRepos.js";
import { readGradleWrapperVersion } from "../inventory/jvmToolEnv.js";
import {
  bazelMirrorArgs,
  coursierMirrorEnv,
  gradleMirrorInitScriptArgs,
  mavenMirrorSettingsArgs,
  mavenWrapperMirrorEnv,
  sbtMirrorEnv,
} from "../inventory/mavenCentralMirror.js";
import { applyPurl, mavenPurl, tryBuildPurl } from "../inventory/purl.js";
import { publishedArtifactId } from "../inventory/scalaCoords.js";
import {
  mergeScalaDuplicateComponents,
  rekeyNamespaceMapping,
} from "../inventory/scalaDedupe.js";
import {
  buildBomNSData,
  createDefaultParentComponent,
  shouldIncludeNodeModulesDir,
} from "./bomAssembly.js";

const isWin = process.platform === "win32";

/**
 * Resolved path to the Gradle modules cache directory, derived from
 * `GRADLE_CACHE_DIR`, `GRADLE_USER_HOME`, or `~/.gradle/caches/modules-2/files-2.1`.
 *
 * @type {string}
 */
export let GRADLE_CACHE_DIR =
  readEnvironmentVariable("GRADLE_CACHE_DIR") ||
  join(homedir(), ".gradle", "caches", "modules-2", "files-2.1");
if (readEnvironmentVariable("GRADLE_USER_HOME")) {
  GRADLE_CACHE_DIR = join(
    readEnvironmentVariable("GRADLE_USER_HOME"),
    "caches",
    "modules-2",
    "files-2.1",
  );
}

/**
 * Absolute path to the bundled `init.gradle` helper script under `data/helpers`.
 *
 * @type {string}
 */
// Construct path to gradle init script
export const GRADLE_INIT_SCRIPT = resolve(
  dirNameStr,
  "data",
  "helpers",
  "init.gradle",
);

let extractedGradleInitScript;

/**
 * The path of `GRADLE_INIT_SCRIPT` that Gradle can read. In a standalone
 * executable the script is embedded, where only cdxgen sees it, so a copy is
 * written to a temporary directory once, and removed when cdxgen exits.
 *
 * @returns {string} Path to hand to Gradle
 */
function gradleInitScriptPath() {
  if (!isStandaloneExecutable) {
    return GRADLE_INIT_SCRIPT;
  }
  if (!extractedGradleInitScript) {
    const directory = safeMkdtempSync(join(getTmpDir(), "gradle-init-"));
    process.once("exit", () =>
      safeRmSync(directory, { recursive: true, force: true }),
    );
    extractedGradleInitScript = join(directory, "init.gradle");
    safeWriteSync(
      extractedGradleInitScript,
      readFileSync(GRADLE_INIT_SCRIPT, "utf-8"),
    );
  }
  return extractedGradleInitScript;
}

/**
 * Resolved path to the sbt/Ivy2 cache directory, derived from `SBT_CACHE_DIR`
 * or `~/.ivy2/cache`.
 *
 * @type {string}
 */
// Construct sbt cache directory
export const SBT_CACHE_DIR =
  readEnvironmentVariable("SBT_CACHE_DIR") || join(homedir(), ".ivy2", "cache");

/**
 * Collect the jars in the caches sbt uses: the Coursier cache, which sbt 1.3
 * and later resolve into, and the Ivy cache named by SBT_CACHE_DIR, which
 * older builds used.
 *
 * @returns {Promise<Object>} Jar namespace mapping, as collectJarNS returns.
 */
async function collectSbtCacheDependencies() {
  let nsMapping = {};
  for (const cacheDir of [coursierCacheDir(), SBT_CACHE_DIR]) {
    if (cacheDir && safeExistsSync(cacheDir)) {
      nsMapping = { ...nsMapping, ...(await collectJarNS(cacheDir)) };
    }
  }
  return nsMapping;
}

/**
 * The jar of a resolved sbt dependency in the user's own caches: the Coursier
 * cache sbt 1.3 and later resolve into, the other local Maven caches, and the
 * Ivy cache older builds used.
 *
 * @param {Object} pkg Package with group, name and version.
 * @returns {string|undefined} Path of the jar.
 */
function localSbtDependencyJar(pkg) {
  // Scala components are named without their binary suffix; the jar has it.
  const name = publishedArtifactId(pkg);
  // The Ivy cache path below is joined from the same coordinates.
  if (!isMavenCoordinatePath(pkg.group, name, pkg.version)) {
    return undefined;
  }
  const coursierDir = locateInCoursierCache(pkg.group, name, pkg.version)?.dir;
  const coursierJar =
    coursierDir && join(coursierDir, `${name}-${pkg.version}.jar`);
  if (coursierJar && safeExistsSync(coursierJar)) {
    return coursierJar;
  }
  const jarPath = findLocalMavenArtifact(pkg.group, name, pkg.version)?.jarPath;
  if (jarPath) {
    return jarPath;
  }
  for (const typeDir of ["jars", "bundles"]) {
    const ivyJar = join(
      SBT_CACHE_DIR,
      pkg.group,
      name,
      typeDir,
      `${name}-${pkg.version}.jar`,
    );
    if (safeExistsSync(ivyJar)) {
      return ivyJar;
    }
  }
  return undefined;
}

/**
 * Collect the namespaces of the jars of resolved sbt dependencies. sbt has
 * just downloaded them into the user's caches, so each is read from there;
 * the rest of the cache is never walked.
 *
 * @param {Object[]} pkgList Packages from the sbt dependency trees.
 * @param {Object} [known] Jar namespace mapping already collected. Packages
 *   it covers are skipped.
 * @returns {Promise<Object>} Jar namespace mapping keyed by package purl.
 */
export async function collectSbtDependencyJars(pkgList, known = {}) {
  return collectComponentJars(pkgList, known, localSbtDependencyJar);
}

/**
 * Keep apart two independent Maven projects that declare the same
 * coordinates, such as sample projects in `one/` and `two/` that both call
 * themselves `com.example:demo:0.0.1-SNAPSHOT`. When `component` has the
 * bom-ref of the parent or of a module already collected but comes from a
 * different pom.xml, it gets the directory of its pom, relative to the scan
 * root, as the purl subpath, and the dependency entries that name it follow.
 *
 * @param {Object} component Root component of a Maven tree, updated in place
 * @param {Object} parentComponent Parent component and the modules under it
 * @param {string} rootPath Directory being scanned
 * @param {Object[]} dependenciesList Dependency entries of the tree, updated in place
 * @returns {boolean} True when the component got a distinct identity
 */
export function separateDuplicateMavenProject(
  component,
  parentComponent,
  rootPath,
  dependenciesList = [],
) {
  const ref = component?.["bom-ref"];
  if (!ref || !component.purl) {
    return false;
  }
  const holder = [parentComponent, ...(parentComponent?.components || [])].find(
    (candidate) => candidate?.["bom-ref"] === ref,
  );
  const srcFile = (c) =>
    c?.properties?.find((p) => p.name === "internal:SrcFile")?.value;
  const ownPom = srcFile(component);
  const holderPom = srcFile(holder);
  if (!ownPom || !holderPom || resolve(ownPom) === resolve(holderPom)) {
    return false;
  }
  const subpath = relative(resolve(rootPath), dirname(resolve(ownPom)))
    .split(sep)
    .filter((segment) => segment && segment !== "..")
    .join("/");
  const purl =
    subpath &&
    tryBuildPurl({
      type: "maven",
      namespace: component.group || null,
      name: component.name,
      version: component.version || null,
      qualifiers: component.qualifiers || { type: "jar" },
      subpath,
    });
  if (!purl) {
    return false;
  }
  applyPurl(component, purl);
  const newRef = component["bom-ref"];
  for (const entry of dependenciesList) {
    if (entry.ref === ref) {
      entry.ref = newRef;
    }
  }
  return true;
}

/**
 * The purls and bom-refs of a parent component and the module components
 * nested under it.
 *
 * @param {Object} parentComponent Parent component.
 * @returns {Set<string>} Purls and bom-refs.
 */
export function ownComponentRefs(parentComponent) {
  const refs = new Set();
  // The Gradle path nests modules that can point back at the parent, so the
  // walk remembers what it has seen.
  const seen = new Set();
  const stack = parentComponent ? [parentComponent] : [];
  while (stack.length) {
    const component = stack.pop();
    if (!component || typeof component !== "object" || seen.has(component)) {
      continue;
    }
    seen.add(component);
    for (const ref of [component.purl, component["bom-ref"]]) {
      if (ref) {
        refs.add(ref);
      }
    }
    if (Array.isArray(component.components)) {
      for (const subComponent of component.components) {
        stack.push(subComponent);
      }
    }
  }
  return refs;
}

/**
 * Function to create bom string for Java jars
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 *
 * @returns {Object} BOM with namespace mapping
 */
export async function createJarBom(path, options) {
  let pkgList = [];
  let jarFiles;
  let nsMapping = {};
  const searchOptions = {
    ...options,
    exclude: [...(options.exclude || [])],
  };
  if (typeof searchOptions.includeNodeModulesDir === "undefined") {
    searchOptions.includeNodeModulesDir = shouldIncludeNodeModulesDir(options, [
      "jar",
      "war",
      "ear",
    ]);
  }
  // Exclude certain directories during oci sbom generation
  if (hasAnyProjectType(["oci"], options, false)) {
    searchOptions.exclude.push("**/android-sdk*/**");
    searchOptions.exclude.push("**/.sdkman/**");
  }
  const parentComponent = createDefaultParentComponent(path, "maven", options);
  if (options.useGradleCache) {
    nsMapping = await collectGradleDependencies(
      getGradleCommand(path, null, options),
      path,
      false,
      true,
    );
  } else if (options.useMavenCache) {
    nsMapping = await collectMvnDependencies(
      getMavenCommand(path, null, options),
      null,
      false,
      true,
    );
  } else if (options.useSbtCache) {
    nsMapping = await collectSbtCacheDependencies();
  }
  if (path.endsWith(".jar")) {
    jarFiles = [resolve(path)];
  } else {
    jarFiles = getAllFiles(
      path,
      `${options.multiProject ? "**/" : ""}*.[jw]ar`,
      searchOptions,
    );
  }
  // Jenkins plugins, enterprise applications, and the bundles of Apache NiFi and
  // Apache Karaf. Other programs use some of these extensions for other files.
  jarFiles = jarFiles.concat(
    getAllFiles(
      path,
      `${options.multiProject ? "**/" : ""}*.{ear,hpi,jpi,kar,nar}`,
      searchOptions,
    ).filter((file) => readScanFileHead(file, 2, path) === "PK"),
  );
  const innerPaths = (options.scanPaths || []).filter(
    (scanPath) =>
      relative(path, scanPath) && isPathInsideProject(scanPath, path),
  );
  jarFiles = jarFiles.filter(
    (jar) => !innerPaths.some((scanPath) => isPathInsideProject(jar, scanPath)),
  );
  let dependencies = [];
  const packagesByJar = new Map();
  const readJar = async (jar) => {
    const tempDir = safeMkdtempSync(join(getTmpDir(), "jar-deps-"));
    if (DEBUG_MODE) {
      console.log(`Parsing ${jar}`);
    }
    // A jar with an embedded SBOM (Quarkus) also carries its dependency
    // graph, which is merged the way a Maven plugin BOM's is.
    const embeddedSboms = [];
    try {
      const dlist = await extractJarArchive(
        jar,
        tempDir,
        {},
        embeddedSboms,
        path.endsWith(".jar") ? undefined : path,
      );
      packagesByJar.set(jar, dlist ?? []);
      for (const embedded of embeddedSboms) {
        dependencies = mergeDependencies(
          dependencies,
          embedded.dependencies,
          parentComponent,
        );
      }
    } finally {
      // Clean up, even when reading the archive throws
      if (tempDir?.startsWith(getTmpDir())) {
        safeRmSync(tempDir, { recursive: true, force: true });
      }
    }
  };
  for (const jar of jarFiles) {
    await readJar(jar);
  }
  const answered = await searchUnansweredJars();
  for (const jar of jarFiles.filter((each) => answered.has(each))) {
    await readJar(jar);
  }
  pkgList = pkgList.concat([...packagesByJar.values()].flat());
  if (!options.createMultiXBom) {
    reportUnconfirmedJars();
  }
  // Metadata is resolved once for the whole scan. Inside the loop every jar
  // re-resolved the packages of all the jars before it, and lookups that had
  // failed were sent again each time.
  if (pkgList.length) {
    pkgList = await getMvnMetadata(pkgList);
  }
  pkgList = pkgList.concat(await convertJarNSToPackages(nsMapping));
  for (const jar of jarFiles) {
    pkgList.push(
      ...(await readJarPythonPackages(
        jar,
        path.endsWith(".jar") ? dirname(jar) : path,
      )),
    );
  }
  return buildBomNSData(options, pkgList, "maven", {
    src: path,
    parentComponent,
    dependencies,
  });
}

/**
 * Whether a project keeps source directories of its own. Used to keep the
 * root project of an sbt build: a root with sources is usually the
 * application itself and merely aggregates the modules for convenience,
 * while a root without sources is a pure aggregator whose own resolution
 * adds nothing.
 *
 * @param {string} basePath Directory of the sbt build
 * @returns {boolean} True when the build root has main sources
 */
function sbtRootHasOwnSources(basePath) {
  for (const language of ["scala", "java", "kotlin"]) {
    if (safeExistsSync(join(basePath, "src", "main", language))) {
      return true;
    }
  }
  // A Play application keeps its sources in app/ instead of src/main
  const appDir = join(basePath, "app");
  if (safeExistsSync(appDir)) {
    try {
      const entries = readdirSync(appDir, { withFileTypes: true });
      return entries.some(
        (entry) => entry.isDirectory() || entry.name.endsWith(".scala"),
      );
    } catch (_err) {
      return false;
    }
  }
  return false;
}

/**
 * Discover the real sbt project ids for a build by invoking sbt's own
 * `projects` command. This is more reliable than scraping the build files with
 * a regex, since it uses sbt's project resolution and avoids false positives
 * (commented-out code, examples, values that merely resemble project defs) that
 * can lead to hangs when those bogus scopes are later passed to `dependencyTree`.
 *
 * The root project is kept when it has sources of its own, since it is then
 * the application rather than a pure aggregator.
 *
 * Falls back to the regex-based {@link discoverSbtProjects} heuristic when the
 * sbt invocation fails or yields nothing useful. When sbt cannot be started at
 * all, no ids are returned: each one would only be retried against the same
 * missing tool.
 *
 * @param {string} basePath Directory of the sbt build
 * @param {string} sbtCmd sbt executable
 * @param {Object} env Environment for the spawned process
 * @param {string[]} [launcherArgs] Launcher options placed before the sbt arguments
 * @returns {string[]} List of sbt project ids
 */
export function discoverSbtProjectsFromCmd(
  basePath,
  sbtCmd,
  env,
  launcherArgs = [],
) {
  try {
    const result = sbtSpawnSync(
      sbtCmd,
      [...launcherArgs, "-batch", "-no-colors", '"projects"'],
      {
        cwd: basePath,
        shell: true,
        // The quotes around the sbt command are for the shell to strip.
        cdxgenRawShellArgs: true,
        env,
        encoding: "utf-8",
      },
      true,
    );
    if (result.status === 0 && !result.error) {
      const { projects, root } = parseSbtProjects(result.stdout || "");
      // Exclude the aggregating root project unless it has sources of its
      // own: its dependencyTree is then the application's own dependencies
      // and not a subset of the aggregated subprojects.
      const subprojects = sbtRootHasOwnSources(basePath)
        ? projects
        : projects.filter((p) => p !== root);
      if (subprojects.length > 0) {
        if (DEBUG_MODE) {
          console.log(
            `Discovered sbt projects via sbt: ${subprojects.join(", ")}`,
          );
        }
        return subprojects;
      }
      // Single-project builds (root only): resolve at the root scope.
      if (projects.length > 0) {
        return [];
      }
    } else if (result.error || [127, 9009].includes(result.status)) {
      // sbt could not be started at all. Ids from the build-file heuristic
      // would only be handed, one by one, to the same missing tool.
      recordDegradation("jvm.sbt.project-discovery", {
        ecosystem: "java",
        tool: "sbt",
        kind: "command.failed",
        impact: "components",
        command: `${basename(sbtCmd)} -batch -no-colors "projects"`,
        detail: "The sbt projects command could not be executed.",
      });
      if (DEBUG_MODE) {
        console.log(
          "Unable to run sbt projects command.",
          result.error || `exit code ${result.status}`,
        );
      }
      return [];
    } else if (DEBUG_MODE) {
      console.log(
        "sbt projects command did not succeed. Falling back to heuristic project discovery.",
      );
    }
    // Reached only when the sbt projects command did not yield usable
    // subprojects; both success paths above returned early.
    recordDegradation("jvm.sbt.project-discovery", {
      ecosystem: "java",
      tool: "sbt",
      impact: "components",
      command: `${basename(sbtCmd)} -batch -no-colors "projects"`,
      detail:
        "The sbt projects command did not yield usable project ids, so project discovery falls back to the build-file heuristic.",
    });
  } catch (err) {
    recordDegradation("jvm.sbt.project-discovery", {
      ecosystem: "java",
      tool: "sbt",
      kind: "command.failed",
      impact: "components",
      command: `${basename(sbtCmd)} -batch -no-colors "projects"`,
      detail: "The sbt projects command could not be executed.",
    });
    if (DEBUG_MODE) {
      console.log("Unable to run sbt projects command.", err);
    }
  }
  // Fallback to the regex-based heuristic.
  return discoverSbtProjects(basePath);
}

/**
 * Read one pom.xml without running Maven: the module it declares and its
 * direct dependencies. Versions resolve from the pom's properties and
 * dependencyManagement and from parent poms inside the scanned directory.
 * Versions that an imported BOM or a parent outside the directory manages
 * stay empty, and transitive dependencies are unknown.
 *
 * No dependency edges are produced. The build-fidelity rules (BF-JVM-001,
 * BF-GEN-001) recognise a pom read without Maven by its missing graph, and a
 * graph of direct edges alone would pass for a resolved one.
 *
 * @param {string} pomFile pom.xml to read
 * @param {string} rootPath Scanned directory
 * @param {Map} [cache] Parent pom results shared by the poms of one scan
 * @returns {{moduleComponent: Object|undefined, pkgList: Object[]}}
 */
export function readMavenModuleStatically(pomFile, rootPath, cache) {
  let pomMap;
  try {
    pomMap = parsePomWithLocalParents(pomFile, rootPath, cache);
  } catch (_err) {
    return { moduleComponent: undefined, pkgList: [] };
  }
  const pkgList = [];
  for (const dep of pomMap?.dependencies || []) {
    const purl = mavenPurl(
      dep.group || undefined,
      dep.name,
      dep.version || undefined,
      dep.qualifiers,
    );
    pkgList.push(
      purl ? { ...dep, purl, "bom-ref": decodeURIComponent(purl) } : dep,
    );
  }
  const { artifactId, groupId, packaging, version } = pomMap?.properties || {};
  const modulePurl = artifactId
    ? mavenPurl(groupId || undefined, artifactId, version || undefined, {
        type: packaging || "jar",
      })
    : undefined;
  if (!modulePurl) {
    return { moduleComponent: undefined, pkgList };
  }
  const moduleComponent = {
    group: groupId || "",
    name: artifactId,
    version: version || "",
    qualifiers: { type: packaging || "jar" },
    type: "application",
    purl: modulePurl,
    "bom-ref": decodeURIComponent(modulePurl),
    properties: [{ name: "internal:SrcFile", value: pomFile }],
  };
  return { moduleComponent, pkgList };
}

/**
 * Add the libraries of a Gradle version catalog to the components found so
 * far. A catalog names a library without its packaging, so its purl differs
 * from the one a Maven build in the same tree gives the same version. Such a
 * library stays one component, which keeps its purl and scope and gains the
 * catalog as evidence.
 *
 * @param {Object[]} pkgList Components found so far
 * @param {Object[]} catalogPkgs Components of a version catalog
 * @returns {Object[]} The components of both
 */
function addGradleCatalogComponents(pkgList, catalogPkgs) {
  const coordinates = (pkg) =>
    JSON.stringify([pkg.group || "", pkg.name, pkg.version]);
  const known = new Map();
  for (const pkg of pkgList) {
    if (!pkg.qualifiers?.classifier && !known.has(coordinates(pkg))) {
      known.set(coordinates(pkg), pkg);
    }
  }
  const added = [];
  for (const pkg of catalogPkgs) {
    const existing = known.get(coordinates(pkg));
    if (existing) {
      trimComponents([
        existing,
        {
          ...pkg,
          purl: existing.purl,
          "bom-ref": existing["bom-ref"],
          scope: existing.scope,
        },
      ]);
    } else {
      added.push(pkg);
    }
  }
  return pkgList.concat(added);
}

/**
 * Function to create bom string for Java projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createJavaBom(path, options) {
  let jarNSMapping = {};
  let pkgList = [];
  let dependencies = [];
  // The committed gradle/verification-metadata.xml of this build, if any,
  // and the metadata parsed from it exactly once. These live at function
  // scope because the fallback runs inside the Gradle block below while the
  // enrichment runs after getMvnMetadata, outside the try that guards the
  // per-tool sections, so a deferred failure keeps the enrichment too.
  let gradleVerificationFile;
  let gradleVerificationRootDir;
  let gradleVerificationData;
  let gradleVerificationParsed = false;
  const gradleVerification = () => {
    if (!gradleVerificationParsed) {
      gradleVerificationParsed = true;
      if (gradleVerificationFile) {
        gradleVerificationData = parseGradleVerificationMetadata(
          gradleVerificationFile,
          { rootDir: gradleVerificationRootDir },
        );
        if (gradleVerificationData) {
          const { configuration } = gradleVerificationData;
          thoughtLog(
            `${gradleVerificationFile} records ${configuration.trustedKeyCount} trusted key(s), ${configuration.trustedArtifactRuleCount} trust rule(s), ${configuration.ignoredKeyCount} ignored key(s) and ${configuration.keyServerCount} key server(s).`,
          );
        }
      }
    }
    return gradleVerificationData;
  };
  // cyclone-dx-maven plugin creates a component for the app under metadata
  // This is subsequently referred to in the dependencies list
  let parentComponent = {};
  // Support for tracking all the tools that created the BOM
  // For java, this would correctly include the cyclonedx maven plugin.
  let tools;
  let possible_misses = false;
  let parallelPropTaskOut = "";
  // Mill daemons already running belong to the user and outlive the scan
  const millDaemonsBefore = findMillDaemons(path);
  try {
    // war/ear mode
    if (path.endsWith(".war") || path.endsWith(".jar")) {
      // Check if the file exists
      if (safeExistsSync(path)) {
        if (DEBUG_MODE) {
          console.log(`Retrieving packages from ${path}`);
        }
        const tempDir = safeMkdtempSync(join(getTmpDir(), "war-deps-"));
        // The nested jars are read from the extraction directory and their
        // namespaces attached to each component there; the directory is
        // removed afterwards, so no jar paths are kept for evinse.
        // An SBOM embedded under META-INF/sbom also contributes its
        // dependency graph, which the BOM links like a Maven plugin BOM's.
        const embeddedSboms = [];
        try {
          pkgList = await extractJarArchive(path, tempDir, {}, embeddedSboms);
          if (pkgList.length) {
            pkgList = await getMvnMetadata(pkgList);
          }
          for (const embedded of embeddedSboms) {
            dependencies = mergeDependencies(
              dependencies,
              embedded.dependencies,
              parentComponent,
            );
          }
        } finally {
          // Clean up, even when reading the archive throws
          if (tempDir?.startsWith(getTmpDir())) {
            console.log(`Cleaning up ${tempDir}`);
            safeRmSync(tempDir, { recursive: true, force: true });
          }
        }
      } else {
        console.log(`${path} doesn't exist`);
      }
      return buildBomNSData(options, pkgList, "maven", {
        src: dirname(path),
        filename: path,
        nsMapping: jarNSMapping,
        dependencies,
        parentComponent,
      });
    }
    // -t quarkus is supported
    let isQuarkus = options?.projectType?.includes("quarkus");
    let useMavenDepsTree = isQuarkus ? false : PREFER_MAVEN_DEPS_TREE;
    // Is this a multi-module project
    let rootModules;
    // maven - pom.xml
    const pomFiles = findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}pom.xml`,
      options,
    );
    // gradle
    const gradleFiles = findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}build.gradle*`,
      options,
    );
    // mill
    const millFiles = findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}build.{mill,sc}`,
      options,
    );
    let bomJsonFiles = [];
    // True while a run of the Maven BOM plugin may have written files that
    // bomJsonFiles does not list yet
    let bomJsonFilesStale = false;
    const findMavenPluginBoms = () => {
      const foundFiles = getAllFiles(
        path,
        "**/target/*{cdx,bom,cyclonedx}*.json",
        options,
      );
      // Check if the bom json files got created in a directory other than target
      const candidates = foundFiles.length
        ? foundFiles
        : getAllFiles(path, "target/**/*{cdx,bom,cyclonedx}*.json", options);
      // In Quarkus mode a project that also uses the quarkus-cyclonedx
      // extension has a distribution SBOM (`quarkus-run-cyclonedx.json`) next
      // to the dependency SBOMs the quarkus:dependency-sbom goal writes. A
      // distribution SBOM describes the built distribution, not the resolved
      // dependencies: build-time components (scope: excluded) and generic
      // file components, which a dependency scan must not mix in. Only the
      // goal's own files are kept, named
      // <artifactId>-<version>[-<mode>]-dependency-cyclonedx.json.
      if (isQuarkus) {
        return candidates.filter((f) =>
          /-dependency-cyclonedx\.json$/i.test(basename(f)),
        );
      }
      return candidates;
    };
    if (
      pomFiles?.length &&
      isPackageManagerAllowed(
        "maven",
        ["bazel", "sbt", "gradle", "mill"],
        options,
      )
    ) {
      if (gradleFiles.length) {
        thoughtLog(
          `Is this a Gradle project? I recommend invoking cdxgen with the "-t gradle" option if you're encountering build errors.`,
        );
      }
      if (!isQuarkus) {
        // Quarkus projects require special treatment. To detect quarkus, we parse the first 3 maven file to look for a hit
        for (const pf of pomFiles.slice(0, 3)) {
          const pomMap = parsePom(pf);
          if (!rootModules && pomMap?.modules?.length) {
            rootModules = pomMap.modules;
          }
          // In quarkus mode, we cannot use the maven deps tree
          if (pomMap.isQuarkus) {
            isQuarkus = true;
            useMavenDepsTree = false;
            break;
          }
        }
      }
      let result;
      let mvnArgs;
      // FIXME: How do we motivate everyone to upgrade to 1.7?
      const toolsSpecVersion = 1.6;
      if (isQuarkus) {
        thoughtLog(
          "This appears to be a Quarkus project. Let's use the right Maven plugin.",
        );
        // disable analytics. See: https://quarkus.io/usage/
        mvnArgs = [
          "-fn",
          "quarkus:dependency-sbom",
          "-Dquarkus.analytics.disabled=true",
        ];
        if (options.specVersion >= 1.6) {
          mvnArgs = mvnArgs.concat(
            `-Dquarkus.dependency.sbom.schema-version=${toolsSpecVersion}`,
          );
        }
      } else {
        // FIXME: The last maven plugin release was on November 28th, 2024.
        // Should we fork this repo and maintain it ourselves?
        const cdxMavenPlugin =
          readEnvironmentVariable("CDX_MAVEN_PLUGIN") ||
          "org.cyclonedx:cyclonedx-maven-plugin:2.9.1";
        const cdxMavenGoal =
          readEnvironmentVariable("CDX_MAVEN_GOAL") || "makeAggregateBom";
        mvnArgs = [
          "-fn",
          `${cdxMavenPlugin}:${cdxMavenGoal}`,
          "-DoutputName=bom",
        ];
        if (includeMavenTestScope) {
          mvnArgs.push("-DincludeTestScope=true");
        }
        // By using quiet mode we can reduce the maxBuffer used and avoid crashes
        if (!DEBUG_MODE) {
          mvnArgs.push("-q");
        }
        // Support for passing additional settings and profile to maven
        if (readEnvironmentVariable("MVN_ARGS")) {
          const addArgs = parseMavenArgs(readEnvironmentVariable("MVN_ARGS"));
          mvnArgs = mvnArgs.concat(addArgs);
        }
        // specVersion 1.4 doesn't support externalReferences.type=distribution-intake
        // so we need to run the plugin with the correct version
        if (options.specVersion >= 1.6) {
          mvnArgs = mvnArgs.concat(`-DschemaVersion=${toolsSpecVersion}`);
        } else if (options.specVersion > 1.4) {
          mvnArgs = mvnArgs.concat(`-DschemaVersion=${options.specVersion}`);
        }
      }
      const firstPom = pomFiles.length ? pomFiles[0] : undefined;
      let mavenCmd = getMavenCommand(path, path, options);
      // Executing Maven evaluates the pom's build section, loads `.mvn/`
      // configuration such as jvm.config or extensions.xml, and resolves
      // build extensions, so it belongs to the dependency-tooling surface
      // disabled by --no-install-deps and the pre-build lifecycle. The scan
      // then keeps only the direct dependencies each pom declares.
      const mavenToolingAllowed = isProjectToolingAllowed(options);
      if (!mavenToolingAllowed) {
        reportProjectToolingSkipped(
          options,
          "jvm.maven.tooling-disabled",
          "Skipping Maven since dependency installation is disabled. Only the direct dependencies declared in pom.xml files will be used.",
          {
            ecosystem: "java",
            tool: "maven",
            impact: "transitive-deps",
            detail:
              "Dependency installation is disabled, so Maven was not run and only the direct dependencies parsed from pom.xml are available.",
          },
        );
      }
      // Poms read without Maven: what their local parents define is shared
      // across the scan, and each pom adds its module and direct dependencies.
      const staticPomCache = new Map();
      const addStaticMavenModule = (pomFile) => {
        const staticModule = readMavenModuleStatically(
          pomFile,
          path,
          staticPomCache,
        );
        if (staticModule.pkgList.length) {
          pkgList = pkgList.concat(staticModule.pkgList);
        }
        const moduleComponent = staticModule.moduleComponent;
        if (!moduleComponent) {
          return;
        }
        if (!Object.keys(parentComponent).length) {
          parentComponent = moduleComponent;
          parentComponent.components = [];
        } else if (
          parentComponent["bom-ref"] !== moduleComponent["bom-ref"] &&
          !parentComponent.components?.some(
            (c) => c["bom-ref"] === moduleComponent["bom-ref"],
          )
        ) {
          parentComponent.components = parentComponent.components || [];
          parentComponent.components.push(moduleComponent);
        }
      };
      // Pom files whose own tree a recursive run of their aggregator already
      // returned. Each is skipped when its turn comes, so a reactor is run
      // once from its aggregator instead of once per member.
      const coveredPomFiles = new Set();
      // Projects where Maven did not copy the dependencies of every module.
      const incompleteCopies = [];
      for (const f of pomFiles) {
        const basePath = dirname(f);
        if (coveredPomFiles.has(f)) {
          if (DEBUG_MODE) {
            console.log(
              `Skipped ${basePath}: the recursive dependency:tree run of its aggregator already resolved it.`,
            );
          }
          continue;
        }
        // Without Maven every pom is read on its own, Quarkus modules too:
        // the plugin run that would have covered them does not happen.
        if (!mavenToolingAllowed) {
          addStaticMavenModule(f);
          continue;
        }
        if (
          isQuarkus &&
          !options.deep &&
          rootModules?.includes(basename(basePath))
        ) {
          if (DEBUG_MODE) {
            console.log("Skipped sub-module", basePath);
          }
          continue;
        }
        if (isBuildToolRateLimited("maven")) {
          // Every further Maven run in this scan would pay the same back-off
          // for the same empty answer, so Maven is not asked again. The
          // direct dependencies the pom declares are kept, as for a pom whose
          // run failed.
          if (DEBUG_MODE) {
            console.log(
              `Parsing ${f} without Maven: the repository rate limited Maven in this scan.`,
            );
          }
          addStaticMavenModule(f);
          continue;
        }
        if (mavenCmd?.endsWith("mvn")) {
          mavenCmd = getMavenCommand(basePath, path, options);
        }
        // A settings.xml beside the pom is passed as global settings, so the
        // user's own settings.xml, with its mirrors and credentials, still
        // applies on top of it.
        const projectSettings = projectSettingsArgs(basePath, {
          secureMode: isSecureModeActive(),
        });
        // When the mirror switch is on, Maven resolves Central from the
        // mirror through a generated global settings file; a project
        // settings.xml is merged into that copy so its repositories and its
        // own mirror survive. A settings file the user named keeps winning.
        const mirrorSettingsArgs = mavenMirrorSettingsArgs(
          projectSettings.settingsFile,
        );
        const mvnSettingsArgs = mirrorSettingsArgs.length
          ? mirrorSettingsArgs
          : projectSettings.args;
        const mvnSpawnEnv = { ...process.env, ...mavenWrapperMirrorEnv() };
        if (projectSettings.args.length) {
          console.log(
            `Passing ${projectSettings.settingsFile} to Maven as global settings (-gs), so your own settings.xml still applies. Name a settings file in MVN_ARGS to change this.`,
          );
        } else if (projectSettings.skipped === "secure-mode") {
          console.log(
            `Ignoring ${projectSettings.settingsFile} in secure mode. If you trust it, pass it with MVN_ARGS='--global-settings ${projectSettings.settingsFile}'.`,
          );
        }
        // Should we attempt to resolve class names
        if (options.resolveClass || options.deep) {
          const copyOutcome = {};
          const tmpjarNSMapping = await collectMvnDependencies(
            mavenCmd,
            basePath,
            true,
            false,
            copyOutcome,
          );
          if (copyOutcome.incomplete) {
            incompleteCopies.push(basePath);
          }
          if (tmpjarNSMapping && Object.keys(tmpjarNSMapping).length) {
            jarNSMapping = { ...jarNSMapping, ...tmpjarNSMapping };
          }
        }
        // Use the cyclonedx maven plugin if there is no preference for maven deps tree
        if (!useMavenDepsTree && !isBuildToolRateLimited("maven")) {
          thoughtLog("The user wants me to use the cyclonedx-maven plugin.");
          console.log("Executing '%s' in", mavenCmd, basePath);
          result = safeSpawnSync(mavenCmd, mvnArgs.concat(mirrorSettingsArgs), {
            cwd: basePath,
            shell: isWin,
            env: mvnSpawnEnv,
          });
          noteBuildToolRateLimit("maven", commandOutputText(result), {
            command: `${basename(mavenCmd)} ${mvnArgs.join(" ")}`,
            exitCode:
              typeof result.status === "number" ? result.status : undefined,
          });
          // Check if the cyclonedx plugin created the required bom.json file
          // Sometimes the plugin fails silently for complex maven projects
          // The search walks the whole project, so repeating it for every
          // pom costs time quadratic in their number. Inside the loop only
          // the existence of a BOM file matters, and only after a run that
          // succeeded: a failed run takes the fallback below either way. The
          // complete list is collected once after the loop.
          bomJsonFilesStale = true;
          if (!bomJsonFiles.length && result.status === 0 && !result.error) {
            bomJsonFiles = findMavenPluginBoms();
            bomJsonFilesStale = false;
          }
        }
        // Also check if the user has a preference for maven deps tree command
        if (
          useMavenDepsTree ||
          !bomJsonFiles.length ||
          result?.status !== 0 ||
          result?.error
        ) {
          const tempRoot = getTmpDir();
          const tempDir = safeMkdtempSync(join(tempRoot, "cdxgen-mvn-"));
          // The recursive run writes one tree per reactor module into these
          // directories, so the aggregator's run returns every module.
          const treeJsonDir = join(tempDir, "tree-json");
          const treeTextDir = join(tempDir, "tree-text");
          safeMkdirSync(treeJsonDir);
          safeMkdirSync(treeTextDir);
          const tempMvnTree = join(
            treeJsonDir,
            `${MAVEN_MODULE_TREE_STEM}.json`,
          );
          const tempMvnTreeText = join(
            treeTextDir,
            `${MAVEN_MODULE_TREE_STEM}.txt`,
          );
          const tempMvnParentTree = join(
            tempDir,
            "cdxgen-mvn-parent-tree.json",
          );
          const tempMvnParentTreeText = join(
            tempDir,
            "cdxgen-mvn-parent-tree.txt",
          );
          try {
            const addArgs = parseMavenArgs(readEnvironmentVariable("MVN_ARGS"));
            // The modules that do not depend on a failed one still write
            // their trees, and Maven exits with an error.
            const failModeArgs = mavenFailModeArgs(basePath, "-fae");
            let mvnTreeArgs = [
              ...failModeArgs,
              "dependency:tree",
              `-DoutputFile=${tempMvnTree}`,
              "-DoutputType=json",
            ].concat(addArgs, mvnSettingsArgs);
            // For the first pom alone, we need to execute first in non-recursive mode to capture
            // the parent component. Then, we execute all of them in recursive mode
            // A rate limit the --deep copy-dependencies run met ends it too.
            if (f === firstPom && !isBuildToolRateLimited("maven")) {
              thoughtLog(
                "What is the parent component here? Let's use maven command to find out.",
              );
              let findParentComponentArgs = [
                "dependency:tree",
                "-N",
                `-DoutputFile=${tempMvnParentTree}`,
                "-DoutputType=json",
              ];
              findParentComponentArgs = findParentComponentArgs.concat(
                addArgs,
                mvnSettingsArgs,
              );
              result = safeSpawnSync(mavenCmd, findParentComponentArgs, {
                cwd: basePath,
                shell: isWin,
                env: mvnSpawnEnv,
              });
              noteBuildToolRateLimit("maven", commandOutputText(result), {
                command: `${basename(mavenCmd)} ${findParentComponentArgs.join(" ")}`,
                exitCode:
                  typeof result.status === "number" ? result.status : undefined,
              });
              // If json is empty or unparseable, fallback to text parsing
              let emptyJson = !safeExistsSync(tempMvnParentTree);
              if (safeExistsSync(tempMvnParentTree)) {
                const mvnTreeString = readFileSync(tempMvnParentTree, {
                  encoding: "utf-8",
                });
                const parsedList = parseMavenTreeJson(mvnTreeString, f);
                if (!parsedList?.pkgList?.length) {
                  emptyJson = true;
                  // Remove the invalid json file so text output is preferred below.
                  if (safeExistsSync(tempMvnParentTree)) {
                    safeUnlinkSync(tempMvnParentTree);
                  }
                }
              }
              if (
                !isBuildToolRateLimited("maven") &&
                (result.status !== 0 || result.error || emptyJson)
              ) {
                findParentComponentArgs = [
                  "dependency:tree",
                  "-N",
                  `-DoutputFile=${tempMvnParentTreeText}`,
                ].concat(addArgs, mvnSettingsArgs);
                result = safeSpawnSync(mavenCmd, findParentComponentArgs, {
                  cwd: basePath,
                  shell: isWin,
                  env: mvnSpawnEnv,
                });
              }
              if (result.status === 0) {
                const parentTreeFile = safeExistsSync(tempMvnParentTreeText)
                  ? tempMvnParentTreeText
                  : tempMvnParentTree;
                if (safeExistsSync(parentTreeFile)) {
                  const mvnTreeString = readFileSync(parentTreeFile, {
                    encoding: "utf-8",
                  });
                  const parsedList = parentTreeFile.endsWith(".json")
                    ? parseMavenTreeJson(mvnTreeString, f)
                    : parseMavenTree(mvnTreeString, f);
                  const dlist = parsedList.pkgList || [];
                  if (dlist.length) {
                    const tmpParentComponent = dlist.splice(0, 1)[0];
                    tmpParentComponent.type = "application";
                    parentComponent = tmpParentComponent;
                    parentComponent.components = [];
                    if (parentComponent.name) {
                      thoughtLog(
                        `Parent component is called ${parentComponent.name}!`,
                      );
                    }
                  }
                }
              }
            }
            thoughtLog(
              `**MAVEN**: Let's use Maven to collect packages from ${basePath}.`,
            );
            if (DEBUG_MODE) {
              console.log(
                `Executing '${basename(mavenCmd)} dependency:tree ...' in ${basePath}`,
              );
            }
            if (isBuildToolRateLimited("maven")) {
              // The parent or plugin run already met the rate limit, so the
              // tree run is skipped rather than repeated for the same answer.
              result = { status: 1 };
            } else {
              result = safeSpawnSync(mavenCmd, mvnTreeArgs, {
                cwd: basePath,
                shell: isWin,
                env: mvnSpawnEnv,
              });
              noteBuildToolRateLimit("maven", commandOutputText(result), {
                command: `${basename(mavenCmd)} ${mvnTreeArgs.join(" ")}`,
                exitCode:
                  typeof result.status === "number" ? result.status : undefined,
              });
              const emptyJson = !readMavenModuleTrees(
                treeJsonDir,
                f,
              ).trees.some(
                (tree) =>
                  parseMavenTreeJson(tree.text, tree.pomFile)?.pkgList?.length,
              );
              if (emptyJson) {
                // Remove the invalid json trees so the text output is
                // preferred below.
                safeRmSync(treeJsonDir, { recursive: true, force: true });
              }
              // Trees in JSON show that the plugin can write it, so a failure
              // has another cause, which the text run would only repeat.
              if (!isBuildToolRateLimited("maven") && emptyJson) {
                mvnTreeArgs = [
                  ...failModeArgs,
                  "dependency:tree",
                  `-DoutputFile=${tempMvnTreeText}`,
                ].concat(addArgs, mvnSettingsArgs);
                result = safeSpawnSync(mavenCmd, mvnTreeArgs, {
                  cwd: basePath,
                  shell: isWin,
                  env: mvnSpawnEnv,
                });
                noteBuildToolRateLimit("maven", commandOutputText(result), {
                  command: `${basename(mavenCmd)} ${mvnTreeArgs.join(" ")}`,
                  exitCode:
                    typeof result.status === "number"
                      ? result.status
                      : undefined,
                });
              }
            }
            const treeFailed = result.status !== 0 || !!result.error;
            // The text trees exist only when the JSON run wrote none and was
            // retried. Each reactor module has its own tree, and a member
            // whose tree is here is not run again on its own.
            let moduleTrees = readMavenModuleTrees(treeTextDir, f);
            if (!moduleTrees.trees.length) {
              moduleTrees = readMavenModuleTrees(treeJsonDir, f);
              if (treeFailed) {
                // A run that was stopped may leave a tree it did not finish.
                const trees = moduleTrees.trees.filter(
                  (tree) =>
                    parseMavenTreeJson(tree.text, tree.pomFile)?.pkgList
                      ?.length,
                );
                const treePoms = new Set(trees.map((tree) => tree.pomFile));
                moduleTrees = {
                  trees,
                  covered: [...moduleTrees.covered].filter((modulePom) =>
                    treePoms.has(modulePom),
                  ),
                };
              }
            }
            // When the project itself has a tree, only some of its modules
            // failed. Each of those is run on its own when its turn comes.
            const onlyModulesFailed =
              treeFailed && moduleTrees.trees.some((t) => t.pomFile === f);
            if (treeFailed) {
              possible_misses = true;
              // Our approach to recursively invoking the maven plugin for each sub-module is bound to result in failures
              // These could be due to a range of reasons that are covered below.
              if (
                !isBuildToolRateLimited("maven") &&
                (pomFiles.length === 1 || DEBUG_MODE || PREFER_MAVEN_DEPS_TREE)
              ) {
                if (result.stdout) {
                  console.log(redactPackageManagerOutput(result.stdout));
                }
                if (result.stderr) {
                  console.log(redactPackageManagerOutput(result.stderr));
                  console.log("The above build errors could be due to:\n");
                }
                if (
                  result.stdout &&
                  (result.stdout.includes("Non-resolvable parent POM") ||
                    result.stdout.includes("points at wrong local POM"))
                ) {
                  console.log(
                    "1. Check if the pom.xml contains valid settings for parent and modules. Some projects can be built only from a specific directory.",
                  );
                } else if (
                  result.stdout &&
                  (result.stdout.includes("Could not resolve dependencies") ||
                    result.stdout.includes(
                      "no dependency information available",
                    ) ||
                    result.stdout.includes(
                      "The following artifacts could not be resolved",
                    ))
                ) {
                  recordDegradation("jvm.maven.build-first", {
                    ecosystem: "java",
                    tool: "maven",
                    impact: "transitive-deps",
                    command: `${basename(mavenCmd)} ${mvnTreeArgs.join(" ")}`,
                    exitCode:
                      typeof result.status === "number"
                        ? result.status
                        : undefined,
                    detail:
                      "Maven could not resolve the project dependencies, so the dependency tree is incomplete.",
                    outputExcerpt: commandOutputText(result),
                  });
                  console.log(
                    "1. Try building the project with 'mvn package -Dmaven.test.skip=true' using the correct version of Java and maven before invoking cdxgen.",
                  );
                } else if (
                  result.stdout?.includes(
                    "Could not resolve target platform specification",
                  )
                ) {
                  console.log(
                    "1. Some projects can be built only from the root directory. Invoke cdxgen with --no-recurse option",
                  );
                } else {
                  console.log(
                    `1. Check that the Java and Maven versions in use suit this project.${describeImageToolchain("MAVEN_VERSION", "Maven")} Try a cdxgen image with an older Java, such as \`ghcr.io/cdxgen/cdxgen-java11:v13\` or \`ghcr.io/cdxgen/cdxgen-java17:v13\`.`,
                  );
                }
                console.log(
                  "2. Private dependencies cannot be downloaded: Check if any additional arguments must be passed to maven and set them via MVN_ARGS environment variable.",
                );
                console.log(
                  "3. Check if all required environment variables including any maven profile arguments are passed correctly to this tool.",
                );
              }
              // The degradation is recorded before the fail-on-error handling
              // below, so the run that stops here still reports why maven
              // failed and what fixes it.
              recordDegradation("jvm.maven.manifest-fallback", {
                ecosystem: "java",
                tool: "maven",
                impact: "transitive-deps",
                command: `${basename(mavenCmd)} ${mvnTreeArgs.join(" ")}`,
                exitCode:
                  typeof result.status === "number" ? result.status : undefined,
                detail: onlyModulesFailed
                  ? "The maven dependency tree did not succeed for every module, so at best the direct dependencies of the others are available."
                  : "The maven dependency tree did not succeed, so at best the direct dependencies parsed from pom.xml are available.",
                outputExcerpt: commandOutputText(result),
              });
              // Do not fall back to methods that can produce incomplete results when failOnError is set
              deferFailOnError(options, {
                ecosystem: "java",
                tool: "maven",
                exitCode:
                  typeof result.status === "number" ? result.status : undefined,
                command: `${mavenCmd} ${mvnTreeArgs.join(" ")}`,
                outputExcerpt: commandOutputText(result),
                detail: "the maven dependency tree command failed",
              });
              thoughtLog(
                "**MAVEN**: There appear to be build errors, so the SBOM will be incomplete.",
              );
              if (!onlyModulesFailed) {
                console.log(
                  "\nFalling back to parsing pom.xml files. Only direct dependencies would get included!",
                );
                addStaticMavenModule(f);
              }
            }
            if (!treeFailed || moduleTrees.trees.length) {
              for (const modulePom of moduleTrees.covered) {
                coveredPomFiles.add(modulePom);
              }
              let treePkgs = [];
              for (const tree of moduleTrees.trees) {
                const parsedList = parseMavenTree(tree.text, tree.pomFile);
                const dlist = parsedList.pkgList || [];
                treePkgs = treePkgs.concat(dlist);
                const tmpParentComponent = dlist.splice(0, 1)[0];
                if (tmpParentComponent) {
                  tmpParentComponent.type = "application";
                }
                if (dlist.length) {
                  pkgList = pkgList.concat(dlist);
                  if (dlist.length > 1) {
                    thoughtLog(
                      `Obtained ${dlist.length} components from maven.`,
                    );
                  } else {
                    thoughtLog(
                      `"Received very few components from the maven dependency tree command for ${basePath}."`,
                    );
                  }
                }
                // Retain the parent hierarchy
                if (!tmpParentComponent) {
                  thoughtLog(
                    `No parseable components were found after executing '${basename(mavenCmd)}'.`,
                  );
                } else if (!Object.keys(parentComponent).length) {
                  parentComponent = tmpParentComponent;
                  parentComponent.components = [];
                } else {
                  separateDuplicateMavenProject(
                    tmpParentComponent,
                    parentComponent,
                    path,
                    parsedList.dependenciesList,
                  );
                  parentComponent.components.push(tmpParentComponent);
                }
                if (parsedList?.dependenciesList?.length) {
                  dependencies = mergeDependencies(
                    dependencies,
                    parsedList.dependenciesList,
                    tmpParentComponent,
                  );
                } else {
                  if (dlist?.length) {
                    thoughtLog(
                      `Hmm, I didn't find any dependencies after executing '${basename(mavenCmd)}'. However, I did get ${dlist.length} components, which is confusing.`,
                    );
                  }
                }
              }
              // Maven exits with 0 when it cannot read the POM of a library,
              // and leaves out the libraries that this POM brings in.
              const unreadPoms = findUnreadMavenPoms(result.stdout, treePkgs);
              if (unreadPoms.length) {
                const names = unreadPoms.slice(0, 5).join(", ");
                const others = unreadPoms.length - 5;
                const libraries =
                  others > 0 ? `${names} and ${others} more` : names;
                recordDegradation("jvm.maven.partial-tree", {
                  ecosystem: "java",
                  tool: "maven",
                  impact: "transitive-deps",
                  command: `${basename(mavenCmd)} ${mvnTreeArgs.join(" ")}`,
                  exitCode: result.status,
                  detail: `Maven found no usable POM for ${libraries}, so their dependencies are missing from the BOM.`,
                  outputExcerpt: `Libraries without a usable POM: ${unreadPoms.join(", ")}`,
                });
                console.log(
                  `Maven found no usable POM for ${libraries} in ${basePath}, so their dependencies are missing from the BOM. Run mvn -U dependency:tree there until it no longer warns about a POM, or pass extra arguments with MVN_ARGS, and scan again.`,
                );
              }
            }
          } finally {
            if (!DEBUG_MODE && tempDir?.startsWith(tempRoot)) {
              safeRmSync(tempDir, { recursive: true, force: true });
            }
          }
        }
      } // for
      // Locate and parse all bom.json files from the maven plugin
      if (!useMavenDepsTree) {
        if (bomJsonFilesStale) {
          bomJsonFiles = findMavenPluginBoms();
        }
        for (const abjson of bomJsonFiles) {
          let bomJsonObj;
          try {
            if (DEBUG_MODE) {
              console.log(`Extracting data from generated bom file ${abjson}`);
            }
            bomJsonObj = JSON.parse(
              readFileSync(abjson, {
                encoding: "utf-8",
              }),
            );
            if (bomJsonObj) {
              if (
                !tools &&
                bomJsonObj.metadata &&
                bomJsonObj.metadata.tools &&
                (Array.isArray(bomJsonObj.metadata.tools) ||
                  bomJsonObj.metadata.tools.components ||
                  bomJsonObj.metadata.tools.services)
              ) {
                tools = bomJsonObj.metadata.tools;
              }
              const toolRefs = extractToolRefs(
                bomJsonObj?.metadata?.tools,
                (tool) => tool?.name !== "cdxgen",
              );
              if (
                bomJsonObj.metadata?.component &&
                !Object.keys(parentComponent).length
              ) {
                parentComponent = bomJsonObj.metadata.component;
                options.parentComponent = parentComponent;
              }
              if (bomJsonObj.components) {
                // Inject evidence into the components. #994
                if (options.specVersion >= 1.5) {
                  // maven would usually generate a target directory closest to the pom.xml
                  // I am sure there would be cases where this assumption is not true :)
                  const srcPomFile = join(dirname(abjson), "..", "pom.xml");
                  for (const acomp of bomJsonObj.components) {
                    if (!acomp.evidence) {
                      acomp.evidence = {
                        identity: {
                          field: "purl",
                          confidence: 0.8,
                          methods: [
                            {
                              technique: "manifest-analysis",
                              confidence: 0.8,
                              value: srcPomFile,
                            },
                          ],
                        },
                      };
                    }
                    if (!acomp.properties) {
                      acomp.properties = [];
                    }
                    acomp.properties.push({
                      name: "internal:SrcFile",
                      value: srcPomFile,
                    });
                    attachIdentityTools(acomp, toolRefs);
                  }
                }
                pkgList = pkgList.concat(bomJsonObj.components);
              }
              if (bomJsonObj.dependencies) {
                dependencies = mergeDependencies(
                  dependencies,
                  bomJsonObj.dependencies,
                  parentComponent,
                );
              }
            }
          } catch (err) {
            if (options.failOnError || DEBUG_MODE) {
              console.log(err);
            }
            deferFailOnError(options, {
              ecosystem: "java",
              tool: "maven",
              detail:
                "reading the BOM generated by the cyclonedx maven plugin failed",
            });
          }
        }
      }
      // Maven downloaded the libraries it could not copy, so their jars are
      // read from the local repository. This follows the runs above, which
      // tell which libraries the project has.
      if (
        incompleteCopies.length ||
        ((options.resolveClass || options.deep) &&
          mavenToolingAllowed &&
          isBuildToolRateLimited("maven"))
      ) {
        jarNSMapping = {
          ...(await collectMavenRepositoryJars(pkgList, jarNSMapping, {
            projectDir: incompleteCopies[0] || path,
          })),
          ...jarNSMapping,
        };
        // Without recursion the scan lists only the first POM of a reactor.
        const { found, total } = countMavenJarsRead(
          pkgList,
          jarNSMapping,
          new Set(
            pomFiles.concat(
              incompleteCopies.flatMap((dir) => [
                ...resolveReactorPomFiles(join(dir, "pom.xml")),
              ]),
            ),
          ),
        );
        // The rate limit has its own message.
        if (found < total && !isBuildToolRateLimited("maven")) {
          reportIncompleteMavenCopy(
            incompleteCopies.length === 1 ? incompleteCopies[0] : path,
            `${found} of ${total}`,
          );
        }
      }
      if (possible_misses) {
        if (gradleFiles.length) {
          console.log(
            "Is this a gradle project? Try running cdxgen with `-t gradle`.",
          );
        } else if (!DEBUG_MODE) {
          console.warn(
            "Multiple errors occurred while building this project with maven. The SBOM is therefore incomplete!",
          );
        }
      }
    }
    const allProjects = [];
    // Modules keyed by bom-ref: a module without a purl still has a bom-ref
    // of its own, while every such module shares an undefined purl.
    const allProjectsAddedRefs = new Map();
    const rootDependsOn = new Set();
    const gradleModules = new Map();
    // Included builds that build Gradle plugins, such as a build-logic build
    // included from pluginManagement. Their classpath is build tooling.
    const gradlePluginBuilds = new Set();
    // Determine the root path for gradle
    // Fixes gradle invocation for microservices-demo
    let gradleRootPath = path;
    const isGradleRoot =
      gradleFiles?.length > 0 &&
      [
        "settings.gradle",
        "settings.gradle.kts",
        "build.gradle",
        "build.gradle.kts",
      ].some((script) => safeExistsSync(join(path, script)));
    if (gradleFiles?.length && !isGradleRoot) {
      gradleRootPath = dirname(gradleFiles[0]);
    }
    if (safeExistsSync(join(gradleRootPath, "gradle.properties"))) {
      thoughtLog(
        "Hmm, there is a gradle.properties file. Do we need any private modules or custom JVM arguments for this project 🤔?",
      );
    }
    // The package-manager gate the Gradle invocations below share: a scan
    // that prefers another JVM build tool over Gradle reads no Gradle
    // lockfiles either.
    const gradleManagerAllowed = isPackageManagerAllowed(
      "gradle",
      ["maven", "bazel", "sbt", "mill"],
      options,
    );
    // The committed Gradle dependency lockfiles record the resolved versions
    // of every locked configuration, so they are an inventory source that
    // needs no Gradle run. They are looked for only in a Gradle build: a
    // Maven-rooted scan does not pick up a nested sample's lockfile.
    const gradleLockFiles =
      gradleFiles?.length && gradleManagerAllowed
        ? findGradleLockfiles(gradleRootPath, options)
        : [];
    // The committed gradle/verification-metadata.xml records the checksums
    // and PGP key ids Gradle verified when `gradle
    // --write-verification-metadata` last ran. Like the lockfiles, it is an
    // inventory source that needs no Gradle run, and it is looked for only in
    // a Gradle build.
    gradleVerificationFile =
      gradleFiles?.length && gradleManagerAllowed
        ? findGradleVerificationMetadata(gradleRootPath)
        : undefined;
    gradleVerificationRootDir = gradleRootPath;
    // `gradle properties` evaluates the project's build scripts and `gradle
    // dependencies` resolves the graph, so both belong to the
    // dependency-tooling surface. The properties task runs whenever
    // `isProjectToolingAllowed` lets it, as it names the root project and
    // the subprojects; only the gradle-prefer-lockfile preference holds it
    // back. The dependencies task also needs `options.installDeps`. When
    // either check would stop the dependencies task, or when the preference
    // asks for it, the lockfiles supply the components instead.
    const gradleToolingAllowed = isProjectToolingAllowed(options);
    const gradlePreferLockfile = isFeatureEnabled(
      options,
      "gradle-prefer-lockfile",
    );
    const gradleSkipProperties =
      gradlePreferLockfile && gradleLockFiles.length > 0;
    const gradleUseLockfiles =
      gradleLockFiles.length > 0 &&
      (gradlePreferLockfile || !gradleToolingAllowed || !options.installDeps);
    if (gradleFiles?.length && gradleManagerAllowed) {
      const wrapperInfo = readGradleWrapperVersion(gradleRootPath);
      if (wrapperInfo) {
        try {
          const { version: gradleVersion } = wrapperInfo;
          // The wrapper URL may carry credentials or a signed query for a
          // private mirror; only the location reaches the log and the BOM.
          const distributionUrl = sanitizeBomUrl(wrapperInfo.distributionUrl);
          thoughtLog(
            `Found Gradle wrapper with distributionUrl: ${distributionUrl}, version: ${gradleVersion}`,
          );
          if (!tools) {
            tools = [];
          }
          let toolsArr = tools;
          if (!Array.isArray(toolsArr)) {
            if (toolsArr.components) {
              toolsArr = toolsArr.components;
            } else {
              toolsArr = [];
            }
          }
          if (!toolsArr.find((c) => c.name === "gradle")) {
            let hashes;
            if (wrapperInfo.distributionSha256Sum) {
              hashes = [
                {
                  alg: "SHA-256",
                  content: wrapperInfo.distributionSha256Sum,
                },
              ];
            }
            const gradleComponent = {
              type: "application",
              group: "org.gradle",
              name: "gradle",
              version: gradleVersion,
              externalReferences: distributionUrl
                ? [
                    {
                      type: "distribution",
                      url: distributionUrl,
                    },
                  ]
                : undefined,
              isExternal: true,
            };
            applyPurl(
              gradleComponent,
              mavenPurl("org.gradle", "gradle", gradleVersion, {
                type: "bin",
              }),
            );
            if (hashes) {
              gradleComponent.hashes = hashes;
            }
            toolsArr.push(gradleComponent);
          }
          if (Array.isArray(tools)) {
            tools = toolsArr;
          } else {
            tools.components = toolsArr;
          }
        } catch (_err) {
          // ignore
        }
      }
    }
    // Components of this scan that Gradle, its lockfiles or its static sources
    // supplied. pkgList can also hold the components of a Maven build
    // somewhere in the same tree, which say nothing about the Gradle build, so
    // the fallbacks below are decided on this count.
    let gradlePkgCount = 0;
    // A module of this build that another one consumes by its coordinates is
    // a project, not a dependency, so the fallback sources below drop it.
    const dropGradleModuleComponents = (pkgs) => {
      const moduleRefs = new Set(
        [parentComponent, ...(parentComponent?.components || [])]
          .map((c) => c?.["bom-ref"])
          .filter(Boolean),
      );
      return pkgs.filter((pkg) => !moduleRefs.has(pkg["bom-ref"]));
    };
    // Without `gradle properties` nothing named the root project. The
    // settings script names it, and the directory name stands in when it
    // does not, so the BOM still has a primary component.
    const ensureGradleParentComponent = () => {
      if (!parentComponent || !Object.keys(parentComponent).length) {
        const rootProjectName = readGradleRootProjectName(gradleRootPath);
        parentComponent = createDefaultParentComponent(
          gradleRootPath,
          "maven",
          rootProjectName && !("project-name" in options)
            ? {
                ...options,
                "project-name": rootProjectName,
                projectName: rootProjectName,
              }
            : options,
        );
      }
    };
    // The lockfiles stand in for the Gradle dependency resolution this scan
    // is not making, prefers not to make, or that produced nothing. They
    // record resolved versions but no graph, so the components carry no
    // dependency edges and the scan records what that costs. Returns the
    // number of components added.
    const addGradleLockfileComponents = () => {
      const lockfilePkgs = dropGradleModuleComponents(
        parseGradleLockfiles(gradleLockFiles, {
          rootDir: gradleRootPath,
        }),
      );
      if (!lockfilePkgs.length) {
        return 0;
      }
      pkgList = pkgList.concat(lockfilePkgs);
      gradlePkgCount += lockfilePkgs.length;
      recordDegradation("jvm.gradle.lockfile-only", {
        ecosystem: "java",
        tool: "gradle",
        impact: "transitive-deps",
        detail:
          "The components came from Gradle dependency lockfiles, which record no dependency graph between them.",
      });
      ensureGradleParentComponent();
      return lockfilePkgs.length;
    };
    // The version catalog and, on request, the verification file declare
    // coordinates without resolving them, so both are used only when Gradle
    // and the lockfiles produced no dependency information at all. The call
    // inside the Gradle run block happens before its failure paths, so a
    // build whose static sources resolved it is not degraded twice and not
    // failed with --fail-on-error over a BOM that has components. The
    // verification fallback stays off unless the
    // gradle-verification-fallback feature flag asks for it: the file
    // records what the build resolved when --write-verification-metadata
    // ran, which may be stale, and its components can only be optional.
    // Both belong to a Gradle build, so a scan without Gradle build files,
    // or one that prefers another JVM build tool, reads neither.
    const addGradleStaticFallbackComponents = () => {
      if (!gradleFiles?.length || !gradleManagerAllowed || gradlePkgCount) {
        return;
      }
      const catalogFiles = findProjectFiles(
        path,
        `${options.multiProject ? "**/" : ""}gradle/libs.versions.toml`,
        options,
      );
      for (const catalogFile of catalogFiles) {
        if (DEBUG_MODE) {
          console.log(`Parsing ${catalogFile}`);
        }
        const dlist = parseGradleVersionCatalog(catalogFile);
        if (dlist?.length) {
          pkgList = addGradleCatalogComponents(pkgList, dlist);
          gradlePkgCount += dlist.length;
        }
      }
      if (
        gradlePkgCount ||
        !gradleVerificationFile ||
        !isFeatureEnabled(options, "gradle-verification-fallback")
      ) {
        return;
      }
      const verificationMetadata = gradleVerification();
      if (!verificationMetadata) {
        return;
      }
      const verificationPkgs = [];
      for (const component of verificationMetadata.components.values()) {
        // A Gradle plugin marker coordinate publishes only a POM that
        // points at the real plugin, so it is not a dependency of the
        // build, and a coordinate without a main artifact is a parent or a
        // BOM rather than a component of this BOM.
        if (component.name.endsWith(".gradle.plugin")) {
          continue;
        }
        if (!gradleVerificationMainArtifact(component, false)) {
          continue;
        }
        const purl = mavenPurl(
          component.group,
          component.name,
          component.version,
          {
            type: "jar",
          },
        );
        if (!purl) {
          continue;
        }
        verificationPkgs.push({
          group: component.group,
          name: component.name,
          version: component.version,
          qualifiers: { type: "jar" },
          type: "library",
          // A component with no scope counts as required, and the file
          // cannot tell a runtime dependency from build tooling, so the
          // components are optional.
          scope: "optional",
          purl,
          "bom-ref": decodeURIComponent(purl),
          // The digests are merged in at the end of the scan, from the file
          // or from the artifact itself when the local cache holds it.
          properties: [
            { name: "internal:SrcFile", value: gradleVerificationFile },
            { name: "cdx:gradle:verificationMetadata", value: "true" },
          ],
          evidence: {
            identity: {
              field: "purl",
              confidence: 1,
              concludedValue: purl,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: gradleVerificationFile,
                },
              ],
            },
          },
        });
      }
      const addedPkgs = dropGradleModuleComponents(verificationPkgs);
      if (addedPkgs.length) {
        pkgList = pkgList.concat(addedPkgs);
        gradlePkgCount += addedPkgs.length;
        recordDegradation("jvm.gradle.verification-metadata-only", {
          ecosystem: "java",
          tool: "gradle",
          impact: "transitive-deps",
          detail:
            "The components came from gradle/verification-metadata.xml, which records no dependency graph between them.",
        });
        ensureGradleParentComponent();
        thoughtLog(
          `Obtained ${addedPkgs.length} components from ${gradleVerificationFile}. It says nothing about which module depends on which, and nothing about scopes.`,
        );
      }
    };
    // Execute gradle properties
    if (gradleFiles?.length && gradleManagerAllowed && !gradleSkipProperties) {
      let includedBuilds = [];
      let allProjectsStr = [];
      if (readEnvironmentVariable("GRADLE_INCLUDED_BUILDS")) {
        includedBuilds = readEnvironmentVariable("GRADLE_INCLUDED_BUILDS")
          .split(",")
          .map((b) => (!b.startsWith(":") ? `:${b}` : b));
      }
      const resolveGradleDistribution = isFeatureEnabled(
        options,
        "resolve-gradle-distribution",
      );
      const gradleInitArgs = readEnvironmentVariable("GRADLE_INCLUDED_BUILDS")
        ? []
        : ["--init-script", gradleInitScriptPath()];
      // The mirror init script joins cdxgen's own helper script; Gradle
      // applies every init script it is given.
      const gradleMirrorArgs = gradleMirrorInitScriptArgs();
      if (gradleMirrorArgs.length) {
        gradleInitArgs.push(...gradleMirrorArgs);
      }
      if (resolveGradleDistribution && gradleInitArgs.length) {
        gradleInitArgs.push("-PcdxgenResolveDistribution=true");
      }
      if (gradleToolingAllowed) {
        parallelPropTaskOut = executeParallelGradleProperties(
          gradleRootPath,
          [null].concat(includedBuilds),
          gradleInitArgs,
          options,
        );
      } else {
        console.log(
          "Skipping 'gradle properties' since dependency installation is disabled. Only statically parsed Gradle metadata will be used.",
        );
      }
      if (readEnvironmentVariable("GRADLE_INCLUDED_BUILDS") === undefined) {
        const outputLines = parallelPropTaskOut.split("\n");
        for (const [_i, line] of outputLines.entries()) {
          if (
            line.startsWith("Root project '") ||
            line.startsWith("Project '")
          ) {
            break;
          }
          if (line.startsWith("<CDXGEN:includedBuild>")) {
            const includedBuild = line.split(">");
            if (!includedBuilds.includes(includedBuild[1].trim())) {
              includedBuilds.push(includedBuild[1].trim());
            }
          }
        }
        if (includedBuilds.length > 0) {
          thoughtLog(
            `Wait, this gradle project uses composite builds. I must carefully process these ${includedBuilds.length} projects, in addition to the root.`,
          );
          if (DEBUG_MODE) {
            console.log(
              `Composite builds: ${includedBuilds.join(" ").trim()}.`,
            );
          }
          parallelPropTaskOut = parallelPropTaskOut.concat(
            "\n",
            gradleToolingAllowed
              ? executeParallelGradleProperties(
                  gradleRootPath,
                  includedBuilds,
                  [],
                  options,
                )
              : "",
          );
        }
      }
      const splitPropTaskOut = splitOutputByGradleProjects(
        parallelPropTaskOut,
        ["properties"],
      );
      for (const [key, propTaskOut] of splitPropTaskOut.entries()) {
        const retMap = parseGradleProperties(propTaskOut);
        const rootProject = retMap.rootProject;
        if (rootProject) {
          const rootComponent = await buildObjectForGradleModule(
            rootProject,
            retMap.metadata,
          );
          if (!includedBuilds.includes(key)) {
            parentComponent = rootComponent;
          } else if (retMap.gradlePlugin) {
            gradlePluginBuilds.add(key);
          }
          gradleModules.set(key, rootComponent);
          if (
            !allProjectsAddedRefs.has(rootComponent["bom-ref"] ?? rootComponent)
          ) {
            allProjects.push(rootComponent);
            rootDependsOn.add(rootComponent["bom-ref"]);
            allProjectsAddedRefs.set(
              rootComponent["bom-ref"] ?? rootComponent,
              rootComponent,
            );
          }
          allProjectsStr = allProjectsStr.concat(retMap.projects);
        }
      }
      // Get the sub-project properties and set the root dependencies
      if (allProjectsStr?.length) {
        const modulesToSkip = readEnvironmentVariable("GRADLE_SKIP_MODULES")
          ? readEnvironmentVariable("GRADLE_SKIP_MODULES").split(",")
          : [];
        if (modulesToSkip.length) {
          thoughtLog(
            `Good news. I know there are ${allProjectsStr.length} gradle modules at ${gradleRootPath}. I must skip ${modulesToSkip.length} out of these.`,
          );
        }
        parallelPropTaskOut = executeParallelGradleProperties(
          gradleRootPath,
          allProjectsStr.filter((module) => !modulesToSkip.includes(module)),
          [],
          options,
        );
        const splitPropTaskOut = splitOutputByGradleProjects(
          parallelPropTaskOut,
          ["properties"],
        );

        for (const subProject of allProjectsStr) {
          const retMap = parseGradleProperties(
            splitPropTaskOut.get(subProject),
            subProject,
          );
          const rootSubProject = retMap.rootProject;
          if (rootSubProject) {
            // A subproject whose properties task printed nothing is named as
            // Gradle publishes it by default: the last segment of its path,
            // with the root project's group and version.
            if (!splitPropTaskOut.has(subProject)) {
              retMap.metadata.group ||= parentComponent?.group || "";
              if (
                retMap.metadata.version === "latest" &&
                parentComponent?.version
              ) {
                retMap.metadata.version = parentComponent.version;
              }
            }
            const rootSubProjectObj = await buildObjectForGradleModule(
              rootSubProject === "root"
                ? subProject.split(":").pop()
                : rootSubProject,
              retMap.metadata,
            );
            // Two subprojects that Gradle would publish under the same
            // coordinates, such as `:a:util` and `:b:util` with a shared group
            // and version, stay apart: the later one gets its project path as
            // the purl subpath. A module that shares the root project's
            // coordinates is the root's own artifact and merges with it.
            const holder = allProjectsAddedRefs.get(
              rootSubProjectObj["bom-ref"],
            );
            if (
              holder &&
              holder !== parentComponent &&
              holder !== gradleModules.get(subProject)
            ) {
              const subpath = subProject.split(":").filter(Boolean).join("/");
              const distinctPurl = rootSubProjectObj.purl
                ? tryBuildPurl({
                    type: "maven",
                    namespace: rootSubProjectObj.group || null,
                    name: rootSubProjectObj.name,
                    version: rootSubProjectObj.version || null,
                    qualifiers: { type: "jar" },
                    subpath,
                  })
                : null;
              if (distinctPurl) {
                applyPurl(rootSubProjectObj, distinctPurl);
              } else {
                rootSubProjectObj["bom-ref"] =
                  `${rootSubProjectObj["bom-ref"]}#${subpath}`;
              }
            }
            const moduleKey = rootSubProjectObj["bom-ref"] ?? rootSubProjectObj;
            if (!allProjectsAddedRefs.has(moduleKey)) {
              allProjects.push(rootSubProjectObj);
              rootDependsOn.add(rootSubProjectObj["bom-ref"]);
              allProjectsAddedRefs.set(moduleKey, rootSubProjectObj);
            }
            gradleModules.set(subProject, rootSubProjectObj);
          }
        }
        // Bug #317 fix
        parentComponent.components = allProjects.flatMap((s) => {
          delete s.qualifiers;
          delete s.evidence;
          return s;
        });
        dependencies.push({
          ref: parentComponent["bom-ref"],
          dependsOn: [...rootDependsOn].sort(),
        });
      }
    }
    // The build at the root of the scan names the main component. When Gradle
    // did not name it, a Maven project in a subdirectory may stand there. It
    // stays in the BOM as a part of the root project.
    if (
      isGradleRoot &&
      gradleManagerAllowed &&
      !gradleModules.size &&
      Object.keys(parentComponent).length &&
      !safeExistsSync(join(path, "pom.xml"))
    ) {
      const { components: mavenModules, ...mavenProject } = parentComponent;
      parentComponent = {};
      ensureGradleParentComponent();
      parentComponent.components = [mavenProject, ...(mavenModules || [])];
      if (dependencies.length) {
        dependencies = mergeDependencies(dependencies, [
          {
            ref: parentComponent["bom-ref"],
            dependsOn: parentComponent.components.map((c) => c["bom-ref"]),
          },
        ]);
      }
    }
    if (gradleUseLockfiles) {
      const lockfileCount = addGradleLockfileComponents();
      if (lockfileCount) {
        console.log(
          `Using the dependencies locked by ${gradleLockFiles.length} Gradle lockfile(s) instead of executing 'gradle dependencies'.`,
        );
        thoughtLog(
          `Obtained ${lockfileCount} components from ${gradleLockFiles.length} Gradle lockfile(s). A lockfile is flat, so it says nothing about which module depends on which.`,
        );
        // --deep reads the jar namespaces of the versions the local Gradle
        // cache holds, as it does after a Gradle run; a cold cache yields
        // nothing.
        if (options.resolveClass || options.deep) {
          const tmpjarNSMapping = await collectJarNS(GRADLE_CACHE_DIR);
          if (tmpjarNSMapping && Object.keys(tmpjarNSMapping).length) {
            jarNSMapping = { ...jarNSMapping, ...tmpjarNSMapping };
          }
        }
      } else {
        thoughtLog(
          "The Gradle lockfiles yielded no components, so the remaining static sources are tried.",
        );
      }
    }
    // Components that came from somewhere other than this Gradle run, such
    // as a Maven build in the same root, so the decisions below look only at
    // what Gradle itself produced.
    const pkgCountBeforeGradleRun = pkgList.length;
    if (
      gradleFiles?.length &&
      options.installDeps &&
      gradleManagerAllowed &&
      !gradleUseLockfiles
    ) {
      allProjects.push(parentComponent);
      const gradleCmd = getGradleCommand(gradleRootPath, null, options);
      const gradleDepTask = readEnvironmentVariable("GRADLE_DEPENDENCY_TASK")
        ? readEnvironmentVariable("GRADLE_DEPENDENCY_TASK")
        : "dependencies";

      let modulesToSkip = readEnvironmentVariable("GRADLE_SKIP_MODULES")
        ? readEnvironmentVariable("GRADLE_SKIP_MODULES").split(",")
        : [];
      if (readEnvironmentVariable("GRADLE_SKIP_MODULE_DEPENDENCIES")) {
        modulesToSkip = modulesToSkip.concat(
          readEnvironmentVariable("GRADLE_SKIP_MODULE_DEPENDENCIES").split(","),
        );
      }
      const gradleSubCommands = gradleDependencyTasks(
        gradleModules,
        parentComponent,
        gradleDepTask,
        modulesToSkip,
      );
      const gradleArguments = buildGradleCommandArguments(
        gradleArgsFromEnv("GRADLE_ARGS"),
        gradleSubCommands,
        gradleArgsFromEnv("GRADLE_ARGS_DEPENDENCIES"),
        gradleCmd.length,
      );
      const allOutputs = [];
      for (const gradleArg of gradleArguments) {
        if (isBuildToolRateLimited("gradle")) {
          if (DEBUG_MODE) {
            console.log(
              "Skipping the remaining gradle dependency tasks: the repository rate limited gradle in this scan.",
            );
          }
          break;
        }
        if (DEBUG_MODE) {
          console.log(
            `Executing ${gradleCmd} with arguments ${gradleArg.join(" ").substring(0, 150)}... in ${gradleRootPath}`,
          );
        }
        thoughtLog(
          `Let's invoke '${basename(gradleCmd)}' with the arguments '${gradleArg.join(" ").substring(0, 100)} ...'.`,
        );
        const finalGradleArg = gradleArg.includes("--info")
          ? gradleArg
          : gradleArg.concat(["--info"]);
        const sresult = safeSpawnSync(gradleCmd, finalGradleArg, {
          cwd: gradleRootPath,
          shell: isWin,
        });
        // The dependencies task exits 0 even when resolution failed under a
        // rate limit, so the output decides, not the status.
        noteBuildToolRateLimit("gradle", commandOutputText(sresult), {
          command: `${basename(gradleCmd)} ${finalGradleArg.join(" ")}`,
          exitCode:
            typeof sresult.status === "number" ? sresult.status : undefined,
        });
        if (sresult.status !== 0 || sresult.error) {
          if (options.failOnError || DEBUG_MODE) {
            console.error(
              redactPackageManagerOutput(sresult.stdout),
              redactPackageManagerOutput(sresult.stderr),
            );
          }
          recordGradleInvocationFailure(sresult, {
            command: `${gradleCmd} ${finalGradleArg.join(" ")}`,
          });
          deferFailOnError(options, {
            ecosystem: "java",
            tool: "gradle",
            exitCode:
              typeof sresult.status === "number" ? sresult.status : undefined,
            command: `${gradleCmd} ${finalGradleArg.join(" ")}`,
            detail: "the gradle dependencies task failed",
          });
        }
        if (sresult.stdout !== null) {
          allOutputs.push(sresult.stdout);
        }
      }
      const sstdout = allOutputs.join("\n");
      if (sstdout) {
        const cmdOutput = Buffer.from(sstdout).toString();
        const perProjectOutput = splitOutputByGradleProjects(cmdOutput, [
          gradleDepTask,
        ]);
        await loadGradleModulesForReports(
          perProjectOutput.values(),
          gradleModules,
          gradleRootPath,
          options,
        );
        const reportedProjects = new Set(perProjectOutput.keys());
        for (const key of gradleModules.keys()) {
          const parsedList = await parseGradleDep(
            perProjectOutput.has(key) ? perProjectOutput.get(key) : "",
            key,
            gradleModules,
            gradleRootPath,
            reportedProjects,
          );
          const dlist = parsedList.pkgList;
          if (
            dlist?.length &&
            [...gradlePluginBuilds].some(
              (build) => key === build || key.startsWith(`${build}:`),
            )
          ) {
            excludeGradleBuildTooling(dlist, gradleModules);
          }
          if (parsedList?.dependenciesList?.length) {
            dependencies = mergeDependencies(
              dependencies,
              parsedList.dependenciesList,
              parentComponent,
            );
          } else {
            if (dlist?.length) {
              thoughtLog(
                `Hmm, I didn't find any dependencies after executing '${basename(gradleCmd)}' for the project ${key}. However, I did get ${dlist.length} components, which is confusing.`,
              );
            }
          }
          if (dlist?.length) {
            pkgList = pkgList.concat(dlist);
          }
        }
        reconcileGradleComponents(pkgList);
      }
      const gradleRunPkgCount = pkgList.length - pkgCountBeforeGradleRun;
      gradlePkgCount += gradleRunPkgCount;
      if (!gradleRunPkgCount && gradleLockFiles.length) {
        // Gradle produced no components of its own. The lockfiles are the
        // next source before the failure paths below: Gradle may have run
        // fine over configurations the project never locked, or failed
        // outright while the committed lockfiles still describe the build.
        const lockfileCount = addGradleLockfileComponents();
        if (lockfileCount) {
          thoughtLog(
            `Gradle produced no components, so the ${lockfileCount} components of ${gradleLockFiles.length} Gradle lockfile(s) were used instead.`,
          );
        }
      }
      // A catalog or verification fallback can supply these components when
      // Gradle produced none, so they pass through the same distribution and
      // subproject handling below.
      addGradleStaticFallbackComponents();
      if (pkgList.length) {
        const fileToUrlMap = parseGradleInfoLogsForUrls(sstdout);
        // When the `resolve-gradle-distribution` feature flag is enabled, the init script
        // probes each repository for the actual artifact and emits the resolved URL keyed
        // by `group:name:version`. This is more accurate than guessing the first repository.
        const resolvedDistributions =
          parseGradleResolvedDistributions(parallelPropTaskOut);

        for (const p of pkgList) {
          if (!p.externalReferences) {
            p.externalReferences = [];
          }
          // The repository URLs name jar files, which a platform does not
          // have. The leading slash keeps group `foo` from matching a URL
          // under `org/foo/`.
          if (
            p.qualifiers?.type !== "pom" &&
            !p.externalReferences.find((r) => r.type === "distribution")
          ) {
            const groupPath = p.group.replace(/\./g, "/");
            const matchPath = `/${groupPath}/${p.name}/${p.version}/`;
            let matchedUrl = Object.values(fileToUrlMap).find((url) =>
              url.includes(matchPath),
            );
            if (!matchedUrl) {
              matchedUrl =
                resolvedDistributions[`${p.group}:${p.name}:${p.version}`];
            }
            if (matchedUrl) {
              p.externalReferences.push({
                type: "distribution",
                url: matchedUrl,
              });
            }
          }
        }
        if (parentComponent.components?.length) {
          for (const subProj of parentComponent.components) {
            pkgList = pkgList.filter(
              (pkg) =>
                pkg["bom-ref"] !== subProj["bom-ref"] &&
                pkg["bom-ref"] !== parentComponent["bom-ref"],
            );
          }
        }
        thoughtLog(
          gradleRunPkgCount
            ? `Obtained ${pkgList.length} components by executing the '${basename(gradleCmd)}' command.`
            : `Obtained ${pkgList.length} components from the static Gradle sources after '${basename(gradleCmd)}' produced none.`,
        );
        if (DEBUG_MODE) {
          console.log("Obtained", pkgList.length, "from this gradle project.");
        }
        if (gradleRunPkgCount && gradleLockFiles.length) {
          // Gradle resolved against the lockfiles itself, so the versions it
          // reports already are the locked ones and parsing the files again
          // would add nothing.
          thoughtLog(
            `Gradle enforced the ${gradleLockFiles.length} Gradle lockfile(s) of this build, so they are not parsed separately.`,
          );
        }
      } else if (hasGradleInvocationFailure()) {
        // The invocation failure is already ranked, and an empty
        // configuration is what that failure looks like from here: reporting
        // both would rank two repairs for one broken toolchain.
        thoughtLog(
          "**GRADLE:** No configuration resolved, which the recorded invocation failure already explains.",
        );
      } else {
        recordDegradation("jvm.gradle.unresolved-config", {
          ecosystem: "java",
          tool: "gradle",
          impact: "transitive-deps",
          command: `${basename(gradleCmd)} ${gradleDepTask}`,
          detail:
            "Gradle did not resolve any dependency configuration, so the gradle components carry no resolved dependencies.",
        });
        thoughtLog(
          "**GRADLE:** SBOM is incomplete. I recommend troubleshooting the issue to improve the BOM precision.",
        );
        if (!DEBUG_MODE) {
          console.log(
            "No packages found. Set the environment variable 'CDXGEN_DEBUG_MODE=debug' to troubleshoot any gradle related errors.",
          );
        }
        deferFailOnError(options, {
          ecosystem: "java",
          tool: "gradle",
          detail: "gradle resolved no dependency configuration",
        });
      }
      if (
        (!readEnvironmentVariable("GRADLE_STOP_DAEMON") &&
          (!readEnvironmentVariable("GRADLE_USE_DAEMON") ||
            ["true", "1"].includes(
              readEnvironmentVariable("GRADLE_USE_DAEMON"),
            ))) ||
        ["true", "1"].includes(readEnvironmentVariable("GRADLE_STOP_DAEMON"))
      ) {
        if (DEBUG_MODE) {
          console.log("Stopping gradle daemon...");
        }
        const sresult = safeSpawnSync(gradleCmd, ["--stop"], {
          cwd: gradleRootPath,
          shell: isWin,
        });
        if (sresult.status !== 0 || sresult.error) {
          if (options.failOnError || DEBUG_MODE) {
            console.error(
              redactPackageManagerOutput(sresult.stdout),
              redactPackageManagerOutput(sresult.stderr),
            );
          }
          deferFailOnError(options, {
            ecosystem: "java",
            tool: "gradle",
            exitCode:
              typeof sresult.status === "number" ? sresult.status : undefined,
            detail: "stopping the gradle daemon failed",
          });
        }
      }
      // Should we attempt to resolve class names
      if (options.resolveClass || options.deep) {
        const tmpjarNSMapping = await collectJarNS(GRADLE_CACHE_DIR);
        if (tmpjarNSMapping && Object.keys(tmpjarNSMapping).length) {
          jarNSMapping = { ...jarNSMapping, ...tmpjarNSMapping };
        }
      }
    }

    // Outside the installDeps block on purpose: a scan with dependency
    // installation disabled reaches the static sources through the lockfile
    // path instead of the Gradle run, and a scan whose Gradle run was
    // skipped entirely needs them here.
    addGradleStaticFallbackComponents();

    // Bazel
    // Look for the BUILD file only in the root directory
    // NOTE: This can match BUILD files used by perl, so could lead to errors in some projects
    // A workspace under third_party/ or vendor/ is a copied project's: its
    // bazel_dep entries are that project's build tooling, and building it
    // would run its build.
    const bazelFiles = findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}{WORKSPACE{,.bazel},MODULE.bazel}`,
      options,
    ).filter((f) => !isInVendoredDir(path, f));
    if (
      bazelFiles?.length &&
      !hasAnyProjectType(
        ["docker", "oci", "container", "os"],
        options,
        false,
      ) &&
      isPackageManagerAllowed(
        "bazel",
        ["maven", "gradle", "sbt", "mill"],
        options,
      )
    ) {
      let BAZEL_CMD = "bazel";
      const bazelHome = readEnvironmentVariable("BAZEL_HOME");
      if (bazelHome) {
        BAZEL_CMD = join(bazelHome, "bin", "bazel");
      }

      // bzlmod: parse MODULE.bazel and MODULE.bazel.lock for BCR modules and
      // ecosystem dependencies (Maven, etc.). This works from the manifest and
      // lock alone, so BCR/Maven packages are extracted even when the bazel
      // toolchain is absent. Resolved third-party deps map to their true
      // ecosystem purl (pkg:maven, ...); only BCR modules use pkg:bazel.
      const moduleBazelFiles = bazelFiles.filter(
        (f) => basename(f) === "MODULE.bazel",
      );
      // mergeDependencies rebuilds every edge it is given, and a tree decides
      // how many lock files it holds, so the edges of all locks are merged
      // once after the loop.
      const modulePkgLists = [];
      const lockDependencies = [];
      for (const moduleFile of moduleBazelFiles) {
        const baseDir = dirname(moduleFile);
        const moduleResult = parseModuleBazel(moduleFile);
        if (moduleResult.pkgList?.length) {
          modulePkgLists.push(moduleResult.pkgList);
        }
        if (moduleResult.parentComponent?.name) {
          parentComponent = moduleResult.parentComponent;
        }
        const lockFile = join(baseDir, "MODULE.bazel.lock");
        if (safeExistsSync(lockFile)) {
          const lockResult = parseModuleBazelLock(lockFile);
          if (lockResult.pkgList?.length) {
            modulePkgLists.push(lockResult.pkgList);
          }
          if (lockResult.dependencies?.length) {
            lockDependencies.push(lockResult.dependencies);
          }
        }
      }
      if (modulePkgLists.length) {
        pkgList = pkgList.concat(modulePkgLists.flat());
      }
      if (lockDependencies.length) {
        dependencies = mergeDependencies(dependencies, lockDependencies.flat());
      }

      // Querying bazel means building the project first, which is the most
      // expensive thing cdxgen can do and needs network access. Like every other
      // package-manager invocation it therefore runs only when dependency
      // installation is permitted; `--lifecycle pre-build` and secure mode both
      // turn it off, leaving the manifest and lock as the inventory source.
      for (const f of options.installDeps ? bazelFiles : []) {
        const basePath = dirname(f);
        // Invoke bazel build first
        const bazelTarget = readEnvironmentVariable("BAZEL_TARGET") || "//...";
        let bArgs = [
          ...(readEnvironmentVariable("BAZEL_ARGS")?.split(" ") || []),
          "build",
          bazelTarget,
        ];
        // Automatically load any bazelrc file
        if (
          !readEnvironmentVariable("BAZEL_ARGS") &&
          safeExistsSync(join(basePath, ".bazelrc"))
        ) {
          bArgs = ["--bazelrc=.bazelrc", "build", bazelTarget];
        }
        // Repository rules see the mirror through their own environment,
        // which only a --repo_env flag reaches.
        bArgs = bArgs.concat(bazelMirrorArgs());
        console.log("Executing", BAZEL_CMD, "in", basePath);
        let result = safeSpawnSync(BAZEL_CMD, bArgs, {
          cwd: basePath,
          shell: isWin,
        });
        if (result.status !== 0 || result.error) {
          if (result.stderr) {
            console.error(
              redactPackageManagerOutput(result.stdout),
              redactPackageManagerOutput(result.stderr),
            );
          }
          console.log(
            "1. Check if bazel is installed and available in PATH.\n2. Try building your app with bazel prior to invoking cdxgen",
          );
          deferFailOnError(options, {
            ecosystem: "java",
            tool: "bazel",
            exitCode:
              typeof result.status === "number" ? result.status : undefined,
            detail: "the bazel build failed",
          });
        } else {
          const target = readEnvironmentVariable("BAZEL_TARGET") || "//...";
          let query = [
            ...(readEnvironmentVariable("BAZEL_ARGS")?.split(" ") || []),
          ];
          let bazelParser;
          // Automatically load any bazelrc file
          if (
            !readEnvironmentVariable("BAZEL_ARGS") &&
            safeExistsSync(join(basePath, ".bazelrc"))
          ) {
            query = ["--bazelrc=.bazelrc"];
          }
          if (
            ["true", "1"].includes(
              readEnvironmentVariable("BAZEL_USE_ACTION_GRAPH"),
            )
          ) {
            query = query.concat([
              "query",
              `deps(${target})`,
              "--output=label",
            ]);
            bazelParser = parseBazelActionGraph;
          } else {
            query = query.concat([
              "aquery",
              "--output=textproto",
              "--skyframe_state",
            ]);
            bazelParser = parseBazelSkyframe;
          }
          console.log(
            "Executing",
            BAZEL_CMD,
            `${query.join(" ")} in`,
            basePath,
          );
          result = safeSpawnSync(BAZEL_CMD, query, {
            cwd: basePath,
          });
          if (result.status !== 0 || result.error) {
            console.error(
              redactPackageManagerOutput(result.stdout),
              redactPackageManagerOutput(result.stderr),
            );
            deferFailOnError(options, {
              ecosystem: "java",
              tool: "bazel",
              exitCode:
                typeof result.status === "number" ? result.status : undefined,
              detail: "the bazel graph query failed",
            });
          }
          const stdout = result.stdout;
          if (stdout) {
            const cmdOutput = Buffer.from(stdout).toString();
            const dlist = bazelParser(cmdOutput);
            if (dlist?.length) {
              pkgList = pkgList.concat(dlist);
            } else {
              console.log(
                "No packages were detected.\n1. Build your project using bazel build command before running cdxgen\n2. Try running the bazel aquery command manually to see if skyframe state can be retrieved.",
              );
              console.log(
                "If your project requires a different query, please file a bug at cyclonedx/cdxgen repo!",
              );
              deferFailOnError(options, {
                ecosystem: "java",
                tool: "bazel",
                detail: "the bazel graph query produced no packages",
              });
            }
          } else {
            console.log("Bazel unexpectedly didn't produce any output");
            deferFailOnError(options, {
              ecosystem: "java",
              tool: "bazel",
              detail: "the bazel graph query unexpectedly produced no output",
            });
          }
        }
      }
    }

    // scala sbt
    // Identify sbt projects via its `project` directory:
    // - all SBT project _should_ define build.properties file with sbt version info
    // - SBT projects _typically_ have some configs/plugins defined in .sbt files
    // - SBT projects that are still on 0.13.x, can still use the old approach,
    //   where configs are defined via Scala files
    // Detecting one of those should be enough to determine an SBT project.
    let sbtProjectFiles = findProjectFiles(
      path,
      `${
        options.multiProject ? "**/" : ""
      }project/{build.properties,*.sbt,*.scala}`,
      options,
    );

    let sbtProjects = [];
    for (const i in sbtProjectFiles) {
      // parent dir of sbtProjectFile is the `project` directory
      // parent dir of `project` is the sbt root project directory
      const baseDir = dirname(dirname(sbtProjectFiles[i]));
      sbtProjects = sbtProjects.concat(baseDir);
    }

    // Fallback in case sbt's project directory is non-existent
    if (!sbtProjects.length) {
      sbtProjectFiles = findProjectFiles(
        path,
        `${options.multiProject ? "**/" : ""}*.sbt`,
        options,
      );
      for (const i in sbtProjectFiles) {
        const baseDir = dirname(sbtProjectFiles[i]);
        sbtProjects = sbtProjects.concat(baseDir);
      }
    }
    // Eliminate duplicates and the `project` directory of another build, which
    // holds that build's own definition.
    const sbtCandidates = new Set(sbtProjects);
    sbtProjects = [...sbtCandidates].filter(
      (p) =>
        !(
          basename(p) === "project" &&
          (sbtCandidates.has(dirname(p)) ||
            safeExistsSync(join(dirname(p), "build.sbt")))
        ) && !p.includes(`target${sep}`),
    );
    const sbtLockFiles = findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}build.sbt.lock`,
      options,
    );
    if (
      sbtProjects?.length &&
      isPackageManagerAllowed(
        "sbt",
        ["bazel", "maven", "gradle", "mill"],
        options,
      )
    ) {
      // If the project use sbt lock files
      if (sbtLockFiles?.length) {
        for (const f of sbtLockFiles) {
          const dlist = await parseSbtLock(f);
          if (dlist?.length) {
            pkgList = pkgList.concat(dlist);
          }
        }
      } else if (!isProjectToolingAllowed(options)) {
        // Executing sbt evaluates the project's build definition (arbitrary
        // Scala), so it belongs to the dependency-tooling surface disabled
        // by --no-install-deps and the pre-build lifecycle.
        console.log(
          "Skipping sbt dependencyTree since dependency installation is disabled. Only statically parsed sbt metadata will be used.",
        );
      } else {
        const SBT_CMD = readEnvironmentVariable("SBT_CMD") || "sbt";
        let sbtVersion = determineSbtVersion(path);
        // If can't find sbt version at the root of repository then search in
        // sbt project array too because sometimes the project folder isn't at
        // root of repository
        if (sbtVersion == null) {
          for (const i in sbtProjects) {
            sbtVersion = determineSbtVersion(sbtProjects[i]);
            if (sbtVersion != null) {
              break;
            }
          }
        }
        if (DEBUG_MODE) {
          console.log(`Detected sbt version: ${sbtVersion}`);
        }
        // Introduced in 1.2.0 https://www.scala-sbt.org/1.x/docs/sbt-1.2-Release-Notes.html#addPluginSbtFile+command,
        // however working properly for real only since 1.3.4: https://github.com/sbt/sbt/releases/tag/v1.3.4
        const standalonePluginFile =
          sbtVersion != null &&
          gte(sbtVersion, "1.3.4") &&
          lte(sbtVersion, "1.4.0");
        const useSlashSyntax = !sbtVersion || gte(sbtVersion, "1.5.0");
        const isDependencyTreeBuiltIn =
          sbtVersion != null && gte(sbtVersion, "1.4.0");
        const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxsbt-"));
        const tempSbtgDir = safeMkdtempSync(join(getTmpDir(), "cdxsbtg-"));
        safeMkdirSync(tempSbtgDir, { recursive: true });
        // Create temporary plugins file
        const tempSbtPlugins = join(tempSbtgDir, "dep-plugins.sbt");

        // Requires a custom version of `sbt-dependency-graph` that
        // supports `--append` for `toFile` subtask.
        let sbtPluginDefinition = `\naddSbtPlugin("io.shiftleft" % "sbt-dependency-graph" % "0.10.0-append-to-file3")\n`;
        if (isDependencyTreeBuiltIn) {
          sbtPluginDefinition = "\naddDependencyTreePlugin\n";
          if (DEBUG_MODE) {
            console.log("Using addDependencyTreePlugin as the custom plugin");
          }
        }
        safeWriteSync(tempSbtPlugins, sbtPluginDefinition);
        // sbt resolves into the user's own caches, so a project that has been
        // built resolves without the network. The dependency trees download
        // the jar of every dependency they list, which is all --deep reads.
        const env = { ...process.env, ...sbtMirrorEnv() };
        for (const i in sbtProjects) {
          if (isBuildToolRateLimited("sbt")) {
            // Every remaining sbt build in this scan resolves from the same
            // rate limited repository.
            if (DEBUG_MODE) {
              console.log(
                `Skipping ${sbtProjects[i]}: the repository rate limited sbt in this scan.`,
              );
            }
            break;
          }
          const basePath = sbtProjects[i];
          const dlFile = join(tempDir, `dl-${i}.tmp`);
          // The sbt version of the project itself decides the invocation
          // form: sbt 2 both joins separate command-line arguments into a
          // single command line and no longer offers `dependencyTree / toFile`.
          const projectSbtVersion = determineSbtVersion(basePath) || sbtVersion;
          const isSbt2 = isSbt2Version(projectSbtVersion);
          // The sbt 2 launcher runs a thin client by default. When a server is
          // already running for the build, an IDE's for example, the client
          // prints neither the project list nor the trees, so sbt runs
          // in-process instead. sbt.bat has no `--server` option.
          const sbtLauncherArgs = isSbt2 && !isWin ? ["--server"] : [];
          const sbtServerFile = join(
            basePath,
            "project",
            "target",
            "active.json",
          );
          const sbtServerWasRunning = isSbt2 && safeExistsSync(sbtServerFile);
          let sbtArgs = [];
          let pluginFile = null;
          let pluginAdded = false;
          const subDlFiles = [];
          const failedSubprojects = [];
          let subprojects = [];
          if (standalonePluginFile) {
            sbtArgs = [
              `-addPluginSbtFile=${tempSbtPlugins}`,
              `"dependencyList::toFile ${dlFile} --force"`,
            ];
            subDlFiles.push(dlFile);
          } else {
            // write to the existing plugins file
            // Discover the real sbt project ids by asking sbt itself, falling
            // back to the regex-based heuristic if that fails. A per-subproject
            // `dependencyTree` fan-out yields a far more complete tree than a
            // single root resolution (which only captures the root project's own
            // libraryDependencies). See https://github.com/cdxgen/cdxgen/issues/4291
            subprojects = discoverSbtProjectsFromCmd(
              basePath,
              SBT_CMD,
              env,
              sbtLauncherArgs,
            );
            if (isSbt2) {
              const trees = subprojects.length
                ? subprojects.map((sp) => ({
                    project: sp,
                    file: join(tempDir, `dl-${i}-${sp}.tmp`),
                  }))
                : [{ file: dlFile }];
              subDlFiles.push(...trees.map((t) => t.file));
              sbtArgs = [sbt2DependencyTreeCommand(trees)];
            } else if (subprojects.length > 0 && useSlashSyntax) {
              sbtArgs = ["'set ThisBuild / asciiGraphWidth := 800'"];
              for (const sp of subprojects) {
                const subDlFile = join(tempDir, `dl-${i}-${sp}.tmp`);
                subDlFiles.push(subDlFile);
                sbtArgs.push(
                  `"${sp}/dependencyTree / toFile ${subDlFile} --force"`,
                );
              }
            } else if (useSlashSyntax) {
              sbtArgs = [
                `'set ThisBuild / asciiGraphWidth := 800' "dependencyTree / toFile ${dlFile} --force"`,
              ];
              subDlFiles.push(dlFile);
            } else {
              sbtArgs = [
                `'set asciiGraphWidth in ThisBuild := 800' "dependencyTree::toFile ${dlFile} --force"`,
              ];
              subDlFiles.push(dlFile);
            }
            // sbt 2 enables its dependency tree plugin by default, so the
            // build's plugins.sbt stays untouched and the build definition is
            // not recompiled for the scan.
            if (!isSbt2) {
              pluginFile = addPlugin(basePath, sbtPluginDefinition);
              pluginAdded = pluginFile !== undefined;
            }
          }
          // Run sbt in non-interactive batch mode so it never blocks waiting for
          // input on stdin (which can otherwise appear as an indefinite hang) and
          // does not emit ANSI colour codes into the dependency tree output.
          sbtArgs = [...sbtLauncherArgs, "-batch", "-no-colors", ...sbtArgs];
          console.log(
            "Executing",
            SBT_CMD,
            sbtArgs.join(" "),
            "in",
            basePath,
            "using plugins",
            tempSbtgDir,
          );
          // Note that the command has to be invoked with `shell: true` to properly execut sbt
          // sbt 2 is the exception: its ;-joined command argument contains a
          // semicolon, so on POSIX the launcher is spawned directly and the
          // argument reaches sbt verbatim.
          const result = sbtSpawnSync(
            SBT_CMD,
            sbtArgs,
            {
              cwd: basePath,
              shell: isWin || !isSbt2 || standalonePluginFile,
              // The sbt commands below embed their own shell quoting, which the
              // shell must strip for sbt to see separate commands.
              cdxgenRawShellArgs: true,
              env,
            },
            !isSbt2 || standalonePluginFile,
          );
          noteBuildToolRateLimit("sbt", commandOutputText(result), {
            command: `${SBT_CMD} ${sbtArgs.join(" ")}`,
            exitCode:
              typeof result.status === "number" ? result.status : undefined,
          });
          if (result.status !== 0 || result.error) {
            if (!isBuildToolRateLimited("sbt")) {
              console.error(
                redactPackageManagerOutput(result.stdout),
                redactPackageManagerOutput(result.stderr),
              );
            }
            recordDegradation("jvm.sbt.no-lockfile", {
              ecosystem: "java",
              tool: "sbt",
              impact: "versions",
              command: `${SBT_CMD} ${sbtArgs.join(" ")}`,
              exitCode:
                typeof result.status === "number" ? result.status : undefined,
              detail:
                "The sbt dependencyTree command did not succeed, so the declared sbt dependencies are the only evidence available.",
            });
            if (!isBuildToolRateLimited("sbt")) {
              console.log(
                "1. Check if scala and sbt is installed and available in PATH. Only scala 2.10 + sbt 0.13.6+, 2.12 + sbt 1.0+ and sbt 2.x are supported for now.",
              );
              // sbt 2 brings its own dependency tree, so no plugin is added.
              if (!isSbt2) {
                console.log(
                  "2. Check if the plugin net.virtual-void:sbt-dependency-graph 0.10.0-RC1 can be used in the environment",
                );
              }
              console.log(
                `${isSbt2 ? 2 : 3}. Consider creating a lockfile using sbt-dependency-lock plugin. See https://github.com/stringbean/sbt-dependency-lock`,
              );
            }
            deferFailOnError(options, {
              ecosystem: "java",
              tool: "sbt",
              exitCode:
                typeof result.status === "number" ? result.status : undefined,
              command: `${SBT_CMD} ${sbtArgs.join(" ")}`,
              detail: "the sbt dependencyTree command failed",
            });
          }
          // One failing subproject (for example an unresolvable SNAPSHOT)
          // fails the combined command and would zero the whole SBOM. Retry
          // each subproject on its own and keep the trees that succeed. A rate
          // limited repository ends the retries as well: each would download
          // the same artifacts against the same 429.
          if (
            !standalonePluginFile &&
            subprojects.length > 0 &&
            (result.status !== 0 || result.error) &&
            !isBuildToolRateLimited("sbt")
          ) {
            for (const sp of subprojects) {
              const subDlFile = join(tempDir, `dl-${i}-${sp}.tmp`);
              if (safeExistsSync(subDlFile)) {
                // The combined run produced this tree before it failed.
                continue;
              }
              if (DEBUG_MODE) {
                console.log(`Retrying the sbt tree of ${sp} on its own.`);
              }
              let retryArgs;
              if (isSbt2) {
                retryArgs = [
                  ...sbtLauncherArgs,
                  "-batch",
                  "-no-colors",
                  sbt2DependencyTreeCommand([{ project: sp, file: subDlFile }]),
                ];
              } else if (useSlashSyntax) {
                retryArgs = [
                  "-batch",
                  "-no-colors",
                  "'set ThisBuild / asciiGraphWidth := 800'",
                  `"${sp}/dependencyTree / toFile ${subDlFile} --force"`,
                ];
              } else {
                continue;
              }
              sbtSpawnSync(
                SBT_CMD,
                retryArgs,
                {
                  cwd: basePath,
                  shell: isWin || !isSbt2,
                  cdxgenRawShellArgs: true,
                  env,
                },
                !isSbt2,
              );
              // The tree file is already listed for parsing, so a retry only
              // has to produce it.
              if (!safeExistsSync(subDlFile)) {
                failedSubprojects.push(sp);
              }
            }
            if (failedSubprojects.length) {
              console.log(
                `The sbt dependency trees of ${failedSubprojects.join(", ")} could not be resolved.`,
              );
            }
          }
          // Where the thin client still runs, it leaves the server it started
          // behind. A server that was running before the scan is not ours to
          // stop.
          if (isSbt2 && !sbtServerWasRunning && safeExistsSync(sbtServerFile)) {
            sbtSpawnSync(SBT_CMD, ["-batch", "-no-colors", "shutdown"], {
              cwd: basePath,
              shell: isWin,
              env,
            });
          }
          // Only a plugins.sbt cdxgen amended is restored: without a backup,
          // the cleanup removes the file as one cdxgen created.
          if (pluginAdded) {
            cleanupPlugin(basePath, pluginFile);
          }
          const sbtSubprojectRoots = [];
          for (const subDlFile of subDlFiles) {
            if (safeExistsSync(subDlFile)) {
              // The trees are temporary files that go away with the scan, so
              // the components name the build definition they were resolved
              // from instead: build.sbt, or for a build written only in
              // project/*.scala, the build.properties beside it.
              const sbtBuildFile =
                [
                  join(basePath, "build.sbt"),
                  join(basePath, "project", "build.properties"),
                ].find((f) => safeExistsSync(f)) || basePath;
              const retMap = await parseSbtTree(subDlFile, sbtBuildFile);
              if (retMap.pkgList?.length) {
                const tmpParentComponent = retMap.pkgList.splice(0, 1)[0];
                tmpParentComponent.type = "application";
                pkgList = pkgList.concat(retMap.pkgList);
                pkgList.push(tmpParentComponent);
                sbtSubprojectRoots.push(tmpParentComponent);
              }
              if (retMap.dependenciesList) {
                dependencies = mergeDependencies(
                  dependencies,
                  retMap.dependenciesList,
                  parentComponent,
                );
              }
            } else {
              if (options.failOnError || DEBUG_MODE) {
                console.log(`sbt dependencyList did not yield ${subDlFile}`);
              }
              if (options.failOnError) {
                deferFailOnError(options, {
                  ecosystem: "java",
                  tool: "sbt",
                  detail: "the sbt dependencyList output was missing",
                });
              }
            }
          }
          // Construct a synthetic root component from build.sbt name/org/version
          // that aggregates all subproject roots as its direct dependencies.
          const sbtRoot = parseSbtRootProject(basePath);
          if (sbtRoot && sbtSubprojectRoots.length > 0) {
            const rootPurl = build({
              type: "maven",
              namespace: sbtRoot.group || null,
              name: sbtRoot.name,
              version: sbtRoot.version || null,
              qualifiers: { type: "jar" } || null,
            });
            const rootComponent = {
              group: sbtRoot.group,
              name: sbtRoot.name,
              version: sbtRoot.version,
              type: "application",
              purl: rootPurl,
              "bom-ref": decodeURIComponent(rootPurl),
            };
            parentComponent = rootComponent;
            // Merged rather than appended, so the root lists every subproject
            // once, and a root project with sources of its own, whose tree is
            // the synthetic root itself, neither depends on itself nor gets a
            // second dependency entry.
            dependencies = mergeDependencies(
              dependencies,
              [
                {
                  ref: rootComponent["bom-ref"],
                  dependsOn: sbtSubprojectRoots
                    .map((c) => c["bom-ref"])
                    .filter(Boolean),
                },
              ],
              rootComponent,
            );
          } else if (sbtSubprojectRoots.length > 0 && !parentComponent) {
            parentComponent = sbtSubprojectRoots[0];
          }
          if (failedSubprojects.length && parentComponent?.name) {
            parentComponent.properties ??= [];
            parentComponent.properties.push({
              name: "cdx:sbt:failedProjects",
              value: failedSubprojects.join(", "),
            });
          }
        }

        // The trees were parsed inside the loop, so neither directory is
        // needed any more.
        safeRmSync(tempDir, { recursive: true, force: true });
        safeRmSync(tempSbtgDir, { recursive: true, force: true });
      } // else

      if (DEBUG_MODE) {
        console.log(`Found ${pkgList.length} packages`);
      }
      // Should we attempt to resolve class names
      if (options.resolveClass || options.deep) {
        const tmpjarNSMapping = await collectSbtDependencyJars(
          pkgList,
          jarNSMapping,
        );
        if (tmpjarNSMapping && Object.keys(tmpjarNSMapping).length) {
          jarNSMapping = { ...jarNSMapping, ...tmpjarNSMapping };
        }
        // sbt can store jars in the target directory
        const jarNSData = await createJarBom(path, options);
        if (jarNSData?.bomJson?.components) {
          pkgList = pkgList.concat(jarNSData?.bomJson?.components);
          jarNSMapping = {
            ...jarNSMapping,
            ...namespaceMappingOfComponents(
              jarNSData.bomJson.components,
              jarNSMapping,
            ),
          };
        }
      }
    }

    if (
      millFiles?.length &&
      isProjectToolingAllowed(options) &&
      isPackageManagerAllowed(
        "mill",
        ["bazel", "sbt", "gradle", "maven"],
        options,
      )
    ) {
      const millRootPath = dirname(millFiles[0]);
      parentComponent = createDefaultParentComponent(
        millRootPath,
        "maven",
        options,
      );
      const millCmd = getMillCommand(millRootPath, options);
      // Mill 1.0 replaced the ivyDepsTree task with showMvnDepsTree
      const millVersion = getMillVersion(millRootPath, millCmd);
      const millTreeTask =
        millVersion != null && gte(millVersion, "1.0.0")
          ? "showMvnDepsTree"
          : "ivyDepsTree";
      const millCommonArgs = [
        "--color",
        "false",
        "--disable-callgraph",
        "--disable-prompt",
        "--keep-going",
        "--silent",
      ];
      if (!["true", "1"].includes(readEnvironmentVariable("MILL_USE_SERVER"))) {
        millCommonArgs.unshift("--no-server");
      }
      const millArgs = [...millCommonArgs, `__.${millTreeTask}`];
      if (DEBUG_MODE) {
        console.log("Executing", millCmd, "in", millRootPath);
      }
      const millSpawnEnv = { ...process.env, ...coursierMirrorEnv() };
      let sresult = safeSpawnSync(millCmd, millArgs, {
        cwd: millRootPath,
        shell: isWin,
        maxBuffer: MAX_BUFFER * 10,
        env: millSpawnEnv,
      });
      noteBuildToolRateLimit("mill", commandOutputText(sresult), {
        command: `${basename(millCmd)} ${millArgs.join(" ")}`,
        exitCode:
          typeof sresult.status === "number" ? sresult.status : undefined,
      });
      if (sresult.status !== 0 || sresult.error) {
        if (options.failOnError || DEBUG_MODE) {
          console.error(
            redactPackageManagerOutput(sresult.stdout),
            redactPackageManagerOutput(sresult.stderr),
          );
        }
        deferFailOnError(options, {
          ecosystem: "java",
          tool: "mill",
          exitCode:
            typeof sresult.status === "number" ? sresult.status : undefined,
          detail: "the mill dependency tree command failed",
        });
      }
      const millResolveArgs = [
        ...millCommonArgs,
        "resolve",
        `__.${millTreeTask}`,
      ];
      if (DEBUG_MODE) {
        console.log(
          "Executing",
          millCmd,
          millResolveArgs.join(" "),
          "in",
          millRootPath,
        );
      }
      // The resolve run only lists the build's tasks and downloads nothing,
      // so it runs even after a rate limit: the trees of the modules that did
      // resolve under --keep-going are read through it.
      sresult = safeSpawnSync(millCmd, millResolveArgs, {
        cwd: millRootPath,
        shell: isWin,
        env: millSpawnEnv,
      });
      if (sresult.status !== 0 || sresult.error) {
        if (options.failOnError || DEBUG_MODE) {
          console.error(
            redactPackageManagerOutput(sresult.stdout),
            redactPackageManagerOutput(sresult.stderr),
          );
        }
        deferFailOnError(options, {
          ecosystem: "java",
          tool: "mill",
          exitCode:
            typeof sresult.status === "number" ? sresult.status : undefined,
          detail: "the mill resolve command failed",
        });
      }
      const sstdout = sresult.stdout;
      if (sstdout) {
        parentComponent.components = [];
        const modules = sstdout
          .trim()
          .split("\n")
          // Mill 1.x prints headers around the module list
          .filter((a) => a.endsWith(`.${millTreeTask}`))
          .map((a) => a.substring(0, a.lastIndexOf(".")))
          .filter((a) =>
            ["true", "1"].includes(readEnvironmentVariable("MILL_EXCLUDE_TEST"))
              ? !a.endsWith(".test")
              : true,
          );
        const moduleBomRefs = [];
        const packages = new Map();
        const relations = new Map();
        relations.set(parentComponent["bom-ref"], []);
        for (const module of modules) {
          moduleBomRefs.push(
            parseMillDependency(
              module,
              packages,
              relations,
              millRootPath,
              `${millTreeTask}.log`,
            ),
          );
        }
        for (const module of moduleBomRefs) {
          parentComponent.components.push(packages.get(module));
          relations.get(parentComponent["bom-ref"]).push(module);
          packages.delete(module);
        }
        const newDependencies = [];
        for (const [ref, dependsOn] of relations.entries()) {
          newDependencies.push({
            ref,
            dependsOn,
          });
        }
        if (DEBUG_MODE) {
          console.log(
            `Obtained ${packages.size} components and ${relations.size} dependencies from mill.`,
          );
        }
        pkgList = pkgList.concat(...packages.values());
        dependencies = mergeDependencies(
          dependencies,
          newDependencies,
          parentComponent,
        );
      }
      if (
        (!readEnvironmentVariable("MILL_SHUTDOWN_SERVER") &&
          ["true", "1"].includes(readEnvironmentVariable("MILL_USE_SERVER"))) ||
        ["true", "1"].includes(readEnvironmentVariable("MILL_SHUTDOWN_SERVER"))
      ) {
        if (DEBUG_MODE) {
          console.log("Shutting down mill server...");
        }
        const sresult = safeSpawnSync(millCmd, ["shutdown"], {
          cwd: millRootPath,
          shell: isWin,
        });
        if (sresult.status !== 0 || sresult.error) {
          if (options.failOnError || DEBUG_MODE) {
            console.error(
              redactPackageManagerOutput(sresult.stdout),
              redactPackageManagerOutput(sresult.stderr),
            );
          }
          deferFailOnError(options, {
            ecosystem: "java",
            tool: "mill",
            exitCode:
              typeof sresult.status === "number" ? sresult.status : undefined,
            detail: "shutting down the mill server failed",
          });
        }
      }
    }
    // scala-cli projects declare everything with //> using directives in
    // their sources and have none of the build files handled above.
    if (
      !pomFiles?.length &&
      !gradleFiles?.length &&
      !millFiles?.length &&
      !sbtProjects.length &&
      isPackageManagerAllowed(
        "scala-cli",
        ["bazel", "sbt", "gradle", "maven", "mill"],
        options,
      )
    ) {
      const dlist = collectScalaCliComponents(path, options);
      if (dlist?.length) {
        thoughtLog(
          `**SCALA-CLI**: Found ${dlist.length} declared dependencies.`,
        );
        pkgList = pkgList.concat(dlist);
        if (!parentComponent?.name) {
          parentComponent = createDefaultParentComponent(
            path,
            "maven",
            options,
          );
        }
      }
    }
  } catch (err) {
    if (!isDeferredFailOnError(err)) {
      throw err;
    }
    // The deferred fail-on-error abort kept everything collected so far;
    // the incomplete-result fallbacks stayed skipped.
    thoughtLog(
      "Completing the java BOM with the components collected before the deferred failure.",
    );
  } finally {
    // A build this scan ran can have started a Mill daemon of its own
    // without --no-server; stop those even when a later step failed.
    stopMillDaemons(path, millDaemonsBefore, options);
  }
  // A Scala.js build bundles npm packages: scalajs-bundler installs them
  // under target, and a bundler workspace keeps its lock file beside the
  // build. Their npm components join the BOM so module imports can be
  // attributed to them, and the project depends on the workspaces' direct
  // dependencies.
  try {
    const scalajsNpm = await collectScalaJsNpmComponents(
      path,
      pkgList,
      options,
    );
    if (scalajsNpm.components.length) {
      pkgList = pkgList.concat(scalajsNpm.components);
      const npmEdges = [...scalajsNpm.dependencies];
      if (parentComponent?.["bom-ref"] && scalajsNpm.roots.length) {
        npmEdges.push({
          ref: parentComponent["bom-ref"],
          dependsOn: scalajsNpm.roots,
        });
      }
      dependencies = mergeDependencies(dependencies, npmEdges, parentComponent);
    }
  } catch (err) {
    if (DEBUG_MODE) {
      console.log("Unable to collect the Scala.js npm dependencies", err);
    }
  }
  // Deduplication and metadata belong to whatever was collected, so they run
  // on the deferred path too.
  pkgList = trimComponents(pkgList);
  // A library the build tool reported and a jar on disk named again is one
  // component, wherever the jar scan spelled it differently. The jar
  // namespace map follows the purls the merge settled on.
  const scalaMerge = mergeScalaDuplicateComponents(pkgList, dependencies);
  pkgList = scalaMerge.components;
  dependencies = scalaMerge.dependencies;
  jarNSMapping = rekeyNamespaceMapping(jarNSMapping, scalaMerge.purlMap);
  // --deep collects namespaces; it does not opt in to remote licence lookups,
  // which FETCH_LICENSE controls. The project's own modules are never looked
  // up remotely: they are not published.
  pkgList = await getMvnMetadata(pkgList, jarNSMapping, false, {
    skipPurls: ownComponentRefs(parentComponent),
  });
  // The verification file is the last enrichment, after getMvnMetadata has
  // hashed the jars of the local cache: a digest of the artifact itself is
  // the stronger claim, so the recorded digests only fill the algorithms a
  // component still lacks, and a differing digest of the same algorithm is
  // flagged, never applied. Whatever source found the component keeps the
  // identity evidence of that source.
  if (gradleVerificationFile) {
    const verificationMetadata = gradleVerification();
    if (verificationMetadata) {
      const enrichedCount = applyGradleVerificationMetadata(
        pkgList,
        verificationMetadata,
        gradleVerificationFile,
      );
      if (enrichedCount) {
        thoughtLog(
          `Enriched ${enrichedCount} component(s) with the checksums that ${gradleVerificationFile} records.`,
        );
      }
      // Whether Gradle verified metadata and signatures is a fact about the
      // whole build, so it lands on the primary component. Only the flags
      // the file actually writes are emitted.
      const { configuration } = verificationMetadata;
      if (parentComponent && Object.keys(parentComponent).length) {
        const parentProperties = parentComponent.properties || [];
        if (
          configuration.verifyMetadata !== undefined &&
          !parentProperties.some((p) => p.name === "cdx:gradle:verifyMetadata")
        ) {
          parentProperties.push({
            name: "cdx:gradle:verifyMetadata",
            value: String(configuration.verifyMetadata),
          });
        }
        if (
          configuration.verifySignatures !== undefined &&
          !parentProperties.some(
            (p) => p.name === "cdx:gradle:verifySignatures",
          )
        ) {
          parentProperties.push({
            name: "cdx:gradle:verifySignatures",
            value: String(configuration.verifySignatures),
          });
        }
        if (parentProperties.length) {
          parentComponent.properties = parentProperties;
        }
      }
    }
  }
  return buildBomNSData(options, pkgList, "maven", {
    src: path,
    nsMapping: jarNSMapping,
    dependencies,
    parentComponent,
    tools,
  });
}
