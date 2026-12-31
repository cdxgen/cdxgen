import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import process from "node:process";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { readRegularTextFile } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { compareCodeUnits } from "../core/compare.js";
import {
  getAllFiles,
  getTmpDir,
  isStandardStreamPath,
  MAX_BUFFER,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteChunksSync,
  safeWriteSync,
} from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { resolvePluginSourceDir } from "../core/pluginRun.js";
import {
  hasInlineCredential,
  sanitizeBomPropertyValue,
} from "../core/propertySanitizer.js";
import { printToolOutput } from "../core/toolOutput.js";
import { recordAlgorithmArgument } from "../inventory/cryptoAgility.js";
import { applyAlgorithmProperties } from "../inventory/cryptoAlgorithmFamily.js";
import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import {
  applyCryptoReach,
  callFrame,
  frameFile,
  indexCallEdges,
  reachOfSites,
  walkCallGraph,
} from "../inventory/cryptoReach.js";
import { appendUnique } from "../inventory/depsUtils.js";
import {
  appendCryptoOccurrence,
  createOccurrenceEvidence,
} from "../inventory/evidenceUtils.js";
import { jcaAlgorithmContext } from "../inventory/jcaAlgorithms.js";
import {
  gradleCacheRoots,
  mavenLocalRepositories,
} from "../inventory/jvmLocalRepos.js";
import { occurrenceLocationKey } from "../inventory/occurrenceKey.js";
import { resolvePluginBinary } from "../inventory/plugins.js";
import {
  parsePurlLoose,
  tryBuildPurl,
  tryParsePurl,
} from "../inventory/purl.js";
import { operatorNamedSliceFiles } from "../inventory/sliceFileOptions.js";
import { createLibraryPurlResolver } from "./libraryPurls.js";
import {
  addMemorySafetyEvidence,
  readMemorySafetyFindings,
} from "./memorySafety.js";

/**
 * kosi — JS bridge to the Kotlin-native evidence binary (thirdparty/kosi in
 * cdxgen-plugins-bin). This module is the ONLY place that spawns kosi. It
 * follows the cdxrs discipline: no failure mode may abort SBOM generation.
 * A missing binary, a non-zero exit, a timeout or CDXGEN_KOSI_DISABLE logs
 * once and returns undefined so callers keep the plain JS evidence.
 *
 * The consumed report is kosi's `analyze` JSON (schema kosi/1): usages[],
 * callGraph, dataFlow.slices[], crypto and services[]; the attribute
 * contract is thirdparty/kosi/JSON_ATTRIBUTE_REFERENCE.md.
 */

const KOTLIN_LANGUAGES = new Set(["kotlin", "kt", "kotlin-lang"]);

/** Longest wait for a kosi analyze run. Large repos degrade, not hang. */
const DEFAULT_TIMEOUT_MS = 15 * 60_000;

/**
 * Drops one leading quote and every trailing quote from a kosi module name.
 *
 * The name comes straight from the scanned settings file and may be long, so
 * this is a linear scan: a regex with an unanchored trailing quote run would
 * backtrack over every quote run inside the name.
 *
 * @param {string} name Module name as reported by kosi.
 * @returns {string} Name without the Gradle quote literals.
 */
function stripGradleQuotes(name) {
  const start = name[0] === "'" || name[0] === '"' ? 1 : 0;
  let end = name.length;
  while (end > start && (name[end - 1] === "'" || name[end - 1] === '"')) {
    end--;
  }
  return name.slice(start, end);
}

/**
 * Builds the workspace component candidate for one kosi module.
 *
 * kosi derives module names from Gradle settings files, so a quoted literal
 * (rootProject.name = 'KotlinGoat') rides into the reported purl. A purl
 * cdx-purl rejects anchors nothing and must not reach the BOM: keep the
 * reported purl when it parses, rebuild one from the cleaned coordinates
 * when it does not, and return undefined when neither works.
 *
 * @param {Object|undefined} workspaceModule One entry of kosi's modules[].
 * @returns {Object|undefined} Component candidate with a valid purl, or undefined.
 */
export function kosiWorkspaceComponent(workspaceModule) {
  if (!workspaceModule?.purl) {
    return undefined;
  }
  // The version is read through the purl parser: cutting the text after `@`
  // kept its escaping (`1.0.0%2Bbuild`) and any `?type=jar` qualifiers.
  const version =
    parsePurlLoose(workspaceModule.purl)?.version || "unspecified";
  const cleanName = stripGradleQuotes(workspaceModule.name || "");
  const purl =
    tryParsePurl(workspaceModule.purl) ||
    tryBuildPurl({ type: "generic", name: cleanName, version });
  if (!purl) {
    return undefined;
  }
  return {
    type: "application",
    name: cleanName || workspaceModule.name,
    version,
    purl,
    "bom-ref": decodeURIComponent(purl),
  };
}

export function isKosiKotlinLanguage(language) {
  return KOTLIN_LANGUAGES.has(String(language || "").toLowerCase());
}

/**
 * True when kosi is disabled by CDXGEN_KOSI_DISABLE (1/all/true) or --no-kosi.
 * The check happens before any binary resolution so a disabled run never
 * even looks for the plugin.
 */
export function kosiDisabled() {
  const raw = (
    readEnvironmentVariable("CDXGEN_KOSI_DISABLE") || ""
  ).toLowerCase();
  if (raw === "1" || raw === "true" || raw === "all") {
    return true;
  }
  return process.argv.includes("--no-kosi");
}

/**
 * Resolve the kosi command: KOSI_CMD wins (may be a native binary or the
 * kosi-all.jar), then the bundled plugin binary.
 */
function kosiCommand() {
  const cmd = resolvePluginBinary("kosi");
  if (!cmd) {
    return undefined;
  }
  if (cmd.endsWith(".jar")) {
    return { cmd: "java", args: ["-Djava.awt.headless=true", "-jar", cmd] };
  }
  return { cmd, args: [] };
}

/** A classpath report larger than this is not one a build tool wrote. */
const MAX_CLASSPATH_FILE_BYTES = 8 * 1024 * 1024;

function realPathOrUndefined(path) {
  try {
    return realpathSync(path);
  } catch (_err) {
    return undefined;
  }
}

/**
 * The `<classpathentry ...>` tags of an Eclipse .classpath. Tags are found by
 * index, so an unterminated tag ends the scan instead of being retried from
 * every later tag start.
 *
 * @param {string} text Contents of the .classpath file
 * @returns {string[]} The tags, each from `<` to `>`
 */
function eclipseClasspathTags(text) {
  const marker = "<classpathentry";
  const tags = [];
  let start = text.indexOf(marker);
  while (start !== -1) {
    const end = text.indexOf(">", start);
    if (end === -1) {
      break;
    }
    const next = text[start + marker.length];
    if (next === "/" || next === ">" || /\s/.test(next)) {
      tags.push(text.slice(start, end + 1));
    }
    start = text.indexOf(marker, end);
  }
  return tags;
}

/**
 * The jar paths the project lists for kosi's `file` strategy: the lines of
 * classpath.txt and the `lib` entries of an Eclipse .classpath at the root.
 */
function listedClasspathEntries(projectDir) {
  const entries = [];
  const classpathTxt =
    readRegularTextFile(
      join(projectDir, "classpath.txt"),
      MAX_CLASSPATH_FILE_BYTES,
      projectDir,
    ) || "";
  for (const line of classpathTxt.split(/\r?\n/)) {
    const entry = line.trim();
    if (entry && !entry.startsWith("#")) {
      entries.push(entry);
    }
  }
  const eclipseClasspath =
    readRegularTextFile(
      join(projectDir, ".classpath"),
      MAX_CLASSPATH_FILE_BYTES,
      projectDir,
    ) || "";
  for (const tag of eclipseClasspathTags(eclipseClasspath)) {
    if (!/\skind\s*=\s*["']lib["']/.test(tag)) {
      continue;
    }
    const path = tag.match(/\spath\s*=\s*(?:"([^"]*)"|'([^']*)')/);
    if (path?.[1] || path?.[2]) {
      entries.push(path[1] || path[2]);
    }
  }
  return entries;
}

/**
 * The jars of kosi's `jars` strategy: libs/ of the root and of every Gradle
 * module, a directory with its own build script.
 */
function libsDirectoryJars(projectDir) {
  return getAllFiles(projectDir, "**/libs/*.jar").filter((jar) => {
    const moduleDir = dirname(dirname(jar));
    return (
      moduleDir === projectDir ||
      safeExistsSync(join(moduleDir, "build.gradle")) ||
      safeExistsSync(join(moduleDir, "build.gradle.kts"))
    );
  });
}

/**
 * Builds the classpath arguments shared by the kosi runs over one project.
 *
 * Left to its default `auto` strategy, kosi reads the jar paths itself from
 * classpath.txt, .classpath and libs/ in the analysed tree, opens each one,
 * absolute paths, `..` and symbolic links included, and with --deps lowers
 * the classes it finds there into the report, which ends up in the BOM. Those
 * files belong to the project being scanned, so cdxgen reads them in the same
 * order, keeps only the entries whose real path lies inside the project or
 * inside the Maven and Gradle caches of the user running it (where a build
 * tool's classpath report points), and hands kosi that list in a file of its
 * own. Without any, kosi is pinned to its offline cache lookup so that it
 * never falls back to reading the tree's files itself.
 *
 * @param {string} projectDir Absolute directory being analyzed.
 * @param {string} tempDir Directory cdxgen created for this run.
 * @returns {string[]} kosi arguments.
 */
function kosiClasspathArgs(projectDir, tempDir) {
  const roots = [projectDir, ...mavenLocalRepositories(), ...gradleCacheRoots()]
    .map(realPathOrUndefined)
    .filter(Boolean);
  const confine = (entries) => {
    const jars = new Set();
    for (const entry of entries) {
      const real = realPathOrUndefined(resolve(projectDir, entry));
      if (real && roots.some((root) => isPathInsideProject(real, root))) {
        jars.add(real);
      } else if (DEBUG_MODE) {
        console.log(
          `kosi: ignoring classpath entry outside the project: ${entry}`,
        );
      }
    }
    return [...jars];
  };
  let jars = confine(listedClasspathEntries(projectDir));
  if (!jars.length) {
    jars = confine(libsDirectoryJars(projectDir));
  }
  if (jars.length) {
    const classpathFile = join(tempDir, "classpath.txt");
    safeWriteSync(classpathFile, `${jars.join("\n")}\n`);
    if (safeExistsSync(classpathFile)) {
      return ["--classpath-file", classpathFile];
    }
  }
  return ["--classpath-strategy", "cache"];
}

/**
 * Builds the kosi argv for one analyze mode.
 */
function kosiArgs(
  kosi,
  src,
  outputFile,
  dataflowMode,
  classpathArgs,
  rootArgs = [],
) {
  return [
    ...kosi.args,
    "analyze",
    "--backend",
    "resolved",
    "--dataflow",
    dataflowMode,
    "--deps",
    "--endpoint-sources",
    "--dir",
    resolve(src),
    "--out",
    outputFile,
    ...classpathArgs,
    ...rootArgs,
  ];
}

function runKosi(kosi, src, args, outputFile, options) {
  const result = safeSpawnSync(kosi.cmd, args, {
    cwd: resolve(src),
    shell: false,
    timeout: options.kosiTimeoutMs || DEFAULT_TIMEOUT_MS,
  });
  if (result?.status !== 0 || !safeExistsSync(outputFile)) {
    reportMessage(
      "CDX1909",
      {
        tool: "kosi",
        path: src,
        reason: `exit status ${result?.status ?? "unknown"} and no report`,
      },
      { ecosystem: "java", subject: src },
    );
    printToolOutput(options, result?.stdout, result?.stderr);
    return undefined;
  }
  // The report is helper output about scanned content, written to a file
  // only because kosi is started with --out: hold it to the same bound
  // safeSpawnSync puts on a helper's stdout. kosi repeats the module purl,
  // which carries rootProject.name, in every usages[] row, so a small tree
  // with a long name and many call sites makes a report hundreds of MB
  // large that the parse of two passes cannot fit in the default heap.
  const reportBytes = statSync(outputFile).size;
  if (reportBytes > MAX_BUFFER) {
    reportMessage(
      "CDX1909",
      {
        tool: "kosi",
        path: src,
        reason: `the report is above the ${MAX_BUFFER} byte limit of CDXGEN_MAX_BUFFER`,
      },
      { ecosystem: "java", subject: src },
    );
    return undefined;
  }
  return JSON.parse(readFileSync(outputFile, "utf-8"));
}

/** The file at a path, without following a link, or undefined. */
function lstatOrUndefined(path) {
  try {
    return lstatSync(path);
  } catch (_err) {
    return undefined;
  }
}

/** Whether a regular file at the path is a report kosi wrote. */
function holdsKosiReport(path) {
  const stats = lstatOrUndefined(path);
  if (!stats?.isFile() || stats.size > MAX_BUFFER) {
    return false;
  }
  try {
    return JSON.parse(readFileSync(path, "utf-8"))?.tool?.name === "kosi";
  } catch (_err) {
    return false;
  }
}

/**
 * Decide where this run keeps kosi's raw report, and remove the report an
 * earlier run kept there, so that a failed run leaves none to be taken for its
 * own.
 *
 * Nothing is kept unless --semantics-slices-file names a path other than the
 * default: kosi evidence runs leave no file behind otherwise. The named path
 * is used unless it holds something kosi did not write, such as a golem report
 * or an atom slice, in which case the report goes beside it under
 * `kotlin-<name>`.
 *
 * @param {Object} options Run options carrying `semanticsSlicesFile`.
 * @returns {string|undefined} Absolute path for the report.
 */
function claimKosiReportPath(options) {
  if (!operatorNamedSliceFiles(options).includes("semanticsSlicesFile")) {
    return undefined;
  }
  const named = resolve(options.semanticsSlicesFile);
  const candidates = [named, join(dirname(named), `kotlin-${basename(named)}`)];
  try {
    for (const path of candidates.filter(holdsKosiReport)) {
      safeRmSync(path, { force: true });
    }
  } catch (err) {
    reportMessage(
      "CDX1911",
      { tool: "kosi", path: "its usual place", reason: err.message },
      { ecosystem: "java" },
    );
  }
  // A link is replaced by the write and never followed, and an empty file
  // holds nobody's report.
  const free = candidates.find((path) => {
    const stats = lstatOrUndefined(path);
    return !stats?.isFile() || !stats.size || holdsKosiReport(path);
  });
  if (!free) {
    reportMessage(
      "CDX1911",
      {
        tool: "kosi",
        path: candidates.join(" and "),
        reason: "they hold other files",
      },
      { ecosystem: "java" },
    );
  } else if (free !== named) {
    console.log(
      `kosi: '${named}' holds another report, so kosi's is kept at '${free}'.`,
    );
  }
  return free;
}

/**
 * Copy kosi's report to the path claimKosiReportPath() chose. The report is
 * renamed into place once complete, so no truncated file is left behind.
 */
function keepKosiReport(durablePath, outputFile) {
  try {
    const data = readFileSync(outputFile);
    const stats = lstatOrUndefined(durablePath);
    // A stream or device, such as /dev/stdout, is written to and not replaced
    if (
      isStandardStreamPath(durablePath) ||
      (stats && !stats.isFile() && !stats.isSymbolicLink())
    ) {
      safeWriteSync(durablePath, data);
    } else {
      safeWriteChunksSync(durablePath, [data]);
    }
  } catch (err) {
    reportMessage(
      "CDX1911",
      { tool: "kosi", path: durablePath, reason: err.message },
      { ecosystem: "java", subject: durablePath },
    );
  }
}

/**
 * Orchestrates the kosi runs over src and returns the parsed reports: one
 * `all` pass (every slice kind, dependency tier) and one `reachable` pass
 * (call-graph reachability from the roots). The analysis is read-only and
 * offline: kosi never executes the project's build. The jars that a
 * classpath.txt beside the sources (the documented build-tool report), an
 * Eclipse .classpath or a libs/ directory name are passed on when they
 * resolve into the project or into the local Maven and Gradle caches.
 *
 * kosi writes its reports into a temporary directory that is removed after
 * parsing. When `options.semanticsSlicesFile` names a path other than the
 * default, the report of the `all` pass is kept there, as described at
 * claimKosiReportPath(), for tools that read the call graph, data-flow slices
 * and endpoints the BOM carries only in part.
 *
 * @param {string} src Directory to analyze.
 * @param {Object} options Configuration options.
 * @returns {Object|undefined} { report, reachableReport } or undefined.
 */
export function analyzeKosiProject(src, options = {}) {
  // Claimed before anything can fail, to clear an earlier run's report
  const durablePath = claimKosiReportPath(options);
  if (kosiDisabled()) {
    console.log(
      "kosi: disabled via CDXGEN_KOSI_DISABLE; skipping the Kotlin native evidence.",
    );
    return undefined;
  }
  const kosi = kosiCommand();
  if (!kosi) {
    console.log(
      "kosi: plugin binary not found; skipping the Kotlin native evidence.",
    );
    return undefined;
  }
  // cdxgen may run with its working directory already inside the project
  // while the source argument is relative to a repository root; a plain
  // resolve would join the two into a directory that does not exist.
  const analysisDir = resolvePluginSourceDir(src, [
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "classpath.txt",
  ]);
  const tempDir = safeMkdtempSync(join(getTmpDir(), "kosi-"));
  try {
    const classpathArgs = kosiClasspathArgs(analysisDir, tempDir);
    const outputFile = join(tempDir, "kosi-all.json");
    const allArgs = kosiArgs(
      kosi,
      analysisDir,
      outputFile,
      "all",
      classpathArgs,
      // The call graph follows calls from its roots only, so the handlers are
      // roots too: a call stack can then start at a route. The reachable pass
      // keeps the default, which is what "reachable from the roots" means.
      ["--roots", "main", "--roots", "handlers"],
    );
    if (DEBUG_MODE) {
      console.log("Executing", kosi.cmd, allArgs.join(" "));
    }
    const report = runKosi(kosi, analysisDir, allArgs, outputFile, options);
    if (!report) {
      return undefined;
    }
    if (durablePath) {
      keepKosiReport(durablePath, outputFile);
    }
    // The reachable pass answers a different question (call-graph
    // reachability from the roots): its slice set is the intersection
    // with that reachability, so its evidence is a strict subset of the
    // all-pass's. Losing it would silently drop the filtered evidence,
    // so a failure here names itself but keeps the all-pass evidence.
    const reachableFile = join(tempDir, "kosi-reachable.json");
    const reachableArgs = kosiArgs(
      kosi,
      analysisDir,
      reachableFile,
      "reachable",
      classpathArgs,
    );
    const reachableReport = runKosi(
      kosi,
      analysisDir,
      reachableArgs,
      reachableFile,
      options,
    );
    return { report, reachableReport };
  } catch (error) {
    reportMessage(
      "CDX1909",
      { tool: "kosi", path: analysisDir, reason: error.message },
      { ecosystem: "java", subject: analysisDir },
    );
    if (DEBUG_MODE) {
      console.error("kosi: analyze failed", error);
    }
    return undefined;
  } finally {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
}

function mergeSetMap(into, from) {
  for (const [key, values] of Object.entries(from || {})) {
    for (const value of values) {
      addSetValue(into, key, value);
    }
  }
}

function mergeFramesMap(into, from) {
  for (const [key, frames] of Object.entries(from || {})) {
    into[key] ??= [];
    into[key].push(...frames);
  }
}

function mergePropertiesMap(into, from) {
  for (const [key, properties] of Object.entries(from || {})) {
    into[key] ??= [];
    for (const property of properties) {
      appendUniqueProperty(into[key], property.name, property.value);
    }
  }
}

/**
 * Merges the reachable pass's evidence into the all pass's maps, mutating
 * the first argument.
 *
 * The reachable pass keeps the slices that the call graph reaches from the
 * roots, so a component with a slice there is reached, and that is what the
 * pass adds. Its imports, usages and library calls are those of the all pass
 * and say nothing about reach.
 */
export function mergeKosiEvidence(all, reachable) {
  if (!reachable) {
    return all;
  }
  for (const purl of reachable.dataFlowPurls || []) {
    addPropertyValue(
      all.componentPropertiesMap,
      purl,
      "cdx:kosi:reachableFromRoots",
      "true",
    );
  }
  mergeSetMap(all.purlLocationMap, reachable.purlLocationMap);
  mergeFramesMap(all.dataFlowFrames, reachable.dataFlowFrames);
  mergePropertiesMap(
    all.componentPropertiesMap,
    reachable.componentPropertiesMap,
  );
  for (const component of reachable.cryptoComponents || []) {
    appendUnique(all.cryptoComponents, componentRefKey, component);
  }
  return all;
}

const componentRefKey = (component) => component?.["bom-ref"];

const propertyKey = (property) =>
  JSON.stringify([property?.name, property?.value]);

const serviceOccurrenceKey = (occurrence) =>
  `${occurrence?.location?.path}#${occurrence?.location?.line}#${occurrence?.location?.column}`;

function appendUniqueProperty(properties, name, value) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  appendUnique(properties, propertyKey, { name, value: String(value) });
}

function addSetValue(map, key, value) {
  if (!key || !value) {
    return;
  }
  map[key] ??= new Set();
  map[key].add(value);
}

function addPropertyValue(map, key, name, value) {
  if (!key || value === undefined || value === null || value === "") {
    return;
  }
  map[key] ??= [];
  appendUniqueProperty(map[key], name, value);
}

function positionLocation(position) {
  if (!position?.filename) {
    return undefined;
  }
  return occurrenceLocationKey(position.filename, position.line);
}

/**
 * Index the components by name. kosi names jars from an offline classpath as
 * pkg:generic/<file>@<v> (thirdparty/kosi/JSON_ATTRIBUTE_REFERENCE.md), and
 * those join the resolved component by name: "timber-5.0.1" is timber.
 */
function createNameIndex(components = []) {
  const nameIndex = new Map();
  for (const component of components) {
    if (!component?.purl || !component.name) {
      continue;
    }
    nameIndex.set(String(component.name).toLowerCase(), component.purl);
    const artifact = String(component.purl).match(
      /^pkg:[^/]+\/[^/]+\/([^/@?]+)@/,
    );
    if (artifact && !nameIndex.has(artifact[1].toLowerCase())) {
      nameIndex.set(artifact[1].toLowerCase(), component.purl);
    }
  }
  return nameIndex;
}

/**
 * The offline-analysis join: a pkg:generic purl resolves through the name
 * index (exact, then with a trailing version stripped). Unresolved purls
 * stay unresolved — no purl is invented.
 */
function resolveLoosePurl(purl, nameIndex) {
  if (!purl?.startsWith("pkg:generic/")) {
    return undefined;
  }
  let candidate = purl.slice("pkg:generic/".length).split("@")[0].split("?")[0];
  candidate = decodeURIComponent(candidate).toLowerCase();
  const hit = nameIndex.get(candidate);
  if (hit) {
    return hit;
  }
  const stripped = candidate.replace(/-v?\d+(?:\.\d+)*$/u, "");
  return stripped === candidate ? undefined : nameIndex.get(stripped);
}

/**
 * Create the function that finds the BOM components kosi means by a purl.
 * kosi reads versions from build files, so evidence for a library belongs to
 * every version of it that the BOM holds.
 */
function createKosiPurlResolver(components) {
  const resolveLibrary = createLibraryPurlResolver(components);
  const nameIndex = createNameIndex(components);
  return (purl) => {
    const purls = resolveLibrary(purl);
    return purls.length
      ? purls
      : resolveLibrary(resolveLoosePurl(purl, nameIndex));
  };
}

function frameFromNode(node = {}) {
  if (!node.filePath) {
    return undefined;
  }
  return {
    package: node.modulePath || node.purl || "",
    module: node.kind || "",
    function: node.name || "",
    line: node.position?.line || undefined,
    column: node.position?.column || undefined,
    fullFilename: node.filePath,
  };
}

/**
 * P24: kosi's per-slice `frames[]` are the named hops —
 * (function, file, line, role), source first, sink last, with the
 * callee-internal hops spliced in at every summary boundary. They are a
 * BETTER callstack than the node-derived one (every hop names its
 * function, not just its register), so they are preferred whenever the
 * report carries them; the node walk stays as the pre-P24 fallback.
 */
function framesFromSlice(slice) {
  if (!Array.isArray(slice.frames) || !slice.frames.length) {
    return undefined;
  }
  const frames = [];
  for (const frame of slice.frames) {
    if (!frame?.file) {
      continue;
    }
    frames.push({
      package: "",
      module: frame.role || "",
      function: frame.function || "",
      line: frame.line || undefined,
      column: undefined,
      fullFilename: frame.file,
    });
  }
  return frames.length ? frames : undefined;
}

function frameLocationKey(frame) {
  if (!frame?.fullFilename) {
    return undefined;
  }
  return `${frame.fullFilename}#${frame.line || ""}#${frame.column || ""}`;
}

function dedupeFrames(frames = []) {
  const seen = new Set();
  const out = [];
  for (const frame of frames) {
    const key = frameLocationKey(frame);
    if (!key || seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(frame);
  }
  return out;
}

function addFrame(dataFlowFrames, purl, frame) {
  if (!purl || !frame) {
    return;
  }
  dataFlowFrames[purl] ??= [];
  dataFlowFrames[purl].push([frame]);
}

function cryptoBomRef(kind, name, detail) {
  return `crypto/kosi/${kind}/${encodeURIComponent(name)}@${encodeURIComponent(detail || name)}`;
}

/**
 * kosi's exit contract (kosi-cli Main.kt): `analyze` exits 0 whenever a
 * report was written — a degraded run (budget trip, callgraph-failed, even
 * ERROR-severity diagnostics) is DATA in the report, printed to stderr but
 * never a crash. A non-zero exit means usage error or an uncaught failure,
 * and in both cases no report file exists. So runKosi's discard on
 * status !== 0 never throws away a partial report — there is never one to
 * throw away — and a report that made it this far is always the complete
 * record of what kosi did, degradations included. Those degradations are
 * joined onto the BOM below; before that they stopped at the report and a
 * half-read repository produced a BOM indistinguishable from a fully-read
 * one (the same defect kosi itself was fixed for, one layer up).
 */
function aggregateDiagnostics(kosiReport = {}) {
  const byCode = new Map();
  for (const diagnostic of kosiReport.diagnostics || []) {
    if (!diagnostic?.code) {
      continue;
    }
    // An entry without a count is one event (no-sources); a counted entry
    // carries its own multiplicity (resolution-errors per file, count =
    // errors in it), so the sum is the population the code affected.
    const entry = byCode.get(diagnostic.code) ?? { count: 0, error: false };
    entry.count += diagnostic.count ?? 1;
    // Severity is the half a bare count cannot carry. `callgraph-failed`
    // is an ERROR — the call graph is ABSENT from the report — while
    // `resolution-errors` is a warning about imperfect typing on a run
    // that otherwise completed. Published as one count each, they read
    // alike, and a consumer sorting by count reads the warning as the
    // bigger problem. Error wins for a code once any entry carries it.
    entry.error = entry.error || diagnostic.severity === "error";
    byCode.set(diagnostic.code, entry);
  }
  return byCode;
}

function addMetadataProperties(properties, kosiReport = {}) {
  appendUniqueProperty(
    properties,
    "cdx:kosi:schemaVersion",
    kosiReport.schemaVersion,
  );
  appendUniqueProperty(
    properties,
    "cdx:kosi:toolVersion",
    kosiReport.tool?.version,
  );
  appendUniqueProperty(
    properties,
    "cdx:kosi:kotlinVersion",
    kosiReport.runtime?.kotlinVersion,
  );
  // Signals are counted at the BOM level as well as attached to components,
  // because one of them cannot be attached: a cinterop `.def` file carries no
  // purl — it is not a module source — and attaching it to nothing would make
  // a real finding disappear between the report and the BOM.
  const signals = kosiReport.securitySignals || [];
  if (signals.length) {
    appendUniqueProperty(
      properties,
      "cdx:kosi:securitySignalCount",
      String(signals.length),
    );
    for (const code of Array.from(
      new Set(signals.map((signal) => signal?.code).filter(Boolean)),
    ).sort()) {
      appendUniqueProperty(properties, "cdx:kosi:securitySignal", code);
    }
  }
  const stats = kosiReport.stats || {};
  // A run kosi itself marked incomplete. `no-jdk` means the resolved tier
  // attached no JDK, so every `java.*` symbol resolved to nothing;
  // `kotlin-version` means a version mismatch coincided with heavy
  // resolution fallout. Either way the counts below are not facts about the
  // code, and a BOM that carries the counts without the caveat is the
  // failure this property exists to prevent.
  if (stats.degraded) {
    appendUniqueProperty(properties, "cdx:kosi:degraded", stats.degraded);
  }
  if ((stats.sliceCount ?? 0) > 0) {
    appendUniqueProperty(properties, "cdx:kosi:sliceCount", stats.sliceCount);
  }
  if ((stats.crossDependencySliceCount ?? 0) > 0) {
    appendUniqueProperty(
      properties,
      "cdx:kosi:crossDependencySliceCount",
      stats.crossDependencySliceCount,
    );
  }
  const dataFlowStats = kosiReport.dataFlow?.stats || {};
  if ((dataFlowStats.bytecodeSummaries ?? 0) > 0) {
    appendUniqueProperty(
      properties,
      "cdx:kosi:bytecodeSummariesApplied",
      dataFlowStats.bytecodeSummaries,
    );
  }
  // Source coverage: discovery against what is on disk, published WITH its
  // denominators (kosi's own rule — a rate without its denominator is not a
  // result). The `source-coverage-gap` diagnostic fires on nonTestRatio;
  // the numbers let a consumer judge runs the threshold stayed silent on.
  const coverage = stats.sourceCoverage;
  if (coverage) {
    appendUniqueProperty(
      properties,
      "cdx:kosi:sourceCoverageDiscovered",
      coverage.discovered,
    );
    appendUniqueProperty(
      properties,
      "cdx:kosi:sourceCoveragePresent",
      coverage.present,
    );
    appendUniqueProperty(
      properties,
      "cdx:kosi:sourceCoverageTestPresent",
      coverage.testPresent,
    );
    appendUniqueProperty(
      properties,
      "cdx:kosi:sourceCoverageRatio",
      coverage.ratio,
    );
    appendUniqueProperty(
      properties,
      "cdx:kosi:sourceCoverageNonTestRatio",
      coverage.nonTestRatio,
    );
  }
  // Every degradation kosi suffered, named by its diagnostic code and
  // counted. Silence here was the join losing the caveat: an endpoint kosi
  // explicitly marked unread (endpoint-unsubstantiated), a budget trip
  // (analysis-time-budget, rss-budget), a coverage gap — none of it reached
  // the BOM, so the SaaSBOM's services and the metadata read exactly like a
  // fully-analysed run's.
  const diagnostics = aggregateDiagnostics(kosiReport);
  for (const [code, entry] of diagnostics) {
    appendUniqueProperty(
      properties,
      `cdx:kosi:diagnostic:${code}`,
      entry.count,
    );
  }
  // Which of those codes were ERRORS, in one property a consumer can read
  // without knowing kosi's diagnostic vocabulary. An error means a piece of
  // the analysis is ABSENT from this report (the call graph crashed, a file
  // could not be read), not merely imperfect — and that is the difference a
  // per-code count on its own cannot express.
  const errorCodes = [...diagnostics]
    .filter(([, entry]) => entry.error)
    .map(([code]) => code)
    .sort();
  if (errorCodes.length) {
    appendUniqueProperty(
      properties,
      "cdx:kosi:diagnosticErrors",
      errorCodes.join(","),
    );
  }
}

// A callee path as kosi spells one (`Req.url.build`, `b.v!!.uppercase`,
// `File::class.java.getName`): identifier segments only, each optionally
// non-null asserted, joined by `.` or `::`.
const KOSI_CALLEE_PATH =
  /^[\p{L}_$][\p{L}\p{N}_$]*(?:!!)?(?:(?:\.|::)[\p{L}_$][\p{L}\p{N}_$]*(?:!!)?)*$/u;

/**
 * The callstack function name of one usage. kosi spells a receiver that is
 * neither a name nor a call as its source text (`"s3cret".toCharArray`,
 * `4111111111111111L.toString`, `xs["k"]!!.trim`), so `name` can carry a
 * literal hard-coded in the scanned code, such as a keystore password, an
 * HMAC key or a URL with userinfo. Only a plain callee path is published;
 * anything else is named by its bare callee (`simpleName`) alone.
 *
 * @param {Object} usage One entry of the kosi report's usages
 * @returns {string} Function name for the callstack frame
 */
function usageFunctionName(usage = {}) {
  const name = usage.name || "";
  if (KOSI_CALLEE_PATH.test(name)) {
    return name;
  }
  const simpleName = usage.simpleName || "";
  return KOSI_CALLEE_PATH.test(simpleName) ? simpleName : "";
}

/**
 * Occurrence evidence of the usages, for the module whose code has the usage
 * and for the library it refers to when kosi names that in `libraryPurl`. This
 * is how an annotation, a type or an object of a library is seen as used. A
 * library gets one frame for each line, also when a call is on it.
 */
function addUsageEvidence(
  kosiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
) {
  for (const usage of kosiReport.usages || []) {
    const location = positionLocation(usage.position);
    const frame = {
      package: usage.purl || "",
      module: usage.kind || "",
      function: usageFunctionName(usage),
      line: usage.position?.line || undefined,
      column: usage.position?.column || undefined,
      fullFilename: usage.position?.filename,
    };
    const users = resolvePurls(usage.purl);
    for (const purl of users) {
      addSetValue(purlLocationMap, purl, location);
      addFrame(dataFlowFrames, purl, frame);
    }
    for (const purl of resolvePurls(usage.libraryPurl)) {
      if (users.includes(purl) || purlLocationMap[purl]?.has(location)) {
        continue;
      }
      addSetValue(purlLocationMap, purl, location);
      addFrame(dataFlowFrames, purl, {
        ...frame,
        module: usage.usageKind || "",
      });
    }
  }
}

/**
 * Callstack, reachability and data-flow evidence from the slices: each
 * slice's trace walks source -> sink; the frames are the callstack, kosi's
 * per-slice `pathKind` says what that trace IS (complete | partial |
 * symbol-only), and the rule identities are the data-flow classification.
 * Reachability is not here: `addReachEvidence` reads it from the call graph and
 * `mergeKosiEvidence` from the slices that the reachable pass keeps.
 *
 * @returns {string[]} The component purls that a slice names
 */
function addDataFlowEvidence(
  kosiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
  componentPropertiesMap,
) {
  const dataFlow = kosiReport.dataFlow || {};
  const nodeMap = new Map();
  for (const node of dataFlow.nodes || []) {
    nodeMap.set(node.id, node);
  }
  const dataFlowCounts = {};
  for (const slice of dataFlow.slices || []) {
    const purls = new Set();
    for (const value of [
      ...(slice.purls || []),
      ...(slice.nodeIds || []).map((nodeId) => nodeMap.get(nodeId)?.purl),
    ]) {
      for (const purl of resolvePurls(value)) {
        purls.add(purl);
      }
    }
    if (!purls.size) {
      continue;
    }
    // P24: the named hops first; the node walk only when the report
    // predates frames[].
    const frames =
      framesFromSlice(slice) ||
      (slice.nodeIds || [])
        .map((nodeId) => frameFromNode(nodeMap.get(nodeId)))
        .filter(Boolean);
    const deduped = dedupeFrames(frames);
    const category = [slice.sourceCategory, slice.sinkCategory]
      .filter(Boolean)
      .join("->");
    for (const purl of purls) {
      dataFlowCounts[purl] = (dataFlowCounts[purl] || 0) + 1;
      const sourceNode = nodeMap.get(slice.sourceId);
      const sinkNode = nodeMap.get(slice.sinkId);
      addSetValue(
        purlLocationMap,
        purl,
        positionLocation(sourceNode?.position),
      );
      addSetValue(purlLocationMap, purl, positionLocation(sinkNode?.position));
      if (deduped.length) {
        dataFlowFrames[purl] ??= [];
        dataFlowFrames[purl].push(deduped);
      }
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:dataFlowCategories",
        category,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:dataFlowRuleName",
        slice.ruleName,
      );
      // P22: kosi replaced the constant-false reachableFromRoots flag with
      // pathKind (complete | partial | symbol-only) — what the slice's
      // trace IS, published per slice instead of a mode-level fact.
      if (slice.pathKind) {
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:kosi:pathKind",
          slice.pathKind,
        );
      }
      if (slice.crossesDependency) {
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:kosi:crossesDependency",
          "true",
        );
      }
    }
  }
  for (const [purl, count] of Object.entries(dataFlowCounts)) {
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:kosi:dataFlowSliceCount",
      count,
    );
  }
  return Object.keys(dataFlowCounts);
}

/**
 * Crypto-flow evidence: kosi's crypto collector yields the CBOM assets and
 * materials; crypto-FLOW slices connect material stores to sinks.
 */
/**
 * kosi's `securitySignals[]` codes, with the severity each one carries. The
 * vocabulary is CLOSED (kosi's 02-ARCHITECTURE.md §8), so this is a table and
 * not a guess; a code kosi adds later arrives here as an unknown and is
 * published with its code and no severity rather than silently dropped.
 *
 * kosi's signal shape is not golem's — `code`/`message`/`symbol` against
 * golem's `category`/`severity` — which is why the golem reader could not
 * simply be pointed at it, and why these signals reached no BOM at all while
 * golem's did. kosi's report contract described the field as reserved and
 * empty long after it began emitting, which is the likeliest reason nobody
 * wired it up.
 */
const KOSI_SIGNAL_SEVERITY = {
  "native-interop": "info",
  // Where the code turns on Forwarded/X-Forwarded-* handling (a Spring
  // ForwardedHeaderFilter, Tomcat RemoteIpValve, Ktor plugin or
  // server.forward-headers-strategy). Informational: it is a risk only
  // behind a proxy that passes those headers through.
  "trusted-proxy-config": "info",
};

// The mode and padding spellings kosi reports, to the enum values the 1.7
// schema constrains algorithmProperties to. A spelling outside both maps
// records nothing rather than a wrong value.
// The modes a transformation names, mapped onto the 1.6 and 1.7 `mode`
// enum. XTS and PCBC name real modes the enum does not list, so they land
// on `other` beside the wrap modes: a raw "xts" would fail BOM
// validation (issue 4955).
const KOSI_MODES = new Map([
  ["cbc", "cbc"],
  ["ecb", "ecb"],
  ["ccm", "ccm"],
  ["gcm", "gcm"],
  ["cfb", "cfb"],
  ["ofb", "ofb"],
  ["ctr", "ctr"],
  ["xts", "other"],
  ["pcbc", "other"],
  ["gcm-siv", "other"],
  ["kw", "other"],
  ["kwp", "other"],
  ["wrap", "other"],
]);

// The families a block-cipher mode qualifies. A mode on an asymmetric
// scheme ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding") is transport noise of
// the JCA transformation grammar, not a fact about the key's use, so the
// padding stays and the mode does not (issue 4955).
const KOSI_MODE_FAMILIES = new Set([
  "AES",
  "DES",
  "3DES",
  "SM4",
  "Blowfish",
  "ARIA",
  "CAMELLIA",
  "SEED",
  "RC2",
  "RC4",
  "ChaCha20",
  "ChaCha",
  "Serpent",
  "Twofish",
]);

const KOSI_PADDINGS = new Map([
  ["pkcs5", "pkcs5"],
  ["pkcs5padding", "pkcs5"],
  ["pkcs7", "pkcs7"],
  ["pkcs7padding", "pkcs7"],
  ["pkcs1", "pkcs1v15"],
  ["pkcs1v15", "pkcs1v15"],
  // The plain spellings JCA's Cipher.getInstance accepts.
  ["pkcs1padding", "pkcs1v15"],
  ["oaep", "oaep"],
  ["oaeppadding", "oaep"],
  ["oaepwithsha-256andmgf1padding", "oaep"],
  ["oaepwithsha256andmgf1padding", "oaep"],
  ["raw", "raw"],
  ["nopadding", "raw"],
  ["iso10126padding", "other"],
]);

// One value per finding: the code, the severity and the CWE when kosi
// states one, joined so the three cannot be re-paired wrongly after the
// deduplication of the separate lists (issue 4955).
function kosiFindingDetail(finding) {
  return [
    finding.code ?? "unknown",
    finding.severity ?? "unknown",
    finding.cwe ?? "",
  ].join("|");
}

// Any OAEPWith<digest>AndMGF1Padding spelling is OAEP whatever digest it
// names (SHA-1, SHA-384, SHA-512), so the family is spelled once instead
// of one map row per digest (issue 4955).
function kosiPaddingOf(rawPadding) {
  const key = String(rawPadding || "")
    .trim()
    .toLowerCase();
  const known = KOSI_PADDINGS.get(key);
  if (known) {
    return known;
  }
  return key.startsWith("oaepwithsha") && key.endsWith("padding")
    ? "oaep"
    : undefined;
}

// The ALGORITHM/MODE/PADDING grammar of a Cipher transformation (the JCA
// Standard Names document): the mode is the second segment and the padding
// the third, when the name carries them. A two-segment transformation
// states a mode only ("AES/XTS"), and a digest with a slash of its own
// ("SHA-512/256") states no mode the tables know, so it stays a digest.
function kosiTransformationOf(name) {
  const segments = String(name || "")
    .trim()
    .split("/");
  return segments.length < 2
    ? undefined
    : {
        mode: segments[1]?.trim() || undefined,
        padding: segments[2]?.trim() || undefined,
      };
}

/**
 * Non-flow findings: the JNI seams, `loadLibrary` binding sites and cinterop
 * `.def` files kosi reports. Each signal already names the purl and module it
 * attaches to, so no symbol-to-module resolution is needed — unlike golem,
 * where the package path has to be matched back to a module.
 */
function addSecuritySignalEvidence(
  kosiReport,
  resolvePurls,
  purlLocationMap,
  componentPropertiesMap,
) {
  for (const signal of kosiReport.securitySignals || []) {
    const code = signal?.code;
    if (!code) {
      continue;
    }
    for (const purl of resolvePurls(signal.purl)) {
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:securitySignalCode",
        code,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:securitySignalSeverity",
        KOSI_SIGNAL_SEVERITY[code],
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:securitySignalSymbol",
        signal.symbol,
      );
      // A `.def` file carries a repo-relative path and no module of its own,
      // so the filePath is the only location it has.
      const location =
        positionLocation(signal.position) ||
        occurrenceLocationKey(signal.filePath);
      if (location) {
        addSetValue(purlLocationMap, purl, location);
      }
    }
  }
}

// JCA names that state no parameter set, key size or mode, so that no single
// OID names them. Their component keeps the name and states no OID.
const KOSI_OIDLESS_NAMES = new Set([
  "AESWrap",
  "AESWrapPad",
  "Blowfish",
  "ChaCha20",
  "EdDSA",
  "ML-DSA",
  "ML-KEM",
  "RC2",
  "XDH",
]);

// The operations whose keySizeBits is the size the code asks for. Elsewhere
// kosi states the algorithm's default, which is not an observed size.
const KOSI_GENERATOR_OPERATIONS = new Set([
  "KeyGenerator",
  "KeyPairGenerator",
  "AlgorithmParameterGenerator",
]);

// The TLS and SSL names an SSLContext detection reports: the JCA standard
// names are TLS, TLSv1 to TLSv1.3, SSL, SSLv3 and Default. All of them are
// TLS protocol instances, so kosi's name maps to a protocol component the
// way a traced run names one, and the version travels when the name
// carries one.
const KOSI_TLS_VERSION = /^TLSV?(\d+(?:\.\d+)?)$/;

function kosiProtocolComponent(asset) {
  const rawName = String(asset.algorithm || asset.symbol || "").trim();
  const upper = rawName.toUpperCase();
  if (!upper.startsWith("TLS") && !upper.startsWith("SSL")) {
    return undefined;
  }
  const version = KOSI_TLS_VERSION.exec(upper)?.[1];
  const component = {
    type: "cryptographic-asset",
    name: rawName,
    "bom-ref": `crypto/protocol/${encodeURIComponent(rawName)}@${encodeURIComponent(version || "tls")}`,
    description: "Cryptographic protocol detected by kosi source analysis",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: "tls",
        ...(version ? { version } : {}),
      },
    },
    properties: [],
  };
  appendUniqueProperty(
    component.properties,
    "cdx:kosi:crypto:form",
    asset.form,
  );
  appendUniqueProperty(
    component.properties,
    "cdx:kosi:crypto:resolution",
    asset.resolution,
  );
  return component;
}

// The asset an operation belongs to: kosi repeats on an operation the size and
// the curve its generator was given.
const cryptoSiteKey = (algorithm, operation, keySize, curve) =>
  JSON.stringify([algorithm, operation, keySize ?? null, curve ?? null]);

// Puts the file and line of each operation on the component of its asset. An
// operation of a kosi that states no sizes lands on the one component its
// algorithm has, and nowhere when there are several to choose from.
function addCryptoOccurrences(
  { operations, assets },
  componentsBySite,
  componentsByName,
) {
  const placeKey = (name, record) =>
    JSON.stringify([name, record.position?.filename, record.position?.line]);
  const occurrencesByPlace = new Map();
  for (const operation of operations || []) {
    const named = componentsByName.get(operation.asset);
    const component =
      componentsBySite.get(
        cryptoSiteKey(
          operation.asset,
          operation.kind,
          operation.keySizeBits,
          operation.curve,
        ),
      ) || (named?.size === 1 ? [...named][0] : undefined);
    const location = operation.filePath || operation.position?.filename;
    if (!component || !location) {
      continue;
    }
    const occurrence = createOccurrenceEvidence(location, {
      line: operation.position?.line || undefined,
      symbol: operation.function,
    });
    component.evidence ??= { occurrences: [] };
    let recorded = component.evidence.occurrences.find(
      (seen) =>
        seen.location === occurrence.location && seen.line === occurrence.line,
    );
    if (!recorded) {
      recorded = occurrence;
      component.evidence.occurrences.push(recorded);
    }
    recordAlgorithmArgument(component, recorded, operation);
    const key = placeKey(operation.asset, operation);
    if (!occurrencesByPlace.has(key)) {
      occurrencesByPlace.set(key, new Map());
    }
    occurrencesByPlace.get(key).set(recorded, component);
  }
  // An asset record names its own place too, so what it says about the
  // argument belongs to the operations of that algorithm on that line.
  for (const asset of assets || []) {
    if (!asset.algorithmArgumentKind) {
      continue;
    }
    const key = placeKey(asset.algorithm || asset.symbol, asset);
    for (const [occurrence, component] of occurrencesByPlace.get(key) || []) {
      recordAlgorithmArgument(component, occurrence, asset);
    }
  }
}

function addCryptoEvidence(
  kosiReport,
  resolvePurls,
  cryptoComponentsByRef,
  componentPropertiesMap,
  metadataProperties,
) {
  const crypto = kosiReport.crypto || {};
  // The algorithm components by the names a finding names, so a finding
  // ("ecb-mode" on "AES/ECB/PKCS5Padding") lands on the entry it is about.
  const componentByAlgorithmName = new Map();
  // A weak-key finding names the algorithm only; these are the components
  // generated below the minimum, so it does not land on a larger key.
  const weakKeyComponents = new Map();
  const componentsBySite = new Map();
  const componentsByName = new Map();
  for (const asset of crypto.assets || []) {
    // A JCA transformation names the algorithm before the first slash; the
    // mode and the padding travel in their own kosi fields. The name
    // resolves through the JCA table and the shared identity, so an
    // "AES/ECB/PKCS5Padding" site, an EC key with its curve and an
    // ML-DSA-65 signature land on the components every other producer
    // emits (issue 4955). A TLS or SSL name is a protocol, not an
    // algorithm: it maps to a protocol component so its finding lands
    // somewhere (issue 4955).
    const rawName = asset.algorithm || asset.symbol || "unknown";
    const protocolComponent = kosiProtocolComponent(asset);
    if (protocolComponent) {
      const existingProtocol = cryptoComponentsByRef.get(
        protocolComponent["bom-ref"],
      );
      if (!existingProtocol) {
        cryptoComponentsByRef.set(
          protocolComponent["bom-ref"],
          protocolComponent,
        );
      }
      const protocol = existingProtocol || protocolComponent;
      componentByAlgorithmName.set(rawName, protocol);
      componentsByName.set(rawName, new Set([protocol]));
      continue;
    }
    const jcaContext = jcaAlgorithmContext(rawName);
    const keySize =
      KOSI_GENERATOR_OPERATIONS.has(asset.operation) &&
      Number.isInteger(asset.keySizeBits)
        ? asset.keySizeBits
        : undefined;
    let identity =
      canonicalAlgorithm({
        // The name first, then the JCA table's answer: spreading the
        // context second lets the resolved name, OID, primitive, mode and
        // padding win over the raw name, which alone resolves only the
        // registry's direct rows (issue 4955).
        name: rawName,
        ...(jcaContext || {}),
        // Only a generator operation states an observed key size (keyBits
        // below); elsewhere keySizeBits is the algorithm's default, so no
        // size is claimed (issue 4955).
        curve: asset.curve || undefined,
        keyBits: keySize,
        // A Diffie-Hellman group is named by its size.
        ...(jcaContext?.oid === "1.2.840.113549.1.3.1" && keySize
          ? { parameterSet: String(keySize) }
          : {}),
      }) || undefined;
    if (!identity?.oid && KOSI_OIDLESS_NAMES.has(rawName)) {
      identity = { name: rawName };
    } else if (!identity?.oid) {
      // An algorithm entry the validator cannot accept (no OID) is
      // dropped rather than emitted: the run must not exit 1 for its own
      // entries, and inventing an OID would be worse. The loss is stated,
      // so a report whose detections all vanish reads as a gap instead of
      // as "no cryptography" (issue 4955).
      thoughtLog(
        `Skipping a kosi algorithm asset without a resolvable identity: ${rawName}`,
      );
      recordDegradation("kosi.crypto.asset-unresolved", {
        ecosystem: "java",
        tool: "kosi",
        impact: "none",
        command: "kosi analyze",
        detail: `The kosi asset "${rawName}" names no algorithm the identity table resolves, so it contributes no component to the CBOM.`,
      });
      continue;
    }
    // Real kosi output writes null for a mode or padding the
    // transformation states in its name ("AES/XTS/NoPadding" reports
    // mode: null and padding: null), so the name backs a field up when the
    // asset carries no value. A bare algorithm names neither, and the
    // second segment of a digest's name ("SHA-512/256") is no mode the
    // tables know (issue 4955).
    const transformation = kosiTransformationOf(rawName);
    const statedMode = String(asset.mode || transformation?.mode || "")
      .trim()
      .toLowerCase();
    const resolvedMode = KOSI_MODES.get(statedMode);
    // The mode travels only for a family a block-cipher mode qualifies;
    // an asymmetric scheme keeps its padding and loses the grammar's ECB.
    const mode =
      resolvedMode && KOSI_MODE_FAMILIES.has(identity.algorithmFamily)
        ? resolvedMode
        : undefined;
    const padding = kosiPaddingOf(asset.padding || transformation?.padding);
    const curve = identity.ellipticCurve ?? identity.curve;
    // The mode and the padding split one algorithm into the distinct
    // identities a policy reads: an AES/ECB site and an AES/GCM site share
    // the OID but not the way the cipher runs, so the transformation's
    // mode and padding join the bom-ref and the two sites stay separate
    // instead of the second folding into the first (issue 4955). The ref
    // carries the transformation's own mode rather than the value
    // algorithmProperties.mode maps it to: the 1.6 and 1.7 schemas accept
    // "other" for a mode their enum lacks, and an XTS site and a PCBC site
    // that both travelled as "other" folded into one component
    // (issue 4955).
    const transformationSuffix = [mode ? statedMode : undefined, padding]
      .filter(Boolean)
      .join("-");
    const component = {
      type: "cryptographic-asset",
      name: identity.name,
      "bom-ref": `${
        identity.bomRef ||
        cryptoBomRef("algorithm", identity.name, identity.oid || identity.name)
      }${transformationSuffix ? `-${encodeURIComponent(transformationSuffix)}` : ""}`,
      description: "Cryptographic algorithm detected by kosi source analysis",
      cryptoProperties: {
        assetType: "algorithm",
        ...(identity.oid ? { oid: identity.oid } : {}),
        algorithmProperties: {
          ...(identity.algorithmFamily
            ? { algorithmFamily: identity.algorithmFamily }
            : {}),
          ...(identity.parameterSetIdentifier
            ? { parameterSetIdentifier: identity.parameterSetIdentifier }
            : {}),
          ...(Number.isInteger(identity.nistQuantumSecurityLevel)
            ? {
                nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel,
              }
            : {}),
          ...(mode ? { mode } : {}),
          ...(padding ? { padding } : {}),
          ...(curve ? { ellipticCurve: curve } : {}),
        },
      },
      properties: [],
    };
    // The primitive the identity decides wins; kosi's own kind (the field
    // older reports wrote as `kind`) fills the rest when the schema's
    // primitive enum accepts it, and the classical level the curve or key
    // size the entry names decides the same way the certificate components
    // derive it.
    applyAlgorithmProperties(component, {
      name: component.name,
      primitive: asset.primitive ?? asset.kind,
    });
    appendUniqueProperty(
      component.properties,
      "cdx:kosi:crypto:form",
      asset.form,
    );
    appendUniqueProperty(
      component.properties,
      "cdx:kosi:crypto:resolution",
      asset.resolution,
    );
    // Two sites that name one algorithm are one component: the identity
    // ref is shared with every other producer, so the properties merge
    // instead of the second site overwriting the first.
    const existing = cryptoComponentsByRef.get(component["bom-ref"]);
    const siteComponent = existing || component;
    componentsBySite.set(
      cryptoSiteKey(rawName, asset.operation, keySize, asset.curve),
      siteComponent,
    );
    componentsByName.set(
      rawName,
      (componentsByName.get(rawName) || new Set()).add(siteComponent),
    );
    if (keySize && keySize < 2048) {
      const weak = weakKeyComponents.get(rawName) || new Set();
      weakKeyComponents.set(rawName, weak.add(siteComponent));
    }
    if (existing) {
      for (const property of component.properties) {
        appendUniqueProperty(
          existing.properties,
          property.name,
          property.value,
        );
      }
      componentByAlgorithmName.set(rawName, existing);
      continue;
    }
    cryptoComponentsByRef.set(component["bom-ref"], component);
    componentByAlgorithmName.set(rawName, component);
  }
  addCryptoOccurrences(crypto, componentsBySite, componentsByName);
  for (const finding of crypto.findings || []) {
    // Each misuse finding stays on the entry it names
    // ("cdx:kosi:crypto:finding=ecb-mode"), the way golem's findings stay
    // on the purl that owns them.
    const sized =
      finding.code === "weak-key"
        ? weakKeyComponents.get(finding.asset)
        : undefined;
    const single = finding.asset
      ? componentByAlgorithmName.get(finding.asset)
      : undefined;
    const targets = sized ? [...sized] : single ? [single] : [];
    if (!targets.length) {
      // A finding whose asset is null, or whose asset produced no
      // component, is still stated: the code and the asset name go on the
      // metadata component, and the loss is recorded, so a report never
      // reads as if kosi had nothing to say (issue 4955).
      thoughtLog(
        `Keeping a kosi finding whose asset has no component: ${finding.code} on ${finding.asset ?? "(none)"}`,
      );
      if (metadataProperties) {
        appendUniqueProperty(
          metadataProperties,
          "cdx:kosi:crypto:finding",
          finding.code,
        );
        appendUniqueProperty(
          metadataProperties,
          "cdx:kosi:crypto:findingAsset",
          finding.asset || "unknown",
        );
        appendUniqueProperty(
          metadataProperties,
          "cdx:kosi:crypto:findingSeverity",
          finding.severity,
        );
        appendUniqueProperty(
          metadataProperties,
          "cdx:kosi:crypto:findingDetail",
          kosiFindingDetail(finding),
        );
      }
      recordDegradation("kosi.crypto.finding-orphaned", {
        ecosystem: "java",
        tool: "kosi",
        impact: "none",
        command: "kosi analyze",
        detail: `The kosi finding "${finding.code}" names the asset "${finding.asset ?? "(none)"}", which produced no component; the finding is stated on the metadata component.`,
      });
      continue;
    }
    for (const target of targets) {
      appendUniqueProperty(
        target.properties,
        "cdx:kosi:crypto:finding",
        finding.code,
      );
      appendUniqueProperty(
        target.properties,
        "cdx:kosi:crypto:findingSeverity",
        finding.severity,
      );
      // The code, the severity and the CWE travel as one property: three
      // deduplicated lists cannot be re-paired after the fact, so one value
      // states the finding whole (issue 4955).
      appendUniqueProperty(
        target.properties,
        "cdx:kosi:crypto:findingDetail",
        kosiFindingDetail(finding),
      );
    }
  }
  for (const material of crypto.materials || []) {
    const component = {
      type: "cryptographic-asset",
      name: material.name || "material",
      "bom-ref": cryptoBomRef(
        "material",
        material.name || "material",
        material.kind || "secret",
      ),
      description:
        "Cryptographic material indicator detected by kosi source analysis",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type: material.kind || "secret" },
      },
      properties: [],
    };
    appendUniqueProperty(
      component.properties,
      "cdx:kosi:crypto:function",
      material.function,
    );
    appendCryptoOccurrence(
      component,
      material,
      material.filePath || material.position?.filename,
      { line: material.position?.line },
    );
    cryptoComponentsByRef.set(component["bom-ref"], component);
  }
  for (const slice of kosiReport.dataFlow?.slices || []) {
    const isCryptoFlow =
      (slice.sourceCategory || "").startsWith("hardcoded") ||
      slice.sinkCategory === "crypto-asset" ||
      slice.sinkCategory === "insecure-tls";
    if (!isCryptoFlow) {
      continue;
    }
    for (const purl of slice.purls || []) {
      // The SAME join every other evidence kind uses. This site alone used
      // the exact-match resolver, so a crypto flow whose purl is an offline
      // `pkg:generic/...` one — which is every workspace-local flow, and the
      // hardcoded-secret -> crypto-asset flow on the sample is exactly that
      // — silently attached to nothing while the other four kinds landed.
      for (const resolvedPurl of resolvePurls(purl)) {
        addPropertyValue(
          componentPropertiesMap,
          resolvedPurl,
          "cdx:kosi:cryptoFlow",
          `${slice.sourceCategory}->${slice.sinkCategory}`,
        );
      }
    }
  }
}

/**
 * Occurrence evidence for one service call site. Mirrors the dosai shape:
 * `evidence.occurrences[]` is a CycloneDX 2.0 field that spec-version
 * compatibility strips below 2.0, so the same location also lands in a
 * property where it survives at 1.6 and 1.7.
 */
function addServiceOccurrence(definition, filePath, position, enclosingSymbol) {
  const path = filePath || position?.filename;
  if (!path) {
    return;
  }
  const location = {
    path,
    line: position?.line || undefined,
    column: position?.column || undefined,
  };
  definition.evidence ??= { occurrences: [] };
  definition.evidence.occurrences ??= [];
  appendUnique(definition.evidence.occurrences, serviceOccurrenceKey, {
    location,
  });
  definition.properties ??= [];
  appendUniqueProperty(
    definition.properties,
    "cdx:kosi:service:location",
    `${location.path}:${location.line || 0}:${location.column || 0}`,
  );
  appendUniqueProperty(
    definition.properties,
    "cdx:kosi:service:enclosingSymbol",
    enclosingSymbol,
  );
}

function callSiteKey(filePath, position) {
  return `${filePath || position?.filename}#${position?.line}#${position?.column}`;
}

/**
 * kosi's `urls[]` rows, indexed for the join with `services[]`. Every outbound
 * call site appears here with its file, position, enclosing symbol and
 * resolution. Both spellings are indexed (`url` is the normalised value, `raw`
 * the source text) because a service's `endpoints[]` may match either.
 *
 * kosi publishes one service AND one url row per call, so a URL called from
 * n places is n services and n rows. Joined on the value alone, each of the n
 * services received all n rows: n² occurrences, added behind linear duplicate
 * scans, from a few hundred calls to one URL. A row at a position a service
 * was published for therefore belongs to the services at that call site only
 * (`byCallSite`). Only a row at a position NO service was published for is
 * shared by value (`byValue`), which is how a service published once but
 * reached from three places still gets its three occurrences.
 */
function urlEvidenceIndex(kosiReport = {}) {
  const serviceCallSites = new Set();
  for (const service of kosiReport.services || []) {
    serviceCallSites.add(
      callSiteKey(service?.position?.filename, service?.position),
    );
  }
  const byCallSite = new Map();
  const byValue = new Map();
  const seen = new Set();
  for (const row of kosiReport.urls || []) {
    const callSite = callSiteKey(row?.filePath, row?.position);
    const owned = serviceCallSites.has(callSite);
    for (const value of [row?.url, row?.raw]) {
      if (!value) {
        continue;
      }
      // Rows that would add the same occurrence and properties collapse to
      // one: calls written on one line share a position, and `url` and `raw`
      // usually agree.
      const rowKey = `${callSite}#${value}#${row.enclosingSymbol}#${row.resolution}`;
      if (seen.has(rowKey)) {
        continue;
      }
      seen.add(rowKey);
      const index = owned ? byCallSite : byValue;
      const key = owned ? `${callSite}#${value}` : value;
      if (!index.has(key)) {
        index.set(key, []);
      }
      index.get(key).push(row);
    }
  }
  return { byCallSite, byValue };
}

/**
 * Services evidence: kosi's outbound services[] rows are already
 * CycloneDX-shaped.
 */
export function collectKosiServices(kosiReport = {}, servicesMap = {}) {
  const urlIndex = urlEvidenceIndex(kosiReport);
  for (const service of kosiReport.services || []) {
    if (!service?.id || !service?.name) {
      continue;
    }
    // Only own keys: an id such as `__proto__` must not resolve to
    // Object.prototype in a plain object.
    if (!Object.hasOwn(servicesMap, service.id)) {
      servicesMap[service.id] = {
        name: service.name,
        bomRef: service.id,
        endpoints: new Set(),
        properties: [],
      };
    }
    const definition = servicesMap[service.id];
    for (const endpoint of service.endpoints || []) {
      definition.endpoints.add(endpoint);
    }
    if (typeof definition.authenticated === "undefined") {
      definition.authenticated = service.authenticated ?? undefined;
    }
    // kosi publishes the HYPHENATED CycloneDX key, not the camelCase one this
    // read used, so every kosi service lost its trust boundary — the property
    // was never present under the name being asked for. It also belongs in
    // `x-trust-boundary`, which the normaliser maps to the CycloneDX field;
    // `trustZone` is a different concept and put the flag somewhere no
    // consumer reads it as one.
    const trustBoundary = service["x-trust-boundary"] ?? service.xTrustBoundary;
    if (
      typeof trustBoundary === "boolean" &&
      typeof definition["x-trust-boundary"] === "undefined"
    ) {
      definition["x-trust-boundary"] = trustBoundary;
    }
    // Where the call was made. The service's own position is one call site;
    // the url rows carry the rest, with the function each one sits in.
    addServiceOccurrence(
      definition,
      service.position?.filename,
      service.position,
    );
    const callSite = callSiteKey(service.position?.filename, service.position);
    for (const endpoint of service.endpoints || []) {
      for (const row of [
        ...(urlIndex.byCallSite.get(`${callSite}#${endpoint}`) || []),
        ...(urlIndex.byValue.get(endpoint) || []),
      ]) {
        addServiceOccurrence(
          definition,
          row.filePath,
          row.position,
          row.enclosingSymbol,
        );
        appendUniqueProperty(
          definition.properties,
          "cdx:kosi:service:urlResolution",
          row.resolution,
        );
      }
    }
    appendUniqueProperty(
      definition.properties,
      "cdx:kosi:service:protocol",
      service.protocol,
    );
    appendUniqueProperty(
      definition.properties,
      "cdx:kosi:service:resolution",
      service.resolution,
    );
    appendUniqueProperty(
      definition.properties,
      "cdx:kosi:service:clientLibrary",
      service.clientLibrary,
    );
  }
  return servicesMap;
}

/**
 * The route template of an inbound endpoint, as it may be published. kosi
 * resolves `${key}` placeholders from the project's configuration files, so
 * a segment can be the value of a configured token
 * (`/deploy/${deploy.hook.token}`). A segment with a credential shape becomes
 * `{redacted}`: the rest of the route is kept and the segment reads as the
 * path variable it stands for. The template is split on `/` only, because
 * `?` is a wildcard in a Spring path pattern, not the start of a query.
 *
 * @param {string} pathTemplate Route template kosi reports
 * @returns {string} The template without credential segments
 */
function sanitizeKosiPathTemplate(pathTemplate) {
  return String(pathTemplate)
    .split("/")
    .map((segment) =>
      hasInlineCredential(segment) || isBotTokenSegment(segment)
        ? "{redacted}"
        : segment,
    )
    .join("/");
}

/**
 * Whether a route segment has the shape of a chat bot token, a numeric bot id
 * and a long secret joined by a colon, with the `bot` prefix some APIs put in
 * front. The shared sanitizer does not know this shape.
 *
 * @param {string} segment Route segment
 * @returns {boolean} true for a bot token shape
 */
function isBotTokenSegment(segment) {
  const separator = segment.indexOf(":");
  if (separator < 1) {
    return false;
  }
  const id = segment.slice(0, separator).replace(/^bot/i, "");
  const secret = segment.slice(separator + 1);
  return /^\d{5,}$/.test(id) && /^[\w-]{30,}$/.test(secret);
}

/**
 * INBOUND endpoints: kosi's apiEndpoints[] rows are the routes the analysed
 * application itself serves, which `services[]` (kosi's OUTBOUND calls)
 * does not carry. Without this the whole inbound surface — the path
 * template, the framework that declared it, and above all whether anything
 * authenticates it — stopped at the kosi report and never reached the
 * SaaSBOM.
 *
 * One service per endpoint, named the way detectServicesFromOpenAPI names
 * its own (`service-<path>-<method>`), so an OpenAPI spec and a kosi run
 * over the same route converge on one entry instead of two.
 *
 * `authenticated` is left UNDEFINED when the endpoint declares no
 * authentication: kosi's empty list means "nothing was declared here",
 * which is not the same claim as "this route is unauthenticated", and
 * cdxgen's own detectors use undefined for exactly that unknown.
 *
 * Neither text kosi reports for an endpoint is only a name: the route
 * template has configuration values substituted into it, and an
 * authentication entry is the annotation with its argument
 * (`@PreAuthorize(#key == '...')`). Both pass the BOM sanitizer before they
 * name the service or become an endpoint or a property.
 *
 * @param {Object} kosiReport The parsed JSON generated by kosi.
 * @param {Object} servicesMap Map populated with detected service definitions
 * @returns {Object} The mutated services map
 */
export function collectKosiApiEndpoints(kosiReport = {}, servicesMap = {}) {
  for (const endpoint of kosiReport.apiEndpoints || []) {
    if (!endpoint?.pathTemplate) {
      continue;
    }
    const pathTemplate = sanitizeKosiPathTemplate(endpoint.pathTemplate);
    // kosi's schema field is httpMethod (SINGULAR) — reading a plural
    // `httpMethods` silently fell to ["ALL"] for every endpoint, losing the
    // verb and splitting one route into kosi's service-x-all beside an
    // OpenAPI spec's service-x-get: the duplicate the shared naming exists
    // to prevent. Found by running the join on a real kosi report (P16 §4).
    const methods = endpoint.httpMethod?.length ? endpoint.httpMethod : ["ALL"];
    for (const httpMethod of methods) {
      const serviceName = `service-${pathTemplate.replaceAll("/", "")}-${httpMethod.toLowerCase()}`;
      const definition = (servicesMap[serviceName] ??= {
        name: serviceName,
        endpoints: new Set(),
        authenticated: undefined,
        xTrustBoundary: undefined,
        properties: [],
      });
      definition.properties ??= [];
      definition.endpoints ??= new Set();
      definition.endpoints.add(pathTemplate);
      if (endpoint.authentication?.length) {
        definition.authenticated = true;
        definition.xTrustBoundary = true;
        for (const scheme of endpoint.authentication) {
          appendUniqueProperty(
            definition.properties,
            "cdx:kosi:endpoint:authentication",
            sanitizeBomPropertyValue(
              "cdx:kosi:endpoint:authentication",
              scheme,
            ),
          );
        }
      }
      appendUniqueProperty(
        definition.properties,
        "cdx:service:httpMethod",
        httpMethod,
      );
      appendUniqueProperty(
        definition.properties,
        "cdx:kosi:endpoint:framework",
        endpoint.framework,
      );
      appendUniqueProperty(
        definition.properties,
        "cdx:kosi:endpoint:handler",
        endpoint.handlerCanonicalName || endpoint.handlerSymbol,
      );
      // The caveat kosi spent rounds learning to say: `substantiated:
      // false` means the manifest DECLARES this endpoint and kosi read none
      // of the code behind it (a library component, or a run that discovered
      // no sources). The endpoint is still published — the manifest is real
      // — but as `false` on the service, so the SaaSBOM no longer renders an
      // unread attack surface identical to a fully-analysed one. Only false
      // is stamped: absence keeps meaning "read", which is every other
      // endpoint, and a positive property on all of them is noise.
      if (endpoint.substantiated === false) {
        appendUniqueProperty(
          definition.properties,
          "cdx:kosi:endpoint:substantiated",
          "false",
        );
      }
      for (const mediaType of endpoint.consumes || []) {
        appendUniqueProperty(
          definition.properties,
          "cdx:kosi:endpoint:consumes",
          mediaType,
        );
      }
      for (const mediaType of endpoint.produces || []) {
        appendUniqueProperty(
          definition.properties,
          "cdx:kosi:endpoint:produces",
          mediaType,
        );
      }
    }
  }
  return servicesMap;
}

/**
 * Occurrence evidence of the imports whose library kosi knows.
 */
function addImportEvidence(
  kosiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
) {
  for (const imported of kosiReport.imports || []) {
    for (const purl of resolvePurls(imported.purl)) {
      addSetValue(purlLocationMap, purl, positionLocation(imported.position));
      addFrame(dataFlowFrames, purl, {
        package: imported.purl || "",
        module: "import",
        function: imported.name || "",
        line: imported.position?.line || undefined,
        column: imported.position?.column || undefined,
        fullFilename: imported.position?.filename,
      });
    }
  }
}

// Calls kosi resolved to one callee, and the initialization that the use of a
// class or an object runs. A virtual call with several candidates, and a lambda
// that is only installed, are no proof that the call happens.
const KOSI_PROVEN_CALL_TYPES = new Set([
  "static",
  "initializer",
  "sealed-exact",
  "lambda-inlined",
]);

// kosi names a function `package.Class.function`; the frame's module is what
// encloses it, as in the call stacks of the other JVM evidence.
function kosiFrame(node, line, column) {
  const name = node.canonicalName || node.name || "";
  const dot = name.lastIndexOf(".");
  const owner = dot > 0 ? name.slice(0, dot) : "";
  return callFrame({
    module: owner,
    package: owner,
    function: dot > 0 ? name.slice(dot + 1) : name,
    fullFilename: frameFile(node.filePath),
    line,
    column,
  });
}

// The components a call graph node belongs to. An extension function also uses
// the library whose type it extends.
function nodePurls(node, resolvePurls) {
  return new Set([
    ...resolvePurls(node.purl),
    ...resolvePurls(node.receiverPurl),
  ]);
}

/**
 * Occurrence evidence of the calls from the project's own code into a library,
 * read from the call graph. A call in a function that nothing reaches shows
 * that the library is used too, so it counts here; `addReachEvidence` tells
 * what is reached.
 *
 * An edge without a line stands for a path or a step that kosi synthesized and
 * names no call site.
 */
function addLibraryCallEvidence(
  kosiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
) {
  const { nodes = [], edges = [] } = kosiReport.callGraph || {};
  const nodesById = new Map(nodes.map((node) => [node.id, node]));
  for (const edge of edges) {
    const source = nodesById.get(edge.sourceId);
    const target = nodesById.get(edge.targetId);
    if (
      !source?.local ||
      !target?.external ||
      target.stdlib ||
      !source.filePath ||
      !(edge.line > 0)
    ) {
      continue;
    }
    const location = occurrenceLocationKey(source.filePath, edge.line);
    for (const purl of nodePurls(target, resolvePurls)) {
      // Several calls on one line are one place.
      if (!purlLocationMap[purl]?.has(location)) {
        addSetValue(purlLocationMap, purl, location);
        addFrame(dataFlowFrames, purl, kosiFrame(source, edge.line));
      }
    }
  }
}

/**
 * Mark the components with a function that the call graph reaches from the
 * roots of the run.
 */
function addReachEvidence(kosiReport, resolvePurls, componentPropertiesMap) {
  const { nodes = [], reachability = [] } = kosiReport.callGraph || {};
  const reachedIds = new Set(
    reachability.filter((entry) => entry.reached).map((entry) => entry.nodeId),
  );
  for (const node of nodes) {
    if (!reachedIds.has(node.id)) {
      continue;
    }
    for (const purl of nodePurls(node, resolvePurls)) {
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:kosi:reachableFromRoots",
        "true",
      );
    }
  }
}

// The function a site names: overloads share a canonical name, so it is the
// last one declared at or above the site in the site's file.
function kosiNodeAt(candidates, file, line) {
  let found;
  for (const node of candidates || []) {
    const declared = node.position?.line || 0;
    if (
      node.filePath === file &&
      declared <= line &&
      declared > (found?.position?.line || 0)
    ) {
      found = node;
    }
  }
  return found;
}

// Call stack and exposure of the crypto components, from the call graph and
// the routes kosi found. Without a proven path nothing is stated.
function addKosiCryptoReach(kosiReport, componentsByRef) {
  const callGraph = kosiReport.callGraph;
  if (!callGraph?.nodes?.length || !componentsByRef.size) {
    return;
  }
  const nodes = new Map();
  const nodesByName = new Map();
  for (const node of callGraph.nodes) {
    if (node.external || !node.id || !node.canonicalName) {
      continue;
    }
    nodes.set(node.id, node);
    if (!nodesByName.has(node.canonicalName)) {
      nodesByName.set(node.canonicalName, []);
    }
    nodesByName.get(node.canonicalName).push(node);
  }
  const edges = indexCallEdges(
    (callGraph.edges || [])
      .filter(
        (edge) =>
          KOSI_PROVEN_CALL_TYPES.has(edge.callType) &&
          !(edge.candidateCount > 1) &&
          nodes.has(edge.sourceId) &&
          nodes.has(edge.targetId),
      )
      .map((edge) => ({
        sourceId: edge.sourceId,
        targetId: edge.targetId,
        position: { line: edge.line, column: edge.column },
      })),
  );
  const entries = new Map();
  for (const endpoint of kosiReport.apiEndpoints || []) {
    if (endpoint.substantiated === false || !endpoint.pathTemplate) {
      continue;
    }
    const path = sanitizeKosiPathTemplate(endpoint.pathTemplate);
    const handler = kosiNodeAt(
      nodesByName.get(endpoint.handlerCanonicalName),
      endpoint.position?.filename,
      endpoint.position?.line,
    );
    if (!path || !handler) {
      continue;
    }
    const labels = entries.get(handler.id) || new Set();
    entries.set(handler.id, labels);
    for (const method of endpoint.httpMethod?.length
      ? endpoint.httpMethod
      : [undefined]) {
      labels.add(method ? `${method} ${path}` : path);
    }
  }
  const roots = (callGraph.reachability || [])
    .filter((entry) => entry.distance === 0 && entry.roots?.includes("main"))
    .map((entry) => entry.nodeId)
    .filter((id) => nodes.has(id));
  const walk = walkCallGraph({ edges, entries, roots });
  for (const component of componentsByRef.values()) {
    const sites = [];
    for (const { location, line, symbol } of component.evidence?.occurrences ||
      []) {
      const node = kosiNodeAt(nodesByName.get(symbol), location, line);
      if (node) {
        sites.push({ functionId: node.id, location, line });
      }
    }
    sites.sort(
      (left, right) =>
        compareCodeUnits(left.location, right.location) ||
        left.line - right.line,
    );
    const { site, path, exposedBy } = reachOfSites(walk, sites);
    applyCryptoReach(component, {
      tool: "kosi",
      frames: path && [
        ...path.map((edge) =>
          kosiFrame(
            nodes.get(edge.sourceId),
            edge.position.line,
            edge.position.column,
          ),
        ),
        kosiFrame(nodes.get(site.functionId), site.line),
      ],
      engine: `kosi-callgraph-${callGraph.algorithmUsed || callGraph.mode}`,
      exposedBy,
    });
  }
}

/**
 * Extracts and maps CycloneDX evidence structures from a kosi report.
 *
 * @param {Object} kosiReport The parsed JSON generated by kosi.
 * @param {Array} components The components present in the SBOM.
 * @param {Object} [options={}] Evidence options; `options.projectPurl` names
 *   the component that receives the memory-safety findings of the project's
 *   own code.
 * @returns {Object} Maps representing evidence structures.
 */
export function collectKosiEvidence(
  kosiReport = {},
  components = [],
  options = {},
) {
  const resolvePurls = createKosiPurlResolver(components);
  const purlLocationMap = {};
  const dataFlowFrames = {};
  const componentPropertiesMap = {};
  const metadataProperties = [];
  const cryptoComponentsByRef = new Map();

  addMetadataProperties(metadataProperties, kosiReport);
  addImportEvidence(kosiReport, resolvePurls, purlLocationMap, dataFlowFrames);
  addLibraryCallEvidence(
    kosiReport,
    resolvePurls,
    purlLocationMap,
    dataFlowFrames,
  );
  addUsageEvidence(kosiReport, resolvePurls, purlLocationMap, dataFlowFrames);
  addReachEvidence(kosiReport, resolvePurls, componentPropertiesMap);
  const dataFlowPurls = addDataFlowEvidence(
    kosiReport,
    resolvePurls,
    purlLocationMap,
    dataFlowFrames,
    componentPropertiesMap,
  );
  addCryptoEvidence(
    kosiReport,
    resolvePurls,
    cryptoComponentsByRef,
    componentPropertiesMap,
    metadataProperties,
  );
  addKosiCryptoReach(kosiReport, cryptoComponentsByRef);
  addSecuritySignalEvidence(
    kosiReport,
    resolvePurls,
    purlLocationMap,
    componentPropertiesMap,
  );
  addMemorySafetyEvidence(
    readMemorySafetyFindings(kosiReport, "kosi"),
    "kosi",
    {
      resolvePurl: (purl) => resolvePurls(purl)[0],
      projectPurl: options.projectPurl,
      componentPropertiesMap,
      purlLocationMap,
      metadataProperties,
    },
  );

  return {
    componentPropertiesMap,
    dataFlowPurls,
    cryptoComponents: Array.from(cryptoComponentsByRef.values()).sort(
      (left, right) =>
        compareCodeUnits(
          `${left.name}:${left["bom-ref"]}`,
          `${right.name}:${right["bom-ref"]}`,
        ),
    ),
    cryptoGeneratePurls: {},
    dataFlowFrames,
    metadataProperties,
    purlLocationMap,
  };
}
