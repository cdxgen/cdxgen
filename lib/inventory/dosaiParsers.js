import "../core/directoryOrder.js";

import { readdirSync, realpathSync } from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { readRegularTextFile } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { isExistingPathInsideProject } from "../core/lockPaths.js";
import { dotnetRestoredProjectFile } from "./dotnetRestore.js";
import { occurrenceLocationKey } from "./occurrenceKey.js";

/**
 * Build a lowercase type/namespace/name lookup key for a purl.
 *
 * Falls back to a stripped, lowercased form of the raw string when the purl
 * cannot be parsed.
 *
 * @param {string} purl Package URL string
 * @returns {string|undefined} Normalized key, or undefined when the input is empty or not a string
 */
export function normalizeDosaiPurlKey(purl) {
  if (!purl || typeof purl !== "string") {
    return undefined;
  }
  try {
    const purlObj = Purl.parse(purl);
    return [
      purlObj.type?.toLowerCase(),
      purlObj.namespace?.toLowerCase() || "",
      purlObj.name?.toLowerCase(),
    ].join("/");
  } catch (_err) {
    return purl.split("?")[0].split("#")[0].split("@")[0].toLowerCase();
  }
}

// The longest location, module or method name kept from a dosai report. A
// report states each call graph item once and any number of
// PackageReachability facts refer to it by id, so its strings are written
// out once per component that reaches it. No source path (PATH_MAX is 4096)
// or method signature of a real report comes near this.
const MAX_DOSAI_VALUE_LENGTH = 4096;

// The characters of evidence one dosai report may add across all
// components: four times the size of the report, and at least 4 Mi. The
// strings of a real report reach about one component each, so its evidence
// stays well inside this; a report that names the same strings for many
// components is cut off here instead of growing the BOM with the product.
const DOSAI_EVIDENCE_BUDGET_FACTOR = 4;
const MIN_DOSAI_EVIDENCE_BUDGET = 4 * 1024 * 1024;

/**
 * The evidence budget of one dosai report, for {@link addDosaiSetValue}.
 *
 * @param {number} [reportBytes] Size of the report file in bytes
 * @returns {{remaining: number, dropped: number}} Characters still allowed,
 *   and the number of values left out so far
 */
export function createDosaiEvidenceBudget(reportBytes) {
  return {
    remaining: Math.max(
      MIN_DOSAI_EVIDENCE_BUDGET,
      DOSAI_EVIDENCE_BUDGET_FACTOR * (Number(reportBytes) || 0),
    ),
    dropped: 0,
  };
}

/**
 * Warn when a dosai report named more evidence than its budget allowed.
 *
 * @param {{dropped: number}|undefined} budget Budget from {@link createDosaiEvidenceBudget}
 * @param {string} [reportFile] Report the evidence came from, for the message
 * @returns {void}
 */
export function warnDosaiEvidenceBudget(budget, reportFile) {
  if (!budget?.dropped) {
    return;
  }
  console.warn(
    `WARN: The dosai report${reportFile ? ` ${reportFile}` : ""} names more occurrence, module and method evidence than cdxgen keeps for it; ${budget.dropped} value(s) were left out.`,
  );
}

/**
 * Append a value to the Set stored under a key in a map, creating the Set when absent.
 *
 * @param {Object} map Map of key to Set of values, mutated in place
 * @param {string} key Map key (usually a purl)
 * @param {string} value Value to add; no-op when key or value is falsy, or
 *   when the value is longer than MAX_DOSAI_VALUE_LENGTH
 * @param {{remaining: number, dropped: number}} [budget] Evidence budget of
 *   the report, from {@link createDosaiEvidenceBudget}; a new value that does
 *   not fit is left out and counted
 * @returns {void}
 */
export function addDosaiSetValue(map, key, value, budget) {
  if (!key || !value) {
    return;
  }
  const length = String(value).length;
  if (length > MAX_DOSAI_VALUE_LENGTH) {
    if (budget) {
      budget.dropped++;
    }
    return;
  }
  if (map[key]?.has(value)) {
    return;
  }
  if (budget) {
    if (length > budget.remaining) {
      budget.dropped++;
      return;
    }
    budget.remaining -= length;
  }
  map[key] ??= new Set();
  map[key].add(value);
}

/**
 * Format a `file#line` location string from a dosai node or location item.
 *
 * @param {Object} item Dosai node, edge, or location object carrying Path/FileName and LineNumber fields
 * @returns {string|undefined} Location string with a `#line` suffix when available, or undefined when no file is known
 */
export function dosaiLocation(item) {
  const location = item?.Location || item?.CallLocation || item;
  const fileName =
    location?.Path || location?.FileName || item?.Path || item?.FileName;
  if (!fileName || fileName === "<unknown>") {
    return undefined;
  }
  const lineNumber = location?.LineNumber || item?.LineNumber;
  return occurrenceLocationKey(fileName, lineNumber);
}

function dosaiSourceFileName(item) {
  const location = item?.Location || item?.CallLocation || item;
  return String(
    location?.Path || location?.FileName || item?.Path || item?.FileName || "",
  );
}

function dosaiSourceLineNumber(item) {
  const location = item?.Location || item?.CallLocation || item;
  return location?.LineNumber || item?.LineNumber;
}

/**
 * Format the `file#line` location of a dosai MethodCalls row, relative to the
 * scanned directory like dosai's source rows.
 *
 * A call site found in assembly IL names its file through the PDB. dosai 5
 * writes it relative to the scan root and leaves Path out when the file has
 * no place in the tree; dosai 4 writes the PDB path as it is: absolute for a
 * local build, `/_/` for a deterministic one (owasp-dep-scan/dosai#79). An
 * absolute path under the scanned directory is made relative to it, and any
 * other build path, or a missing one, gives way to the file name, as for call
 * graph edges, so both versions list a call site found in source and in IL
 * once. Where no sequence point covers a call, the row names the assembly and
 * its line is an IL offset, which is no source location.
 *
 * @param {Object} methodCall Dosai MethodCalls row
 * @param {string} [srcPath] Directory dosai analyzed
 * @returns {string|undefined} Location string, or undefined when the row names no source file
 */
export function dosaiCallSiteLocation(methodCall, srcPath) {
  const file = dosaiCallSiteFile(methodCall, srcPath);
  const lowerFile = file?.toLowerCase();
  if (!file || lowerFile.endsWith(".dll") || lowerFile.endsWith(".exe")) {
    return undefined;
  }
  return occurrenceLocationKey(file, methodCall?.LineNumber);
}

function dosaiCallSiteFile(methodCall, srcPath) {
  const filePath = methodCall?.Path;
  if (filePath && filePath !== "<unknown>") {
    if (!isAbsolute(filePath) && !win32.isAbsolute(filePath)) {
      return filePath;
    }
    if (srcPath && isAbsolute(filePath)) {
      const relativePath = relative(resolve(srcPath), filePath);
      if (
        relativePath &&
        relativePath !== ".." &&
        !relativePath.startsWith(`..${sep}`) &&
        !isAbsolute(relativePath)
      ) {
        return relativePath;
      }
    }
  }
  const fileName = methodCall?.FileName || filePath;
  if (!fileName || fileName === "<unknown>") {
    return undefined;
  }
  // dosai 4 kept a Windows build's whole path as the file name on Linux.
  return fileName.slice(
    Math.max(fileName.lastIndexOf("/"), fileName.lastIndexOf("\\")) + 1,
  );
}

// A fact names a call graph item by id any number of times, so the item's
// source location is worked out once, whichever of the two readers below is
// asked. A report decides how long its paths are.
const sourceLocationCache = new WeakMap();

function cachedSourceLocation(item, sourceLocationOf) {
  if (!item || typeof item !== "object") {
    return sourceLocationOf(item);
  }
  if (!sourceLocationCache.has(item)) {
    sourceLocationCache.set(item, sourceLocationOf(item));
  }
  return sourceLocationCache.get(item);
}

/**
 * Return a validated source location for .NET source extensions, from a call graph node.
 *
 * @param {Object} node Dosai call graph node object
 * @returns {string|undefined} Location string, or undefined unless the file is .cs/.vb/.fs/.fsx/.r with a positive line number
 */
export function dosaiSourceLocationFromNode(node) {
  return cachedSourceLocation(node, sourceLocationFromNode);
}

function sourceLocationFromNode(node) {
  const location = dosaiLocation(node);
  const fileName = dosaiSourceFileName(node).toLowerCase();
  const lineNumber = dosaiSourceLineNumber(node);
  if (!location || !/\.(cs|vb|fs|fsx|r)$/i.test(fileName)) {
    return undefined;
  }
  if (!lineNumber || lineNumber <= 0) {
    return undefined;
  }
  return location;
}

/**
 * Return a validated source location for .NET source extensions, from a location object.
 *
 * @param {Object} location Dosai location object carrying Path/FileName and LineNumber fields
 * @returns {string|undefined} Location string, or undefined unless the file is .cs/.vb/.fs/.fsx/.r with a positive line number
 */
export function dosaiSourceLocation(location) {
  return cachedSourceLocation(location, sourceLocationFromLocation);
}

function sourceLocationFromLocation(location) {
  const sourceLocation = dosaiLocation(location);
  const fileName = dosaiSourceFileName(location);
  const lineNumber = dosaiSourceLineNumber(location);
  if (!sourceLocation || !/\.(cs|vb|fs|fsx|r)$/i.test(fileName)) {
    return undefined;
  }
  if (!lineNumber || lineNumber <= 0) {
    return undefined;
  }
  return sourceLocation;
}

/**
 * Split a purl into its version-free identity key and its version.
 *
 * @param {string} purl Package URL string
 * @returns {{key: string, version: (string|undefined)}|undefined} Parts, or undefined for an empty input
 */
function dosaiPurlParts(purl) {
  const key = normalizeDosaiPurlKey(purl);
  if (!key) {
    return undefined;
  }
  let version;
  try {
    version = Purl.parse(purl).version || undefined;
  } catch (_err) {
    const at = purl.split("?")[0].split("#")[0].lastIndexOf("@");
    version = at > 0 ? purl.slice(at + 1).split("?")[0] : undefined;
  }
  return { key, version };
}

/**
 * The manifests a component was identified from, as recorded in its
 * `internal:SrcFile` values.
 *
 * @param {Object} component BOM component
 * @returns {string[]} Manifest paths as recorded
 */
function componentSrcFiles(component) {
  const files = new Set();
  for (const property of component?.properties || []) {
    if (property?.name === "internal:SrcFile" && property.value) {
      files.add(`${property.value}`);
    }
  }
  return [...files];
}

/**
 * Resolve a recorded manifest path. A BOM records it relative to the scanned
 * directory, a scan in progress as found; a relative path that does not exist
 * under the scanned directory is tried against the working directory.
 *
 * @param {string} file Manifest path as recorded
 * @param {string} [srcPath] Scanned directory
 * @returns {string} Absolute manifest path
 */
function resolveManifestPath(file, srcPath) {
  if (isAbsolute(file)) {
    return file;
  }
  const fromSrcPath = resolve(srcPath || ".", file);
  if (!srcPath || isExistingPathInsideProject(fromSrcPath, srcPath)) {
    return fromSrcPath;
  }
  const fromCwd = resolve(file);
  return isExistingPathInsideProject(fromCwd, srcPath) ? fromCwd : fromSrcPath;
}

// The largest project.assets.json read to find the project it belongs to.
const MAX_ASSETS_FILE_BYTES = 256 * 1024 * 1024;

/**
 * The project directory a .NET manifest belongs to. A project.assets.json
 * names its project, which can sit anywhere relative to the file: beside its
 * `obj/`, or apart from it with an artifacts layout or a moved `obj/`. The other
 * manifests sit in the project directory.
 *
 * @param {string} file Absolute manifest path
 * @param {string} [srcPath] Scanned directory. A project the manifest places
 *        outside it is neither looked up on disk nor used.
 * @returns {string} Absolute project directory
 */
function manifestProjectDir(file, srcPath) {
  const dir = dirname(file);
  if (basename(file).toLowerCase() === "project.assets.json") {
    try {
      const restore = JSON.parse(
        readRegularTextFile(realpathSync(file), MAX_ASSETS_FILE_BYTES),
      )?.project?.restore;
      const projectFile = dotnetRestoredProjectFile(
        file,
        restore?.projectPath,
        restore?.outputPath,
      );
      const projectDir = projectFile && dirname(projectFile);
      if (
        projectDir &&
        (srcPath
          ? isExistingPathInsideProject(projectDir, srcPath)
          : safeExistsSync(projectDir))
      ) {
        return projectDir;
      }
    } catch (_err) {
      // An unreadable file falls back to its location
    }
  }
  return basename(dir) === "obj" ? dirname(dir) : dir;
}

/**
 * The project directories a candidate's manifests belong to, worked out on
 * first use: only a record that names a version the BOM lacks, of a package
 * the BOM holds in several versions, needs them.
 *
 * @param {Object} candidate Candidate built by buildDosaiPurlAliasMap
 * @param {Map<string, string>} purlAliasMap Alias map carrying srcPath and the directory cache
 * @returns {string[]} Absolute project directories
 */
function candidateProjectDirs(candidate, purlAliasMap) {
  if (!candidate.projectDirs) {
    const dirs = new Set();
    for (const file of candidate.srcFiles) {
      const path = resolveManifestPath(file, purlAliasMap?.srcPath);
      let dir = purlAliasMap?.projectDirCache?.get(path);
      if (!dir) {
        dir = manifestProjectDir(path, purlAliasMap?.srcPath);
        purlAliasMap?.projectDirCache?.set(path, dir);
      }
      dirs.add(dir);
    }
    candidate.projectDirs = [...dirs];
  }
  return candidate.projectDirs;
}

/**
 * Build a purl alias map from BOM components.
 *
 * Maps each component purl to itself, and indexes the components by their
 * version-free identity, so a dosai-reported purl can be reconciled by version
 * (see {@link resolveDosaiComponentPurl}). Two versions of one package are two
 * components, and nothing here picks one of them on a name alone.
 *
 * @param {Object[]} [components] Component objects with purl fields
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed, which its relative locations
 *        and the BOM's relative manifest paths are relative to
 * @returns {Map<string, string>} Map of purl to canonical component purl, carrying the identity index
 */
export function buildDosaiPurlAliasMap(components = [], options = {}) {
  const purlAliasMap = new Map();
  const candidatesByKey = new Map();
  const candidateByPurl = new Map();
  for (const component of components) {
    if (!component?.purl) {
      continue;
    }
    purlAliasMap.set(component.purl, component.purl);
    const parts = dosaiPurlParts(component.purl);
    if (!parts) {
      continue;
    }
    const candidates = candidatesByKey.get(parts.key) || [];
    const existing = candidateByPurl.get(component.purl);
    if (existing) {
      for (const file of componentSrcFiles(component)) {
        if (!existing.srcFiles.includes(file)) {
          existing.srcFiles.push(file);
        }
      }
    } else {
      const candidate = {
        purl: component.purl,
        version: parts.version,
        srcFiles: componentSrcFiles(component),
      };
      candidates.push(candidate);
      candidateByPurl.set(component.purl, candidate);
    }
    candidatesByKey.set(parts.key, candidates);
  }
  purlAliasMap.candidatesByKey = candidatesByKey;
  purlAliasMap.candidateByPurl = candidateByPurl;
  purlAliasMap.srcPath = options.srcPath;
  purlAliasMap.projectDirCache = new Map();
  // A fact is resolved once per location, edge and node id it lists, so its
  // purl is parsed, and a location's file resolved, once per alias map.
  purlAliasMap.purlPartsCache = new Map();
  purlAliasMap.locationFileCache = new Map();
  // Indexes of the candidate lists, built on first use and kept as long as
  // the list they index: a report lists thousands of records against one
  // package, and the BOM can hold hundreds of versions of it.
  purlAliasMap.candidateLists = new WeakMap();
  purlAliasMap.dirIndexes = new WeakMap();
  // The nearest project of each file, per candidate list, because a report
  // names one file in thousands of records and each walk up its path costs
  // as much as the path is long.
  purlAliasMap.locationResults = new WeakMap();
  purlAliasMap.versionIndexes = new WeakMap();
  // The nearest .NET project of each directory, and whether it holds restore
  // output, which tells the single-candidate paths whether a record's project
  // restores the package at all.
  purlAliasMap.projectOwnerCache = new Map();
  purlAliasMap.restoreDataCache = new Map();
  purlAliasMap.restoredProjectDirs = undefined;
  return purlAliasMap;
}

/**
 * Index a candidate list by project directory.
 *
 * @param {Object[]} candidates Candidates of one package identity
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {Map<string, string|undefined>} Project directory to the purl of its only
 *          candidate, undefined when several candidates share the directory
 */
function candidatePurlsByDir(candidates, purlAliasMap) {
  let purlByDir = purlAliasMap?.dirIndexes?.get(candidates);
  if (!purlByDir) {
    purlByDir = new Map();
    for (const candidate of candidates) {
      for (const dir of candidateProjectDirs(candidate, purlAliasMap)) {
        purlByDir.set(
          dir,
          !purlByDir.has(dir) || purlByDir.get(dir) === candidate.purl
            ? candidate.purl
            : undefined,
        );
      }
    }
    purlAliasMap?.dirIndexes?.set(candidates, purlByDir);
  }
  return purlByDir;
}

/**
 * The absolute file a record location names, cached per location.
 *
 * @param {string} location Location string (`path` or `path#line`), relative to srcPath or absolute
 * @param {Map<string, string>} purlAliasMap Alias map carrying srcPath and the location cache
 * @returns {string} Absolute file path
 */
function locationFile(location, purlAliasMap) {
  let file = purlAliasMap?.locationFileCache?.get(location);
  if (!file) {
    file = resolve(purlAliasMap?.srcPath || ".", `${location}`.split("#")[0]);
    purlAliasMap?.locationFileCache?.set(location, file);
  }
  return file;
}

// The extensions of the project file that owns the sources beside it.
const DOTNET_PROJECT_EXTENSIONS = [".csproj", ".fsproj", ".vbproj"];

/**
 * Whether a directory holds a .NET project file.
 *
 * @param {string} dir Directory to inspect
 * @returns {boolean} True when a `*.csproj`, `*.fsproj` or `*.vbproj` sits in it
 */
function isDotnetProjectDir(dir) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch (_err) {
    return false;
  }
  const lowerEntries = entries.map((entry) => entry.toLowerCase());
  return DOTNET_PROJECT_EXTENSIONS.some((extension) =>
    lowerEntries.some((entry) => entry.endsWith(extension)),
  );
}

/**
 * The nearest directory at or above `startDir` that holds a .NET project file.
 * A project owns the sources at and below its directory, so this is the
 * project the record's file belongs to.
 *
 * @param {string} startDir Directory to walk up from
 * @param {Map<string, string>} purlAliasMap Alias map carrying the per-directory cache
 * @returns {string|undefined} Project directory, or undefined when none
 */
function nearestProjectDir(startDir, purlAliasMap) {
  const cache = purlAliasMap?.projectOwnerCache;
  // Only the projects inside the scanned directory are read, so a scan
  // without one has no owning project to consult.
  if (!purlAliasMap?.srcPath) {
    return undefined;
  }
  const root = resolve(purlAliasMap.srcPath);
  const visited = [];
  let dir = startDir;
  let owner;
  for (;;) {
    if (cache?.has(dir)) {
      owner = cache.get(dir);
      break;
    }
    // A project above the scanned directory is not part of the scan, and
    // its restore output says nothing about the records found in it.
    const below = relative(root, dir);
    if (below.startsWith("..") || isAbsolute(below)) {
      owner = undefined;
      break;
    }
    visited.push(dir);
    if (isDotnetProjectDir(dir)) {
      owner = dir;
      break;
    }
    const parent = dirname(dir);
    // The file-system root holds only a file that is the root itself
    if (parent === dir || parent === dirname(parent)) {
      owner = undefined;
      break;
    }
    dir = parent;
  }
  // Every directory on the way shares the owner found below it
  for (const dir of visited) {
    cache?.set(dir, owner);
  }
  return owner;
}

/**
 * The project directories whose project.assets.json the BOM was made from,
 * wherever the build keeps that file.
 *
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {Set<string>} Absolute project directories
 */
function restoredProjectDirs(purlAliasMap) {
  const dirs = new Set();
  const seen = new Set();
  for (const candidate of purlAliasMap?.candidateByPurl?.values() || []) {
    for (const file of candidate.srcFiles) {
      if (
        !seen.has(file) &&
        basename(file).toLowerCase() === "project.assets.json"
      ) {
        for (const dir of candidateProjectDirs(
          { srcFiles: [file] },
          purlAliasMap,
        )) {
          dirs.add(dir);
        }
      }
      seen.add(file);
    }
  }
  return dirs;
}

/**
 * Whether NuGet restore output, which names the packages a project restores,
 * is known for a project directory.
 *
 * @param {string} projectDir Project directory
 * @param {Map<string, string>} purlAliasMap Alias map carrying the restore cache
 * @returns {boolean} True when `obj/project.assets.json` or a
 *          `packages.lock.json` sits in the project, or the BOM was made from
 *          a project.assets.json that names a project there
 */
function projectHasRestoreData(projectDir, purlAliasMap) {
  const cache = purlAliasMap?.restoreDataCache;
  if (cache?.has(projectDir)) {
    return cache.get(projectDir);
  }
  let has = false;
  for (const file of [
    join(projectDir, "obj", "project.assets.json"),
    join(projectDir, "obj", "packages.lock.json"),
    join(projectDir, "packages.lock.json"),
  ]) {
    if (safeExistsSync(file)) {
      has = true;
      break;
    }
  }
  if (!has && purlAliasMap) {
    purlAliasMap.restoredProjectDirs ??= restoredProjectDirs(purlAliasMap);
    has = purlAliasMap.restoredProjectDirs.has(projectDir);
  }
  cache?.set(projectDir, has);
  return has;
}

/**
 * Whether a record may be credited to the candidate it names.
 *
 * The restore output is the oracle for the case the location alone cannot
 * settle. The project that owns the record's location, the nearest directory
 * at or above the file that holds a .NET project file, restores the packages
 * its manifests list, and a candidate's own manifests name the projects that
 * restore its version. When the owning project's restore output is present
 * and names other projects than the candidate's, the record sits in a project
 * that pruned the package, and it is credited to no candidate, even when the
 * candidate is the only one. An owning project that is unknown, or one
 * without restore output (an unbuilt tree), keeps the record with the
 * candidate, which is all an unbuilt tree can say.
 *
 * @param {Object|undefined} candidate Candidate built by buildDosaiPurlAliasMap
 * @param {string} location Location string (`path` or `path#line`), relative to srcPath or absolute
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {boolean} True when the record may be credited to the candidate
 */
function locationRestoresCandidate(candidate, location, purlAliasMap) {
  if (!candidate || !location) {
    return true;
  }
  const file = locationFile(location, purlAliasMap);
  const owner = nearestProjectDir(dirname(file), purlAliasMap);
  if (!owner || !projectHasRestoreData(owner, purlAliasMap)) {
    return true;
  }
  return candidateProjectDirs(candidate, purlAliasMap).includes(owner);
}

/**
 * Index a candidate list by version, compared case-insensitively.
 *
 * @param {Object[]} candidates Candidates of one package identity
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {Map<string, string|undefined>} Lowercase version to the purl of its only
 *          candidate, undefined when several candidates share the version
 */
function candidatePurlsByVersion(candidates, purlAliasMap) {
  let purlByVersion = purlAliasMap?.versionIndexes?.get(candidates);
  if (!purlByVersion) {
    purlByVersion = new Map();
    for (const candidate of candidates) {
      const version = candidate.version?.toLowerCase();
      if (version !== undefined) {
        purlByVersion.set(
          version,
          purlByVersion.has(version) ? undefined : candidate.purl,
        );
      }
    }
    purlAliasMap?.versionIndexes?.set(candidates, purlByVersion);
  }
  return purlByVersion;
}

/**
 * The candidate whose project directory is the nearest one holding a file.
 *
 * @param {Object[]} candidates Candidates of one package identity
 * @param {string} location Location string (`path` or `path#line`), relative to srcPath or absolute
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {string|undefined} Candidate purl, or undefined when no single candidate is nearest
 */
function candidateForLocation(candidates, location, purlAliasMap) {
  if (!location) {
    return undefined;
  }
  const file = locationFile(location, purlAliasMap);
  // Every project directory holding the file is an ancestor of it, so the
  // nearest one is the first met walking up from the file: a record costs
  // the depth of its path rather than the number of versions in the BOM.
  let results = purlAliasMap?.locationResults?.get(candidates);
  if (!results && purlAliasMap?.locationResults) {
    results = new Map();
    purlAliasMap.locationResults.set(candidates, results);
  }
  if (results?.has(file)) {
    return results.get(file);
  }
  const purlByDir = candidatePurlsByDir(candidates, purlAliasMap);
  let found;
  for (let dir = file; ; ) {
    if (purlByDir.has(dir)) {
      found = purlByDir.get(dir);
      break;
    }
    const parent = dirname(dir);
    // The file-system root holds only a file that is the root itself
    if (parent === dir || parent === dirname(parent)) {
      break;
    }
    dir = parent;
  }
  results?.set(file, found);
  return found;
}

/**
 * Choose among the components that share a file name (two versions of a
 * package ship the same DLLs): the only one, else the one whose project
 * directory is nearest the record's location. The only candidate still loses
 * a record whose owning project has restore output that names other projects,
 * since that project pruned the package (see
 * {@link locationRestoresCandidate}).
 *
 * @param {Iterable<string>} purls Candidate component purls, a collection that is
 *        not changed once passed
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @param {string} [location] Source location of the dosai record (`path` or `path#line`)
 * @returns {string|undefined} The component purl, or undefined when it cannot be told
 */
export function pickDosaiComponentByLocation(purls, purlAliasMap, location) {
  // A caller asks about the same collection for every record naming its
  // file, so the candidate list, and with it the directory index, is kept.
  let candidates = purlAliasMap?.candidateLists?.get(purls);
  if (!candidates) {
    const wanted = new Set(purls);
    if (wanted.size <= 1) {
      const [purl] = wanted;
      // The only candidate still loses a record whose project pruned the
      // package, when the restore output says so.
      return locationRestoresCandidate(
        purlAliasMap?.candidateByPurl?.get(purl),
        location,
        purlAliasMap,
      )
        ? purl
        : undefined;
    }
    candidates = [];
    for (const purl of wanted) {
      const candidate = purlAliasMap?.candidateByPurl?.get(purl);
      if (candidate) {
        candidates.push(candidate);
      }
    }
    if (purls && typeof purls === "object") {
      purlAliasMap?.candidateLists?.set(purls, candidates);
    }
  }
  return restoredCandidateForLocation(candidates, location, purlAliasMap);
}

/**
 * The candidate nearest a record's location, kept only when the project that
 * owns the location restores it. A candidate whose project directory is an
 * ancestor of the record's own project, such as one listed in a
 * `Directory.Packages.props` at the repository root, is otherwise the nearest
 * even for a project that pruned the package.
 *
 * @param {Object[]} candidates Candidates of one package identity
 * @param {string} location Location string (`path` or `path#line`), relative to srcPath or absolute
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @returns {string|undefined} Candidate purl, or undefined
 */
function restoredCandidateForLocation(candidates, location, purlAliasMap) {
  const purl = candidateForLocation(candidates, location, purlAliasMap);
  if (!purl) {
    return undefined;
  }
  return locationRestoresCandidate(
    purlAliasMap?.candidateByPurl?.get(purl),
    location,
    purlAliasMap,
  )
    ? purl
    : undefined;
}

/**
 * Resolve a dosai-reported purl to a BOM component purl.
 *
 * The exact purl wins, then the same package at the same version (ids compare
 * case-insensitively). A versionless purl, or a version the BOM does not hold,
 * maps to the package's only component when it has one, unless the record's
 * location names a project whose restore output says it pruned the package, in
 * which case the record maps to nothing (see {@link locationRestoresCandidate}).
 * When the BOM holds several versions, the record's location picks the version
 * of the project that file belongs to; without a location that settles it the
 * purl maps to nothing rather than to an arbitrary version (issue dosai#72).
 *
 * @param {string} purl Purl reported by dosai
 * @param {Map<string, string>} purlAliasMap Alias map built by buildDosaiPurlAliasMap
 * @param {string} [location] Source location of the dosai record (`path` or `path#line`)
 * @returns {string|undefined} Canonical component purl, the input purl when the BOM has no
 *          component of that package, or undefined when empty or ambiguous
 */
export function resolveDosaiComponentPurl(purl, purlAliasMap, location) {
  if (!purl) {
    return undefined;
  }
  const exact = purlAliasMap?.get(purl);
  if (exact) {
    return exact;
  }
  let parts = purlAliasMap?.purlPartsCache?.get(purl);
  if (!parts) {
    parts = dosaiPurlParts(purl);
    purlAliasMap?.purlPartsCache?.set(purl, parts);
  }
  const candidates = parts && purlAliasMap?.candidatesByKey?.get(parts.key);
  if (!candidates?.length) {
    return purl;
  }
  if (parts.version) {
    const sameVersion = candidatePurlsByVersion(candidates, purlAliasMap).get(
      parts.version.toLowerCase(),
    );
    if (sameVersion) {
      return sameVersion;
    }
  }
  if (candidates.length === 1) {
    return locationRestoresCandidate(candidates[0], location, purlAliasMap)
      ? candidates[0].purl
      : undefined;
  }
  return restoredCandidateForLocation(candidates, location, purlAliasMap);
}
