import "../core/directoryOrder.js";

import { readFileSync, realpathSync, statSync } from "node:fs";
import { sep as _sep, basename, dirname, join, resolve } from "node:path";

import { build } from "@cdxgen/cdx-purl";
import { globSync } from "glob";

import { DEBUG_MODE } from "../core/activity.js";
import { readRegularTextFile, readScanFileText } from "../core/boundedFile.js";
import { shouldFetchLicense } from "../core/env.js";
import {
  followsExternalSymlinks,
  isScanFile,
  linkBoundedGlobOptions,
  safeExistsSync,
} from "../core/fs.js";
import {
  boundUntrustedGlobPatterns,
  globLeavesRoot,
} from "../core/globPatterns.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { thoughtLog, traceLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { scalarText } from "../core/scalar.js";
import { parseToml } from "../core/toml.js";
import { printErrorDetail } from "../core/toolOutput.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { isAllowedPath, isAllowedRealPath } from "../inventory/source.js";
import { getCratesMetadata, normalizeCargoIntegrity } from "./ecosystems.js";

/**
 * Convert list of file paths to components
 *
 * @param {Array} fileList List of file paths
 *
 * @returns {Array} List of components
 */
function fileListToComponents(fileList) {
  const components = [];
  for (const afile of fileList) {
    components.push({
      name: basename(afile),
      type: "file",
      properties: [
        {
          name: "internal:SrcFile",
          value: afile,
        },
      ],
    });
  }
  return components;
}

/**
 * Per-scan state for attaching dep-info files to components, keyed by the
 * `pkgFilesMap` object a scan shares between its manifest and lock file
 * parsers.
 */
const crateFileIndexes = new WeakMap();

/**
 * Group the dep-info files of one crate by the version their path names.
 *
 * A dep-info file names a crate, not a locked version, so a crate locked in
 * many versions must not copy the whole list into every version. Registry and
 * vendored sources live in a directory named `<crate>-<version>`, which
 * assigns each file to exactly one version. A list without such a directory
 * (a local crate) belongs to the first component that asks for it.
 *
 * @param {string} name Crate name
 * @param {string[]} files Files of the crate
 * @returns {{ byVersion: Map<string, string[]>, unversioned: string[], claimed: boolean }}
 */
function indexCrateFiles(name, files) {
  const byVersion = new Map();
  const unversioned = [];
  const prefix = `${name}-`;
  for (const afile of files) {
    if (typeof afile !== "string") {
      continue;
    }
    let version;
    for (const segment of afile.split(/[\\/]/u)) {
      if (
        segment.startsWith(prefix) &&
        segment.length > prefix.length &&
        segment.charCodeAt(prefix.length) >= 48 &&
        segment.charCodeAt(prefix.length) <= 57
      ) {
        version = segment.slice(prefix.length);
        break;
      }
    }
    if (version === undefined) {
      unversioned.push(afile);
    } else if (byVersion.has(version)) {
      byVersion.get(version).push(afile);
    } else {
      byVersion.set(version, [afile]);
    }
  }
  return { byVersion, unversioned, claimed: false };
}

/**
 * Convert the dep-info files of a crate to the file components of one of its
 * versions. Every file is attached to at most one component of the scan, so a
 * lock file with many packages of one name cannot multiply the list.
 *
 * @param {Object} pkgFilesMap Object with package name and list of files
 * @param {string} name Crate name
 * @param {string} [version] Version of the component, when it has one
 * @param {boolean} [exactVersion] The version is a locked version, not a
 *   requirement from a manifest. Files of other versions are never attached
 *   to a component of an exact version. A requirement names no single
 *   version, so the first component that matches none takes what is left.
 *
 * @returns {Array|undefined} List of components, or undefined when there is nothing to attach
 */
function crateFileComponents(pkgFilesMap, name, version, exactVersion = false) {
  if (
    !pkgFilesMap ||
    !Object.hasOwn(pkgFilesMap, name) ||
    !Array.isArray(pkgFilesMap[name])
  ) {
    return undefined;
  }
  let indexes = crateFileIndexes.get(pkgFilesMap);
  if (!indexes) {
    indexes = new Map();
    crateFileIndexes.set(pkgFilesMap, indexes);
  }
  let index = indexes.get(name);
  if (!index) {
    index = indexCrateFiles(name, pkgFilesMap[name]);
    indexes.set(name, index);
  }
  const files = [];
  const versionFiles = version ? index.byVersion.get(version) : undefined;
  if (versionFiles) {
    files.push(...versionFiles);
    index.byVersion.delete(version);
  }
  if (!index.claimed) {
    index.claimed = true;
    files.push(...index.unversioned);
  }
  if (!versionFiles && !exactVersion) {
    for (const remaining of index.byVersion.values()) {
      files.push(...remaining);
    }
    index.byVersion.clear();
  }
  return files.length ? fileListToComponents(files) : undefined;
}

/**
 * Parse dependency info from the `[package]` node in `cargo.toml` or `cargo.lock`
 * @param {Object} packageNode
 * @returns {Object} dependency info
 * @throws {Error} if dependency name or version is invalid
 */
function parseCargoDependencyFromPackageNode(packageNode) {
  const pkg = {};
  const pkgName = packageNode["name"];
  let group = dirname(pkgName.toString());
  if (group === ".") {
    group = "";
  }
  const pkgChecksum = packageNode["checksum"];
  const pkgVersion = packageNode["version"];
  const pkgAuthors = packageNode["authors"];
  const pkgHomepage = packageNode["homepage"];
  const pkgRepository = packageNode["repository"];
  const pkgLicense = packageNode["license"];
  const pkgDependencies = packageNode["dependencies"];

  //  the value of attributes like:
  //  - `version = 1.0.0`
  //  - `version.workspace = true`
  const isExtendFromWorkspace = (attribute) => {
    return attribute?.workspace;
  };
  // A missing name, or a name/version that only exists as an unresolved
  // `*.workspace = true` reference, cannot identify a package. An absent
  // version is fine though: cargo itself records unversioned local packages
  // such as unpublished workspace members as version 0.0.0 (issue #4327).
  if (
    !pkgName ||
    isExtendFromWorkspace(pkgName) ||
    isExtendFromWorkspace(pkgVersion)
  ) {
    throw new Error("name or version is not defined");
  }

  if (!isExtendFromWorkspace(pkgChecksum) && pkgChecksum) {
    const normalizedCargoIntegrity = normalizeCargoIntegrity(pkgChecksum);
    if (normalizedCargoIntegrity) {
      pkg._integrity = normalizedCargoIntegrity;
    }
  }
  if (!isExtendFromWorkspace(pkgName) && pkgName) {
    pkg.group = group;
    pkg.name = basename(pkgName.toString());
  }
  if (pkgVersion) {
    pkg.version = scalarText(pkgVersion);
  } else {
    pkg.version = "0.0.0";
  }
  if (!isExtendFromWorkspace(pkgAuthors) && pkgAuthors) {
    if (Array.isArray(pkgAuthors)) {
      pkg.author = pkgAuthors.join(",");
    } else {
      pkg.author = Object.prototype.toString.call(pkgAuthors);
    }
  }
  if (!isExtendFromWorkspace(pkgHomepage) && pkgHomepage) {
    pkg.homepage = { url: pkgHomepage };
  }
  if (!isExtendFromWorkspace(pkgRepository) && pkgRepository) {
    pkg.repository = { url: pkgRepository };
  }
  if (!isExtendFromWorkspace(pkgLicense) && pkgLicense) {
    pkg.license = pkgLicense;
  }
  if (!isExtendFromWorkspace(pkgDependencies) && pkgDependencies) {
    pkg.dependencies = pkgDependencies;
  }
  const pkgSource = packageNode["source"];
  if (!isExtendFromWorkspace(pkgSource) && typeof pkgSource === "string") {
    pkg.source = pkgSource;
  }
  return pkg;
}

/** The crates.io index, which a cargo purl identifies without a qualifier. */
const CRATES_IO_INDEX_URLS = new Set([
  "https://github.com/rust-lang/crates.io-index",
  "sparse+https://index.crates.io/",
  "sparse+https://index.crates.io",
]);

/**
 * Describe a cargo source string, as a lock file spells it, so a component can
 * say where it came from and whether that is the public registry.
 *
 * A crate resolved from an alternative or private registry shares its name and
 * version with whatever crates.io publishes under them, so the registry has to
 * take part in the component's identity.
 *
 * @param {string} source Lock file `source` value
 * @returns {{kind: string, url: string, isAlternateRegistry: boolean}|undefined} Source facts
 */
function cargoSourceInfo(source) {
  if (!source || typeof source !== "string") {
    return undefined;
  }
  const separatorIndex = source.indexOf("+");
  if (separatorIndex === -1) {
    return { kind: source, url: "", isAlternateRegistry: false };
  }
  const kind = source.slice(0, separatorIndex);
  let url = source.slice(separatorIndex + 1);
  if (kind === "sparse") {
    // `sparse+https://…` is a registry protocol, not a source kind.
    return {
      kind: "registry",
      url,
      isAlternateRegistry: !CRATES_IO_INDEX_URLS.has(source),
    };
  }
  if (kind === "git") {
    // The fragment is the resolved commit, which the purl carries separately.
    url = url.split("#")[0];
  }
  return {
    kind,
    url,
    isAlternateRegistry:
      kind === "registry" && !CRATES_IO_INDEX_URLS.has(url.replace(/\/$/, "")),
  };
}

/**
 * The `repository_url` qualifier a cargo source string contributes to a purl,
 * or undefined when the crate comes from crates.io or from a source that is
 * not a registry. Dependency references compare sources through this helper,
 * so an edge ends up with the same qualifier as the component it points at.
 *
 * @param {string} source Lock file `source` value
 * @returns {string|undefined} The registry url, or undefined
 */
function cargoRepositoryUrlQualifier(source) {
  const sourceInfo = cargoSourceInfo(source);
  return sourceInfo?.isAlternateRegistry && sourceInfo.url
    ? sourceInfo.url
    : undefined;
}

/**
 * Build the purl for a cargo package, qualifying it with the registry when the
 * crate does not come from crates.io.
 *
 * @param {{name: string, group?: string, version?: string, source?: string}} pkg Package identity
 * @returns {string} cargo purl
 */
function buildCargoPurl(pkg) {
  const repositoryUrl = cargoRepositoryUrlQualifier(pkg?.source);
  const qualifiers = repositoryUrl
    ? { repository_url: repositoryUrl }
    : undefined;
  return build({
    type: "cargo",
    namespace: pkg?.group || null,
    name: pkg?.name,
    version: pkg?.version || null,
    qualifiers,
  });
}

function cargoIntegrityToComponentHash(integrity) {
  const normalizedIntegrity = normalizeCargoIntegrity(integrity);
  if (!normalizedIntegrity) {
    return undefined;
  }
  const [, algorithm, digest] = /^(sha256|sha384)-([a-f0-9]+)$/i.exec(
    normalizedIntegrity,
  );
  return {
    alg: algorithm.toLowerCase() === "sha384" ? "SHA-384" : "SHA-256",
    content: digest,
  };
}

// The largest Cargo manifest that is read. Real ones are a few kilobytes.
const MAX_CARGO_MANIFEST_BYTES = 8 * 1024 * 1024;

// One scan asks for the same manifest many times: as the workspace root of
// every member, as an ancestor of every crate below it and as the target of
// every path dependency that names it. The optional cache keeps the parsed
// manifest, or the fact that it could not be parsed, for the callers sharing it.
// It is keyed by the real path, so a manifest that is reached through symlinked
// directories under many names is still parsed once. Only a regular file within
// the size limit is opened, since a read of a FIFO or of a device never ends.
// Which directory the file may be in is for the caller to decide.
function readCargoTomlData(cargoTomlFile, manifestCache) {
  if (!cargoTomlFile || !safeExistsSync(cargoTomlFile)) {
    return undefined;
  }
  let realFile;
  try {
    realFile = realpathSync(cargoTomlFile);
  } catch {
    return undefined;
  }
  if (manifestCache?.has(realFile)) {
    return manifestCache.get(realFile);
  }
  let cargoData;
  try {
    const manifestText = readRegularTextFile(
      realFile,
      MAX_CARGO_MANIFEST_BYTES,
    );
    if (manifestText === undefined) {
      thoughtLog(
        `${cargoTomlFile} is not a regular file of at most ${MAX_CARGO_MANIFEST_BYTES} bytes, so it is not read.`,
      );
    } else {
      cargoData = parseToml(manifestText);
    }
  } catch (error) {
    traceLog("cargo", {
      cargoTomlFile,
      error: error.message,
    });
    if (DEBUG_MODE) {
      reportMessage(
        "CDX1112",
        { file: cargoTomlFile },
        { ecosystem: "rust", subject: cargoTomlFile },
      );
      printErrorDetail(error);
    }
  }
  manifestCache?.set(realFile, cargoData);
  return cargoData;
}

/**
 * The names a scan root goes by: as written and with its links resolved.
 *
 * @param {string} scanRoot Directory being scanned
 * @returns {string[]} Absolute paths of the scan root
 */
function cargoScanRootNames(scanRoot) {
  const names = [resolve(scanRoot)];
  try {
    names.push(realpathSync(names[0]));
  } catch {
    // A directory that does not exist has only its written name.
  }
  return names;
}

/** Whether a path is written inside the scan root. Nothing is looked up. */
function isWrittenInCargoScanRoot(filePath, scanRoot) {
  return cargoScanRootNames(scanRoot).some((root) =>
    isPathInsideProject(filePath, root),
  );
}

/**
 * Whether the manifest of a workspace member or of a path dependency may be
 * read. It has to be a regular file within the allowed paths and, when the
 * scan root is known, inside it once links are followed. A path written outside
 * the scan root is refused before anything is asked of the file system, so a
 * scanned manifest cannot find out what exists on the host.
 *
 * @param {string} cargoTomlFile Absolute path of the manifest
 * @param {string} [scanRoot] Directory being scanned
 * @returns {boolean} true when the manifest may be read
 */
function isReadableCargoManifest(cargoTomlFile, scanRoot) {
  if (!isAllowedPath(cargoTomlFile)) {
    return false;
  }
  if (scanRoot) {
    if (
      !followsExternalSymlinks() &&
      !isWrittenInCargoScanRoot(cargoTomlFile, scanRoot)
    ) {
      thoughtLog(
        `${cargoTomlFile} is outside ${scanRoot}, so it is not looked up.`,
      );
      return false;
    }
    if (!isScanFile(cargoTomlFile, scanRoot)) {
      return false;
    }
  } else {
    try {
      if (!statSync(cargoTomlFile).isFile()) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return isAllowedRealPath(cargoTomlFile);
}

/**
 * Resolve every manifest path in a visited set so relative and absolute
 * inputs compare equal. Only a set handed in by an outside caller can hold
 * unresolved paths: the workspace member recursion shares one set that the
 * parser itself fills with resolved paths, so it passes
 * `visitedCargoTomlFilesResolved` and skips the pass. Without that, every
 * member would re-resolve all manifests visited before it.
 *
 * @param {Set<string>} visitedCargoTomlFiles Visited manifest paths (mutated)
 * @param {object} [context] manifest parse context
 */
function normalizeVisitedCargoTomlFiles(visitedCargoTomlFiles, context = {}) {
  if (context?.visitedCargoTomlFilesResolved) {
    return;
  }
  for (const visitedCargoTomlFile of visitedCargoTomlFiles) {
    if (typeof visitedCargoTomlFile === "string") {
      visitedCargoTomlFiles.add(resolve(visitedCargoTomlFile));
    }
  }
}

function isCargoWorkspaceReference(value) {
  return Boolean(value?.workspace);
}

function cargoPackageInfoToPurl(pkg) {
  return decodeURIComponent(
    build({
      type: "cargo",
      namespace: pkg?.group || null,
      name: pkg?.name,
      version: pkg?.version || null,
    }),
  );
}

function resolveCargoDependencyAliasName(dependencyName, dependencyNode) {
  if (
    dependencyNode &&
    typeof dependencyNode === "object" &&
    typeof dependencyNode.package === "string" &&
    dependencyNode.package
  ) {
    return dependencyNode.package;
  }
  return dependencyName;
}

function resolveCargoWorkspaceContext(cargoTomlFile, cargoData, context = {}) {
  if (
    context?.workspaceRootFile &&
    context?.workspaceRootData &&
    safeExistsSync(context.workspaceRootFile)
  ) {
    return {
      isVirtualWorkspace: !context.workspaceRootData?.package,
      isWorkspaceRoot: context.workspaceRootFile === cargoTomlFile,
      manifestCache: context.manifestCache,
      scanRoot: context.scanRoot,
      workspaceData: context.workspaceRootData.workspace,
      workspaceRootData: context.workspaceRootData,
      workspaceRootFile: context.workspaceRootFile,
    };
  }
  const scanRoot = context?.scanRoot;
  let currentDir = dirname(cargoTomlFile);
  while (currentDir && currentDir !== dirname(currentDir)) {
    const candidateFile = join(currentDir, "Cargo.toml");
    let candidateData;
    if (candidateFile === cargoTomlFile) {
      candidateData = cargoData;
    } else if (scanRoot && isWrittenInCargoScanRoot(candidateFile, scanRoot)) {
      if (isScanFile(candidateFile, scanRoot)) {
        candidateData = readCargoTomlData(candidateFile, context.manifestCache);
      }
    } else {
      // The workspace root of a crate may lie above the scanned directory, but
      // no further up than the allowed paths reach.
      if (!isAllowedPath(candidateFile) || !isAllowedRealPath(candidateFile)) {
        break;
      }
      candidateData = readCargoTomlData(candidateFile, context?.manifestCache);
    }
    if (candidateData?.workspace) {
      return {
        isVirtualWorkspace: !candidateData?.package,
        isWorkspaceRoot: candidateFile === cargoTomlFile,
        manifestCache: context?.manifestCache,
        scanRoot,
        workspaceData: candidateData.workspace,
        workspaceRootData: candidateData,
        workspaceRootFile: candidateFile,
      };
    }
    const parentDir = dirname(currentDir);
    if (parentDir === currentDir) {
      break;
    }
    currentDir = parentDir;
  }
  return { manifestCache: context?.manifestCache, scanRoot };
}

// The most `members` and `exclude` entries of one `[workspace]` table that are
// read. A real workspace names far fewer.
const MAX_CARGO_WORKSPACE_ENTRIES = 10000;

function limitedCargoWorkspaceEntries(entries, fieldName, workspaceRootFile) {
  if (!Array.isArray(entries)) {
    return [];
  }
  if (entries.length > MAX_CARGO_WORKSPACE_ENTRIES) {
    reportMessage(
      "CDX1506",
      {
        file: workspaceRootFile,
        reason: `only the first ${MAX_CARGO_WORKSPACE_ENTRIES} of ${entries.length} workspace ${fieldName} entries are read`,
      },
      { ecosystem: "rust", subject: workspaceRootFile },
    );
    return entries.slice(0, MAX_CARGO_WORKSPACE_ENTRIES);
  }
  return entries;
}

// Expanded glob patterns the members of one workspace may stand for. Each is a
// file search of its own, so the total decides the cost.
const CARGO_WORKSPACE_MEMBER_EXPANSION_BUDGET = 1024;

// What makes a member entry a glob pattern rather than the name of a directory.
const CARGO_MEMBER_GLOB_SYNTAX = /[*?[{]|[!+@]\(/;

/** `[workspace]` tables whose ignored members were already reported. */
const reportedCargoWorkspaces = new WeakSet();

/**
 * Keep a member search out of the directories that lie beside the scan root,
 * which a workspace root above it would otherwise walk.
 *
 * @param {object} globOptions Options from linkBoundedGlobOptions()
 * @param {string} scanRoot Directory being scanned
 * @returns {object} The options to pass to glob instead
 */
function scanRootBoundedGlobOptions(globOptions, scanRoot) {
  const linkBounded = globOptions.ignore;
  const roots = cargoScanRootNames(scanRoot);
  const isBesideScanRoot = (directory) =>
    !roots.some(
      (root) =>
        isPathInsideProject(directory, root) ||
        isPathInsideProject(root, directory),
    );
  return {
    ...globOptions,
    ignore: {
      ignored: (entry) => linkBounded.ignored(entry),
      childrenIgnored: (entry) =>
        isBesideScanRoot(entry.fullpath()) ||
        linkBounded.childrenIgnored(entry),
    },
  };
}

function resolveCargoWorkspaceMembers(
  workspaceRootFile,
  workspaceData,
  scanRoot,
) {
  const workspaceRootDir = dirname(workspaceRootFile);
  const members = [];
  const globPatterns = new Set();
  const excludedRoots = new Set();
  const outsidePatterns = [];
  // With CDXGEN_FOLLOW_EXTERNAL_SYMLINKS the operator trusts the tree.
  const boundRoot = followsExternalSymlinks() ? undefined : scanRoot;
  for (const excludedPattern of limitedCargoWorkspaceEntries(
    workspaceData?.exclude,
    "exclude",
    workspaceRootFile,
  )) {
    if (typeof excludedPattern === "string") {
      excludedRoots.add(resolve(workspaceRootDir, excludedPattern));
    }
  }
  for (const memberPattern of limitedCargoWorkspaceEntries(
    workspaceData?.members,
    "members",
    workspaceRootFile,
  )) {
    if (typeof memberPattern !== "string") {
      continue;
    }
    const directMemberFile = resolve(
      workspaceRootDir,
      memberPattern,
      "Cargo.toml",
    );
    if (isReadableCargoManifest(directMemberFile, scanRoot)) {
      members.push(directMemberFile);
    } else if (CARGO_MEMBER_GLOB_SYNTAX.test(memberPattern)) {
      globPatterns.add(join(memberPattern, "Cargo.toml").replaceAll("\\", "/"));
    } else if (
      boundRoot &&
      !isWrittenInCargoScanRoot(directMemberFile, boundRoot)
    ) {
      outsidePatterns.push(memberPattern);
    }
  }
  // The expansion is bounded first, as telling where a pattern leads expands it.
  const { accepted, refused } = boundUntrustedGlobPatterns([...globPatterns], {
    budget: CARGO_WORKSPACE_MEMBER_EXPANSION_BUDGET,
  });
  const searchedPatterns = [];
  for (const pattern of accepted) {
    if (boundRoot && globLeavesRoot(pattern, workspaceRootDir, boundRoot)) {
      outsidePatterns.push(pattern);
    } else {
      searchedPatterns.push(pattern);
    }
  }
  const ignoredCount = refused.length + outsidePatterns.length;
  if (ignoredCount && !reportedCargoWorkspaces.has(workspaceData)) {
    reportedCargoWorkspaces.add(workspaceData);
    const example = refused[0] || {
      pattern: outsidePatterns[0],
      reason: "leads outside the scanned directory",
    };
    reportMessage(
      "CDX1506",
      {
        file: workspaceRootFile,
        reason: `${ignoredCount} member pattern(s) were ignored; '${example.pattern.substring(0, 64)}' ${example.reason}`,
      },
      { ecosystem: "rust", subject: workspaceRootFile },
    );
  }
  // One walk serves every pattern. A walk per pattern would read each
  // directory of the workspace again for each entry.
  if (searchedPatterns.length) {
    const globOptions = linkBoundedGlobOptions(
      {
        absolute: true,
        cwd: workspaceRootDir,
        nodir: true,
        windowsPathsNoEscape: true,
      },
      boundRoot,
    );
    const matchedMemberFiles = globSync(
      searchedPatterns,
      boundRoot
        ? scanRootBoundedGlobOptions(globOptions, boundRoot)
        : globOptions,
    );
    for (const memberFile of matchedMemberFiles) {
      if (isReadableCargoManifest(memberFile, scanRoot)) {
        members.push(memberFile);
      }
    }
  }
  // A member is excluded when its directory or any directory above it is an
  // excluded root, which is looked up by walking up from the member.
  const isExcluded = (memberDir) => {
    let currentDir = memberDir;
    while (true) {
      if (excludedRoots.has(currentDir)) {
        return true;
      }
      const parentDir = dirname(currentDir);
      if (parentDir === currentDir) {
        return false;
      }
      currentDir = parentDir;
    }
  };
  return [...new Set(members)]
    .filter((memberFile) => !isExcluded(resolve(dirname(memberFile))))
    .sort();
}

// A value under `[workspace.package]` or `[workspace.dependencies]` is stated
// once and repeated for every member that says `workspace = true`, so a scan
// costs (value) x (members) unless the value is bounded. Genuine author lists,
// license expressions, URLs and dependency specs are far shorter than this.
const MAX_CARGO_INHERITED_VALUE_LENGTH = 4096;

/** Verdicts of isInheritableCargoValue for the tables and arrays already measured. */
const inheritableCargoValues = new WeakMap();

/**
 * Whether a workspace value is small enough to be copied into the members
 * that inherit it.
 *
 * @param {*} value Value of a `[workspace.package]` or `[workspace.dependencies]` key
 * @param {string} name Key the value belongs to, for the message that tells it is not inherited
 * @returns {boolean} true when the keys and scalars of the value fit the limit
 */
function isInheritableCargoValue(value, name) {
  if (!value || typeof value !== "object") {
    const inheritable =
      String(value).length <= MAX_CARGO_INHERITED_VALUE_LENGTH;
    if (!inheritable) {
      thoughtLog(`The workspace value of ${name} is too large to inherit.`);
    }
    return inheritable;
  }
  if (inheritableCargoValues.has(value)) {
    return inheritableCargoValues.get(value);
  }
  // Every scalar counts for its length, every table key for its own length
  // and every array item or table entry for one more, however deeply nested.
  let length = 0;
  const pendingValues = [value];
  while (pendingValues.length && length <= MAX_CARGO_INHERITED_VALUE_LENGTH) {
    const pendingValue = pendingValues.pop();
    if (Array.isArray(pendingValue)) {
      length += pendingValue.length;
      if (length <= MAX_CARGO_INHERITED_VALUE_LENGTH) {
        pendingValues.push(...pendingValue);
      }
    } else if (pendingValue && typeof pendingValue === "object") {
      for (const key of Object.keys(pendingValue)) {
        length += key.length + 1;
        pendingValues.push(pendingValue[key]);
      }
    } else {
      length += String(pendingValue).length;
    }
  }
  const inheritable = length <= MAX_CARGO_INHERITED_VALUE_LENGTH;
  if (!inheritable) {
    thoughtLog(`The workspace value of ${name} is too large to inherit.`);
  }
  inheritableCargoValues.set(value, inheritable);
  return inheritable;
}

function resolveCargoWorkspacePackageNode(packageNode, workspacePackageNode) {
  if (!packageNode || typeof packageNode !== "object") {
    return packageNode;
  }
  const mergedNode = { ...packageNode };
  for (const fieldName of [
    "authors",
    "description",
    "documentation",
    "edition",
    "homepage",
    "keywords",
    "license",
    "name",
    "readme",
    "repository",
    "rust-version",
    "version",
  ]) {
    if (
      isCargoWorkspaceReference(packageNode[fieldName]) &&
      workspacePackageNode?.[fieldName] !== undefined &&
      isInheritableCargoValue(workspacePackageNode[fieldName], fieldName)
    ) {
      mergedNode[fieldName] = workspacePackageNode[fieldName];
    }
  }
  return mergedNode;
}

function resolveCargoManifestPackageIdentity(
  cargoTomlFile,
  cargoData,
  context = {},
) {
  const workspaceContext = resolveCargoWorkspaceContext(
    cargoTomlFile,
    cargoData,
    context,
  );
  const resolvedPackageNode = resolveCargoWorkspacePackageNode(
    cargoData?.package,
    workspaceContext?.workspaceData?.package,
  );
  if (
    resolvedPackageNode &&
    typeof resolvedPackageNode === "object" &&
    !Array.isArray(resolvedPackageNode)
  ) {
    try {
      return parseCargoDependencyFromPackageNode(resolvedPackageNode);
    } catch {
      return undefined;
    }
  }
  if (
    cargoData?.workspace &&
    workspaceContext?.isWorkspaceRoot &&
    workspaceContext?.isVirtualWorkspace
  ) {
    return {
      group: "",
      name: basename(dirname(cargoTomlFile)),
      version: "workspace",
    };
  }
  return undefined;
}

function normalizeCargoDependencySpec(dependencySpec) {
  if (typeof dependencySpec === "string") {
    return { version: dependencySpec };
  }
  if (!dependencySpec || typeof dependencySpec !== "object") {
    return {};
  }
  return { ...dependencySpec };
}

function mergeCargoWorkspaceDependencySpec(
  dependencyName,
  dependencyNode,
  workspaceDependencies,
) {
  if (
    !dependencyNode ||
    typeof dependencyNode !== "object" ||
    dependencyNode.workspace !== true
  ) {
    return dependencyNode;
  }
  // The table is parsed TOML, so a crate named after an Object.prototype
  // member must not read the inherited value.
  const workspaceDependencyNode =
    workspaceDependencies &&
    typeof workspaceDependencies === "object" &&
    Object.hasOwn(workspaceDependencies, dependencyName)
      ? workspaceDependencies[dependencyName]
      : undefined;
  if (
    workspaceDependencyNode === undefined ||
    !isInheritableCargoValue(workspaceDependencyNode, dependencyName)
  ) {
    return dependencyNode;
  }
  const mergedSpec = {
    ...normalizeCargoDependencySpec(workspaceDependencyNode),
    ...normalizeCargoDependencySpec(dependencyNode),
  };
  mergedSpec.workspace = true;
  if (
    Array.isArray(workspaceDependencyNode?.features) ||
    Array.isArray(dependencyNode?.features)
  ) {
    mergedSpec.features = [
      ...new Set([
        ...(workspaceDependencyNode?.features || []),
        ...(dependencyNode?.features || []),
      ]),
    ];
  }
  return mergedSpec;
}

function resolveCargoWorkspaceMemberMap(
  workspaceRootFile,
  workspaceRootData,
  workspaceMemberCache,
  manifestCache,
  scanRoot,
) {
  if (!workspaceRootFile || !workspaceRootData?.workspace) {
    return new Map();
  }
  const cacheKey = resolve(workspaceRootFile);
  if (workspaceMemberCache?.has(cacheKey)) {
    return workspaceMemberCache.get(cacheKey);
  }
  const memberMap = new Map();
  const workspaceMemberFiles = resolveCargoWorkspaceMembers(
    workspaceRootFile,
    workspaceRootData.workspace,
    scanRoot,
  );
  for (const workspaceMemberFile of workspaceMemberFiles) {
    const memberCargoData = readCargoTomlData(
      workspaceMemberFile,
      manifestCache,
    );
    if (!memberCargoData) {
      continue;
    }
    const memberIdentity = resolveCargoManifestPackageIdentity(
      workspaceMemberFile,
      memberCargoData,
      {
        scanRoot,
        workspaceRootData,
        workspaceRootFile,
      },
    );
    if (!memberIdentity?.name || !memberIdentity?.version) {
      continue;
    }
    memberMap.set(memberIdentity.name, {
      ...memberIdentity,
      filePath: workspaceMemberFile,
      ref: cargoPackageInfoToPurl(memberIdentity),
    });
  }
  workspaceMemberCache?.set(cacheKey, memberMap);
  return memberMap;
}

function resolveCargoWorkspaceDependencyTarget(
  cargoTomlFile,
  dependencyName,
  dependencyNode,
  workspaceContext,
  workspaceMemberMap,
) {
  const resolvedDependencyName = resolveCargoDependencyAliasName(
    dependencyName,
    dependencyNode,
  );
  if (
    dependencyNode &&
    typeof dependencyNode === "object" &&
    dependencyNode.workspace === true &&
    workspaceMemberMap?.has(resolvedDependencyName)
  ) {
    return workspaceMemberMap.get(resolvedDependencyName);
  }
  if (
    !dependencyNode ||
    typeof dependencyNode !== "object" ||
    typeof dependencyNode.path !== "string" ||
    !dependencyNode.path
  ) {
    return undefined;
  }
  // A member cannot combine `workspace = true` with its own `path`, so a path
  // on such an entry came from [workspace.dependencies], and Cargo reads it
  // relative to the workspace root rather than to the member.
  const pathBaseFile =
    dependencyNode.workspace === true && workspaceContext?.workspaceRootFile
      ? workspaceContext.workspaceRootFile
      : cargoTomlFile;
  const dependencyPath = resolve(
    dirname(pathBaseFile),
    dependencyNode.path,
    "Cargo.toml",
  );
  if (!isReadableCargoManifest(dependencyPath, workspaceContext?.scanRoot)) {
    return undefined;
  }
  const dependencyCargoData = readCargoTomlData(
    dependencyPath,
    workspaceContext?.manifestCache,
  );
  // A path dependency names a package; a virtual workspace root has none.
  if (!dependencyCargoData?.package) {
    return undefined;
  }
  // A path crate outside the current workspace inherits `*.workspace = true`
  // fields from its own workspace, which resolveCargoWorkspaceContext finds by
  // walking up from the crate. Handing it the current workspace would give
  // the crate this workspace's version.
  const workspaceRootDir = workspaceContext?.workspaceRootFile
    ? resolve(dirname(workspaceContext.workspaceRootFile))
    : undefined;
  const dependencyDir = dirname(dependencyPath);
  const isInsideWorkspace =
    workspaceRootDir &&
    (dependencyDir === workspaceRootDir ||
      dependencyDir.startsWith(`${workspaceRootDir}${_sep}`));
  const dependencyIdentity = resolveCargoManifestPackageIdentity(
    dependencyPath,
    dependencyCargoData,
    isInsideWorkspace
      ? {
          scanRoot: workspaceContext.scanRoot,
          workspaceRootData: workspaceContext.workspaceRootData,
          workspaceRootFile: workspaceContext.workspaceRootFile,
        }
      : {
          manifestCache: workspaceContext?.manifestCache,
          scanRoot: workspaceContext?.scanRoot,
        },
  );
  if (!dependencyIdentity?.name || !dependencyIdentity?.version) {
    return undefined;
  }
  return {
    ...dependencyIdentity,
    filePath: dependencyPath,
    ref: cargoPackageInfoToPurl(dependencyIdentity),
  };
}

function ensurePropertiesArray(pkg) {
  if (!pkg.properties) {
    pkg.properties = [];
  }
  return pkg.properties;
}

function appendCargoProperty(pkg, name, value) {
  if (!name || value === undefined || value === null || value === "") {
    return;
  }
  const properties = ensurePropertiesArray(pkg);
  const stringValue = typeof value === "string" ? value : String(value);
  if (
    properties.some(
      (property) => property.name === name && property.value === stringValue,
    )
  ) {
    return;
  }
  properties.push({
    name,
    value: stringValue,
  });
}

/**
 * Upper bound, in characters, for one `cdx:cargo:target` value. Selectors are
 * target triples or short `cfg(...)` expressions in practice, but they are TOML
 * keys of the scanned manifests with no length limit, and every crate below a
 * gated edge inherits them.
 */
const MAX_CARGO_TARGET_PROPERTY_LENGTH = 1024;

/**
 * Join platform selectors into one `cdx:cargo:target` value, cut off with
 * `...` once it would exceed {@link MAX_CARGO_TARGET_PROPERTY_LENGTH}.
 *
 * @param {Iterable<string>} targets Platform selectors
 * @returns {string} Sorted, comma separated selectors
 */
function formatCargoTargetSelectors(targets) {
  let value = "";
  for (const target of [...targets].sort()) {
    const separator = value ? ", " : "";
    const room =
      MAX_CARGO_TARGET_PROPERTY_LENGTH - value.length - separator.length;
    if (target.length > room) {
      return `${value}${separator}${target.slice(0, Math.max(room, 0))}...`;
    }
    value = `${value}${separator}${target}`;
  }
  return value;
}

function normalizeCargoDependencyVersion(dependencyNode) {
  if (typeof dependencyNode === "string" || dependencyNode instanceof String) {
    return dependencyNode.trim();
  }
  if (!dependencyNode || typeof dependencyNode !== "object") {
    return "";
  }
  if (typeof dependencyNode.version === "string" && dependencyNode.version) {
    return dependencyNode.version;
  }
  if (typeof dependencyNode.git === "string" && dependencyNode.git) {
    return `git+${dependencyNode.git}`;
  }
  if (typeof dependencyNode.path === "string" && dependencyNode.path) {
    return `path+${dependencyNode.path}`;
  }
  if (dependencyNode.workspace === true) {
    return "workspace";
  }
  return "";
}

function applyCargoDependencySpecMetadata(
  pkg,
  dependencyNode,
  dependencyKind,
  targetSelector,
  resolvedWorkspaceTarget,
) {
  appendCargoProperty(pkg, "cdx:cargo:dependencyKind", dependencyKind);
  appendCargoProperty(pkg, "cdx:cargo:scope", dependencyKind);
  if (targetSelector) {
    appendCargoProperty(
      pkg,
      "cdx:cargo:target",
      formatCargoTargetSelectors([targetSelector]),
    );
  }
  if (!dependencyNode || typeof dependencyNode !== "object") {
    if (dependencyKind === "dev") {
      pkg.scope = "excluded";
    }
    return;
  }
  if (dependencyKind === "dev") {
    pkg.scope = "excluded";
  }
  if (dependencyNode.optional === true) {
    pkg.scope = "optional";
    appendCargoProperty(pkg, "cdx:cargo:optional", "true");
  }
  if (dependencyNode.default_features === false) {
    appendCargoProperty(pkg, "cdx:cargo:defaultFeatures", "false");
  }
  if (dependencyNode["default-features"] === false) {
    appendCargoProperty(pkg, "cdx:cargo:defaultFeatures", "false");
  }
  if (
    Array.isArray(dependencyNode.features) &&
    dependencyNode.features.length
  ) {
    appendCargoProperty(
      pkg,
      "cdx:cargo:dependencyFeatures",
      JSON.stringify(dependencyNode.features),
    );
  }
  appendCargoProperty(pkg, "cdx:cargo:path", dependencyNode.path);
  appendCargoProperty(pkg, "cdx:cargo:git", dependencyNode.git);
  appendCargoProperty(pkg, "cdx:cargo:gitBranch", dependencyNode.branch);
  appendCargoProperty(pkg, "cdx:cargo:gitTag", dependencyNode.tag);
  appendCargoProperty(pkg, "cdx:cargo:gitRev", dependencyNode.rev);
  appendCargoProperty(pkg, "cdx:cargo:registry", dependencyNode.registry);
  appendCargoProperty(pkg, "cdx:cargo:package", dependencyNode.package);
  appendCargoProperty(
    pkg,
    "cdx:cargo:workspaceDependency",
    dependencyNode.workspace === true ? "true" : undefined,
  );
  appendCargoProperty(
    pkg,
    "cdx:cargo:workspaceDependencyResolved",
    resolvedWorkspaceTarget ? "true" : undefined,
  );
  appendCargoProperty(
    pkg,
    "cdx:cargo:resolvedWorkspaceMember",
    resolvedWorkspaceTarget?.name,
  );
  appendCargoProperty(
    pkg,
    "cdx:cargo:resolvedMemberPath",
    resolvedWorkspaceTarget?.filePath,
  );
}

/**
 * Version to record for a Cargo.toml dependency whose requirement is the only
 * thing known about it.
 *
 * A Cargo requirement is not a version: `serde = "1.0"` means `^1.0`, and even
 * `"1.0.94"` means `^1.0.94`. The component version is therefore left out
 * unless the whole requirement is an exact `=X.Y.Z` pin (with an optional
 * prerelease and build label), which is the one requirement Cargo resolves to
 * a single version. `=1.0` is not exact, because Cargo reads it as
 * `>=1.0.0,<1.1.0`.
 *
 * When the requirement is not the node's `version` key, it is a `git+`, `path+`
 * or `workspace` fallback from normalizeCargoDependencyVersion, and it is kept
 * as it stands so the dependency stays traceable to its source.
 *
 * @param {Object|String} dependencyNode Dependency entry from the manifest
 * @param {String} requirement Requirement string from normalizeCargoDependencyVersion
 * @returns {String|undefined} The pinned version, or undefined
 */
function cargoManifestComponentVersion(dependencyNode, requirement) {
  if (
    typeof dependencyNode === "object" &&
    dependencyNode?.version !== requirement
  ) {
    return requirement;
  }
  const pin = requirement
    .trim()
    .match(/^=\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/);
  return pin ? pin[1] : undefined;
}

/**
 * Version to record for a Cargo.toml dependency component once the dependency
 * has been resolved to a crate on disk.
 *
 * A path dependency or a workspace dependency always builds against the
 * version in the target crate's own `[package]` section; the requirement next
 * to it (`local = { path = "local", version = "0.2" }`) matters only when the
 * crate is published to a registry. Recording the resolved version keeps one
 * component per crate: the manifest entry and the target's own manifest, which
 * a recursive scan parses as well, then describe the same cargo purl and
 * merge, instead of listing the crate once version-less and once resolved
 * (issue #4719). The `cdx:cargo:path` property keeps the dependency
 * traceable to its source.
 *
 * @param {Object|String} dependencyNode Dependency entry from the manifest
 * @param {String} requirement Requirement string from normalizeCargoDependencyVersion
 * @param {Object|undefined} resolvedTarget Identity of the resolved local crate
 * @returns {String|undefined} The resolved version, or cargoManifestComponentVersion's answer
 */
function cargoManifestDependencyComponentVersion(
  dependencyNode,
  requirement,
  resolvedTarget,
) {
  if (resolvedTarget?.version) {
    return resolvedTarget.version;
  }
  return cargoManifestComponentVersion(dependencyNode, requirement);
}

/**
 * Record where a Cargo.toml dependency comes from, the way the Cargo.lock
 * parser does: a path dependency or workspace member is `local`, a git
 * dependency is `git`, and a dependency on a named registry other than
 * crates.io is an alternate `registry`. A plain crates.io dependency goes
 * unrecorded, as it does in the lock parser. The registry lookups read these
 * marks and leave the crates crates.io cannot hold alone.
 *
 * @param {Object} pkg component being built
 * @param {Object|string} dependencyNode the dependency's manifest entry
 * @param {Object} [resolvedWorkspaceTarget] the workspace member it names
 * @returns {void}
 */
function applyCargoManifestSourceKind(
  pkg,
  dependencyNode,
  resolvedWorkspaceTarget,
) {
  const node =
    dependencyNode && typeof dependencyNode === "object" ? dependencyNode : {};
  if (resolvedWorkspaceTarget || (typeof node.path === "string" && node.path)) {
    appendCargoProperty(pkg, "cdx:cargo:sourceKind", "local");
  } else if (typeof node.git === "string" && node.git) {
    appendCargoProperty(pkg, "cdx:cargo:sourceKind", "git");
  } else if (
    typeof node.registry === "string" &&
    node.registry &&
    node.registry !== "crates-io"
  ) {
    appendCargoProperty(pkg, "cdx:cargo:sourceKind", "registry");
    appendCargoProperty(pkg, "cdx:cargo:alternateRegistry", "true");
  }
}

function collectCargoManifestDependencyComponents(
  dependencyEntries,
  addPackageToList,
  pkgList,
  simple,
  dependencyKind,
  targetSelector,
  workspaceDependencies,
  cargoTomlFile,
  workspaceContext,
  workspaceMemberMap,
) {
  if (!dependencyEntries || typeof dependencyEntries !== "object") {
    return;
  }
  for (const dependencyName of Object.keys(dependencyEntries)) {
    const dependencyNode = mergeCargoWorkspaceDependencySpec(
      dependencyName,
      dependencyEntries[dependencyName],
      workspaceDependencies,
    );
    const resolvedWorkspaceTarget = resolveCargoWorkspaceDependencyTarget(
      cargoTomlFile,
      dependencyName,
      dependencyNode,
      workspaceContext,
      workspaceMemberMap,
    );
    const version = normalizeCargoDependencyVersion(dependencyNode);
    if (!dependencyName || !version) {
      continue;
    }
    const componentVersion = cargoManifestDependencyComponentVersion(
      dependencyNode,
      version,
      resolvedWorkspaceTarget,
    );
    const pkg = {
      // A renamed local dependency (`alias = { path = "…", package = "real" }`)
      // is the crate `real`; the alias only names it inside this manifest and
      // stays on cdx:cargo:package. Keeping the alias with the resolved version
      // would describe a crate that does not exist, or a different one on
      // crates.io.
      name: resolvedWorkspaceTarget?.name || dependencyName,
      version: componentVersion,
    };
    if (resolvedWorkspaceTarget?.group) {
      pkg.group = resolvedWorkspaceTarget.group;
    }
    applyCargoDependencySpecMetadata(
      pkg,
      dependencyNode,
      dependencyKind,
      targetSelector,
      resolvedWorkspaceTarget,
    );
    applyCargoManifestSourceKind(pkg, dependencyNode, resolvedWorkspaceTarget);
    if (!componentVersion) {
      // A Cargo requirement is a range, not a version: the crate the install
      // step resolves within it is not part of a manifest-only component
      // list, so the component is marked external and the declared range is
      // recorded instead of an invented version.
      appendCargoProperty(pkg, "cdx:cargo:declaredVersionRange", version);
      pkg.isExternal = true;
    }
    addPackageToList(pkgList, pkg, { packageMode: false, simple });
  }
}

/**
 * Method to parse cargo.toml data
 *
 * The component described by a [package] section will be put at the front of
 * the list, regardless of if [package] appears before or after
 * [dependencies]. Found dependencies will be placed at the back of the
 * list.
 *
 * The Cargo documentation specifies that the [package] section should appear
 * first as a convention, but it is not enforced.
 * https://doc.rust-lang.org/stable/style-guide/cargo.html#formatting-conventions
 *
 * @param {String} cargoTomlFile cargo.toml file
 * @param {boolean} simple Return a simpler representation of the component by skipping extended attributes and license fetch.
 * @param {Object} pkgFilesMap Object with package name and list of files
 * @param {Object} [context] Parse context
 * @param {string} [context.scanRoot] Directory being scanned. Workspace members
 *   and path dependencies are read only inside it. Without it, only the allowed
 *   paths limit where they are read from.
 *
 * @returns {Array} Package list
 */
export async function parseCargoTomlData(
  cargoTomlFile,
  simple = false,
  pkgFilesMap = {},
  context = {},
) {
  const pkgList = [];

  // Helper function to add a component to the package list. It will uphold
  // the guarantee that the component described by the
  // [package]-section remains at the front of the list, and add evidence if
  // requested.
  const addPackageToList = (packageList, pkg, { packageMode, simple }) => {
    if (!pkg) return;

    if (!simple) {
      pkg.properties = [
        {
          name: "internal:SrcFile",
          value: cargoTomlFile,
        },
        ...(pkg.properties || []),
      ];
      const fileComponents = crateFileComponents(
        pkgFilesMap,
        pkg.name,
        pkg.version,
      );
      if (fileComponents) {
        pkg.components = fileComponents;
      }
      pkg.evidence = {
        identity: {
          field: "purl",
          confidence: pkg.version ? 0.5 : 0,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: pkg.version ? 0.5 : 0,
              value: cargoTomlFile,
            },
          ],
        },
      };
    }
    const ppurl = build({
      type: "cargo",
      namespace: pkg.group || null,
      name: pkg.name,
      version: pkg.version || null,
    });
    pkg.purl = ppurl;
    pkg["bom-ref"] = decodeURIComponent(ppurl);
    pkg.type = "library";

    // Ensure the component described by [package] is in front of the list to
    // give the caller some information about which component the BOM is the
    // parent component and which are dependencies.
    if (packageMode) {
      packageList.unshift(pkg);
    } else {
      packageList.push(pkg);
    }
  };

  if (!cargoTomlFile || !safeExistsSync(cargoTomlFile)) {
    return pkgList;
  }
  const normalizedCargoTomlFile = resolve(cargoTomlFile);
  cargoTomlFile = normalizedCargoTomlFile;
  const visitedCargoTomlFiles = context?.visitedCargoTomlFiles || new Set();
  normalizeVisitedCargoTomlFiles(visitedCargoTomlFiles, context);
  if (visitedCargoTomlFiles.has(normalizedCargoTomlFile)) {
    return pkgList;
  }
  visitedCargoTomlFiles.add(normalizedCargoTomlFile);
  context = { ...context, manifestCache: context?.manifestCache || new Map() };
  const cargoData = readCargoTomlData(
    normalizedCargoTomlFile,
    context.manifestCache,
  );
  if (!cargoData) {
    return pkgList;
  }
  const workspaceContext = resolveCargoWorkspaceContext(
    normalizedCargoTomlFile,
    cargoData,
    context,
  );
  const workspacePackageNode = workspaceContext?.workspaceData?.package;
  const workspaceDependencies = workspaceContext?.workspaceData?.dependencies;
  const workspaceMemberCache = context?.workspaceMemberCache || new Map();
  const workspaceMemberMap = resolveCargoWorkspaceMemberMap(
    workspaceContext?.workspaceRootFile,
    workspaceContext?.workspaceRootData,
    workspaceMemberCache,
    context.manifestCache,
    context.scanRoot,
  );
  const packageNode = resolveCargoWorkspacePackageNode(
    cargoData["package"],
    workspacePackageNode,
  );
  // parse `[package]`
  if (packageNode instanceof Object && !Array.isArray(packageNode)) {
    /** @type {Object} */
    const packageObjNode = packageNode;
    try {
      const pkg = parseCargoDependencyFromPackageNode(packageNode);
      // The manifest's own crate is the project, not a crates.io download.
      appendCargoProperty(pkg, "cdx:cargo:sourceKind", "local");
      addPackageToList(pkgList, pkg, { packageMode: true, simple });
    } catch (e) {
      reportMessage(
        "CDX1533",
        { name: `${packageObjNode?.name}@${packageObjNode?.version}` },
        {
          ecosystem: "rust",
          subject: `${packageObjNode?.name}@${packageObjNode?.version}`,
        },
      );
      printErrorDetail(e);
    }
  } else if (
    cargoData.workspace &&
    workspaceContext?.isWorkspaceRoot &&
    workspaceContext?.isVirtualWorkspace
  ) {
    const workspaceComponent = {
      name: basename(dirname(cargoTomlFile)),
      properties: [],
      version: "workspace",
    };
    appendCargoProperty(
      workspaceComponent,
      "cdx:cargo:manifestMode",
      "virtual-workspace",
    );
    appendCargoProperty(workspaceComponent, "cdx:cargo:sourceKind", "local");
    addPackageToList(pkgList, workspaceComponent, {
      packageMode: true,
      simple,
    });
  }
  if (pkgList[0] && workspaceContext?.workspaceRootFile) {
    appendCargoProperty(
      pkgList[0],
      "cdx:cargo:workspaceRoot",
      workspaceContext.workspaceRootFile,
    );
    appendCargoProperty(
      pkgList[0],
      "cdx:cargo:manifestMode",
      cargoData?.workspace
        ? workspaceContext?.isVirtualWorkspace
          ? "virtual-workspace"
          : "workspace"
        : "package",
    );
  }
  if (Array.isArray(cargoData?.workspace?.members) && pkgList[0]) {
    appendCargoProperty(pkgList[0], "cdx:cargo:hasWorkspaceMembers", "true");
    appendCargoProperty(
      pkgList[0],
      "cdx:cargo:workspaceMembers",
      cargoData.workspace.members.join(", "),
    );
  }
  collectCargoManifestDependencyComponents(
    cargoData["dependencies"],
    addPackageToList,
    pkgList,
    simple,
    "runtime",
    undefined,
    workspaceDependencies,
    cargoTomlFile,
    workspaceContext,
    workspaceMemberMap,
  );
  collectCargoManifestDependencyComponents(
    cargoData["build-dependencies"],
    addPackageToList,
    pkgList,
    simple,
    "build",
    undefined,
    workspaceDependencies,
    cargoTomlFile,
    workspaceContext,
    workspaceMemberMap,
  );
  collectCargoManifestDependencyComponents(
    cargoData["dev-dependencies"],
    addPackageToList,
    pkgList,
    simple,
    "dev",
    undefined,
    workspaceDependencies,
    cargoTomlFile,
    workspaceContext,
    workspaceMemberMap,
  );
  if (cargoData.target && typeof cargoData.target === "object") {
    for (const targetSelector of Object.keys(cargoData.target)) {
      const targetBlock = cargoData.target[targetSelector];
      if (!targetBlock || typeof targetBlock !== "object") {
        continue;
      }
      collectCargoManifestDependencyComponents(
        targetBlock["dependencies"],
        addPackageToList,
        pkgList,
        simple,
        "runtime",
        targetSelector,
        workspaceDependencies,
        cargoTomlFile,
        workspaceContext,
        workspaceMemberMap,
      );
      collectCargoManifestDependencyComponents(
        targetBlock["build-dependencies"],
        addPackageToList,
        pkgList,
        simple,
        "build",
        targetSelector,
        workspaceDependencies,
        cargoTomlFile,
        workspaceContext,
        workspaceMemberMap,
      );
      collectCargoManifestDependencyComponents(
        targetBlock["dev-dependencies"],
        addPackageToList,
        pkgList,
        simple,
        "dev",
        targetSelector,
        workspaceDependencies,
        cargoTomlFile,
        workspaceContext,
        workspaceMemberMap,
      );
    }
  }
  if (
    context?.includeWorkspaceMembers !== false &&
    workspaceContext?.isWorkspaceRoot &&
    Array.isArray(cargoData?.workspace?.members)
  ) {
    const workspaceMemberFiles = resolveCargoWorkspaceMembers(
      cargoTomlFile,
      cargoData.workspace,
      context?.scanRoot,
    );
    for (const workspaceMemberFile of workspaceMemberFiles) {
      if (workspaceMemberFile === cargoTomlFile) {
        continue;
      }
      const workspaceMemberPackages = await parseCargoTomlData(
        workspaceMemberFile,
        simple,
        pkgFilesMap,
        {
          includeWorkspaceMembers: false,
          manifestCache: context.manifestCache,
          scanRoot: context.scanRoot,
          visitedCargoTomlFiles,
          visitedCargoTomlFilesResolved: true,
          workspaceMemberCache,
          workspaceRootData: cargoData,
          workspaceRootFile: cargoTomlFile,
        },
      );
      if (workspaceMemberPackages?.length) {
        pkgList.push(...workspaceMemberPackages);
      }
    }
  }

  if (!simple && shouldFetchLicense()) {
    return await getCratesMetadata(pkgList);
  }
  return pkgList;
}

/**
 * The package names a Cargo.lock file records, in file order. Dep-info
 * collection filters the build directory against this set, so artefacts an
 * earlier build of a different lock file left behind cannot attach files to
 * packages the current one no longer has.
 *
 * @param {String} cargoLockFile A path to a Cargo.lock file
 *
 * @returns {Array<string>} Package names, empty when the file cannot be read
 */
export function cargoLockPackageNames(cargoLockFile) {
  try {
    const cargoData = parseToml(
      readFileSync(cargoLockFile, { encoding: "utf-8" }),
    );
    if (!Array.isArray(cargoData?.package)) {
      return [];
    }
    return cargoData.package
      .map((packageItem) => packageItem?.name)
      .filter((name) => typeof name === "string" && name);
  } catch (_err) {
    // parseCargoData reports an unreadable lock file; dep-info collection
    // just does without the stale-artefact filter.
    return [];
  }
}

/**
 * Parse a Cargo.lock file to find components within the Rust project.
 *
 * @param {String} cargoLockFile A path to a Cargo.lock file. The Cargo.lock-file path may be used as information for extended attributes, such as manifest based evidence.
 * @param {boolean} simple Return a simpler representation of the component by skipping extended attributes and license fetch.
 * @param {Object} pkgFilesMap Object with package name and list of files
 *
 * @returns {Array} A list of the project's components as described by the Cargo.lock-file.
 */
export async function parseCargoData(
  cargoLockFile,
  simple = false,
  pkgFilesMap = {},
) {
  const addPackageToList = (packageList, newPackage, { simple }) => {
    if (!newPackage) {
      return;
    }

    const purl = buildCargoPurl(newPackage);
    const component = {
      type: "library",
      group: newPackage.group,
      "bom-ref": decodeURIComponent(purl),
      purl: purl,
      name: newPackage.name,
      version: newPackage.version,
    };

    const integrityHash = cargoIntegrityToComponentHash(newPackage._integrity);
    if (integrityHash) {
      component.hashes = [integrityHash];
    }

    if (!simple) {
      // Assign evidence according to CycloneDX's confidence recommendations in section Evidence of:
      // * https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-SBOM-en.pdf
      // The evidence is deemed to be reliable because Cargo itself generates
      // the Cargo.lock-file based on the listed dependencies in the
      // Cargo.toml-file and registry information. So, either we get a direct
      // dependency (very likely), or a transitive dependency based on
      // evidence from the package information in the Cargo registry.
      component.evidence = {
        identity: {
          field: "purl",
          confidence: 0.6,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.6,
              value: cargoLockFile,
            },
          ],
        },
      };

      // Evidence information for CyclondDX specification version < 1.5.
      component.properties = [
        {
          name: "internal:SrcFile",
          value: cargoLockFile,
        },
      ];
      const sourceInfo = cargoSourceInfo(newPackage.source);
      // The public registry is the norm, and saying so on every component
      // would bury the crates whose source is worth a second look. Only a
      // source that is not plain crates.io is recorded.
      if (sourceInfo && sourceInfo.kind !== "registry") {
        appendCargoProperty(component, "cdx:cargo:sourceKind", sourceInfo.kind);
        appendCargoProperty(component, "cdx:cargo:sourceUrl", sourceInfo.url);
      } else if (sourceInfo?.isAlternateRegistry) {
        appendCargoProperty(component, "cdx:cargo:sourceKind", "registry");
        appendCargoProperty(component, "cdx:cargo:sourceUrl", sourceInfo.url);
        appendCargoProperty(component, "cdx:cargo:alternateRegistry", "true");
      } else if (!sourceInfo && newPackage.name) {
        // A package with no source is local to the workspace: a path
        // dependency, a workspace member, or a `[patch]`/`[replace]` override.
        appendCargoProperty(component, "cdx:cargo:sourceKind", "local");
      }
      const fileComponents = crateFileComponents(
        pkgFilesMap,
        newPackage.name,
        newPackage.version,
        true,
      );
      if (fileComponents) {
        component.components = fileComponents;
      }
    }
    packageList.push(component);
  };
  const pkgList = [];
  if (!cargoLockFile) {
    return pkgList;
  }

  const cargoLockData = readFileSync(cargoLockFile, { encoding: "utf-8" });
  let cargoData;
  try {
    cargoData = parseToml(cargoLockData);
  } catch (err) {
    reportUnparseableFile(cargoLockFile, "rust", err);
  }
  if (!cargoData) {
    return pkgList;
  }

  const packageNode = cargoData["package"];
  // parse `[[package]]`
  if (Array.isArray(packageNode)) {
    packageNode.forEach((packageItem) => {
      try {
        const pkg = parseCargoDependencyFromPackageNode(packageItem);
        addPackageToList(pkgList, pkg, { simple });
      } catch (e) {
        reportMessage(
          "CDX1533",
          { name: `${packageItem["name"]}@${packageItem["version"]}` },
          {
            ecosystem: "rust",
            subject: `${packageItem["name"]}@${packageItem["version"]}`,
          },
        );
        printErrorDetail(e);
      }
    });
  }
  if (shouldFetchLicense() && !simple) {
    return await getCratesMetadata(pkgList);
  }
  return pkgList;
}

function collectCargoManifestDependencyRefs(
  cargoTomlFile,
  dependencyEntries,
  workspaceDependencies,
  workspaceContext,
  workspaceMemberMap,
  dependsOn,
) {
  if (!dependencyEntries || typeof dependencyEntries !== "object") {
    return;
  }
  for (const dependencyName of Object.keys(dependencyEntries)) {
    const dependencyNode = mergeCargoWorkspaceDependencySpec(
      dependencyName,
      dependencyEntries[dependencyName],
      workspaceDependencies,
    );
    const resolvedWorkspaceTarget = resolveCargoWorkspaceDependencyTarget(
      cargoTomlFile,
      dependencyName,
      dependencyNode,
      workspaceContext,
      workspaceMemberMap,
    );
    if (resolvedWorkspaceTarget?.ref) {
      dependsOn.add(resolvedWorkspaceTarget.ref);
    }
  }
}

/**
 * Build a Cargo dependency graph from manifest relationships so workspace roots
 * and member-to-member links can complement lockfile-derived dependency data.
 *
 * @param {string} cargoTomlFile Cargo.toml path
 * @param {object} [context] manifest graph context
 * @param {string} [context.scanRoot] Directory being scanned, which bounds the
 *   workspace members and path dependencies that are read
 * @returns {object[]} Cargo dependency relationships
 */
export function parseCargoManifestDependencyData(cargoTomlFile, context = {}) {
  if (!cargoTomlFile || !safeExistsSync(cargoTomlFile)) {
    return [];
  }
  const normalizedCargoTomlFile = resolve(cargoTomlFile);
  cargoTomlFile = normalizedCargoTomlFile;
  const visitedCargoTomlFiles =
    context?.visitedCargoTomlDependencyGraphFiles || new Set();
  normalizeVisitedCargoTomlFiles(visitedCargoTomlFiles, context);
  if (visitedCargoTomlFiles.has(normalizedCargoTomlFile)) {
    return [];
  }
  visitedCargoTomlFiles.add(normalizedCargoTomlFile);
  context = { ...context, manifestCache: context?.manifestCache || new Map() };
  const cargoData = readCargoTomlData(
    normalizedCargoTomlFile,
    context.manifestCache,
  );
  if (!cargoData) {
    return [];
  }
  const workspaceContext = resolveCargoWorkspaceContext(
    cargoTomlFile,
    cargoData,
    context,
  );
  const workspaceMemberCache = context?.workspaceMemberCache || new Map();
  const workspaceMemberMap = resolveCargoWorkspaceMemberMap(
    workspaceContext?.workspaceRootFile,
    workspaceContext?.workspaceRootData,
    workspaceMemberCache,
    context.manifestCache,
    context.scanRoot,
  );
  const workspaceDependencies = workspaceContext?.workspaceData?.dependencies;
  const currentIdentity = resolveCargoManifestPackageIdentity(
    cargoTomlFile,
    cargoData,
    context,
  );
  const dependencyGraph = [];
  const dependsOn = new Set();
  if (workspaceContext?.isWorkspaceRoot) {
    for (const workspaceMember of workspaceMemberMap.values()) {
      if (workspaceMember?.ref) {
        dependsOn.add(workspaceMember.ref);
      }
    }
  }
  collectCargoManifestDependencyRefs(
    cargoTomlFile,
    cargoData.dependencies,
    workspaceDependencies,
    workspaceContext,
    workspaceMemberMap,
    dependsOn,
  );
  collectCargoManifestDependencyRefs(
    cargoTomlFile,
    cargoData["build-dependencies"],
    workspaceDependencies,
    workspaceContext,
    workspaceMemberMap,
    dependsOn,
  );
  collectCargoManifestDependencyRefs(
    cargoTomlFile,
    cargoData["dev-dependencies"],
    workspaceDependencies,
    workspaceContext,
    workspaceMemberMap,
    dependsOn,
  );
  if (cargoData.target && typeof cargoData.target === "object") {
    for (const targetBlock of Object.values(cargoData.target)) {
      if (!targetBlock || typeof targetBlock !== "object") {
        continue;
      }
      collectCargoManifestDependencyRefs(
        cargoTomlFile,
        targetBlock.dependencies,
        workspaceDependencies,
        workspaceContext,
        workspaceMemberMap,
        dependsOn,
      );
      collectCargoManifestDependencyRefs(
        cargoTomlFile,
        targetBlock["build-dependencies"],
        workspaceDependencies,
        workspaceContext,
        workspaceMemberMap,
        dependsOn,
      );
      collectCargoManifestDependencyRefs(
        cargoTomlFile,
        targetBlock["dev-dependencies"],
        workspaceDependencies,
        workspaceContext,
        workspaceMemberMap,
        dependsOn,
      );
    }
  }
  if (currentIdentity?.name && currentIdentity?.version) {
    dependencyGraph.push({
      dependsOn: [...dependsOn].sort(),
      ref: cargoPackageInfoToPurl(currentIdentity),
    });
  }
  if (
    context?.includeWorkspaceMembers !== false &&
    workspaceContext?.isWorkspaceRoot &&
    Array.isArray(cargoData?.workspace?.members)
  ) {
    for (const workspaceMemberFile of resolveCargoWorkspaceMembers(
      cargoTomlFile,
      cargoData.workspace,
      context?.scanRoot,
    )) {
      if (workspaceMemberFile === cargoTomlFile) {
        continue;
      }
      dependencyGraph.push(
        ...parseCargoManifestDependencyData(workspaceMemberFile, {
          includeWorkspaceMembers: false,
          manifestCache: context.manifestCache,
          scanRoot: context.scanRoot,
          visitedCargoTomlDependencyGraphFiles: visitedCargoTomlFiles,
          visitedCargoTomlFilesResolved: true,
          workspaceMemberCache,
          workspaceRootData: cargoData,
          workspaceRootFile: cargoTomlFile,
        }),
      );
    }
  }
  return dependencyGraph;
}

/**
 * Parses a Cargo.lock file's TOML data and returns a flat dependency graph as an
 * array of objects mapping each package purl to the purls it directly depends on.
 *
 * @param {string} cargoLockData Raw TOML string contents of a Cargo.lock file
 * @param {string} [cargoLockFile] File the contents were read from
 * @returns {Object[]} Array of dependency relationship objects with ref and dependsOn fields
 */
export function parseCargoDependencyData(cargoLockData, cargoLockFile) {
  const purlFromPackageInfo = (pkg) => decodeURIComponent(buildCargoPurl(pkg));
  let cargoData;
  try {
    cargoData = parseToml(cargoLockData);
  } catch (err) {
    reportUnparseableFile(cargoLockFile, "rust", err);
  }
  const packageNode = cargoData?.package;
  if (!packageNode || !Array.isArray(packageNode)) {
    return [];
  }
  /** @type {Array<Object>} */
  const packageArrayNode = packageNode;
  /** @type {Array<{ name: string, version: string, dependencies: Array<string>}>} */
  const pkgList = [];
  packageArrayNode.forEach((packageItem) => {
    try {
      const pkg = parseCargoDependencyFromPackageNode(packageItem);
      pkgList.push(pkg);
    } catch (e) {
      reportMessage(
        "CDX1533",
        { name: `${packageItem["name"]}@${packageItem["version"]}` },
        {
          ecosystem: "rust",
          subject: `${packageItem["name"]}@${packageItem["version"]}`,
        },
      );
      printErrorDetail(e);
    }
  });
  // A lock file can hold several versions of one crate. Cargo then names the
  // version in every reference to it (`getrandom 0.3.4`), and a bare name is
  // left only for crates with a single version.
  const pkgsByName = new Map();
  for (const pkg of pkgList) {
    const sameName = pkgsByName.get(pkg.name);
    if (sameName) {
      sameName.push(pkg);
    } else {
      pkgsByName.set(pkg.name, [pkg]);
    }
  }
  // Every package gets its own entry, so each version keeps its edges. The
  // same name and version from two sources share a purl; their edges merge.
  const edgesByRef = new Map();
  for (const pkg of pkgList) {
    const ref = purlFromPackageInfo(pkg);
    const dependsOn = edgesByRef.get(ref) || new Set();
    edgesByRef.set(ref, dependsOn);
    pkg.dependencies?.forEach((dep) => {
      if (dep.indexOf(" ") !== -1) {
        // `libc 0.2.79` or `libc 0.2.79 (sparse+https://index.crates.io/)`,
        // written once a crate has several versions or sources. The edge is
        // built from the matching package so it carries the same
        // repository_url qualifier as the component.
        const nameIndex = dep.indexOf(" ");
        const depName = dep.slice(0, nameIndex).trim();
        let depVersion = dep.slice(nameIndex + 1).trim();
        let depSource;
        const sourceIndex = depVersion.indexOf(" (");
        if (sourceIndex !== -1 && depVersion.endsWith(")")) {
          depSource = depVersion.slice(sourceIndex + 2, -1).trim();
          depVersion = depVersion.slice(0, sourceIndex).trim();
        }
        const matches = (pkgsByName.get(depName) || []).filter((candidate) => {
          const versionMatches = candidate.version === depVersion;
          const sourceMatches =
            !depSource ||
            cargoRepositoryUrlQualifier(candidate.source) ===
              cargoRepositoryUrlQualifier(depSource);
          return versionMatches && sourceMatches;
        });
        // Several matches with a source share a registry, hence a purl.
        if (matches.length === 1 || (matches.length > 1 && depSource)) {
          dependsOn.add(purlFromPackageInfo(matches[0]));
        } else {
          if (matches.length > 1 && DEBUG_MODE) {
            console.warn(
              `The dependency "${dep}" of "${pkg.name}" matches ${matches.length} package entries but names no source, so the dependency edge is left without a registry qualifier.`,
            );
          }
          dependsOn.add(
            purlFromPackageInfo({
              name: depName,
              version: depVersion,
            }),
          );
        }
      } else if (pkgsByName.get(dep)?.length === 1) {
        dependsOn.add(purlFromPackageInfo(pkgsByName.get(dep)[0]));
      } else if (DEBUG_MODE) {
        console.warn(
          pkgsByName.has(dep)
            ? `The package "${dep}" appears as a dependency to "${pkg.name}" without a version, but the Cargo.lock file lists more than one version of it. The produced SBOM will not list ${dep} as a dependency.`
            : `The package "${dep}" appears as a dependency to "${pkg.name}" but is not itself listed in the Cargo.lock file. The Cargo.lock file is invalid! The produced SBOM will not list ${dep} as a dependency.`,
        );
      }
    });
  }
  return [...edgesByRef].map(([ref, dependsOn]) => ({
    ref,
    dependsOn: [...dependsOn],
  }));
}

/**
 * Normalize a cargo dependency kind to the vocabulary used by the cargo
 * manifest parsers.
 *
 * `cargo metadata` encodes a normal dependency as `null` rather than a string,
 * so a truthiness test would silently leave runtime dependencies unlabelled.
 *
 * @param {string|null|undefined} kind Dependency kind as reported by cargo
 * @returns {string} One of `runtime`, `build` or `dev`
 */
export function normalizeCargoDepKind(kind) {
  if (kind === null || kind === undefined || kind === "" || kind === "normal") {
    return "runtime";
  }
  return kind;
}

/**
 * Parse a cargo package id into its name and version.
 *
 * cargo 1.77 and later emit the package id spec form
 * (`registry+https://...#name@1.0.0`, or `path+file:///p/foo#1.0.0` where the
 * name is carried by the path); earlier releases emit `name 1.0.0 (source)`.
 *
 * @param {string} packageId cargo package id
 * @returns {{name: string, version: string}|undefined} Parsed identity
 */
export function parseCargoPackageId(packageId) {
  if (!packageId || typeof packageId !== "string") {
    return undefined;
  }
  const hashIndex = packageId.indexOf("#");
  if (hashIndex !== -1) {
    const source = packageId.slice(0, hashIndex);
    const fragment = packageId.slice(hashIndex + 1);
    const atIndex = fragment.lastIndexOf("@");
    if (atIndex > 0) {
      return {
        name: fragment.slice(0, atIndex),
        version: fragment.slice(atIndex + 1),
      };
    }
    // `path+file:///workspace/crates/foo#1.0.0` - the name is the last path segment.
    const sourcePath = stripTrailingSlashes(source.replace(/^[a-z+]+\+/, ""));
    const name = basename(sourcePath.split("?")[0]);
    if (name) {
      return { name, version: fragment };
    }
    return undefined;
  }
  const legacyMatch = packageId.match(/^(\S+)\s+(\S+)(\s+\(.*\))?$/);
  if (legacyMatch) {
    return { name: legacyMatch[1], version: legacyMatch[2] };
  }
  return undefined;
}

/**
 * Build the `name@version` key used to correlate cargo components across the
 * lock file, the manifests and `cargo metadata`.
 *
 * @param {{name: string, version: string}} pkg Package identity
 * @returns {string} Correlation key
 */
export function cargoComponentKey(pkg) {
  if (!pkg?.name) {
    return "";
  }
  return `${pkg.name}@${pkg.version || ""}`;
}

/**
 * Convert a cargo purl or bom-ref into a `name@version` correlation key.
 *
 * @param {string} purl cargo purl
 * @returns {string} Correlation key
 */
export function cargoPurlToComponentKey(purl) {
  if (!purl || typeof purl !== "string") {
    return "";
  }
  const withoutPrefix = decodeURIComponent(purl).replace(/^pkg:cargo\//, "");
  const [identity] = withoutPrefix.split("?");
  const slashIndex = identity.lastIndexOf("/");
  return slashIndex === -1 ? identity : identity.slice(slashIndex + 1);
}

/**
 * Collect the dependency kinds and platform gates declared by a single
 * `Cargo.toml`, keyed by the crate name that cargo resolves the entry to.
 *
 * Manifests declare version requirements rather than resolved versions, so the
 * returned map is keyed by name alone and is meant to label the edges leaving a
 * workspace member in the lock file graph.
 *
 * @param {string} cargoTomlFile Cargo.toml path
 * @param {object} [context] Workspace resolution context
 * @param {string} [context.scanRoot] Directory being scanned. A workspace root
 *   above it is read only within the allowed paths.
 * @returns {Map<string, {kinds: Set<string>, targets: Set<string>, optional: boolean}>} Declared edges
 */
export function parseCargoManifestDependencyKinds(cargoTomlFile, context = {}) {
  const declaredEdges = new Map();
  if (!cargoTomlFile || !safeExistsSync(cargoTomlFile)) {
    return declaredEdges;
  }
  const normalizedCargoTomlFile = resolve(cargoTomlFile);
  const cargoData = readCargoTomlData(
    normalizedCargoTomlFile,
    context?.manifestCache,
  );
  if (!cargoData) {
    return declaredEdges;
  }
  const workspaceContext = resolveCargoWorkspaceContext(
    normalizedCargoTomlFile,
    cargoData,
    context,
  );
  const workspaceDependencies = workspaceContext?.workspaceData?.dependencies;
  const collect = (dependencyEntries, dependencyKind, targetSelector) => {
    if (!dependencyEntries || typeof dependencyEntries !== "object") {
      return;
    }
    for (const dependencyName of Object.keys(dependencyEntries)) {
      const dependencyNode = mergeCargoWorkspaceDependencySpec(
        dependencyName,
        dependencyEntries[dependencyName],
        workspaceDependencies,
      );
      // `foo = { package = "bar" }` renames the crate; the lock file graph
      // carries the real crate name.
      const resolvedName =
        (typeof dependencyNode === "object" && dependencyNode?.package) ||
        dependencyName;
      const existing = declaredEdges.get(resolvedName) || {
        kinds: new Set(),
        targets: new Set(),
        optional: false,
      };
      existing.kinds.add(dependencyKind);
      if (targetSelector) {
        existing.targets.add(targetSelector);
      }
      if (typeof dependencyNode === "object" && dependencyNode?.optional) {
        existing.optional = true;
      }
      declaredEdges.set(resolvedName, existing);
    }
  };
  collect(cargoData.dependencies, "runtime", undefined);
  collect(cargoData["build-dependencies"], "build", undefined);
  collect(cargoData["dev-dependencies"], "dev", undefined);
  if (cargoData.target && typeof cargoData.target === "object") {
    for (const targetSelector of Object.keys(cargoData.target)) {
      const targetBlock = cargoData.target[targetSelector];
      if (!targetBlock || typeof targetBlock !== "object") {
        continue;
      }
      collect(targetBlock.dependencies, "runtime", targetSelector);
      collect(targetBlock["build-dependencies"], "build", targetSelector);
      collect(targetBlock["dev-dependencies"], "dev", targetSelector);
    }
  }
  return declaredEdges;
}

/**
 * Roll per-edge cargo dependency kinds up to an effective kind per component.
 *
 * A crate is only dev-only when *every* path reaching it from a workspace root
 * traverses a dev edge, so a crate shared between a dev dependency and a normal
 * one keeps its runtime kind. Cargo never builds the dev dependencies of a
 * dependency, so dev edges are followed from the workspace roots alone.
 *
 * @param {object} graph Dependency graph
 * @param {string[]} graph.rootKeys Workspace member component keys
 * @param {Map<string, Array<{to: string, kind: string, target?: string}>>} graph.edges Adjacency map
 * @returns {Map<string, {kind: string, kinds: Set<string>, targets: Set<string>, targetGated: boolean}>} Effective kinds
 */
export function rollupCargoDependencyKinds({ rootKeys, edges }) {
  const states = new Map();
  const queue = [];
  const visit = (key, kind, gated, targets) => {
    let state = states.get(key);
    if (!state) {
      state = { kinds: new Map(), targets: new Set() };
      states.set(key, state);
    }
    for (const target of targets) {
      state.targets.add(target);
    }
    const previous = state.kinds.get(kind);
    // An ungated path subsumes a gated one; revisit only when the knowledge improves.
    if (previous !== undefined && (previous === false || gated === true)) {
      return;
    }
    state.kinds.set(kind, gated);
    queue.push({ key, kind, gated, targets });
  };
  for (const rootKey of rootKeys || []) {
    if (rootKey) {
      visit(rootKey, "root", false, new Set());
    }
  }
  // Drain by index: shift() moves every remaining element, and a single
  // lock file entry can place hundreds of thousands of items in the queue.
  let queueIndex = 0;
  while (queueIndex < queue.length) {
    const current = queue[queueIndex];
    queueIndex += 1;
    for (const edge of edges.get(current.key) || []) {
      const edgeKind = normalizeCargoDepKind(edge.kind);
      let nextKind;
      if (current.kind === "root") {
        nextKind = edgeKind;
      } else if (edgeKind === "dev") {
        // The dev dependencies of a dependency are never built.
        continue;
      } else if (edgeKind === "build") {
        nextKind = "build";
      } else {
        nextKind = current.kind;
      }
      const nextTargets = new Set(current.targets);
      if (edge.target) {
        nextTargets.add(edge.target);
      }
      visit(edge.to, nextKind, current.gated || !!edge.target, nextTargets);
    }
  }
  const rollup = new Map();
  for (const [key, state] of states) {
    const kinds = new Set(state.kinds.keys());
    let kind;
    for (const candidate of ["root", "runtime", "build", "dev"]) {
      if (state.kinds.has(candidate)) {
        kind = candidate;
        break;
      }
    }
    if (!kind) {
      continue;
    }
    rollup.set(key, {
      kind,
      kinds,
      targets: state.targets,
      targetGated: state.kinds.get(kind) === true,
    });
  }
  return rollup;
}

/**
 * Build a cargo dependency graph from the `resolve` section of
 * `cargo metadata --format-version 1`.
 *
 * @param {object} metadata Parsed `cargo metadata` output
 * @returns {{rootKeys: string[], edges: Map<string, Array<object>>, packageInfo: Map<string, object>, resolvedKeys: Set<string>}} Graph
 */
export function parseCargoMetadataResolve(metadata) {
  const edges = new Map();
  const packageInfo = new Map();
  const rootKeys = [];
  // Every package the resolver kept. With `--filter-platform` this is the set
  // that a build for that triple actually pulls in.
  const resolvedKeys = new Set();
  if (!metadata || typeof metadata !== "object") {
    return { rootKeys, edges, packageInfo, resolvedKeys };
  }
  const keyById = new Map();
  for (const pkg of metadata.packages || []) {
    if (!pkg?.id) {
      continue;
    }
    const key = cargoComponentKey({ name: pkg.name, version: pkg.version });
    keyById.set(pkg.id, key);
    const targetKinds = new Set();
    for (const cargoTarget of pkg.targets || []) {
      for (const targetKind of cargoTarget?.kind || []) {
        targetKinds.add(targetKind);
      }
    }
    packageInfo.set(key, {
      procMacro: targetKinds.has("proc-macro"),
      source: pkg.source || "",
      manifestPath: pkg.manifest_path,
      // The native library this crate links, as declared by `links` in its
      // manifest. Only a `-sys` style crate carries one.
      links: pkg.links || "",
      version: pkg.version,
      name: pkg.name,
      // The feature names the crate declares. A vendored source directory
      // named after a feature that is not enabled belongs to a variant this
      // build does not compile.
      declaredFeatures: Object.keys(pkg.features || {}),
    });
  }
  const resolveIdToKey = (packageId) => {
    const known = keyById.get(packageId);
    if (known) {
      return known;
    }
    // A `[patch]`ed or vendored package can appear in `resolve` under an id the
    // package list spells differently.
    const parsed = parseCargoPackageId(packageId);
    return parsed ? cargoComponentKey(parsed) : "";
  };
  // `resolve.root` is null for a virtual workspace, so the roots always come
  // from `workspace_members`.
  for (const memberId of metadata.workspace_members || []) {
    const key = resolveIdToKey(memberId);
    if (key) {
      rootKeys.push(key);
    }
  }
  if (!rootKeys.length && metadata.resolve?.root) {
    const key = resolveIdToKey(metadata.resolve.root);
    if (key) {
      rootKeys.push(key);
    }
  }
  for (const node of metadata.resolve?.nodes || []) {
    const fromKey = resolveIdToKey(node?.id);
    if (!fromKey) {
      continue;
    }
    resolvedKeys.add(fromKey);
    if (Array.isArray(node.features)) {
      // The features the resolver actually enabled, as opposed to the ones the
      // manifest declares. These decide which code is compiled, which optional
      // dependencies activate, and whether a vulnerable path exists at all.
      const info = packageInfo.get(fromKey) || {};
      info.resolvedFeatures = node.features;
      packageInfo.set(fromKey, info);
    }
    const nodeEdges = edges.get(fromKey) || [];
    for (const dep of node.deps || []) {
      const toKey = resolveIdToKey(dep?.pkg);
      if (!toKey) {
        continue;
      }
      // A single edge can carry several kinds, for example a crate used both
      // as a normal and as a dev dependency by the same package.
      const depKinds = dep.dep_kinds?.length
        ? dep.dep_kinds
        : [{ kind: null, target: null }];
      for (const depKind of depKinds) {
        nodeEdges.push({
          to: toKey,
          kind: normalizeCargoDepKind(depKind?.kind),
          target: depKind?.target || undefined,
        });
      }
    }
    edges.set(fromKey, nodeEdges);
  }
  return { rootKeys, edges, packageInfo, resolvedKeys };
}

/**
 * Locked versions of one crate that take the labels a workspace member declares
 * for it. Cargo resolves a declaration to a single version, so a member reaches
 * several versions of a crate only by renaming them.
 */
const MAX_CARGO_LABELLED_VERSIONS = 16;

/**
 * Build a cargo dependency graph from the lock file relationships, labelling
 * the edges that leave a workspace member with the kinds declared by its
 * manifest.
 *
 * The lock file is the union of every dependency kind and every target triple,
 * so only the manifests can distinguish them. The resulting labels are exact at
 * depth one and inherited below it, which is enough to identify dev-only and
 * build-only subtrees without invoking cargo.
 *
 * @param {object[]} lockDependencies Relationships from {@link parseCargoDependencyData}
 * @param {Map<string, Map<string, object>>} declaredEdgesByRoot Declared edges keyed by root component key
 * @returns {{rootKeys: string[], edges: Map<string, Array<object>>}} Graph
 */
export function buildCargoLockDependencyGraph(
  lockDependencies,
  declaredEdgesByRoot,
) {
  const edges = new Map();
  const rootKeys = [...(declaredEdgesByRoot?.keys() || [])];
  // A manifest names a crate without its locked version, so a declared edge
  // labels every version the member references. Bounding those versions keeps
  // the graph linear in the manifest and the lock file, not in their product.
  const labelledKeys = new Map();
  for (const relationship of lockDependencies || []) {
    const fromKey = cargoPurlToComponentKey(relationship?.ref);
    if (!fromKey) {
      continue;
    }
    const declaredEdges = declaredEdgesByRoot?.get(fromKey);
    const nodeEdges = edges.get(fromKey) || [];
    for (const dependsOnRef of relationship.dependsOn || []) {
      const toKey = cargoPurlToComponentKey(dependsOnRef);
      if (!toKey) {
        continue;
      }
      const declared = declaredEdges?.get(toKey.split("@")[0]);
      let labelled = declared && labelledKeys.get(declared);
      if (labelled?.has(toKey)) {
        // Another source or group of a crate that is labelled already.
        continue;
      }
      if (!declared || labelled?.size >= MAX_CARGO_LABELLED_VERSIONS) {
        nodeEdges.push({ to: toKey, kind: "runtime" });
        continue;
      }
      if (!labelled) {
        labelled = new Set();
        labelledKeys.set(declared, labelled);
      }
      labelled.add(toKey);
      const targets = declared.targets.size ? [...declared.targets] : [null];
      for (const kind of declared.kinds) {
        for (const target of targets) {
          nodeEdges.push({ to: toKey, kind, target: target || undefined });
        }
      }
    }
    edges.set(fromKey, nodeEdges);
  }
  return { rootKeys, edges };
}

/**
 * Annotate cargo components with their effective dependency kind, platform
 * gates and scope.
 *
 * Components reachable only through dev edges are scoped `excluded` so
 * `--required-only` drops them. Build dependencies stay required because a
 * build script is part of producing the artifact; the kind is recorded as a
 * property so a consumer can filter on it.
 *
 * @param {object[]} pkgList Components to annotate
 * @param {Map<string, object>} rollup Effective kinds from {@link rollupCargoDependencyKinds}
 * @param {Map<string, object>} [packageInfo] Extra per-package facts
 * @param {object} [options] Annotation options
 * @param {boolean} [options.resolveIsComplete] The rollup covers every workspace in the scan, so a
 *        component missing from it is an optional dependency no feature activates
 * @returns {object[]} The annotated components
 */
export function applyCargoDependencyKindMetadata(
  pkgList,
  rollup,
  packageInfo = new Map(),
  options = {},
) {
  for (const pkg of pkgList || []) {
    const key = cargoComponentKey(pkg);
    const effective = rollup?.get(key);
    const info = packageInfo?.get(key);
    if (info?.resolvedFeatures?.length) {
      appendCargoProperty(
        pkg,
        "cdx:cargo:resolvedFeatures",
        [...info.resolvedFeatures].sort().join(", "),
      );
    }
    if (info?.links) {
      appendCargoProperty(pkg, "cdx:cargo:links", info.links);
    }
    if (info?.procMacro) {
      // A proc-macro crate is compiled for the host, never for the target.
      appendCargoProperty(pkg, "cdx:cargo:procMacro", "true");
      appendCargoProperty(pkg, "cdx:cargo:hostOnly", "true");
    }
    if (
      options?.filterPlatform &&
      options?.targetIncludedKeys &&
      effective?.kind !== "root" &&
      !options.targetIncludedKeys.has(key)
    ) {
      // The resolver for the requested triple did not keep this crate, so no
      // build for that triple links it.
      appendCargoProperty(pkg, "cdx:cargo:targetExcluded", "true");
      appendCargoProperty(
        pkg,
        "cdx:cargo:filterPlatform",
        options.filterPlatform,
      );
      pkg.scope = "excluded";
    }
    if (!effective) {
      // The lock file keeps optional dependencies that no enabled feature
      // pulls in; the resolve graph is what says they are never built.
      if (options?.resolveIsComplete) {
        appendCargoProperty(pkg, "cdx:cargo:activated", "false");
        if (!pkg.scope) {
          pkg.scope = "optional";
        }
      }
      continue;
    }
    if (effective.kind === "root") {
      continue;
    }
    appendCargoProperty(pkg, "cdx:cargo:dependencyKind", effective.kind);
    appendCargoProperty(pkg, "cdx:cargo:scope", effective.kind);
    if (effective.kinds.size > 1) {
      appendCargoProperty(
        pkg,
        "cdx:cargo:dependencyKinds",
        [...effective.kinds].sort().join(", "),
      );
    }
    if (effective.targets.size) {
      appendCargoProperty(
        pkg,
        "cdx:cargo:target",
        formatCargoTargetSelectors(effective.targets),
      );
    }
    if (effective.targetGated) {
      appendCargoProperty(pkg, "cdx:cargo:targetGated", "true");
    }
    if (effective.kind === "build") {
      // A build dependency is not part of the assembly; it is consumed while
      // producing it, which is what the formulation section describes.
      appendCargoProperty(pkg, "cdx:cargo:hostOnly", "true");
    }
    if (effective.kind === "dev" && pkg.scope !== "optional") {
      pkg.scope = "excluded";
    }
  }
  return pkgList;
}

/**
 * Well-known `links` values whose library is better known by another name. The
 * `links` key is a linker-level identifier, so `z` is zlib and `sqlite3` is
 * SQLite; a consumer matching advisories or license obligations needs the name
 * the upstream project publishes under. Anything absent from this map keeps its
 * `links` value, which is still what the crate declared.
 */
const CARGO_NATIVE_LIBRARY_NAMES = Object.freeze({
  bz2: "bzip2",
  crypto: "openssl",
  git2: "libgit2",
  jpeg: "libjpeg",
  lzma: "xz",
  png: "libpng",
  sqlite3: "sqlite",
  ssl: "openssl",
  z: "zlib",
  zstd: "zstd",
});

/**
 * Features whose presence means the native library is compiled into the
 * artifact rather than linked against one the environment provides.
 */
const CARGO_STATIC_LINK_FEATURES = new Set([
  "bundled",
  "static",
  "static-link",
  "static-linking",
  "vendored",
]);

/**
 * Recover the upstream version of a native library from the version of the
 * crate that ships it.
 *
 * The `-sys` and `-src` crates carry the upstream version as semver build
 * metadata, because the crate's own version tracks the binding's releases
 * rather than the library's: `openssl-src@300.6.1+3.6.3` ships OpenSSL 3.6.3
 * and `curl-sys@0.4.74+curl-8.9.0` ships curl 8.9.0.
 *
 * @param {string} crateVersion Version of the providing crate
 * @returns {string} Upstream version, or an empty string when it is not encoded
 */
export function cargoUpstreamVersionFromCrateVersion(crateVersion) {
  if (!crateVersion || typeof crateVersion !== "string") {
    return "";
  }
  const buildMetadata = crateVersion.split("+")[1];
  if (!buildMetadata) {
    return "";
  }
  // `curl-8.9.0` and `zstd.1.5.6` both prefix the version with the library name.
  const versionMatch = buildMetadata.match(/(\d+(?:\.\d+)*[A-Za-z0-9.-]*)$/);
  return versionMatch ? versionMatch[1] : "";
}

// The largest vendored C header read for a version define.
const MAX_VENDORED_HEADER_BYTES = 4 * 1024 * 1024;

/**
 * Recover the version of a vendored native library from the C source the crate
 * ships.
 *
 * A `-sys` crate that bundles its library carries the upstream version in a
 * header define - `ZLIB_VERSION`, `SQLITE_VERSION`, `OPENSSL_VERSION_TEXT` -
 * which is the only statement of the version for the crates that do not encode
 * it in their own version. A crate often ships more than one variant, so a
 * candidate sitting in a directory named after a feature this build did not
 * enable is dropped: `libz-sys` ships both `src/zlib` and `src/zlib-ng`, and
 * only one of them is compiled.
 *
 * @param {object} args Resolution inputs
 * @param {string} args.crateDir Directory holding the crate's unpacked source
 * @param {string} args.links The crate's `links` value
 * @param {string} args.libraryName Normalized library name
 * @param {string[]} [args.declaredFeatures] Features the crate declares
 * @param {Set<string>} [args.resolvedFeatures] Features the resolver enabled
 * @returns {{version: string, evidence: string, candidates: string[]}} Version and where it came from
 */
export function resolveCargoVendoredLibraryVersion({
  crateDir,
  links,
  libraryName,
  declaredFeatures = [],
  resolvedFeatures = new Set(),
}) {
  const empty = { version: "", evidence: "", candidates: [] };
  if (!crateDir || !safeExistsSync(crateDir)) {
    return empty;
  }
  const libraryTokens = [...new Set([libraryName, links])].filter(Boolean);
  const defineNames = new Set();
  for (const token of libraryTokens) {
    const upperToken = token.replace(/[^A-Za-z0-9]/g, "_").toUpperCase();
    defineNames.add(`${upperToken}_VERSION`);
    defineNames.add(`${upperToken}_VERSION_TEXT`);
    defineNames.add(`${upperToken}_VERSION_STR`);
  }
  let headerFiles;
  try {
    headerFiles = globSync("**/*.h", {
      absolute: true,
      cwd: crateDir,
      nodir: true,
      windowsPathsNoEscape: true,
    });
  } catch (_err) {
    return empty;
  }
  // Only a header named after the library states the library's version, and
  // the filter keeps a large vendored tree from being read in full.
  const interestingHeaders = headerFiles.filter((headerFile) => {
    const headerName = basename(headerFile).toLowerCase();
    return libraryTokens.some((token) =>
      headerName.includes(token.toLowerCase()),
    );
  });
  // A feature the crate declares but the resolver did not enable names a
  // variant that is not built.
  const disabledFeatures = declaredFeatures.filter(
    (feature) => !resolvedFeatures.has(feature),
  );
  const candidates = new Map();
  for (const headerFile of interestingHeaders.slice(0, 64)) {
    // A header that links out of the crate, is not a regular file or is
    // larger than the cap is not read.
    const headerData = readScanFileText(
      headerFile,
      MAX_VENDORED_HEADER_BYTES,
      crateDir,
    );
    if (headerData === undefined) {
      continue;
    }
    for (const match of headerData.matchAll(
      /^[^\S\r\n\u2028\u2029]*#[^\S\r\n\u2028\u2029]*define[^\S\r\n\u2028\u2029]+([A-Z0-9_]+)[^\S\r\n\u2028\u2029]+"([^"]+)"/gm,
    )) {
      if (!defineNames.has(match[1])) {
        continue;
      }
      const version = match[2].trim();
      if (!/^\d/.test(version)) {
        continue;
      }
      const pathSegments = headerFile.split(/[\\/]/);
      const isDisabledVariant = disabledFeatures.some((feature) =>
        pathSegments.includes(feature),
      );
      if (isDisabledVariant) {
        continue;
      }
      if (!candidates.has(version)) {
        candidates.set(version, headerFile);
      }
    }
  }
  if (candidates.size === 1) {
    const [version, headerFile] = [...candidates.entries()][0];
    // The absolute path runs through the user's CARGO_HOME, which does not
    // belong in a shared document; the crate-relative path is the part that
    // lets a reviewer find the same define.
    const registryMatch = headerFile.match(
      /[\\/]registry[\\/]src[\\/][^\\/]+[\\/](.+)$/,
    );
    return {
      version,
      evidence: registryMatch ? registryMatch[1] : basename(headerFile),
      candidates: [version],
    };
  }
  // Several variants remain in play, so naming one of them would be a guess.
  return { ...empty, candidates: [...candidates.keys()].sort() };
}

/**
 * Build components for the native libraries that `-sys` crates link.
 *
 * A crate declaring `links = "openssl"` puts a C library into the artifact that
 * the cargo dependency graph cannot describe: its advisories and its license
 * obligations belong to OpenSSL, not to the Rust binding. When the resolver
 * enabled a vendoring feature, that library is compiled into the binary, which
 * makes it a component of the delivered assembly.
 *
 * @param {Map<string, object>} packageInfo Per-package facts from {@link parseCargoMetadataResolve}
 * @param {Map<string, Array<object>>} edges Dependency edges keyed by component key
 * @param {Map<string, object>} rollup Effective kinds, used to skip crates no build reaches and build-only or dev-only crates
 * @returns {{components: object[], dependencies: object[]}} Native library components and their edges
 */
export function buildCargoNativeLibraryComponents(packageInfo, edges, rollup) {
  const components = [];
  const dependencies = [];
  const componentsByRef = new Map();
  for (const [key, info] of packageInfo || []) {
    if (!info?.links) {
      continue;
    }
    // A crate no build reaches contributes no native library either.
    const effective = rollup?.get(key);
    if (rollup?.size && !effective) {
      continue;
    }
    // A build or dev dependency or a proc-macro runs on the build host and
    // is moved to formulation or scoped out; its `links` names nothing in
    // the delivered artifact. A crate reached at runtime as well has kind
    // runtime by the rollup precedence, so it is kept.
    if (
      effective?.kind === "build" ||
      effective?.kind === "dev" ||
      info.procMacro
    ) {
      continue;
    }
    const resolvedFeatures = new Set(info.resolvedFeatures || []);
    const linkFeatures = [...resolvedFeatures].filter((feature) =>
      CARGO_STATIC_LINK_FEATURES.has(feature),
    );
    // A `*-src` dependency exists only to compile the library from source.
    const sourceCrateKeys = (edges?.get(key) || [])
      .map((edge) => edge.to)
      .filter((to) => to.split("@")[0].endsWith("-src"));
    const isStatic = linkFeatures.length > 0 || sourceCrateKeys.length > 0;
    let upstreamVersion = "";
    let versionSource = "";
    for (const sourceCrateKey of sourceCrateKeys) {
      const sourceInfo = packageInfo.get(sourceCrateKey);
      upstreamVersion = cargoUpstreamVersionFromCrateVersion(
        sourceInfo?.version || sourceCrateKey.split("@")[1],
      );
      if (upstreamVersion) {
        versionSource = sourceCrateKey;
        break;
      }
    }
    if (!upstreamVersion) {
      upstreamVersion = cargoUpstreamVersionFromCrateVersion(info.version);
      if (upstreamVersion) {
        versionSource = key;
      }
    }
    const libraryName = Object.hasOwn(CARGO_NATIVE_LIBRARY_NAMES, info.links)
      ? CARGO_NATIVE_LIBRARY_NAMES[info.links]
      : info.links;
    let versionCandidates = [];
    if (!upstreamVersion && isStatic && info.manifestPath) {
      const vendoredVersion = resolveCargoVendoredLibraryVersion({
        crateDir: dirname(info.manifestPath),
        declaredFeatures: info.declaredFeatures,
        libraryName,
        links: info.links,
        resolvedFeatures,
      });
      upstreamVersion = vendoredVersion.version;
      versionCandidates = vendoredVersion.candidates;
      if (upstreamVersion) {
        versionSource = vendoredVersion.evidence;
      }
    }
    const purl = build({
      type: "generic",
      namespace: null,
      name: libraryName,
      version: upstreamVersion || null,
    });
    const bomRef = decodeURIComponent(purl);
    const providerPurl = decodeURIComponent(
      build({
        type: "cargo",
        namespace: null,
        name: info.name || key.split("@")[0],
        version: info.version || key.split("@")[1] || null,
      }),
    );
    let component = componentsByRef.get(bomRef);
    if (!component) {
      component = {
        "bom-ref": bomRef,
        name: libraryName,
        purl,
        type: "library",
        properties: [],
        evidence: {
          identity: {
            field: "purl",
            // The library is inferred from a manifest declaration rather than
            // observed in the artifact, and its version, when known at all,
            // comes from a crate version's build metadata.
            confidence: upstreamVersion ? 0.5 : 0.3,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: upstreamVersion ? 0.5 : 0.3,
                value: info.manifestPath || "",
              },
            ],
          },
        },
      };
      if (upstreamVersion) {
        component.version = upstreamVersion;
      }
      componentsByRef.set(bomRef, component);
      components.push(component);
    }
    appendCargoProperty(component, "cdx:cargo:nativeLibrary", info.links);
    appendCargoProperty(component, "cdx:cargo:providedBy", providerPurl);
    appendCargoProperty(
      component,
      "cdx:cargo:linkage",
      isStatic ? "static" : "dynamic",
    );
    if (!isStatic) {
      // A dynamically linked library is not part of the assembly but is
      // expected from the deployment environment, which is what CycloneDX 1.7
      // calls an external component.
      component.isExternal = true;
    }
    if (linkFeatures.length) {
      appendCargoProperty(
        component,
        "cdx:cargo:linkageEvidence",
        linkFeatures.sort().join(", "),
      );
    }
    for (const sourceCrateKey of sourceCrateKeys) {
      appendCargoProperty(
        component,
        "cdx:cargo:linkageEvidence",
        sourceCrateKey,
      );
    }
    if (versionSource) {
      appendCargoProperty(
        component,
        "cdx:cargo:upstreamVersionSource",
        versionSource,
      );
    }
    if (!upstreamVersion && versionCandidates.length) {
      // The crate ships several variants of the library and nothing in the
      // build says which one is compiled, so the versions are reported as
      // candidates rather than one of them being chosen.
      appendCargoProperty(
        component,
        "cdx:cargo:upstreamVersionCandidates",
        versionCandidates.join(", "),
      );
    }
    dependencies.push({ ref: providerPurl, dependsOn: [bomRef] });
    dependencies.push({ ref: bomRef, dependsOn: [] });
  }
  return { components, dependencies };
}

/**
 * Parses tab-separated cargo-auditable binary metadata output and returns a list
 * of Rust package components. Optionally fetches crates.io metadata when
 * FETCH_LICENSE is enabled.
 *
 * @param {string} cargoData Tab-separated string output from cargo-auditable or similar tool
 * @returns {Promise<Object[]>} List of Rust package component objects with group, name, and version
 */
export async function parseCargoAuditableData(cargoData) {
  const pkgList = [];
  if (!cargoData) {
    return pkgList;
  }
  cargoData.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "");
    const tmpA = l.split("\t");
    if (tmpA && tmpA.length > 2) {
      let group = dirname(tmpA[0].trim());
      const name = basename(tmpA[0].trim());
      if (group === ".") {
        group = "";
      }
      const version = tmpA[1];
      pkgList.push({
        group,
        name,
        version,
      });
    }
  });
  if (shouldFetchLicense()) {
    return await getCratesMetadata(pkgList);
  }
  return pkgList;
}
