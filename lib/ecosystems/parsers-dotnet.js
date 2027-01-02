import "../core/directoryOrder.js";

import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  sep,
} from "node:path";

import { build } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  isSensitiveEnvironmentVariableName,
} from "../core/activity.js";
import { DOTNET_CMD } from "../core/env.js";
import {
  getAllFiles,
  isScanFile,
  safeExistsSync,
  safeSpawnSync,
} from "../core/fs.js";
import {
  isExistingPathInsideProject,
  isLinkedOutsideProject,
  isPathInsideProject,
} from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { isWin } from "../core/paths.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { readZipEntry } from "../inventory/deps.js";
import { dotnetRestoredProjectFile } from "../inventory/dotnetRestore.js";
import {
  applyPurl,
  concreteVersion,
  MAX_NUGET_VERSION_LENGTH,
  nugetPurl,
} from "../inventory/purl.js";
import { isAllowedPath, isAllowedRealPath } from "../inventory/source.js";
import { findLicenseId } from "../inventory/spdx.js";
import { xml2js } from "../parsers/xml.js";
import { extractPackageInfoFromHintPath } from "./dotnetutils.js";

export { dotnetRestoredProjectFile };

/**
 * A version as stated by a scanned manifest, or undefined when it is not text
 * or longer than {@link MAX_NUGET_VERSION_LENGTH}. A version stated once is
 * copied into the purl and bom-ref of every reference to it, so an unbounded
 * one would multiply by the number of references.
 *
 * @param {*} version Version text from a manifest
 * @returns {string|undefined} The version, or undefined
 */
function boundedNugetVersion(version, file) {
  if (typeof version !== "string") {
    return undefined;
  }
  if (version.length > MAX_NUGET_VERSION_LENGTH) {
    noteDroppedNugetVersion(file);
    return undefined;
  }
  return version;
}

// The files a dropped version was reported for, so a manifest that states
// many long versions is reported once. The set is bounded as well.
const filesWithDroppedVersion = new Set();
const MAX_REPORTED_FILES = 1000;

/**
 * Say that a NuGet version was dropped for its length, once per file.
 *
 * @param {string} [file] Manifest the version came from
 */
function noteDroppedNugetVersion(file) {
  const key = String(file ?? "");
  if (
    filesWithDroppedVersion.has(key) ||
    filesWithDroppedVersion.size >= MAX_REPORTED_FILES
  ) {
    return;
  }
  filesWithDroppedVersion.add(key);
  const message = `Dropped a NuGet version longer than ${MAX_NUGET_VERSION_LENGTH} characters in ${key || "a manifest"}. The package is listed without a version.`;
  thoughtLog(message);
  if (DEBUG_MODE) {
    console.warn(message);
  }
}

/**
 * Apply a version to a NuGet component so that the `version` field and the purl
 * always agree.
 *
 * A .NET manifest can state a version that is not a version: an MSBuild property
 * such as `$(JsonVersion)`, a range such as `[3.13.3,4.0)`, a wildcard such as
 * `2.0.*`, or nothing at all. Such a declaration cannot go into a purl, so a
 * component that kept it in `version` while its purl carried none described one
 * package two ways. A scanner range matching on the versionless purl then reports
 * every advisory published against the package name.
 *
 * The declaration is not lost: callers record it as `cdx:nuget:declared_version_range`.
 *
 * @param {Object} pkg Component to update in place. `name` must already be set.
 * @param {String} [version] Version as stated or resolved, concrete or not
 *
 * @returns {Object} The same component
 */
export function applyNugetVersion(pkg, version) {
  const concrete = concreteVersion(version);
  if (concrete) {
    pkg.version = concrete;
  } else {
    delete pkg.version;
  }
  return applyPurl(pkg, nugetPurl(pkg.name, concrete));
}

// Characters of a version that compareNugetVersions reads. A real NuGet version
// is a few dozen characters long, but a nuspec in the scanned tree can state
// one of any length, and it is compared again for every dependency range that
// names its package.
const MAX_COMPARED_VERSION_LENGTH = 256;

/**
 * Compare two NuGet versions: up to four numeric release parts (missing parts
 * read as 0), then the prerelease label, with a release sorting after its own
 * prereleases. Build metadata after `+` is ignored, as NuGet ignores it.
 * Only the first MAX_COMPARED_VERSION_LENGTH characters of a version are read.
 *
 * @param {string} a Version
 * @param {string} b Version
 * @returns {number} Negative, zero or positive, like a sort comparator
 */
export function compareNugetVersions(a, b) {
  const split = (version) => {
    const withoutMetadata = `${version ?? ""}`
      .slice(0, MAX_COMPARED_VERSION_LENGTH)
      .trim()
      .split("+", 1)[0];
    const dash = withoutMetadata.indexOf("-");
    const release =
      dash >= 0 ? withoutMetadata.slice(0, dash) : withoutMetadata;
    const prerelease = dash >= 0 ? withoutMetadata.slice(dash + 1) : "";
    const parts = release
      .split(".", 4)
      .map((part) => Number.parseInt(part, 10));
    return { parts, prerelease };
  };
  const left = split(a);
  const right = split(b);
  for (let index = 0; index < 4; index++) {
    const l = Number.isNaN(left.parts[index]) ? 0 : (left.parts[index] ?? 0);
    const r = Number.isNaN(right.parts[index]) ? 0 : (right.parts[index] ?? 0);
    if (l !== r) {
      return l < r ? -1 : 1;
    }
  }
  if (left.prerelease === right.prerelease) {
    return 0;
  }
  if (!left.prerelease) {
    return 1;
  }
  if (!right.prerelease) {
    return -1;
  }
  const leftLabels = left.prerelease.toLowerCase().split(".");
  const rightLabels = right.prerelease.toLowerCase().split(".");
  for (
    let index = 0;
    index < Math.max(leftLabels.length, rightLabels.length);
    index++
  ) {
    const l = leftLabels[index];
    const r = rightLabels[index];
    if (l === undefined || r === undefined) {
      return l === undefined ? -1 : 1;
    }
    if (l === r) {
      continue;
    }
    const lNumeric = /^\d+$/.test(l);
    const rNumeric = /^\d+$/.test(r);
    if (lNumeric && rNumeric) {
      // Two spellings of one number, such as 1 and 01, are one label, as 1.1
      // and 1.01 are one release; neither is above the other
      if (Number(l) === Number(r)) {
        continue;
      }
      return Number(l) < Number(r) ? -1 : 1;
    }
    if (lNumeric !== rNumeric) {
      return lNumeric ? -1 : 1;
    }
    return l < r ? -1 : 1;
  }
  return 0;
}

/**
 * Whether a NuGet version range allows a version. A bare version is a minimum
 * (`1.0` means at least 1.0); brackets are inclusive and parentheses exclusive
 * (`[1.0]`, `[1.0,2.0)`, `(,2.0]`). An empty or unparseable range allows
 * anything.
 *
 * @param {string} range Range as a nuspec or lock file states it
 * @param {string} version Version to test
 * @returns {boolean} True when the range allows the version
 */
export function nugetRangeAllows(range, version) {
  const text = `${range ?? ""}`.trim();
  if (!text || !version) {
    return true;
  }
  const opening = text[0];
  if (opening !== "[" && opening !== "(") {
    return compareNugetVersions(version, text) >= 0;
  }
  const closing = text[text.length - 1];
  if (closing !== "]" && closing !== ")") {
    return true;
  }
  const inner = text.slice(1, -1);
  const comma = inner.indexOf(",");
  if (comma < 0) {
    return compareNugetVersions(version, inner.trim()) === 0;
  }
  const minimum = inner.slice(0, comma).trim();
  const maximum = inner.slice(comma + 1).trim();
  if (minimum) {
    const order = compareNugetVersions(version, minimum);
    if (order < 0 || (order === 0 && opening === "(")) {
      return false;
    }
  }
  if (maximum) {
    const order = compareNugetVersions(version, maximum);
    if (order > 0 || (order === 0 && closing === ")")) {
      return false;
    }
  }
  return true;
}

/**
 * The lower bound of a NuGet version range, read the way nugetRangeAllows
 * reads it: a bare version and a single bracketed version are their own
 * minimum.
 *
 * @param {string} range Range as a nuspec or lock file states it
 * @returns {{version: string, exclusive: boolean}|undefined} The minimum, or
 *   undefined for a range no version is too low for
 */
function nugetRangeMinimum(range) {
  const text = `${range ?? ""}`.trim();
  const opening = text[0];
  if (opening !== "[" && opening !== "(") {
    return text ? { version: text, exclusive: false } : undefined;
  }
  const closing = text[text.length - 1];
  if (closing !== "]" && closing !== ")") {
    return undefined;
  }
  const inner = text.slice(1, -1);
  const comma = inner.indexOf(",");
  if (comma < 0) {
    return { version: inner.trim(), exclusive: false };
  }
  const minimum = inner.slice(0, comma).trim();
  return minimum ? { version: minimum, exclusive: opening === "(" } : undefined;
}

// The installed versions of a package in ascending order, by the list they
// were collected in, so a package that many ranges name is sorted once.
const sortedNugetVersionsCache = new WeakMap();

/**
 * Sort the installed versions of a package, lowest first.
 *
 * @param {string[]} installedVersions Versions installed for the package
 * @returns {string[]} The versions in ascending order
 */
function sortedNugetVersions(installedVersions) {
  if (installedVersions.length < 2) {
    return installedVersions;
  }
  let sorted = sortedNugetVersionsCache.get(installedVersions);
  // A list that grew since it was sorted is sorted again
  if (sorted?.length !== installedVersions.length) {
    sorted = [...installedVersions].sort(compareNugetVersions);
    sortedNugetVersionsCache.set(installedVersions, sorted);
  }
  return sorted;
}

/**
 * Choose the installed version a declared dependency resolves to: the lowest
 * installed version the range allows, as NuGet picks the lowest applicable
 * version; else the only installed version, which is what binding redirects
 * unify a dependency onto. Undefined when nothing installed can be named.
 *
 * @param {string} range Declared range
 * @param {string[]} installedVersions Versions installed for the package
 * @returns {string|undefined} The chosen version
 */
export function resolveInstalledNugetVersion(range, installedVersions = []) {
  // The versions a range allows are neighbours in the sorted list. The lowest
  // of them is the first version not below the range's minimum, unless the
  // maximum excludes that one and, with it, all that follow. Looking it up by
  // binary search keeps a tree with many versions of a package and many ranges
  // on it from costing one pass over the versions per range.
  const sorted = sortedNugetVersions(installedVersions);
  const minimum = nugetRangeMinimum(range);
  let low = 0;
  let high = minimum ? sorted.length : 0;
  while (low < high) {
    const middle = (low + high) >>> 1;
    const order = compareNugetVersions(sorted[middle], minimum.version);
    if (order > 0 || (order === 0 && !minimum.exclusive)) {
      high = middle;
    } else {
      low = middle + 1;
    }
  }
  if (low < sorted.length && nugetRangeAllows(range, sorted[low])) {
    return sorted[low];
  }
  return installedVersions.length === 1 ? installedVersions[0] : undefined;
}

/**
 * The project directory a .NET manifest belongs to. Restore output records its
 * project file; otherwise project.assets.json sits in the project's `obj/`,
 * and lock files, packages.config and project files sit in the project
 * directory itself.
 *
 * @param {string} manifestFile Manifest path
 * @param {string} [projectPath] Project file the manifest names, when it does
 * @param {string} [scanRoot] Directory being scanned. The manifest is scanned
 *        content, so a project it places outside this directory, or reached
 *        through a symlink leading out of it, is neither looked up on disk
 *        nor used: whether such a path exists on the host is not the BOM's
 *        to tell.
 * @returns {string} Project directory
 */
export function dotnetManifestProjectDir(manifestFile, projectPath, scanRoot) {
  // A path recorded on another operating system, such as `D:\src\App.csproj`
  // read on Linux, is not absolute here and would resolve against the working
  // directory.
  if (projectPath && isAbsolute(projectPath)) {
    const projectDir = dirname(resolve(projectPath));
    if (
      scanRoot
        ? isExistingPathInsideProject(projectDir, scanRoot)
        : safeExistsSync(projectDir)
    ) {
      return projectDir;
    }
  }
  const dir = dirname(resolve(manifestFile));
  return basename(dir) === "obj" ? dirname(dir) : dir;
}

/**
 * Index the MSBuild properties that props files define, by the directory each
 * file sits in and across the whole scan, so the candidates for every project
 * come from one read of each file.
 *
 * @param {string[]} propsFiles Props files of the scan
 * @returns {{byDir: Object, treeWide: Object}} Property values per directory and
 *          across the scan, each a map of property name to values
 */
export function indexPropsProperties(propsFiles = []) {
  // Property names come from the scanned props files, so the index is built
  // in Maps of Sets and only then turned into objects with own properties:
  // a name such as `constructor` or `__proto__` stays an ordinary key.
  const byDir = new Map();
  const treeWide = new Map();
  const addValue = (map, key, value) => {
    let values = map.get(key);
    if (!values) {
      values = new Set();
      map.set(key, values);
    }
    values.add(value);
  };
  for (const propsFile of propsFiles) {
    if (!propsFile) {
      continue;
    }
    const nodes = getPropertyGroupTextNodes([propsFile]);
    const dir = dirname(resolve(propsFile));
    let dirValues = byDir.get(dir);
    if (!dirValues) {
      dirValues = new Map();
      byDir.set(dir, dirValues);
    }
    for (const [name, values] of Object.entries(nodes)) {
      // MSBuild property names are case-insensitive
      const key = name.toLowerCase();
      for (const value of values) {
        addValue(dirValues, key, value);
        addValue(treeWide, key, value);
      }
    }
  }
  const toObject = (map) =>
    Object.fromEntries(
      Array.from(map, ([key, values]) => [key, Array.from(values)]),
    );
  return {
    byDir: Object.fromEntries(
      Array.from(byDir, ([dir, dirValues]) => [dir, toObject(dirValues)]),
    ),
    treeWide: toObject(treeWide),
  };
}

/**
 * The candidate values of MSBuild properties that can apply to a project file,
 * from the props files beside it and above it: the nearest directory that
 * defines a property wins, as the nearest Directory.Build.props is the one
 * MSBuild imports. A property no such directory defines falls back to the
 * values the whole scan's props files give it, which a caller only trusts when
 * there is exactly one.
 *
 * @param {string} projFile Project file
 * @param {{byDir: Object, treeWide: Object}} propsIndex Index built by {@link indexPropsProperties}
 * @param {Object} [imported] Properties of the props files MSBuild imports for
 *        the project, which can sit above the scanned directory, as
 *        {@link getImportedProps} returns them
 * @param {Object} [imported.packagesProps] Those of Directory.Packages.props,
 *        which is evaluated after Directory.Build.props and so wins over it
 * @param {Object} [imported.buildProps] Those of Directory.Build.props
 * @returns {Object} Map of property name to candidate values, looked up on
 *          demand in the index rather than copied from it. Names are matched
 *          without regard to case.
 */
export function projectPropertyCandidates(
  projFile,
  propsIndex = {},
  { packagesProps = {}, buildProps = {} } = {},
) {
  // The property maps that apply, nearest directory first and the scan-wide
  // values last. A project reads only the few labels it uses, so they are
  // looked up when read: copying every property of the scan for every project
  // file would cost the product of the two.
  const sources = [packagesProps];
  let dir = dirname(resolve(projFile));
  for (;;) {
    if (propsIndex.byDir && Object.hasOwn(propsIndex.byDir, dir)) {
      sources.push(propsIndex.byDir[dir]);
    }
    const parent = dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  sources.push(buildProps, propsIndex.treeWide || {});
  // The key of a source that holds a property: as asked for, or lowercased as
  // the indexes built here spell every name
  const keyIn = (source, name) =>
    [name, name.toLowerCase()].find((key) => Object.hasOwn(source, key));
  const lookup = (name) => {
    if (typeof name !== "string") {
      return undefined;
    }
    for (const source of sources) {
      const key = keyIn(source, name);
      if (key !== undefined) {
        return { values: source[key] };
      }
    }
    return undefined;
  };
  return new Proxy(
    {},
    {
      get: (_target, name) => lookup(name)?.values,
      has: (_target, name) => lookup(name) !== undefined,
    },
  );
}

/**
 * The version of each package that every manifest of a scan agrees on, keyed by
 * lowercased package id. A package that two manifests give different versions
 * is left out: without knowing which project a declaration belongs to, picking
 * one of them would be a guess.
 *
 * @param {Object[]} pkgList Components collected from the scan's manifests
 * @returns {Object} Map of lowercased package id to version
 */
export function agreedNugetVersions(pkgList = []) {
  const versions = {};
  for (const p of pkgList) {
    if (!p?.name || !p.version || ["application", "project"].includes(p.type)) {
      continue;
    }
    const key = p.name.toLowerCase();
    versions[key] ??= new Set();
    versions[key].add(p.version);
  }
  const agreed = {};
  for (const [key, values] of Object.entries(versions)) {
    if (values.size === 1) {
      agreed[key] = [...values][0];
    }
  }
  return agreed;
}

/**
 * Method to parse .nupkg files
 *
 * @param {String} nupkgFile .nupkg file
 * @returns {Object} Object containing package list and dependencies
 */
export async function parseNupkg(nupkgFile) {
  let nuspecData = await readZipEntry(nupkgFile, ".nuspec");
  if (!nuspecData) {
    return [];
  }
  if (nuspecData.charCodeAt(0) === 65533) {
    nuspecData = await readZipEntry(nupkgFile, ".nuspec", "ucs2");
  }
  return parseNuspecData(nupkgFile, nuspecData);
}

/**
 * Method to parse .nuspec files
 *
 * @param {String} nupkgFile .nupkg file
 * @param {String} nuspecData Raw nuspec data
 * @returns {Object} Object containing package list and dependencies
 */
export function parseNuspecData(nupkgFile, nuspecData) {
  const pkgList = [];
  const pkg = { group: "" };
  let npkg;
  const dependenciesMap = {};
  // The version range each dependency accepts, per depending package, so a
  // caller holding the installed packages can point an edge at one of them.
  const dependencyRanges = {};
  const addedMap = {};
  try {
    // A nuspec written on Windows often starts with a UTF-8 byte order mark,
    // which the XML parser rejects as text before the declaration.
    const data =
      nuspecData.charCodeAt(0) === 0xfeff ? nuspecData.slice(1) : nuspecData;
    npkg = xml2js(data, {
      compact: true,
      alwaysArray: false,
      spaces: 4,
      textKey: "_",
      attributesKey: "$",
      commentKey: "value",
    }).package;
  } catch (_e) {
    // If we are parsing with invalid encoding, unicode replacement character is used
    reportMessage(
      "CDX1112",
      { file: nupkgFile },
      { ecosystem: "csharp", subject: nupkgFile },
    );
  }
  const m = npkg?.metadata;
  if (!m?.id?._ || !m.version?._) {
    return {
      pkgList,
      dependenciesMap,
      dependencyRanges,
    };
  }
  pkg.name = m.id._;
  pkg.version = boundedNugetVersion(m.version._, nupkgFile);
  pkg.description = m.description?._;
  applyPurl(pkg, nugetPurl(pkg.name, pkg.version));
  // A licence expression is the machine-readable licence NuGet records; the
  // licence URL is the older, often unresolvable form, so the expression wins.
  if (m.license?.$?.type === "expression" && m.license?._?.trim()) {
    pkg.license = findLicenseId(m.license._.trim()) || m.license._.trim();
  }
  if (!pkg.license && m.licenseUrl) {
    pkg.license = findLicenseId(m.licenseUrl._);
  }
  if (m.authors) {
    pkg.author = m.authors._;
  }
  pkg.properties = [
    {
      name: "internal:SrcFile",
      value: nupkgFile,
    },
  ];
  pkg.evidence = {
    identity: {
      field: "purl",
      confidence: 1,
      methods: [
        {
          technique: "binary-analysis",
          confidence: 1,
          value: nupkgFile,
        },
      ],
    },
  };
  pkg.scope = "required";
  pkgList.push(pkg);
  const ranges = {};
  if (m?.dependencies?.dependency) {
    const dependsOn = [];
    const declared = Array.isArray(m.dependencies.dependency)
      ? m.dependencies.dependency
      : [m.dependencies.dependency];
    for (const adep of declared) {
      const d = adep.$;
      dependsOn.push(d.id);
      ranges[d.id] ??= d.version;
    }
    dependenciesMap[pkg["bom-ref"]] = dependsOn;
    dependencyRanges[pkg["bom-ref"]] = ranges;
  } else if (m?.dependencies?.group) {
    let dependencyGroups;
    if (Array.isArray(m.dependencies.group)) {
      dependencyGroups = m.dependencies.group;
    } else {
      dependencyGroups = [m.dependencies.group];
    }
    const dependsOn = [];
    for (const agroup of dependencyGroups) {
      let targetFramework;
      if (agroup?.$?.targetFramework) {
        targetFramework = agroup.$.targetFramework;
      }
      if (agroup?.dependency) {
        let groupDependencies = [];
        // This dependency can be an array or object
        if (Array.isArray(agroup.dependency)) {
          groupDependencies = agroup.dependency;
        } else if (agroup?.dependency?.$) {
          groupDependencies = [agroup.dependency];
        }
        for (let agroupdep of groupDependencies) {
          agroupdep = agroupdep.$;
          const groupPkg = {};
          if (!agroupdep.id) {
            continue;
          }
          groupPkg.name = agroupdep.id;
          ranges[agroupdep.id] ??= agroupdep.version;
          let declaredRange;
          if (agroupdep?.version) {
            let versionStr = agroupdep.version;
            // version could have square brackets around them
            if (versionStr.startsWith("[") && versionStr.endsWith("]")) {
              versionStr = versionStr.replace(/[\[\]]/g, "");
            }
            // A nuspec dependency states the range the package accepts, not the
            // version installed. Anything that is not a single version stays a
            // declaration so the component and its purl agree - #4359.
            if (!concreteVersion(versionStr)) {
              declaredRange = agroupdep.version;
            }
            applyNugetVersion(groupPkg, versionStr);
          } else {
            applyNugetVersion(groupPkg);
          }
          groupPkg.scope = "optional";
          groupPkg.properties = [
            {
              name: "internal:SrcFile",
              value: nupkgFile,
            },
          ];
          if (declaredRange) {
            groupPkg.properties.push({
              name: "cdx:nuget:declared_version_range",
              value: declaredRange,
            });
          }
          if (targetFramework) {
            groupPkg.properties.push({
              name: "cdx:dotnet:target_framework",
              value: targetFramework,
            });
          }
          groupPkg.evidence = {
            identity: {
              field: "purl",
              confidence: 0.7,
              methods: [
                {
                  technique: "binary-analysis",
                  confidence: 1,
                  value: nupkgFile,
                },
              ],
            },
          };
          pkgList.push(groupPkg);
          if (!addedMap[groupPkg.purl]) {
            dependsOn.push(groupPkg.name);
            addedMap[groupPkg.purl] = true;
          }
        } // for
      } // group dependency block
      dependenciesMap[pkg["bom-ref"]] = dependsOn;
      dependencyRanges[pkg["bom-ref"]] = ranges;
    } // for
  }
  return {
    pkgList,
    dependenciesMap,
    dependencyRanges,
  };
}

/**
 * Parse a C# packages.config XML file and return a list of NuGet package components.
 *
 * @param {string} pkgData Raw XML string of a packages.config file
 * @param {string} pkgFile Path to the packages.config file, used for evidence properties
 * @param {Object} pkgNameVersions Package name - version map of versions already resolved
 *        from more precise manifests (project.assets.json / packages.lock.json), used to
 *        backfill templated or missing versions
 * @returns {Object[]} Array of NuGet package objects with purl, name, and version
 */
export function parseCsPkgData(pkgData, pkgFile, pkgNameVersions = {}) {
  const pkgList = [];
  if (!pkgData) {
    return pkgList;
  }
  // Remove byte order mark
  if (pkgData.charCodeAt(0) === 0xfeff) {
    pkgData = pkgData.slice(1);
  }
  let packages;
  try {
    packages = xml2js(pkgData, {
      compact: true,
      alwaysArray: true,
      spaces: 4,
      textKey: "_",
      attributesKey: "$",
      commentKey: "value",
    }).packages;
  } catch (err) {
    reportUnparseableFile(pkgFile, "csharp", err);
  }
  if (!packages || packages.length === 0) {
    return pkgList;
  }
  packages = packages[0].package;
  for (const i in packages) {
    const p = packages[i].$;
    if (!p?.id) {
      reportUnparseableFile(
        pkgFile,
        "csharp",
        "Some package elements of the file have no id, so those packages are missing from the BOM.",
      );
      continue;
    }
    const pkg = { group: "" };
    pkg.name = p.id;
    pkg.version = p.version;
    // packages.config versions can be imprecise: missing entirely, templated
    // msbuild properties such as $(FooVersion), NuGet ranges such as [1.0,2.0),
    // or wildcards such as 1.0.*. Track such packages at a lower confidence.
    let confidence = 0.7;
    // A bracketed single version such as [4.4.1] pins an exact version
    const exactPin = pkg.version?.match(/^\[([^,[\]()]+)\]$/);
    if (exactPin) {
      pkg.version = exactPin[1];
    }
    // A range such as [1.0,2.0) or a wildcard such as 1.0.* is a declared
    // constraint rather than an installed version. The constraint is recorded
    // so the declaration stays visible, and the version is resolved from a
    // more precise manifest so the purl names the package that is present.
    let declaredRange;
    if (pkg.version?.length > MAX_NUGET_VERSION_LENGTH) {
      noteDroppedNugetVersion(pkgFile);
    }
    if (!concreteVersion(pkg.version)) {
      confidence = 0.5;
      declaredRange = pkg.version;
      // Backfill from a version already resolved by a more precise manifest.
      // Concrete versions are never overridden - a disagreement means both
      // versions must be tracked.
      pkg.version = lookupNugetVersion(pkgNameVersions, pkg.name);
    }
    applyNugetVersion(pkg, pkg.version);
    if (pkgFile) {
      pkg.properties = [
        {
          name: "internal:SrcFile",
          value: pkgFile,
        },
      ];
      if (declaredRange) {
        pkg.properties.push({
          name: "cdx:nuget:declared_version_range",
          value: declaredRange,
        });
      }
      pkg.evidence = {
        identity: {
          field: "purl",
          confidence,
          methods: [
            {
              technique: "manifest-analysis",
              confidence,
              value: pkgFile,
            },
          ],
        },
      };
    }
    pkgList.push(pkg);
  }
  return pkgList;
}

/**
 * The groups of one kind in a project or props file: those at the top level and
 * those inside `<Choose>`, in any `<When>` or `<Otherwise>` branch.
 *
 * @param {Object} project Project element parsed by xml2js in compact mode
 * @param {string} groupName `ItemGroup` or `PropertyGroup`
 * @returns {Object[]} The groups, the top level ones first
 */
function msbuildGroups(project, groupName) {
  const groups = [...(project?.[groupName] || [])];
  // A Choose can nest inside a branch, so the list grows while it is read
  const chooses = [...(project?.Choose || [])];
  for (let index = 0; index < chooses.length; index++) {
    for (const branches of [chooses[index].When, chooses[index].Otherwise]) {
      for (const branch of branches || []) {
        for (const group of branch[groupName] || []) {
          groups.push(group);
        }
        for (const nested of branch.Choose || []) {
          chooses.push(nested);
        }
      }
    }
  }
  return groups;
}

/**
 * The value of an item's metadata, stated as an attribute or as a child
 * element. MSBuild metadata names are case-insensitive.
 *
 * @param {Object} element Item element parsed by xml2js in compact mode
 * @param {string} name Metadata name
 * @returns {string|undefined} The value
 */
function itemMetadata(element, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of Object.entries(element?.$ || {})) {
    if (value && key.toLowerCase() === wanted) {
      return value;
    }
  }
  for (const [key, value] of Object.entries(element || {})) {
    if (key !== "$" && key.toLowerCase() === wanted) {
      return value?.[0]?._?.[0];
    }
  }
  return undefined;
}

// What the props walks of one scan have read, per cache object. Held beside the
// caller's cache rather than in it, as that one is keyed by props file.
const propsStates = new WeakMap();

function propsState(cache) {
  let state = propsStates.get(cache);
  if (!state) {
    state = {
      nearest: new Map(),
      // Root of the repository around a scanned directory
      repositories: new Map(),
      // Imported paths that only a different case leads to
      otherCases: new Map(),
      // Names in a directory by their lowercase form
      namesInDirectory: new Map(),
      // Files of the wildcard imports, and what looking for them has read
      wildcards: new Map(),
      wildcardEntries: 0,
      // Files and conditions as the evaluation of a project reads them
      ordered: new Map(),
      conditions: new Map(),
      // Directory restore writes to, by project file
      restoreDirs: new Map(),
    };
    propsStates.set(cache, state);
  }
  return state;
}

/**
 * Whether a file at or above a project may be read. The scanned tree is always
 * read. Outside it the allowed paths apply, and the file must not link out of
 * the directory given.
 *
 * @param {string} file File to read
 * @param {string} scanDir Directory being scanned
 * @param {string} outsideRoot Directory a file outside the scan must stay in
 * @returns {{allowed: boolean, found: boolean}} `allowed` is false when the
 *          allowed paths do not cover the file
 */
function fileAbove(file, scanDir, outsideRoot) {
  const inScan = isPathInsideProject(file, scanDir);
  if (!inScan && !(isAllowedPath(file) && isAllowedRealPath(file))) {
    return { allowed: false, found: false };
  }
  return {
    allowed: true,
    found: isScanFile(file, inScan ? scanDir : outsideRoot),
  };
}

/**
 * The nearest props file of a name at or above a directory. The walk ends at
 * the first directory the allowed paths do not cover.
 *
 * @param {string} startDir Directory to start from
 * @param {string} fileName Props file name
 * @param {Object} state Walk state of the scan
 * @param {string} scanDir Directory being scanned
 * @returns {string|null} The props file, or null
 */
function findPropsAbove(startDir, fileName, state, scanDir) {
  if (!state.nearest.has(fileName)) {
    state.nearest.set(fileName, new Map());
  }
  const known = state.nearest.get(fileName);
  const walked = [];
  let found = null;
  let dir = startDir;
  for (;;) {
    if (known.has(dir)) {
      found = known.get(dir);
      break;
    }
    walked.push(dir);
    const propsFile = join(dir, fileName);
    // A props file above the scan root may not link out of its own directory
    const status = fileAbove(propsFile, scanDir, dir);
    if (!status.allowed) {
      break;
    }
    if (status.found) {
      found = propsFile;
      break;
    }
    const parent = dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  for (const walkedDir of walked) {
    known.set(walkedDir, found);
  }
  return found;
}

/**
 * The packages a project gets without naming them: PackageReference items of
 * its Directory.Build.props and Directory.Build.targets, and
 * GlobalPackageReference items. Restore output and lock files already list
 * them, so this is for a project that has neither. See
 * {@link evaluateDotnetProject} for how conditions are decided.
 *
 * @param {string} projFile Project file
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned
 * @returns {{include: string, version: (string|undefined),
 *          versionOverride: (string|undefined), srcFile: string}[]} References
 */
export function getInheritedPackageReferences(
  projFile,
  cache = {},
  scanRoot = undefined,
) {
  return evaluateDotnetProject(projFile, cache, scanRoot).inherited;
}

// MSBuild conditions are read from scanned files, so their size and nesting
// are bounded, as is a property value that grows by referring to itself.
const MAX_CONDITION_LENGTH = 4096;
const MAX_CONDITION_DEPTH = 32;
const MAX_PROPERTY_VALUE_LENGTH = 4096;
// Text all property values of one evaluation can take together
const MAX_PROPERTY_TEXT = 4 * 1024 * 1024;
const MAX_FUNCTION_DEPTH = 8;
const MAX_FUNCTION_ARGUMENTS = 16;
const MAX_IMPORTED_FILES = 256;
// Directories one wildcard import can look into, and the directories and entries
// that all of them in a scan can
const MAX_WILDCARD_DIRECTORIES = 1000;
const MAX_WILDCARD_ENTRIES = 100000;
// Imported paths of one scan that are looked up without regard to case
const MAX_OTHER_CASES = 1000;
// Sets of central versions that the projects of one props file share
const MAX_SHARED_VERSIONS = 64;
const MAX_EVALUATED_FRAMEWORKS = 32;
const MAX_WILDCARD_ITEM_SPECS = 100;
const MAX_ITEM_ID_LENGTH = 256;
// Items of one package id, and patterns of one Exclude, that are kept
const MAX_ITEMS_PER_ID = 64;
const MAX_EXCLUDED_SPECS = 100;

const COMPARISON_OPERATORS = new Set(["==", "!=", "<", "<=", ">", ">="]);
const WORD_PATTERN = /[A-Za-z_][A-Za-z0-9_]*/y;
const NUMBER_PATTERN = /[+-]?(?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)*|\.\d+)/y;
const PROPERTY_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_-]*$/;
const ESCAPE_PATTERN = /%[0-9A-Fa-f]{2}/;

/**
 * The end of the `$(...)` that starts at `start`, counting nested parentheses
 * and passing over quoted text.
 *
 * @param {string} text Text holding the reference
 * @param {number} start Index of the `$`
 * @returns {number} Index after the closing parenthesis, or -1
 */
function endOfPropertyReference(text, start) {
  let depth = 0;
  for (let index = start + 1; index < text.length; index++) {
    const char = text[index];
    if (char === "(") {
      depth++;
    } else if (char === ")") {
      depth--;
      if (!depth) {
        return index + 1;
      }
    } else if (char === "'" || char === '"' || char === "`") {
      index = text.indexOf(char, index + 1);
      if (index < 0) {
        return -1;
      }
    }
  }
  return -1;
}

function tokenizeCondition(text) {
  const tokens = [];
  let index = 0;
  const match = (pattern) => {
    pattern.lastIndex = index;
    return pattern.exec(text)?.[0];
  };
  while (index < text.length) {
    const char = text[index];
    const pair = text.slice(index, index + 2);
    if (char.trim() === "") {
      index++;
    } else if (["==", "!=", "<=", ">="].includes(pair)) {
      tokens.push({ type: pair });
      index += 2;
    } else if ("()!,<>".includes(char)) {
      tokens.push({ type: char });
      index++;
    } else if (char === "'") {
      let end = index + 1;
      while (end < text.length && text[end] !== "'") {
        if (text.startsWith("$(", end)) {
          end = endOfPropertyReference(text, end);
          if (end < 0) {
            return undefined;
          }
        } else {
          end++;
        }
      }
      if (end >= text.length) {
        return undefined;
      }
      tokens.push({ type: "value", text: text.slice(index + 1, end) });
      index = end + 1;
    } else if (pair === "$(") {
      const end = endOfPropertyReference(text, index);
      if (end < 0) {
        return undefined;
      }
      tokens.push({ type: "value", text: text.slice(index, end) });
      index = end;
    } else {
      const word = match(WORD_PATTERN);
      const value = word || match(NUMBER_PATTERN);
      if (!value) {
        return undefined;
      }
      tokens.push({ type: "value", text: value, word: Boolean(word) });
      index += value.length;
    }
  }
  return tokens;
}

/**
 * Parse an MSBuild condition. `!` binds tighter than a comparison, a
 * comparison tighter than `and`, and `and` tighter than `or`.
 *
 * @param {string} condition Condition text
 * @returns {Object|undefined} Syntax tree, or undefined when the text is too
 *          long, too deeply nested or not of a supported form
 */
function parseCondition(condition) {
  if (condition.length > MAX_CONDITION_LENGTH) {
    return undefined;
  }
  const tokens = tokenizeCondition(condition);
  if (!tokens) {
    return undefined;
  }
  let position = 0;
  let depth = 0;
  const isKeyword = (keyword) =>
    tokens[position]?.word && tokens[position].text.toLowerCase() === keyword;
  const take = (type) => {
    if (tokens[position]?.type !== type) {
      return false;
    }
    position++;
    return true;
  };
  const sequence = (keyword, next) => {
    const args = [next()];
    while (isKeyword(keyword)) {
      position++;
      args.push(next());
    }
    if (args.some((arg) => !arg)) {
      return undefined;
    }
    return args.length === 1 ? args[0] : { op: keyword, args };
  };
  const expression = () => sequence("or", () => sequence("and", comparison));
  const comparison = () => {
    const left = unary();
    const operator = tokens[position]?.type;
    if (!left || !COMPARISON_OPERATORS.has(operator)) {
      return left;
    }
    position++;
    const right = unary();
    return right && { op: operator, left, right };
  };
  const unary = () => {
    let negations = 0;
    while (take("!")) {
      negations++;
    }
    let node = primary();
    if (negations > MAX_CONDITION_DEPTH) {
      return undefined;
    }
    for (; node && negations; negations--) {
      node = { op: "!", arg: node };
    }
    return node;
  };
  const primary = () => {
    if (++depth > MAX_CONDITION_DEPTH) {
      return undefined;
    }
    let node;
    const token = tokens[position];
    if (take("(")) {
      node = expression();
      if (!take(")")) {
        node = undefined;
      }
    } else if (take("value")) {
      if (token.word && take("(")) {
        const args = [];
        if (!take(")")) {
          do {
            args.push(expression());
          } while (take(","));
          if (!take(")")) {
            return undefined;
          }
        }
        node = args.every(Boolean)
          ? { op: "call", name: token.text.toLowerCase(), args }
          : undefined;
      } else {
        node = { op: "value", text: token.text };
      }
    }
    depth--;
    return node;
  };
  const tree = expression();
  return position === tokens.length ? tree : undefined;
}

/**
 * Split a property function such as `[MSBuild]::NormalizePath('a', $(B))` into
 * its name and its arguments. As in MSBuild, a comma inside quotes or inside a
 * `$(...)` does not separate, and one pair of quotes around an argument is not
 * part of it.
 *
 * @param {string} text Text between `$(` and `)`
 * @returns {{name: string, args: string[]}|undefined} The call, or undefined
 *          when the text is not a single static call
 */
function parsePropertyFunction(text) {
  const open = text.indexOf("(");
  if (
    text.length > MAX_PROPERTY_VALUE_LENGTH ||
    !text.startsWith("[") ||
    open < 0 ||
    !text.endsWith(")")
  ) {
    return undefined;
  }
  const args = [];
  const end = text.length - 1;
  let from = open + 1;
  let index = from;
  const take = () => {
    const arg = text.slice(from, index).trim();
    const quote = arg[0];
    args.push(
      arg.length > 1 && "'\"`".includes(quote) && arg.at(-1) === quote
        ? arg.slice(1, -1)
        : arg,
    );
  };
  while (index < end) {
    const char = text[index];
    if (char === ",") {
      take();
      from = ++index;
    } else if (char === "'" || char === '"' || char === "`") {
      index = text.indexOf(char, index + 1) + 1;
      if (!index) {
        return undefined;
      }
    } else if (text.startsWith("$(", index)) {
      index = endOfPropertyReference(text, index);
      if (index < 0) {
        return undefined;
      }
    } else if (char === "(" || char === ")") {
      return undefined;
    } else {
      index++;
    }
  }
  if (index !== end) {
    return undefined;
  }
  take();
  return args.length > MAX_FUNCTION_ARGUMENTS
    ? undefined
    : { name: text.slice(0, open).toLowerCase(), args };
}

/**
 * Put the values of the properties a text refers to in their place.
 *
 * @param {string} text Text with `$(Name)` references
 * @param {Function} property Value of a property by name; null when unknown
 * @param {Function} [call] Value of a property function by lowercased name and
 *        expanded arguments; null when unknown. Without it every property
 *        function is unknown.
 * @param {number} [depth] Nesting of property functions so far
 * @returns {string|null} The text, or null when it holds an unknown property
 *          function, an item or metadata reference, or a property that is
 *          unknown
 */
function expandMsbuildText(text, property, call = undefined, depth = 0) {
  if (text.includes("@(") || text.includes("%(") || ESCAPE_PATTERN.test(text)) {
    return null;
  }
  const functionValue = (start, end) => {
    if (!call || end < 0 || depth >= MAX_FUNCTION_DEPTH) {
      return null;
    }
    const parsed = parsePropertyFunction(text.slice(start + 2, end - 1));
    const args = parsed?.args.map((arg) =>
      expandMsbuildText(arg, property, call, depth + 1),
    );
    return !args || args.includes(null) ? null : call(parsed.name, args);
  };
  let result = "";
  let from = 0;
  for (;;) {
    const start = text.indexOf("$(", from);
    if (start < 0) {
      result += text.slice(from);
      break;
    }
    let end = text.indexOf(")", start) + 1;
    const name = text.slice(start + 2, end - 1);
    let value;
    if (end && PROPERTY_NAME_PATTERN.test(name)) {
      value = property(name);
    } else {
      end = call ? endOfPropertyReference(text, start) : -1;
      value = functionValue(start, end);
    }
    if (typeof value !== "string") {
      return null;
    }
    result += text.slice(from, start) + value;
    if (result.length > MAX_PROPERTY_VALUE_LENGTH) {
      return null;
    }
    from = end;
  }
  return result.length > MAX_PROPERTY_VALUE_LENGTH ? null : result;
}

function msbuildBoolean(text) {
  let value = text.toLowerCase();
  const negated = value.startsWith("!");
  if (negated) {
    value = value.slice(1);
  }
  if (["true", "on", "yes"].includes(value)) {
    return !negated;
  }
  if (["false", "off", "no"].includes(value)) {
    return negated;
  }
  return null;
}

// A number, or the parts of a version of two to four components
function msbuildNumber(text) {
  NUMBER_PATTERN.lastIndex = 0;
  if (NUMBER_PATTERN.exec(text)?.[0] !== text) {
    return undefined;
  }
  const parts = text.split(".");
  if (text.toLowerCase().includes("0x")) {
    const value = Number(text.replace(/^[+-]/, ""));
    return { number: text.startsWith("-") ? -value : value };
  }
  if (parts.length > 2) {
    return parts.length <= 4 && /^\d/.test(text)
      ? { version: parts.map(Number) }
      : undefined;
  }
  return { number: Number(text) };
}

// -1, 0 or 1, or null when the two cannot be ordered
function compareMsbuildNumbers(left, right) {
  if (left.number !== undefined && right.number !== undefined) {
    return Math.sign(left.number - right.number);
  }
  const parts = (value) =>
    value.version || String(value.number).split(".").map(Number);
  const first = parts(left);
  const second = parts(right);
  for (let index = 0; index < Math.min(first.length, second.length); index++) {
    if (first[index] !== second[index]) {
      return Math.sign(first[index] - second[index]);
    }
  }
  return first.length === second.length ? 0 : null;
}

function conditionValue(node, context) {
  if (node.op === "value") {
    return expandMsbuildText(node.text, context.property, context.call);
  }
  const result = conditionTruth(node, context);
  return result === null ? null : String(result);
}

function conditionTruth(node, context) {
  switch (node.op) {
    case "or":
    case "and": {
      const decisive = node.op === "or";
      let result = !decisive;
      for (const arg of node.args) {
        const value = conditionTruth(arg, context);
        if (value === decisive) {
          return decisive;
        }
        if (value === null) {
          result = null;
        }
      }
      return result;
    }
    case "!": {
      const value = conditionTruth(node.arg, context);
      return value === null ? null : !value;
    }
    case "value": {
      const value = conditionValue(node, context);
      return value === null ? null : msbuildBoolean(value);
    }
    case "call": {
      if (node.name !== "exists" || node.args.length !== 1) {
        return null;
      }
      const path = conditionValue(node.args[0], context);
      return path === null ? null : (context.exists?.(path) ?? null);
    }
    default: {
      const left = conditionValue(node.left, context);
      const right = conditionValue(node.right, context);
      if (left === null || right === null) {
        return null;
      }
      const numbers = [msbuildNumber(left), msbuildNumber(right)];
      if (node.op === "==" || node.op === "!=") {
        let equal;
        const booleans = [msbuildBoolean(left), msbuildBoolean(right)];
        if (numbers.every((value) => value?.number !== undefined)) {
          equal = numbers[0].number === numbers[1].number;
        } else if (booleans.every((value) => value !== null)) {
          equal = booleans[0] === booleans[1];
        } else {
          equal = left.toLowerCase() === right.toLowerCase();
        }
        return node.op === "==" ? equal : !equal;
      }
      if (!numbers[0] || !numbers[1]) {
        return null;
      }
      const order = compareMsbuildNumbers(...numbers);
      if (order === null) {
        return null;
      }
      if (node.op.startsWith("<")) {
        return order < 0 || (node.op === "<=" && order === 0);
      }
      return order > 0 || (node.op === ">=" && order === 0);
    }
  }
}

/**
 * Evaluate an MSBuild condition with three values. It is read by a parser of
 * its own and never run as code.
 *
 * @param {string} [condition] Condition text; an absent or empty one holds
 * @param {Object} [context] What the condition can ask for
 * @param {Function} [context.property] Value of a property by name: its text,
 *        empty when unset, or null when unknown
 * @param {Function} [context.exists] Whether a path exists, or null when that
 *        is not to be looked up
 * @param {Function} [context.call] Value of a property function, as
 *        {@link expandMsbuildText} takes it
 * @param {Map} [parsed] Syntax trees of conditions already read
 * @returns {boolean|null} True, false, or null when it cannot be decided
 */
export function evaluateMsbuildCondition(
  condition,
  { property = () => null, exists, call } = {},
  parsed = new Map(),
) {
  if (typeof condition !== "string" || !condition.trim()) {
    return true;
  }
  if (!parsed.has(condition)) {
    parsed.set(condition, parseCondition(condition));
  }
  const tree = parsed.get(condition);
  return tree ? conditionTruth(tree, { property, exists, call }) : null;
}

// Three-valued and of conditions that must all hold
function allOf(...values) {
  if (values.includes(false)) {
    return false;
  }
  return values.includes(null) ? null : true;
}

// Properties the SDK, a package, the command line or the build server
// normally sets. A scan cannot know their value, so one that no scanned file
// sets is unknown rather than empty. Names starting with MSBuild or with an
// underscore are treated the same way.
const PROPERTIES_SET_ELSEWHERE = new Set(
  [
    // Set by the SDK for a project that states nothing
    "AllowUnsafeBlocks",
    "AppendTargetFrameworkToOutputPath",
    "AssemblyName",
    "BaseIntermediateOutputPath",
    "BaseOutputPath",
    "BundledNETCoreAppTargetFrameworkVersion",
    "Configuration",
    "DebugSymbols",
    "DebugType",
    "DefineConstants",
    "Deterministic",
    "DOTNET_HOST_PATH",
    "EnableDefaultCompileItems",
    "EnableDefaultItems",
    "EnableNETAnalyzers",
    "ErrorReport",
    "FileAlignment",
    "GenerateAssemblyInfo",
    "GenerateDocumentationFile",
    "ImportDirectoryBuildProps",
    "ImportDirectoryBuildTargets",
    "ImportDirectoryPackagesProps",
    "IntermediateOutputPath",
    "IsPackable",
    "IsPublishable",
    "Language",
    "LangVersion",
    "NetCoreRoot",
    "NETCoreSdkRuntimeIdentifier",
    "NETCoreSdkVersion",
    "NoWarn",
    "Optimize",
    "OS",
    "OutDir",
    "OutputPath",
    "OutputType",
    "PackageId",
    "PackageVersion",
    "Platform",
    "Prefer32Bit",
    "ProcessorArchitecture",
    "Product",
    "ProjectAssetsFile",
    "ProjectDir",
    "ProjectExt",
    "ProjectFileName",
    "ProjectName",
    "ProjectPath",
    "Authors",
    "Company",
    "RestoreProjectStyle",
    "RoslynTargetsPath",
    "RootNamespace",
    "SdkAnalysisLevel",
    "SignAssembly",
    "SolutionDir",
    "SolutionExt",
    "SolutionFileName",
    "SolutionName",
    "SolutionPath",
    "TargetExt",
    "TargetFileName",
    "TargetFrameworkIdentifier",
    "TargetFrameworkMoniker",
    "TargetFrameworkVersion",
    "TargetName",
    "TargetPath",
    "TargetPlatformIdentifier",
    "TargetPlatformVersion",
    "TreatWarningsAsErrors",
    "UseRidGraph",
    "UsingMicrosoftNETSdk",
    "Version",
    "VersionPrefix",
    "VisualStudioVersion",
    "WarningsAsErrors",
    // Set by packages, the command line, the IDE or the build server
    "AssemblyVersion",
    "BuildingInsideVisualStudio",
    "CI",
    "ContinuousIntegrationBuild",
    "DesignTimeBuild",
    "FileVersion",
    "GITHUB_ACTIONS",
    "HOME",
    "InformationalVersion",
    "IsTestProject",
    "NuGetPackageRoot",
    "PATH",
    "PlatformTarget",
    "PublishAot",
    "PublishSingleFile",
    "PublishTrimmed",
    "RuntimeIdentifier",
    "RuntimeIdentifiers",
    "SelfContained",
    "TF_BUILD",
    "UseAppHost",
    "USERNAME",
    "USERPROFILE",
    "VersionSuffix",
  ].map((name) => name.toLowerCase()),
);

// Properties that are empty when Directory.Build.props is read, unless a
// scanned file or the command line set them. `dotnet restore`, run on its own as
// cdxgen runs it, passes none of them. The restore settings count as empty even
// after an import that cannot be read: the assets file looked for names its
// project, which is checked.
const RESTORE_SETTINGS = new Set(
  [
    "ArtifactsPath",
    "ArtifactsProjectName",
    "BaseIntermediateOutputPath",
    "IncludeProjectNameInArtifactsPaths",
    "MSBuildProjectExtensionsPath",
    "RestoreOutputPath",
    "UseArtifactsIntermediateOutput",
    "UseArtifactsOutput",
  ].map((name) => name.toLowerCase()),
);
const BUILD_SETTINGS = new Set(["configuration", "platform"]);

// What the .NET SDK does to those properties right after Directory.Build.props,
// in the terms of the evaluator (UseArtifactsOutputPath.props and
// Microsoft.NET.DefaultArtifactsPath.props)
const ARTIFACTS_LAYOUT = `<Project>
  <PropertyGroup Condition="'$(ArtifactsPath)' != ''">
    <UseArtifactsOutput Condition="'$(UseArtifactsOutput)' == ''">true</UseArtifactsOutput>
    <IncludeProjectNameInArtifactsPaths Condition="'$(IncludeProjectNameInArtifactsPaths)' == ''">true</IncludeProjectNameInArtifactsPaths>
  </PropertyGroup>
  <PropertyGroup Condition="'$(UseArtifactsOutput)' == 'true' and '$(ArtifactsPath)' == ''">
    <IncludeProjectNameInArtifactsPaths Condition="'$(IncludeProjectNameInArtifactsPaths)' == '' and '$(_DirectoryBuildPropsBasePath)' != ''">true</IncludeProjectNameInArtifactsPaths>
    <ArtifactsPath Condition="'$(_DirectoryBuildPropsBasePath)' != ''">$(_DirectoryBuildPropsBasePath)/artifacts</ArtifactsPath>
    <ArtifactsPath Condition="'$(ArtifactsPath)' == ''">$(MSBuildProjectDirectory)/artifacts</ArtifactsPath>
  </PropertyGroup>
  <PropertyGroup Condition="'$(UseArtifactsOutput)' == 'true' and '$(BaseIntermediateOutputPath)' == '' and '$(UseArtifactsIntermediateOutput)' != 'false'">
    <ArtifactsProjectName Condition="'$(ArtifactsProjectName)' == ''">$(MSBuildProjectName)</ArtifactsProjectName>
    <BaseIntermediateOutputPath Condition="'$(IncludeProjectNameInArtifactsPaths)' == 'true'">$(ArtifactsPath)/obj/$(ArtifactsProjectName)/</BaseIntermediateOutputPath>
    <BaseIntermediateOutputPath Condition="'$(BaseIntermediateOutputPath)' == ''">$(ArtifactsPath)/obj/</BaseIntermediateOutputPath>
  </PropertyGroup>
</Project>`;

// What Microsoft.Common.props makes of them next
const COMMON_OUTPUT_PATHS = `<Project><PropertyGroup>
  <BaseIntermediateOutputPath Condition="'$(BaseIntermediateOutputPath)' == ''">obj/</BaseIntermediateOutputPath>
  <BaseIntermediateOutputPath>$([MSBuild]::EnsureTrailingSlash('$(BaseIntermediateOutputPath)'))</BaseIntermediateOutputPath>
  <MSBuildProjectExtensionsPath Condition="'$(MSBuildProjectExtensionsPath)' == ''">$(BaseIntermediateOutputPath)</MSBuildProjectExtensionsPath>
  <MSBuildProjectExtensionsPath>$([MSBuild]::NormalizeDirectory('$(MSBuildProjectDirectory)', '$(MSBuildProjectExtensionsPath)'))</MSBuildProjectExtensionsPath>
</PropertyGroup></Project>`;

// The defaults the .NET SDK gives after Directory.Packages.props
const BUILD_DEFAULTS = `<Project><PropertyGroup>
  <Configuration Condition="'$(Configuration)' == ''">Debug</Configuration>
  <Platform Condition="'$(Platform)' == ''">AnyCPU</Platform>
</PropertyGroup></Project>`;

// What the Microsoft.Build.CentralPackageVersions SDK reads: a Packages.props
// whose PackageReference items update those of the project
const CENTRAL_VERSIONS_SDK = "microsoft.build.centralpackageversions";
const CENTRAL_VERSIONS_TARGETS = `<Project>
  <PropertyGroup Condition="'$(EnableCentralPackageVersions)' != 'false'">
    <CentralPackagesFile Condition="'$(CentralPackagesFile)' == ''">$([MSBuild]::GetPathOfFileAbove('Packages.props', $(MSBuildProjectDirectory)))</CentralPackagesFile>
    <EnableCentralPackageVersions Condition="'$(EnableCentralPackageVersions)' == '' and Exists('$(MSBuildProjectDirectory)/packages.config')">false</EnableCentralPackageVersions>
  </PropertyGroup>
  <Import Project="$(CentralPackagesFile)" Condition="'$(EnableCentralPackageVersions)' != 'false'" />
</Project>`;

// The part of the Microsoft.DotNet.Arcade.Sdk that reads files of the project:
// the versions the .NET repositories keep in eng/Versions.props. What else that
// SDK sets stays unknown.
const ARCADE_SDK = "microsoft.dotnet.arcade.sdk";
const ARCADE_PROPS = `<Project>
  <PropertyGroup>
    <RepoRoot Condition="'$(RepoRoot)' == ''">$([MSBuild]::NormalizeDirectory('$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildProjectDirectory), 'global.json'))'))</RepoRoot>
    <RepositoryEngineeringDir>$([MSBuild]::NormalizeDirectory('$(RepoRoot)', 'eng'))</RepositoryEngineeringDir>
    <VersionsPropsPath>$(RepositoryEngineeringDir)Versions.props</VersionsPropsPath>
  </PropertyGroup>
  <Import Project="$(VersionsPropsPath)" Condition="Exists('$(VersionsPropsPath)')" />
</Project>`;

// The project texts above, parsed once
const sdkSnippets = new Map();

function sdkSnippet(text, run) {
  if (!sdkSnippets.has(text)) {
    sdkSnippets.set(text, orderedProject(text, run.projFile));
  }
  return sdkSnippets.get(text);
}

// SDKs that set nothing beyond the properties above
const PLAIN_SDKS = new Set(
  [
    "Microsoft.NET.Sdk",
    "Microsoft.NET.Sdk.BlazorWebAssembly",
    "Microsoft.NET.Sdk.Razor",
    "Microsoft.NET.Sdk.Web",
    "Microsoft.NET.Sdk.WindowsDesktop",
    "Microsoft.NET.Sdk.Worker",
    "Microsoft.Build.CentralPackageVersions",
  ].map((name) => name.toLowerCase()),
);

// Imports of MSBuild itself, which leave a custom property as it is
const SYSTEM_IMPORT_ROOTS = [
  "$(msbuildbinpath)",
  "$(msbuildextensionspath",
  "$(msbuildtoolspath)",
  "$(vstoolspath)",
];

const sdkNames = (sdks) =>
  (sdks || "").split(";").map((sdk) => sdk.split("/")[0].trim().toLowerCase());

const hasPlainSdks = (sdks) =>
  sdkNames(sdks).every((sdk) => !sdk || PLAIN_SDKS.has(sdk));

const hasCentralVersionsSdk = (sdks) =>
  sdkNames(sdks).includes(CENTRAL_VERSIONS_SDK);

const childElements = (element) =>
  (element?.elements || []).filter((child) => child.type === "element");

const elementText = (element) =>
  (element.elements || [])
    .map((node) => node.text ?? node.cdata ?? "")
    .join("");

/**
 * The Project element of an MSBuild file, with its elements in document
 * order, which is the order MSBuild evaluates them in.
 *
 * @param {string} data Text of the file
 * @param {string} file Path of the file
 * @returns {Object|undefined} The element, or undefined when it cannot be parsed
 */
function orderedProject(data, file) {
  try {
    return childElements(xml2js(data.replace(/^\uFEFF/, ""))).find(
      (element) => element.name === "Project",
    );
  } catch (_e) {
    reportMessage(
      "CDX1112",
      { file: file },
      { ecosystem: "csharp", subject: file },
    );
    return undefined;
  }
}

function orderedFile(file, state) {
  if (!state.ordered.has(file)) {
    let project;
    try {
      project = orderedProject(readFileSync(file, "utf-8"), file);
    } catch (_e) {
      reportMessage(
        "CDX1112",
        { file: file },
        { ecosystem: "csharp", subject: file },
      );
    }
    state.ordered.set(file, project);
  }
  return state.ordered.get(file);
}

/**
 * Whether a path a condition asks about exists. Only the scanned tree and the
 * directory of the file that asks are looked into, so that what else the host
 * holds does not show in the BOM.
 *
 * @param {string} path Path as the condition states it
 * @param {string} holder File that holds the condition
 * @param {Object} run Evaluation
 * @param {Object} [asked] What an import adds
 * @param {string} [asked.base] Directory a relative path starts from
 * @param {string} [asked.present] A file already known to exist
 * @returns {boolean|null} Null when the path is not to be looked up
 */
function conditionPathExists(path, holder, run, { base, present } = {}) {
  if (!path) {
    return false;
  }
  if (path.includes("*") || path.includes("?")) {
    return null;
  }
  // MSBuild resolves a relative path against the project directory, and in the
  // condition of an import against that of the importing file
  const target = resolve(base || run.projectDir, path.replaceAll("\\", "/"));
  if (target === present) {
    return true;
  }
  const root = [run.scanDir, dirname(holder)].find((dir) =>
    isPathInsideProject(target, dir),
  );
  if (!root || (root !== run.scanDir && !isAllowedPath(target))) {
    return null;
  }
  if (isExistingPathInsideProject(target, root)) {
    return root === run.scanDir || isAllowedRealPath(target) ? true : null;
  }
  return isLinkedOutsideProject(target, root) ? null : false;
}

const withTrailingSlash = (path) =>
  !path || path.endsWith("/") || path.endsWith(sep) ? path : `${path}${sep}`;

/**
 * A path from a scanned file as this machine spells it. A path that only
 * another operating system can resolve, or that names a network share, is
 * refused: here it would mean something else, and asking for a share contacts
 * its server.
 *
 * @param {string} text Path, with either kind of slash
 * @param {Object} run Evaluation
 * @returns {string|null} The path, or null when it is refused
 */
function localPath(text, run) {
  const path = isWin ? text : text.replaceAll("\\", "/");
  if (/^[A-Za-z]:/.test(path) && !(isWin && isAbsolute(path))) {
    return null;
  }
  if (/^[\\/]{2}/.test(path)) {
    // Only the share the project itself is on
    const root = parse(path).root.toLowerCase();
    return isWin && root === parse(run.projectDir).root.toLowerCase()
      ? path
      : null;
  }
  return path;
}

// The path as .NET's GetFullPath gives it, keeping a trailing slash
function fullPath(text, run, base = run.projectDir) {
  const path = text && localPath(text, run);
  if (!path) {
    return null;
  }
  const full = resolve(base, path);
  return path.endsWith("/") || path.endsWith(sep)
    ? withTrailingSlash(full)
    : full;
}

// As .NET's Path.Combine: a rooted part discards those before it
function combinePaths(parts, run) {
  let combined = "";
  for (const part of parts) {
    const path = localPath(part, run);
    if (path === null) {
      return null;
    }
    combined =
      !path || isAbsolute(path) || path.startsWith("/")
        ? path || combined
        : `${withTrailingSlash(combined)}${path}`;
  }
  return combined;
}

// As [MSBuild]::MakeRelative: a path that shares nothing with the base stays
function makeRelativePath(base, text, run) {
  const from = fullPath(base, run);
  const to = fullPath(text, run);
  if (!from || !to) {
    return null;
  }
  const names = (path) => path.split(sep).filter(Boolean);
  if (names(from)[0]?.toLowerCase() !== names(to)[0]?.toLowerCase()) {
    return localPath(text, run);
  }
  const path = relative(from, to);
  return path && to.endsWith(sep) ? withTrailingSlash(path) : path || ".";
}

/**
 * The directory of the nearest file of a name at or above another, for
 * GetPathOfFileAbove and GetDirectoryNameOfFileAbove. Only the scanned tree and
 * the directories above the project or the importing file are searched, within
 * the allowed paths, and a file that is not found is unknown rather than
 * absent, so that a scan does not tell what else the host holds.
 */
function directoryOfFileAbove(startDir, fileName, file, run) {
  const start = fullPath(startDir, run);
  if (
    !start ||
    !fileName ||
    fileName === "." ||
    fileName === ".." ||
    ["/", "\\", ":"].some((char) => fileName.includes(char))
  ) {
    return null;
  }
  const dir = resolve(start);
  const searched =
    isPathInsideProject(dir, run.scanDir) ||
    [run.projectDir, dirname(file)].some((below) =>
      isPathInsideProject(below, dir),
    );
  const found =
    searched && findPropsAbove(dir, fileName, run.state, run.scanDir);
  return found ? dirname(found) : null;
}

/**
 * The family and version of a target framework such as `net8.0-windows`,
 * `net472` or `netstandard2.0`.
 *
 * @param {string} text Target framework
 * @returns {{identifier: string, version: number[], platform: string}|undefined}
 *          The parts, or undefined for a name of another kind
 */
function targetFrameworkParts(text) {
  const [name, ...platform] = text.trim().toLowerCase().split("-");
  const [, family, digits] =
    /^(netcoreapp|netstandard|net)([0-9.]{1,20})$/.exec(name) || [];
  if (!digits) {
    return undefined;
  }
  const dotted = digits.includes(".");
  const version = (dotted ? digits.split(".") : [...digits]).map(Number);
  let identifier = ".NETFramework";
  if (family === "netstandard") {
    identifier = ".NETStandard";
  } else if (family === "netcoreapp" || (dotted && version[0] >= 5)) {
    identifier = ".NETCoreApp";
  }
  return { identifier, version, platform: platform.join("-") };
}

function atLeastVersion(version, wanted) {
  for (let index = 0; index < wanted.length; index++) {
    const difference = (version[index] || 0) - wanted[index];
    if (difference) {
      return difference > 0;
    }
  }
  return true;
}

// The first release of each family that supports .NET Standard 2.0 and 2.1
const NETSTANDARD_SUPPORT = {
  ".NETCoreApp": { "2.0": [2, 0], 2.1: [3, 0] },
  ".NETFramework": { "2.0": [4, 6, 1] },
};

/**
 * Whether a project for one target framework can use what is made for another,
 * as [MSBuild]::IsTargetFrameworkCompatible tells.
 *
 * @returns {boolean|null} Null when the rules above do not cover the pair
 */
function isFrameworkCompatible(target, candidate) {
  const from = targetFrameworkParts(target);
  const to = targetFrameworkParts(candidate);
  if (!from || !to) {
    return null;
  }
  if (from.identifier === to.identifier) {
    if (!atLeastVersion(from.version, to.version)) {
      return false;
    }
    if (!to.platform || from.platform === to.platform) {
      return true;
    }
    return from.platform ? null : false;
  }
  if (to.identifier !== ".NETStandard") {
    // A library for .NET Framework or .NET is not made for the other two
    return false;
  }
  const wanted = to.version.join(".");
  const since = NETSTANDARD_SUPPORT[from.identifier];
  if (!since || !["2.0", "2.1"].includes(wanted)) {
    return null;
  }
  return Object.hasOwn(since, wanted)
    ? atLeastVersion(from.version, since[wanted])
    : false;
}

/**
 * The value of one of the property functions build files use to put paths
 * together or to tell target frameworks apart. Nothing is run: each is written out here, and any other is unknown.
 *
 * @param {string} name Function name in lowercase, with its class
 * @param {string[]} args Expanded arguments
 * @param {string} file File that holds the call
 * @param {Object} run Evaluation
 * @returns {string|null} The value, or null when unknown
 */
function pathFunction(name, args, file, run) {
  switch (name) {
    case "[msbuild]::makerelative":
      return args.length === 2 ? makeRelativePath(args[0], args[1], run) : null;
    case "[msbuild]::ensuretrailingslash":
      return args.length === 1 ? withTrailingSlash(args[0]) : null;
    case "[msbuild]::normalizepath":
      return fullPath(combinePaths(args, run), run);
    case "[msbuild]::normalizedirectory": {
      const path = fullPath(combinePaths(args, run), run);
      return path && withTrailingSlash(path);
    }
    case "[system.io.path]::combine":
      return combinePaths(args, run);
    case "[system.io.path]::getfullpath": {
      const base = args.length === 2 ? fullPath(args[1], run) : undefined;
      return args.length > 2 || base === null
        ? null
        : fullPath(args[0], run, base);
    }
    case "[msbuild]::getdirectorynameoffileabove":
      return args.length === 2
        ? directoryOfFileAbove(args[0], args[1], file, run)
        : null;
    case "[msbuild]::getpathoffileabove": {
      const dir =
        args.length <= 2
          ? directoryOfFileAbove(args[1] || dirname(file), args[0], file, run)
          : null;
      return dir && join(dir, args[0]);
    }
    case "[msbuild]::istargetframeworkcompatible": {
      const compatible =
        args.length === 2 ? isFrameworkCompatible(args[0], args[1]) : null;
      return compatible === null ? null : compatible ? "True" : "False";
    }
    case "[msbuild]::gettargetframeworkidentifier":
      return (
        (args.length === 1 && targetFrameworkParts(args[0])?.identifier) || null
      );
    default:
      return null;
  }
}

// The properties MSBuild defines from the names of files
function reservedProperty(name, file, run) {
  const projectExtension = extname(run.projFile);
  const fileExtension = extname(file);
  switch (name) {
    case "msbuildprojectname":
      return basename(run.projFile, projectExtension);
    case "msbuildprojectextension":
      return projectExtension;
    case "msbuildprojectfile":
      return basename(run.projFile);
    case "msbuildprojectfullpath":
      return run.projFile;
    case "msbuildprojectdirectory":
      return run.projectDir;
    case "msbuildthisfile":
      return basename(file);
    case "msbuildthisfilename":
      return basename(file, fileExtension);
    case "msbuildthisfileextension":
      return fileExtension;
    case "msbuildthisfiledirectory":
      return withTrailingSlash(dirname(file));
    default:
      return undefined;
  }
}

/**
 * The value of a property at this point of an evaluation, as a condition or a
 * reference in `file` sees it.
 *
 * @returns {string|null} The value, empty when unset, or null when unknown
 */
function propertyValue(name, file, run) {
  const key = name.toLowerCase();
  if (run.globals.has(key)) {
    return run.globals.get(key);
  }
  const reserved = reservedProperty(key, file, run);
  if (reserved !== undefined) {
    return reserved;
  }
  if (run.properties.has(key)) {
    return run.properties.get(key);
  }
  // The SDK derives it after every props file, so only items can see it
  if (run.readingItems && key === "targetframeworkidentifier") {
    const framework = propertyValue("TargetFramework", file, run);
    return targetFrameworkParts(framework || "")?.identifier ?? null;
  }
  if (
    run.restore &&
    (RESTORE_SETTINGS.has(key) || (BUILD_SETTINGS.has(key) && !run.unfollowed))
  ) {
    return "";
  }
  return run.unfollowed ||
    PROPERTIES_SET_ELSEWHERE.has(key) ||
    key.startsWith("msbuild") ||
    key.startsWith("_")
    ? null
    : "";
}

const functionsIn = (file, run) => (name, args) =>
  pathFunction(name, args, file, run);

const expandIn = (text, file, run) =>
  expandMsbuildText(
    text,
    (name) => propertyValue(name, file, run),
    functionsIn(file, run),
  );

function conditionIn(element, file, run, asked = undefined) {
  return evaluateMsbuildCondition(
    element.attributes?.Condition,
    {
      property: (name) => propertyValue(name, file, run),
      exists: (path) => conditionPathExists(path, file, run, asked),
      call: functionsIn(file, run),
    },
    run.state.conditions,
  );
}

/**
 * Keep what a property can hold for a reader that takes a single candidate
 * where the value itself is not decided: the last certain definition and every
 * uncertain one after it.
 */
function noteCandidate(key, text, holds, run) {
  if (holds || !run.candidates.has(key)) {
    run.candidates.set(key, new Set());
  }
  if (text) {
    run.candidates.get(key).add(text);
  }
  run.assigned.add(key);
}

// Set a property, within the text one evaluation may hold
function setProperty(key, value, run) {
  run.propertyText += value?.length || 0;
  run.properties.set(
    key,
    run.propertyText > MAX_PROPERTY_TEXT && value ? null : value,
  );
}

/**
 * The first pass over a file, as MSBuild makes it: properties are set in
 * document order, Choose branches and imports are decided, and the item
 * groups are kept for the second pass.
 */
function evaluateProperties(elements, file, source, guard, run) {
  let centralSdk = false;
  for (const element of elements) {
    if (element.name === "Choose") {
      let remaining = guard;
      for (const branch of childElements(element)) {
        const condition =
          branch.name === "When" ? conditionIn(branch, file, run) : true;
        const taken = allOf(remaining, condition);
        // The project file's references are reported from every branch
        if (taken !== false || source === "project") {
          evaluateProperties(
            // MSBuild accepts no import in a branch
            childElements(branch).filter(
              ({ name }) => name !== "Import" && name !== "ImportGroup",
            ),
            file,
            source,
            taken,
            run,
          );
        }
        remaining = allOf(remaining, condition === null ? null : !condition);
      }
    } else if (element.name === "ItemGroup") {
      run.itemGroups.push({ element, file, source, guard });
    } else if (element.name === "PropertyGroup") {
      const group = allOf(guard, conditionIn(element, file, run));
      for (const property of childElements(element)) {
        const holds = allOf(group, conditionIn(property, file, run));
        const key = property.name.toLowerCase();
        if (holds === false || run.globals.has(key)) {
          continue;
        }
        const value = childElements(property).length
          ? null
          : expandIn(elementText(property), file, run);
        if (!run.restore) {
          const text = (value ?? elementText(property)).trim();
          noteCandidate(
            key,
            text.length > MAX_PROPERTY_VALUE_LENGTH ? "" : text,
            holds,
            run,
          );
        }
        if (holds) {
          setProperty(key, value, run);
        } else if (propertyValue(key, file, run) !== value) {
          setProperty(key, null, run);
        }
      }
    } else if (element.name === "ImportGroup") {
      const group = allOf(guard, conditionIn(element, file, run));
      if (group !== false || source === "project") {
        evaluateProperties(childElements(element), file, source, group, run);
      }
    } else if (element.name === "Import") {
      evaluateImport(element, file, source, guard, run);
    } else if (element.name === "Sdk") {
      run.unfollowed ||= !hasPlainSdks(element.attributes?.Name);
      centralSdk ||= hasCentralVersionsSdk(element.attributes?.Name);
    }
  }
  // An Sdk element also imports the SDK's targets at the end of the file
  if (centralSdk) {
    evaluateCentralVersionsSdk(guard, run);
  }
}

// The deepest directory that holds both paths
function commonDirectory(first, second) {
  let dir = first;
  while (!isPathInsideProject(second, dir) && dirname(dir) !== dir) {
    dir = dirname(dir);
  }
  return dir;
}

/**
 * Whether a directory holds the files of a person rather than one project: a
 * home directory or one above it. Such a directory can be a git repository too,
 * for the settings files in it.
 */
function holdsHomeDirectory(dir) {
  const spellings = (path) => {
    try {
      return [path, realpathSync(path)];
    } catch (_e) {
      return [path];
    }
  };
  let home;
  try {
    home = homedir();
  } catch (_e) {
    // The user running the scan has none
  }
  return spellings(dir).some((path) => {
    const parent = dirname(path);
    return (
      // The home directory of another user
      (dirname(parent) === dirname(dirname(parent)) &&
        ["home", "users"].includes(basename(parent).toLowerCase())) ||
      (home && spellings(home).some((own) => isPathInsideProject(own, path)))
    );
  });
}

// The root of the repository the scanned directory is part of, when the allowed
// paths let it be looked for. A home directory is not taken for one.
function repositoryRoot(run) {
  const { repositories } = run.state;
  if (!repositories.has(run.scanDir)) {
    let found;
    let dir = run.scanDir;
    while (
      dirname(dir) !== dir &&
      (dir === run.scanDir || isAllowedPath(dir))
    ) {
      if (safeExistsSync(join(dir, ".git"))) {
        found = holdsHomeDirectory(dir) ? undefined : dir;
        break;
      }
      dir = dirname(dir);
    }
    repositories.set(run.scanDir, found);
  }
  return repositories.get(run.scanDir);
}

/**
 * The directory an imported file has to stay in, links included, when it sits
 * outside the scanned tree. What a props file holds ends up in the BOM, so a
 * scanned file cannot name any file of the host: it has to be in the repository
 * the scanned directory is part of, beside or below the importing file, or a
 * file above it of the same name, which MSBuild looks for by itself. Only a
 * path comes from the files read for the restore directory, so there the
 * allowed paths of {@link fileAbove} are enough.
 *
 * @returns {string|undefined} The directory, or undefined to refuse the file
 */
function importRoot(target, file, run) {
  const dir = dirname(file);
  const shared = commonDirectory(dir, dirname(target));
  if (isPathInsideProject(target, run.scanDir)) {
    return run.scanDir;
  }
  // Two paths that share only the root of the file system are unrelated
  if (dirname(shared) === shared) {
    return undefined;
  }
  if (run.restore) {
    return shared;
  }
  const repository = repositoryRoot(run);
  if (repository && isPathInsideProject(target, repository)) {
    return repository;
  }
  return shared === dir ||
    (shared === dirname(target) &&
      basename(target).toLowerCase() === basename(file).toLowerCase())
    ? shared
    : undefined;
}

function isReadableImport(target, file, run) {
  const root = importRoot(target, file, run);
  return Boolean(root) && fileAbove(target, run.scanDir, root).found;
}

const directoryEntries = (dir) => {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch (_e) {
    return [];
  }
};

// The names in a directory that differ from the given one at most in case
function namesAlike(dir, name, run) {
  const { namesInDirectory } = run.state;
  if (!namesInDirectory.has(dir)) {
    const names = new Map();
    for (const entry of directoryEntries(dir)) {
      const key = entry.name.toLowerCase();
      if (!names.has(key)) {
        names.set(key, []);
      }
      names.get(key).push(entry.name);
    }
    namesInDirectory.set(dir, names);
  }
  return namesInDirectory.get(dir).get(name.toLowerCase()) || [];
}

/**
 * The file of the scanned tree that a path names on a file system that ignores
 * case, as those the projects are written on mostly do. Two files that differ
 * only in case leave it open.
 *
 * @returns {string|undefined} The file, or undefined
 */
function fileInOtherCase(target, run) {
  const { otherCases } = run.state;
  if (!otherCases.has(target) && otherCases.size < MAX_OTHER_CASES) {
    let path = run.scanDir;
    for (const name of relative(run.scanDir, target).split(sep)) {
      const names = namesAlike(path, name, run);
      const alike = names.includes(name) ? [name] : names;
      path = alike.length === 1 ? join(path, alike[0]) : undefined;
      if (!path) {
        break;
      }
    }
    otherCases.set(target, path);
  }
  return otherCases.get(target);
}

/**
 * The files a path with wildcards names, in the order MSBuild imports them:
 * by path, without regard to case. Directories that are links are not entered.
 *
 * @returns {string[]|undefined} The files, or undefined when the directory may
 *          not be read or holds too much. A part of the files is never given, as
 *          the last one to set a property wins.
 */
function wildcardFiles(target, file, run) {
  const { wildcards } = run.state;
  // Only outside the scanned tree does the importing file decide what is read
  const key = JSON.stringify([
    run.scanDir,
    target,
    ...(isPathInsideProject(target, run.scanDir)
      ? []
      : [file, Boolean(run.restore)]),
  ]);
  if (!wildcards.has(key)) {
    wildcards.set(key, findWildcardFiles(target, file, run));
  }
  return wildcards.get(key);
}

function findWildcardFiles(target, file, run) {
  const segments = target.split(sep);
  const first = segments.findIndex((segment) => /[*?]/.test(segment));
  const patterns = segments.slice(first).map((name) => name.toLowerCase());
  const start = segments.slice(0, first).join(sep) || sep;
  if (!importRoot(join(start, "x"), file, run)) {
    return undefined;
  }
  const files = new Set();
  const pending = [[start, 0]];
  const seen = new Set();
  while (pending.length) {
    const [dir, index] = pending.pop();
    const key = `${index} ${dir}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    if (
      seen.size > MAX_WILDCARD_DIRECTORIES ||
      run.state.wildcardEntries > MAX_WILDCARD_ENTRIES
    ) {
      return undefined;
    }
    const entries = directoryEntries(dir);
    run.state.wildcardEntries += entries.length + 1;
    if (run.state.wildcardEntries > MAX_WILDCARD_ENTRIES) {
      return undefined;
    }
    const pattern = patterns[index];
    const last = index === patterns.length - 1;
    if (pattern === "**" && !last) {
      pending.push([dir, index + 1]);
    }
    for (const entry of entries) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (pattern === "**") {
          pending.push([path, index]);
        } else if (
          !last &&
          matchesWildcard(pattern, entry.name.toLowerCase())
        ) {
          pending.push([path, index + 1]);
        }
      } else if (
        last &&
        matchesWildcard(pattern, entry.name.toLowerCase()) &&
        isReadableImport(path, file, run)
      ) {
        files.add(path);
        if (files.size > MAX_IMPORTED_FILES) {
          return undefined;
        }
      }
    }
  }
  const order = (path) => path.toLowerCase();
  return [...files].sort((a, b) =>
    order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0,
  );
}

/**
 * The files an import names, when they exist and may be read: in the scanned
 * tree, or outside it under the rules of {@link importRoot}.
 *
 * @param {string} imported Project attribute of the Import element
 * @param {string} file Importing file
 * @param {Object} run Evaluation
 * @returns {{files: string[], complete: boolean, stated: (string|undefined)}}
 *          `complete` is false when a file the import names is not among them,
 *          and `stated` is the path as written when it names one that is
 */
function importedFiles(imported, file, run) {
  const files = [];
  const expanded = expandIn(imported, file, run);
  let complete = Boolean(expanded?.trim());
  let stated;
  for (const text of (expanded || "").split(";")) {
    if (!text.trim()) {
      continue;
    }
    if (files.length > MAX_IMPORTED_FILES) {
      complete = false;
      break;
    }
    const path = localPath(text.trim(), run);
    const target = path && resolve(dirname(file), path);
    if (target && /[*?]/.test(target)) {
      const found = wildcardFiles(target, file, run);
      for (const match of found || []) {
        files.push(match);
      }
      complete &&= Boolean(found);
      continue;
    }
    let found = target && isReadableImport(target, file, run) && target;
    if (target && !found && isPathInsideProject(target, run.scanDir)) {
      const other = fileInOtherCase(target, run);
      found = other && isReadableImport(other, file, run) && other;
    }
    if (found) {
      files.push(found);
      stated = target;
    } else {
      complete = false;
    }
  }
  return { files, complete, stated };
}

// Remember an import whose content is unknown. Those of MSBuild itself set no
// property of a project's own.
function noteUnfollowed(imported, file, run) {
  const lower = imported.trim().toLowerCase();
  if (!SYSTEM_IMPORT_ROOTS.some((root) => lower.startsWith(root))) {
    run.unfollowed = true;
    if (run.missedImports.length < MAX_IMPORTED_FILES) {
      run.missedImports.push({ file, imported });
    }
  }
}

function evaluateCentralVersionsSdk(guard, run) {
  if (!run.restore && !run.centralSdkRead) {
    run.centralSdkRead = true;
    evaluateFile(
      run.projFile,
      "central",
      sdkSnippet(CENTRAL_VERSIONS_TARGETS, run),
      run,
      guard,
    );
  }
}

/**
 * Follow an import to the files it names, wherever the scan may read them.
 * MSBuild imports a file once, however often it is named, so imports in a
 * circle end.
 */
function evaluateImport(element, file, source, guard, run) {
  const { Project: imported, Sdk: sdk } = element.attributes || {};
  if (sdk) {
    const holds = allOf(guard, conditionIn(element, file, run));
    if (holds === false) {
      return;
    }
    const part = imported?.toLowerCase();
    if (
      part === "sdk.props" &&
      !run.restore &&
      sdkNames(sdk).includes(ARCADE_SDK)
    ) {
      const project = sdkSnippet(ARCADE_PROPS, run);
      evaluateFile(run.projFile, "props", project, run, holds);
    }
    run.unfollowed ||= !hasPlainSdks(sdk);
    if (part === "sdk.props") {
      run.restore?.readProps(true);
    } else if (part === "sdk.targets" && hasCentralVersionsSdk(sdk)) {
      evaluateCentralVersionsSdk(holds, run);
    }
    return;
  }
  if (guard === false || typeof imported !== "string") {
    return;
  }
  if (run.restore && /[\\/]microsoft\.common\.props$/i.test(imported.trim())) {
    run.restore.readProps(false);
  }
  const { files, complete, stated } = importedFiles(imported, file, run);
  const condition = conditionIn(element, file, run, {
    base: dirname(file),
    present: files.length === 1 ? stated : undefined,
  });
  if (condition === false) {
    return;
  }
  if (!complete) {
    noteUnfollowed(imported, file, run);
  }
  for (const target of files) {
    if (run.imported.has(target)) {
      continue;
    }
    const project = orderedFile(target, run.state);
    if (!project || run.imported.size >= MAX_IMPORTED_FILES) {
      noteUnfollowed(imported, file, run);
      continue;
    }
    run.imported.add(target);
    // An undecided condition on the import of the file of the same name above
    // guards against a missing file, and this one is there
    const guards =
      !run.restore &&
      basename(target).toLowerCase() === basename(file).toLowerCase();
    evaluateProperties(
      childElements(project),
      target,
      // The items of a file the project imports are not the project's own
      source === "project" && !run.restore ? "import" : source,
      guards ? guard : allOf(guard, condition),
      run,
    );
  }
}

/**
 * The metadata of an item element: as an attribute, then as child elements,
 * each under its own condition.
 *
 * @returns {{stated: boolean, value: (string|undefined)}} `value` is the text
 *          as written, undefined when a condition leaves it undecided
 */
function orderedMetadata(element, name, file, run) {
  const wanted = name.toLowerCase();
  let stated = false;
  let value;
  for (const [key, text] of Object.entries(element.attributes || {})) {
    if (text && key.toLowerCase() === wanted) {
      stated = true;
      value = text;
    }
  }
  for (const child of childElements(element)) {
    if (child.name.toLowerCase() !== wanted) {
      continue;
    }
    const holds = conditionIn(child, file, run);
    if (holds !== false) {
      stated = true;
      value = holds ? elementText(child).trim() || undefined : undefined;
    }
  }
  return { stated, value };
}

// A version as written, with its properties put in when they are all known
function expandedVersion(text, file, run) {
  if (!text?.includes("$(")) {
    return text;
  }
  const value = expandMsbuildText(text, (name) =>
    propertyValue(name, file, run),
  )?.trim();
  return value || text;
}

// `*` and `?` wildcards of an item spec, matched without backtracking blow-up
function matchesWildcard(pattern, text) {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (pattern[p] === "?" || pattern[p] === text[t]) {
      p++;
      t++;
    } else if (pattern[p] === "*") {
      star = p++;
      mark = t;
    } else if (star >= 0) {
      p = star + 1;
      t = ++mark;
    } else {
      return false;
    }
  }
  while (pattern[p] === "*") {
    p++;
  }
  return p === pattern.length;
}

/**
 * The package ids an Include, Update, Remove or Exclude attribute names, in
 * lowercase beside their spelling. Parts that cannot be told are left out.
 */
function itemSpecs(text, file, run) {
  if (typeof text !== "string" || !text) {
    return [];
  }
  if (text.trim().toLowerCase() === "@(packagereference)") {
    return [{ id: "*", name: "*" }];
  }
  const expanded = expandMsbuildText(text, (name) =>
    propertyValue(name, file, run),
  );
  return (expanded || "")
    .split(";")
    .map((name) => name.trim())
    .filter((name) => name && name.length <= MAX_ITEM_ID_LENGTH)
    .map((name) => ({ name, id: name.toLowerCase() }));
}

function matchingIds(spec, items, run) {
  if (!spec.id.includes("*") && !spec.id.includes("?")) {
    return items.has(spec.id) ? [spec.id] : [];
  }
  if (run.wildcards++ >= MAX_WILDCARD_ITEM_SPECS) {
    return [];
  }
  return [...items.keys()].filter((id) => matchesWildcard(spec.id, id));
}

// The key that ties a reference of the project file to what evaluation says
// about it: its id and the versions as written
function ownReferenceKey(include, version, versionOverride) {
  return JSON.stringify([
    include.toLowerCase(),
    (version || "").trim(),
    (versionOverride || "").trim(),
  ]);
}

/**
 * The second pass: apply one item element to the references collected so far.
 * A reference the project file declares is kept whatever its condition, and
 * only Directory.Build.targets changes it here. An inherited one is kept when
 * its presence is certain.
 */
function applyItem(element, group, holds, items, run) {
  const { file, source } = group;
  const { Include, Update, Remove, Exclude } = element.attributes || {};
  const metadata = (name) => orderedMetadata(element, name, file, run);
  const add = (id, entry) => {
    if (!items.has(id)) {
      items.set(id, []);
    }
    if (items.get(id).length < MAX_ITEMS_PER_ID) {
      items.get(id).push(entry);
    }
  };
  if (Include) {
    const version = metadata("Version").value;
    const versionOverride = metadata("VersionOverride").value;
    if (source === "project") {
      if (!Include.includes(".csproj")) {
        const written = {
          version: itemAttributeOrText(element, "Version"),
          versionOverride: itemAttributeOrText(element, "VersionOverride"),
        };
        const own = ownReferenceKey(
          Include,
          written.version,
          written.versionOverride,
        );
        run.declared.add(own);
        if (holds !== false) {
          run.applying.add(own);
        }
        add(Include.toLowerCase(), {
          own,
          applies: holds !== false,
          changed: new Set(),
          written,
          // A condition on the metadata decides which value is written
          version: expandedVersion(version, file, run) ?? written.version,
          versionOverride:
            expandedVersion(versionOverride, file, run) ??
            written.versionOverride,
        });
      }
      return;
    }
    if (holds !== true) {
      return;
    }
    const excluded = itemSpecs(Exclude, file, run).slice(0, MAX_EXCLUDED_SPECS);
    for (const { name, id } of itemSpecs(Include, file, run)) {
      if (
        id.includes("*") ||
        excluded.some((spec) => matchesWildcard(spec.id, id))
      ) {
        continue;
      }
      add(id, {
        include: name,
        version: expandedVersion(version, file, run),
        versionOverride: expandedVersion(versionOverride, file, run),
        srcFile: file,
      });
    }
    return;
  }
  if (holds === false) {
    return;
  }
  // The project file's own changes to its own references are applied by
  // parseCsProjData, which reads them whatever their condition
  const applies = (entry) =>
    !entry.own || (source !== "project" && holds === true);
  for (const spec of itemSpecs(Remove, file, run)) {
    for (const id of matchingIds(spec, items, run)) {
      const kept = items.get(id).filter((entry) => !applies(entry));
      if (kept.length) {
        items.set(id, kept);
      } else {
        items.delete(id);
      }
    }
  }
  const updates = itemSpecs(Update, file, run);
  if (!updates.length) {
    return;
  }
  // What the element states, undefined for a version a condition leaves open
  const changes = [
    ["Version", "version"],
    ["VersionOverride", "versionOverride"],
  ]
    .map(([name, field]) => ({ field, ...metadata(name) }))
    .filter(({ stated }) => stated)
    .map(({ field, value }) => ({
      field,
      version: holds === true ? expandedVersion(value, file, run) : undefined,
    }));
  for (const spec of updates) {
    for (const id of matchingIds(spec, items, run)) {
      for (const entry of items.get(id).filter(applies)) {
        for (const { field, version } of changes) {
          entry[field] = version;
          entry.changed?.add(field);
        }
      }
    }
  }
}

/**
 * Apply one PackageVersion item to the central versions collected so far. Each
 * id holds its Include items in order, with the versions the item can have and
 * whether it is certain to be there.
 */
function applyCentralVersion(element, group, holds, central, run) {
  if (holds === false) {
    return;
  }
  const { file } = group;
  const { Include, Update, Remove, Exclude } = element.attributes || {};
  if (Remove) {
    for (const spec of itemSpecs(Remove, file, run)) {
      for (const id of matchingIds(spec, central, run)) {
        if (holds) {
          central.delete(id);
        } else {
          for (const entry of central.get(id)) {
            entry.certain = false;
          }
        }
      }
    }
    return;
  }
  const { stated, value } = orderedMetadata(element, "Version", file, run);
  const version = boundedNugetVersion(expandedVersion(value, file, run), file);
  if (Include) {
    const excluded = itemSpecs(Exclude, file, run).slice(0, MAX_EXCLUDED_SPECS);
    for (const { id } of itemSpecs(Include, file, run)) {
      if (excluded.some((spec) => matchesWildcard(spec.id, id))) {
        continue;
      }
      if (!central.has(id)) {
        central.set(id, []);
      }
      if (central.get(id).length < MAX_ITEMS_PER_ID) {
        central
          .get(id)
          .push({ certain: holds === true, versions: new Set([version]) });
      }
    }
    return;
  }
  if (!stated) {
    return;
  }
  for (const spec of itemSpecs(Update, file, run)) {
    const ids = matchingIds(spec, central, run);
    for (const id of ids) {
      for (const entry of central.get(id)) {
        entry.versions = new Set([...(holds ? [] : entry.versions), version]);
      }
    }
    // The item can be declared by a file that could not be read. When all of
    // them were, MSBuild has nothing to update.
    if (!ids.length && run.unfollowed && !spec.id.includes("*")) {
      run.updatedElsewhere.set(spec.id, version);
    }
  }
}

/**
 * The central version of each id: NuGet takes the first of several items with
 * one id (NU1506). An id whose items can give it different versions is kept
 * without one, as picking one of them would be a guess.
 *
 * @returns {Map<string, string|undefined>} Versions by lowercased id
 */
function decidedCentralVersions(central, run) {
  const decided = new Map(run.updatedElsewhere);
  for (const [id, entries] of central) {
    const versions = new Set();
    for (const entry of entries) {
      for (const version of entry.versions) {
        versions.add(version);
      }
      if (entry.certain) {
        break;
      }
    }
    decided.set(id, versions.size === 1 ? [...versions][0] : undefined);
  }
  return decided;
}

// The text of an attribute or first child element, as itemMetadata reads it
function itemAttributeOrText(element, name) {
  const wanted = name.toLowerCase();
  const attribute = Object.entries(element.attributes || {}).find(
    ([key, value]) => value && key.toLowerCase() === wanted,
  );
  if (attribute) {
    return attribute[1];
  }
  const child = childElements(element).find(
    (node) => node.name.toLowerCase() === wanted,
  );
  return child && elementText(child);
}

// The state of one evaluation of a project
function startRun(input, globals) {
  return {
    ...input,
    globals,
    properties: new Map(),
    propertyText: 0,
    itemGroups: [],
    imported: new Set([input.projFile]),
    // Imports whose content is unknown
    missedImports: [],
    // What each property can hold, and the ones set since it was last emptied
    candidates: new Map(),
    assigned: new Set(),
    // Versions given to PackageVersion items no file that was read declares
    updatedElsewhere: new Map(),
    unfollowed: !hasPlainSdks(input.project?.attributes?.Sdk),
    wildcards: 0,
    // Keys of the project file's own references, of those whose condition can
    // hold, and the ids the project file updates
    declared: new Set(),
    applying: new Set(),
    updated: new Set(),
  };
}

function evaluateFile(file, source, project, run, guard = true) {
  if (project) {
    evaluateProperties(childElements(project), file, source, guard, run);
  }
}

// Read a Directory.* file the way MSBuild imports it: the nearest one, or the
// one a scanned file points to. Returns the file read, if any.
function evaluateDirectoryFile(fileName, source, enabled, override, run) {
  const globalOrSet = (name) => {
    const key = name.toLowerCase();
    return run.globals.has(key)
      ? run.globals.get(key)
      : run.properties.get(key);
  };
  if (globalOrSet(enabled)?.trim().toLowerCase() === "false") {
    return undefined;
  }
  const stated = globalOrSet(override);
  let file;
  if (stated) {
    // MSBuild resolves a relative path against its own files, not the project
    const path = localPath(stated.trim(), run);
    const target = path && isAbsolute(path) && resolve(path);
    file =
      target &&
      isReadableImport(target, join(run.projectDir, fileName), run) &&
      target;
    if (!file) {
      noteUnfollowed(stated, run.projFile, run);
    }
  } else {
    file = findPropsAbove(run.projectDir, fileName, run.state, run.scanDir);
  }
  if (!file || run.imported.has(file)) {
    return undefined;
  }
  run.imported.add(file);
  evaluateFile(
    file,
    source,
    orderedFile(file, run.state),
    run,
    // A path that is not known may lead elsewhere
    stated === null ? null : true,
  );
  return file;
}

const evaluateBuildProps = (run) =>
  evaluateDirectoryFile(
    "Directory.Build.props",
    "props",
    "ImportDirectoryBuildProps",
    "DirectoryBuildPropsPath",
    run,
  );
const evaluatePackagesProps = (run) =>
  evaluateDirectoryFile(
    "Directory.Packages.props",
    "props",
    "ImportDirectoryPackagesProps",
    "DirectoryPackagesPropsPath",
    run,
  );
const evaluateBuildTargets = (run) =>
  evaluateDirectoryFile(
    "Directory.Build.targets",
    "targets",
    "ImportDirectoryBuildTargets",
    "DirectoryBuildTargetsPath",
    run,
  );

/**
 * Evaluate one project for one value of its global properties.
 *
 * @returns {Object} The properties and the references by lowercased id
 */
function evaluateRun(input, globals) {
  const run = startRun(input, globals);
  // What a Directory.* file and its imports set, for the callers that resolve
  // a property of a project that is not evaluated as a whole
  const settings = {};
  const read = (fileName, evaluate) => {
    run.assigned.clear();
    const file = evaluate(run);
    settings[fileName] = file && {
      file,
      properties: Object.fromEntries(
        Array.from(run.assigned, (key) => [
          key,
          [...run.candidates.get(key)],
        ]).filter(([, values]) => values.length),
      ),
    };
  };
  read("Directory.Build.props", evaluateBuildProps);
  read("Directory.Packages.props", evaluatePackagesProps);
  evaluateFile(run.projFile, "project", run.project, run);
  if (hasCentralVersionsSdk(run.project?.attributes?.Sdk)) {
    evaluateCentralVersionsSdk(true, run);
  }
  const setting = (name) => {
    const key = name.toLowerCase();
    return run.properties.has(key) ? run.properties.get(key) : "";
  };
  // NuGet decides on central management before Directory.Build.targets is read
  const managed = setting("ManagePackageVersionsCentrally")
    ?.trim()
    .toLowerCase();
  const centralFile = settings["Directory.Packages.props"]?.file;
  const beforeTargets = run.itemGroups.length;
  evaluateBuildTargets(run);

  run.readingItems = true;
  const items = new Map();
  const globalItems = new Map();
  const central = new Map();
  const applyGroup = (group) => {
    const groupHolds = allOf(
      group.guard,
      conditionIn(group.element, group.file, run),
    );
    for (const element of childElements(group.element)) {
      const type = element.name.toLowerCase();
      if (
        type !== "packagereference" &&
        type !== "globalpackagereference" &&
        type !== "packageversion"
      ) {
        continue;
      }
      const holds = allOf(groupHolds, conditionIn(element, group.file, run));
      if (type === "packageversion") {
        applyCentralVersion(element, group, holds, central, run);
        continue;
      }
      if (group.source === "project") {
        for (const { id } of itemSpecs(
          element.attributes?.Update,
          group.file,
          run,
        )) {
          run.updated.add(id);
        }
      }
      // The SDK that reads Packages.props makes references of the global items
      if (type === "packagereference" || group.source === "central") {
        applyItem(element, group, holds, items, run);
      } else if (group.source !== "targets") {
        // NuGet has turned these into references before the targets are read
        applyItem(
          element,
          { ...group, source: "props" },
          holds,
          globalItems,
          run,
        );
      }
    }
  };
  run.itemGroups.slice(0, beforeTargets).forEach(applyGroup);
  // NuGet reads GlobalPackageReference items only under central management,
  // which a scanned file has to turn on
  if (
    managed === "true" &&
    setting("RestoreEnableGlobalPackageReference")?.toLowerCase() !== "false"
  ) {
    for (const [id, entries] of globalItems) {
      items.set(id, [...(items.get(id) || []), ...entries]);
    }
  }
  run.itemGroups.slice(beforeTargets).forEach(applyGroup);
  const { declared, applying, updated } = run;
  return {
    items,
    declared,
    applying,
    updated,
    settings,
    missedImports: run.missedImports,
    centralFile,
    // Central management that no file turns on or off is taken as on, since a
    // reference without a version has no other place to get one from
    central:
      managed !== "false" &&
      (centralFile ||
        setting("CentralPackageVersionsFileImported")?.toLowerCase() === "true")
        ? decidedCentralVersions(central, run)
        : new Map(),
    property: (name) => propertyValue(name, run.projFile, run),
    sets: (name) => run.properties.has(name.toLowerCase()),
  };
}

/**
 * One evaluation per target framework of a project, or a single one when it
 * has one framework or none.
 */
function evaluateFrameworks(input) {
  const outer = evaluateRun(input, new Map());
  const several = outer.property("TargetFrameworks");
  // A project that lists its frameworks sets no single one, even when an SDK
  // that is not read leaves other properties unknown
  const single =
    several && !outer.sets("TargetFramework")
      ? ""
      : outer.property("TargetFramework");
  if (single) {
    return [outer];
  }
  const frameworks = [
    ...new Set(
      (several || "")
        .split(";")
        .map((framework) => framework.trim())
        .filter(Boolean),
    ),
  ];
  if (
    single === null ||
    several === null ||
    frameworks.length > MAX_EVALUATED_FRAMEWORKS
  ) {
    return [evaluateRun(input, new Map([["targetframework", null]]))];
  }
  if (!frameworks.length) {
    return [outer];
  }
  return frameworks.map((framework) =>
    evaluateRun(input, new Map([["targetframework", framework]])),
  );
}

/**
 * The evaluations of a project, one for each target framework. The functions
 * below ask for one project at a time, so only the last one is kept.
 *
 * @returns {{runs: Object[], central: Object}} `central` holds the central
 *          version of each lowercased id that all frameworks agree on
 */
function evaluateProjectRuns(projFile, cache, scanRoot, projectData) {
  const state = propsState(cache);
  const file = resolve(projFile);
  const projectDir = dirname(file);
  const scanDir = scanRoot ? resolve(scanRoot) : projectDir;
  const last = state.evaluated;
  if (
    last?.file === file &&
    last.scanDir === scanDir &&
    (projectData === undefined || last.projectData === projectData)
  ) {
    return last;
  }
  const project =
    projectData !== undefined
      ? orderedProject(projectData, file)
      : safeExistsSync(file)
        ? orderedFile(file, state)
        : undefined;
  const runs = evaluateFrameworks({
    state,
    projFile: file,
    projectDir,
    scanDir,
    project,
  });
  const versions = new Map();
  for (const { central } of runs) {
    for (const [id, version] of central) {
      const agreed = !versions.has(id) || versions.get(id) === version;
      versions.set(id, agreed ? version : undefined);
    }
  }
  state.evaluated = {
    file,
    scanDir,
    projectData,
    runs,
    central: Object.fromEntries(
      [...versions].filter(([, version]) => version !== undefined),
    ),
  };
  return state.evaluated;
}

/**
 * The settings MSBuild imports for a project from the nearest props file of a
 * name, beside the project or above it, and from the files that one imports.
 * The walk and its limits are those of {@link getCentralPackageVersions}.
 *
 * @param {string} projFile Project file
 * @param {string} fileName `Directory.Build.props` or `Directory.Packages.props`
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned. Defaults to the directory
 *        of the project file.
 * @returns {{file: string, properties: Object}|undefined}
 *          `properties` maps lowercased names to their candidate values. Undefined
 *          when no such file applies.
 */
export function getImportedProps(
  projFile,
  fileName,
  cache = {},
  scanRoot = undefined,
) {
  return projFile
    ? evaluateProjectRuns(projFile, cache, scanRoot).runs[0].settings[fileName]
    : undefined;
}

/**
 * The imports no evaluation of a project could follow, because the file is
 * missing, may not be read, or its path depends on something the scanned files
 * do not tell.
 */
function unfollowedImports(runs) {
  const missed = new Map();
  for (const entry of runs.flatMap((run) => run.missedImports)) {
    missed.set(JSON.stringify([entry.file, entry.imported]), entry);
  }
  return [...missed.values()];
}

/**
 * What MSBuild would make of the package references of a project that has no
 * restore output, from the project file, Directory.Build.props,
 * Directory.Packages.props, Directory.Build.targets and the files they import. A
 * condition that the scanned files do not decide is left open: an inherited
 * package under one is left out, and a change to a reference of the project file
 * is not made.
 *
 * @param {string} projFile Project file
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned. Defaults to the directory
 *        of the project file.
 * @param {string} [projectData] Text of the project file, when already read
 * @returns {{inherited: {include: string, version: (string|undefined),
 *          versionOverride: (string|undefined), srcFile: string}[],
 *          own: Map<string, {version: (string|undefined),
 *          versionOverride: (string|undefined)}[]>,
 *          property: Function,
 *          unfollowedImports: {file: string, imported: string}[]}}
 *          `inherited` holds the packages the project file does not declare.
 *          `own` holds, for each reference it does
 *          declare, the versions that replace the written ones, one entry per
 *          distinct outcome and none when the targets remove it. `property`
 *          gives the value of a property: its text, null when the frameworks
 *          disagree, or undefined when unknown. `unfollowedImports` names each
 *          import whose content is unknown, as written, and the file it is in.
 */
export function evaluateDotnetProject(
  projFile,
  cache = {},
  scanRoot = undefined,
  projectData = undefined,
) {
  const result = {
    inherited: [],
    own: new Map(),
    property: () => undefined,
    unfollowedImports: [],
  };
  const extension = extname(projFile || "").toLowerCase();
  if (![".csproj", ".vbproj", ".fsproj"].includes(extension)) {
    return result;
  }
  const { runs, central } = evaluateProjectRuns(
    projFile,
    cache,
    scanRoot,
    projectData,
  );
  // Frameworks that differ in a central version each keep their own
  for (const run of runs) {
    for (const [id, version] of run.central) {
      if (version === undefined || Object.hasOwn(central, id)) {
        continue;
      }
      for (const entry of run.items.get(id) || []) {
        if (
          !entry.version &&
          !entry.versionOverride &&
          !run.updated.has(id) &&
          entry.applies !== false
        ) {
          entry.version = version;
          entry.changed?.add("version");
        }
      }
    }
  }

  // A reference of the project file whose condition holds in no framework is
  // still reported, as if it held in all of them
  const applying = new Set(runs.flatMap((run) => [...run.applying]));
  const counts = (entry) => entry.applies || !applying.has(entry.own);
  // What the project file updates itself is left for it to say
  const updated = new Set(runs.flatMap((run) => [...run.updated]));
  const own = new Map(
    runs.flatMap((run) => [...run.declared].map((key) => [key, new Map()])),
  );
  const inherited = new Map();
  for (const { items } of runs) {
    for (const [id, entries] of items) {
      const declared = entries.some((entry) => entry.own && counts(entry));
      for (const entry of entries) {
        if (!entry.own) {
          if (!declared) {
            const { include, version, versionOverride, srcFile } = entry;
            inherited.set(JSON.stringify([id, version, versionOverride]), {
              include,
              version,
              versionOverride,
              srcFile,
            });
          }
          continue;
        }
        if (!counts(entry)) {
          continue;
        }
        const variant = applying.has(entry.own) ? {} : { asWritten: true };
        for (const field of ["version", "versionOverride"]) {
          const value = entry[field];
          if (
            entry.changed.has(field) ||
            (!variant.asWritten &&
              !updated.has(id) &&
              value !== entry.written[field])
          ) {
            variant[field] = value;
          }
        }
        own.get(entry.own).set(JSON.stringify(variant), variant);
      }
    }
  }
  return {
    inherited: [...inherited.values()],
    own: new Map(
      Array.from(own, ([key, variants]) => [key, [...variants.values()]]),
    ),
    property: (name) => {
      const values = new Set(runs.map((run) => run.property(name)));
      if (values.has(null)) {
        return undefined;
      }
      return values.size === 1 ? [...values][0] : null;
    },
    unfollowedImports: unfollowedImports(runs),
  };
}

/**
 * Evaluate where restore writes for a project, in the order MSBuild does: the
 * project file up to the SDK, Directory.Build.props, the SDK's artifacts layout
 * and the default `obj/`, Directory.Packages.props, the rest of the project file
 * and Directory.Build.targets. What comes after the SDK can still set
 * MSBuildProjectExtensionsPath or RestoreOutputPath, but no longer
 * BaseIntermediateOutputPath.
 */
function evaluateRestoreDir(input) {
  const run = startRun(input, new Map());
  const snippet = (text) =>
    evaluateFile(run.projFile, "sdk", sdkSnippet(text, run), run);
  let propsRead = false;
  const readProps = (dotnetSdk) => {
    if (propsRead) {
      return;
    }
    propsRead = true;
    const propsFile = findPropsAbove(
      run.projectDir,
      "Directory.Build.props",
      run.state,
      run.scanDir,
    );
    setProperty(
      "_directorybuildpropsbasepath",
      propsFile ? dirname(propsFile) : "",
      run,
    );
    evaluateBuildProps(run);
    if (dotnetSdk) {
      snippet(ARTIFACTS_LAYOUT);
    }
    snippet(COMMON_OUTPUT_PATHS);
    evaluatePackagesProps(run);
    if (dotnetSdk) {
      snippet(BUILD_DEFAULTS);
    }
  };
  run.restore = { readProps };
  // An SDK the project names as a whole is read before the project itself
  if (
    run.project.attributes?.Sdk ||
    childElements(run.project).some((element) => element.name === "Sdk")
  ) {
    readProps(true);
  }
  evaluateFile(run.projFile, "project", run.project, run);
  // Without an SDK, Microsoft.Common.targets reads the props that nothing has
  // read before it
  readProps(false);
  evaluateBuildTargets(run);
  const stated = propertyValue("RestoreOutputPath", run.projFile, run);
  const dir = fullPath(
    stated === ""
      ? propertyValue("MSBuildProjectExtensionsPath", run.projFile, run)
      : stated,
    run,
  );
  return dir ? resolve(dir) : undefined;
}

/**
 * The directory `dotnet restore` writes project.assets.json to for a project:
 * `obj/` beside it unless the scanned files say otherwise, as with the artifacts
 * output layout, BaseIntermediateOutputPath, MSBuildProjectExtensionsPath or
 * RestoreOutputPath. Nothing is looked up in the directory itself.
 *
 * @param {string} projFile Project file
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned. Defaults to the directory
 *        of the project file.
 * @returns {string|undefined} The directory, or undefined when it depends on
 *          something the scanned files do not tell
 */
export function dotnetRestoreDir(projFile, cache = {}, scanRoot = undefined) {
  const extension = extname(projFile || "").toLowerCase();
  if (![".csproj", ".vbproj", ".fsproj"].includes(extension)) {
    return undefined;
  }
  const state = propsState(cache);
  const file = resolve(projFile);
  if (!state.restoreDirs.has(file)) {
    const projectDir = dirname(file);
    const project = safeExistsSync(file) ? orderedFile(file, state) : undefined;
    state.restoreDirs.set(
      file,
      project &&
        evaluateRestoreDir({
          state,
          projFile: file,
          projectDir,
          scanDir: scanRoot ? resolve(scanRoot) : projectDir,
          project,
        }),
    );
  }
  return state.restoreDirs.get(file);
}

/**
 * Whether an assets file records that it belongs to a different project, as
 * when several projects restore into one folder and the last one wins. A file
 * that cannot be read records nothing, and is left to its reader to report.
 *
 * @param {string} assetsFile project.assets.json path
 * @param {string} projectFile Project file expected
 * @returns {boolean} True when the file is another project's
 */
export function namesAnotherProject(assetsFile, projectFile) {
  let restore;
  try {
    restore = JSON.parse(readFileSync(assetsFile, "utf-8")).project?.restore;
  } catch (_e) {
    return false;
  }
  const named = dotnetRestoredProjectFile(
    assetsFile,
    restore?.projectPath,
    restore?.outputPath,
  );
  return named?.toLowerCase() !== resolve(projectFile).toLowerCase();
}

/**
 * The project.assets.json restore wrote for a project, wherever the scanned
 * files make it write. Outside the scanned directory the allowed paths apply.
 *
 * @param {string} projFile Project file
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned
 * @returns {string|undefined} The assets file, or undefined when its directory
 *          cannot be told, there is no such file, it may not be read, or it is
 *          another project's
 */
export function dotnetRestoreAssetsFile(
  projFile,
  cache = {},
  scanRoot = undefined,
) {
  const dir = dotnetRestoreDir(projFile, cache, scanRoot);
  if (!dir) {
    return undefined;
  }
  const projectDir = dirname(resolve(projFile));
  const assetsFile = join(dir, "project.assets.json");
  // No link may lead out of the directory the project and its output share
  const { found } = fileAbove(
    assetsFile,
    scanRoot ? resolve(scanRoot) : projectDir,
    commonDirectory(projectDir, dir),
  );
  return found && !namesAnotherProject(assetsFile, projFile)
    ? assetsFile
    : undefined;
}

/**
 * The restore output of the projects below a directory that sits outside it, as
 * with the artifacts output layout or a moved BaseIntermediateOutputPath and a
 * scan of one project folder. dosai looks for restore output only below the
 * directory it analyzes, folders starting with a dot included, so these files
 * have to be named to it.
 *
 * @param {string} dir Directory being analyzed
 * @param {Object} [options] CLI options
 * @param {Object} [cache] Per-scan props cache
 * @returns {string[]} Paths of project.assets.json files
 */
export function outsideDotnetRestoreOutputs(dir, options = {}, cache = {}) {
  const files = new Set();
  const scanDir = resolve(dir);
  for (const projectFile of getAllFiles(
    dir,
    "**/*.{csproj,vbproj,fsproj}",
    options,
  )) {
    const restoreDir = dotnetRestoreDir(projectFile, cache, scanDir);
    if (!restoreDir || isPathInsideProject(restoreDir, scanDir)) {
      continue;
    }
    const assetsFile = dotnetRestoreAssetsFile(projectFile, cache, scanDir);
    if (assetsFile) {
      files.add(assetsFile);
    }
  }
  return [...files];
}

/**
 * Parse a Directory.Packages.props file and return the package versions it declares
 * centrally via NuGet Central Package Management.
 *
 * @param {String} propsFile Path to a Directory.Packages.props file
 *
 * @returns {Object} Map of lowercased package id to version. NuGet package ids are
 *          case-insensitive, so callers must lowercase before looking up.
 */
export function parseDirectoryPackagesProps(propsFile) {
  if (!safeExistsSync(propsFile)) {
    return {};
  }
  const file = resolve(propsFile);
  const projectDir = dirname(file);
  // As a project beside the file that MSBuild is told to read it for
  const { central } = evaluateRun(
    {
      state: propsState({}),
      projFile: join(projectDir, "any.proj"),
      projectDir,
      scanDir: projectDir,
    },
    new Map([
      ["directorypackagespropspath", file],
      ["importdirectorybuildprops", "false"],
      ["importdirectorybuildtargets", "false"],
    ]),
  );
  return Object.fromEntries(
    [...central].filter(([, version]) => version !== undefined),
  );
}

/**
 * Method to collect the versions declared by NuGet Central Package Management for a
 * given project file, by walking up to the nearest Directory.Packages.props.
 *
 * MSBuild imports the first Directory.Packages.props found while walking up from the
 * project directory, and that file is often at the repository root - above the
 * directory cdxgen was invoked with. The walk therefore deliberately continues past
 * the scan root rather than stopping at it. A file further up counts only when
 * the nearer one imports it. Versions can also come from any other file these
 * and the project import, so the project is evaluated in the order MSBuild has.
 * An id that is declared several times takes the first version, and one whose
 * conditions leave more than one version open takes none.
 *
 * Above the scan root the walk is still bound by the allowed paths
 * (CDXGEN_ALLOWED_PATHS / CDXGEN_SERVER_ALLOWED_PATHS): it ends at the first
 * directory they do not cover, so a scan of an allowed directory returns no
 * versions from a props file the operator kept out of reach. The scanned tree
 * itself is always read, as a cloned repository is not in that list. A props
 * file that is not a regular file, or that links out of the scanned tree (above
 * it, out of its own directory), is passed over like a missing one. An import
 * that leads outside the scanned tree is bound by the same paths, and by the
 * rules of {@link importRoot}.
 *
 * @param {String} projFile Path to a .csproj like project file
 * @param {Object} cache Optional per-scan cache keyed by props file path, so that a
 *        repository with many projects parses each props file once and the projects
 *        with the same versions share one map of them. The directories
 *        walked for it are remembered as well, so that the projects of a scan check
 *        each directory once between them rather than each walking up to the
 *        file-system root again when no props file exists.
 * @param {String} [scanRoot] Directory being scanned. Defaults to the directory
 *        of the project file.
 *
 * @returns {Object} Map of lowercased package id to version. Empty when the project
 *          does not use central package management.
 */
export function getCentralPackageVersions(
  projFile,
  cache = {},
  scanRoot = undefined,
) {
  if (!projFile) {
    return {};
  }
  const { runs, central } = evaluateProjectRuns(projFile, cache, scanRoot);
  const propsFile = runs[0].centralFile || resolve(projFile);
  if (!runs[0].centralFile && !Object.keys(central).length) {
    const state = propsState(cache);
    state.none ??= {};
    return state.none;
  }
  if (!Object.hasOwn(cache, propsFile)) {
    cache[propsFile] = new Map();
  }
  const key = JSON.stringify(central);
  if (
    !cache[propsFile].has(key) &&
    cache[propsFile].size < MAX_SHARED_VERSIONS
  ) {
    cache[propsFile].set(key, central);
  }
  return cache[propsFile].get(key) || central;
}

/**
 * Method to find all text nodes in PropertyGroup elements in .props files.
 *
 * @param {String} propsFiles .props files in this project
 *
 * @returns {Object} Containing text nodes from PropertyGroup elements and their values
 */
export function getPropertyGroupTextNodes(propsFiles) {
  // Element names come from the scanned file; a Map keeps names such as
  // `constructor` or `__proto__` ordinary keys.
  const matches = new Map();
  for (const f of propsFiles) {
    if (!f) {
      continue;
    }
    let projects;
    try {
      const data = readFileSync(f, { encoding: "utf-8" });
      projects = xml2js(data, {
        compact: true,
        spaces: 4,
        alwaysArray: true,
        textKey: "_",
        attributesKey: "$",
        commentKey: "value",
      }).Project;
    } catch (_e) {
      reportMessage(
        "CDX1112",
        { file: f },
        { ecosystem: "csharp", subject: f },
      );
    }
    if (!projects || projects.length === 0) {
      continue;
    }
    const project = projects[0];
    for (const propertyGroup of msbuildGroups(project, "PropertyGroup")) {
      for (const [key, value] of Object.entries(propertyGroup)) {
        if (value?.length && Object.hasOwn(value[0], "_")) {
          let values = matches.get(key);
          if (!values) {
            values = new Set();
            matches.set(key, values);
          }
          values.add(value[0]._[0]);
        }
      }
    }
  }
  return Object.fromEntries(
    Array.from(matches, ([key, values]) => [key, Array.from(values)]),
  );
}

/**
 * Read the trimmed text of an MSBuild property from a parsed PropertyGroup.
 *
 * @param {Object} propertyGroup PropertyGroup parsed by xml2js in compact mode
 * @param {string} key Property name
 * @returns {string|undefined} The text, or undefined when absent or empty
 */
function propertyGroupText(propertyGroup, key) {
  const text = propertyGroup?.[key]?.[0]?._?.[0];
  if (typeof text !== "string" || !text.trim().length) {
    return undefined;
  }
  return text.trim();
}

/**
 * Look up a package version in a name - version map. NuGet package ids are
 * case-insensitive, so a map may be keyed by the id as written or lowercased.
 *
 * @param {Object} versions Map of package id to version
 * @param {string} name Package id
 * @returns {string|undefined} The version, or undefined when the map has none
 */
export function lookupNugetVersion(versions, name) {
  if (!versions || !name) {
    return undefined;
  }
  return boundedNugetVersion(versions[name] ?? versions[name.toLowerCase()]);
}

/**
 * Collect the MSBuild properties a project file defines itself, from every
 * PropertyGroup, keyed by lowercased property name, as MSBuild property names
 * are case-insensitive. A later definition wins, as it does when MSBuild
 * evaluates the file. Which `<Choose>` branch applies is unknown, so a property
 * that the branches, or a branch and the top level, give different values is
 * kept with the value null.
 *
 * @param {Object} project Project element parsed by xml2js in compact mode
 * @returns {Map<string, string|null>} Property values by lowercased name
 */
function projectOwnProperties(project) {
  const properties = new Map();
  const topLevel = project?.PropertyGroup?.length || 0;
  const groups = msbuildGroups(project, "PropertyGroup");
  for (let index = 0; index < groups.length; index++) {
    for (const key of Object.keys(groups[index])) {
      if (key === "$" || key === "value") {
        continue;
      }
      const text = propertyGroupText(groups[index], key);
      if (text === undefined) {
        continue;
      }
      const name = key.toLowerCase();
      const conflicting =
        index >= topLevel &&
        properties.has(name) &&
        properties.get(name) !== text;
      properties.set(name, conflicting ? null : text);
    }
  }
  return properties;
}

/**
 * The `<PackageReference Update="...">` items of a project, keyed by lowercased
 * package id.
 *
 * @param {Object[]} itemGroups Item groups of the project
 * @returns {Map<string, {version: Set<string>, versionOverride: Set<string>}>}
 *          The updates
 */
function packageReferenceUpdates(itemGroups) {
  const updates = new Map();
  for (const group of itemGroups) {
    for (const element of group.PackageReference || []) {
      const { Update } = element?.$ || {};
      if (typeof Update !== "string") {
        continue;
      }
      const id = Update.toLowerCase();
      if (!updates.has(id)) {
        updates.set(id, { version: new Set(), versionOverride: new Set() });
      }
      for (const [name, field] of [
        ["Version", "version"],
        ["VersionOverride", "versionOverride"],
      ]) {
        const value = itemMetadata(element, name);
        if (value) {
          updates.get(id)[field].add(value);
        }
      }
    }
  }
  return updates;
}

// One NuGet version, fixed or floating: `1.2.3`, `1.2.3.4-rc.1+sha`, `1.*`, `1.0.0-*`.
const NUGET_VERSION_PATTERN =
  /^(?:\d+|\*)(?:\.(?:\d+|\*)){0,3}(?:-[0-9A-Za-z.*-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/**
 * Whether text is what a PackageReference version can hold: a NuGet version,
 * a floating version, or a range such as `[1.0,2.0)`.
 *
 * @param {string} text Text to test
 * @returns {boolean} True for a NuGet version or version range
 */
function isNugetVersionOrRange(text) {
  if (typeof text !== "string") {
    return false;
  }
  const range = text.match(/^[[(]([^[\]()]*)[\])]$/);
  if (!range) {
    return NUGET_VERSION_PATTERN.test(text);
  }
  const bounds = range[1].split(",").map((bound) => bound.trim());
  return (
    bounds.length <= 2 &&
    bounds.some(Boolean) &&
    bounds.every((bound) => !bound || NUGET_VERSION_PATTERN.test(bound))
  );
}

/**
 * Evaluate MSBuild properties of one project with a single `dotnet msbuild`
 * call. Asking for every property at once costs one evaluation per project,
 * where one call per package reference evaluated the same project over and
 * over.
 *
 * The project chooses the names, and MSBuild answers an unset name from the
 * environment variable of that name. The answers become package versions in
 * the BOM, so the evaluation runs without the credential-like variables and
 * only an answer that reads as a version is kept.
 *
 * @param {string} projFile Project file
 * @param {string[]} names Property names
 * @returns {Object} Map of property name to evaluated version or range; a name
 *   that evaluates to anything else is left out
 */
function evaluateMsbuildProperties(projFile, names) {
  const values = {};
  if (!projFile || !names.length) {
    return values;
  }
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !isSensitiveEnvironmentVariableName(name),
    ),
  );
  const result = safeSpawnSync(
    DOTNET_CMD,
    [
      "msbuild",
      projFile,
      "-nologo",
      ...names.map((name) => `-getProperty:${name}`),
    ],
    { shell: isWin, env },
  );
  if (result.status !== 0 || result.error || !result.stdout?.trim()) {
    return values;
  }
  const stdout = result.stdout.trim();
  if (names.length === 1) {
    if (isNugetVersionOrRange(stdout)) {
      values[names[0]] = stdout;
    }
    return values;
  }
  // Several properties come back as one JSON document.
  try {
    const evaluated = JSON.parse(stdout)?.Properties || {};
    for (const name of names) {
      const value =
        typeof evaluated[name] === "string" ? evaluated[name].trim() : "";
      if (isNugetVersionOrRange(value)) {
        values[name] = value;
      }
    }
  } catch (_e) {
    // Unexpected output: treat every property as unresolved.
  }
  return values;
}

// parseCsProjData copies the project's target frameworks onto every versionless
// framework assembly reference (System.*, Mono.*, Microsoft.*), so the list it
// copies is bounded: otherwise the number of properties is the product of the
// values and the references, both of which the project file controls. A
// project targets a handful of short monikers; every value is still recorded
// on the parent.
const MAX_TRACKED_TARGET_FRAMEWORKS = 8;
const MAX_TRACKED_TARGET_FRAMEWORK_CHARS = 512;

/**
 * Method to parse .csproj like xml files
 *
 * A version the project file does not state is taken, in order, from the
 * versions this project restored, from central package management, and last
 * from a version the whole scan agrees on. Two projects of one tree routinely
 * restore different versions of a package, so a version taken from another
 * project would describe a package this project does not use.
 *
 * @param {String} csProjData Raw data
 * @param {String} projFile File name
 * @param {Object} pkgNameVersions Versions this project restored (its project.assets.json,
 *        packages.lock.json or packages.config), keyed by package id or lowercased id
 * @param {Boolean} msbuildInstalled Whether msbuild is available to resolve properties
 * @param {Object} pkgVersionLabelCandidates Candidate values for msbuild version properties,
 *        from the props files that can apply to this project
 * @param {Object} centralVersions Versions declared centrally in Directory.Packages.props,
 *        keyed by lowercased package id. See {@link getCentralPackageVersions}.
 * @param {Object} fallbackVersions Versions every project of the scan agrees on, keyed by
 *        lowercased package id, used only when nothing closer states one
 * @param {Object} restoredNames Package ids as this project's restore output spells them,
 *        keyed by lowercased id. NuGet ids are case-insensitive, so a reference spelled
 *        differently names the same package and takes the restored spelling.
 * @param {{name: string, version: (string|undefined)}} [projectIdentity] Package id and
 *        version this project's project.assets.json records for the project. They name the
 *        project in place of what the project file states.
 * @param {Object} [evaluation] What MSBuild would make of the references of a
 *        project without restore output: the packages it gets without naming
 *        them, the changes to the ones it names and the property values. See
 *        {@link evaluateDotnetProject}.
 *
 * @returns {Object} Containing parent component, package, dependencies, the
 *   `$(Name)` version labels left unresolved without msbuild, and the names of the
 *   referenced packages that no source gives a version
 */
export function parseCsProjData(
  csProjData,
  projFile,
  pkgNameVersions = {},
  msbuildInstalled = false,
  pkgVersionLabelCandidates = {},
  centralVersions = {},
  fallbackVersions = {},
  restoredNames = {},
  projectIdentity = undefined,
  evaluation = undefined,
) {
  const pkgList = [];
  const parentComponent = { type: "application", properties: [] };
  if (!csProjData) {
    return pkgList;
  }
  // Remove byte order mark
  if (csProjData.charCodeAt(0) === 0xfeff) {
    csProjData = csProjData.slice(1);
  }
  const projectTargetFrameworks = [];
  let trackedTargetFrameworkChars = 0;
  const trackTargetFramework = (tf) => {
    if (
      typeof tf === "string" &&
      trackedTargetFrameworkChars + tf.length <=
        MAX_TRACKED_TARGET_FRAMEWORK_CHARS &&
      projectTargetFrameworks.length < MAX_TRACKED_TARGET_FRAMEWORKS &&
      !projectTargetFrameworks.includes(tf)
    ) {
      projectTargetFrameworks.push(tf);
      trackedTargetFrameworkChars += tf.length;
    }
  };
  let projects;
  try {
    projects = xml2js(csProjData, {
      compact: true,
      alwaysArray: true,
      spaces: 4,
      textKey: "_",
      attributesKey: "$",
      commentKey: "value",
    }).Project;
  } catch (_e) {
    reportMessage(
      "CDX1112",
      { file: projFile },
      { ecosystem: "csharp", subject: projFile },
    );
  }
  if (!projects || projects.length === 0) {
    return pkgList;
  }
  const project = projects[0];
  // A package id can be that of an Object.prototype member
  const restoredName = (name) => {
    const key = name.toLowerCase();
    return (Object.hasOwn(restoredNames, key) && restoredNames[key]) || name;
  };
  const resolvedVersion = (name) =>
    lookupNugetVersion(pkgNameVersions, name) ||
    lookupNugetVersion(centralVersions, name) ||
    lookupNugetVersion(fallbackVersions, name);
  // `$(Name)` version labels: the project's own properties, then the props
  // files that can apply to it, then (only for what neither settles) one
  // msbuild evaluation of the project.
  const ownProperties = projectOwnProperties(project);
  const labelOf = (version) => version?.match(/^\$\((.*)\)$/)?.[1];
  const staticLabelValue = (label, asWritten = false) => {
    // A decided value is the one MSBuild has. A property that is unset, or
    // differs between frameworks, takes no candidate from other files. A
    // reference MSBuild would leave out is read from the files as written.
    const evaluated = asWritten ? undefined : evaluation?.property(label);
    if (evaluated !== undefined) {
      return evaluated || undefined;
    }
    const own = ownProperties.get(label.toLowerCase());
    if (own !== undefined) {
      return own ?? undefined;
    }
    return pkgVersionLabelCandidates[label]?.length === 1
      ? pkgVersionLabelCandidates[label][0]
      : undefined;
  };
  let msbuildValues = {};
  const unversioned = new Set();
  const unresolved = new Set();
  const itemGroups = msbuildGroups(project, "ItemGroup");
  const propertyGroups = msbuildGroups(project, "PropertyGroup");
  const updates = packageReferenceUpdates(itemGroups);
  // The version a reference declares, with what an Update item of the project
  // changes. Updates that disagree leave the version to the restore output.
  const declaredVersion = (id, element) => {
    const update = updates.get(id.toLowerCase());
    for (const [name, field] of [
      ["VersionOverride", "versionOverride"],
      ["Version", "version"],
    ]) {
      const updated = update?.[field];
      if (updated?.size > 1) {
        return undefined;
      }
      const value = updated?.size
        ? updated.values().next().value
        : itemMetadata(element, name);
      if (value) {
        return value;
      }
    }
    return undefined;
  };
  // The references the project file declares, each as often as its versions
  // differ, and not at all when Directory.Build.targets removes it
  const ownVariants = (include, element) =>
    evaluation?.own.get(
      ownReferenceKey(
        include,
        itemMetadata(element, "Version"),
        itemMetadata(element, "VersionOverride"),
      ),
    ) || [{}];
  const referenceVersion = ({ include, element, variant }) =>
    variant
      ? variant.versionOverride ||
        variant.version ||
        declaredVersion(include, element)
      : element.version;
  const inherited = (evaluation?.inherited || []).map((reference) => ({
    include: reference.include,
    element: {
      version: reference.versionOverride || reference.version,
    },
    srcFile: reference.srcFile,
  }));
  const references = [];
  for (const item of itemGroups) {
    for (const element of item.PackageReference || []) {
      const include = element?.$?.Include;
      if (include && !include.includes(".csproj")) {
        for (const variant of ownVariants(include, element)) {
          references.push({ include, element, variant });
        }
      }
    }
  }
  for (const reference of references.concat(inherited)) {
    const label = labelOf(referenceVersion(reference));
    if (
      label &&
      staticLabelValue(label, reference.variant?.asWritten) === undefined
    ) {
      unresolved.add(label);
    }
  }
  if (msbuildInstalled) {
    msbuildValues = evaluateMsbuildProperties(projFile, [...unresolved].sort());
  }
  // SDK-style projects declare their version through the MSBuild properties
  // that `dotnet pack` reads: PackageVersion, which defaults to Version, which
  // in turn defaults to VersionPrefix plus an optional `-VersionSuffix`. A
  // property may be set in any PropertyGroup, so they are collected first.
  const sdkVersionProps = {};
  for (const apg of propertyGroups) {
    for (const key of [
      "PackageVersion",
      "Version",
      "VersionPrefix",
      "VersionSuffix",
    ]) {
      const value = propertyGroupText(apg, key);
      if (value !== undefined) {
        sdkVersionProps[key] = value;
      }
    }
  }
  let sdkVersion =
    sdkVersionProps.PackageVersion ||
    sdkVersionProps.Version ||
    (sdkVersionProps.VersionPrefix
      ? `${sdkVersionProps.VersionPrefix}${sdkVersionProps.VersionSuffix ? `-${sdkVersionProps.VersionSuffix}` : ""}`
      : undefined);
  // An MSBuild property reference such as $(BuildNumber) is only known at
  // build time, so a version that still contains one is not reported.
  if (sdkVersion?.includes("$(")) {
    sdkVersion = undefined;
  }
  // First make up a parentcomponent name based on the .csproj file name
  if (projFile) {
    parentComponent.name = basename(projFile).replaceAll(
      /.(cs|fs|vb|ts|plc|hmi)proj$/g,
      "",
    );
  }
  // Collect details about the parent component
  if (propertyGroups.length) {
    for (const apg of propertyGroups) {
      if (
        apg?.AssemblyName &&
        Array.isArray(apg.AssemblyName) &&
        apg.AssemblyName[0]._ &&
        Array.isArray(apg.AssemblyName[0]._)
      ) {
        parentComponent.name = apg.AssemblyName[0]._[0];
      } else if (
        apg?.Name &&
        Array.isArray(apg.Name) &&
        apg.Name[0]._ &&
        Array.isArray(apg.Name[0]._)
      ) {
        parentComponent.name = apg.Name[0]._[0];
      }
      if (
        apg?.ProductVersion &&
        Array.isArray(apg.ProductVersion) &&
        apg.ProductVersion[0]._ &&
        Array.isArray(apg.ProductVersion[0]._)
      ) {
        parentComponent.version = apg.ProductVersion[0]._[0];
      } else if (
        apg?.ProgramVersion &&
        Array.isArray(apg.ProgramVersion) &&
        apg.ProgramVersion[0]._ &&
        Array.isArray(apg.ProgramVersion[0]._)
      ) {
        parentComponent.version = apg.ProgramVersion[0]._[0];
      } else if (
        apg?.HmiVersion &&
        Array.isArray(apg.HmiVersion) &&
        apg.HmiVersion[0]._ &&
        Array.isArray(apg.HmiVersion[0]._)
      ) {
        parentComponent.version = apg.HmiVersion[0]._[0];
      }
      if (
        apg?.OutputType &&
        Array.isArray(apg.OutputType) &&
        apg.OutputType[0]._ &&
        Array.isArray(apg.OutputType[0]._)
      ) {
        const outputType = apg.OutputType[0]._[0];
        if (outputType === "Library") {
          parentComponent.type = "library";
        }
        // The MSBuild OutputType (Exe, WinExe, …) used to ride along as an
        // `output_type` purl qualifier, which nuget does not define — every such
        // purl was invalid. It is project metadata, so it belongs in properties.
        if (outputType !== "Library") {
          parentComponent.properties = parentComponent.properties || [];
          parentComponent.properties.push({
            name: "cdx:dotnet:output_type",
            value: outputType,
          });
        }
      }
      if (
        apg?.ProjectGuid &&
        Array.isArray(apg.ProjectGuid) &&
        apg.ProjectGuid[0]._ &&
        Array.isArray(apg.ProjectGuid[0]._)
      ) {
        parentComponent.properties.push({
          name: "cdx:dotnet:project_guid",
          value: apg.ProjectGuid[0]._[0],
        });
      }
      if (
        apg?.RootNamespace &&
        Array.isArray(apg.RootNamespace) &&
        apg.RootNamespace[0]._ &&
        Array.isArray(apg.RootNamespace[0]._)
      ) {
        parentComponent.properties.push({
          name: "internal:Namespaces",
          value: apg.RootNamespace[0]._[0],
        });
      }
      if (
        apg?.TargetFramework &&
        Array.isArray(apg.TargetFramework) &&
        apg.TargetFramework[0]._ &&
        Array.isArray(apg.TargetFramework[0]._)
      ) {
        for (const apgtf of apg.TargetFramework[0]._) {
          trackTargetFramework(apgtf);
          parentComponent.properties.push({
            name: "cdx:dotnet:target_framework",
            value: apgtf,
          });
        }
      } else if (
        apg?.TargetFrameworkVersion &&
        Array.isArray(apg.TargetFrameworkVersion) &&
        apg.TargetFrameworkVersion[0]._ &&
        Array.isArray(apg.TargetFrameworkVersion[0]._)
      ) {
        for (const apgtf of apg.TargetFrameworkVersion[0]._) {
          trackTargetFramework(apgtf);
          parentComponent.properties.push({
            name: "cdx:dotnet:target_framework",
            value: apgtf,
          });
        }
      } else if (
        apg?.TargetFrameworks &&
        Array.isArray(apg.TargetFrameworks) &&
        apg.TargetFrameworks[0]._ &&
        Array.isArray(apg.TargetFrameworks[0]._)
      ) {
        for (const apgtf of apg.TargetFrameworks[0]._) {
          trackTargetFramework(apgtf);
          parentComponent.properties.push({
            name: "cdx:dotnet:target_framework",
            value: apgtf,
          });
        }
      }
      if (
        apg?.AzureFunctionsVersion &&
        Array.isArray(apg.AzureFunctionsVersion) &&
        apg.AzureFunctionsVersion[0]._ &&
        Array.isArray(apg.AzureFunctionsVersion[0]._)
      ) {
        parentComponent.properties.push({
          name: "cdx:dotnet:azure_functions_version",
          value: apg.AzureFunctionsVersion[0]._[0],
        });
      }
      if (
        apg?.Description &&
        Array.isArray(apg.Description) &&
        apg.Description[0]._ &&
        Array.isArray(apg.Description[0]._)
      ) {
        parentComponent.description = apg.Description[0]._[0];
      } else if (
        apg?.PackageDescription &&
        Array.isArray(apg.PackageDescription) &&
        apg.PackageDescription[0]._ &&
        Array.isArray(apg.PackageDescription[0]._)
      ) {
        parentComponent.description = apg.PackageDescription[0]._[0];
      }
    }
  }
  const addPackageReference = (reference) => {
    const { include, srcFile = projFile } = reference;
    const pkg = { group: "" };
    pkg.name = restoredName(include);
    // Under central package management a PackageReference carries no Version at
    // all, and VersionOverride is the documented way for a project to opt out of
    // the central version, so it wins over everything else. Otherwise the version
    // this project restored is more precise than a central declaration that may
    // be a floating range.
    pkg.version = referenceVersion(reference) || resolvedVersion(pkg.name);
    const versionLabel = labelOf(pkg.version);
    if (versionLabel) {
      // Prioritizing correctness over completeness: a label with more than one
      // candidate value across the applicable props files stays unresolved.
      const labelValue = Object.hasOwn(msbuildValues, versionLabel)
        ? msbuildValues[versionLabel]
        : staticLabelValue(versionLabel, reference.variant?.asWritten);
      if (labelValue !== undefined) {
        pkg.version = labelValue;
      } else if (DEBUG_MODE) {
        console.log(
          `Could not resolve package version label ${versionLabel} for ${pkg.name}`,
        );
      }
    }
    // A `Version` attribute holds whatever the project declares, which may
    // be an MSBuild property that did not resolve, a floating range such as
    // `1.0-*`, or a range such as `[1.0,2.0)`. A bracketed single version
    // pins one version and is unwrapped; any other non-concrete form is
    // resolved from project.assets.json / packages.lock.json or central
    // package management so the purl names the version that is installed,
    // with the declaration kept as a property.
    let declaredRange;
    if (pkg.version?.length > MAX_NUGET_VERSION_LENGTH) {
      noteDroppedNugetVersion(projFile);
      // Too long to be a version or a range. Such a text can be the value
      // of a property shared by many references, so it is not kept as a
      // declaration on each of them.
      pkg.version = resolvedVersion(pkg.name);
    } else if (pkg.version) {
      const exactPin = pkg.version.match(/^\[([^,[\]()]+)\]$/);
      if (exactPin) {
        pkg.version = exactPin[1];
      } else if (!concreteVersion(pkg.version)) {
        declaredRange = pkg.version;
        pkg.version = resolvedVersion(pkg.name);
      }
    }
    // A version that could not be resolved from any source must not be
    // stringified into the purl - `@undefined` is not a version and makes the
    // component unmatchable. Mirrors parseCsPkgData.
    applyNugetVersion(pkg, pkg.version);
    if (!pkg.version && (!declaredRange || declaredRange.includes("$("))) {
      unversioned.add(pkg.name);
    }
    if (projFile) {
      pkg.properties = [
        {
          name: "internal:SrcFile",
          value: srcFile,
        },
      ];
      if (declaredRange) {
        pkg.properties.push({
          name: "cdx:nuget:declared_version_range",
          value: declaredRange,
        });
      }
      pkg.evidence = {
        identity: {
          field: "purl",
          confidence: 0.7,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.7,
              value: srcFile,
            },
          ],
        },
      };
    }
    pkgList.push(pkg);
  };
  // .net core use PackageReference
  for (const reference of references) {
    addPackageReference(reference);
  }
  if (itemGroups.length) {
    for (const item of itemGroups) {
      // .net framework use Reference
      for (const j in item.Reference) {
        const hintPaths = item.Reference[j]?.HintPath;
        let hintPath;
        let hintVersion;
        let assemblyName;
        let assemblyVersion;
        let packageFileName;

        if (hintPaths && Array.isArray(hintPaths)) {
          const tmpHintPathValues = hintPaths[0]._;
          if (Array.isArray(tmpHintPathValues)) {
            hintPath = tmpHintPathValues[0];
            packageFileName = basename(hintPath);
            if (packageFileName.includes("\\")) {
              packageFileName = packageFileName.split("\\").pop();
            }
          }
        }
        const pref = item.Reference[j].$ || {};
        const pkg = { group: "" };
        if (!pref.Include || pref.Include.includes(".csproj")) {
          continue;
        }
        const incParts = pref.Include.split(",");
        pkg.name = incParts[0];
        pkg.properties = [];
        // Prefer the version from the hint path if available, falling back to assembly version
        if (hintPath) {
          // Both names help split an `<id>.<version>` folder whose id ends in
          // numbers.
          const packageInfo = extractPackageInfoFromHintPath(hintPath, [
            pkg.name,
            packageFileName,
          ]);
          if (packageInfo) {
            hintVersion = packageInfo.version;
            // Assembly name is different to package name
            if (packageInfo.name && pkg.name !== packageInfo.name) {
              assemblyName = pkg.name;
              pkg.name = packageInfo.name;
            }
          }
        }
        pkg.name = restoredName(pkg.name);
        let declaredAssemblyVersion;
        if (incParts.length > 1 && incParts[1].includes("Version")) {
          const declared = incParts[1].replace("Version=", "").trim();
          // An assembly reference carries the assembly's version inline, which is
          // not the version of the package that ships it (Newtonsoft.Json 13.0.3
          // ships assembly 13.0.0.0), and can be an MSBuild property such as
          // `Version=$(TargetFSharpCoreVersion)` that only a build evaluates. A
          // concrete one is kept as the assembly version; a property as a
          // declaration.
          if (declared && !concreteVersion(declared)) {
            declaredAssemblyVersion = declared;
          } else if (declared) {
            assemblyVersion = declared;
          }
        }
        if (declaredAssemblyVersion) {
          pkg.properties.push({
            name: "cdx:nuget:declared_version_range",
            value: declaredAssemblyVersion,
          });
        }
        // The package version comes from the HintPath's package folder, or from
        // what this project restored; never from the assembly version, and not
        // from a central pin, which applies to PackageReference items only.
        const version =
          hintVersion ?? lookupNugetVersion(pkgNameVersions, pkg.name);
        // An assembly reference that states no version anywhere - no HintPath to
        // read one from and no `Version=` on the Include - leaves the component
        // versionless in both fields. The registry's latest release is not a
        // stand-in: `<Reference>` resolves an assembly from a targeting pack, a
        // lib folder or the GAC, and the project does not say which package it
        // came from. See #4359.
        applyNugetVersion(pkg, version);
        if (
          !pkg.version &&
          (pkg.name.startsWith("System.") ||
            pkg.name.startsWith("Mono.") ||
            pkg.name.startsWith("Microsoft."))
        ) {
          // If this is a System package, then track the target frameworks
          for (const tf of projectTargetFrameworks) {
            pkg.properties.push({
              name: "cdx:dotnet:target_framework",
              value: tf,
            });
          }
        }
        if (assemblyName) {
          pkg.properties.push({
            name: "cdx:dotnet:assembly_name",
            value: assemblyName,
          });
        }
        if (assemblyVersion) {
          pkg.properties.push({
            name: "cdx:dotnet:assembly_version",
            value: assemblyVersion,
          });
        }
        if (projFile) {
          pkg.properties.push({
            name: "internal:SrcFile",
            value: projFile,
          });
          pkg.evidence = {
            identity: {
              field: "purl",
              confidence: hintVersion ? 0.7 : 0.3,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: hintVersion ? 0.7 : 0.3,
                  value: projFile,
                },
              ],
            },
          };
        }
        if (hintPath) {
          // The same component could be referred by a slightly different name.
          // Use the hint_path to figure out the aliases in such cases.
          // Example:
          // <Reference Include="Microsoft.AI.Agent.Intercept, Version=2.0.6.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35, processorArchitecture=MSIL">
          //   <HintPath>..\packages\Microsoft.ApplicationInsights.Agent.Intercept.2.0.6\lib\net45\Microsoft.AI.Agent.Intercept.dll</HintPath>
          // </Reference>
          // cdxgen would create two components Microsoft.AI.Agent.Intercept@2.0.6.0 and Microsoft.ApplicationInsights.Agent.Intercept@2.0.6
          // They're The Same Picture meme goes here
          pkg.properties.push({
            name: "cdx:dotnet:hint_path",
            value: hintPath,
          });
          pkg.properties.push({
            name: "internal:PackageFiles",
            value: packageFileName,
          });
        }
        pkgList.push(pkg);
      }
    }
  }
  for (const reference of inherited) {
    addPackageReference(reference);
  }
  if (sdkVersion) {
    parentComponent.version = sdkVersion;
  } else if (
    !parentComponent.version &&
    !Object.keys(sdkVersionProps).length &&
    (project.$?.Sdk || project.Sdk)
  ) {
    // An SDK-style project that sets no version builds as 1.0.0, the Version
    // its project.assets.json records too, so both describe one component. A
    // version set from a build-time property is unknown, not 1.0.0.
    parentComponent.version = "1.0.0";
  }
  // Only a build knows the value of a property that references another one
  const literal = (value) =>
    value && !value.includes("$(") ? value : undefined;
  // NuGet names a project's package by its PackageId, which defaults to the
  // assembly name, so a PackageId the project file states names the project.
  const declaredPackageId = literal(ownProperties.get("packageid"));
  if (declaredPackageId) {
    parentComponent.name = declaredPackageId;
  }
  // Restore evaluated the project with everything MSBuild imports and every
  // property it was given: a Version from Directory.Build.props, `-p:Version`
  // or `$(BuildNumber)`, a PackageId. Its project.assets.json roots the
  // restored dependency tree at that identity, so naming the project from its
  // file alone would make it two components.
  if (projectIdentity?.name) {
    parentComponent.name = projectIdentity.name;
    parentComponent.version = projectIdentity.version;
  }
  // The assembly the project builds keeps its name when the package differs
  const declaredAssemblyName = literal(ownProperties.get("assemblyname"));
  if (declaredAssemblyName && declaredAssemblyName !== parentComponent.name) {
    parentComponent.properties.push({
      name: "cdx:dotnet:assembly_name",
      value: declaredAssemblyName,
    });
  }
  // The purl is built once every PropertyGroup has been read, so a version
  // declared after OutputType is not lost. A project that states no version
  // gets a versionless purl: "latest" is not a version.
  if (parentComponent.name) {
    applyNugetVersion(parentComponent, parentComponent.version);
  }
  let dependencies = [];
  if (parentComponent?.["bom-ref"]) {
    dependencies = [
      {
        ref: parentComponent["bom-ref"],
        dependsOn: [...new Set(pkgList.map((p) => p["bom-ref"]))].sort(),
      },
    ];
  }
  return {
    pkgList,
    parentComponent,
    dependencies,
    // Version labels no static source settled, which only msbuild could
    unresolvedVersionLabels: msbuildInstalled ? [] : [...unresolved].sort(),
    // Referenced packages whose version no source states
    unversionedPackages: [...unversioned].sort(),
  };
}

// The package folders a consuming project compiles against or loads at run
// time. A DLL elsewhere in the package (build/, buildTransitive/, tools/,
// analyzers/) is a build-time helper of the package itself, such as the
// System.Formats.Asn1.dll coverlet.collector carries for its test-platform
// collector: the project's code never calls it, so its name must not credit
// the package with the project's framework calls (issue 4441).
const DOTNET_REFERENCED_ASSET_FOLDERS = new Set(["lib", "ref", "runtimes"]);

/**
 * Whether a file of a NuGet package is an assembly a consuming project can
 * reference: a .dll, .exe, or .so under lib/, ref/, or runtimes/.
 *
 * @param {string} packageFile Path of the file inside the package, as project.assets.json lists it
 * @returns {boolean} true for a referenced assembly
 */
export function isReferencedDotnetPackageFile(packageFile) {
  if (typeof packageFile !== "string") {
    return false;
  }
  const lowerFile = packageFile.toLowerCase();
  if (
    !lowerFile.endsWith(".dll") &&
    !lowerFile.endsWith(".exe") &&
    !lowerFile.endsWith(".so")
  ) {
    return false;
  }
  const normalized = lowerFile.replaceAll("\\", "/");
  const slashIndex = normalized.indexOf("/");
  return (
    slashIndex > 0 &&
    DOTNET_REFERENCED_ASSET_FOLDERS.has(normalized.slice(0, slashIndex))
  );
}

/**
 * Parse a .NET project.assets.json file and return the package list and dependency tree.
 *
 * Extracts NuGet packages and their transitive dependency relationships from the
 * `libraries` and `targets` sections of a project.assets.json file produced by
 * the .NET restore process.
 *
 * @param {string} csProjData Raw JSON string of the project.assets.json file
 * @param {string} assetsJsonFile Path to the project.assets.json file, used for evidence properties
 * @returns {{ pkgList: Object[], dependenciesList: Object[], projectPath: (string|undefined), outputPath: (string|undefined), projectIdentity: ({name: string, version: (string|undefined)}|undefined) }}
 *          `projectPath` is the project file the restore output belongs to and `outputPath` the
 *          directory restore wrote it to, both as restore recorded them. `projectIdentity` is the
 *          package id and version restore evaluated for the project, which root the dependency tree.
 */
export function parseCsProjAssetsData(csProjData, assetsJsonFile) {
  // extract name, operator, version from .NET package representation
  // like "NLog >= 4.5.0"
  function extractNameOperatorVersion(inputStr) {
    if (!inputStr) {
      return null;
    }
    // The name comes first, so the pattern stays anchored: a match attempt from
    // every offset is quadratic on a long name with no operator after it.
    const extractNameOperatorVersion = /^\s*([\w.-]+)\s*([><=!]+)\s*(.*)/;
    let match = inputStr.match(extractNameOperatorVersion);
    if (match) {
      return {
        name: match[1],
        operator: match[2],
        version: match[3],
      };
    }
    match = inputStr.split(" ");
    if (match && match.length === 3) {
      return {
        name: match[1],
        operator: match[2],
        version: match[3],
      };
    }
    return null;
  }

  const pkgList = [];
  const dependenciesList = [];
  let rootPkg = {};
  // This tracks the resolved version of each package name, per target framework
  const pkgNameVersionMap = new Map();

  if (!csProjData) {
    return { pkgList, dependenciesList };
  }
  csProjData = JSON.parse(csProjData);
  const projectPath = csProjData.project?.restore?.projectPath;
  let rootRef;
  if (csProjData.project?.restore?.projectName) {
    // The project's own version as restore evaluated it; "latest" is not a
    // version, so a project without one gets a versionless purl.
    rootPkg = {
      group: "",
      name: csProjData.project.restore.projectName,
      type: "application",
    };
    applyNugetVersion(rootPkg, csProjData.project.version);
    rootRef = rootPkg["bom-ref"];
    pkgList.push(rootPkg);
  }
  const rootPkgDeps = new Set();
  // The package keys of each target by lowercased package id, the first key
  // naming an id winning, built once per target as every declared
  // dependency is looked up in it.
  const targetKeysByFramework = new Map();
  const targetKeyFor = (frameworkTarget, name) => {
    let targetKeys = targetKeysByFramework.get(frameworkTarget);
    if (!targetKeys) {
      targetKeys = new Map();
      for (const targetKey of Object.keys(
        csProjData.targets[frameworkTarget] || {},
      )) {
        const id = targetKey.split("/")[0].toLowerCase();
        if (!targetKeys.has(id)) {
          targetKeys.set(id, targetKey);
        }
      }
      targetKeysByFramework.set(frameworkTarget, targetKeys);
    }
    return targetKeys.get(name.toLowerCase());
  };
  // create root pkg deps
  if (csProjData.targets && csProjData.projectFileDependencyGroups) {
    for (const frameworkTarget in csProjData.projectFileDependencyGroups) {
      for (const dependencyName of csProjData.projectFileDependencyGroups[
        frameworkTarget
      ]) {
        const nameOperatorVersion = extractNameOperatorVersion(dependencyName);
        if (nameOperatorVersion == null) {
          continue;
        }
        // A direct dependency is declared as a constraint (`Moq >= 4.17.6`,
        // `X >= 7.0.0-*`, `[4.0.0, 5.0.0)`), and restore installs one version of
        // each package per target: the edge points at that installed version,
        // whatever the constraint's lower bound says.
        const resolvedTarget = targetKeyFor(
          frameworkTarget,
          nameOperatorVersion.name,
        );
        if (!resolvedTarget) {
          if (DEBUG_MODE) {
            console.log(
              "Unable to match",
              dependencyName,
              "with a target name. The dependency tree will be imprecise.",
            );
          }
          continue;
        }
        const [nameToUse, resolvedKeyVersion] = resolvedTarget.split("/");
        const dpurl = decodeURIComponent(
          build({
            type: "nuget",
            namespace: "" || null,
            name: nameToUse,
            version:
              boundedNugetVersion(resolvedKeyVersion, assetsJsonFile) || null,
          }),
        );
        rootPkgDeps.add(dpurl);
      }
    }
    if (rootRef && rootPkgDeps.size) {
      dependenciesList.push({
        ref: rootRef,
        dependsOn: Array.from(rootPkgDeps).sort(),
      });
    }
  }

  if (csProjData.libraries && csProjData.targets) {
    const lib = csProjData.libraries;
    // The referenced assemblies of a library do not depend on the target
    // framework, so its file list is classified once per library, however
    // many targets list it.
    const packageFilesByLib = new Map();
    // Pass 1: Construct pkgList alone and track name and resolved version
    for (const framework in csProjData.targets) {
      // Kept per framework, not under a key that joins the two: the framework
      // name is scanned text of any length.
      const frameworkVersions = new Map();
      pkgNameVersionMap.set(framework, frameworkVersions);
      for (const rootDep of Object.keys(csProjData.targets[framework])) {
        // if (rootDep.startsWith("runtime")){
        //   continue;
        // }
        const [name, keyVersion] = rootDep.split("/");
        const version = boundedNugetVersion(keyVersion, assetsJsonFile);
        const dpurl = build({
          type: "nuget",
          namespace: "" || null,
          name: name,
          version: version || null,
        });
        const pkg = {
          group: "",
          name: name,
          version: version,
          description: "",
          type: csProjData.targets[framework][rootDep].type,
          purl: dpurl,
          "bom-ref": decodeURIComponent(dpurl),
        };
        if (lib[rootDep]) {
          if (lib[rootDep].sha512) {
            pkg["_integrity"] = `sha512-${lib[rootDep].sha512}`;
          } else if (lib[rootDep].sha256) {
            pkg["_integrity"] = `sha256-${lib[rootDep].sha256}`;
          }
          if (lib[rootDep].files && Array.isArray(lib[rootDep].files)) {
            let packageFiles = packageFilesByLib.get(rootDep);
            if (packageFiles === undefined) {
              const dllFiles = new Set();
              lib[rootDep].files.forEach((f) => {
                if (isReferencedDotnetPackageFile(f)) {
                  dllFiles.add(basename(f.replaceAll("\\", "/")));
                }
              });
              packageFiles = Array.from(dllFiles).join(", ");
              packageFilesByLib.set(rootDep, packageFiles);
            }
            pkg.properties = [
              {
                name: "internal:SrcFile",
                value: assetsJsonFile,
              },
              {
                name: "internal:PackageFiles",
                value: packageFiles,
              },
            ];
          }
        }
        if (assetsJsonFile) {
          pkg.evidence = {
            identity: {
              field: "purl",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: assetsJsonFile,
                },
              ],
            },
          };
        }
        pkgList.push(pkg);
        // NuGet ids are case-insensitive, and a nuspec can spell a dependency
        // differently from the target that names it
        const id = name.toLowerCase();
        if (!frameworkVersions.has(id)) {
          frameworkVersions.set(id, { name, version });
        }
      }
    }
    // Pass 2: Fix the dependency tree
    for (const framework in csProjData.targets) {
      for (const rootDep of Object.keys(csProjData.targets[framework])) {
        const depList = new Set();
        const [name, keyVersion] = rootDep.split("/");
        const dpurl = decodeURIComponent(
          build({
            type: "nuget",
            namespace: "" || null,
            name: name,
            version: boundedNugetVersion(keyVersion, assetsJsonFile) || null,
          }),
        );
        const dependencies =
          csProjData.targets[framework][rootDep].dependencies;
        if (dependencies) {
          for (const p of Object.keys(dependencies)) {
            // This condition is not required for assets json that are well-formed.
            const target = pkgNameVersionMap
              .get(framework)
              ?.get(p.toLowerCase());
            if (!target?.version) {
              continue;
            }
            const ipurl = build({
              type: "nuget",
              namespace: "" || null,
              name: target.name,
              version: target.version,
            });
            depList.add(ipurl);
          }
        }
        dependenciesList.push({
          ref: dpurl,
          dependsOn: Array.from(depList).sort(),
        });
      }
    }
  }
  return {
    pkgList,
    dependenciesList,
    projectPath,
    outputPath: csProjData.project?.restore?.outputPath,
    projectIdentity: rootRef
      ? { name: rootPkg.name, version: rootPkg.version }
      : undefined,
  };
}

/**
 * Parse a .NET packages.lock.json file and return the package list, dependency tree,
 * and list of direct/root dependencies.
 *
 * @param {string} csLockData Raw JSON string of the packages.lock.json file
 * @param {string} pkgLockFile Path to the packages.lock.json file, used for evidence properties
 * @returns {{ pkgList: Object[], dependenciesList: Object[], rootList: Object[], projectRefs: Map<string, string>|undefined }}
 *   `projectRefs` maps the bom-ref of each entry of type `Project` to the
 *   lowercased name of the project it stands for
 */
export function parseCsPkgLockData(csLockData, pkgLockFile) {
  const pkgList = [];
  const dependenciesList = [];
  const rootList = [];
  let pkg = null;
  if (!csLockData) {
    return {
      pkgList,
      dependenciesList,
      rootList,
    };
  }
  const assetData = JSON.parse(csLockData);
  if (!assetData?.dependencies) {
    return {
      pkgList,
      dependenciesList,
      rootList,
    };
  }
  // Each target's package ids, lowercased, and the runtime-specific targets of
  // each framework, built once: looking them up per dependency would cost the
  // product of the package and dependency counts.
  const targetNames = Object.keys(assetData.dependencies);
  const sectionIndexes = new Map();
  const runtimeTargets = new Map();
  const projectRefs = new Map();
  for (const target of targetNames) {
    const section = assetData.dependencies[target];
    if (!section || typeof section !== "object") {
      continue;
    }
    const index = new Map();
    for (const name of Object.keys(section)) {
      const lowerName = name.toLowerCase();
      if (!index.has(lowerName)) {
        index.set(lowerName, name);
      }
    }
    sectionIndexes.set(target, { index, section });
    const slash = target.indexOf("/");
    if (slash !== -1) {
      const framework = target.slice(0, slash);
      if (!runtimeTargets.has(framework)) {
        runtimeTargets.set(framework, []);
      }
      runtimeTargets.get(framework).push(target);
    }
  }
  for (const aversion of targetNames) {
    if (!sectionIndexes.has(aversion)) {
      continue;
    }
    for (const alib of Object.keys(assetData.dependencies[aversion])) {
      const libData = assetData.dependencies[aversion][alib];
      const purl = build({
        type: "nuget",
        namespace: "" || null,
        name: alib,
        version: boundedNugetVersion(libData.resolved, pkgLockFile) || null,
      });
      pkg = {
        group: "",
        name: alib,
        version: boundedNugetVersion(libData.resolved, pkgLockFile),
        purl,
        "bom-ref": decodeURIComponent(purl),
        _integrity: libData.contentHash
          ? `sha512-${libData.contentHash}`
          : undefined,
        properties: [
          {
            name: "internal:SrcFile",
            value: pkgLockFile,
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
                value: pkgLockFile,
              },
            ],
          },
        },
      };
      pkgList.push(pkg);
      if (["Direct", "Project"].includes(libData.type)) {
        rootList.push(pkg);
      }
      if (libData.type === "Project") {
        projectRefs.set(pkg["bom-ref"], alib.toLowerCase());
      }
      const dependsOn = new Set();
      if (libData.dependencies) {
        const aversionNoRuntime = aversion.split("/")[0];
        // The entry for a dependency: in this target, the target without its
        // runtime identifier, or a runtime-specific target of the same
        // framework. Package ids are case-insensitive, and the lock file writes
        // a dependency the way the depending package's nuspec spells it. See
        // #930 and #937.
        const sections = [
          sectionIndexes.get(aversion),
          sectionIndexes.get(aversionNoRuntime),
          ...(runtimeTargets.get(aversionNoRuntime) || []).map((target) =>
            sectionIndexes.get(target),
          ),
        ].filter(Boolean);
        const entryFor = (name) => {
          const lowerName = name.toLowerCase();
          for (const { index, section } of sections) {
            const key = index.get(lowerName);
            if (key !== undefined) {
              return { name: key, entry: section[key] };
            }
          }
          return undefined;
        };
        for (const adep of Object.keys(libData.dependencies)) {
          const found = entryFor(adep);
          let depName;
          let depVersion;
          if (found?.entry?.type === "Project") {
            depName = found.name;
          } else if (found?.entry?.resolved) {
            depName = found.name;
            depVersion = boundedNugetVersion(found.entry.resolved, pkgLockFile);
          } else {
            // The dependency value is the declared range (`[6.0.0, )`), which
            // names no package version: without a resolved entry there is no
            // component to point at.
            if (DEBUG_MODE) {
              console.warn(
                `Unable to find the resolved version for ${adep} ${aversion}. The dependency tree will be imprecise.`,
              );
            }
            continue;
          }
          const adpurl = build({
            type: "nuget",
            namespace: "" || null,
            name: depName,
            version: depVersion || null,
          });
          dependsOn.add(decodeURIComponent(adpurl));
        }
      }
      dependenciesList.push({
        ref: decodeURIComponent(purl),
        dependsOn: [...dependsOn].sort(),
      });
    }
  }
  return {
    pkgList,
    dependenciesList,
    rootList,
    projectRefs,
  };
}

/**
 * Parse a Paket dependency manager lock file (paket.lock) and return the package list
 * and dependency tree.
 *
 * @param {string} paketLockData Raw text contents of the paket.lock file
 * @param {string} pkgLockFile Path to the paket.lock file, used for evidence properties
 * @returns {{ pkgList: Object[], dependenciesList: Object[] }}
 */
export function parsePaketLockData(paketLockData, pkgLockFile) {
  const pkgList = [];
  const dependenciesList = [];
  const dependenciesMap = {};
  // Resolved versions by group name and then package name: the group name is
  // scanned text of any length, so no key joins it to a package name.
  const pkgNameVersionMap = new Map();
  let group = null;
  let pkg = null;
  if (!paketLockData) {
    return { pkgList, dependenciesList };
  }

  const packages = paketLockData.split("\n");
  const groupRegex = /^GROUP\s(\S*)$/;
  const pkgRegex = /^\s{4}([\w.-]+) \(((?=.*?\.)[\w.-]+)\)/;
  const depRegex = /^\s{6}([\w.-]+) \([><= \w.-]+\)/;

  // Gather all packages
  packages.forEach((l) => {
    let match = l.match(groupRegex);
    if (match) {
      group = match[1];
      return;
    }

    match = l.match(pkgRegex);
    if (match) {
      const name = match[1];
      const version = boundedNugetVersion(match[2], pkgLockFile);
      const purl = build({
        type: "nuget",
        namespace: "" || null,
        name: name,
        version: version || null,
      });
      pkg = {
        group: "",
        name,
        version,
        purl,
        "bom-ref": decodeURIComponent(purl),
        properties: [
          {
            name: "internal:SrcFile",
            value: pkgLockFile,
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
                value: pkgLockFile,
              },
            ],
          },
        },
      };
      pkgList.push(pkg);
      dependenciesMap[purl] = new Set();
      let groupVersions = pkgNameVersionMap.get(group);
      if (!groupVersions) {
        groupVersions = new Map();
        pkgNameVersionMap.set(group, groupVersions);
      }
      groupVersions.set(name, version);
    }
  });

  let purl = null;
  group = null;

  // Construct the dependency tree
  packages.forEach((l) => {
    let match = l.match(groupRegex);
    if (match) {
      group = match[1];
      return;
    }

    match = l.match(pkgRegex);
    if (match) {
      const pkgName = match[1];
      const pkgVersion = boundedNugetVersion(match[2], pkgLockFile);
      purl = decodeURIComponent(
        build({
          type: "nuget",
          namespace: "" || null,
          name: pkgName,
          version: pkgVersion || null,
        }),
      );
      return;
    }

    match = l.match(depRegex);
    if (match) {
      const depName = match[1];
      const depVersion = pkgNameVersionMap.get(group)?.get(depName);
      const dpurl = decodeURIComponent(
        build({
          type: "nuget",
          namespace: "" || null,
          name: depName,
          version: depVersion || null,
        }),
      );
      dependenciesMap[purl].add(dpurl);
    }
  });

  for (const ref in dependenciesMap) {
    dependenciesList.push({
      ref: ref,
      dependsOn: Array.from(dependenciesMap[ref]).sort(),
    });
  }

  return {
    pkgList,
    dependenciesList,
  };
}
