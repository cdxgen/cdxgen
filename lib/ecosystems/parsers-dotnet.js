import { readFileSync } from "node:fs";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  posix,
  resolve,
  win32,
} from "node:path";

import { build } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  isSensitiveEnvironmentVariableName,
} from "../core/activity.js";
import { DOTNET_CMD } from "../core/env.js";
import { isScanFile, safeExistsSync, safeSpawnSync } from "../core/fs.js";
import {
  isExistingPathInsideProject,
  isPathInsideProject,
} from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { isWin } from "../core/paths.js";
import { readZipEntry } from "../inventory/deps.js";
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
 * The path, on this machine, of the project file a project.assets.json belongs to.
 *
 * Restore records the project file and the directory it wrote the assets file
 * to (`outputPath`) as absolute paths on the machine that ran it, which can be
 * a CI agent, a container, another operating system, or this tree reached
 * through another path. Where the project file sits relative to that
 * directory does not change when the tree moves, so the project file is that
 * offset applied to the directory the assets file is in. An assets file that
 * records no output path is taken to be in its project's `obj/`. The recorded
 * path itself is used only when no offset can be worked out, as when restore
 * wrote to another drive than the project's.
 *
 * Nothing is read from disk: the name is spelled as restore recorded it, which
 * can differ in case from the file a case-insensitive file system holds.
 *
 * @param {string} assetsFile project.assets.json path
 * @param {string} [projectPath] Project file restore recorded
 * @param {string} [outputPath] Directory restore recorded writing the assets file to
 * @returns {string|undefined} Project file path, or undefined when none can be named
 */
export function dotnetRestoredProjectFile(assetsFile, projectPath, outputPath) {
  if (!assetsFile || typeof projectPath !== "string" || !projectPath.trim()) {
    return undefined;
  }
  // Read the recorded paths the way the machine that wrote them would
  const recorded =
    win32.isAbsolute(projectPath) && !posix.isAbsolute(projectPath)
      ? win32
      : posix;
  const assetsDir = dirname(resolve(assetsFile));
  let offset;
  if (typeof outputPath === "string" && outputPath.trim()) {
    const relativePath = recorded.relative(outputPath, projectPath);
    // Across two drives there is no relative path, only the recorded one
    if (!recorded.isAbsolute(relativePath)) {
      offset = relativePath.split(recorded.sep);
    }
  } else if (basename(assetsDir) === "obj") {
    offset = ["..", recorded.basename(projectPath)];
  }
  // The offset must end at a file, not at the output directory or a parent
  const fileName = offset?.at(-1);
  if (fileName && fileName !== "." && fileName !== "..") {
    return resolve(assetsDir, ...offset);
  }
  return isAbsolute(projectPath) ? resolve(projectPath) : undefined;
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
    if (nuspecData.charCodeAt(0) === 65533) {
      console.log(`Unable to parse ${nupkgFile} in utf-8 mode`);
    } else {
      console.log(
        "Unable to parse this package. Tried utf-8 and ucs2 encoding.",
      );
    }
  }
  if (!npkg) {
    return {
      pkgList,
      dependenciesMap,
      dependencyRanges,
    };
  }
  const m = npkg.metadata;
  pkg.name = m.id._;
  pkg.version = boundedNugetVersion(m.version._, nupkgFile);
  pkg.description = m.description._;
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
  let packages = xml2js(pkgData, {
    compact: true,
    alwaysArray: true,
    spaces: 4,
    textKey: "_",
    attributesKey: "$",
    commentKey: "value",
  }).packages;
  if (!packages || packages.length === 0) {
    return pkgList;
  }
  packages = packages[0].package;
  for (const i in packages) {
    const p = packages[i].$;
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

/**
 * Where a props file imports the one above it, relative to what it defines
 * itself: MSBuild evaluates in document order, so this decides which wins.
 *
 * @param {string} data Text of the props file
 * @param {string} fileName Name of the props file
 * @returns {"first"|"last"|"mixed"} Position of the import
 */
function importPosition(data, fileName) {
  let text = "";
  let from = 0;
  for (;;) {
    const opening = data.indexOf("<!--", from);
    if (opening < 0) {
      text += data.slice(from);
      break;
    }
    text += data.slice(from, opening);
    const closing = data.indexOf("-->", opening + 4);
    if (closing < 0) {
      break;
    }
    from = closing + 3;
  }
  const firstImport = text.indexOf("<Import ");
  if (firstImport < 0) {
    return "mixed";
  }
  const marks = [
    text.indexOf("GetPathOfFileAbove", firstImport),
    text.indexOf("GetDirectoryNameOfFileAbove", firstImport),
    text.indexOf(fileName, firstImport),
  ].filter((index) => index >= 0);
  if (!marks.length) {
    return "mixed";
  }
  const at = Math.min(...marks);
  const groups = ["<PropertyGroup", "<ItemGroup", "<Choose"];
  if (
    groups.every((tag) => {
      const index = text.indexOf(tag);
      return index < 0 || index > at;
    })
  ) {
    return "first";
  }
  return groups.every((tag) => text.lastIndexOf(tag) < at) ? "last" : "mixed";
}

/**
 * Read what a props file contributes to the projects that import it.
 *
 * @param {string} propsFile Props file
 * @returns {Object} Its properties (lowercased name to the set of values),
 *          package items and imports; all empty when it cannot be parsed
 */
function readPropsFile(propsFile) {
  const contents = {
    file: propsFile,
    properties: new Map(),
    packageReferences: [],
    globalReferences: [],
    packageVersions: [],
    imports: [],
    importPosition: "mixed",
  };
  let project;
  let data;
  try {
    data = readFileSync(propsFile, { encoding: "utf-8" });
    project = xml2js(data, {
      compact: true,
      spaces: 4,
      alwaysArray: true,
      textKey: "_",
      attributesKey: "$",
      commentKey: "value",
    }).Project?.[0];
  } catch (_e) {
    console.log(`Unable to parse ${propsFile} with utf-8 encoding!`);
  }
  if (!project) {
    return contents;
  }
  const thisDirectory = `${dirname(resolve(propsFile))}/`;
  for (const group of msbuildGroups(project, "PropertyGroup")) {
    for (const key of Object.keys(group)) {
      let text = key === "$" ? undefined : propertyGroupText(group, key);
      if (text === undefined) {
        continue;
      }
      const name = key.toLowerCase();
      // Only the file that states a path knows what this property means there
      if (name === "artifactspath") {
        text = text.replace(
          /\$\(MSBuildThisFileDirectory\)/gi,
          () => thisDirectory,
        );
      }
      if (!contents.properties.has(name)) {
        contents.properties.set(name, new Set());
      }
      contents.properties.get(name).add(text);
    }
  }
  const readItem = (element) => ({
    include: element?.$?.Include,
    update: element?.$?.Update,
    version: itemMetadata(element, "Version"),
    versionOverride: itemMetadata(element, "VersionOverride"),
    srcFile: propsFile,
  });
  const topLevelGroups = new Set(project.ItemGroup);
  for (const group of msbuildGroups(project, "ItemGroup")) {
    // A condition such as "only in test projects" is not evaluated, so what it
    // guards is not taken for a package of every project below the file.
    const always = (element) =>
      topLevelGroups.has(group) &&
      !group.$?.Condition &&
      !element?.$?.Condition;
    for (const element of (group.PackageReference || []).filter(always)) {
      contents.packageReferences.push(readItem(element));
    }
    for (const element of (group.GlobalPackageReference || []).filter(always)) {
      contents.globalReferences.push(readItem(element));
    }
    for (const element of group.PackageVersion || []) {
      contents.packageVersions.push(readItem(element));
    }
  }
  contents.imports = (project.Import || [])
    .map((element) => element?.$?.Project)
    .filter((value) => typeof value === "string");
  contents.importPosition = importPosition(data, basename(propsFile));
  return contents;
}

// What the props walks of one scan have read, per cache object. Held beside the
// caller's cache rather than in it, as that one is keyed by props file.
const propsStates = new WeakMap();

function propsState(cache) {
  let state = propsStates.get(cache);
  if (!state) {
    state = { nearest: new Map(), files: new Map(), chains: new Map() };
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
 * The props file of the same name that a props file imports from a directory
 * above it: through GetPathOfFileAbove or GetDirectoryNameOfFileAbove, or by a
 * literal relative path.
 *
 * @param {Object} contents Props file read by {@link readPropsFile}
 * @param {Object} state Walk state of the scan
 * @param {string} scanDir Directory being scanned
 * @returns {string|null} The imported file, or null
 */
function importedParentProps(contents, state, scanDir) {
  const dir = dirname(contents.file);
  const fileName = basename(contents.file);
  const lowerName = fileName.toLowerCase();
  for (const project of contents.imports) {
    const lower = project.toLowerCase();
    if (
      lower.includes("getpathoffileabove") ||
      lower.includes("getdirectorynameoffileabove")
    ) {
      const parent = dirname(dir);
      if (
        parent !== dir &&
        (lower.includes(lowerName) || lower.includes("$(msbuildthisfile)"))
      ) {
        return findPropsAbove(parent, fileName, state, scanDir);
      }
      continue;
    }
    let literal = project.trim();
    const prefix = "$(msbuildthisfiledirectory)";
    if (literal.toLowerCase().startsWith(prefix)) {
      literal = literal.slice(prefix.length);
    }
    literal = literal.replaceAll("\\", "/");
    if (literal.includes("$(") || isAbsolute(literal)) {
      continue;
    }
    const target = resolve(dir, literal);
    const targetDir = dirname(target);
    if (
      basename(target).toLowerCase() === lowerName &&
      targetDir !== dir &&
      isPathInsideProject(dir, targetDir) &&
      fileAbove(target, scanDir, targetDir).found
    ) {
      return target;
    }
  }
  return null;
}

/**
 * Combine a props file with what the file it imports contributes.
 *
 * @param {Object} child The importing file
 * @param {Object} [parent] Combined contents of the imported file
 * @returns {Object} Combined contents
 */
function mergeProps(child, parent) {
  const properties = new Map(parent?.properties);
  const parentWins = child.importPosition === "last";
  let artifactsPathFile = parent?.artifactsPathFile;
  for (const [name, values] of child.properties) {
    const inherited = properties.get(name);
    if (inherited && parentWins) {
      continue;
    }
    // Which definition is evaluated last is unknown: both stay candidates
    properties.set(
      name,
      inherited && child.importPosition === "mixed"
        ? new Set([...inherited, ...values])
        : values,
    );
    if (name === "artifactspath") {
      artifactsPathFile = child.file;
    }
  }
  const combine = (ownItems, inheritedItems) => {
    const items = new Map(inheritedItems);
    const ownIncludes = new Map();
    for (const item of ownItems) {
      const id = item.include || item.update;
      if (typeof id !== "string" || !id) {
        continue;
      }
      const key = id.toLowerCase();
      const known = items.get(key);
      if (parentWins && inheritedItems?.has(key)) {
        continue;
      }
      if (item.include) {
        // One file can include a package under several conditions. Which one
        // holds is unknown, so versions that disagree are both left out.
        const earlier = ownIncludes.get(key);
        const merged =
          earlier &&
          (earlier.version !== item.version ||
            earlier.versionOverride !== item.versionOverride)
            ? { ...item, version: undefined, versionOverride: undefined }
            : item;
        ownIncludes.set(key, merged);
        items.set(key, merged);
      } else if (known) {
        items.set(key, {
          ...known,
          version: item.version ?? known.version,
          versionOverride: item.versionOverride ?? known.versionOverride,
        });
      }
    }
    return items;
  };
  // Update is the documented way to change a version declared by an imported
  // props file, and is as authoritative as Include for a central version.
  const versions = new Map(parent?.packageVersions);
  for (const item of child.packageVersions) {
    const id = item.include || item.update;
    if (
      typeof id !== "string" ||
      !boundedNugetVersion(item.version, child.file)
    ) {
      continue;
    }
    const key = id.toLowerCase();
    if (!(parentWins && parent?.packageVersions.has(key))) {
      versions.set(key, item.version);
    }
  }
  return {
    properties,
    artifactsPathFile,
    packageReferences: combine(
      child.packageReferences,
      parent?.packageReferences,
    ),
    globalReferences: combine(child.globalReferences, parent?.globalReferences),
    packageVersions: versions,
  };
}

/**
 * The combined contents of a props file and of every file above it that it
 * imports.
 *
 * @param {string} propsFile Nearest props file
 * @param {Object} state Walk state of the scan
 * @param {string} scanDir Directory being scanned
 * @returns {Object} Combined contents
 */
function propsChain(propsFile, state, scanDir) {
  let combined = state.chains.get(propsFile);
  if (combined) {
    return combined;
  }
  // Each import leads strictly upwards, so the chain ends
  const chain = [];
  let next = propsFile;
  while (next && !state.chains.has(next)) {
    if (!state.files.has(next)) {
      state.files.set(next, readPropsFile(next));
    }
    const contents = state.files.get(next);
    chain.push(contents);
    next = importedParentProps(contents, state, scanDir);
  }
  combined = next ? state.chains.get(next) : undefined;
  for (let index = chain.length - 1; index >= 0; index--) {
    combined = mergeProps(chain[index], combined);
    state.chains.set(chain[index].file, combined);
  }
  return combined;
}

/**
 * The settings MSBuild imports for a project from the nearest props file of a
 * name, beside the project or above it. A file further up counts only when the
 * nearer one imports it. The walk and its limits are those of
 * {@link getCentralPackageVersions}.
 *
 * @param {string} projFile Project file
 * @param {string} fileName `Directory.Build.props` or `Directory.Packages.props`
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned. Defaults to the directory
 *        of the project file.
 * @returns {{file: string, properties: Object, artifactsPathFile: (string|undefined),
 *          packageReferences: Object[], globalReferences: Object[]}|undefined}
 *          `properties` maps lowercased names to their candidate values. Undefined
 *          when no such file applies.
 */
export function getImportedProps(
  projFile,
  fileName,
  cache = {},
  scanRoot = undefined,
) {
  if (!projFile) {
    return undefined;
  }
  const state = propsState(cache);
  const projectDir = dirname(resolve(projFile));
  const scanDir = scanRoot ? resolve(scanRoot) : projectDir;
  const file = findPropsAbove(projectDir, fileName, state, scanDir);
  if (!file) {
    return undefined;
  }
  const combined = propsChain(file, state, scanDir);
  combined.settings ??= {
    properties: Object.fromEntries(
      Array.from(combined.properties, ([name, values]) => [name, [...values]]),
    ),
    artifactsPathFile: combined.artifactsPathFile,
    packageReferences: [...combined.packageReferences.values()],
    globalReferences: [...combined.globalReferences.values()],
  };
  return { file, ...combined.settings };
}

function statesFalse(values) {
  return Boolean(values?.some((value) => value.toLowerCase() === "false"));
}

/**
 * The packages a project gets without naming them: PackageReference items of
 * its Directory.Build.props and GlobalPackageReference items of its
 * Directory.Packages.props. Items under a condition are left out. Restore output
 * and lock files already list them, so this is for a project that has neither.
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
  const extension = extname(projFile || "").toLowerCase();
  if (![".csproj", ".vbproj", ".fsproj"].includes(extension)) {
    return [];
  }
  const build = getImportedProps(
    projFile,
    "Directory.Build.props",
    cache,
    scanRoot,
  );
  const packages = getImportedProps(
    projFile,
    "Directory.Packages.props",
    cache,
    scanRoot,
  );
  const managed = [build, packages].every(
    (props) => !statesFalse(props?.properties.managepackageversionscentrally),
  );
  return [
    ...(build?.packageReferences || []),
    ...((managed && packages?.globalReferences) || []),
  ];
}

/**
 * The project.assets.json of a project built with the artifacts output layout,
 * where restore writes to `artifacts/obj/<project>/` beside
 * Directory.Build.props, or below ArtifactsPath.
 *
 * The caller still has to check that the file names this project.
 *
 * @param {string} projFile Project file
 * @param {Object} [cache] Per-scan cache
 * @param {string} [scanRoot] Directory being scanned
 * @returns {string|undefined} The assets file, or undefined when the layout
 *          does not apply, its path cannot be told, or there is no such file
 */
export function dotnetArtifactsAssetsFile(
  projFile,
  cache = {},
  scanRoot = undefined,
) {
  const props = getImportedProps(
    projFile,
    "Directory.Build.props",
    cache,
    scanRoot,
  );
  // ArtifactsPath alone turns the layout on
  const enabled =
    props?.properties.useartifactsoutput ||
    (props?.properties.artifactspath && ["true"]);
  if (!enabled?.every((value) => value.toLowerCase() === "true")) {
    return undefined;
  }
  const projectDir = dirname(resolve(projFile));
  let root = dirname(props.file);
  let artifactsDir = join(root, "artifacts");
  const declared = props.properties.artifactspath;
  if (declared) {
    const path = declared[0].replaceAll("\\", "/");
    if (
      declared.length !== 1 ||
      path.includes("$(") ||
      (win32.isAbsolute(path) && !isAbsolute(path))
    ) {
      return undefined;
    }
    artifactsDir = resolve(projectDir, path);
    root = dirname(props.artifactsPathFile);
  }
  const assetsFile = join(
    artifactsDir,
    "obj",
    basename(projFile, extname(projFile)),
    "project.assets.json",
  );
  const scanDir = scanRoot ? resolve(scanRoot) : projectDir;
  const inScan = isPathInsideProject(assetsFile, scanDir);
  if (
    !isPathInsideProject(assetsFile, root) ||
    !(inScan || (isAllowedPath(assetsFile) && isAllowedRealPath(assetsFile))) ||
    !isScanFile(assetsFile, root)
  ) {
    return undefined;
  }
  return assetsFile;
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
  return centralVersionsOf(mergeProps(readPropsFile(propsFile)));
}

/**
 * The central versions a combined Directory.Packages.props declares. A project
 * can keep the file around with central management switched off, in which case
 * the PackageVersion entries are inert. An absent property is treated as
 * enabled.
 *
 * @param {Object} combined Contents from {@link mergeProps}
 * @returns {Object} Map of lowercased package id to version
 */
function centralVersionsOf(combined) {
  const managed = combined.properties.get("managepackageversionscentrally");
  if (statesFalse(managed && [...managed])) {
    return {};
  }
  return Object.fromEntries(combined.packageVersions);
}

/**
 * Method to collect the versions declared by NuGet Central Package Management for a
 * given project file, by walking up to the nearest Directory.Packages.props.
 *
 * MSBuild imports the first Directory.Packages.props found while walking up from the
 * project directory, and that file is often at the repository root - above the
 * directory cdxgen was invoked with. The walk therefore deliberately continues past
 * the scan root rather than stopping at it. A file further up counts only when
 * the nearer one imports it.
 *
 * Above the scan root the walk is still bound by the allowed paths
 * (CDXGEN_ALLOWED_PATHS / CDXGEN_SERVER_ALLOWED_PATHS): it ends at the first
 * directory they do not cover, so a scan of an allowed directory returns no
 * versions from a props file the operator kept out of reach. The scanned tree
 * itself is always read, as a cloned repository is not in that list. A props
 * file that is not a regular file, or that links out of the scanned tree (above
 * it, out of its own directory), is passed over like a missing one.
 *
 * @param {String} projFile Path to a .csproj like project file
 * @param {Object} cache Optional per-scan cache keyed by props file path, so that a
 *        repository with many projects parses each props file once. The directories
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
  const state = propsState(cache);
  const projectDir = dirname(resolve(projFile));
  const scanDir = scanRoot ? resolve(scanRoot) : projectDir;
  const propsFile = findPropsAbove(
    projectDir,
    "Directory.Packages.props",
    state,
    scanDir,
  );
  if (!propsFile) {
    state.none ??= {};
    return state.none;
  }
  if (!Object.hasOwn(cache, propsFile)) {
    cache[propsFile] = centralVersionsOf(propsChain(propsFile, state, scanDir));
  }
  return cache[propsFile];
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
      console.log(`Unable to parse ${f} with utf-8 encoding!`);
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
 * The `<PackageReference Update="...">` and `Remove` items of a project, keyed
 * by lowercased package id.
 *
 * @param {Object[]} itemGroups Item groups of the project
 * @returns {{updates: Map<string, {version: Set<string>, versionOverride: Set<string>}>,
 *          removed: Set<string>}} The changes
 */
function packageReferenceChanges(itemGroups) {
  const updates = new Map();
  const removed = new Set();
  for (const group of itemGroups) {
    for (const element of group.PackageReference || []) {
      const { Update, Remove } = element?.$ || {};
      if (typeof Remove === "string") {
        removed.add(Remove.toLowerCase());
      }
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
  return { updates, removed };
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
 * @param {Object[]} [inheritedReferences] Packages the project gets from props files
 *        without naming them. See {@link getInheritedPackageReferences}.
 *
 * @returns {Object} Containing parent component, package, dependencies, and the
 *   `$(Name)` version labels left unresolved without msbuild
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
  inheritedReferences = [],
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
    console.log(`Unable to parse ${projFile} with utf-8 encoding!`);
  }
  if (!projects || projects.length === 0) {
    return pkgList;
  }
  const project = projects[0];
  const restoredName = (name) => restoredNames[name.toLowerCase()] || name;
  const resolvedVersion = (name) =>
    lookupNugetVersion(pkgNameVersions, name) ||
    lookupNugetVersion(centralVersions, name) ||
    lookupNugetVersion(fallbackVersions, name);
  // `$(Name)` version labels: the project's own properties, then the props
  // files that can apply to it, then (only for what neither settles) one
  // msbuild evaluation of the project.
  const ownProperties = projectOwnProperties(project);
  const labelOf = (version) => version?.match(/^\$\((.*)\)$/)?.[1];
  const staticLabelValue = (label) => {
    const own = ownProperties.get(label.toLowerCase());
    if (own !== undefined) {
      return own ?? undefined;
    }
    return pkgVersionLabelCandidates[label]?.length === 1
      ? pkgVersionLabelCandidates[label][0]
      : undefined;
  };
  let msbuildValues = {};
  const unresolved = new Set();
  const itemGroups = msbuildGroups(project, "ItemGroup");
  const propertyGroups = msbuildGroups(project, "PropertyGroup");
  const { updates, removed } = packageReferenceChanges(itemGroups);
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
  const includedIds = new Set();
  const references = [];
  for (const item of itemGroups) {
    for (const element of item.PackageReference || []) {
      const include = element?.$?.Include;
      if (include && !include.includes(".csproj")) {
        includedIds.add(include.toLowerCase());
        references.push({ include, element });
      }
    }
  }
  const inherited = [];
  for (const reference of inheritedReferences) {
    const { include } = reference;
    const id = include?.toLowerCase();
    if (
      !id ||
      include.includes("$(") ||
      includedIds.has(id) ||
      removed.has(id)
    ) {
      continue;
    }
    includedIds.add(id);
    inherited.push({
      include,
      element: {
        $: {
          Version: reference.version,
          VersionOverride: reference.versionOverride,
        },
      },
      srcFile: reference.srcFile,
    });
  }
  for (const { include, element } of references.concat(inherited)) {
    const label = labelOf(declaredVersion(include, element));
    if (label && staticLabelValue(label) === undefined) {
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
  const addPackageReference = ({ include, element, srcFile = projFile }) => {
    const pkg = { group: "" };
    pkg.name = restoredName(include);
    // Under central package management a PackageReference carries no Version at
    // all, and VersionOverride is the documented way for a project to opt out of
    // the central version, so it wins over everything else. Otherwise the version
    // this project restored is more precise than a central declaration that may
    // be a floating range.
    pkg.version =
      declaredVersion(include, element) || resolvedVersion(pkg.name);
    const versionLabel = labelOf(pkg.version);
    if (versionLabel) {
      // Prioritizing correctness over completeness: a label with more than one
      // candidate value across the applicable props files stays unresolved.
      const labelValue = Object.hasOwn(msbuildValues, versionLabel)
        ? msbuildValues[versionLabel]
        : staticLabelValue(versionLabel);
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
  if (itemGroups.length) {
    for (const item of itemGroups) {
      // .net core use PackageReference
      for (const element of item.PackageReference || []) {
        const include = element?.$?.Include;
        if (include && !include.includes(".csproj")) {
          addPackageReference({ include, element });
        }
      }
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
 * @returns {{ pkgList: Object[], dependenciesList: Object[], rootList: Object[] }}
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
