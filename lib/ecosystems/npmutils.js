import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";

import { build, Purl } from "@cdxgen/cdx-purl";
import { clean } from "semver";

import { readRegularTextFile } from "../core/boundedFile.js";
import { isScanFile } from "../core/fs.js";
import { sanitizeBomReferenceUrl } from "../core/propertySanitizer.js";
import { parsePurlLoose } from "../inventory/purl.js";
import { toLicenseChoice } from "../inventory/spdx.js";
import { parseNpmrc, parseNpmrcFromEnv } from "../parsers/npmrc.js";

const npmPackageHydrationFields = [
  "author",
  "bin",
  "bugs",
  "contributors",
  "deprecated",
  "description",
  "funding",
  "homepage",
  "keywords",
  "license",
  // Legacy plural form kept by long-lived packages such as fuzzy 0.1.3: the
  // manifest carries `licenses` instead of `license` (issue 4466).
  "licenses",
  "repository",
];

function addComponentProperty(component, name, value) {
  if (value === undefined || value === null || value === "" || !component) {
    return;
  }
  component.properties = component.properties || [];
  if (
    component.properties.some(
      (property) => property.name === name && property.value === value,
    )
  ) {
    return;
  }
  component.properties.push({
    name,
    value,
  });
}

function isWindowsAbsolutePath(value) {
  return /^[a-zA-Z]:[\\/]/.test(value) || value.startsWith("\\\\");
}

/**
 * Marks an npm component as development-only.
 *
 * @param {object} pkg Component object to annotate
 * @returns {void}
 */
export function setNpmDevelopmentProperty(pkg) {
  if (!pkg.properties) {
    pkg.properties = [];
  }
  if (
    !pkg.properties.some((property) => {
      return property.name === "cdx:npm:package:development";
    })
  ) {
    pkg.properties.push({
      name: "cdx:npm:package:development",
      value: "true",
    });
  }
}

// The lockfiles whose parsers leave the scope out only for a package that is
// used at runtime. deno.lock is not one of them: it does not record which
// packages are for development.
const NPM_SCOPE_LOCKFILE_PATTERN =
  /(?:^|[\\/])(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/;

// The properties that say a package is not a plain runtime dependency.
const NPM_USAGE_PROPERTIES = [
  "cdx:npm:package:development",
  "cdx:npm:package:optional",
  "cdx:npm:package:peer",
  "cdx:npm:package:type-only",
];

function hasNpmProperty(pkg, propertyName) {
  return Boolean(
    pkg.properties?.some((property) => property?.name === propertyName),
  );
}

/**
 * Whether a component stands for a package that a project uses at runtime. A
 * scope of "required" says so. A missing scope says so only on a component
 * read from a lockfile, because other collectors leave it out without knowing
 * how the package is used. A development package that the sources import is
 * scoped "required" too, and its development property tells it apart.
 *
 * @param {object} pkg Component to inspect
 * @returns {boolean} True for a runtime copy
 */
function isNpmRuntimeCopy(pkg) {
  if (hasNpmProperty(pkg, "cdx:npm:package:development")) {
    return false;
  }
  if (pkg.scope) {
    return pkg.scope === "required";
  }
  return Boolean(
    pkg.properties?.some(
      (property) =>
        (property?.name === "internal:SrcFile" &&
          NPM_SCOPE_LOCKFILE_PATTERN.test(property.value)) ||
        property?.name === "cdx:bun:resolvedAtScan",
    ),
  );
}

/**
 * Reconciles the copies of one npm package version before trimComponents
 * merges them, since that keeps the scope of the first copy and the properties
 * of all of them. When any copy is used at runtime, the others lose the
 * "optional" scope, and the "excluded" scope of a type-only import. The
 * development, optional, peer and type-only properties then each stay only if
 * every copy has them. Copies of a package that nothing uses at runtime are
 * left as they are, and so are components of other ecosystems. No copy is
 * removed.
 *
 * @param {object[]} components Components of any kind, updated in place
 * @returns {void}
 */
export function reconcileNpmRuntimeCopies(components) {
  const copiesByPurl = new Map();
  for (const component of components) {
    const key = component?.purl?.toLowerCase();
    if (!key?.startsWith("pkg:npm/")) {
      continue;
    }
    const copies = copiesByPurl.get(key);
    if (copies) {
      copies.push(component);
    } else {
      copiesByPurl.set(key, [component]);
    }
  }
  for (const copies of copiesByPurl.values()) {
    if (copies.length < 2 || !copies.some(isNpmRuntimeCopy)) {
      continue;
    }
    const runtimeScope = copies.some(
      (pkg) => pkg.scope === "required" && isNpmRuntimeCopy(pkg),
    )
      ? "required"
      : undefined;
    const droppedProperties = new Set(
      NPM_USAGE_PROPERTIES.filter(
        (propertyName) =>
          !copies.every((pkg) => hasNpmProperty(pkg, propertyName)),
      ),
    );
    for (const pkg of copies) {
      if (
        pkg.scope === "optional" ||
        (pkg.scope === "excluded" &&
          hasNpmProperty(pkg, "cdx:npm:package:type-only"))
      ) {
        pkg.scope = runtimeScope;
      }
      if (pkg.properties) {
        // A new array, so that a list another component shares is not changed.
        pkg.properties = pkg.properties.filter(
          (property) => !droppedProperties.has(property?.name),
        );
      }
    }
  }
}

/**
 * Marks an npm component as optional.
 *
 * @param {object} pkg Component object to annotate
 * @returns {void}
 */
export function setNpmOptionalProperty(pkg) {
  addComponentProperty(pkg, "cdx:npm:package:optional", "true");
}

/**
 * Marks an npm component as a peer dependency.
 *
 * @param {object} pkg Component object to annotate
 * @returns {void}
 */
export function setNpmPeerProperty(pkg) {
  addComponentProperty(pkg, "cdx:npm:package:peer", "true");
}

/**
 * Whether an npm component was declared as an optional dependency, which npm
 * installs best effort and may leave out on a platform it does not fit.
 *
 * Usage evidence records where such a package is reached from, but it is not
 * proof that the package ships with the project: only one platform build of a
 * native umbrella is ever installed, and the manifest said optional. Usage
 * evidence must therefore not promote the component to the required scope
 * (discussion 4070).
 *
 * @param {object} pkg Component object to inspect
 * @returns {boolean} True when the component carries cdx:npm:package:optional
 */
export function isNpmOptionalDependency(pkg) {
  return (pkg?.properties || []).some(
    (property) =>
      property.name === "cdx:npm:package:optional" && property.value === "true",
  );
}

/**
 * Marks an npm component as imported only for its TypeScript types.
 *
 * @param {object} pkg Component object to annotate
 * @returns {void}
 */
export function setNpmTypeOnlyProperty(pkg) {
  addComponentProperty(pkg, "cdx:npm:package:type-only", "true");
}

/**
 * Clean an npm version the way `npm publish` does before it records a release.
 *
 * Publishing a directory runs the manifest through `npm pkg fix`
 * (`fixVersionField` in `@npmcli/package-json`, which calls `semver.clean` in
 * loose mode) and then through libnpmpublish, which calls `semver.clean` again
 * in strict mode and records the result as the packument version, the
 * dist-tag, the `_id` and the tarball file name. Semver build metadata
 * (`1.0.0+build.5`), a leading `v` or `=`, surrounding whitespace and leading
 * zeros are dropped; a prerelease is kept.
 *
 * The `package.json` inside the published tarball keeps the original string,
 * and so do the lockfiles npm, pnpm, yarn and bun write for a project, a
 * workspace member or a git, file or link dependency. The cleaned form is the
 * version the npm registry knows the package by.
 *
 * @param {string} version Version as a manifest or lockfile records it
 * @returns {string|null} The cleaned version, or null when npm would reject `version` as invalid semver
 */
export function cleanNpmVersion(version) {
  if (typeof version !== "string" || !version.trim()) {
    return null;
  }
  const looseClean = clean(version, { loose: true });
  if (!looseClean) {
    return null;
  }
  return clean(looseClean);
}

/**
 * Record the version npm would publish when it differs from the recorded one.
 *
 * Sets `cdx:npm:cleanedVersion` on an npm component whose version is valid
 * semver but not in the form {@link cleanNpmVersion} produces, for example
 * `1.0.0+build.5` (published as `1.0.0`). The component's `version` and `purl`
 * keep the recorded string: that is what the manifest and lockfile say. A
 * component whose version is already clean, or not semver at all (a git
 * commit, a `file:` path), is left without the property, and a stale value from
 * an earlier pass is replaced.
 *
 * @param {object} component Component or package object with `version` and `purl`
 * @returns {object} The same component, for chaining
 */
export function setNpmCleanedVersionProperty(component) {
  if (!component || typeof component !== "object") {
    return component;
  }
  const purl = component.purl;
  if (typeof purl !== "string" || !purl.startsWith("pkg:npm/")) {
    return component;
  }
  const cleaned = cleanNpmVersion(component.version);
  const wanted = cleaned && cleaned !== component.version ? cleaned : undefined;
  const existing = component.properties?.filter(
    (property) => property?.name === "cdx:npm:cleanedVersion",
  );
  if (
    (!existing?.length && !wanted) ||
    (existing?.length === 1 && existing[0].value === wanted)
  ) {
    return component;
  }
  const properties = (component.properties || []).filter(
    (property) => property?.name !== "cdx:npm:cleanedVersion",
  );
  if (wanted) {
    properties.push({ name: "cdx:npm:cleanedVersion", value: wanted });
  }
  component.properties = properties;
  return component;
}

/**
 * Helper function to create a properly encoded workspace PURL
 *
 * @param {string} packageName - Package name (e.g., "@babel/core")
 * @param {string} version - Package version
 * @returns {string} Encoded PURL string
 */
export function createNpmWorkspacePurl(packageName, version) {
  try {
    let namespace = "";
    let name = packageName;
    if (packageName.startsWith("@")) {
      const slashIndex = packageName.indexOf("/");
      if (slashIndex > 0) {
        namespace = packageName.substring(0, slashIndex);
        name = packageName.substring(slashIndex + 1);
      }
    }
    const purlObj = new Purl({
      type: "npm",
      namespace: namespace || null,
      name: name,
      version: version || null,
    });
    return purlObj.toString();
  } catch (_err) {
    let workspaceRef = `pkg:npm/${packageName}`;
    if (version) {
      workspaceRef = `${workspaceRef}@${version}`;
    }
    return workspaceRef;
  }
}

/**
 * Finds a matching npm workspace PURL for the supplied package name.
 *
 * @param {string[] | undefined} workspacePackages Array of workspace package PURLs
 * @param {string} packageName Package name to match against
 * @returns {string | undefined} Matching workspace package PURL, if any
 */
export function findMatchingNpmWorkspace(workspacePackages, packageName) {
  if (!workspacePackages?.length || !packageName) {
    return undefined;
  }

  // Compare the parsed coordinates: a prefix match on the purl text would let
  // `ws` match `wsmember`, and the reference may be escaped or decoded.
  return workspacePackages.find((workspacePackage) => {
    const parts = parsePurlLoose(workspacePackage);
    if (parts?.type !== "npm") {
      return false;
    }
    const fullName = parts.namespace
      ? `${parts.namespace}/${parts.name}`
      : parts.name;
    return fullName === packageName;
  });
}

/**
 * Index npm workspace PURLs by package name, for callers that look up many
 * names in the same member list. The first member with a name wins and
 * non-npm or unparsable entries are skipped, as in findMatchingNpmWorkspace().
 *
 * @param {string[] | undefined} workspacePackages Array of workspace package PURLs
 * @returns {Map<string, string>} Package name to its workspace package PURL
 */
export function indexNpmWorkspacesByName(workspacePackages) {
  const byName = new Map();
  for (const workspacePackage of workspacePackages || []) {
    const parts = parsePurlLoose(workspacePackage);
    if (parts?.type !== "npm") {
      continue;
    }
    const fullName = parts.namespace
      ? `${parts.namespace}/${parts.name}`
      : parts.name;
    if (!byName.has(fullName)) {
      byName.set(fullName, workspacePackage);
    }
  }
  return byName;
}

/**
 * Classifies an npm dependency specifier by source type.
 *
 * @param {string | undefined | null} spec npm dependency specifier
 * @returns {{ type: string, value: string } | undefined} Classified manifest source, if supported
 */
export function classifyNpmManifestSource(spec) {
  if (typeof spec !== "string" || !spec.trim()) {
    return undefined;
  }
  const normalizedSpec = spec.trim();
  const lowerSpec = normalizedSpec.toLowerCase();
  if (
    lowerSpec.startsWith("git+") ||
    lowerSpec.startsWith("git://") ||
    lowerSpec.startsWith("github:") ||
    lowerSpec.startsWith("gitlab:") ||
    lowerSpec.startsWith("bitbucket:") ||
    lowerSpec.startsWith("gist:")
  ) {
    return {
      type: "git",
      value: normalizedSpec,
    };
  }
  if (lowerSpec.startsWith("http://") || lowerSpec.startsWith("https://")) {
    return {
      type: "url",
      value: normalizedSpec,
    };
  }
  if (
    lowerSpec.startsWith("file:") ||
    lowerSpec.startsWith("link:") ||
    lowerSpec.startsWith("workspace:") ||
    normalizedSpec.startsWith("./") ||
    normalizedSpec.startsWith("../") ||
    normalizedSpec.startsWith("/") ||
    isWindowsAbsolutePath(normalizedSpec)
  ) {
    return {
      type: "path",
      value: normalizedSpec,
    };
  }
  return undefined;
}

// An `overrides` entry of the root package.json is the spec of every edge it
// matches, so a spec written once is recorded on each matching component and
// the output grows with spec length times package count. Genuine git, URL and
// path specs are far shorter than this.
const MAX_MANIFEST_SOURCE_LENGTH = 2048;

/**
 * Collects unique manifest-declared npm dependency sources from incoming edges.
 * A source longer than `MAX_MANIFEST_SOURCE_LENGTH` characters is cut to that
 * length. Its type is decided from the whole spec and is always reported.
 *
 * @param {object} node Arborist node
 * @returns {{ type: string, value: string }[]} Unique manifest source entries
 */
export function collectNpmManifestSources(node) {
  const manifestSources = [];
  const seen = new Set();
  const seenRaw = new Set();
  if (!node?.edgesIn) {
    return manifestSources;
  }
  for (const edge of node.edgesIn) {
    // Arborist adds a `workspace` edge from the root to every member, with an
    // absolute `file:` spec it builds from the checkout path. No manifest
    // declares it, and copying it would put the local path into the BOM.
    if (edge?.workspace || edge?.type === "workspace") {
      continue;
    }
    const manifestSource = classifyNpmManifestSource(edge?.spec);
    if (!manifestSource) {
      continue;
    }
    const rawKey = `${manifestSource.type}|${manifestSource.value}`;
    if (seenRaw.has(rawKey)) {
      continue;
    }
    seenRaw.add(rawKey);
    const value = sanitizeBomReferenceUrl(manifestSource.value).slice(
      0,
      MAX_MANIFEST_SOURCE_LENGTH,
    );
    const dedupeKey = `${manifestSource.type}|${value}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);
    manifestSources.push({ type: manifestSource.type, value });
  }
  return manifestSources;
}

/**
 * Whether a value of the legacy `licenses` field names a license: a non-empty
 * string, or an object with a non-empty `type`.
 *
 * @param {*} entry One value of the legacy field
 * @returns {boolean} True when the entry names a license
 */
function isLegacyNpmLicenseEntry(entry) {
  if (typeof entry === "string") {
    return entry.trim() !== "";
  }
  return typeof entry?.type === "string" && entry.type.trim() !== "";
}

/**
 * Resolve the license of an npm-style manifest, honouring the legacy plural
 * `licenses` field that packages published before the SPDX convention still
 * carry (issue 4466). A modern `license` value is returned unchanged. The
 * legacy field may hold one entry or an array of them, each a string or a
 * `{ type, url }` object; one entry is returned as it is. npm documents an
 * array of several entries as a choice between them, so when every entry is an
 * SPDX identifier the array becomes the equivalent `MIT OR Apache-2.0`
 * expression, and otherwise stays a list for `getLicenses` to convert entry by
 * entry.
 *
 * @param {object} pkgData Parsed package.json (or bower.json) manifest
 * @returns {string|object|Array|undefined} The effective license value
 */
export function resolveNpmLicense(pkgData) {
  if (!pkgData || typeof pkgData !== "object") {
    return undefined;
  }
  const license = pkgData.license;
  // An empty or null license is no declaration and defers to `licenses`.
  if (
    license !== undefined &&
    license !== null &&
    !(typeof license === "string" && license.trim() === "")
  ) {
    return license;
  }
  const legacyEntries = (
    Array.isArray(pkgData.licenses) ? pkgData.licenses : [pkgData.licenses]
  ).filter(isLegacyNpmLicenseEntry);
  if (legacyEntries.length <= 1) {
    return legacyEntries[0];
  }
  const choice = toLicenseChoice(
    legacyEntries.map((entry) =>
      typeof entry === "string" ? entry : entry.type,
    ),
  );
  return typeof choice === "string" ? choice : legacyEntries;
}

// The largest installed package.json read to fill in missing metadata.
const MAX_INSTALLED_PACKAGE_JSON_BYTES = 16 * 1024 * 1024;

/**
 * Hydrates sparse npm package metadata from the installed package.json in deep mode.
 * Existing metadata on the Arborist node wins over on-disk values.
 *
 * The installed package.json is read only when it resolves inside projectRoot
 * (the root of the Arborist tree when not given), is a regular file and is no
 * larger than MAX_INSTALLED_PACKAGE_JSON_BYTES, so a node_modules entry that
 * links out of the project adds nothing.
 *
 * @param {object} node Arborist node
 * @param {object} [options={}] CLI options
 * @param {string} [projectRoot] Directory the package.json must resolve inside
 * @returns {{ nodePackage: object, diskPkg: object | undefined, packageJsonPath: string | undefined }} Hydrated package metadata and the source package.json context
 */
export function hydrateNpmNodePackage(
  node,
  options = {},
  projectRoot = undefined,
) {
  const nodePackage = node?.package || {};
  if (!node?.path) {
    return { nodePackage, diskPkg: undefined, packageJsonPath: undefined };
  }
  const packageJsonPath = join(node.path, "package.json");
  if (!options.deep) {
    return { nodePackage, diskPkg: undefined, packageJsonPath };
  }
  const shouldHydrate = npmPackageHydrationFields.some(
    (field) => nodePackage[field] === undefined,
  );
  if (!shouldHydrate) {
    return { nodePackage, diskPkg: undefined, packageJsonPath };
  }
  try {
    const root = projectRoot || node.root?.path || node.path;
    const text = isScanFile(packageJsonPath, root)
      ? readRegularTextFile(
          realpathSync(packageJsonPath),
          MAX_INSTALLED_PACKAGE_JSON_BYTES,
        )
      : undefined;
    if (text === undefined) {
      return { nodePackage, diskPkg: undefined, packageJsonPath };
    }
    const diskPkg = JSON.parse(text);
    const hydratedPackage = { ...nodePackage };
    for (const field of npmPackageHydrationFields) {
      if (
        hydratedPackage[field] === undefined &&
        diskPkg[field] !== undefined
      ) {
        hydratedPackage[field] = diskPkg[field];
      }
    }
    return { nodePackage: hydratedPackage, diskPkg, packageJsonPath };
  } catch (_err) {
    return { nodePackage, diskPkg: undefined, packageJsonPath };
  }
}

/**
 * Index the keys of an analyzer imports or exports map, to list the keys that
 * start with a prefix.
 *
 * The keys are sorted once and a search is a binary search, so that looking up
 * every package of a lock file does not walk every module the sources name
 * once per package. The index holds the keys the map has when it is built:
 * build one after the map is complete, and share it between the packages.
 *
 * @param {Object} moduleMap Analyzer map keyed by module name
 * @returns {(prefix: string, exactName?: string) => string[]} Search taking a
 *   prefix and, optionally, a key to list as well when the map has it. It
 *   returns the matching keys in the order of the map.
 */
export function indexModuleNames(moduleMap) {
  const names = Object.keys(moduleMap || {});
  const positions = new Map(names.map((name, position) => [name, position]));
  const sortedNames = names.sort();
  return (prefix, exactName) => {
    let low = 0;
    let high = sortedNames.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (sortedNames[middle] < prefix) {
        low = middle + 1;
      } else {
        high = middle;
      }
    }
    while (sortedNames[high]?.startsWith(prefix)) {
      high++;
    }
    const moduleNames = sortedNames.slice(low, high);
    if (
      exactName !== undefined &&
      !exactName.startsWith(prefix) &&
      positions.has(exactName)
    ) {
      moduleNames.push(exactName);
    }
    return moduleNames.sort((a, b) => positions.get(a) - positions.get(b));
  };
}

/**
 * Helper to check if a package is imported only for TypeScript types.
 *
 * @param {Object} allImports Analyzer imports map
 * @param {string} group Package group
 * @param {string} name Package name
 * @param {(prefix: string, exactName?: string) => string[]} [findImportNames]
 *   Search from `indexModuleNames(allImports)`. A caller that checks many
 *   packages passes one, so that the imports are indexed once, not per package.
 * @returns {boolean} True when every import of the package is type-only
 */
export function isPkgTypeOnlyImport(allImports, group, name, findImportNames) {
  if (!allImports) {
    return false;
  }
  const pkgNames = [];
  if (group) {
    const cleanGroup = group.startsWith("@") ? group : `@${group}`;
    // The name may arrive short, with the scope in `group`, or already
    // carrying it; either way the importable specifier is the scoped one.
    const nameWithoutScope = name.startsWith(`${cleanGroup}/`)
      ? name.slice(cleanGroup.length + 1)
      : name;
    pkgNames.push(`${cleanGroup}/${nameWithoutScope}`);
    pkgNames.push(`${group}/${nameWithoutScope}`);
  } else {
    pkgNames.push(name);
  }

  const findNames = findImportNames || indexModuleNames(allImports);
  let hasImports = false;
  for (const pkgName of pkgNames) {
    for (const importName of findNames(`${pkgName}/`, pkgName)) {
      const occurrences = allImports[importName];
      if (occurrences) {
        const items =
          occurrences instanceof Set ? Array.from(occurrences) : occurrences;
        if (Array.isArray(items) && items.length > 0) {
          hasImports = true;
          if (items.some((occ) => !occ.isTypeOnly)) {
            return false;
          }
        } else if (occurrences === true) {
          return false;
        }
      }
    }
  }
  return hasImports;
}

/**
 * Normalize a pnpm lockfile package key by stripping the leading "/@"
 * separator and any parenthetical peer-dependency suffix.
 *
 * @param {string} lockKey Raw package key from a pnpm lockfile.
 * @returns {string} The normalized key.
 */
export function normalizePnpmLockKey(lockKey) {
  let key = lockKey.replace("/@", "@");
  if (key.includes("(")) {
    key = key.split("(")[0];
  }
  return key;
}

/**
 * Normalize an npm registry URL by trimming surrounding whitespace and any
 * trailing slash. Returns undefined for empty or templated (`${...}`) URLs.
 *
 * @param {string} registryUrl Raw registry URL.
 * @returns {string|undefined} The normalized registry URL, or undefined when
 *   the URL is empty or templated.
 */
export function normalizeNpmRegistryUrl(registryUrl) {
  if (!registryUrl || registryUrl.includes("${")) {
    return undefined;
  }
  let normalized = registryUrl.trim();
  if (normalized.endsWith("/")) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

/**
 * Load and merge npm/pnpm configuration from the project root with env-derived values.
 *
 * Reads `.npmrc` and `.pnpmrc` (when present) under `projectRoot`, layering them
 * on top of the environment-derived config returned by `parseNpmrcFromEnv`.
 *
 * @param {string} projectRoot Project root directory to search for rc files.
 * @param {string} [scanRoot] Directory an rc file must resolve inside, links
 *   included; projectRoot when not given.
 * @returns {Object<string, string>} Merged npmrc configuration object.
 */
export function loadNpmrcConfig(projectRoot, scanRoot = undefined) {
  const config = { ...parseNpmrcFromEnv() };
  if (!projectRoot) {
    return config;
  }
  const rootPath = resolve(projectRoot);
  for (const rcFile of [".npmrc", ".pnpmrc"]) {
    const rcPath = join(rootPath, rcFile);
    if (isScanFile(rcPath, scanRoot || rootPath)) {
      Object.assign(config, parseNpmrc(readFileSync(rcPath, "utf8")));
    }
  }
  return config;
}

/**
 * Strip a leading "@" from an npm scope group name.
 *
 * @param {string} group Raw scope group (e.g. "@scope").
 * @returns {string} The scope without the leading "@", or an empty string.
 */
export function normalizeNpmScopeGroup(group) {
  if (!group) {
    return "";
  }
  return group.startsWith("@") ? group.slice(1) : group;
}

/**
 * Resolve the npm registry URL for a git-installed package.
 *
 * Prefers the scope-specific registry (`@scope:registry`) from the npmrc config,
 * falling back to the global `registry` value.
 *
 * @param {string} group npm scope group (with or without leading "@").
 * @param {Object<string, string>} [npmrcConfig={}] Merged npmrc configuration.
 * @returns {string|undefined} The resolved registry URL, or undefined.
 */
export function resolveNpmRegistryUrlForGitPackage(group, npmrcConfig = {}) {
  const scope = normalizeNpmScopeGroup(group);
  if (scope) {
    const scopedRegistry = normalizeNpmRegistryUrl(
      npmrcConfig[`@${scope}:registry`],
    );
    if (scopedRegistry) {
      return scopedRegistry;
    }
  }
  if (npmrcConfig.registry) {
    return normalizeNpmRegistryUrl(npmrcConfig.registry);
  }
  return undefined;
}

/**
 * Build purl qualifiers (vcs_url, repository_url) for a git-sourced npm package.
 *
 * @param {string} vcsUrl Version-control URL (e.g. "repo#commit").
 * @param {string} group npm scope group.
 * @param {Object<string, string>} npmrcConfig Merged npmrc configuration.
 * @returns {Object<string, string>|null} Qualifier map, or null when none apply.
 */
export function buildNpmGitPurlQualifiers(vcsUrl, group, npmrcConfig) {
  const qualifiers = {};
  if (vcsUrl) {
    qualifiers.vcs_url = sanitizeBomReferenceUrl(vcsUrl);
  }
  const repositoryUrl = resolveNpmRegistryUrlForGitPackage(group, npmrcConfig);
  if (repositoryUrl) {
    qualifiers.repository_url = sanitizeBomReferenceUrl(repositoryUrl);
  }
  return Object.keys(qualifiers).length ? qualifiers : null;
}

/**
 * Construct the registry tarball download URL for an npm package.
 *
 * @param {string} registryUrl Normalized registry base URL.
 * @param {string} group npm scope group.
 * @param {string} name Package name.
 * @param {string} version Package version.
 * @returns {string|undefined} The tarball URL, or undefined when required inputs are missing.
 */
export function buildNpmRegistryTarballUrl(registryUrl, group, name, version) {
  if (!registryUrl || !name || !version) {
    return undefined;
  }
  const scope = normalizeNpmScopeGroup(group);
  const base = registryUrl.endsWith("/") ? registryUrl : `${registryUrl}/`;
  if (scope) {
    return `${base}@${encodeURIComponent(scope)}/${encodeURIComponent(name)}/-/${encodeURIComponent(name)}-${version}.tgz`;
  }
  return `${base}${encodeURIComponent(name)}/-/${encodeURIComponent(name)}-${version}.tgz`;
}

/**
 * Build distribution-intake external references for a git npm package's tarball.
 *
 * Resolves the registry URL for the package scope and constructs the tarball
 * download URL, returning a single-element external-reference list.
 *
 * @param {string} group npm scope group.
 * @param {string} name Package name.
 * @param {string} version Package version.
 * @param {Object<string, string>} npmrcConfig Merged npmrc configuration.
 * @returns {Array<{type: string, url: string}>|undefined} Distribution-intake
 *   references, or undefined when the registry URL cannot be resolved.
 */
export function buildNpmGitDistributionIntakeRefs(
  group,
  name,
  version,
  npmrcConfig,
) {
  const registryUrl = resolveNpmRegistryUrlForGitPackage(group, npmrcConfig);
  const scope = normalizeNpmScopeGroup(group);
  if (!registryUrl || !scope) {
    return undefined;
  }
  const tarballUrl = buildNpmRegistryTarballUrl(
    registryUrl,
    group,
    name,
    version,
    npmrcConfig,
  );
  if (!tarballUrl || tarballUrl.includes("${")) {
    return undefined;
  }
  return [
    {
      type: "distribution-intake",
      url: tarballUrl,
    },
  ];
}

/**
 * Parse a pnpm lockfile key into group/name/git-spec for git-resolved packages.
 *
 * @param {string} lockKey Raw package key from a pnpm lockfile.
 * @returns {{group: string, name: string, gitSpec: string, fullName: string, packageName: string}|null}
 *   Parsed coordinates, or null when the key is not a git reference.
 */
export function parsePnpmGitLockKey(lockKey) {
  const fullName = normalizePnpmLockKey(lockKey);
  const gitLockKeyMatch = fullName.match(
    /^(@[^/]+\/)?([^@]+)@(git\+(?:ssh|https|http)|https?:|ssh:)/,
  );
  if (!gitLockKeyMatch) {
    return null;
  }
  const group = gitLockKeyMatch[1]?.slice(0, -1) ?? "";
  const name = gitLockKeyMatch[2];
  const namePrefix = group ? `${group}/${name}` : name;
  const gitSpec = fullName.slice(namePrefix.length + 1);
  return {
    group,
    name,
    gitSpec,
    fullName,
    packageName: namePrefix,
  };
}

/**
 * Build external-reference/intake objects for git-resolved pnpm packages.
 *
 * Scans the lockfile `packages` and `snapshots` maps for git resolutions,
 * deriving purl, vcs_url, and distribution-intake references for each. Entries
 * are indexed under every alias of their lock key for fast lookup.
 *
 * @param {Object<string, object>} packages Lockfile `packages` map.
 * @param {Object<string, object>} snapshots Lockfile `snapshots` map.
 * @param {Object<string, string>} [npmrcConfig={}] Merged npmrc configuration.
 * @returns {Object<string, object>} Map of lookup key to git package reference.
 */
export function buildPnpmGitPkgRefs(packages, snapshots, npmrcConfig = {}) {
  // A null prototype keeps inherited Object properties (such as `constructor`)
  // from masquerading as lookup hits for keys that were never registered.
  const gitPkgRefs = Object.create(null);
  const registerEntry = (lockKey, packageNode) => {
    const resolution = packageNode?.resolution;
    const parsed = parsePnpmGitLockKey(lockKey);
    if (!parsed && resolution?.type !== "git") {
      return;
    }
    if (!parsed) {
      return;
    }
    const { group, name, gitSpec, fullName, packageName } = parsed;
    if (name === "__proto__" || packageName === "__proto__") {
      // A crafted lock key cannot become a lookup entry under this name.
      return;
    }
    const version = packageNode?.version || resolution?.commit || "";
    const repo = resolution?.repo || "";
    const commit = resolution?.commit || "";
    let vcsUrl;
    if (repo && commit) {
      vcsUrl = sanitizeBomReferenceUrl(`${repo}#${commit}`);
    } else if (gitSpec) {
      vcsUrl = sanitizeBomReferenceUrl(gitSpec);
    }
    const qualifiers = buildNpmGitPurlQualifiers(vcsUrl, group, npmrcConfig);
    const purlString = build({
      type: "npm",
      namespace: group || null,
      name: name,
      version: version || null,
      qualifiers: qualifiers || null,
    });
    const entry = {
      group,
      name,
      version,
      packageName,
      commit,
      repo,
      gitSpec,
      vcsUrl,
      qualifiers,
      purl: decodeURIComponent(purlString),
      purlEncoded: purlString,
      externalReferences: buildNpmGitDistributionIntakeRefs(
        group,
        name,
        version,
        npmrcConfig,
      ),
    };
    gitPkgRefs[fullName] = entry;
    gitPkgRefs[normalizePnpmLockKey(lockKey)] = entry;
    gitPkgRefs[packageName] = entry;
    if (gitSpec) {
      gitPkgRefs[gitSpec] = entry;
    }
  };
  for (const [lockKey, packageNode] of Object.entries(packages || {})) {
    registerEntry(lockKey, packageNode);
  }
  for (const [lockKey, packageNode] of Object.entries(snapshots || {})) {
    if (!gitPkgRefs[normalizePnpmLockKey(lockKey)]) {
      registerEntry(lockKey, packageNode);
    }
  }
  return gitPkgRefs;
}
