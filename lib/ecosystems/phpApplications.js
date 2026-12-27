/**
 * Self-hosted PHP applications, identified by the file each one keeps its own
 * version in.
 *
 * The scanned tree is untrusted. Version files are read as text and never run,
 * only regular files of a bounded size are read, and each must resolve inside
 * the root of the scan.
 *
 * A detected application is a `DetectedApplication`. `detectPhpApplications()`
 * returns a list of them, and `applyPhpApplications()` writes such a list into
 * a BOM.
 */

import { basename, dirname, join, resolve, sep } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { hasAnyProjectType } from "../core/env.js";
import { getAllFiles, safeExistsSync } from "../core/fs.js";
import { mergeDependencies } from "../inventory/depsUtils.js";
import { tryBuildPurl } from "../inventory/purl.js";
import {
  createApplicationComponent,
  phpCodeLines,
  readApplicationFile,
  readApplicationFileHead,
  scanRelativePath,
  validApplicationVersion,
} from "./phpApplicationFiles.js";
import {
  detectWordPressApplication,
  findWordPressDirectories,
} from "./wordpress.js";

/**
 * @typedef {Object} DetectedApplication
 * @property {string} directory Absolute directory of the application
 * @property {string} name Short name, such as `nextcloud`
 * @property {string} [version] Version of the application
 * @property {string} [versionSource] File the version was read from, relative
 *   to the root of the scan, with forward slashes
 * @property {string} [type] CycloneDX component type
 * @property {string} [purl] Purl of the application
 * @property {{npm?: string[], composer?: string[]}} [manifestNames] Names under
 *   which a manifest in `directory` names this application
 * @property {Object} [component] Component that stands for the application
 * @property {Object[]} [components] Other components that come with it. An
 *   entry may carry `sameAs`, a list of purls, and `sameAsDirectories`: when
 *   the BOM already lists one of those purls, read from a file in one of those
 *   directories, that component takes the evidence and the entry is not added
 * @property {Object} [rootComponent] Subject of the BOM when no manifest names
 *   the scanned project
 */

// Old MediaWiki releases declare their version near the top of a settings file
// far larger than a version file.
const SETTINGS_HEAD_BYTES = 16 * 1024;
const MAX_MANIFEST_BYTES = 1024 * 1024;
// How far below a scanned path an image scan looks for an application.
const IMAGE_SEARCH_PREFIXES = "{,*/,*/*/}";

/**
 * @param {string} name Constant name
 * @param {string} [value] Source of the pattern the quoted value matches
 * @returns {RegExp} Pattern of a `const` declaration of that exact name, typed
 *   or not
 */
const constPattern = (name, value = `([^'"]*)`) =>
  new RegExp(
    `^(?:(?:public|protected|private|final)\\s+)*const\\s+(?:[A-Za-z_?|\\\\]+\\s+)?${name}\\s*=\\s*(['"])${value}\\1\\s*;`,
  );

/**
 * @param {string} name Constant name
 * @returns {RegExp} Pattern of a `define()` call for that exact name
 */
const definePattern = (name) =>
  new RegExp(
    `^define\\s*\\(\\s*(['"])${name}\\1\\s*,\\s*(['"])([^'"]*)\\2\\s*\\)`,
  );

const WG_VERSION_PATTERN = /^\$wgVersion\s*=\s*(['"])([^'"]*)\1\s*;/;
const OC_VERSION_PATTERN = /^\$OC_VersionString\s*=\s*(['"])([^'"]*)\1\s*;/;
const vendorPattern = (vendor) =>
  new RegExp(`^\\$vendor\\s*=\\s*(['"])${vendor}\\1\\s*;`);
const PRE_RELEASE_LABELS = ["dev", "alpha", "beta", "rc"];

/**
 * Nextcloud and ownCloud write a pre-release after a space, as in
 * `30.0.0 beta 1`, and Roundcube 1.3.0 ends its version with one.
 *
 * @param {string} value Version as declared
 * @returns {string} The version without spaces where it is one of these, and
 *   otherwise the trimmed value
 */
function joinPreRelease(value) {
  const [release, label, number = "", ...rest] = value.trim().split(" ");
  return !rest.length &&
    PRE_RELEASE_LABELS.includes(label?.toLowerCase().replace(/[0-9]+$/, "")) &&
    /^[0-9]*$/.test(number)
    ? `${release}-${label}${number}`
    : value.trim();
}

/**
 * The applications cdxgen knows. `pattern` captures the version in its last
 * group. A list of patterns holds the ways releases have declared it, in order
 * of preference: the first pattern that matches any line decides, even when the
 * value it finds is not a version. An application without a pattern keeps the
 * whole file as its version.
 * `headBytes` reads only the start of a version file.
 * `marker` is a second line the version file must hold, and `composerName` the
 * name the composer.json of the application must declare.
 */
export const PHP_APPLICATIONS = [
  {
    name: "freshrss",
    versionFile: "constants.php",
    pattern: [
      constPattern("FRESHRSS_VERSION"),
      definePattern("FRESHRSS_VERSION"),
    ],
    repository: ["FreshRSS", "FreshRSS"],
    manifestNames: {
      composer: ["freshrss.org/freshrss"],
      npm: ["freshrss"],
    },
  },
  {
    name: "nextcloud",
    versionFile: "version.php",
    pattern: OC_VERSION_PATTERN,
    marker: vendorPattern("nextcloud"),
    repository: ["nextcloud", "server"],
    manifestNames: { npm: ["nextcloud"] },
  },
  {
    name: "owncloud",
    versionFile: "version.php",
    pattern: OC_VERSION_PATTERN,
    marker: vendorPattern("owncloud"),
    repository: ["owncloud", "core"],
    manifestNames: { composer: ["owncloud/core"] },
  },
  {
    name: "matomo",
    versionFile: "core/Version.php",
    pattern: constPattern("VERSION"),
    // The release archives hold no composer.json, so the version class names
    // the application: by its namespace, or by its own name in releases before
    // namespaces.
    marker: /^(?:namespace\s+Piwik\s*;|final\s+class\s+Piwik_Version\b)/,
    repository: ["matomo-org", "matomo"],
    manifestNames: {
      composer: ["matomo/matomo", "piwik/piwik"],
      npm: ["matomo"],
    },
  },
  {
    name: "mediawiki",
    versionFile: "includes/Defines.php",
    pattern: definePattern("MW_VERSION"),
    repository: ["wikimedia", "mediawiki"],
    manifestNames: { composer: ["mediawiki/core"] },
  },
  // Releases before 1.35.
  {
    name: "mediawiki",
    versionFile: "includes/DefaultSettings.php",
    headBytes: SETTINGS_HEAD_BYTES,
    pattern: WG_VERSION_PATTERN,
    repository: ["wikimedia", "mediawiki"],
    manifestNames: { composer: ["mediawiki/core"] },
  },
  {
    name: "roundcube",
    versionFile: "program/include/iniset.php",
    pattern: definePattern("RCMAIL_VERSION"),
    repository: ["roundcube", "roundcubemail"],
    manifestNames: { composer: ["roundcube/roundcubemail"] },
  },
  {
    name: "bookstack",
    versionFile: "version",
    composerName: "bookstackapp/bookstack",
    repository: ["BookStackApp", "BookStack"],
    manifestNames: { composer: ["bookstackapp/bookstack"] },
  },
  {
    name: "kimai",
    versionFile: "src/Constants.php",
    pattern: constPattern("VERSION"),
    // Many applications have an src/Constants.php, and kimai/cli names itself
    // "Kimai - Remote Console" in its own.
    marker: constPattern("SOFTWARE", "Kimai(?: 2)?"),
    repository: ["kimai", "kimai"],
    manifestNames: { composer: ["kimai/kimai", "kevinpapst/kimai2"] },
  },
  {
    name: "snipe-it",
    versionFile: "config/version.php",
    // One release writes its version as vV5.4.1.
    pattern: /^(['"])app_version\1\s*=>\s*(['"])[vV]{0,2}([^'"]*)\2/,
    marker: /^(['"])hash_version\1\s*=>/,
    // Advisories name the current owner, not the older snipe/snipe-it.
    repository: ["grokability", "snipe-it"],
    manifestNames: { composer: ["grokability/snipe-it", "snipe/snipe-it"] },
  },
  {
    name: "librenms",
    versionFile: "LibreNMS/Util/Version.php",
    pattern: constPattern("VERSION"),
    marker: /^namespace\s+LibreNMS\\Util\s*;/,
    repository: ["librenms", "librenms"],
    manifestNames: { composer: ["librenms/librenms"] },
  },
  {
    name: "phpipam",
    versionFile: "functions/version.php",
    // VERSION drops the last dot of VERSION_VISIBLE, as in 1.81 for 1.8.1, and
    // is read only where VERSION_VISIBLE is not declared, as up to 1.3.0. The
    // first pattern matches any declaration of VERSION_VISIBLE, and captures a
    // value only when it is a plain string.
    pattern: [
      /^define\s*\(\s*(['"])VERSION_VISIBLE\1\s*,(?:\s*(['"])([^'"]*)\2\s*\))?/,
      definePattern("VERSION"),
    ],
    marker: /^define\s*\(\s*(['"])LAST_POSSIBLE\1/,
    repository: ["phpipam", "phpipam"],
    manifestNames: { composer: ["phpipam/phpipam"] },
  },
];

const VERSION_FILES = [
  ...new Set(PHP_APPLICATIONS.map((app) => app.versionFile)),
];

/**
 * @param {Object} app Table entry
 * @param {string} text Content of its version file
 * @returns {string|undefined} Version the file declares
 */
function declaredVersion(app, text) {
  if (!app.pattern) {
    const value = text.trim();
    return validApplicationVersion(
      value.startsWith("v") ? value.slice(1) : value,
    );
  }
  const lines = phpCodeLines(text);
  if (app.marker && !lines.some((line) => app.marker.test(line))) {
    return undefined;
  }
  for (const pattern of [app.pattern].flat()) {
    for (const line of lines) {
      const match = pattern.exec(line);
      if (match) {
        const value = match[match.length - 1] ?? "";
        return validApplicationVersion(joinPreRelease(value));
      }
    }
  }
  return undefined;
}

/**
 * Read a JSON manifest of the scanned tree.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @returns {Object|undefined} Parsed object, or undefined
 */
function readManifest(file, rootDir) {
  const text = readApplicationFile(file, rootDir, MAX_MANIFEST_BYTES);
  if (text === undefined) {
    return undefined;
  }
  try {
    const data = JSON.parse(text);
    return data && typeof data === "object" && !Array.isArray(data)
      ? data
      : undefined;
  } catch (_err) {
    return undefined;
  }
}

/**
 * Identify the applications of the table that live in one directory.
 *
 * @param {string} directory Absolute directory
 * @param {string} rootDir Root of the scan
 * @returns {DetectedApplication[]} Detected applications
 */
function detectTableApplications(directory, rootDir) {
  const found = [];
  for (const app of PHP_APPLICATIONS) {
    const file = join(directory, app.versionFile);
    const text = app.headBytes
      ? readApplicationFileHead(file, rootDir, app.headBytes)
      : readApplicationFile(file, rootDir);
    if (text === undefined) {
      continue;
    }
    if (
      app.composerName &&
      readManifest(join(directory, "composer.json"), rootDir)?.name !==
        app.composerName
    ) {
      continue;
    }
    const version = declaredVersion(app, text);
    if (!version) {
      continue;
    }
    const [owner, repository] = app.repository;
    const purl = tryBuildPurl({
      type: "github",
      namespace: owner,
      name: repository,
      version,
    });
    const rootPurl = tryBuildPurl({
      type: "generic",
      name: app.name,
      version,
    });
    if (!purl || !rootPurl) {
      continue;
    }
    const versionSource = scanRelativePath(rootDir, file);
    found.push({
      directory,
      name: app.name,
      version,
      versionSource,
      type: "application",
      purl,
      manifestNames: app.manifestNames,
      component: createApplicationComponent({
        purl,
        group: owner.toLowerCase(),
        name: repository.toLowerCase(),
        version,
        versionSource,
        externalReferences: [
          { type: "vcs", url: `https://github.com/${owner}/${repository}` },
        ],
      }),
      rootComponent: {
        type: "application",
        group: "",
        name: app.name,
        version,
        purl: rootPurl,
        "bom-ref": decodeURIComponent(rootPurl),
      },
    });
  }
  return found;
}

/**
 * Whether the scan reads an exploded image or root filesystem.
 *
 * @param {Object} options CLI options
 * @returns {boolean}
 */
function isImageScan(options) {
  return Boolean(
    options.allLayersExplodedDir && hasAnyProjectType(["oci"], options, false),
  );
}

/**
 * The directories of a scanned path that may hold an application: the path
 * itself in a directory scan, and also up to two levels below it in an image
 * scan, where /usr/src/nextcloud is reached through /usr/src.
 *
 * @param {string} scanPath Scanned path
 * @param {Object} options CLI options
 * @returns {string[]} Absolute directories
 */
function applicationDirectories(scanPath, options) {
  const base = resolve(scanPath);
  if (!isImageScan(options)) {
    return [base];
  }
  const directories = new Set([base]);
  const markers = VERSION_FILES.join(",");
  const files = getAllFiles(base, `${IMAGE_SEARCH_PREFIXES}{${markers}}`, {
    ...options,
    includeNodeModulesDir: false,
    exclude: [...(options.exclude || []), "**/vendor/**"],
  });
  for (const file of files) {
    const posixFile = resolve(file).split(sep).join("/");
    // config/version.php also ends in /version.php, so every name that fits
    // gives a directory.
    for (const name of VERSION_FILES) {
      if (!posixFile.endsWith(`/${name}`)) {
        continue;
      }
      let directory = resolve(file);
      for (let depth = name.split("/").length; depth > 0; depth--) {
        directory = dirname(directory);
      }
      directories.add(directory);
    }
  }
  for (const directory of findWordPressDirectories(base, options)) {
    directories.add(directory);
  }
  return [...directories].sort();
}

/**
 * Find the self-hosted PHP applications of a scanned path.
 *
 * @param {string} scanPath Scanned path
 * @param {Object} [options] CLI options
 * @returns {DetectedApplication[]} Detected applications
 */
export function detectPhpApplications(scanPath, options = {}) {
  if (!scanPath || !safeExistsSync(scanPath)) {
    return [];
  }
  const rootDir = isImageScan(options)
    ? options.allLayersExplodedDir
    : scanPath;
  return applicationDirectories(scanPath, options).flatMap((directory) => {
    const wordPress = detectWordPressApplication(directory, rootDir, options);
    return [
      ...detectTableApplications(directory, rootDir),
      ...(wordPress ? [wordPress] : []),
    ];
  });
}

/**
 * The subject a BOM takes from an application when no manifest names the
 * scanned project. `--project-name`, `--project-group` and
 * `--project-version` are kept.
 *
 * @param {DetectedApplication[]} applications Applications of the scan root
 * @param {Object} options CLI options
 * @param {string} scanPath Scanned path
 * @returns {Object|undefined} Component
 */
export function applicationRootComponent(applications, options, scanPath) {
  const detected = applications.find((app) => app.rootComponent)?.rootComponent;
  if (!detected) {
    return undefined;
  }
  // The command line fills in the directory name as the project name when
  // none is given, which says less than the name of the application.
  const namedByCaller =
    options.projectName &&
    ("project-name" in options ||
      options.projectName !== basename(resolve(scanPath)));
  const root = {
    ...detected,
    group: options.projectGroup || detected.group,
    name: namedByCaller ? options.projectName : detected.name,
    version: `${options.projectVersion || detected.version}`,
  };
  const purl = tryBuildPurl({
    type: "generic",
    namespace: root.group || null,
    name: root.name,
    version: root.version,
  });
  if (!purl) {
    return undefined;
  }
  root.purl = purl;
  root["bom-ref"] = decodeURIComponent(purl);
  return root;
}

/**
 * The version a manifest in the directory of an application should carry
 * instead of its own.
 *
 * @param {DetectedApplication} app Detected application
 * @param {"npm"|"composer"} type Manifest type
 * @param {Object|undefined} manifest Parsed manifest
 * @returns {{fullName: string, from: string, to: string}|undefined}
 */
function manifestCorrection(app, type, manifest) {
  const fullName = manifest?.name;
  if (
    !app.version ||
    typeof fullName !== "string" ||
    !app.manifestNames?.[type]?.includes(fullName.toLowerCase())
  ) {
    return undefined;
  }
  const from = typeof manifest.version === "string" ? manifest.version : "";
  // A version in the manifest wins, except for the placeholder of a private
  // package.json.
  if (from && !(type === "npm" && manifest.private === true)) {
    return undefined;
  }
  return from === app.version ? undefined : { fullName, from, to: app.version };
}

/**
 * Give a component the version of its application, with its purl and bom-ref.
 *
 * @param {Object} component Component, changed in place
 * @param {string} version New version
 * @returns {[string, string]|undefined} Old and new bom-ref, when it changed
 */
function setComponentVersion(component, version) {
  let parsed;
  try {
    parsed = Purl.parse(component.purl);
  } catch (_err) {
    return undefined;
  }
  const purl = tryBuildPurl({
    type: parsed.type,
    namespace: parsed.namespace || null,
    name: parsed.name,
    version,
    qualifiers: parsed.qualifiers || null,
    subpath: parsed.subpath || null,
  });
  if (!purl) {
    return undefined;
  }
  const oldRef = component["bom-ref"];
  const followsPurl = oldRef === decodeURIComponent(component.purl);
  component.purl = purl;
  component.version = version;
  if (!followsPurl) {
    return undefined;
  }
  component["bom-ref"] = decodeURIComponent(purl);
  return [oldRef, component["bom-ref"]];
}

/**
 * Give the component a composer.json names the version of the application that
 * lives beside it, when the manifest has none.
 *
 * @param {Object} moduleParent Component built from the manifest
 * @param {string} directory Directory of the manifest
 * @param {DetectedApplication[]} applications Detected applications
 * @returns {void}
 */
export function applyModuleVersion(moduleParent, directory, applications) {
  if (!moduleParent?.purl || moduleParent.version) {
    return;
  }
  const name = moduleParent.group
    ? `${moduleParent.group}/${moduleParent.name}`
    : moduleParent.name;
  for (const app of applications) {
    if (app.directory !== resolve(directory)) {
      continue;
    }
    const correction = manifestCorrection(app, "composer", { name });
    if (correction) {
      setComponentVersion(moduleParent, correction.to);
      return;
    }
  }
}

/**
 * The directories of the files a component was read from.
 *
 * @param {Object} component Component
 * @returns {string[]} Absolute directories
 */
function sourceDirectories(component) {
  const sources = [];
  for (const property of component.properties || []) {
    if (property.name === "internal:SrcFile" && property.value) {
      sources.push(...`${property.value}`.split(", "));
    }
  }
  for (const identity of [component.evidence?.identity].flat()) {
    for (const method of identity?.methods || []) {
      if (method.technique === "manifest-analysis" && method.value) {
        sources.push(...`${method.value}`.split(", "));
      }
    }
  }
  return sources.map((source) => dirname(resolve(source)));
}

/**
 * Correct the versions taken from the manifests of an application, in the
 * components, the subject and its sub-components, and every dependency naming
 * a ref that changed.
 *
 * @param {DetectedApplication[]} applications Detected applications
 * @param {Object} bom `components`, `parentComponent` and `dependencies`
 * @param {Object} options CLI options
 * @param {string} scanPath Scanned path
 * @returns {Object[]} Dependencies with the new refs
 */
function correctManifestVersions(applications, bom, options, scanPath) {
  const { components = [], parentComponent, dependencies = [] } = bom;
  const rootDir = isImageScan(options)
    ? options.allLayersExplodedDir
    : scanPath;
  const projectComponents = [
    ...(parentComponent?.purl ? [parentComponent] : []),
    ...(parentComponent?.components || []),
  ];
  const all = [...projectComponents, ...components];
  const renamed = new Map();
  for (const app of applications) {
    if (!app.directory || !app.manifestNames) {
      continue;
    }
    for (const [type, file] of [
      ["npm", "package.json"],
      ["composer", "composer.json"],
    ]) {
      const correction = manifestCorrection(
        app,
        type,
        readManifest(join(app.directory, file), rootDir),
      );
      if (!correction) {
        continue;
      }
      const oldPurl = tryBuildPurl({
        type,
        namespace: correction.fullName.includes("/")
          ? correction.fullName.split("/")[0]
          : null,
        name: correction.fullName.split("/").pop(),
        version: correction.from || null,
      });
      for (const component of all) {
        if (!oldPurl || component.purl !== oldPurl) {
          continue;
        }
        if (component === parentComponent && options.projectVersion) {
          continue;
        }
        const sources = sourceDirectories(component);
        const belongs = sources.length
          ? sources.includes(app.directory)
          : projectComponents.includes(component) &&
            app.directory === resolve(scanPath);
        if (!belongs) {
          continue;
        }
        const change = setComponentVersion(component, correction.to);
        if (change) {
          renamed.set(change[0], change[1]);
        }
      }
    }
  }
  if (!renamed.size) {
    return dependencies;
  }
  // A ref another component still carries keeps its entries, and the renamed
  // component gets a copy of them.
  const kept = new Set(all.map((component) => component["bom-ref"]));
  const rename = (refs) =>
    refs?.flatMap((ref) => {
      if (!renamed.has(ref)) {
        return [ref];
      }
      return kept.has(ref) ? [ref, renamed.get(ref)] : [renamed.get(ref)];
    });
  const rows = [];
  for (const dependency of dependencies) {
    for (const ref of rename([dependency.ref])) {
      const row = { ...dependency, ref };
      for (const field of ["dependsOn", "provides"]) {
        if (row[field]) {
          row[field] = rename(row[field]);
        }
      }
      rows.push(row);
    }
  }
  return mergeDependencies([], rows);
}

/**
 * Add what one sighting of a component records to another.
 *
 * @param {Object} target Component that stays
 * @param {Object} source Component whose evidence and properties are added
 * @returns {void}
 */
function mergeSighting(target, source) {
  for (const property of source.properties || []) {
    target.properties = target.properties || [];
    if (
      !target.properties.some(
        (known) =>
          known.name === property.name && known.value === property.value,
      )
    ) {
      target.properties.push(property);
    }
  }
  if (!source.evidence) {
    return;
  }
  target.evidence = target.evidence || {};
  const occurrences = target.evidence.occurrences || [];
  for (const occurrence of source.evidence.occurrences || []) {
    if (!occurrences.some((o) => o.location === occurrence.location)) {
      occurrences.push(occurrence);
    }
  }
  if (occurrences.length) {
    target.evidence.occurrences = occurrences;
  }
  const identities = [target.evidence.identity || []].flat();
  for (const identity of [source.evidence.identity || []].flat()) {
    const known = identities.find((entry) => entry.field === identity.field);
    if (!known) {
      identities.push(structuredClone(identity));
      continue;
    }
    known.methods = known.methods || [];
    for (const method of identity.methods || []) {
      if (!known.methods.some((m) => m.value === method.value)) {
        known.methods.push(method);
      }
    }
  }
  if (identities.length) {
    target.evidence.identity = identities;
  }
}

/**
 * The component a Composer lock of a site listed for a plugin, a theme or
 * core.
 *
 * @param {Object[]} components Components of the BOM
 * @param {string[]} sameAs Purls Composer knows the code by
 * @param {string[]} directories Directories that hold the locks of the site
 * @returns {Object|undefined} Component
 */
function listedByLock(components, sameAs, directories) {
  return components.find(
    (component) =>
      sameAs.includes(component.purl) &&
      (!directories ||
        sourceDirectories(component).some((directory) =>
          directories.includes(directory),
        )),
  );
}

/**
 * Write detected applications into a BOM.
 *
 * The versions of the manifests of each application are corrected. With
 * `addComponents`, the component of each application and the components that
 * come with it are added, one for each bom-ref with the evidence of every
 * place it was found in, and the subject depends on each of them.
 *
 * @param {DetectedApplication[]} applications Detected applications
 * @param {Object} bom `components`, `parentComponent` and `dependencies`;
 *   the components are changed in place
 * @param {Object} options CLI options
 * @param {Object} context How to apply
 * @param {string} context.scanPath Scanned path
 * @param {boolean} [context.addComponents] Add the application components
 * @returns {{components: Object[], dependencies: Object[]}} The new lists
 */
export function applyPhpApplications(
  applications,
  bom,
  options,
  { scanPath, addComponents = false },
) {
  let components = bom.components || [];
  let dependencies = bom.dependencies || [];
  if (!applications.length) {
    return { components, dependencies };
  }
  dependencies = correctManifestVersions(applications, bom, options, scanPath);
  if (!addComponents) {
    return { components, dependencies };
  }
  components = [...components];
  const refs = [];
  const found = new Map();
  for (const app of applications) {
    for (const entry of [app.component, ...(app.components || [])]) {
      if (!entry) {
        continue;
      }
      const { sameAs, sameAsDirectories, ...added } = structuredClone(entry);
      // CycloneDX 1.4 has no identity or occurrence evidence.
      if (options.specVersion < 1.5) {
        delete added.evidence;
      }
      // Decided for each sighting, since the lock of one site says nothing
      // about the copy installed in another.
      const listed =
        sameAs && listedByLock(components, sameAs, sameAsDirectories);
      if (listed) {
        added.properties = added.properties.filter(
          (property) => property.name !== "cdx:purl:proposedType",
        );
        mergeSighting(listed, added);
        refs.push(listed["bom-ref"] || listed.purl);
        continue;
      }
      const known = found.get(added["bom-ref"]);
      if (known) {
        mergeSighting(known, added);
      } else {
        found.set(added["bom-ref"], added);
      }
    }
  }
  for (const added of found.values()) {
    const existing = components.find((c) => c["bom-ref"] === added["bom-ref"]);
    if (existing) {
      mergeSighting(existing, added);
      refs.push(existing["bom-ref"]);
      continue;
    }
    components.push(added);
    refs.push(added["bom-ref"]);
  }
  const parentRef = bom.parentComponent?.["bom-ref"];
  if (parentRef && refs.length) {
    dependencies = mergeDependencies(
      dependencies,
      [
        {
          ref: parentRef,
          dependsOn: [...new Set(refs)]
            .filter((ref) => ref !== parentRef)
            .sort(),
        },
      ],
      bom.parentComponent,
    );
  }
  return { components, dependencies };
}
