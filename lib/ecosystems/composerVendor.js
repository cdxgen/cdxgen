/**
 * Find the Composer vendor directories of a scanned tree, and the project
 * each belongs to.
 */
import { basename, dirname, join, relative, resolve, sep } from "node:path";

import { readScanFileText } from "../core/boundedFile.js";
import { getAllFiles, isScanFile, safeExistsSync } from "../core/fs.js";

const MAX_COMPOSER_JSON_BYTES = 1024 * 1024;

// A large project installs a few hundred packages, which Composer records in a
// few megabytes.
export const MAX_COMPOSER_INSTALLED_BYTES = 32 * 1024 * 1024;

// Types of packages that Composer itself installs to the vendor directory, or
// nowhere in the case of a metapackage.
const VENDOR_TYPES = new Set([
  "composer-installer",
  "composer-plugin",
  "library",
  "metapackage",
  "php-ext",
  "phpstan-extension",
  "project",
  "symfony-bundle",
]);

// A vendor directory is this many levels below its project at most, when
// composer.json moves it with `config.vendor-dir`.
const MAX_VENDOR_DIR_DEPTH = 4;

/**
 * @typedef {Object} ComposerVendor
 * @property {string} file Its `composer/installed.json`
 * @property {string} vendorDir Vendor directory
 * @property {string} projectDir Directory of the project that installed it
 * @property {boolean} selfInstalled Whether the project installs into its own
 *   directory, so that its composer.lock is in the vendor directory
 */

/**
 * Whether path is below directory.
 *
 * @param {string} directory Directory
 * @param {string} path Path
 * @returns {boolean}
 */
export function isBelow(directory, path) {
  const inside = relative(resolve(directory), resolve(path));
  return !!inside && inside !== ".." && !inside.startsWith(`..${sep}`);
}

/**
 * The vendor directory the composer.json of a directory installs into. As in
 * Composer, a `vendor-dir` of "" or "." is the directory of the composer.json.
 *
 * @param {string} directory Directory of the project
 * @param {string} scanRoot Directory the composer.json must resolve inside
 * @returns {string|undefined} Vendor directory, or undefined without a
 *   readable composer.json
 */
export function configuredVendorDir(directory, scanRoot) {
  try {
    const manifest = JSON.parse(
      readScanFileText(
        join(directory, "composer.json"),
        MAX_COMPOSER_JSON_BYTES,
        scanRoot,
      ),
    );
    const configured = manifest.config?.["vendor-dir"];
    // Composer drops trailing slashes before it resolves the path.
    return resolve(
      directory,
      typeof configured === "string"
        ? configured.replace(/[/\\]+$/, "")
        : "vendor",
    );
  } catch {
    return undefined;
  }
}

/**
 * Read a `composer/installed.json`. Composer 2 writes
 * `{packages, dev, dev-package-names}`, and Composer 1 a bare array. The
 * entries are not checked.
 *
 * @param {string} installedFile composer/installed.json file
 * @param {string} [scanRoot] Directory the file must resolve inside
 * @returns {{packages: unknown[], devPackageNames: unknown[]}|undefined}
 *   undefined for JSON of another shape
 * @throws {Error} When the file cannot be read, is too large or is not JSON
 */
export function readComposerInstalled(installedFile, scanRoot) {
  const data = JSON.parse(
    readScanFileText(installedFile, MAX_COMPOSER_INSTALLED_BYTES, scanRoot),
  );
  const packages = Array.isArray(data) ? data : data?.packages;
  if (!Array.isArray(packages)) {
    return undefined;
  }
  const devPackageNames = data["dev-package-names"];
  return {
    packages,
    devPackageNames: Array.isArray(devPackageNames) ? devPackageNames : [],
  };
}

/**
 * The names of the packages that a project which installs into its own
 * directory has there, from its composer.lock and composer/installed.json.
 *
 * @param {string} directory Directory of the project
 * @param {string} scanRoot Directory the files must resolve inside
 * @returns {Set<string>} Package names in lower case
 */
export function composerPackageNames(directory, scanRoot) {
  const names = new Set();
  for (const file of ["composer.lock", join("composer", "installed.json")]) {
    let data;
    try {
      data = JSON.parse(
        readScanFileText(
          join(directory, file),
          MAX_COMPOSER_INSTALLED_BYTES,
          scanRoot,
        ),
      );
    } catch {
      continue;
    }
    for (const list of [data, data?.packages, data?.["packages-dev"]]) {
      for (const entry of Array.isArray(list) ? list : []) {
        if (typeof entry?.name === "string") {
          names.add(entry.name.toLowerCase());
        }
      }
    }
  }
  return names;
}

/**
 * Create a test for the entries of a composer.lock that are installed. In an
 * image a lock also names what its project was developed with, or what nobody
 * installed at all.
 *
 * @param {string[]} vendorDirs Directories the project can have installed to
 * @param {string} scanRoot Directory the files must resolve inside
 * @returns {(entry: Object, isDev: boolean) => boolean}
 */
export function installedComposerTest(vendorDirs, scanRoot) {
  const names = new Set();
  let hasRecord = false;
  // Directories that do not record what they hold
  const unrecorded = [];
  for (const vendorDir of new Set(vendorDirs)) {
    let packages;
    try {
      packages = readComposerInstalled(
        join(vendorDir, "composer", "installed.json"),
        scanRoot,
      )?.packages;
    } catch {
      // Judged by its directories.
    }
    if (packages) {
      hasRecord = true;
      for (const entry of packages) {
        if (typeof entry?.name === "string") {
          names.add(entry.name.toLowerCase());
        }
      }
    } else if (safeExistsSync(vendorDir)) {
      unrecorded.push(vendorDir);
    }
  }
  return (entry, isDev) => {
    const name = entry?.name;
    if (
      typeof name !== "string" ||
      !/^[\w-][\w.-]*\/[\w-][\w.-]*$/.test(name)
    ) {
      return false;
    }
    if (names.has(name.toLowerCase())) {
      return true;
    }
    // Composer puts a metapackage nowhere, and an installer plugin can put a
    // theme or a module of another system anywhere. The plugin itself is in the
    // vendor directory, so without one nothing was installed.
    const isMeta = entry.type === "metapackage" && unrecorded.length > 0;
    if (!isDev && (isMeta || !VENDOR_TYPES.has(entry.type ?? "library"))) {
      return !hasRecord && unrecorded.length > 0;
    }
    return unrecorded.some((vendorDir) =>
      safeExistsSync(join(vendorDir, name)),
    );
  };
}

// The project that installed a vendor directory: the closest one, from the
// directory itself upwards, whose composer.json installs into it, else its
// parent. A directory can also be its own project (`"vendor-dir": "."`, as in
// Nextcloud's 3rdparty/), which without a readable composer.json shows in the
// composer.lock beside composer/installed.json. A directory named vendor is
// never its own project.
function installingProject(vendorDir, scanPath) {
  const canBeOwn = basename(vendorDir) !== "vendor";
  const ownVendorDir = configuredVendorDir(vendorDir, scanPath);
  const own = { projectDir: vendorDir, selfInstalled: true };
  if (canBeOwn && ownVendorDir === vendorDir) {
    return own;
  }
  let directory = vendorDir;
  for (let depth = 0; depth < MAX_VENDOR_DIR_DEPTH; depth++) {
    directory = dirname(directory);
    if (directory !== scanPath && !isBelow(scanPath, directory)) {
      break;
    }
    if (configuredVendorDir(directory, scanPath) === vendorDir) {
      return { projectDir: directory, selfInstalled: false };
    }
  }
  if (
    canBeOwn &&
    !ownVendorDir &&
    isScanFile(join(vendorDir, "composer.lock"), scanPath)
  ) {
    return own;
  }
  return {
    projectDir: vendorDir === scanPath ? vendorDir : dirname(vendorDir),
    selfInstalled: false,
  };
}

// Whether a directory is below one of the directories.
function isBelowAny(directories, directory) {
  let parent = dirname(directory);
  while (parent !== directory) {
    if (directories.has(parent)) {
      return true;
    }
    directory = parent;
    parent = dirname(directory);
  }
  return false;
}

/**
 * The vendor directories that hold a `composer/installed.json`, whatever they
 * are named. Without `multiProject`, only those of the scanned directory.
 *
 * A vendor directory inside another one is left out. It holds the private
 * copies an installed package bundles, as rector/rector does, and the lock or
 * installed.json of the project lists that package.
 *
 * @param {string} path Scanned path
 * @param {Object} options CLI options
 * @returns {ComposerVendor[]} Vendor directories
 */
export function findComposerVendors(path, options) {
  const scanPath = resolve(path);
  const pattern = options.multiProject
    ? "**/composer/installed.json"
    : "{composer,*/composer,*/*/composer}/installed.json";
  const found = getAllFiles(path, pattern, options).map((file) => ({
    file,
    vendorDir: dirname(dirname(resolve(file))),
  }));
  const vendorDirs = new Set(found.map((vendor) => vendor.vendorDir));
  return found
    .filter((vendor) => !isBelowAny(vendorDirs, vendor.vendorDir))
    .map((vendor) => ({
      ...vendor,
      ...installingProject(vendor.vendorDir, scanPath),
    }))
    .filter((vendor) => options.multiProject || vendor.projectDir === scanPath);
}
