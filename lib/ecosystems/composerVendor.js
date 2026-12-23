/**
 * Find the Composer vendor directories of a scanned tree, and the project
 * each belongs to.
 */
import { dirname, join, relative, resolve, sep } from "node:path";

import { readScanFileText } from "../core/boundedFile.js";
import { getAllFiles } from "../core/fs.js";

const MAX_COMPOSER_JSON_BYTES = 1024 * 1024;

// A large project installs a few hundred packages, which Composer records in a
// few megabytes.
export const MAX_COMPOSER_INSTALLED_BYTES = 32 * 1024 * 1024;

// A vendor directory is this many levels below its project at most, when
// composer.json moves it with `config.vendor-dir`.
const MAX_VENDOR_DIR_DEPTH = 4;

/**
 * @typedef {Object} ComposerVendor
 * @property {string} file Its `composer/installed.json`
 * @property {string} vendorDir Vendor directory
 * @property {string} projectDir Directory of the project that installed it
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
 * The vendor directory the composer.json of a directory installs into.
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
    return resolve(
      directory,
      typeof configured === "string" && configured ? configured : "vendor",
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

// The closest directory above a vendor directory whose composer.json installs
// into it, else its parent.
function projectDirectory(vendorDir, scanPath) {
  let directory = vendorDir;
  for (let depth = 0; depth < MAX_VENDOR_DIR_DEPTH; depth++) {
    directory = dirname(directory);
    if (directory !== scanPath && !isBelow(scanPath, directory)) {
      break;
    }
    if (configuredVendorDir(directory, scanPath) === vendorDir) {
      return directory;
    }
  }
  return vendorDir === scanPath ? vendorDir : dirname(vendorDir);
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
      projectDir: projectDirectory(vendor.vendorDir, scanPath),
    }))
    .filter((vendor) => options.multiProject || vendor.projectDir === scanPath);
}
