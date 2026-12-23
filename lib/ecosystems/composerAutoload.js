// Which installed composer package holds a PHP class, the way composer's
// autoloader looks it up. The vendor directory is read, never executed: the
// files come from the scanned project, so every path stays inside it.

import { statSync } from "node:fs";
import { join, resolve } from "node:path";

import { readScanFileText, realPathWithin } from "../core/boundedFile.js";

const MAX_COMPOSER_JSON_BYTES = 1024 * 1024;
const MAX_INSTALLED_JSON_BYTES = 32 * 1024 * 1024;
const MAX_AUTOLOAD_DIRS = 50000;
const MAX_CLASS_NAME_LENGTH = 1024;
const MAX_CACHED_CLASSES = 100000;

function parseJsonFile(file, maxBytes, projectDir) {
  const text = readScanFileText(file, maxBytes, projectDir);
  if (text === undefined) {
    return undefined;
  }
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// The class of a type that may name a member: `A\B.method`, `A\B->property`,
// `A\B::CONSTANT`.
function classOfType(typeName) {
  let name = `${typeName ?? ""}`;
  if (name.length > MAX_CLASS_NAME_LENGTH) {
    return undefined;
  }
  for (const separator of ["->", "::", ".", "(", "[", "<", "$", " "]) {
    name = name.split(separator)[0];
  }
  if (name.startsWith("\\")) {
    name = name.slice(1);
  }
  const usable = name
    .split("\\")
    .every((part) => part && !part.includes("/") && !part.includes("\0"));
  return usable ? name : undefined;
}

// Prefix -> [{dir, packageName}] of one autoload style, from every package
function indexAutoload(packages, vendorDir, style) {
  const dirsByPrefix = new Map();
  let count = 0;
  for (const pkg of packages) {
    const mapping = pkg?.autoload?.[style];
    if (typeof pkg?.name !== "string" || !mapping) {
      continue;
    }
    const packageDir =
      typeof pkg["install-path"] === "string"
        ? resolve(vendorDir, "composer", pkg["install-path"])
        : resolve(vendorDir, ...pkg.name.split("/"));
    for (const [key, value] of Object.entries(mapping)) {
      const prefix = key.startsWith("\\") ? key.slice(1) : key;
      for (const dir of Array.isArray(value) ? value : [value]) {
        if (typeof dir !== "string" || count >= MAX_AUTOLOAD_DIRS) {
          continue;
        }
        count++;
        if (!dirsByPrefix.has(prefix)) {
          dirsByPrefix.set(prefix, []);
        }
        dirsByPrefix.get(prefix).push({
          dir: resolve(packageDir, dir),
          packageName: pkg.name.toLowerCase(),
        });
      }
    }
  }
  return {
    dirsByPrefix,
    prefixLengths: Array.from(
      new Set(Array.from(dirsByPrefix.keys(), (prefix) => prefix.length)),
    ).sort((a, b) => b - a),
  };
}

// Path of a class below an autoload directory. PSR-4 drops the prefix from the
// path; PSR-0 keeps it and reads `_` in the class name as a directory.
function classPath(className, prefix, style) {
  if (style === "psr-4") {
    const parts = className.slice(prefix.length).split("\\");
    return parts.every(Boolean) ? `${join(...parts)}.php` : undefined;
  }
  const parts = className.split("\\");
  parts.push(...parts.pop().split("_").filter(Boolean));
  return `${join(...parts)}.php`;
}

function isFileWithin(file, projectDir) {
  const real = realPathWithin(file, projectDir);
  if (!real) {
    return false;
  }
  try {
    return statSync(real).isFile();
  } catch {
    return false;
  }
}

// The packages holding the class file under the longest prefix that has it
function packagesHolding(className, index, style, projectDir) {
  for (const length of index.prefixLengths) {
    if (length > className.length) {
      continue;
    }
    const prefix = className.slice(0, length);
    const entries = index.dirsByPrefix.get(prefix);
    const path = entries && classPath(className, prefix, style);
    if (!path) {
      continue;
    }
    const holders = entries.filter((entry) =>
      isFileWithin(join(entry.dir, path), projectDir),
    );
    if (holders.length) {
      return [...new Set(holders.map((entry) => entry.packageName))];
    }
  }
  return [];
}

function loadAutoloadIndexes(projectDir) {
  const composerJson = parseJsonFile(
    join(projectDir, "composer.json"),
    MAX_COMPOSER_JSON_BYTES,
    projectDir,
  );
  const configured = composerJson?.config?.["vendor-dir"];
  const vendorDir = resolve(
    projectDir,
    typeof configured === "string" && configured ? configured : "vendor",
  );
  const installed = parseJsonFile(
    join(vendorDir, "composer", "installed.json"),
    MAX_INSTALLED_JSON_BYTES,
    projectDir,
  );
  // Composer 1 writes the list of packages, composer 2 wraps it
  const packages = Array.isArray(installed) ? installed : installed?.packages;
  if (!Array.isArray(packages)) {
    return [];
  }
  // Composer tries every PSR-4 prefix before the PSR-0 ones
  return ["psr-4", "psr-0"].map((style) => ({
    style,
    index: indexAutoload(packages, vendorDir, style),
  }));
}

/**
 * A lookup of the installed composer packages that hold a class file. Composer
 * tries the longest PSR-4 (then PSR-0) prefix of the class first and falls
 * back to shorter ones while the file does not exist.
 *
 * @param {string} projectDir directory of the composer project
 * @returns {(typeName: string) => string[]} lower-case `vendor/name` of the
 *   packages holding the class of a type; empty when there is no vendor
 *   metadata or no package holds the file
 */
export function createComposerClassResolver(projectDir) {
  const cache = new Map();
  let autoload;
  return (typeName) => {
    const className = projectDir && classOfType(typeName);
    if (!className) {
      return [];
    }
    let holders = cache.get(className);
    if (!holders) {
      autoload ??= loadAutoloadIndexes(projectDir);
      holders = [];
      for (const { style, index } of autoload) {
        holders = packagesHolding(className, index, style, projectDir);
        if (holders.length) {
          break;
        }
      }
      if (cache.size < MAX_CACHED_CLASSES) {
        cache.set(className, holders);
      }
    }
    return holders;
  };
}
