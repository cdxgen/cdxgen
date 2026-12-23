/**
 * Which package provides a C/C++ header, from the file the include resolved
 * to. atom 4 and later name that file in each include's usages slice
 * (`resolvedPath`); with it, a header is attributed exactly instead of by its
 * name: to the project itself, to a dependency whose sources CMake fetched or
 * a submodule checked out, to code the project vendors, to a port vcpkg
 * installed, to a package in the Conan cache, or to the operating-system
 * package that owns the file.
 *
 * Layer 3: reads the vcpkg installed tree and the Conan cache, and asks the
 * OS package manager about a file (`dpkg-query -S`, `rpm -qf`, `apk info -W`,
 * or the Homebrew Cellar path).
 */

import "../core/directoryOrder.js";

import { readdirSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import {
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { readEnvironmentVariable } from "../core/activity.js";
import { readScanFileText, realPathWithin } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import {
  dirKey,
  findEnclosingDir,
  isInsideDir,
  isOnAnotherHost,
} from "../inventory/cmakeBuildDirs.js";
import { resolvePackageForFile } from "../inventory/osPackageResolver.js";

/**
 * The include slices of an atom C/C++ usages report: for each header as
 * written, the files it resolved to, whether it was written as a system
 * include, and the functions the including files call that it declares.
 * Slices from atom releases that do not name the resolved file contribute no
 * paths and no symbols.
 *
 * @param {Object} sliceData Parsed atom usages report
 * @returns {Map<string, {paths: Set<string>, system: boolean, symbols: Set<string>}>}
 */
export function parseCIncludeSlices(sliceData) {
  const includes = new Map();
  for (const slice of sliceData?.objectSlices || []) {
    if (!slice || !`${slice.code || ""}`.startsWith("#include")) {
      continue;
    }
    const header = slice.fullName;
    if (!header) {
      continue;
    }
    const entry = includes.get(header) || {
      paths: new Set(),
      system: false,
      symbols: new Set(),
    };
    if (
      typeof slice.resolvedPath === "string" &&
      slice.resolvedPath.length &&
      slice.resolvedPath.length <= MAX_PATH_LENGTH
    ) {
      entry.paths.add(slice.resolvedPath);
    }
    entry.system = entry.system || slice.isSystem === true;
    for (const symbol of Array.isArray(slice.importedSymbols)
      ? slice.importedSymbols
      : []) {
      if (typeof symbol === "string" && symbol.length) {
        entry.symbols.add(symbol);
      }
    }
    includes.set(header, entry);
  }
  return includes;
}

/** No path longer than this is one the system accepts. */
const MAX_PATH_LENGTH = 4096;

/** The largest vcpkg port file list read. */
const MAX_VCPKG_LIST_BYTES = 16 * 1024 * 1024;

/** The file lists of all `vcpkg_installed` directories are read up to this. */
const MAX_VCPKG_INDEX_BYTES = 64 * 1024 * 1024;

/** The vcpkg file index holds at most this many files. */
const MAX_VCPKG_INDEX_FILES = 1024 * 1024;

/** A list line longer than this is not a path vcpkg wrote and is skipped. */
const MAX_VCPKG_LINE_LENGTH = MAX_PATH_LENGTH;

/**
 * The file lists of a `vcpkg_installed` directory. vcpkg lists a port's files
 * in `vcpkg/info/<port>_<version>_<triplet>.list`, so the name of a list tells
 * the port, its version and its triplet.
 *
 * @param {string} dir `vcpkg_installed` directory
 * @returns {Array<{list: string, owner: {port: string, version: string, triplet: string, portVersion?: string}}>}
 *   The file name of each list and the port it belongs to
 */
function vcpkgInstalledLists(dir) {
  const lists = [];
  let names;
  try {
    names = readdirSync(join(dir, "vcpkg", "info"));
  } catch (_err) {
    return lists;
  }
  for (const list of names) {
    // A list that links out of the installed directory is not one of its
    // ports.
    if (
      !list.endsWith(".list") ||
      !realPathWithin(join(dir, "vcpkg", "info", list), dir)
    ) {
      continue;
    }
    const stem = list.slice(0, -".list".length);
    const first = stem.indexOf("_");
    const last = stem.lastIndexOf("_");
    if (first <= 0 || last <= first) {
      continue;
    }
    // vcpkg spells a port version as `<version>#<port-version>`; the port
    // version is a packaging revision of the same upstream release.
    const [version, portVersion] = stem.slice(first + 1, last).split("#");
    lists.push({
      list,
      owner: {
        port: stem.slice(0, first),
        version,
        triplet: stem.slice(last + 1),
        ...(portVersion ? { portVersion } : {}),
      },
    });
  }
  return lists;
}

/**
 * The ports vcpkg installed into the given `vcpkg_installed` directories, from
 * the names of their file lists; the lists themselves are not read.
 *
 * @param {string[]} installedDirs `vcpkg_installed` directories
 * @returns {Map<string, {version: string, triplet: string, portVersion?: string}>}
 *   The first installed version of each port
 */
export function readVcpkgInstalledPorts(installedDirs) {
  const ports = new Map();
  for (const dir of installedDirs) {
    for (const { owner } of vcpkgInstalledLists(dir)) {
      const { port, ...installed } = owner;
      if (!ports.has(port)) {
        ports.set(port, installed);
      }
    }
  }
  return ports;
}

/**
 * The key a file of a port list is indexed under: its path relative to the
 * installed directory, with `/` separators. A path that is absolute or leaves
 * the directory is not one vcpkg installed, and has no key.
 *
 * @param {string} line One line of a port list
 * @returns {string|undefined}
 */
function vcpkgFileKey(line) {
  if (line.length > MAX_VCPKG_LINE_LENGTH) {
    return undefined;
  }
  const key = posix.normalize(line.replaceAll("\\", "/"));
  if (
    key.startsWith("/") ||
    key === ".." ||
    key.startsWith("../") ||
    /^[A-Za-z]:/.test(key)
  ) {
    return undefined;
  }
  return key;
}

/**
 * Index the files vcpkg installed into the given `vcpkg_installed`
 * directories: for each directory, the port that installed each file, by the
 * file's path relative to the directory. vcpkg lists a port's files in
 * `vcpkg/info/<port>_<version>_<triplet>.list`, one path per line relative to
 * the installed directory.
 *
 * The lists belong to the scanned project, so a path that is absolute or
 * climbs out of the directory is not indexed, the paths are kept relative so
 * the index is no larger than the lists it was read from, and the bytes and
 * files taken in are capped.
 *
 * @param {string[]} installedDirs `vcpkg_installed` directories
 * @returns {Map<string, Map<string, {port: string, version: string, triplet: string, portVersion?: string}>>}
 *   For each installed directory, the port that owns a relative path
 */
export function readVcpkgInstalledIndex(installedDirs) {
  const index = new Map();
  let bytesLeft = MAX_VCPKG_INDEX_BYTES;
  let filesLeft = MAX_VCPKG_INDEX_FILES;
  for (const dir of installedDirs) {
    if (index.has(dir)) {
      continue;
    }
    const files = new Map();
    index.set(dir, files);
    for (const { list, owner } of vcpkgInstalledLists(dir)) {
      const text = readScanFileText(
        join(dir, "vcpkg", "info", list),
        Math.min(MAX_VCPKG_LIST_BYTES, bytesLeft),
        dir,
      );
      if (text === undefined) {
        continue;
      }
      bytesLeft -= Buffer.byteLength(text);
      let start = 0;
      while (start < text.length) {
        let end = text.indexOf("\n", start);
        if (end === -1) {
          end = text.length;
        }
        const rel = text.slice(start, end).trim();
        start = end + 1;
        if (!rel || rel.endsWith("/")) {
          continue;
        }
        const key = vcpkgFileKey(rel);
        if (key === undefined) {
          continue;
        }
        if (filesLeft <= 0) {
          thoughtLog(
            `The vcpkg file index of ${dir} is capped at ${MAX_VCPKG_INDEX_FILES} files; later files are not attributed to their port.`,
          );
          return index;
        }
        filesLeft--;
        files.set(key, owner);
      }
    }
  }
  return index;
}

/**
 * The package folders of a Conan 2 cache, from its database
 * (`<home>/p/cache.sqlite3`, table `packages`).
 *
 * @param {string} conanHome Conan 2 home (`CONAN_HOME`, or `~/.conan2`)
 * @returns {Array<{dir: string, name: string, version: string}>}
 */
export function conan2Packages(conanHome) {
  const packages = [];
  const db = join(conanHome, "p", "cache.sqlite3");
  if (!safeExistsSync(db)) {
    return packages;
  }
  const sqlite = process.getBuiltinModule?.("node:sqlite");
  if (!sqlite?.DatabaseSync) {
    return packages;
  }
  let handle;
  try {
    handle = new sqlite.DatabaseSync(db, { readOnly: true });
    for (const row of handle
      .prepare("SELECT reference, path FROM packages")
      .all()) {
      if (typeof row.reference === "string" && typeof row.path === "string") {
        const [name, version] = row.reference.split("@")[0].split("/");
        if (name && version) {
          packages.push({
            dir: resolve(conanHome, "p", row.path),
            name,
            version,
          });
        }
      }
    }
  } catch (_err) {
    // a database of another layout tells nothing
  } finally {
    try {
      handle?.close();
    } catch (_err) {
      // already closed
    }
  }
  return packages;
}

/**
 * The Conan package a file belongs to: in a Conan 1 cache
 * (`<home>/.conan/data/<name>/<version>/<user>/<channel>/package/<id>/...`)
 * from its path, in a Conan 2 cache from the cache's database.
 *
 * @param {string} file Absolute path
 * @param {Object[]} conan2 Conan 2 package folders (see `conan2Packages`)
 * @returns {{name: string, version: string}|undefined}
 */
export function conanPackageOf(file, conan2) {
  const segments = file.split(sep);
  const data = segments.findIndex(
    (s, i) => s === "data" && segments[i - 1] === ".conan",
  );
  if (
    data >= 0 &&
    segments.length > data + 6 &&
    segments[data + 5] === "package"
  ) {
    return { name: segments[data + 1], version: segments[data + 2] };
  }
  const hit = conan2.find((p) => isInsideDir(file, p.dir));
  return hit ? { name: hit.name, version: hit.version } : undefined;
}

function propertyValue(component, name) {
  return (component?.properties || []).find((p) => p.name === name)?.value;
}

/**
 * Build the function that attributes a header from the files it resolved
 * to.
 *
 * @param {Object} context
 * @param {string} context.src Project scan root
 * @param {Object[]} [context.components] Components already known: CMake
 *   dependencies (`cdx:cmake:sourceDir`) and vendored code
 *   (`cdx:vendored:path`) claim the headers under their directories
 * @param {string[]} [context.buildDirs] Build directories, searched for
 *   `vcpkg_installed`
 * @param {(a: string) => boolean} [context.isFirstPartyHeader] Whether a
 *   file is the project's own
 * @param {boolean} [context.hostDevPackages=true] Whether a file may be
 *   attributed to a package of this host's Conan cache or operating system
 * @returns {(a: Iterable<string>) => Object|undefined} Given the resolved
 *   files, `{kind: "first-party"}`, `{kind: "component", component}`,
 *   `{kind: "vcpkg", port, version, triplet}`, `{kind: "conan", name,
 *   version}`, `{kind: "os", pkgInfo}`, or `undefined` when no file says.
 *   Its `vcpkgPorts()` lists the ports vcpkg installed.
 */
export function createIncludeAttributor(context) {
  const root = resolve(context.src);
  // the first component to claim a directory owns it, and the deepest
  // directory owns a file inside nested ones
  const owners = new Map();
  for (const component of context.components || []) {
    for (const name of ["cdx:cmake:sourceDir", "cdx:vendored:path"]) {
      const dir = propertyValue(component, name);
      const key = dir && dirKey(resolve(root, dir));
      if (key && !owners.has(key)) {
        owners.set(key, component);
      }
    }
  }
  const installedDirs = [root, ...(context.buildDirs || [])]
    .map((d) => join(d, "vcpkg_installed"))
    // A vcpkg_installed that links out of its directory is not read.
    .filter((d) => realPathWithin(d, dirname(d)));
  let vcpkgIndex;
  const vcpkg = () => {
    vcpkgIndex = vcpkgIndex || readVcpkgInstalledIndex(installedDirs);
    return vcpkgIndex;
  };
  const vcpkgPortOf = (file) => {
    for (const [dir, files] of vcpkg()) {
      const key = relative(dir, file).split(sep).join("/");
      const port = files.get(key);
      if (port) {
        return port;
      }
    }
    return undefined;
  };
  const conanHome =
    readEnvironmentVariable("CONAN_HOME") || join(homedir(), ".conan2");
  let conan2;
  const conan2Folders = () => {
    conan2 = conan2 || conan2Packages(conanHome);
    return conan2;
  };
  const real = (p) => {
    // a usages slice wrote this path: it is not followed to another machine
    if (isOnAnotherHost(resolve(p), root)) {
      return resolve(p);
    }
    try {
      return realpathSync(p);
    } catch (_err) {
      return resolve(p);
    }
  };
  const attributeOne = (file) => {
    if (!file || !isAbsolute(file)) {
      return undefined;
    }
    const abs = resolve(file);
    const ownerDir = findEnclosingDir(abs, owners);
    if (ownerDir) {
      return { kind: "component", component: owners.get(ownerDir) };
    }
    if (context.isFirstPartyHeader?.(abs)) {
      return { kind: "first-party" };
    }
    const port =
      installedDirs.length && (vcpkgPortOf(abs) || vcpkgPortOf(real(abs)));
    if (port) {
      return { kind: "vcpkg", ...port };
    }
    // the Conan cache and the OS packages describe this host, which a server
    // not started with a C/C++ type does not report
    if (context.hostDevPackages === false) {
      return undefined;
    }
    const conan = conanPackageOf(real(abs), conan2Folders());
    if (conan) {
      return { kind: "conan", ...conan };
    }
    if (isInsideDir(abs, root)) {
      return undefined;
    }
    const pkgInfo = resolvePackageForFile(real(abs));
    if (pkgInfo?.name) {
      return { kind: "os", pkgInfo };
    }
    return undefined;
  };
  const attribute = (files) => {
    for (const file of files || []) {
      const target = attributeOne(file);
      if (target) {
        return target;
      }
    }
    return undefined;
  };
  /** The ports vcpkg installed for the project: port to version and triplet. */
  attribute.vcpkgPorts = () => readVcpkgInstalledPorts(installedDirs);
  return attribute;
}
