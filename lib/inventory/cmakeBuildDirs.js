/**
 * Where a C/C++ project's build trees are: the build directories its CMake
 * presets configure, and the conventional ones (`build`, `build-<name>`,
 * `out`, `builddir`, `cmake-build-<name>`). Shared by the lookups for
 * `CMakeCache.txt` and for the compilation database, so both search the same
 * places in the same order.
 */

import "../core/directoryOrder.js";

import { readdirSync, statSync } from "node:fs";
import { platform } from "node:os";
import {
  basename,
  delimiter,
  dirname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  sep,
} from "node:path";

import { isSecureMode, readEnvironmentVariable } from "../core/activity.js";
import { readScanFileText, realPathWithin } from "../core/boundedFile.js";
import { compareCodeUnits } from "../core/compare.js";
import { isWin } from "../core/paths.js";
import {
  expandPresetMacros,
  parseCmakePresets,
  resolveConfigurePresets,
} from "../parsers/cmakePresets.js";

/** Presets files CMake reads from the source directory, in order. */
const PRESETS_FILES = ["CMakePresets.json", "CMakeUserPresets.json"];

/** A presets file larger than this is not read. */
const MAX_PRESETS_FILE_BYTES = 4 * 1024 * 1024;

/** At most this many presets files are read, includes counted. */
const MAX_PRESETS_FILES = 64;

/**
 * The process environment variables `$env{NAME}` and `$penv{NAME}` may read:
 * where out-of-tree build directories are, and the toolchain choices CMake and
 * vcpkg take from the environment. A presets file comes with the scanned
 * project and its expanded strings are reported, so it does not get to name
 * any other variable of the cdxgen process.
 */
const PRESET_ENVIRONMENT_VARIABLES = new Set([
  "HOME",
  "USERPROFILE",
  "TMPDIR",
  "TEMP",
  "TMP",
  "CC",
  "CXX",
  "CMAKE_BUILD_TYPE",
  "CMAKE_GENERATOR",
  "CMAKE_TOOLCHAIN_FILE",
  "VCPKG_ROOT",
  "VCPKG_INSTALLATION_ROOT",
  "VCPKG_DEFAULT_TRIPLET",
]);

/** At most this many `include` entries are followed, repeated ones counted. */
const MAX_PRESETS_INCLUDES = 1024;

/** At most this many build directories are proposed. */
const MAX_BUILD_DIRS = 128;

const HOST_SYSTEM_NAMES = {
  darwin: "Darwin",
  linux: "Linux",
  win32: "Windows",
  freebsd: "FreeBSD",
  openbsd: "OpenBSD",
  netbsd: "NetBSD",
  sunos: "SunOS",
  aix: "AIX",
};

/**
 * Whether `child` is `parent` or inside it. Only a whole `..` segment leaves
 * the parent: an entry named `..name` is inside it.
 *
 * @param {string} child Path to test
 * @param {string} parent Directory
 * @returns {boolean}
 */
export function isInsideDir(child, parent) {
  const rel = relative(resolve(parent), resolve(child));
  return (
    rel === "" ||
    (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
  );
}

/**
 * Whether a resolved path is on another machine than the project. On Windows
 * a UNC path (`\\host\share\...`) names a host, and looking at it makes
 * the system connect to that host and sign in as the user; a device path
 * (`\\?\...`, `\\.\...`) is treated alike. The share the project itself
 * is on is not another machine. Never true on POSIX, where a resolved path
 * starts with `/`.
 *
 * @param {string} abs Resolved path
 * @param {string} sourceDir Resolved project source directory
 * @returns {boolean}
 */
export function isOnAnotherHost(abs, sourceDir) {
  if (!abs.startsWith("\\\\")) {
    return false;
  }
  const { root } = parse(sourceDir);
  // `\\?\UNC\` is the root of every share, so it says nothing about the host
  return !isInsideDir(abs, /^\\\\[?.]\\UNC\\$/i.test(root) ? sourceDir : root);
}

/**
 * The key `findEnclosingDir` looks a directory up by: its resolved path,
 * lower-cased on Windows, where paths compare without regard to case.
 *
 * @param {string} dir Directory
 * @returns {string}
 */
export function dirKey(dir) {
  const abs = resolve(dir);
  return isWin ? abs.toLowerCase() : abs;
}

/**
 * The deepest of the given directories that `child` is or is inside. Walks
 * up from `child`, so a lookup costs the depth of the path rather than the
 * number of directories: the lists come from the scanned project, and so
 * does the number of paths looked up.
 *
 * @param {string} child Path to test
 * @param {Set<string>|Map<string, *>} dirs Directories, keyed by `dirKey`
 * @returns {string|undefined} The key of the directory, if any
 */
export function findEnclosingDir(child, dirs) {
  for (let dir = dirKey(child); ; dir = dirname(dir)) {
    if (dirs.has(dir)) {
      return dir;
    }
    if (dirname(dir) === dir) {
      return undefined;
    }
  }
}

function isDirectory(p) {
  try {
    return statSync(p).isDirectory();
  } catch (_err) {
    return false;
  }
}

function readSmallFile(p, sourceDir) {
  // The size a file reports does not bound what reading it returns (a procfs
  // file reports 0 bytes), so the reader takes the size from the open
  // descriptor and reads no more than that. A symlink is followed while it
  // stays inside the source directory.
  return readScanFileText(p, MAX_PRESETS_FILE_BYTES, sourceDir);
}

/**
 * The process environment as presets read it. The macro of a variable that is
 * not listed stays as written.
 *
 * @param {string} name Variable name
 * @returns {string|undefined}
 */
function readPresetEnvironmentVariable(name) {
  return PRESET_ENVIRONMENT_VARIABLES.has(name)
    ? readEnvironmentVariable(name)
    : `$penv{${name}}`;
}

/**
 * CMake's `${hostSystemName}` for this host.
 *
 * @returns {string}
 */
export function hostSystemName() {
  return HOST_SYSTEM_NAMES[platform()] || platform();
}

/**
 * Read a project's presets documents: `CMakePresets.json` and
 * `CMakeUserPresets.json`, each followed by the files it includes (schema
 * version 4 and later). An include outside the project, or one that a link
 * leads out of it, is not read. A file is read once, however many names it is
 * included under.
 *
 * @param {string} root Project source directory
 * @returns {Array<{file: string, fileDir: string, document: Object}>}
 */
export function readCmakePresetDocuments(root) {
  const sourceDir = resolve(root);
  const documents = [];
  const seen = new Set();
  const read = new Set();
  let includes = 0;
  const visit = (file) => {
    const abs = resolve(file);
    if (seen.has(abs) || seen.size >= MAX_PRESETS_FILES) {
      return;
    }
    seen.add(abs);
    if (!isInsideDir(abs, sourceDir)) {
      return;
    }
    // A file is told apart by what it is: one that includes itself through a
    // link would otherwise be read again under every longer name.
    const real = realPathWithin(abs, sourceDir);
    if (real === undefined || read.has(real)) {
      return;
    }
    read.add(real);
    const document = parseCmakePresets(readSmallFile(abs, sourceDir));
    if (!document) {
      return;
    }
    const fileDir = dirname(abs);
    documents.push({ file: abs, fileDir, document });
    for (const include of document.include) {
      // The limit on files does not end this loop: an entry that leads
      // nowhere new still costs its expansion.
      if (seen.size >= MAX_PRESETS_FILES || ++includes > MAX_PRESETS_INCLUDES) {
        break;
      }
      const expanded = expandPresetMacros(include, {
        sourceDir,
        sourceParentDir: dirname(sourceDir),
        sourceDirName: basename(sourceDir),
        fileDir,
        pathListSep: delimiter,
        hostSystemName: hostSystemName(),
        penv: readPresetEnvironmentVariable,
      });
      visit(isAbsolute(expanded) ? expanded : join(fileDir, expanded));
    }
  };
  for (const name of PRESETS_FILES) {
    visit(join(sourceDir, name));
  }
  return documents;
}

/**
 * The visible configure presets of a project, resolved and with their macros
 * expanded for this host.
 *
 * @param {string} root Project source directory
 * @returns {Object[]} See `resolveConfigurePresets`
 */
export function readCmakeConfigurePresets(root) {
  const sourceDir = resolve(root);
  const documents = readCmakePresetDocuments(sourceDir);
  if (!documents.length) {
    return [];
  }
  return resolveConfigurePresets(documents, {
    sourceDir,
    sourceParentDir: dirname(sourceDir),
    sourceDirName: basename(sourceDir),
    hostSystemName: hostSystemName(),
    pathListSep: delimiter,
    penv: readPresetEnvironmentVariable,
  });
}

function childDirs(dir, accept = () => true) {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && accept(e.name))
      .map((e) => join(dir, e.name))
      .sort();
  } catch (_err) {
    return [];
  }
}

/** The order conventional build directories are searched in. */
function conventionalRank(dir) {
  const name = basename(dir);
  if (name === "build") {
    return 0;
  }
  if (name === "out") {
    return 2;
  }
  if (name === "builddir") {
    return 3;
  }
  if (name.startsWith("cmake-build-")) {
    return 4;
  }
  return 1;
}

/**
 * The directories a project's build trees may be in, most specific first:
 * the directory of an explicit `--cmake-cache`, the build directories of its
 * configure presets, then the `build`, `build-<name>`, `out`, `builddir` and
 * `cmake-build-<name>` directories at the project root, and the directories
 * one level below `build`, `out` and `out/build` (where Visual Studio puts
 * preset builds). Only existing directories are listed; in secure mode, only
 * those inside the project.
 *
 * @param {string} root Project source directory
 * @param {Object} [options] CLI options (`cmakeCache`)
 * @returns {string[]} Absolute directories, without duplicates
 */
export function cmakeBuildDirCandidates(root, options = {}) {
  const sourceDir = resolve(root);
  const dirs = [];
  const add = (d, explicit = false) => {
    if (!d || dirs.length >= MAX_BUILD_DIRS) {
      return;
    }
    const abs = resolve(d);
    if (dirs.includes(abs) || abs === sourceDir) {
      return;
    }
    // Only the directory of an explicit --cmake-cache may lie outside the
    // project, and not in secure mode; a preset's binaryDir or a
    // conventional build directory must resolve inside it, links included.
    if (
      (!explicit || isSecureMode) &&
      (!isInsideDir(abs, sourceDir) || !realPathWithin(abs, sourceDir))
    ) {
      return;
    }
    if (isDirectory(abs)) {
      dirs.push(abs);
    }
  };
  if (options.cmakeCache) {
    add(dirname(resolve(`${options.cmakeCache}`)), true);
  }
  if (!isDirectory(sourceDir)) {
    return dirs;
  }
  for (const preset of readCmakeConfigurePresets(sourceDir)) {
    add(preset.binaryDir);
  }
  const rootBuildDirs = childDirs(
    sourceDir,
    (name) =>
      name.startsWith("build") ||
      name === "out" ||
      name.startsWith("cmake-build-"),
  );
  rootBuildDirs.sort(
    (a, b) =>
      conventionalRank(a) - conventionalRank(b) || compareCodeUnits(a, b),
  );
  for (const d of rootBuildDirs) {
    add(d);
  }
  for (const parent of [
    join(sourceDir, "build"),
    join(sourceDir, "out"),
    join(sourceDir, "out", "build"),
  ]) {
    for (const d of childDirs(parent)) {
      add(d);
    }
  }
  return dirs;
}
