/**
 * How a C/C++ project is built: its CMake configure presets, the compilers
 * its compilation database or configured build tree names, the
 * security-hardening options it is compiled and linked with, and which of the
 * headers it includes are its own.
 *
 * The presets and compilers become formulation components, the hardening
 * options properties of the project component, and the project's own include
 * directories let the include analysis tell first-party headers from
 * dependencies.
 *
 * Layer 3: this module reads the build tree and may run a compiler (only
 * `--version`, only outside secure mode, only a GCC, Clang, MSVC, Intel,
 * NVIDIA or EDG driver outside the project that is found on the PATH or named
 * by an absolute path in one of the PATH's directories).
 */

import "../core/directoryOrder.js";

import {
  accessSync,
  constants,
  readdirSync,
  realpathSync,
  statSync,
} from "node:fs";
import {
  basename,
  delimiter,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";

import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { readScanFileText, realPathWithin } from "../core/boundedFile.js";
import { compareCodeUnits } from "../core/compare.js";
import { safeSpawnSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { isWin } from "../core/paths.js";
import { findCompileCommands } from "../inventory/atomUtils.js";
import {
  dirKey,
  findEnclosingDir,
  isInsideDir,
  isOnAnotherHost,
  readCmakeConfigurePresets,
} from "../inventory/cmakeBuildDirs.js";
import {
  parseCmakeCache,
  parseCmakeCompilerFile,
} from "../parsers/cmakeCache.js";
import {
  classifyCompilerBanner,
  hardeningSettings,
  splitPosixCommand,
  summarizeCompileDatabase,
} from "../parsers/compileCommands.js";
import { readJsonFile } from "../parsers/largeJson.js";
import { detectCmakeBuildDir, readCmakeCacheText } from "./cmakeResolver.js";

/** The largest CMake<Lang>Compiler.cmake file read. */
const MAX_CMAKE_COMPILER_FILE_BYTES = 1024 * 1024;

/** At most this many include directories of a database are searched. */
const MAX_INCLUDE_DIRS = 4096;

/** No path longer than this is one the system accepts. */
const MAX_PATH_LENGTH = 4096;

/** At most this many distinct compilers are asked for their version. */
const MAX_VERSION_QUERIES = 16;

/** A version query that has not answered by then is abandoned. */
const VERSION_QUERY_TIMEOUT_MS = 20000;

/** Cache variables whose flags describe how every unit is compiled or linked. */
const CACHE_FLAG_VARIABLES = [
  "CMAKE_C_FLAGS",
  "CMAKE_CXX_FLAGS",
  "CMAKE_EXE_LINKER_FLAGS",
  "CMAKE_SHARED_LINKER_FLAGS",
];

/** Hardening settings decided at link time, which a compilation database cannot show. */
const LINK_TIME_SETTINGS = new Set(["relro"]);

const EMPTY_CONTEXT = Object.freeze({
  formulationComponents: [],
  parentProperties: [],
  firstPartyIncludeDirs: [],
  compileDatabase: undefined,
  isFirstPartyHeader: () => false,
});

/**
 * The empty build context, for scans that are not of a source tree.
 *
 * @returns {Object}
 */
export function emptyCppBuildContext() {
  return EMPTY_CONTEXT;
}

function isDirectory(p) {
  try {
    return statSync(p).isDirectory();
  } catch (_err) {
    return false;
  }
}

function repoRelative(p, root) {
  if (!p || !isInsideDir(p, root)) {
    return undefined;
  }
  return relative(root, resolve(p)).split("\\").join("/") || ".";
}

function isTruthyCmake(value) {
  return ["1", "ON", "YES", "TRUE", "Y"].includes(
    `${value ?? ""}`.toUpperCase(),
  );
}

function flagWords(value) {
  if (!value) {
    return [];
  }
  return value.includes('"') || value.includes("'")
    ? splitPosixCommand(value)
    : value.split(/\s+/).filter(Boolean);
}

/** Hardening settings spelled by CMake flag variables. */
function hardeningOfFlagVariables(variables) {
  const names = [...CACHE_FLAG_VARIABLES];
  const buildType = `${variables.CMAKE_BUILD_TYPE || ""}`.toUpperCase();
  if (buildType) {
    names.push(...CACHE_FLAG_VARIABLES.map((name) => `${name}_${buildType}`));
  }
  // appended one by one: a flag variable can hold more words than a call
  // takes arguments
  const words = [];
  for (const name of names) {
    for (const word of flagWords(variables[name])) {
      words.push(word);
    }
  }
  return hardeningSettings(words);
}

function hardeningProperties(settings, prefix = "cdx:cpp:hardening:") {
  return [...settings.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([setting, value]) => ({ name: `${prefix}${setting}`, value }));
}

/** A configure preset as a formulation component. */
function presetComponent(preset, root) {
  const properties = [];
  const add = (name, value) => {
    if (value !== undefined && value !== null && `${value}`.length) {
      properties.push({ name, value: `${value}` });
    }
  };
  const vars = preset.cacheVariables || {};
  const env = preset.environment || {};
  add(
    "cdx:cmake:preset:file",
    repoRelative(preset.file, root) || basename(preset.file || ""),
  );
  add("cdx:cmake:preset:inherits", preset.inherits?.join(","));
  add("cdx:cmake:preset:generator", preset.generator);
  add("cdx:cmake:preset:binaryDir", repoRelative(preset.binaryDir, root));
  add("cdx:cmake:preset:buildType", vars.CMAKE_BUILD_TYPE);
  const compilerName = (v) =>
    v ? basename(`${v}`.replaceAll("\\", "/")) : undefined;
  add(
    "cdx:cmake:preset:cCompiler",
    compilerName(vars.CMAKE_C_COMPILER || env.CC),
  );
  add(
    "cdx:cmake:preset:cxxCompiler",
    compilerName(vars.CMAKE_CXX_COMPILER || env.CXX),
  );
  if (preset.toolchainFile) {
    const toolchain = isAbsolute(preset.toolchainFile)
      ? preset.toolchainFile
      : join(root, preset.toolchainFile);
    add(
      "cdx:cmake:preset:toolchainFile",
      repoRelative(toolchain, root) ||
        basename(preset.toolchainFile.replaceAll("\\", "/")),
    );
    if (
      basename(preset.toolchainFile.replaceAll("\\", "/")) === "vcpkg.cmake"
    ) {
      add("cdx:cmake:preset:vcpkg", "true");
    }
  }
  add("cdx:cmake:preset:vcpkgTriplet", vars.VCPKG_TARGET_TRIPLET);
  if (isTruthyCmake(vars.CMAKE_EXPORT_COMPILE_COMMANDS)) {
    add("cdx:cmake:preset:exportCompileCommands", "true");
  }
  if (preset.hasCondition) {
    add(
      "cdx:cmake:preset:hostCondition",
      preset.conditionMet === true
        ? "met"
        : preset.conditionMet === false
          ? "unmet"
          : "unknown",
    );
  }
  properties.push(...hardeningProperties(hardeningOfFlagVariables(vars)));
  const component = {
    type: "data",
    name: preset.name,
    "bom-ref": `cmake-preset:${preset.name}`,
    properties,
  };
  if (preset.displayName) {
    component.description = preset.displayName;
  }
  return component;
}

/** The compiler descriptions CMake wrote into a configured build tree. */
function cmakeCompilerFacts(buildDir) {
  const facts = [];
  const filesDir = join(buildDir, "CMakeFiles");
  let versionDirs = [];
  try {
    versionDirs = readdirSync(filesDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && /^\d/.test(e.name))
      .map((e) => join(filesDir, e.name));
  } catch (_err) {
    return facts;
  }
  for (const dir of versionDirs) {
    let names = [];
    try {
      names = readdirSync(dir).filter(
        (n) => n.startsWith("CMake") && n.endsWith("Compiler.cmake"),
      );
    } catch (_err) {
      continue;
    }
    for (const name of names.sort()) {
      const text = readScanFileText(
        join(dir, name),
        MAX_CMAKE_COMPILER_FILE_BYTES,
        buildDir,
      );
      if (text === undefined) {
        continue;
      }
      const fact = parseCmakeCompilerFile(text);
      if (fact && fact.compiler.length <= MAX_PATH_LENGTH) {
        facts.push(fact);
      }
    }
  }
  return facts;
}

/**
 * Whether `dir` is one of the `PATH` directories `pathDirs`: the same path,
 * or the same directory reached through a symbolic link.
 */
function isPathDirectory(dir, pathDirs, root) {
  const key = (p) => (isWin ? p.toLowerCase() : p);
  const wanted = key(dir);
  if (pathDirs.some((p) => key(resolve(p)) === wanted)) {
    return true;
  }
  // a directory on another machine is not looked at
  if (isOnAnotherHost(dir, resolve(root))) {
    return false;
  }
  let dirStat;
  try {
    dirStat = statSync(dir, { bigint: true });
  } catch (_err) {
    return false;
  }
  // some file systems report no inode numbers, which would match anything
  if (!dirStat.isDirectory() || dirStat.ino === 0n) {
    return false;
  }
  return pathDirs.some((p) => {
    try {
      const pathStat = statSync(p, { bigint: true });
      return pathStat.dev === dirStat.dev && pathStat.ino === dirStat.ino;
    } catch (_err) {
      return false;
    }
  });
}

/**
 * The executable a driver names, when it may be run: a command found on the
 * PATH, or an absolute path to a file in one of the PATH's directories, that
 * is outside the project. A relative path, any other absolute path, or
 * anything inside the project tree is never run. A compilation database can
 * come with the code it describes, and that code is not confined to the scan
 * root: the rest of a checkout whose subdirectory is scanned can be named by
 * an absolute path too. Only absolute PATH entries count, since a relative
 * one depends on the working directory.
 */
export function trustedCompilerPath(driver, root) {
  if (!driver || driver.length > MAX_PATH_LENGTH) {
    return undefined;
  }
  const pathDirs = `${readEnvironmentVariable("PATH") || ""}`
    .split(delimiter)
    .filter((dir) => dir && isAbsolute(dir));
  // compare real paths: the project may be reached through a symbolic link
  // (macOS's /var is /private/var)
  let realRoot = resolve(root);
  try {
    realRoot = realpathSync(realRoot);
  } catch (_err) {
    // a root that does not exist contains nothing
  }
  let candidates;
  if (isAbsolute(driver)) {
    // `..` segments are folded before the file system is asked, so the
    // lookup cannot pass through directories the driver merely names
    const normalized = resolve(driver);
    if (!isPathDirectory(dirname(normalized), pathDirs, root)) {
      return undefined;
    }
    candidates = [normalized];
  } else if (!driver.includes("/") && !driver.includes("\\")) {
    const suffixes = isWin ? ["", ".exe"] : [""];
    candidates = pathDirs.flatMap((dir) =>
      suffixes.map((s) => join(dir, driver + s)),
    );
  } else {
    return undefined;
  }
  for (const candidate of candidates) {
    try {
      if (!statSync(candidate).isFile()) {
        continue;
      }
      const real = realpathSync(candidate);
      if (isInsideDir(real, realRoot) || isInsideDir(candidate, root)) {
        continue;
      }
      if (!isWin) {
        accessSync(real, constants.X_OK);
      }
      return real;
    } catch (_err) {
      // not this one
    }
  }
  return undefined;
}

/** Ask a compiler what it is. */
function queryCompilerBanner(executable, family) {
  const result = safeSpawnSync(
    executable,
    family === "msvc" ? [] : ["--version"],
    {
      encoding: "utf-8",
      timeout: VERSION_QUERY_TIMEOUT_MS,
      maxBuffer: 1024 * 1024,
    },
  );
  const text = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim();
  return text.length ? text : undefined;
}

function compilerComponent(entry) {
  const properties = [
    { name: "cdx:cpp:compiler:family", value: entry.family },
    {
      name: "cdx:cpp:compiler:drivers",
      value: [...entry.drivers].sort().join(","),
    },
    { name: "cdx:cpp:compiler:identifiedBy", value: entry.identifiedBy },
  ];
  if (entry.languages.size) {
    properties.push({
      name: "cdx:cpp:compiler:languages",
      value: [...entry.languages].sort().join(","),
    });
  }
  if (entry.units) {
    properties.push({
      name: "cdx:cpp:compiler:units",
      value: `${entry.units}`,
    });
  }
  if (entry.edgFrontEnd) {
    properties.push({ name: "cdx:cpp:frontend", value: "edg" });
  }
  const component = {
    type: "platform",
    name: entry.family,
    "bom-ref": `cpp-compiler:${entry.family}@${entry.version || "unknown"}`,
    properties,
  };
  if (entry.version) {
    component.version = entry.version;
  }
  return component;
}

const CMAKE_LANGUAGES = {
  C: "c",
  CXX: "c++",
  CUDA: "cuda",
  OBJC: "objc",
  OBJCXX: "objc++",
};

/**
 * Identify the compilers of a build, from CMake's own descriptions where the
 * build tree has them and otherwise by asking the compiler.
 */
function identifyCompilers(summary, cmakeFacts, root) {
  const byKey = new Map();
  const note = (family, version, fields) => {
    const key = `${family}@${version || ""}`;
    const entry = byKey.get(key) || {
      family,
      version,
      drivers: new Set(),
      languages: new Set(),
      units: 0,
      identifiedBy: fields.identifiedBy,
      edgFrontEnd: false,
    };
    if (fields.driver) {
      entry.drivers.add(basename(fields.driver.replaceAll("\\", "/")));
    }
    for (const l of fields.languages || []) {
      entry.languages.add(l);
    }
    entry.units += fields.units || 0;
    entry.edgFrontEnd = entry.edgFrontEnd || !!fields.edgFrontEnd;
    byKey.set(key, entry);
  };
  const cmakeByPath = new Map();
  const cmakeByDriver = new Map();
  for (const fact of cmakeFacts) {
    let real = fact.compiler;
    try {
      // the build tree wrote this path: it is not followed to another machine
      if (!isOnAnotherHost(resolve(fact.compiler), resolve(root))) {
        real = realpathSync(fact.compiler);
      }
    } catch (_err) {
      // a build tree from another machine
    }
    cmakeByPath.set(real, fact);
    cmakeByDriver.set(fact.compiler, fact);
    note(fact.family, fact.version, {
      identifiedBy: "cmake",
      driver: fact.compiler,
      languages: [
        CMAKE_LANGUAGES[fact.language] || fact.language.toLowerCase(),
      ],
    });
  }
  // The database names the drivers, and whether one is found on this host
  // shows in the BOM. A driver CMake describes under the same path needs no
  // look at the host; otherwise only a driver named like a compiler, which
  // the scan may ask for its version, is looked for there.
  let queries = 0;
  for (const compiler of summary?.compilers?.values() || []) {
    const written = cmakeByDriver.get(compiler.driver);
    const located =
      !written && !isSecureMode && compiler.family !== "unknown"
        ? trustedCompilerPath(compiler.driver, root)
        : undefined;
    const known = written || (located && cmakeByPath.get(located));
    if (known) {
      note(known.family, known.version, {
        identifiedBy: "cmake",
        driver: compiler.driver,
        languages: compiler.languages,
        units: compiler.units,
      });
      continue;
    }
    let banner;
    if (located && queries < MAX_VERSION_QUERIES) {
      queries++;
      banner = queryCompilerBanner(located, compiler.family);
    }
    if (banner) {
      const { family, version, edgFrontEnd } = classifyCompilerBanner(
        banner,
        compiler.family,
      );
      note(family, version, {
        identifiedBy: "version-query",
        driver: compiler.driver,
        languages: compiler.languages,
        units: compiler.units,
        edgFrontEnd,
      });
    } else {
      note(compiler.family, undefined, {
        identifiedBy: "name",
        driver: compiler.driver,
        languages: compiler.languages,
        units: compiler.units,
      });
    }
  }
  return [...byKey.values()].map(compilerComponent);
}

/** The most common value of each hardening setting, with the units it covers. */
function databaseHardening(summary) {
  const properties = [];
  for (const [setting, counts] of [...summary.hardening.entries()].sort(
    ([a], [b]) => a.localeCompare(b),
  )) {
    const [value, units] = [...counts.entries()].sort(
      ([va, a], [vb, b]) => b - a || compareCodeUnits(va, vb),
    )[0];
    properties.push({ name: `cdx:cpp:hardening:${setting}`, value });
    properties.push({
      name: `cdx:cpp:hardening:${setting}:units`,
      value: `${units}`,
    });
  }
  return properties;
}

/**
 * Resolve the build context of a C/C++ project.
 *
 * @param {string} path Project scan root
 * @param {Object} options CLI options
 * @param {Object} [cmakeContext] The CMake context (`boundaries` lists the
 *   source directories of fetched and submodule dependencies)
 * @param {string[]} [vendoredDirs] Directories of code the project carries
 *   under another license; their headers are not the project's own
 * @returns {{
 *   formulationComponents: Object[],
 *   parentProperties: Object[],
 *   firstPartyIncludeDirs: string[],
 *   compileDatabase: string|undefined,
 *   isFirstPartyHeader: function(string): boolean,
 * }}
 */
export function resolveCppBuildContext(
  path,
  options = {},
  cmakeContext = undefined,
  vendoredDirs = [],
) {
  const root = resolve(path);
  let isDir = false;
  try {
    isDir = statSync(root).isDirectory();
  } catch (_err) {
    isDir = false;
  }
  if (!isDir) {
    return EMPTY_CONTEXT;
  }
  const formulationComponents = [];
  const parentProperties = [];
  const presets = readCmakeConfigurePresets(root);
  for (const preset of presets) {
    formulationComponents.push(presetComponent(preset, root));
  }
  const detected = detectCmakeBuildDir(root, options);
  let cacheVariables = {};
  if (detected) {
    try {
      for (const [key, entry] of parseCmakeCache(
        readCmakeCacheText(detected) ?? "",
      )) {
        cacheVariables[key] = entry.value;
      }
    } catch (_err) {
      cacheVariables = {};
    }
    if (cacheVariables.CMAKE_BUILD_TYPE) {
      parentProperties.push({
        name: "cdx:cmake:buildType",
        value: cacheVariables.CMAKE_BUILD_TYPE,
      });
    }
  }
  const compileDatabase = findCompileCommands(root, options);
  let summary;
  if (compileDatabase) {
    try {
      summary = summarizeCompileDatabase(readJsonFile(compileDatabase));
    } catch (err) {
      if (DEBUG_MODE) {
        console.log(
          `Unable to read the compilation database ${compileDatabase}: ${err.message}`,
        );
      }
    }
  }
  const cmakeFacts = detected ? cmakeCompilerFacts(detected.buildDir) : [];
  formulationComponents.push(...identifyCompilers(summary, cmakeFacts, root));
  const sources = [];
  const cacheHardening = hardeningOfFlagVariables(cacheVariables);
  if (summary?.units) {
    parentProperties.push({
      name: "cdx:cpp:compileCommands:units",
      value: `${summary.units}`,
    });
    const fromDatabase = databaseHardening(summary);
    if (fromDatabase.length) {
      sources.push("compile-commands");
      parentProperties.push(...fromDatabase);
    }
    const linkTime = new Map(
      [...cacheHardening].filter(([setting]) =>
        LINK_TIME_SETTINGS.has(setting),
      ),
    );
    if (linkTime.size) {
      sources.push("cmake-cache");
      parentProperties.push(...hardeningProperties(linkTime));
    }
  } else if (cacheHardening.size) {
    sources.push("cmake-cache");
    parentProperties.push(...hardeningProperties(cacheHardening));
  }
  if (sources.length) {
    parentProperties.push({
      name: "cdx:cpp:hardening:source",
      value: sources.join(","),
    });
  }
  // paths are compared as real paths: the project may be reached through a
  // symbolic link, and atom reports the headers it resolved by real path
  const real = (p) => {
    // a path on another machine is not followed
    if (isOnAnotherHost(resolve(p), root)) {
      return resolve(p);
    }
    try {
      return realpathSync(p);
    } catch (_err) {
      return resolve(p);
    }
  };
  const realRoot = real(root);
  const dependencyDirs = new Set();
  for (const [dir, entry] of cmakeContext?.boundaries || []) {
    if (entry?.kind === "fetch" || entry?.kind === "submodule") {
      dependencyDirs.add(dirKey(real(resolve(root, dir))));
    }
  }
  for (const dir of vendoredDirs || []) {
    dependencyDirs.add(dirKey(real(resolve(root, dir))));
  }
  const isOwnPath = (p) => {
    const r = real(p);
    return (
      isInsideDir(r, realRoot) &&
      findEnclosingDir(r, dependencyDirs) === undefined
    );
  };
  const firstPartyIncludeDirs = [];
  for (const d of summary?.includeDirectories || []) {
    if (firstPartyIncludeDirs.length >= MAX_INCLUDE_DIRS) {
      thoughtLog(
        `Only the first ${MAX_INCLUDE_DIRS} include directories of the compilation database are searched for the project's own headers.`,
      );
      break;
    }
    // the database wrote this path: on Windows, looking at one on another
    // machine makes the system connect to it and sign in as the user
    if (!isOnAnotherHost(resolve(d), root) && isDirectory(d) && isOwnPath(d)) {
      firstPartyIncludeDirs.push(d);
    }
  }
  // the project root, its database's include directories, and the include/
  // and src/ directories most projects keep their own headers in, which is
  // all there is to go on without a database; a directory the database
  // spells in several ways is searched once
  const searchDirs = [
    ...new Set(
      [
        root,
        ...firstPartyIncludeDirs,
        ...[join(root, "include"), join(root, "src")].filter(
          (d) => isDirectory(d) && isOwnPath(d),
        ),
      ].map(real),
    ),
  ];
  // The database and the includes both come with the project, so a header is
  // not looked up in every search directory: each directory is listed once,
  // and only a path whose every name is in a listing is looked at again.
  // Names are compared caseless and normalised, as some file systems do.
  const listings = new Map();
  const listingOf = (dir) => {
    let names = listings.get(dir);
    if (!names) {
      names = new Set();
      try {
        for (const name of readdirSync(dir)) {
          names.add(name.normalize("NFC").toLowerCase());
        }
      } catch (_err) {
        // not a directory, or not one that can be read
      }
      listings.set(dir, names);
    }
    return names;
  };
  const nameKey = (name) => name.normalize("NFC").toLowerCase();
  let namesInSearchDirs;
  const dirsWithName = (key) => {
    if (!namesInSearchDirs) {
      namesInSearchDirs = new Map();
      for (const d of searchDirs) {
        for (const name of listingOf(d)) {
          const dirs = namesInSearchDirs.get(name);
          if (dirs) {
            dirs.push(d);
          } else {
            namesInSearchDirs.set(name, [d]);
          }
        }
      }
    }
    return namesInSearchDirs.get(key) || [];
  };
  // Whether every name of `names` is in the listings below `dir`.
  const namesExistIn = (dir, names, keys = names.map(nameKey)) => {
    let current = dir;
    for (let i = 0; i < names.length; i++) {
      if (!listingOf(current).has(keys[i])) {
        return false;
      }
      current = join(current, names[i]);
    }
    return true;
  };
  const isFirstPartyHeader = (header) => {
    if (!header) {
      return false;
    }
    const normalized = `${header}`.replaceAll("\\", "/");
    const candidates = new Set();
    if (isAbsolute(normalized)) {
      const c = resolve(normalized);
      const base = isInsideDir(c, root) ? root : realRoot;
      if (
        isInsideDir(c, base) &&
        namesExistIn(base, relative(base, c).split(sep).filter(Boolean))
      ) {
        candidates.add(c);
      }
    } else {
      const folded = posix.normalize(normalized);
      const names = folded.split("/").filter((n) => n && n !== ".");
      const keys = names.map(nameKey);
      const climbs = folded === ".." || folded.startsWith("../");
      // the search directories that have the header's first name, so a header
      // none has costs one lookup however many directories there are
      const dirs = climbs || !names.length ? searchDirs : dirsWithName(keys[0]);
      for (const d of dirs) {
        if (climbs) {
          // the path leaves the search directory: it is checked as a whole
          const c = join(d, folded);
          const base = isInsideDir(c, root) ? root : realRoot;
          if (
            isInsideDir(c, base) &&
            namesExistIn(base, relative(base, c).split(sep).filter(Boolean))
          ) {
            candidates.add(c);
          }
        } else if (namesExistIn(d, names, keys)) {
          candidates.add(join(d, ...names));
        }
      }
    }
    // a header outside the project, as written or with `..` folded, is not
    // looked up, and a link inside it is followed only while its target as
    // written stays inside, so the BOM cannot record which files the host has
    for (const c of candidates) {
      if (!isInsideDir(c, root) && !isInsideDir(c, realRoot)) {
        continue;
      }
      const found = realPathWithin(c, root);
      if (found && isOwnPath(found)) {
        return true;
      }
    }
    return false;
  };
  return {
    formulationComponents,
    parentProperties,
    firstPartyIncludeDirs,
    compileDatabase,
    isFirstPartyHeader,
  };
}
