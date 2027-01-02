// The version of a language runtime that no package manager installed, such as
// those that Docker Official images build below /usr/local. A file that the
// installation brings states it, or a string that is compiled into the
// executable. Both are read with limits, and nothing in the image is run.
//
// Vendor and product of each CPE are those of the NVD dictionary. It has none
// for Bun and PyPy.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";

import { readRegularTextFile, scanFileMarkers } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { resolveInRootfs } from "../core/rootfsLinks.js";
import { isInsideInstalledPackage } from "./installedPackagePath.js";
import { readPerlBuildVersion } from "./perlBuildInfo.js";
import { packageStoreOf } from "./phpBuildInfo.js";
import { applyPurl, tryBuildPurl } from "./purl.js";

/** The most executables and libraries that one scan reads a version from. */
const MAX_RUNTIME_PROBES = 256;
const MAX_FILE_BYTES = 512 * 1024;

const nameOf = (path) => basename(path).replace(/\.exe$/, "");
const prefixOf = (path) => dirname(dirname(path));

const namesIn = (directory) => {
  try {
    return readdirSync(directory).slice(0, 4096);
  } catch {
    return [];
  }
};

// The first match of a pattern in a small file of the installation
function versionInFile(path, pattern, rootDir) {
  const version = pattern.exec(
    readRegularTextFile(path, MAX_FILE_BYTES, rootDir) || "",
  )?.[1];
  return version && { version, source: basename(path) };
}

// The version that follows a marker in an executable. Two different ones mean
// that the marker is not what it is taken for. `start` is the part of the version
// that the marker ends with.
function versionInBinary(path, marker, pattern, rootDir, start = "") {
  const scan = scanFileMarkers(path, rootDir, [Buffer.from(marker)], {
    contextBytes: 64,
    maxHits: 64,
  });
  const versions = new Set(
    (scan?.hits?.[0] || [])
      .map(({ after }) => pattern.exec(after.toString("latin1"))?.[1])
      .filter(Boolean),
  );
  return versions.size === 1
    ? { version: start + [...versions][0], source: "binary" }
    : undefined;
}

// The directories below `include` that can belong to an executable or a library
// such as python3.13, pypy3 or libpython3.13.so.1.0
function headerDirectories(path, implementation) {
  const include = join(prefixOf(path), "include");
  const release = /\d\.\d+/.exec(basename(path))?.[0];
  const names = namesIn(include).filter((name) =>
    release
      ? new RegExp(
          `^${implementation}${release.replace(".", "\\.")}[a-z]{0,2}$`,
        ).test(name)
      : new RegExp(`^${implementation}\\d\\.\\d+[a-z]{0,2}$`).test(name),
  );
  return [
    ...names.map((name) => join(include, name)),
    // PyPy before 3.9, and the installers for Windows
    include,
    join(dirname(path), "include"),
  ];
}

// A virtual environment can have a copy of the executable. The installation it
// was made from has the runtime.
const isVirtualEnvironment = (path) =>
  safeExistsSync(join(prefixOf(path), "pyvenv.cfg")) ||
  safeExistsSync(join(dirname(path), "pyvenv.cfg"));

function readPythonVersion(path, rootDir, implementation, macro) {
  if (isVirtualEnvironment(path)) {
    return undefined;
  }
  const pattern = new RegExp(
    `^#define[ \\t]{1,8}${macro}[ \\t]{1,32}"(\\d{1,2}\\.\\d{1,3}\\.\\d{1,3}[\\w.+]{0,8})"`,
    "m",
  );
  const versions = new Map(
    headerDirectories(path, implementation)
      .map((directory) =>
        versionInFile(join(directory, "patchlevel.h"), pattern, rootDir),
      )
      .filter(Boolean)
      .map((build) => [build.version, build]),
  );
  return versions.size === 1 ? [...versions.values()][0] : undefined;
}

// Without headers, CPython has its version as a string of its own. The release
// is known from the name, or from the library directory.
function readCPythonVersion(path, rootDir) {
  const stated = readPythonVersion(path, rootDir, "python", "PY_VERSION");
  if (stated || isVirtualEnvironment(path)) {
    return stated;
  }
  const named = /3\.\d{1,2}/.exec(basename(path))?.[0];
  const releases = named
    ? [named]
    : namesIn(join(prefixOf(path), "lib"))
        .map((name) => /^python(3\.\d{1,2})$/.exec(name)?.[1])
        .filter(Boolean);
  return releases.length === 1
    ? versionInBinary(
        path,
        `\0${releases[0]}.`,
        /^(\d{1,3}(?:(?:a|b|rc)\d{1,2})?)\0/,
        rootDir,
        `${releases[0]}.`,
      )
    : undefined;
}

// A pre-release is in the update field of a CPE
const UPDATES = { a: "alpha", b: "beta", rc: "rc" };
const cpeOf = (vendor, product) => (version) => {
  const [, release, kind, number] =
    /^(\d+(?:\.\d+){1,3})(?:-?(a|b|rc|alpha|beta)\.?(\d+))?$/.exec(version) ||
    [];
  return release
    ? `cpe:2.3:a:${vendor}:${product}:${release}:${kind ? (UPDATES[kind] ?? kind) + number : "*"}:*:*:*:*:*:*`
    : undefined;
};

/**
 * How each runtime is recognised: `names` of its executables and libraries,
 * `read` for the version, and `cpe`.
 */
const RUNTIMES = [
  {
    name: "python",
    names:
      /^(?:python(?:\d(?:\.\d{1,2}[a-z]{0,2})?)?|libpython\d\.\d{1,2}[a-z]{0,2}\.so[\d.]*)$/,
    read: readCPythonVersion,
    cpe: cpeOf("python", "python"),
  },
  {
    name: "pypy",
    names: /^(?:pypy(?:\d(?:\.\d{1,2})?)?|libpypy\d\.\d{1,2}-c\.so)$/,
    read: (path, rootDir) =>
      readPythonVersion(path, rootDir, "pypy", "PYPY_VERSION"),
  },
  {
    name: "deno",
    names: /^deno$/,
    // The strings of a Rust program have no separator. The commit ends this one.
    read: (path, rootDir) =>
      versionInBinary(
        path,
        "Deno/",
        /^(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-(?:alpha|beta|rc)\.\d{1,3})?)\+[0-9a-f]{7}/,
        rootDir,
      ),
    cpe: cpeOf("deno", "deno"),
  },
  {
    name: "bun",
    names: /^bunx?$/,
    read: (path, rootDir) =>
      versionInBinary(
        path,
        "Bun v",
        /^(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[\w.]{1,32})?)[ +]/,
        rootDir,
      ),
  },
  {
    name: "lua",
    names: /^(?:lua(?:5\.?\d)?|liblua(?:5\.?\d)?\.so[\d.]*)$/,
    read: (path, rootDir) =>
      versionInBinary(
        path,
        "Lua 5",
        /^(\.\d{1,2}\.\d{1,2}) {1,2}Copyright/,
        rootDir,
        "5",
      ),
    cpe: cpeOf("lua", "lua"),
  },
  {
    name: "luajit",
    names: /^(?:luajit(?:-2[\w.-]{0,32})?|libluajit-5\.\d\.so[\d.]*)$/,
    read: (path, rootDir) =>
      versionInBinary(
        path,
        "LuaJIT 2",
        /^(\.\d{1,2}\.\d{1,12}(?:-(?:alpha|beta|rc)\d{1,2})?)(?:\0| --)/,
        rootDir,
        "2",
      ),
    cpe: cpeOf("luajit", "luajit"),
  },
  {
    name: "r",
    names: /^(?:R|libR\.so)$/,
    // The package base is a part of R and has its version.
    read: (path, rootDir) =>
      [
        prefixOf(path),
        join(prefixOf(path), "lib", "R"),
        join(prefixOf(path), "lib64", "R"),
      ]
        .map((home) =>
          versionInFile(
            join(home, "library", "base", "DESCRIPTION"),
            /^Version: (\d{1,3}\.\d{1,3}\.\d{1,3})\r?$/m,
            rootDir,
          ),
        )
        .find(Boolean),
    cpe: cpeOf("r-project", "r"),
  },
  {
    name: "julia",
    names: /^(?:julia|libjulia\.so[\d.]*)$/,
    read: (path, rootDir) =>
      versionInFile(
        join(prefixOf(path), "include", "julia", "julia_version.h"),
        /^#define JULIA_VERSION_STRING "([\w.+-]{1,64})"/m,
        rootDir,
      ),
    cpe: cpeOf("julialang", "julia"),
  },
  {
    name: "dart",
    names: /^dart$/,
    read: (path, rootDir) =>
      versionInFile(
        join(prefixOf(path), "version"),
        /^(\d{1,3}\.\d{1,3}\.\d{1,3}(?:-[\w.]{1,64})?)\s*$/,
        rootDir,
      ),
    cpe: cpeOf("dart", "dart_software_development_kit"),
  },
  {
    name: "perl",
    names: /^perl(?:5\.\d{1,3}\.\d{1,3})?$/,
    read: readPerlBuildVersion,
    cpe: cpeOf("perl", "perl"),
  },
];

/**
 * Read the version of a runtime from one of its files.
 *
 * @param {string} path Absolute path of an executable or a shared library
 * @param {string} [rootDir] Root filesystem the files must be in
 * @returns {{runtime: Object, version: string, source: string}|undefined}
 */
export function readRuntimeVersion(path, rootDir) {
  const runtime = RUNTIMES.find(({ names }) => names.test(nameOf(path)));
  // conda lists the runtimes of its environments as packages.
  if (!runtime || safeExistsSync(join(prefixOf(path), "conda-meta"))) {
    return undefined;
  }
  const build = runtime.read(path, rootDir);
  return build && { runtime, ...build };
}

/**
 * Find the language runtimes that no OS package owns. Each file component of one
 * gets the properties `cdx:<language>:buildVersion` and
 * `cdx:<language>:buildVersionSource`, and each version becomes one `platform`
 * component that its files depend on. pyenv, uv and perlbrew keep their
 * installations outside of `PATH`, so executables without a component count too.
 *
 * @param {Object[]} components Components of executables and shared libraries
 *   that no package owns, changed in place
 * @param {string} rootDir Root filesystem
 * @param {string[]} rootfsFiles listRootfsFiles() of it
 * @param {Set<string>} ownedFiles Paths that OS packages own, from the root
 * @returns {{components: Object[], dependencies: Object[]}} Runtimes, and the
 *   dependency entries of the files and the runtimes
 */
export function collectLanguageRuntimes(
  components,
  rootDir,
  rootfsFiles,
  ownedFiles,
) {
  const isRuntimeName = (path) =>
    RUNTIMES.some(({ names }) => names.test(nameOf(path)));
  const candidates = components
    .map((component) => [
      component.properties?.find(({ name }) => name === "internal:SrcFile")
        ?.value,
      component,
    ])
    .filter(([location]) => location);
  const known = new Set(candidates.map(([location]) => location));
  for (const file of rootfsFiles) {
    if (
      isRuntimeName(file) &&
      basename(dirname(file)) === "bin" &&
      !known.has(`/${file}`) &&
      !isInsideInstalledPackage(join(rootDir, file), rootDir)
    ) {
      candidates.push([`/${file}`]);
    }
  }
  const builds = new Map();
  const runtimes = new Map();
  const dependencies = [];
  for (const [location, file] of candidates) {
    // A link can lead to a runtime that an OS package owns.
    const path = packageStoreOf(location)
      ? undefined
      : resolveInRootfs(rootDir, location);
    if (
      !path ||
      !isRuntimeName(path) ||
      ownedFiles.has(`/${relative(rootDir, path).replaceAll("\\", "/")}`)
    ) {
      continue;
    }
    if (!builds.has(path) && builds.size < MAX_RUNTIME_PROBES) {
      builds.set(path, readRuntimeVersion(path, rootDir));
    }
    const build = builds.get(path);
    if (!build) {
      continue;
    }
    const { runtime, version, source } = build;
    const cpe = runtime.cpe?.(version);
    const component = applyPurl(
      {
        type: "platform",
        name: runtime.name,
        version,
        ...(cpe ? { cpe } : {}),
        evidence: { occurrences: [] },
      },
      tryBuildPurl({ type: "generic", name: runtime.name, version }),
    );
    const ref = component["bom-ref"];
    if (!runtimes.has(ref)) {
      runtimes.set(ref, component);
      dependencies.push({ ref, dependsOn: [] });
    }
    runtimes.get(ref).evidence.occurrences.push({ location });
    if (file) {
      file.properties.push(
        { name: `cdx:${runtime.name}:buildVersion`, value: version },
        { name: `cdx:${runtime.name}:buildVersionSource`, value: source },
      );
      if (file["bom-ref"]) {
        dependencies.push({ ref: file["bom-ref"], dependsOn: [ref] });
      }
    }
  }
  return { components: [...runtimes.values()], dependencies };
}
