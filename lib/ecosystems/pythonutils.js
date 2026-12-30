import "../core/directoryOrder.js";

import {
  lstatSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  statSync,
} from "node:fs";
import { platform } from "node:os";
import {
  delimiter as _delimiter,
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { build } from "@cdxgen/cdx-purl";
import { coerce, gte } from "semver";

import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { realPathWithin } from "../core/boundedFile.js";
import {
  isContainerOrOsScan,
  PYTHON_CMD,
  PYTHON_EXCLUDED_COMPONENTS,
} from "../core/env.js";
import {
  followsExternalSymlinks,
  getAllFiles,
  getTmpDir,
  isScanFile,
  readScanFile,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeStatSync,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { isWin } from "../core/paths.js";
import { isSecureModeActive } from "../core/projectTooling.js";
import {
  PYPI_MODULE_PACKAGE_MAPPING,
  PYTHON_STD_MODULES,
} from "../core/state.js";
import { parseToml } from "../core/toml.js";
import { findAppModules } from "../inventory/atomUtils.js";
import { flattenDeps } from "../inventory/deps.js";
import { pypiBomRef } from "../inventory/purl.js";
import { operatorNamedSliceFiles } from "../inventory/sliceFileOptions.js";
import { redactPackageManagerOutput } from "../inventory/source.js";
import { findPipBuildTarget } from "../parsers/pipRequirements.js";
import { getPyMetadata } from "./ecosystems.js";
import {
  parsePyProjectManifestDependencies,
  parseReqFile,
  parseSetupCfgManifestDependencies,
  parseSetupPyFile,
  pinnedRequirementVersion,
  recordedSpecifierSet,
  warnNonAsciiPythonName,
} from "./parsers-python.js";

/**
 * Universal virtual environment metadata detector
 * @param {Object} env - Environment variables (defaults to process.env)
 * @param {string} [explicitPath] - Optional explicit venv path to inspect
 * @returns {Object} Structured environment metadata
 */
export function getVenvMetadata(env = process.env, explicitPath = null) {
  const result = {
    type: "system", // 'uv' | 'venv' | 'conda' | 'miniconda' | 'pyenv' | 'poetry' | 'pipenv' | 'virtualenv' | 'pixi' | 'bazel' | 'rye' | 'hatch' | 'pdm' | 'system' | 'unknown'
    path: null,
    isActive: false,
    pythonExecutable: null,
    pythonVersion: "unknown",
    pythonImplementation: null,
    toolVersion: null,
    uv: null,
    conda: null,
    pyenv: null,
    poetry: null,
    pipenv: null,
    pixi: null,
  };
  let venvPath = explicitPath;
  if (!venvPath) {
    if (env.VIRTUAL_ENV) {
      venvPath = env.VIRTUAL_ENV;
      result.isActive = true;
    } else if (env.CONDA_PREFIX) {
      venvPath = env.CONDA_PREFIX;
      result.isActive = true;
    } else if (env.PIXI_PROJECT_ROOT && env.PIXI_ENVIRONMENT_NAME) {
      venvPath = join(
        env.PIXI_PROJECT_ROOT,
        ".pixi",
        "envs",
        env.PIXI_ENVIRONMENT_NAME,
      );
      result.isActive = true;
    } else if (env.CONDA_PYTHON_EXE && safeExistsSync(env.CONDA_PYTHON_EXE)) {
      result.pythonExecutable = env.CONDA_PYTHON_EXE;
      result.type = "conda";
    }
  }
  if (!venvPath) {
    return result;
  }
  result.path = venvPath;
  const isWin = process.platform === "win32";
  const binDir = isWin ? "Scripts" : "bin";
  const exeNames = isWin
    ? ["python.exe", "python3.exe"]
    : ["python", "python3"];
  if (!isWin) {
    for (let minor = 16; minor >= 6; minor--) {
      exeNames.push(`python3.${minor}`);
    }
  }
  for (const exe of exeNames) {
    const candidate = join(venvPath, binDir, exe);
    if (safeExistsSync(candidate)) {
      result.pythonExecutable = candidate;
      break;
    }
  }
  if (!result.pythonExecutable && isWin) {
    const rootExe = join(venvPath, "python.exe");
    if (safeExistsSync(rootExe)) {
      result.pythonExecutable = rootExe;
    }
  }
  if (
    env.BUILD_WORKSPACE_DIRECTORY ||
    venvPath.includes("bazel-out") ||
    venvPath.includes(".runfiles")
  ) {
    result.type = "bazel";
    return result;
  }
  const isLocalVenv = basename(venvPath) === ".venv";
  const projectRoot = isLocalVenv ? dirname(venvPath) : null;
  const pyvenvCfgPath = join(venvPath, "pyvenv.cfg");
  if (safeExistsSync(pyvenvCfgPath)) {
    const cfg = _parsePyvenvCfg(pyvenvCfgPath);
    result.pythonVersion = cfg.version_info || "unknown";
    result.pythonImplementation = cfg.implementation || null;
    if (cfg.uv) {
      result.type = "uv";
      result.toolVersion = cfg.uv;
      result.uv = { version: cfg.uv, home: cfg.home };
      return result;
    }
    if (
      env.POETRY_ACTIVE === "1" ||
      venvPath.includes(`pypoetry${sep}virtualenvs`) ||
      (projectRoot && safeExistsSync(join(projectRoot, "poetry.lock")))
    ) {
      result.type = "poetry";
      if (projectRoot) result.poetry = { projectRoot };
      const lockFile = projectRoot ? join(projectRoot, "poetry.lock") : null;
      if (lockFile && safeExistsSync(lockFile)) {
        const poetryVersion = _extractPoetryVersion(lockFile);
        if (poetryVersion) result.toolVersion = poetryVersion;
      }
      return result;
    }
    if (
      env.PIPENV_ACTIVE === "1" ||
      venvPath.includes(`.virtualenvs${sep}`) ||
      (projectRoot && safeExistsSync(join(projectRoot, "Pipfile")))
    ) {
      result.type = "pipenv";
      if (projectRoot) result.pipenv = { projectRoot };
      return result;
    }
    if (
      env.RYE_ACTIVE === "1" ||
      (projectRoot &&
        safeExistsSync(join(projectRoot, "requirements.lock")) &&
        safeExistsSync(join(projectRoot, ".rye")))
    ) {
      result.type = "rye";
      return result;
    }
    if (env.HATCH_ENV_ACTIVE || venvPath.includes(`hatch${sep}env`)) {
      result.type = "hatch";
      return result;
    }
    if (
      env.PDM_ACTIVE === "1" ||
      (projectRoot && safeExistsSync(join(projectRoot, "pdm.lock")))
    ) {
      result.type = "pdm";
      return result;
    }
    if (cfg.virtualenv) {
      result.type = "virtualenv";
      result.toolVersion = cfg.virtualenv;
    } else {
      result.type = "venv";
    }
    return result;
  }

  const condaMetaDir = join(venvPath, "conda-meta");
  if (safeExistsSync(condaMetaDir)) {
    if (env.PIXI_PROJECT_ROOT || venvPath.includes(`.pixi${sep}envs`)) {
      result.type = "pixi";
      result.pixi = {
        projectRoot:
          env.PIXI_PROJECT_ROOT || dirname(dirname(dirname(venvPath))),
      };
    } else {
      result.type =
        env.CONDA_PREFIX?.includes("miniconda") ||
        env.CONDA_PREFIX?.includes("mini")
          ? "miniconda"
          : "conda";
      result.conda = {
        name: env.CONDA_DEFAULT_ENV || basename(venvPath),
        prefix: venvPath,
      };
    }
    if (env.CONDA_VERSION) {
      result.toolVersion = env.CONDA_VERSION;
    } else {
      const historyPath = join(condaMetaDir, "history");
      if (safeExistsSync(historyPath)) {
        const condaVersion = _extractCondaVersion(historyPath);
        if (condaVersion) result.toolVersion = condaVersion;
      }
    }
    const pythonPkgs = _findCondaPythonPackage(condaMetaDir);
    if (pythonPkgs?.version) {
      result.pythonVersion = pythonPkgs.version;
    }
    return result;
  }
  if (env.PYENV_ROOT && venvPath.startsWith(env.PYENV_ROOT)) {
    result.type = "pyenv";
    const versionsDir = join(env.PYENV_ROOT, "versions");
    if (venvPath.startsWith(`${versionsDir}${sep}`)) {
      const version = basename(venvPath);
      result.pyenv = { version, path: venvPath };
      result.pythonVersion = version;
    }
    return result;
  }
  result.type = "unknown";
  return result;
}

/**
 * Parse pyvenv.cfg file into key-value object
 */
function _parsePyvenvCfg(filePath) {
  const result = {};
  try {
    const content = readFileSync(filePath, "utf-8");
    for (const line of content.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const match = trimmed.match(/^([^=]+?)\s*=\s*(.+)$/);
      if (match) {
        const [, key, value] = match;
        result[key.trim()] = value.trim();
      }
    }
  } catch (_err) {
    // Return empty on error
  }
  return result;
}

/**
 * Extract poetry version from poetry.lock file
 */
function _extractPoetryVersion(lockPath) {
  try {
    const content = readFileSync(lockPath, "utf-8");
    const match = content.match(
      /^[^\S\r\n\u2028\u2029]*poetry-version[^\S\r\n\u2028\u2029]*=\s*"([^"]+)"/m,
    );
    return match ? match[1] : null;
  } catch (_err) {
    return null;
  }
}

/**
 * Extract conda version from conda-meta/history
 */
function _extractCondaVersion(historyPath) {
  try {
    const content = readFileSync(historyPath, "utf-8");
    const match = content.match(/conda version:\s*(\S+)/i);
    return match ? match[1] : null;
  } catch (_err) {
    return null;
  }
}

/**
 * Find python package info in conda-meta directory
 */
function _findCondaPythonPackage(condaMetaDir) {
  try {
    const files = readdirSync(condaMetaDir);
    const pythonFile = files.find(
      (f) => f.startsWith("python-") && f.endsWith(".json"),
    );
    if (!pythonFile) return null;

    const pkgInfo = JSON.parse(
      readFileSync(join(condaMetaDir, pythonFile), "utf-8"),
    );
    return {
      version: pkgInfo?.version,
      build: pkgInfo?.build,
    };
  } catch (_err) {
    return null;
  }
}

/**
 * Determines the appropriate Python executable path from a virtual environment.
 * Inspects the virtual environment metadata to detect the Python type (system,
 * conda, pyenv, etc.) and returns the most specific executable found, falling
 * back to the global `PYTHON_CMD` constant when no executable is detected.
 *
 * @param {string} env Path to the Python virtual environment directory
 * @returns {string} Path to the Python executable or the fallback command name
 */
export function get_python_command_from_env(env) {
  const fallbackCmd = PYTHON_CMD;
  const meta = getVenvMetadata(env);
  const pyVersionTxt =
    meta.pythonVersion && meta.pythonVersion !== "unknown"
      ? ` version ${meta.pythonVersion}`
      : "";
  if (meta.type === "system") {
    thoughtLog(
      `I'm operating with system-managed python${pyVersionTxt}. I should be careful with the virtualenv creation and dependency tree construction.`,
    );
  } else if (meta.type === "unknown") {
    thoughtLog(
      `I'm operating with an unmanaged python${pyVersionTxt}. Let's check if pip and virtualenv packages are available.`,
    );
  } else {
    thoughtLog(`Looks like python${pyVersionTxt} is managed by ${meta.type}.`);
  }
  if (meta?.pythonExecutable) {
    if (DEBUG_MODE) {
      console.log(
        `Found python${pyVersionTxt} at ${meta.pythonExecutable} managed by ${meta.type}.`,
      );
    }
    return meta.pythonExecutable;
  }
  return fallbackCmd;
}

/** Directories that hold installed packages, not the project's own code. */
const INSTALLED_PACKAGE_DIRS = [
  "**/site-packages/**",
  "**/dist-packages/**",
  "**/.venv/**",
  "**/venv/**",
  "**/.tox/**",
  "**/.nox/**",
  "**/__pypackages__/**",
  "**/node_modules/**",
];

/** The most symbolic links followed while resolving one path, as on Linux. */
const MAX_PROJECT_LINKS = 40;

/**
 * Whether a path exists, going by the project tree alone.
 *
 * A symbolic link in the scanned tree is written by the project's author, and
 * `existsSync()` follows it wherever it leads. Asked about a link that names a
 * path outside the project, it answers whether the host has that path, and a
 * BOM that depends on the answer passes it on. So the path is walked one
 * component at a time and a link is followed only while it stays in the
 * project: one that leads out of it, or through an outside directory and back
 * (which comparing `realpathSync()` with the root would accept), counts as
 * missing whether or not its target exists.
 *
 * @param {string} projectRoot Path to the project being analysed
 * @param {string} candidate Path under projectRoot to look for
 * @returns {boolean} `true` if the path exists inside the project
 */
function existsInProject(projectRoot, candidate) {
  const root = resolve(projectRoot);
  const pending = relative(root, resolve(candidate)).split(sep);
  let current = root;
  let links = 0;
  try {
    while (pending.length) {
      const part = pending.shift();
      if (!part || part === ".") {
        continue;
      }
      if (part === "..") {
        if (current === root) {
          return false;
        }
        current = dirname(current);
        continue;
      }
      const next = join(current, part);
      if (!lstatSync(next).isSymbolicLink()) {
        current = next;
        continue;
      }
      if (++links > MAX_PROJECT_LINKS) {
        return false;
      }
      let target = readlinkSync(next);
      if (isAbsolute(target)) {
        // Only a target spelled with the project's own path is followed, and
        // then from the project root; the rest of it is walked like any other.
        const base = [root, realpathSync(root)].find((dir) =>
          `${target}${sep}`.startsWith(dir.endsWith(sep) ? dir : dir + sep),
        );
        if (!base) {
          return false;
        }
        target = target.slice(base.length);
        current = root;
      }
      pending.unshift(...target.split(isWin ? /[\\/]/ : sep));
    }
    return true;
  } catch {
    // a missing, unreadable or non-directory component
    return false;
  }
}

const projectModuleNamesCache = new Map();

/**
 * The top-level packages and modules a project provides, wherever they sit
 * in its tree: each outermost package directory (one with an `__init__.py`
 * whose parent has none), and the module files beside such packages, since
 * their directory is a source root. Directories of installed packages
 * (virtual environments, `site-packages`) are not the project's.
 *
 * @param {string} src Path to the project being analysed
 * @returns {Set<string>} Module names
 */
export function projectModuleNames(src) {
  const root = resolve(src);
  if (projectModuleNamesCache.has(root)) {
    return projectModuleNamesCache.get(root);
  }
  const names = new Set();
  const sourceRoots = new Set();
  const inits = getAllFiles(root, "**/__init__.py", {
    exclude: INSTALLED_PACKAGE_DIRS,
  });
  // Outermost package of every directory climbed from so far. Packages that
  // share ancestors (or an __init__.py found under several spellings) would
  // otherwise probe the same chain again, once per file found.
  const outermostPackage = new Map();
  for (const init of inits) {
    let pkgDir = dirname(resolve(init));
    const climbed = [];
    while (
      !outermostPackage.has(pkgDir) &&
      dirname(pkgDir) !== root &&
      dirname(pkgDir).startsWith(root) &&
      existsInProject(root, join(dirname(pkgDir), "__init__.py"))
    ) {
      climbed.push(pkgDir);
      pkgDir = dirname(pkgDir);
    }
    pkgDir = outermostPackage.get(pkgDir) ?? pkgDir;
    outermostPackage.set(pkgDir, pkgDir);
    for (const dir of climbed) {
      outermostPackage.set(dir, pkgDir);
    }
    if (pkgDir === root) {
      continue;
    }
    names.add(basename(pkgDir));
    sourceRoots.add(dirname(pkgDir));
  }
  for (const dir of sourceRoots) {
    try {
      for (const f of readdirSync(dir)) {
        if (f.endsWith(".py") && f !== "__init__.py") {
          names.add(f.slice(0, -3));
        }
      }
    } catch {
      // an unreadable directory provides nothing
    }
  }
  projectModuleNamesCache.set(root, names);
  return names;
}

/**
 * Is this import satisfied by a module that lives in the project itself?
 *
 * `atom parsedeps` reports every non-stdlib import it sees, including imports of the
 * project's own packages. Attributing those to a distribution invents dependencies:
 * `data/pypi-pkg-aliases.json` maps the module `app` to `zope2`, `test` to `pytabix`,
 * `models` to `asposestorage` and `src` to `auto-mix-prep`, so any project with a
 * local package of that name acquires an obscure component it never depended on -
 * along with every namespace and tag that component carries downstream. Filtering by
 * name would need a denylist of every plausible first-party name; asking the
 * filesystem whether the module is ours answers it exactly.
 *
 * Checks the project root and a `src/` layout for a module file, a package directory,
 * and a PEP 420 namespace package directory, then the top-level packages found
 * anywhere in the project and the modules beside them (tool-heavy repositories
 * keep their Python libraries in places such as `dev_tools/pylibs/`).
 *
 * @param {string} src Path to the project being analysed
 * @param {string} name Imported top-level module name
 * @param {Map<string, boolean>} [listedDirs] Whether a directory holds python
 *   sources, keyed by its real path. A caller that checks many names passes
 *   one map, so a directory reached under several names is listed once.
 * @returns {boolean} `true` if the project supplies this module itself
 */
export function isFirstPartyModule(src, name, listedDirs = undefined) {
  if (!src || !name || name.includes("/") || name.includes("\\")) {
    return false;
  }
  if (projectModuleNames(src).has(name)) {
    return true;
  }
  for (const root of [src, join(src, "src")]) {
    if (
      existsInProject(src, join(root, `${name}.py`)) ||
      existsInProject(src, join(root, name, "__init__.py")) ||
      existsInProject(src, join(root, name, "__main__.py"))
    ) {
      return true;
    }
    // PEP 420 namespace package: a directory of the right name holding python
    // sources but no __init__.py.
    const candidate = join(root, name);
    if (existsInProject(src, candidate)) {
      try {
        if (holdsPythonSources(candidate, listedDirs)) {
          return true;
        }
      } catch {
        // not a readable directory - treat as not first-party
      }
    }
  }
  return false;
}

/**
 * Whether a directory directly holds a python source file.
 *
 * @param {string} dir Directory
 * @param {Map<string, boolean>} [listedDirs] Earlier answers by real path
 * @returns {boolean} true when the directory holds a `.py` file
 */
function holdsPythonSources(dir, listedDirs) {
  if (!listedDirs) {
    return readdirSync(dir).some((f) => f.endsWith(".py"));
  }
  const realDir = realpathSync(dir);
  if (!listedDirs.has(realDir)) {
    listedDirs.set(
      realDir,
      readdirSync(realDir).some((f) => f.endsWith(".py")),
    );
  }
  return listedDirs.get(realDir);
}

/**
 * Whether a directory holds Python sources for atom to parse.
 *
 * The search skips the directories the manifest searches skip, such as
 * node_modules and dot directories, and honours the exclude patterns, so a
 * Python file shipped inside an npm package does not count.
 *
 * @param {string} src directory
 * @param {Object} options CLI options
 * @returns {boolean} true when the directory holds at least one Python file
 */
export function hasPythonSources(src, options = {}) {
  return getAllFiles(src, "**/*.py", options).length > 0;
}

// How the name of a parsedeps module may start: a module or distribution name,
// optional extras, and then nothing, a direct reference (`@ <url>`), a version
// clause or an environment marker.
const PY_MODULE_NAME_PATTERN =
  /^([\p{L}\p{N}_][\p{L}\p{N}._-]*)\s*(?:\[[^\]]*\]\s*)?(?:$|(@)|[<>=!~;(\s])/u;
const PY_MODULE_VERSION_PATTERN = /^[\w.!+*-]+/;
// The number of clauses is bounded: an unbounded repetition overflows the
// regular expression stack on a requirement with millions of them.
const PY_MODULE_VERSION_SPECIFIERS_PATTERN =
  /^(?:~=|===?|!=|<=?|>=?)\s*[\w.!+*-]+(?:\s*,\s*(?:~=|===?|!=|<=?|>=?)\s*[\w.!+*-]+){0,31}/;

/**
 * Reduce a module of atom's parsedeps slice to a name, a version and version
 * specifiers.
 *
 * An import gives a module name and nothing else. An `install_requires` entry
 * of a setup.py is reported as written, split at the first version operator
 * only: a direct reference (`name @ https://user:token@host/x.whl`), extras
 * and a parenthesised specifier stay in the name, and an environment marker or
 * a comment stays behind the version or the specifiers. The name becomes a
 * component name, a purl and a PyPI request, and the other two a version and a
 * property, so only the distribution name, the version and the version clauses
 * are kept. An entry that names no distribution, such as a bare URL, is
 * dropped.
 *
 * @param {Object} mod Module with name, version and versionSpecifiers
 * @returns {Object|undefined} The module, with `directReference` set when the
 *   requirement names a URL rather than an index release, or undefined when it
 *   names no distribution
 */
function normalizeParsedepsModule(mod) {
  const match =
    typeof mod?.name === "string" &&
    mod.name.trim().match(PY_MODULE_NAME_PATTERN);
  if (!match) {
    return undefined;
  }
  // What follows the `@` is a URL. Nothing in it is a version.
  const directReference = match[2] === "@";
  // atom 4.0.8 takes `==` out of a `===` clause and reports the rest as the
  // version, so `arb===1.0` arrives as version `=1.0`. That is the pin of an
  // arbitrary equality clause, and the clause itself is kept.
  const arbitraryPin = directReference
    ? undefined
    : `${mod.version ?? ""}`.trim().match(/^=\s*([\w.!+*-]+)/)?.[1];
  let version = directReference
    ? undefined
    : (arbitraryPin ??
      `${mod.version ?? ""}`.trim().match(PY_MODULE_VERSION_PATTERN)?.[0]);
  let specifierText = `${mod.versionSpecifiers ?? ""}`.trim();
  if (!version && !specifierText && !directReference) {
    // A requirement written as `name (>=1.0,==1.5)` leaves the clauses in the
    // name, after the name itself.
    specifierText =
      mod.name
        .trim()
        .match(/^[^(]*\(\s*([^)]*)\)/)?.[1]
        ?.trim() ?? "";
  }
  let versionSpecifiers = directReference
    ? ""
    : (specifierText.match(PY_MODULE_VERSION_SPECIFIERS_PATTERN)?.[0] ?? "");
  let pinnedFromSet = false;
  if (arbitraryPin) {
    // `===` compares text, so a wildcard in it is part of the text: it is
    // recorded as written and pins nothing.
    versionSpecifiers = [versionSpecifiers, `===${version}`]
      .filter(Boolean)
      .join(",");
    pinnedFromSet = true;
    if (version.includes("*")) {
      version = undefined;
    }
  }
  if (!version && versionSpecifiers) {
    // atom leaves a pin in the specifiers when a marker follows it
    // (`mk==1.0; python_version<'3.12'`) or when it is written `===`. A set
    // with exactly one exact clause pins that version, as the requirements
    // reader reads it.
    const pinned = pinnedRequirementVersion(versionSpecifiers);
    if (pinned) {
      version = pinned;
      pinnedFromSet = true;
      versionSpecifiers = recordedSpecifierSet(versionSpecifiers, pinned) ?? "";
    }
  }
  // atom takes the `==` clause of a requirement out of its specifiers and
  // reports its value as the version, so `werkzeug!=3.0.0,==3.0.3` arrives
  // as version `3.0.3` with the specifiers `!=3.0.0`. The clause is put back
  // when other clauses remain, which is how a requirements file reads, and a
  // wildcard (`==1.*`) pins no version: it is a clause and nothing else.
  if (version?.includes("*")) {
    versionSpecifiers = [versionSpecifiers, `==${version}`]
      .filter(Boolean)
      .join(",");
    version = undefined;
  } else if (version && versionSpecifiers && !pinnedFromSet) {
    // atom takes the pin out of the set and does not say where it stood, so
    // it is written last: `werkzeug!=3.0.0,==3.0.3` reads as it was written.
    versionSpecifiers = `${versionSpecifiers},==${version}`;
  }
  return {
    ...mod,
    name: match[1],
    version,
    versionSpecifiers,
    directReference,
  };
}

const MAX_DIST_INFO_FILE_BYTES = 4 * 1024 * 1024;
// The largest setup.py read for the dependencies it declares.
const MAX_SETUP_PY_BYTES = 4 * 1024 * 1024;
// A real environment holds a few hundred distributions; the bound keeps a
// directory crafted with millions of dist-info entries from stalling a scan.
const MAX_DIST_INFO_DIRS = 4096;

/**
 * The path in the first column of one RECORD row. RECORD is a CSV file, so a
 * path holding a comma is quoted, with a doubled quote for a literal one.
 *
 * @param {string} line RECORD row
 * @returns {string} The path, or an empty string for a malformed row
 */
function recordRowPath(line) {
  if (!line.startsWith('"')) {
    return line.split(",")[0].trim();
  }
  let path = "";
  for (let i = 1; i < line.length; i++) {
    if (line[i] !== '"') {
      path += line[i];
    } else if (line[i + 1] === '"') {
      path += '"';
      i++;
    } else {
      return path.trim();
    }
  }
  return "";
}

/**
 * The site-packages directories of a virtual environment or prefix.
 *
 * @param {string} base Virtual environment, prefix or project directory
 * @returns {string[]} Existing site-packages directories under it
 */
function sitePackagesDirs(base) {
  const dirs = [];
  for (const root of [base, join(base, ".venv"), join(base, "venv")]) {
    const winSite = join(root, "Lib", "site-packages");
    if (safeExistsSync(winSite)) {
      dirs.push(winSite);
    }
    const libDir = join(root, "lib");
    let entries = [];
    try {
      entries = readdirSync(libDir);
    } catch {
      continue;
    }
    for (const entry of entries) {
      const site = join(libDir, entry, "site-packages");
      if (entry.startsWith("python") && safeExistsSync(site)) {
        dirs.push(site);
      }
    }
  }
  return dirs;
}

/**
 * Read a small text file of a dist-info directory.
 *
 * @param {string} file Path
 * @param {string} [scanRoot] Directory the file must resolve inside. Not given
 *   for an environment that is not part of the scanned tree
 * @returns {string|undefined} Contents, or undefined when missing or too large
 */
function readDistInfoFile(file, scanRoot) {
  if (scanRoot) {
    return readScanFile(file, MAX_DIST_INFO_FILE_BYTES, scanRoot)?.toString(
      "utf8",
    );
  }
  try {
    // uv can install with `--link-mode symlink`, so the file may be a link.
    const stat = statSync(file);
    if (!stat.isFile() || stat.size > MAX_DIST_INFO_FILE_BYTES) {
      return undefined;
    }
    return readFileSync(file, "utf-8");
  } catch {
    return undefined;
  }
}

/**
 * Map the top-level import names that installed distributions provide to the
 * names of those distributions.
 *
 * The module a program imports need not share the name of the distribution
 * that installs it: `import oqs` comes from `liboqs-python`, while `oqs` on
 * PyPI is an unrelated project. When an environment holds the installed
 * distributions, their `top_level.txt`, or the paths their `RECORD` lists,
 * say exactly which distribution provides which module. A module that more
 * than one installed distribution provides is left out, since the files do
 * not say which one the program uses.
 *
 * @param {string[]} baseDirs Virtual environments, prefixes or project directories
 * @param {string} [scanRoot] Directory being scanned. In a base directory inside
 *   it, a site-packages directory or a file that links out of it is not read
 * @returns {Map<string, string>} Distribution name keyed by lower-case module name
 */
export function mapInstalledPyModules(baseDirs, scanRoot = undefined) {
  const providers = new Map();
  const seenSites = new Set();
  let distInfoCount = 0;
  for (const base of baseDirs || []) {
    if (!base || !safeExistsSync(base)) {
      continue;
    }
    const siteRoot =
      scanRoot && realPathWithin(base, scanRoot) ? scanRoot : undefined;
    for (const site of sitePackagesDirs(base)) {
      if (
        siteRoot &&
        !followsExternalSymlinks() &&
        !realPathWithin(site, siteRoot)
      ) {
        continue;
      }
      let realSite;
      try {
        realSite = realpathSync(site);
      } catch {
        continue;
      }
      if (seenSites.has(realSite)) {
        continue;
      }
      seenSites.add(realSite);
      let entries = [];
      try {
        entries = readdirSync(realSite);
      } catch {
        continue;
      }
      for (const entry of entries) {
        if (!entry.endsWith(".dist-info")) {
          continue;
        }
        if (++distInfoCount > MAX_DIST_INFO_DIRS) {
          break;
        }
        const infoDir = join(realSite, entry);
        const metadata =
          readDistInfoFile(join(infoDir, "METADATA"), siteRoot) || "";
        const distName =
          metadata.match(/^Name:\s*(\S+)\s*$/m)?.[1] ||
          entry.replace(/-[^-]+\.dist-info$/, "");
        const modules = new Set();
        const topLevel = readDistInfoFile(
          join(infoDir, "top_level.txt"),
          siteRoot,
        );
        if (topLevel) {
          for (const line of topLevel.split(/\r?\n/)) {
            const name = line.trim().split("/")[0];
            if (name) {
              modules.add(name);
            }
          }
        } else {
          const record =
            readDistInfoFile(join(infoDir, "RECORD"), siteRoot) || "";
          for (const line of record.split(/\r?\n/)) {
            const recordPath = recordRowPath(line);
            if (!recordPath || recordPath.startsWith("..")) {
              continue;
            }
            const segments = recordPath.split("/");
            const first = segments[0];
            if (
              first.endsWith(".dist-info") ||
              first.endsWith(".data") ||
              first === "__pycache__"
            ) {
              continue;
            }
            if (segments.length === 1) {
              const moduleMatch = first.match(
                /^([A-Za-z_][\w]*)(?:\.[\w-]+)?\.(?:py|pyd|so)$/,
              );
              if (moduleMatch) {
                modules.add(moduleMatch[1]);
              }
            } else if (/^[A-Za-z_]\w*$/.test(first)) {
              modules.add(first);
            }
          }
        }
        for (const moduleName of modules) {
          if (moduleName.startsWith("_")) {
            continue;
          }
          const key = moduleName.toLowerCase();
          if (!providers.has(key)) {
            providers.set(key, new Map());
          }
          // `typing_extensions` and `typing-extensions` are one distribution.
          const distKey = distName.replace(/_/g, "-").toLowerCase();
          if (!providers.get(key).has(distKey)) {
            providers.get(key).set(distKey, distName);
          }
        }
      }
    }
  }
  const mapping = new Map();
  for (const [moduleName, dists] of providers) {
    if (dists.size === 1) {
      mapping.set(moduleName, [...dists.values()][0]);
    }
  }
  return mapping;
}

/**
 * The active virtual environment, when it lies inside the scanned tree. An
 * environment elsewhere, such as the one cdxgen itself runs from, describes
 * another project, so its distributions say nothing about this one's
 * imports.
 *
 * @param {string} src Scanned directory
 * @returns {string|undefined} The VIRTUAL_ENV directory, or undefined
 */
function activeVenvInside(src) {
  const venv = readEnvironmentVariable("VIRTUAL_ENV");
  if (!venv || !src) {
    return undefined;
  }
  try {
    const srcReal = realpathSync(src);
    const venvReal = realpathSync(venv);
    if (venvReal === srcReal || venvReal.startsWith(`${srcReal}${sep}`)) {
      return venv;
    }
  } catch {
    // A missing directory is no evidence.
  }
  return undefined;
}

/**
 * Method to find python modules by parsing the imports and then checking with PyPI to obtain the latest version
 *
 * @param {string} src directory
 * @param {Array} epkgList Existing package list
 * @param {Object} options CLI options
 * @param {string[]} [installDirs] Virtual environments whose installed
 *   distributions name the distribution behind an imported module
 * @returns List of packages
 */
export async function getPyModules(src, epkgList, options, installDirs = []) {
  // Atom parsedeps reads a source tree, and a container or OS scan has none:
  // the paths of an unpacked image hold the installed packages of its layers
  // rather than the project's imports, and a slices file named for the run
  // describes another tree (issue 4874).
  if (isContainerOrOsScan(options)) {
    return { allImports: {}, pkgList: [], dependenciesList: [], modList: [] };
  }
  const allImports = {};
  const dependenciesList = [];
  let modList = [];
  const requestedSlicesFile =
    options.depsSlicesFile || options.usagesSlicesFile;
  let slicesFile = requestedSlicesFile
    ? resolve(requestedSlicesFile)
    : undefined;
  // A slices file under its default name in the working directory is not
  // evidence for whatever tree this run scans: an earlier run's
  // deps.slices.json otherwise injects its modules into an unrelated
  // project scanned from the same directory. Only a slices file the
  // operator named with a non-default path, or one inside the scanned
  // tree, is reused. An operator who passes the default spelling
  // explicitly (`--deps-slices-file deps.slices.json`) is indistinguishable
  // from the default at this layer and gets the same guard; pass an
  // absolute or non-default path to force reuse from outside the tree.
  if (slicesFile && safeExistsSync(slicesFile)) {
    // Only the option that supplied the path counts: a named usages slices
    // file says nothing about a default deps slices file that wins over it.
    const supplyingOption = options.depsSlicesFile
      ? "depsSlicesFile"
      : "usagesSlicesFile";
    const explicitlyNamed =
      operatorNamedSliceFiles(options).includes(supplyingOption);
    if (!explicitlyNamed && src) {
      const real = (candidate) => {
        try {
          return realpathSync(candidate);
        } catch {
          return resolve(candidate);
        }
      };
      const srcReal = real(src);
      const slicesReal = real(slicesFile);
      if (
        !safeStatSync(slicesFile)?.isFile() ||
        !slicesReal.startsWith(`${srcReal}${sep}`)
      ) {
        slicesFile = undefined;
      }
    }
  }
  // Issue: 615 fix. Reuse existing slices file
  if (slicesFile && safeExistsSync(slicesFile)) {
    const slicesData = JSON.parse(readFileSync(slicesFile, "utf-8"));
    if (slicesData && Object.keys(slicesData) && slicesData.modules) {
      modList = slicesData.modules;
    } else {
      modList = slicesData;
    }
  } else if (hasPythonSources(src, options)) {
    // A new slices file is kept where it was asked for only when the evidence
    // step will read it again; otherwise atom writes it to a temporary
    // directory instead of the working directory.
    if (!options.evidence) {
      slicesFile = undefined;
    }
    modList = findAppModules(src, "python", "parsedeps", slicesFile, options);
  } else {
    thoughtLog(
      `There are no Python sources at '${src}', so atom parsedeps has nothing to read.`,
    );
  }
  const pyDefaultModules = new Set(PYTHON_STD_MODULES);
  modList = modList.map(normalizeParsedepsModule).filter(Boolean);
  // A slices file may name one module many times, and the first-party check
  // lists directories, so each name and each directory is checked once.
  const firstPartyNames = new Map();
  const listedDirs = new Map();
  const isFirstParty = (name) => {
    if (!firstPartyNames.has(name)) {
      firstPartyNames.set(name, isFirstPartyModule(src, name, listedDirs));
    }
    return firstPartyNames.get(name);
  };
  modList = modList.filter(
    (x) =>
      !pyDefaultModules.has(x.name.toLowerCase()) &&
      !x.name.startsWith("_") &&
      !x.name.startsWith(".") &&
      !isFirstParty(x.name),
  );
  // An installed distribution that provides the module is the best evidence
  // of its name; the alias file and the module's own name are guesses.
  const installedModules = modList.length
    ? mapInstalledPyModules([...installDirs, activeVenvInside(src), src], src)
    : new Map();
  const directReferences = new Set();
  const skippedNames = new Set();
  const guessedNames = new Set();
  const policy = currentPackagePolicy();
  let pkgList = modList.map((p) => {
    const installedName = installedModules.get(p.name.toLowerCase());
    // A Python module may have a Unicode name (PEP 3131), and an installed
    // distribution can provide it under an ASCII name. A name that no
    // installed distribution provides has no PyPI distribution, since those
    // names are ASCII (PEP 508).
    if (!installedName && /\P{ASCII}/u.test(p.name)) {
      skippedNames.add(p.name);
      return undefined;
    }
    if (installedName) {
      // Spelled as the pip tree spells names, so the declared package is
      // recognised: METADATA may say `typing_extensions`.
      p.packageName = installedName.replace(/_/g, "-").toLowerCase();
    }
    const moduleName = p.name.replace(/_/g, "-").toLowerCase();
    // An internal module keeps its own name: the alias table would give it
    // the name, and the metadata, of a public package.
    const aliasName = policy.isInternal({ type: "pypi", name: moduleName })
      ? undefined
      : PYPI_MODULE_PACKAGE_MAPPING[p.name.toLowerCase()] ||
        PYPI_MODULE_PACKAGE_MAPPING[moduleName];
    const apkg = {
      name:
        installedName?.replace(/_/g, "-").toLowerCase() ||
        aliasName ||
        moduleName,
      version: p.version?.trim().length ? p.version : undefined,
      scope: "required",
      properties: p.versionSpecifiers
        ? [
            {
              name: "cdx:pypi:versionSpecifiers",
              value: p.versionSpecifiers,
            },
          ]
        : [],
    };
    if (p.importedSymbols) {
      apkg.properties.push({
        name: "internal:ImportedModules",
        value: p.importedSymbols,
      });
    }
    if (p.directReference) {
      directReferences.add(apkg.name);
    }
    if (!installedName) {
      guessedNames.add(apkg.name);
    }
    return apkg;
  });
  for (const skipped of skippedNames) {
    warnNonAsciiPythonName(skipped);
  }
  const seenNames = new Set();
  pkgList = pkgList.filter((obj) => {
    if (!obj) {
      return false;
    }
    if (seenNames.has(obj.name)) {
      return false;
    }
    seenNames.add(obj.name);
    return true;
  });
  // A direct reference is not an index release, so PyPI is not asked about
  // it, also when the sources import the module as well.
  for (const p of pkgList) {
    if (directReferences.has(p.name)) {
      p.properties.push({
        name: "cdx:pypi:manifestSourceType",
        value: "url",
      });
    }
  }
  if (epkgList?.length) {
    const pkgMaps = new Set(epkgList.map((p) => p.name));
    pkgList = pkgList.filter((p) => !pkgMaps.has(p.name));
  }
  if (policy.active && policy.level === "strict") {
    // A name guessed from an import is not looked up at all. The lookup
    // enriches its argument in place, so the list keeps its order.
    const confirmed = pkgList.filter((p) => !guessedNames.has(p.name));
    for (let i = confirmed.length; i < pkgList.length; i++) {
      policy.recordSuppressed("pypi", "guessed-name");
    }
    await getPyMetadata(confirmed, true);
  } else {
    pkgList = await getPyMetadata(pkgList, true);
  }
  // Populate the imports list after dealiasing
  if (pkgList?.length) {
    pkgList.forEach((p) => {
      allImports[p.name] = true;
    });
  }
  for (const p of pkgList) {
    if (p.version) {
      dependenciesList.push({
        ref: pypiBomRef(p.name, p.version),
        dependsOn: [],
      });
    }
  }
  return { allImports, pkgList, dependenciesList, modList };
}

/**
 * Create uv.lock file with uv sync command.
 *
 * @param {string} basePath Path
 * @param {Object} options CLI options
 */
export function createUVLock(basePath, options) {
  if (inSecureMode()) {
    reportSecureModeSkip("python.uv");
    return;
  }
  const python_cmd = get_python_command_from_env(process.env);
  let uvSyncArgs = ["-m", "uv", "sync"];
  // Do not update the lock file in pre-build mode
  if (options?.lifecycle?.includes("pre-build")) {
    uvSyncArgs.push("--frozen");
  } else if (options?.recurse) {
    uvSyncArgs = uvSyncArgs.concat(["--all-groups", "--all-packages"]);
  }
  // Install everything and do not remove anything extraneous
  if (options?.deep) {
    uvSyncArgs = uvSyncArgs.concat(["--all-extras", "--inexact"]);
  }
  if (process?.env?.UV_INSTALL_ARGS) {
    const addArgs = readEnvironmentVariable("UV_INSTALL_ARGS").split(" ");
    uvSyncArgs = uvSyncArgs.concat(addArgs);
  }
  if (DEBUG_MODE) {
    console.log(
      `Executing ${python_cmd} ${uvSyncArgs.join(" ")} in ${basePath}`,
    );
  }
  let result = safeSpawnSync(python_cmd, uvSyncArgs, {
    shell: isWin,
    cwd: basePath,
  });
  if (result.status !== 0 || result.error) {
    if (result?.stderr?.includes("No module named uv")) {
      if (DEBUG_MODE) {
        console.log(`Executing uv sync in ${basePath}`);
      }
      result = safeSpawnSync("uv", ["sync"], {
        shell: isWin,
        cwd: basePath,
      });
      if (result.status !== 0 || result.error) {
        console.log("Check if uv is installed and available in PATH.");
        if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
          console.log(
            "Use the cdxgen container image which comes with uv installed.",
          );
        }
        console.log(redactPackageManagerOutput(result.stderr));
      }
    } else {
      console.log(redactPackageManagerOutput(result.stderr));
    }
  }
}

const CONSTRAINT_OPERATORS = [">=", "<=", "==", "!=", "~=", ">", "<", "^", "="];
const LOWER_BOUND_OPERATORS = new Set([">=", ">", "==", "~=", "^", "="]);

/**
 * Check whether a single version constraint puts the lower bound at version 2
 * or higher.
 *
 * @param {string} constraint Constraint such as ">=2.0.0" or "<3.0.0"
 * @returns {boolean} true when the constraint requires version 2 or newer
 */
function requiresVersion2(constraint) {
  let operator = "";
  let version = constraint.trim();
  for (const candidate of CONSTRAINT_OPERATORS) {
    if (version.startsWith(candidate)) {
      operator = candidate;
      version = version.slice(candidate.length).trim();
      break;
    }
  }
  if (!operator || !LOWER_BOUND_OPERATORS.has(operator)) {
    return false;
  }
  const coerced = coerce(version);
  return coerced !== null && gte(coerced, "2.0.0");
}

/**
 * Check whether a build requirement names poetry-core with a lower bound of
 * version 2 or higher.
 *
 * @param {string} requirement Build requirement such as "poetry-core>=2.0.0"
 * @returns {boolean} true when poetry-core 2 or newer is required
 */
function requiresPoetryCore2(requirement) {
  if (typeof requirement !== "string") {
    return false;
  }
  const entry = requirement.trim().toLowerCase();
  if (!entry.startsWith("poetry-core")) {
    return false;
  }
  let spec = entry.slice("poetry-core".length);
  if (spec.startsWith("[")) {
    const extrasEnd = spec.indexOf("]");
    if (extrasEnd === -1) {
      return false;
    }
    spec = spec.slice(extrasEnd + 1);
  }
  const next = spec.charAt(0);
  if (next && next !== " " && next !== "\t" && !"><=!~^".includes(next)) {
    return false;
  }
  return spec
    .trim()
    .split(",")
    .some((constraint) => requiresVersion2(constraint));
}

/**
 * Check whether a pyproject.toml requires poetry-core 2 or newer to build.
 *
 * @param {string} pyprojectFile Path to pyproject.toml
 * @returns {boolean} true when the project needs Poetry 2 or newer
 */
export function isPoetry2Project(pyprojectFile) {
  // The pyproject.toml beside a poetry.lock is opened by name, so it can be a
  // FIFO or a link to a device, whose read never ends.
  if (!pyprojectFile || !safeStatSync(pyprojectFile)?.isFile()) {
    return false;
  }
  let config;
  try {
    config = parseToml(readFileSync(pyprojectFile, "utf-8"));
  } catch (_err) {
    return false;
  }
  const requires = config?.["build-system"]?.requires;
  if (!Array.isArray(requires)) {
    return false;
  }
  return requires.some((requirement) => requiresPoetryCore2(requirement));
}

/**
 * Find the pyproject.toml belonging to a poetry trigger file.
 *
 * @param {string} triggerFile pyproject.toml or poetry.lock path
 * @returns {string|null} Path to pyproject.toml, or null when there is none
 */
function findPoetryPyprojectFile(triggerFile) {
  if (!triggerFile) {
    return null;
  }
  if (triggerFile.endsWith("pyproject.toml")) {
    return triggerFile;
  }
  if (triggerFile.endsWith("poetry.lock")) {
    const sibling = join(dirname(triggerFile), "pyproject.toml");
    return safeExistsSync(sibling) ? sibling : null;
  }
  return null;
}

/**
 * Build the poetry install arguments for a poetry project.
 *
 * Poetry 2 installs only the main dependency group and no extras by default,
 * so projects requiring poetry-core 2 or newer also get --all-groups and
 * --all-extras. Callers prepend the python invocation such as -m poetry.
 *
 * @param {string} pyprojectFile pyproject.toml or poetry.lock path of the project
 * @returns {string[]} poetry install arguments
 */
export function getPoetryInstallArgs(pyprojectFile) {
  const args = ["install", "-n", "--no-root"];
  const resolvedFile = findPoetryPyprojectFile(pyprojectFile);
  if (resolvedFile && isPoetry2Project(resolvedFile)) {
    args.push("--all-groups", "--all-extras");
  }
  return args;
}

/**
 * Identity evidence value for the Python environment the packages were found
 * in. An activated, Poetry or conda environment usually lives outside the
 * project, under the home directory of the user, and post-processing leaves
 * such a path absolute. So the environment is recorded by its directory name,
 * which is also what the temporary environment cdxgen creates ends up as, and
 * no path of the scanning machine reaches the BOM.
 *
 * @param {string|undefined} venvRoot Path of the virtual or conda environment
 * @returns {string|undefined} Directory name of the environment
 */
function venvEvidenceValue(venvRoot) {
  return venvRoot ? basename(venvRoot) : undefined;
}

/**
 * Whether secure mode is on, including when `cdxgen-secure` turned it on after
 * the modules loaded.
 *
 * @returns {boolean} true in secure mode
 */
function inSecureMode() {
  return isSecureMode || isSecureModeActive();
}

/**
 * Arguments that start a `uv pip install`. In secure mode uv ignores the
 * configuration files of the scanned project and of its parent directories
 * (a uv.toml or the `[tool.uv]` tables of a pyproject.toml could switch on
 * source builds, add an index or add `find-links`), and builds nothing.
 * `--no-build` refuses source archives and directories alike, and uv rejects
 * it together with `--only-binary`.
 *
 * @param {string[]} [tail] Arguments after `pip install`
 * @returns {string[]} uv arguments
 */
function uvPipInstallArgs(tail = []) {
  if (!inSecureMode()) {
    return ["pip", "install", ...tail];
  }
  return ["--no-config", "pip", "install", "--no-build", ...tail];
}

/**
 * Name the project installer whose install or sync command getPipFrozenTree
 * runs for a file, in the order the checks are made.
 *
 * @param {string} reqOrSetupFile Requirements, lock or manifest file
 * @param {Object} venvMeta Result of getVenvMetadata
 * @param {boolean} hasToolPoetry The pyproject.toml uses the poetry backend
 * @param {boolean} hasToolUv The pyproject.toml has a [tool.uv] table
 * @returns {string|undefined} poetry, pdm, pixi, uv or rye, or undefined when
 *   the packages are installed with pip
 */
function detectProjectInstaller(
  reqOrSetupFile,
  venvMeta,
  hasToolPoetry,
  hasToolUv,
) {
  if (reqOrSetupFile.endsWith("poetry.lock") || hasToolPoetry) {
    return "poetry";
  }
  if (reqOrSetupFile.endsWith("pdm.lock") || venvMeta.type === "pdm") {
    return "pdm";
  }
  if (reqOrSetupFile.endsWith("pixi.lock") || venvMeta.type === "pixi") {
    return "pixi";
  }
  if (
    reqOrSetupFile.endsWith("uv.lock") ||
    (venvMeta.type === "uv" && hasToolUv)
  ) {
    return "uv";
  }
  if (venvMeta.type === "rye" || reqOrSetupFile.endsWith("requirements.lock")) {
    return "rye";
  }
  return undefined;
}

const SECURE_MODE_SKIPS = {
  "python.poetry": "poetry install",
  "python.pdm": "pdm install",
  "python.pixi": "pixi install",
  "python.uv": "uv sync",
  "python.rye": "rye sync",
};

/**
 * Say that a project installer was not run in secure mode.
 *
 * @param {string} id Key of SECURE_MODE_SKIPS
 * @returns {void}
 */
function reportSecureModeSkip(id) {
  console.warn(
    `Secure mode: skipping '${SECURE_MODE_SKIPS[id] || id}', since the build and the plugins of the scanned project would run. Dependencies are read from the lock files and manifests instead.`,
  );
}

/**
 * Say why pip must not be run for the project in secure mode: it would build
 * the project directory, a local path or a source archive, which runs the
 * build backend of the scanned code.
 *
 * @param {string} reqOrSetupFile Requirements, setup.py or pyproject.toml file
 * @param {string} basePath Scanned directory
 * @param {string} [projectRoot] Directory pip is run from
 * @returns {string|undefined} Reason, or undefined when the install is safe
 */
export function secureModePipBuildReason(
  reqOrSetupFile,
  basePath,
  projectRoot,
) {
  if (
    reqOrSetupFile.endsWith("setup.py") ||
    reqOrSetupFile.endsWith("pyproject.toml")
  ) {
    return "pip would build the project directory";
  }
  const found = findPipBuildTarget(reqOrSetupFile, [
    ...new Set([dirname(resolve(reqOrSetupFile)), projectRoot || basePath]),
  ]);
  return found ? `the requirements contain ${found}` : undefined;
}

/**
 * Names of the packages a setup.py, setup.cfg or pyproject.toml declares as
 * dependencies of the project. Optional dependencies and the requirements of
 * the build system are not among them.
 *
 * @param {string|undefined} manifestFile Manifest the packages are installed from
 * @returns {Promise<Set<string>>} Lower-case names with hyphens
 */
async function readDeclaredDependencyNames(manifestFile) {
  let declared = [];
  if (manifestFile?.endsWith("pyproject.toml")) {
    declared = parsePyProjectManifestDependencies(manifestFile).components;
  } else if (manifestFile?.endsWith("setup.py")) {
    const setupCfg = join(dirname(manifestFile), "setup.cfg");
    if (isScanFile(setupCfg, dirname(manifestFile))) {
      declared = parseSetupCfgManifestDependencies(setupCfg).components;
    }
    const setupPyData = readScanFile(manifestFile, MAX_SETUP_PY_BYTES);
    if (setupPyData) {
      declared = declared.concat(
        await parseSetupPyFile(setupPyData.toString("utf8")),
      );
    }
  }
  return new Set(
    declared
      .filter(({ scope }) => scope !== "optional")
      .map(({ name }) => name.replace(/_/g, "-").toLowerCase()),
  );
}

/**
 * Execute pip freeze by creating a virtual env in a temp directory and construct the dependency tree
 *
 * @param {string} basePath Base path
 * @param {string} reqOrSetupFile Requirements or setup.py file
 * @param {string} tempVenvDir Temp venv dir
 * @param {Object} parentComponent Parent component
 *
 * @returns {Object} List of packages from the virtual env
 */
export async function getPipFrozenTree(
  basePath,
  reqOrSetupFile,
  tempVenvDir,
  parentComponent,
  projectRoot,
  getTreeWithPluginFn,
) {
  const pkgList = [];
  const formulationList = [];
  const rootList = [];
  const dependenciesList = [];
  let result;
  let frozen = true;
  let secureBuildReason;
  const env = {
    ...process.env,
  };
  // `python -m` imports from its working directory first, and these steps run
  // from the scanned project or the directory cdxgen started in, so a module
  // there named like pip or a standard library module would run instead. In
  // secure mode PYTHONSAFEPATH keeps Python 3.11 and later from adding that
  // directory. Outside secure mode the install runs project code anyway, and
  // some legacy setup.py builds import modules that sit beside them.
  if (inSecureMode()) {
    env.PYTHONSAFEPATH = "1";
  }
  if (!env.CFLAGS) {
    env.CFLAGS = "-fcommon";
  } else if (!env.CFLAGS.includes("-fcommon")) {
    env.CFLAGS = `${env.CFLAGS} -fcommon`;
  }

  const explicitDeps = new Set();
  if (reqOrSetupFile?.endsWith(".txt") && safeExistsSync(reqOrSetupFile)) {
    // We only need the package names, so we pass `false` to avoid fetching full metadata.
    const tempPkgList = await parseReqFile(reqOrSetupFile, false, undefined, {
      scanRoot: projectRoot || basePath,
    });
    for (const pkg of tempPkgList) {
      if (pkg.name) {
        explicitDeps.add(pkg.name.replace(/_/g, "-").toLowerCase());
      }
    }
  }

  /**
   * Let's start with an attempt to create a new temporary virtual environment in case we aren't in one
   *
   * By checking the environment variable "VIRTUAL_ENV" we decide whether to create an env or not
   */
  if (
    !readEnvironmentVariable("VIRTUAL_ENV") &&
    !readEnvironmentVariable("CONDA_PREFIX") &&
    reqOrSetupFile &&
    !reqOrSetupFile.endsWith("poetry.lock")
  ) {
    thoughtLog(
      "Let me create a new virtual environment for installing the packages with pip.",
    );
    const venvCreationArgs = ["-m", "venv", tempVenvDir];
    if (inSecureMode()) {
      venvCreationArgs.unshift("-S");
    }
    result = safeSpawnSync(PYTHON_CMD, venvCreationArgs, {
      shell: isWin,
      env,
    });
    if (result.status !== 0 || result.error) {
      frozen = false;
      if (DEBUG_MODE) {
        console.log("Virtual env creation has failed");
        if (result.stderr?.includes("safeSpawnSync python ENOENT")) {
          console.log(
            "Install suitable version of python or set the environment variable PYTHON_CMD.",
          );
        }
      }
    } else {
      if (DEBUG_MODE) {
        console.log("Using the virtual environment", tempVenvDir);
      }
      env.VIRTUAL_ENV = tempVenvDir;
      env.PATH = `${join(
        tempVenvDir,
        platform() === "win32" ? "Scripts" : "bin",
      )}${_delimiter}${readEnvironmentVariable("PATH") || ""}`;
      // When cdxgen is invoked with the container image, we seem to be including unnecessary packages from the image.
      // This workaround, unsets PYTHONPATH to suppress the pre-installed packages
      if (
        env?.PYTHONPATH === "/opt/pypi" &&
        env?.CDXGEN_IN_CONTAINER === "true"
      ) {
        env.PYTHONPATH = undefined;
      }
    }
  }
  const venvMeta = getVenvMetadata(env);
  const python_cmd_for_tree = get_python_command_from_env(env);
  // Check if pyproject.toml is actually a uv-configured workspace
  let hasToolUv = false;
  let hasToolPoetry = false;
  if (
    reqOrSetupFile?.endsWith("pyproject.toml") &&
    safeExistsSync(reqOrSetupFile)
  ) {
    try {
      const content = readFileSync(reqOrSetupFile, "utf-8");
      hasToolUv = content.includes("[tool.uv]");
      hasToolPoetry = content.includes('build-backend = "poetry.core');
    } catch (_err) {
      // Ignore read error
    }
  }
  if (reqOrSetupFile) {
    const installerBranch = detectProjectInstaller(
      reqOrSetupFile,
      venvMeta,
      hasToolPoetry,
      hasToolUv,
    );
    if (installerBranch && inSecureMode()) {
      // Poetry, pdm, pixi, uv and rye builds and plugins run code from the
      // scanned project, so only the lock files and manifests are read.
      reportSecureModeSkip(`python.${installerBranch}`);
      frozen = false;
    } else if (installerBranch === "poetry") {
      // We have a poetry.lock file
      const poetryConfigArgs = [
        "-m",
        "poetry",
        "config",
        "virtualenvs.options.no-setuptools",
        "true",
        "--local",
      ];
      if (inSecureMode()) {
        poetryConfigArgs.unshift("-S");
      }
      result = safeSpawnSync(PYTHON_CMD, poetryConfigArgs, {
        cwd: basePath,
        shell: isWin,
      });
      thoughtLog("Performing poetry install");
      let poetryInstallArgs = ["-m", "poetry"].concat(
        getPoetryInstallArgs(reqOrSetupFile),
      );
      if (inSecureMode()) {
        poetryInstallArgs.unshift("-S");
      }
      // Attempt to perform poetry install
      result = safeSpawnSync(PYTHON_CMD, poetryInstallArgs, {
        cwd: basePath,
        shell: isWin,
      });
      if (result.status !== 0 || result.error) {
        if (result.stderr?.includes("No module named poetry")) {
          thoughtLog(
            "Hmm, poetry doesn't seem to be available as a module. Perhaps it was installed directly 🤔?",
          );
          poetryInstallArgs = getPoetryInstallArgs(reqOrSetupFile);
          // Attempt to perform poetry install
          result = safeSpawnSync("poetry", poetryInstallArgs, {
            cwd: basePath,
            shell: isWin,
            env,
          });
          if (result.status !== 0 || result.error) {
            frozen = false;
            if (DEBUG_MODE && result.stderr) {
              console.log(redactPackageManagerOutput(result.stderr));
            }
            thoughtLog(
              "poetry install has failed. Let me suggest some troubleshooting ideas.",
            );
            console.log("poetry install has failed.");
            console.log(
              "1. Install the poetry command using python -m pip install poetry.",
            );
            console.log(
              "2. Check the version of python supported by the project. Poetry is strict about the version used.",
            );
            console.log(
              "3. Setup and activate the poetry virtual environment and re-run cdxgen.",
            );
          }
        } else {
          frozen = false;
          console.log(
            "Poetry install has failed. Setup and activate the poetry virtual environment and re-run cdxgen.",
          );
          if (DEBUG_MODE) {
            if (result.error) {
              console.log(redactPackageManagerOutput(result.error));
            }
            if (result.stderr) {
              console.log(redactPackageManagerOutput(result.stderr));
            }
          }
        }
      } else {
        const poetryEnvArgs = ["env info", "--path"];
        result = safeSpawnSync("poetry", poetryEnvArgs, {
          cwd: basePath,
          shell: isWin,
          env,
        });
        tempVenvDir = result.stdout?.replaceAll(/[\r\n]+/g, "");
        if (tempVenvDir?.length) {
          env.VIRTUAL_ENV = tempVenvDir;
          env.PATH = `${join(
            tempVenvDir,
            platform() === "win32" ? "Scripts" : "bin",
          )}${_delimiter}${readEnvironmentVariable("PATH") || ""}`;
        }
      }
    } else if (installerBranch === "pdm") {
      thoughtLog("Performing pdm install");
      result = safeSpawnSync("pdm", ["install"], {
        cwd: basePath,
        shell: isWin,
        env,
      });
      if (result.status !== 0 || result.error) {
        frozen = false;
      }
    } else if (installerBranch === "pixi") {
      thoughtLog("Performing pixi install");
      result = safeSpawnSync("pixi", ["install"], {
        cwd: basePath,
        shell: isWin,
        env,
      });
      if (result.status !== 0 || result.error) {
        frozen = false;
      }
    } else if (installerBranch === "uv") {
      thoughtLog("Performing uv sync");
      result = safeSpawnSync("uv", ["sync"], {
        cwd: basePath,
        shell: isWin,
        env,
      });
      if (result.status !== 0 || result.error) {
        frozen = false;
      }
    } else if (installerBranch === "rye") {
      thoughtLog("Performing rye sync");
      result = safeSpawnSync("rye", ["sync"], {
        cwd: basePath,
        shell: isWin,
        env,
      });
      if (result.status !== 0 || result.error) {
        frozen = false;
      }
    } else if (
      inSecureMode() &&
      reqOrSetupFile &&
      (secureBuildReason = secureModePipBuildReason(
        reqOrSetupFile,
        basePath,
        projectRoot,
      ))
    ) {
      // --only-binary does not apply to a directory or a source archive that
      // is named directly, so pip would run the project's build backend.
      console.warn(
        `Secure mode: skipping the pip install for ${basename(reqOrSetupFile)}, since ${secureBuildReason}. Dependencies are read from the files instead.`,
      );
      frozen = false;
    } else {
      // General package installation (Handling pip, or uv pip)
      let installCmd = python_cmd_for_tree;
      let pipInstallArgs = [];
      if (venvMeta.type === "uv") {
        installCmd = "uv";
        pipInstallArgs = uvPipInstallArgs();
      } else {
        pipInstallArgs = [
          "-m",
          "pip",
          "install",
          "--disable-pip-version-check",
        ];
        if (inSecureMode()) {
          pipInstallArgs.push("--only-binary=:all:");
          pipInstallArgs.unshift("-S");
        }
      }
      if (
        !reqOrSetupFile.endsWith("setup.py") &&
        !reqOrSetupFile.endsWith("pyproject.toml")
      ) {
        pipInstallArgs.push("-r");
        pipInstallArgs.push(resolve(reqOrSetupFile));
        if (reqOrSetupFile.includes("test")) {
          thoughtLog(
            `${reqOrSetupFile} appears to be related to tests. Should I suggest the "--exclude" argument?`,
          );
        }
      } else {
        pipInstallArgs.push(resolve(basePath));
      }
      if (process?.env?.PIP_INSTALL_ARGS) {
        const addArgs = readEnvironmentVariable("PIP_INSTALL_ARGS").split(" ");
        pipInstallArgs = pipInstallArgs.concat(addArgs);
      }
      thoughtLog(
        `**INSTALL**: Trying package install using the arguments: ${installCmd} ${redactPackageManagerOutput(pipInstallArgs.join(" "))}`,
      );
      if (DEBUG_MODE) {
        console.log("Executing", installCmd);
      }
      result = safeSpawnSync(installCmd, pipInstallArgs, {
        cwd: projectRoot || basePath,
        shell: isWin,
        env,
      });
      if (result.status !== 0 || result.error) {
        frozen = false;
        let versionRelatedError = false;
        if (
          result.stderr?.includes(
            "Could not find a version that satisfies the requirement",
          ) ||
          result.stderr?.includes("No matching distribution found for")
        ) {
          versionRelatedError = true;
          if (readEnvironmentVariable("PIP_INSTALL_ARGS")) {
            console.log(
              "1. Try invoking cdxgen with a different python type. Example: `-t python`, `-t python310`, or `-t python39`\n",
            );
          } else {
            console.log(
              "The version or the version specifiers used for a dependency is invalid. Try with a different python type such as -t python310 or -t python39.\nOriginal error from pip:\n",
            );
          }
          console.log(redactPackageManagerOutput(result.stderr));
        } else if (result?.stderr?.includes("No module named pip")) {
          console.log(
            "Using uv? Ensure 'uv' is in your PATH to allow cdxgen to use `uv pip install` automatically.",
          );
        } else if (
          readEnvironmentVariable("PIP_INSTALL_ARGS") &&
          result.stderr?.includes("Cannot set --home and --prefix together")
        ) {
          versionRelatedError = true;
          thoughtLog(
            `Got the error: ${redactPackageManagerOutput(result.stderr).split("\n").slice(0, 5)}`,
          );
          if (DEBUG_MODE) {
            console.log(redactPackageManagerOutput(result.stderr));
          } else {
            console.log(
              "Possible build errors detected with 'pip install'. Set the environment variable CDXGEN_DEBUG_MODE=debug to troubleshoot.",
            );
            if (result?.stderr?.includes("No module named pip")) {
              console.log(
                "Using uv? Run uv pip install command prior to running cdxgen.",
              );
            } else {
              console.log(
                redactPackageManagerOutput(result.stderr)
                  .split("\n")
                  .slice(0, 5),
              );
            }
          }
          console.warn(
            "This project does not support python with version types. Use an appropriate container image such as `ghcr.io/appthreat/cdxgen-python39:v13` or `ghcr.io/appthreat/cdxgen-python311:v13` and invoke cdxgen with `-t python` instead.\n",
          );
        } else if (
          result?.stderr?.includes(
            "pip subprocess to install build dependencies",
          )
        ) {
          console.log(
            "Installing build dependencies has failed. Use an appropriate container image such as `ghcr.io/appthreat/cdxgen-python39:v13` or `ghcr.io/appthreat/cdxgen-python311:v13` and invoke cdxgen with `-t python` instead.",
          );
          if (
            result?.stderr?.includes(
              "Failed to build installable wheels for some pyproject.toml based projects",
            )
          ) {
            console.log(
              "Try upgrading setuptools with `python -m pip install setuptools --upgrade`",
            );
          }
          if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
            thoughtLog(
              "Installation of build dependencies failed. I told you we must use container images for python.",
            );
          } else {
            thoughtLog(
              "Installation of build dependencies failed. Perhaps the user is using the wrong container image?",
            );
          }
        }
        if (!versionRelatedError) {
          if (DEBUG_MODE) {
            console.info(
              "\nEXPERIMENTAL: Invoke cdxgen with '--feature-flags safe-pip-install' to recover a partial dependency tree for projects with build errors.\n",
            );
            if (result.stderr) {
              console.log(redactPackageManagerOutput(result.stderr));
            }
            console.log(
              "Possible build errors detected. The resulting list in the SBOM would therefore be incomplete.\nTry installing any missing build tools or development libraries to improve the accuracy.",
            );
            thoughtLog(
              "Possible build errors detected. We have an incomplete list of pypi components and dependencies.",
            );
            if (platform() === "win32") {
              console.log(
                "- Install the appropriate compilers and build tools on Windows by following this documentation - https://wiki.python.org/moin/WindowsCompilers",
              );
            } else {
              console.log(
                "- For example, you may have to install gcc, gcc-c++ compiler, postgresql or mysql devel packages and additional development libraries using apt-get or yum package manager.",
              );
            }
            console.log(
              "- Certain projects would only build with specific versions of Python. Data science and ML related projects might require a conda/anaconda distribution.",
            );
            console.log(
              "- Check if any git submodules have to be initialized.\n- If the application has its own Dockerfile, look for any clues for build dependencies.",
            );
            if (
              readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true" &&
              !readEnvironmentVariable("PIP_INSTALL_ARGS")
            ) {
              console.log(
                "1. Try invoking cdxgen with a specific python version type. Example: `-t python36` or `-t python39`",
              );
              console.log(
                "2. Alternatively, try using the custom container images `ghcr.io/cdxgen/cdxgen-python39:v13` or `ghcr.io/cdxgen/cdxgen-python311:v13`, which bundles a range of build tools and development libraries.",
              );
            } else if (
              readEnvironmentVariable("PIP_INSTALL_ARGS")?.includes(
                "--python-version",
              )
            ) {
              console.log(
                "1. Try invoking cdxgen with a different python version type. Example: `-t python`, `-t python39`, or `-t python311`",
              );
              console.log(
                "2. Try with the experimental flag '--feature-flags safe-pip-install'",
              );
            }
          } else {
            if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
              thoughtLog(
                "**PIP**: Installation of build dependencies failed. If in doubt, use the cdxgen container images for python.",
              );
            } else {
              thoughtLog(
                "Installation of build dependencies failed. Perhaps the user is using the wrong cdxgen container image? Should I recommend raising a GitHub issue?",
              );
            }
            // Bug #1640. result.stderr is null here despite the process erroring with a non-zero value.
            // How do we reproduce this with repo tests?
            if (result?.stderr) {
              if (result?.stderr?.includes("No module named pip")) {
                console.log(
                  "Using uv? Run uv pip install command prior to running cdxgen.",
                );
              } else {
                console.log(
                  "Possible build errors detected. Set the environment variable CDXGEN_DEBUG_MODE=debug to troubleshoot.",
                );
                console.log(
                  redactPackageManagerOutput(result.stderr)
                    .split("\n")
                    .slice(0, 5),
                );
              }
            }
          }
        }
      }
    }
  }
  // Bug #375. Attempt pip freeze on existing and new virtual environments
  if (env.VIRTUAL_ENV?.length || env.CONDA_PREFIX?.length) {
    const venvRoot = env.VIRTUAL_ENV || env.CONDA_PREFIX;
    const binDir = platform() === "win32" ? "Scripts" : "bin";
    const pipExe = join(
      venvRoot,
      binDir,
      platform() === "win32" ? "pip.exe" : "pip",
    );
    if (!safeExistsSync(pipExe)) {
      thoughtLog(
        "The 'pip' module is missing in this environment. Bootstrapping it to support piptree extraction.",
      );
      if (venvMeta.type === "uv") {
        safeSpawnSync("uv", uvPipInstallArgs(["pip"]), {
          cwd: basePath,
          shell: isWin,
          env,
        });
      } else if (venvMeta.type === "rye") {
        // rye run starts the scripts the project defines, and one of them can
        // be called pip.
        if (inSecureMode()) {
          reportSecureModeSkip("python.rye");
        } else {
          safeSpawnSync("rye", ["run", "pip", "install", "pip"], {
            cwd: basePath,
            shell: isWin,
            env,
          });
        }
      } else {
        safeSpawnSync(python_cmd_for_tree, ["-m", "ensurepip", "--upgrade"], {
          cwd: basePath,
          shell: isWin,
          env,
        });
      }
    }
    if (DEBUG_MODE && reqOrSetupFile) {
      console.log(
        `About to construct the dependency tree based on ${reqOrSetupFile}. Please wait ...`,
      );
    }
    // This is a slow step that ideally needs to be invoked only once per venv
    const tree = getTreeWithPluginFn(env, python_cmd_for_tree, basePath);
    if (DEBUG_MODE && !tree.length) {
      console.log(
        "Dependency tree generation has failed. Please check for any errors or version incompatibilities reported in the logs.",
      );
    }
    const dependenciesMap = {};
    // pip, setuptools and wheel are tools of the environment, unless the
    // project itself depends on them.
    const declaredDeps =
      explicitDeps.size ||
      !tree.some(({ name }) => PYTHON_EXCLUDED_COMPONENTS.includes(name))
        ? explicitDeps
        : await readDeclaredDependencyNames(reqOrSetupFile);
    for (const t of tree) {
      const name = t.name.replace(/_/g, "-").toLowerCase();
      // Bug #1232 - the root package might lack a version resulting in duplicate tree
      // So we make use of the existing parent component to try and patch the version
      if (
        parentComponent &&
        parentComponent.name === t.name &&
        parentComponent.version &&
        parentComponent?.version !== "latest" &&
        t.version === "latest"
      ) {
        t.version = parentComponent.version;
      }
      const version = t.version;
      const scope =
        PYTHON_EXCLUDED_COMPONENTS.includes(name) && !declaredDeps.has(name)
          ? "excluded"
          : undefined;
      if (!scope && !t.version.length) {
        // Don't leave out any local dependencies
        if (t.dependencies.length) {
          flattenDeps(dependenciesMap, pkgList, reqOrSetupFile, t);
        }
        continue;
      }
      const purlString = build({
        type: "pypi",
        namespace: "" || null,
        name: name,
        version: version || null,
      });
      const apkg = {
        name,
        version,
        purl: purlString,
        type: "library",
        "bom-ref": decodeURIComponent(purlString),
        scope,
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "instrumentation",
                confidence: 1,
                value: venvEvidenceValue(env.VIRTUAL_ENV || env.CONDA_PREFIX),
              },
            ],
          },
        },
        properties: [
          {
            name: "internal:SrcFile",
            value: reqOrSetupFile,
          },
        ],
      };
      if (scope !== "excluded") {
        pkgList.push(apkg);
        if (explicitDeps.size === 0 || explicitDeps.has(name)) {
          rootList.push({
            name,
            version,
            purl: purlString,
            "bom-ref": decodeURIComponent(purlString),
          });
        }
        flattenDeps(dependenciesMap, pkgList, reqOrSetupFile, t);
      } else {
        formulationList.push(apkg);
      }
    } // end for
    for (const k of Object.keys(dependenciesMap)) {
      dependenciesList.push({
        ref: k,
        dependsOn: [...new Set(dependenciesMap[k])].sort(),
      });
    }
  }
  return {
    pkgList,
    formulationList,
    rootList,
    dependenciesList,
    frozen,
  };
}

/**
 * A PEP 508 distribution name, a PEP 440 version (with an optional epoch,
 * local label or wildcard) and a PEP 440 version specifier set such as
 * `>=1.0,<2` or `(~=2.1)`.
 */
const PEP508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const PEP440_VERSION = /^[0-9A-Za-z._+!*-]+$/;
const PEP440_SPECIFIER_SET =
  /^\(?\s*(?:===?|!=|~=|<=?|>=?)\s*[0-9A-Za-z._+!*-]+(?:\s*,\s*(?:===?|!=|~=|<=?|>=?)\s*[0-9A-Za-z._+!*-]+)*\s*\)?$/;

/**
 * Requirement to hand to `pip install` for a component, or undefined when the
 * component must not be installed.
 *
 * Name and version come from scanned content (METADATA files, wheels, lock
 * files), so pip must only ever see them as a named requirement: `-r` would be
 * an option, `./dir` a local project, `name @ url` a direct reference and an
 * existing file of the same name in the scanned directory an archive to build.
 *
 * @param {Object} apkg Component with name, version and properties
 * @param {string} basePath Directory pip is run from
 * @returns {string|undefined} Requirement such as `requests==2.32.0`
 */
export function pipRequirementForComponent(apkg, basePath) {
  if (typeof apkg?.name !== "string" || !PEP508_NAME.test(apkg.name)) {
    return undefined;
  }
  let pkgSpecifier;
  if (apkg.version && apkg.version !== "latest") {
    if (
      typeof apkg.version !== "string" ||
      !PEP440_VERSION.test(apkg.version)
    ) {
      return undefined;
    }
    pkgSpecifier = `${apkg.name}==${apkg.version}`;
  } else {
    const versionSpecifiers = apkg.properties?.find(
      (aprop) => aprop.name === "cdx:pypi:versionSpecifiers",
    )?.value;
    if (
      typeof versionSpecifiers !== "string" ||
      !PEP440_SPECIFIER_SET.test(versionSpecifiers)
    ) {
      return undefined;
    }
    pkgSpecifier = `${apkg.name}${versionSpecifiers}`;
  }
  // pip installs an archive of the same name in its working directory instead
  // of the named release, for example `payload==1.0+x.tar.gz`.
  if (safeExistsSync(resolve(basePath, pkgSpecifier))) {
    return undefined;
  }
  return pkgSpecifier;
}

// pip and uv options whose value is a local path.
const PIP_PATH_OPTIONS = new Set([
  "-c",
  "--constraint",
  "--cache-dir",
  "-f",
  "--find-links",
  "--log",
  "--prefix",
  "-r",
  "--requirement",
  "--root",
  "--src",
  "-t",
  "--target",
]);

/**
 * Resolve the relative paths in extra pip arguments, such as those of
 * `PIP_INSTALL_ARGS`, against a directory, so they keep their meaning when
 * pip runs from another working directory. Only the values of options that
 * take a local path are changed, in both the `--option value` and
 * `--option=value` forms; URLs and absolute paths are kept.
 *
 * @param {string[]} args Extra pip arguments
 * @param {string} baseDir Directory the paths are relative to
 * @returns {string[]} The arguments with relative paths made absolute
 */
export function resolvePipArgPaths(args, baseDir) {
  const resolvePath = (value) =>
    !value || value.includes("://") || isAbsolute(value)
      ? value
      : resolve(baseDir, value);
  const resolved = [];
  let pathNext = false;
  for (const arg of args) {
    if (pathNext) {
      resolved.push(resolvePath(arg));
      pathNext = false;
      continue;
    }
    const equalsIndex = arg.indexOf("=");
    if (arg.startsWith("--") && equalsIndex > 2) {
      const option = arg.slice(0, equalsIndex);
      if (PIP_PATH_OPTIONS.has(option)) {
        resolved.push(`${option}=${resolvePath(arg.slice(equalsIndex + 1))}`);
        continue;
      }
    }
    pathNext = PIP_PATH_OPTIONS.has(arg);
    resolved.push(arg);
  }
  return resolved;
}

export function getPipTreeForPackages(
  basePath,
  pkgList,
  tempVenvDir,
  parentComponent,
  getTreeWithPluginFn,
) {
  const failedPkgList = [];
  const rootList = [];
  const dependenciesList = [];
  let result;
  const env = {
    ...process.env,
  };
  // `python -m` imports from its working directory first, and these steps run
  // from the scanned project or the directory cdxgen started in, so a module
  // there named like pip or a standard library module would run instead. In
  // secure mode PYTHONSAFEPATH keeps Python 3.11 and later from adding that
  // directory. Outside secure mode the install runs project code anyway, and
  // some legacy setup.py builds import modules that sit beside them.
  if (inSecureMode()) {
    env.PYTHONSAFEPATH = "1";
  }
  if (!env.CFLAGS) {
    env.CFLAGS = "-fcommon";
  } else if (!env.CFLAGS.includes("-fcommon")) {
    env.CFLAGS = `${env.CFLAGS} -fcommon`;
  }
  if (
    !readEnvironmentVariable("VIRTUAL_ENV") &&
    !readEnvironmentVariable("CONDA_PREFIX")
  ) {
    // Create a virtual environment
    const venvCreationArgs = ["-m", "venv", tempVenvDir];
    if (inSecureMode()) {
      venvCreationArgs.unshift("-S");
    }
    result = safeSpawnSync(PYTHON_CMD, venvCreationArgs, {
      shell: isWin,
      env,
    });
    if (result.status !== 0 || result.error) {
      console.log("Virtual env creation has failed. Unable to continue.");
      return {};
    }
    env.VIRTUAL_ENV = tempVenvDir;
    env.PATH = `${join(
      tempVenvDir,
      platform() === "win32" ? "Scripts" : "bin",
    )}${_delimiter}${readEnvironmentVariable("PATH") || ""}`;
    // When cdxgen is invoked with the container image, we seem to be including unnecessary packages from the image.
    // This workaround, unsets PYTHONPATH to suppress the pre-installed packages
    if (
      env?.PYTHONPATH === "/opt/pypi" &&
      env?.CDXGEN_IN_CONTAINER === "true"
    ) {
      env.PYTHONPATH = undefined;
    }
  }
  const venvMeta = getVenvMetadata(env);
  const python_cmd_for_tree = get_python_command_from_env(env);
  let installCmd = python_cmd_for_tree;
  let pipInstallArgs = [];
  if (venvMeta.type === "uv") {
    installCmd = "uv";
    pipInstallArgs = uvPipInstallArgs();
  } else {
    pipInstallArgs = ["-m", "pip", "install", "--disable-pip-version-check"];
    if (inSecureMode()) {
      pipInstallArgs.push("--only-binary=:all:");
      pipInstallArgs.unshift("-S");
    }
  }
  // Support for passing additional arguments to pip
  // Eg: --python-version 3.10 --ignore-requires-python --no-warn-conflicts
  // pip runs from a temporary directory below, so relative paths are
  // resolved against the scanned directory first.
  if (process?.env?.PIP_INSTALL_ARGS) {
    const addArgs = readEnvironmentVariable("PIP_INSTALL_ARGS")
      .split(" ")
      .filter(Boolean);
    pipInstallArgs = pipInstallArgs.concat(
      resolvePipArgPaths(addArgs, basePath),
    );
  } else {
    if (venvMeta.type !== "uv") {
      pipInstallArgs = pipInstallArgs.concat([
        "--ignore-requires-python",
        "--no-compile",
        "--no-warn-script-location",
        "--no-warn-conflicts",
      ]);
    } else {
      pipInstallArgs.push("--no-compile");
    }
  }
  if (DEBUG_MODE) {
    console.log(
      "Installing",
      pkgList.length,
      "packages using the command",
      installCmd,
      pipInstallArgs.join(" "),
    );
  }
  // `python -m pip` imports from its working directory first, and uv reads
  // its configuration there, so the install steps run from an empty
  // temporary directory rather than the scanned tree. PYTHONSAFEPATH keeps
  // Python 3.11 and later from adding that directory at all. The steps run
  // without a shell, also on Windows, because their arguments carry paths
  // under the scanned directory and python and uv are executables that start
  // without one.
  const installDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-pip-"));
  const installEnv = { ...env, PYTHONSAFEPATH: "1" };
  try {
    for (const apkg of pkgList) {
      const pkgSpecifier = pipRequirementForComponent(apkg, basePath);
      if (!pkgSpecifier) {
        failedPkgList.push(apkg);
        continue;
      }
      if (DEBUG_MODE) {
        console.log("Installing", pkgSpecifier);
      }
      // `--` ends the options, so the requirement is read as a requirement
      const result = safeSpawnSync(
        installCmd,
        [...pipInstallArgs, "--", pkgSpecifier],
        {
          cwd: installDir,
          env: installEnv,
        },
      );
      if (result.status !== 0 || result.error) {
        failedPkgList.push(apkg);
        if (DEBUG_MODE) {
          console.log(apkg.name, "failed to install.");
        }
      }
    }
    // Did any package get installed successfully?
    const venvRoot = env.VIRTUAL_ENV || env.CONDA_PREFIX;
    if (failedPkgList.length < pkgList.length && venvRoot) {
      const binDir = platform() === "win32" ? "Scripts" : "bin";
      const pipExe = join(
        venvRoot,
        binDir,
        platform() === "win32" ? "pip.exe" : "pip",
      );
      if (!safeExistsSync(pipExe)) {
        if (venvMeta.type === "uv") {
          safeSpawnSync("uv", uvPipInstallArgs(["pip"]), {
            cwd: installDir,
            env: installEnv,
          });
        } else {
          safeSpawnSync(python_cmd_for_tree, ["-m", "ensurepip", "--upgrade"], {
            cwd: installDir,
            env: installEnv,
          });
        }
      }
    }
  } finally {
    safeRmSync(installDir, { recursive: true, force: true });
  }
  if (failedPkgList.length < pkgList.length) {
    const dependenciesMap = {};
    const tree = getTreeWithPluginFn(env, python_cmd_for_tree, basePath);
    for (const t of tree) {
      const name = t.name.replace(/_/g, "-").toLowerCase();
      // We can ignore excluded components such as build tools
      if (PYTHON_EXCLUDED_COMPONENTS.includes(name)) {
        continue;
      }
      if (parentComponent && parentComponent.name === t.name) {
        t.version = parentComponent.version;
      } else if (t.version && t.version === "latest") {
        continue;
      }
      const version = t.version;
      const purlString = build({
        type: "pypi",
        namespace: "" || null,
        name: name,
        version: version || null,
      });
      const apkg = {
        name,
        version,
        purl: purlString,
        type: "library",
        "bom-ref": decodeURIComponent(purlString),
        evidence: {
          identity: {
            field: "purl",
            confidence: 0.5,
            methods: [
              {
                technique: "instrumentation",
                confidence: 0.5,
                value: venvEvidenceValue(env.VIRTUAL_ENV),
              },
            ],
          },
        },
      };
      // These packages have lower confidence
      pkgList.push(apkg);
      rootList.push({
        name,
        version,
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
      });
      flattenDeps(dependenciesMap, pkgList, undefined, t);
    } // end for
    for (const k of Object.keys(dependenciesMap)) {
      dependenciesList.push({
        ref: k,
        dependsOn: [...new Set(dependenciesMap[k])].sort(),
      });
    }
  } // end if
  return {
    failedPkgList,
    rootList,
    dependenciesList,
  };
}
