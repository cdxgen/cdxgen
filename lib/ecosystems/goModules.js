import "../core/directoryOrder.js";

import { readdirSync, realpathSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

import { compareCodeUnits } from "../core/compare.js";
import { GO_CMD } from "../core/env.js";
import { getAllFiles, safeExistsSync, safeSpawnSync } from "../core/fs.js";
import { findGoRoot } from "../inventory/goToolchain.js";

// Directories whose go.mod files describe no module of the project. The go
// command skips `testdata`, `vendor` and names starting with `_` when it
// expands `./...`; `test-fixtures` and `build` hold fixtures and generated
// trees by convention.
const NON_PROJECT_DIR_NAMES = new Set([
  "build",
  "test-fixtures",
  "testdata",
  "vendor",
]);

const GO_MOD_MODES = ["vendor", "readonly", "mod"];

/**
 * The value of an option as text. An option that was given twice arrives as an
 * array, which `String()` joins with commas.
 *
 * @param {unknown} value Value of the option
 * @returns {string} The text, empty when the option was not given
 */
function optionText(value) {
  return value === undefined || value === null ? "" : String(value).trim();
}

/**
 * The settings the project is built with, from `--golem-overlay`,
 * `--golem-mod`, `--golem-tags` and `--golem-goexperiment`, for the go commands
 * that read its packages.
 *
 * go puts GOEXPERIMENT in the environment and has no flag for it. The overlay
 * is resolved against the working directory of cdxgen, because the go commands
 * run in the directory of the module.
 *
 * @param {Object} [options] CLI options
 * @returns {{flags: string[], overlayFlags: string[], env: Object, patterns: string[]}|undefined}
 *   The flags of `go list`, those of them `go mod graph` accepts, the variables
 *   to add to the environment, and the packages `--golem-patterns` names; or
 *   undefined when none of the four settings was given
 * @throws {Error} When `--golem-mod` is not a module mode of the go command
 */
export function goBuildSettings(options = {}) {
  const overlay = optionText(options.golemOverlay);
  const mod = optionText(options.golemMod);
  const tags = optionText(options.golemTags);
  const goexperiment = optionText(options.golemGoexperiment);
  if (!overlay && !mod && !tags && !goexperiment) {
    return undefined;
  }
  if (mod && !GO_MOD_MODES.includes(mod)) {
    throw new Error(`--golem-mod must be one of ${GO_MOD_MODES.join(", ")}.`);
  }
  const overlayFlags = overlay ? [`-overlay=${resolve(overlay)}`] : [];
  return {
    flags: [
      ...(mod ? [`-mod=${mod}`] : []),
      ...overlayFlags,
      ...(tags ? [`-tags=${tags}`] : []),
    ],
    overlayFlags,
    env: goexperiment ? { GOEXPERIMENT: goexperiment } : {},
    // go/packages, which golem loads with, reads `pattern=x` as `x`.
    patterns: optionText(options.golemPatterns)
      .split(",")
      .map((pattern) => pattern.trim())
      .map((pattern) =>
        pattern.startsWith("pattern=")
          ? pattern.slice("pattern=".length)
          : pattern,
      )
      .filter(Boolean),
  };
}

// The flags of GOFLAGS that decide which packages and modules a build has, as
// the `--golem-*` build settings do. `-mod` is not one of them: it selects no
// packages, and `-mod=vendor` is what go does anyway with a vendor directory.
const GO_BUILD_SETTING_FLAGS = new Set(["modfile", "overlay", "tags"]);

/**
 * Split the value of GOFLAGS into flags the way the go command does
 * (cmd/internal/quoted.Split): white space separates them, and a flag that
 * starts with a quote ends at the next quote of the same kind.
 *
 * @param {string} goflags Value of GOFLAGS
 * @returns {string[]} The flags, empty when a quote has no end, which go
 *   rejects
 */
function splitGoFlags(goflags) {
  const flags = [];
  let rest = goflags.trim();
  while (rest) {
    const quote = rest[0];
    let end;
    if (quote === '"' || quote === "'") {
      end = rest.indexOf(quote, 1);
      if (end < 0) {
        return [];
      }
      flags.push(rest.slice(1, end));
      end += 1;
    } else {
      end = rest.search(/\s/);
      end = end < 0 ? rest.length : end;
      flags.push(rest.slice(0, end));
    }
    rest = rest.slice(end).trim();
  }
  return flags;
}

/**
 * Whether GOFLAGS holds a build setting: `-tags`, `-overlay` or
 * `-modfile` with a value. Of a flag given twice, go uses the last one.
 *
 * @param {string} [goflags] Value of GOFLAGS, as `go env GOFLAGS` prints it
 * @returns {boolean} True when the flags describe the build of the project
 */
export function hasGoFlagsBuildSettings(goflags) {
  const values = new Map();
  for (const flag of splitGoFlags(`${goflags || ""}`)) {
    const separator = flag.indexOf("=");
    if (!flag.startsWith("-") || separator < 0) {
      continue;
    }
    const name = flag.slice(flag.startsWith("--") ? 2 : 1, separator);
    if (GO_BUILD_SETTING_FLAGS.has(name)) {
      values.set(name, flag.slice(separator + 1).trim());
    }
  }
  return [...values.values()].some(Boolean);
}

/**
 * The directories between the scanned directory and a file, outermost first.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string} file Path of a file below it
 * @returns {string[]} Directory names, without the file's own name
 */
function dirNamesBelow(scanDir, file) {
  return relative(scanDir, file).split(/[\\/]/).slice(0, -1);
}

/**
 * Order the go.mod files of a scan and leave out the ones that belong to no
 * module of the project, so every reader of a Go tree works on the same list.
 *
 * Only the directories below the scanned one are looked at: a project checked
 * out under `/home/ci/build/` is a project, not a build output. When every
 * go.mod sits in such a directory, the scan was pointed at them and all are
 * kept. The order is by depth and then by path, so the module that becomes
 * the root component does not depend on how the file system lists entries.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string[]} goModFiles Paths of the go.mod files found below it
 * @param {Object} [options] Options
 * @param {boolean} [options.keepAll] Only order the files. Container root
 *   file systems keep projects in directories such as `/build`. A module of a
 *   Go toolchain is left out when its dependencies are not in its `vendor`
 *   directory: the toolchain ships the source of its code generators without
 *   the modules they need.
 * @returns {string[]} The go.mod files to read, the shallowest first
 */
export function selectGoModFiles(scanDir, goModFiles, options = {}) {
  const candidates = (goModFiles || [])
    .map((file) => ({ file, dirs: dirNamesBelow(scanDir, file) }))
    .sort(
      (a, b) =>
        a.dirs.length - b.dirs.length ||
        compareCodeUnits(a.dirs.join("/"), b.dirs.join("/")),
    );
  const projectFiles = candidates.filter(
    ({ dirs }) =>
      !dirs.some(
        (name) => NON_PROJECT_DIR_NAMES.has(name) || name.startsWith("_"),
      ),
  );
  return (options.keepAll || !projectFiles.length ? candidates : projectFiles)
    .map(({ file }) => file)
    .filter(
      (file) =>
        !options.keepAll ||
        safeExistsSync(join(dirname(file), "vendor", "modules.txt")) ||
        !findGoRoot(file, scanDir),
    );
}

/**
 * The directories of a module that hold Go files `./...` could match. Names
 * starting with `.` or `_`, `testdata`, `vendor` and directories with a go.mod
 * of their own are not part of the module, and links are not followed.
 *
 * @param {string} moduleDir Directory of the module
 * @returns {Generator<{dir: string, inNodeModules: boolean}>} The directories
 */
export function* goSourceDirs(moduleDir) {
  const pending = [{ dir: resolve(moduleDir), inNodeModules: false }];
  while (pending.length) {
    const { dir, inNodeModules } = pending.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (_err) {
      continue;
    }
    if (
      dir !== resolve(moduleDir) &&
      entries.some((entry) => entry.name === "go.mod")
    ) {
      continue;
    }
    let hasGoFile = false;
    for (const entry of entries) {
      const { name } = entry;
      if (name.startsWith(".") || name.startsWith("_")) {
        continue;
      }
      if (entry.isDirectory()) {
        if (name !== "vendor" && name !== "testdata") {
          pending.push({
            dir: join(dir, name),
            inNodeModules: inNodeModules || name === "node_modules",
          });
        }
      } else if (name.endsWith(".go")) {
        hasGoFile = true;
      }
    }
    if (hasGoFile) {
      yield { dir, inNodeModules };
    }
  }
}

/**
 * The directories of a module whose packages are no part of the project: those
 * below `node_modules`, where npm packages ship Go sources and templates, and
 * those whose Go files the exclude patterns all match.
 *
 * @param {string} moduleDir Directory of the module
 * @param {string} scanDir Directory the exclude patterns are relative to
 * @param {string[]} [exclude] Exclude patterns of the scan
 * @returns {Set<string>} Resolved paths of the directories
 */
export function findLeftOutGoDirs(moduleDir, scanDir, exclude) {
  const excluded = new Set();
  if (exclude?.length) {
    const goFileDirs = (options) =>
      getAllFiles(scanDir, "**/*.go", options).map((file) =>
        resolve(dirname(file)),
      );
    const kept = new Set(goFileDirs({ exclude }));
    for (const dir of goFileDirs({})) {
      if (!kept.has(dir)) {
        excluded.add(dir);
      }
    }
  }
  const leftOut = new Set();
  for (const { dir, inNodeModules } of goSourceDirs(moduleDir)) {
    if (inNodeModules || excluded.has(dir)) {
      leftOut.add(dir);
    }
  }
  return leftOut;
}

function realGoDir(dir) {
  try {
    return realpathSync(dir);
  } catch (_err) {
    return resolve(dir);
  }
}

/**
 * The import paths of a module's packages outside the left out directories. Go
 * expands `./...` itself, so build constraints, nested modules and the `ignore`
 * directive of go.mod apply. `-e` lists a package Go cannot load, such as a
 * template with an invalid file name, instead of failing on it.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Set<string>} leftOut Directories from findLeftOutGoDirs
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment of the go command
 * @param {string[]} [options.flags] Build flags from {@link goBuildSettings}
 * @returns {string[]|undefined} Import paths, empty when every package is left
 *   out, or undefined when go lists no package and `./...` has to report why
 */
export function listProjectGoPackages(
  moduleDir,
  leftOut,
  { env, flags = [] } = {},
) {
  const result = safeSpawnSync(
    GO_CMD,
    ["list", "-e", ...flags, "-f", "{{.ImportPath}}|{{.Dir}}", "./..."],
    { cwd: moduleDir, ...(env && { env }) },
  );
  if (result.status !== 0 || result.error) {
    return undefined;
  }
  const leftOutReal = new Set(Array.from(leftOut, realGoDir));
  const packages = [];
  for (const line of `${result.stdout || ""}`.split(/\r?\n/)) {
    const separator = line.indexOf("|");
    const importPath = line.slice(0, separator);
    const dir = line.slice(separator + 1);
    // A row without a directory reports a pattern error, not a package. An
    // import path never starts with `-`, which go would read as a flag.
    if (separator > 0 && dir && !importPath.startsWith("-")) {
      packages.push({ importPath, dir });
    }
  }
  if (!packages.length) {
    return undefined;
  }
  return packages
    .filter(({ dir }) => !leftOutReal.has(realGoDir(dir)))
    .map(({ importPath }) => importPath);
}
