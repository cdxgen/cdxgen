/**
 * The files of a scanned project that import one module of it (#4962). The
 * answer is given only when every import can be seen: the module belongs to a
 * private package, no file loads a module by a computed name, and no name
 * other than a relative path can reach it.
 */

import "../core/directoryOrder.js";

import { lstatSync, readdirSync, realpathSync } from "node:fs";
import {
  basename,
  dirname,
  extname,
  join,
  relative,
  resolve,
  sep,
} from "node:path";

import { parse } from "@babel/parser";

import { readRegularTextFile } from "../core/boundedFile.js";
import {
  isExistingPathInsideProject,
  isPathInsideProject,
} from "../core/lockPaths.js";

const MAX_FILES = 3000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;

const SCRIPT_FILE = /\.([cm]?[jt]s|[jt]sx)$/i;
// Single-file components import too, and are not parsed here.
const COMPONENT_FILE = /\.(vue|svelte|astro)$/i;
const SKIPPED_DIRECTORIES = new Set(["node_modules", ".git"]);

// `require(name)`, `import(name)` and a template with a hole in it.
const COMPUTED_LOAD =
  /(?<![.\w$])(?:require|import)\s*\(\s*(?:[^\s'"`)]|`[^`]*\$\{)/;

const SPECIFIER =
  /(?<![.\w$])(?:require\s*\(|import\s*\(|import\b|from\b)\s*(['"`])([^'"`\n]+)\1/g;

/**
 * Read access to the files of a scanned project. A path is looked up only when
 * it is inside the project as written, and read only when it is a regular file
 * that is still inside once its links are resolved.
 *
 * @param {string} rootDir Directory of the scanned project
 * @returns {{contains: Function, has: Function, find: Function, read: Function}}
 */
export function createProjectFiles(rootDir) {
  const roots = [resolve(rootDir)];
  try {
    // A caller may name a file by the real path of a linked root.
    roots.push(realpathSync(roots[0]));
  } catch {
    // The root does not exist, so nothing in it does.
  }
  const contains = (file) =>
    roots.some((root) => isPathInsideProject(file, root));
  // The real path of a file that may be read.
  const find = (file) => {
    if (!roots.some((root) => isExistingPathInsideProject(file, root))) {
      return undefined;
    }
    try {
      const real = realpathSync(file);
      return lstatSync(real).isFile() ? real : undefined;
    } catch {
      return undefined;
    }
  };
  return {
    contains,
    // Whether the project has an entry of this name, readable or not.
    has: (file) =>
      contains(file) &&
      lstatSync(file, { throwIfNoEntry: false }) !== undefined,
    find,
    read: (file, maxBytes) => {
      const real = find(file);
      return real && readRegularTextFile(real, maxBytes, roots[0]);
    },
  };
}

// A directory outside the project is not looked into, and may be a package.
const isPackageAround = (directory, target, files) =>
  target.startsWith(`${directory}${sep}`) &&
  (!files.contains(directory) || files.has(join(directory, "package.json")));

// The source files under a directory, or undefined past the limits.
const projectSources = (rootDir, files) => {
  const sources = [];
  const pending = [rootDir];
  let total = 0;
  while (pending.length) {
    const directory = pending.pop();
    let entries;
    try {
      entries = readdirSync(directory, { withFileTypes: true });
    } catch {
      return undefined;
    }
    for (const entry of entries) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRECTORIES.has(entry.name)) {
          pending.push(path);
        }
        continue;
      }
      const script = SCRIPT_FILE.test(entry.name);
      if (!script && !COMPONENT_FILE.test(entry.name)) {
        continue;
      }
      const text = files.read(path, MAX_FILE_BYTES);
      total += text?.length ?? 0;
      if (
        text === undefined ||
        total > MAX_TOTAL_BYTES ||
        sources.length >= MAX_FILES
      ) {
        return undefined;
      }
      sources.push({ path, script, text });
    }
  }
  return sources;
};

/**
 * Whether a relative specifier written in a file names the target.
 *
 * @param {string} spec Module specifier
 * @param {string} fromFile File the specifier is written in
 * @param {string} target Absolute path of the module
 * @returns {boolean}
 */
export function specifierNames(spec, fromFile, target) {
  if (!spec.startsWith(".")) {
    return false;
  }
  const requested = resolve(dirname(fromFile), spec);
  const bare = target.slice(0, -extname(target).length);
  // `./config.js` in TypeScript names `./config.ts`.
  return (
    requested === target ||
    requested === bare ||
    requested.replace(/\.([cm]?)js$/, ".$1ts") === target ||
    (basename(bare) === "index" && requested === dirname(target))
  );
}

/**
 * Creates the import index of one scan; the files are read once, when the
 * first module is asked about.
 *
 * @param {string} rootDir Directory of the scanned project
 * @returns {{importersOf: Function}}
 */
export function createProjectImports(rootDir) {
  const root = resolve(rootDir);
  const files = createProjectFiles(root);
  let sources;
  let closed;

  // Whether the package around a file can be imported from outside the
  // project, and the names by which the project imports it.
  const packageOf = (target) => {
    for (let at = dirname(target); ; at = dirname(at)) {
      const manifest = join(at, "package.json");
      if (files.has(manifest)) {
        try {
          return JSON.parse(files.read(manifest, MAX_FILE_BYTES));
        } catch {
          return undefined;
        }
      }
      const up = relative(root, at);
      if (!up || up.startsWith("..") || dirname(at) === at) {
        return undefined;
      }
    }
  };

  // Path aliases give a module further names.
  const hasAliases = () =>
    ["tsconfig.json", "jsconfig.json"].some((name) => {
      const file = join(root, name);
      if (!files.has(file)) {
        return false;
      }
      const text = files.read(file, MAX_FILE_BYTES);
      return text === undefined || /"(paths|baseUrl)"\s*:/.test(text);
    });

  return {
    /**
     * @param {string} file Absolute path of a module of the project
     * @param {Object} parserOptions Babel parser options
     * @returns {{file: string, ast: Object}[]|undefined} The importing
     *   files, or undefined when they cannot all be known
     */
    importersOf(file, parserOptions) {
      const target = resolve(file);
      if (sources === undefined) {
        sources = projectSources(root, files) ?? null;
        closed =
          sources !== null &&
          !hasAliases() &&
          !sources.some(({ text }) => COMPUTED_LOAD.test(text));
      }
      const manifest = packageOf(target);
      if (!closed || manifest?.private !== true) {
        return undefined;
      }
      const stem = basename(target, extname(target));
      const name = stem === "index" ? basename(dirname(target)) : stem;
      const importers = [];
      for (const source of sources) {
        let imports = false;
        for (const [, , spec] of source.text.matchAll(SPECIFIER)) {
          if (specifierNames(spec, source.path, target)) {
            imports = true;
          } else if (
            spec.startsWith(".") &&
            isPackageAround(resolve(dirname(source.path), spec), target, files)
          ) {
            // That package's manifest says which of its files is meant.
            return undefined;
          } else if (
            !spec.startsWith(".") &&
            (spec.startsWith("#") ||
              spec.split("/").at(-1).split(".")[0] === name ||
              (manifest.name &&
                (spec === manifest.name ||
                  spec.startsWith(`${manifest.name}/`))))
          ) {
            return undefined;
          }
        }
        if (!imports || source.path === target) {
          continue;
        }
        if (!source.script) {
          return undefined;
        }
        try {
          importers.push({
            file: source.path,
            ast: parse(source.text, parserOptions),
          });
        } catch {
          return undefined;
        }
      }
      return importers;
    },
  };
}
