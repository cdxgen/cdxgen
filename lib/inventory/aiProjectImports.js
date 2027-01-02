// Finds the file of the scanned project that an import names, so that a model
// kept in `config.py` or `models.ts` is found where it is used. Only files the
// scan has already listed are looked up: nothing outside the scan root can be
// reached, and no directory is read.

import { posix } from "node:path";

import {
  createBudget,
  createModelReferenceResolver,
} from "./aiModelReferences.js";

// Most files that lie between a use and the value it is followed to.
const MAX_IMPORT_LEVELS = 2;
// Most files that are kept in memory to answer questions of others.
const MAX_IMPORTED_FILES = 200;
// Most directories between a file and the scan root.
const MAX_PARENT_DIRECTORIES = 40;
// Most imported names of one file that are looked up, and the longest module
// name that is.
const MAX_LOOKUPS = 1000;
const MAX_MODULE_CHARS = 1000;

const PYTHON_SUFFIXES = [".py", "/__init__.py"];
const JS_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
];
const JS_SUFFIXES = [
  "",
  ...JS_EXTENSIONS,
  ...JS_EXTENSIONS.map((extension) => `/index${extension}`),
];

const toPosix = (filePath) => String(filePath).replaceAll("\\", "/");

/**
 * Create the lookup of project files for one scan.
 *
 * @param {string[]} filePaths Source files of the scan
 * @param {(filePath: string) => { bindings: Map<string, Object>, filePath: string, structure: Object }|undefined} loadSource
 *   Reads and indexes one of these files
 * @returns {{ importerOf: (filePath: string, language: string) => (binding: Object) => Object|undefined }}
 *   `importerOf` returns the function that finds the file a binding of
 *   `filePath` comes from, with the resolver of that file and the name it
 *   exports; `name` is undefined when the binding is the module itself
 */
export const createProjectImports = (filePaths, loadSource) => {
  const files = new Map(filePaths.map((path) => [toPosix(path), path]));
  // The last name of every module, which says whether it is worth looking for.
  const moduleNames = new Set(
    [...files.keys()].flatMap((path) => {
      const { dir, name } = posix.parse(path);
      return name === "__init__" || name === "index"
        ? [name, posix.basename(dir)]
        : [name];
    }),
  );
  const resolvers = new Map();
  const budget = createBudget();
  let level = 0;

  const firstFile = (base, suffixes) =>
    suffixes
      .map((suffix) => `${base}${suffix}`)
      .find((path) => files.has(path));

  // Look below a directory and then below each of its parents.
  const nearestFile = (directory, relatives, suffixes) => {
    if (!moduleNames.has(posix.basename(relatives[0]))) {
      return undefined;
    }
    let current = directory;
    for (let depth = 0; depth < MAX_PARENT_DIRECTORIES; depth += 1) {
      for (const relative of relatives) {
        const found = firstFile(posix.join(current, relative), suffixes);
        if (found) {
          return found;
        }
      }
      const parent = posix.dirname(current);
      if (parent === current) {
        return undefined;
      }
      current = parent;
    }
    return undefined;
  };

  const findPython = (directory, { imported, module }) => {
    const dots = module.match(/^\.*/u)[0].length;
    const path = module.slice(dots).replaceAll(".", "/");
    const find = (relative) =>
      dots
        ? firstFile(
            posix.join(directory, "../".repeat(dots - 1), relative),
            PYTHON_SUFFIXES,
          )
        : nearestFile(directory, [relative], PYTHON_SUFFIXES);
    // `from package import config` can bind a module of the package.
    const submodule = imported && find(posix.join(path, imported));
    if (submodule) {
      return { path: submodule };
    }
    const found = path ? find(path) : undefined;
    return found || (dots && !path)
      ? { name: imported, path: found ?? find(".") }
      : undefined;
  };

  const findJavaScript = (directory, { imported, module }) => {
    // `./models.js` is written for a file that is called models.ts.
    const path = module.replace(/\.[cm]?jsx?$/u, "");
    let found;
    if (module.startsWith(".")) {
      found =
        firstFile(posix.join(directory, path), JS_SUFFIXES) ??
        firstFile(posix.join(directory, module), [""]);
    } else if (/^[@~]\//u.test(module)) {
      const relative = path.slice(2);
      found = nearestFile(
        directory,
        [relative, `src/${relative}`],
        JS_SUFFIXES,
      );
    }
    return found
      ? { name: imported === "*" ? undefined : imported, path: found }
      : undefined;
  };

  const resolverOf = (path) => {
    if (!resolvers.has(path)) {
      const source =
        resolvers.size < MAX_IMPORTED_FILES
          ? loadSource(files.get(path))
          : undefined;
      resolvers.set(
        path,
        source && {
          ...createModelReferenceResolver(
            source.structure,
            source.bindings,
            importerOf(files.get(path), source.structure.language),
          ),
          source,
        },
      );
    }
    return resolvers.get(path);
  };

  const importerOf = (filePath, language) => {
    const own = toPosix(filePath);
    const directory = posix.dirname(own);
    const found = new Map();
    const locate = (binding) => {
      if (binding.module.length > MAX_MODULE_CHARS) {
        return undefined;
      }
      const key = `${binding.module}\0${binding.imported ?? ""}`;
      if (!found.has(key) && found.size < MAX_LOOKUPS) {
        // `import a.b` binds `a`, which is no module this can read.
        const whole = !binding.imported && binding.module.includes(".");
        const target =
          language === "python"
            ? !(whole && binding.local === binding.module.split(".")[0]) &&
              findPython(directory, binding)
            : findJavaScript(directory, binding);
        found.set(
          key,
          target?.path && target.path !== own ? target : undefined,
        );
      }
      return found.get(key);
    };
    const importedFile = (binding) => {
      const target = locate(binding);
      const resolver =
        target && level < MAX_IMPORT_LEVELS
          ? resolverOf(target.path)
          : undefined;
      if (!resolver) {
        return undefined;
      }
      return {
        name: target.name,
        resolver,
        // Counts the files that are being followed at this moment.
        exported: () => {
          level += 1;
          try {
            return target.name
              ? resolver.exported(target.name)
              : [{ kind: "module" }];
          } finally {
            level -= 1;
          }
        },
      };
    };
    importedFile.budget = budget;
    importedFile.isProjectModule = (binding) => Boolean(locate(binding));
    return importedFile;
  };

  return { importerOf };
};
