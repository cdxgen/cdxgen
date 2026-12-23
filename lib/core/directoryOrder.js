import { Buffer } from "node:buffer";
import fs, { readdirSync as importedReaddirSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import process from "node:process";

// The bytes an entry is sorted by: its name, after the directory it is in,
// because a recursive listing holds entries of many directories.
function sortKey(entry) {
  if (Buffer.isBuffer(entry) || typeof entry === "string") {
    return Buffer.from(entry);
  }
  return Buffer.concat([
    Buffer.from(`${entry.parentPath ?? ""}/`),
    Buffer.from(entry.name),
  ]);
}

/**
 * Sort a directory listing by the bytes of its names, the order Node.js gives
 * on Linux and macOS.
 *
 * @param {Array<string|Buffer|fs.Dirent>} entries Result of a readdir call
 * @returns {Array<string|Buffer|fs.Dirent>} The same array, sorted
 */
export function sortDirectoryEntries(entries) {
  if (!Array.isArray(entries) || entries.length < 2) {
    return entries;
  }
  const keyed = entries.map((entry) => ({
    entry,
    key: sortKey(entry),
  }));
  keyed.sort((a, b) => Buffer.compare(a.key, b.key));
  for (let i = 0; i < keyed.length; i++) {
    entries[i] = keyed[i].entry;
  }
  return entries;
}

/**
 * Make the readdir functions of a `node:fs` module return sorted listings.
 *
 * @param {Object} fsModule The `node:fs` module, or an object shaped like it
 * @returns {void}
 */
export function sortReaddirResults(fsModule) {
  const { readdir, readdirSync } = fsModule;
  const readdirPromise = fsModule.promises.readdir;
  fsModule.readdirSync = function (...args) {
    return sortDirectoryEntries(readdirSync.apply(this, args));
  };
  fsModule.promises.readdir = async function (...args) {
    return sortDirectoryEntries(await readdirPromise.apply(this, args));
  };
  fsModule.readdir = function (...args) {
    const callback = args.at(-1);
    if (typeof callback === "function") {
      args[args.length - 1] = (err, entries) =>
        callback(err, sortDirectoryEntries(entries));
    }
    return readdir.apply(this, args);
  };
}

/**
 * Give the changed functions to ES modules that import them by name.
 *
 * `syncBuiltinESMExports()` does this in Bun 1.5.0. In Bun 1.4.2 it leaves the
 * named imports as they were, those of the packages cdxgen uses included. There
 * Bun's own call for replacing a module is used, which updates the imports of
 * modules that are already loaded. Only the listing functions differ: every
 * other export stays the one the runtime gave.
 *
 * @returns {boolean} False when named imports still return unsorted listings
 */
function updateNamedImports() {
  syncBuiltinESMExports();
  if (importedReaddirSync === fs.readdirSync) {
    return true;
  }
  try {
    const { mock } = globalThis.Bun.jest(import.meta.path);
    for (const prefix of ["node:", ""]) {
      mock.module(`${prefix}fs`, () => ({ ...fs, default: fs }));
      mock.module(`${prefix}fs/promises`, () => ({
        ...fs.promises,
        default: fs.promises,
      }));
    }
  } catch {
    return false;
  }
  return importedReaddirSync === fs.readdirSync;
}

// Node.js sorts a directory listing on Linux and macOS. Bun returns the order
// of the file system, which differs between machines, and with it the order of
// components and any "first match wins" choice would differ too. The commands
// import this module before anything else, so that ES modules which keep a
// reference to a readdir function get the sorted one. Windows returns the same order to both.
if (globalThis.Bun?.version !== undefined && process.platform !== "win32") {
  sortReaddirResults(fs);
  if (!updateNamedImports()) {
    console.warn(
      `Bun ${globalThis.Bun.version} returns directory listings in the order of the file system, so the order of the components may differ between machines. Use Bun 1.5.0 or later.`,
    );
  }
}
