import { Buffer } from "node:buffer";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import process from "node:process";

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
    key: Buffer.from(Buffer.isBuffer(entry) ? entry : (entry.name ?? entry)),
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

// Node.js sorts a directory listing on Linux and macOS. Bun returns the order
// of the file system, which differs between machines, and with it the order of
// components and any "first match wins" choice would differ too. The commands
// import this module before anything else, so that ES modules which keep a
// reference to a readdir function get the sorted one. Windows returns the same order to both.
if (globalThis.Bun?.version !== undefined && process.platform !== "win32") {
  sortReaddirResults(fs);
  syncBuiltinESMExports();
}
