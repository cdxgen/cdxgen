import { Buffer } from "node:buffer";
import fs from "node:fs";
/**
 * Sort a directory listing by the bytes of its names, the order Node.js gives
 * on Linux and macOS.
 *
 * @param {Array<string|Buffer|fs.Dirent>} entries Result of a readdir call
 * @returns {Array<string|Buffer|fs.Dirent>} The same array, sorted
 */
export declare function sortDirectoryEntries(entries: Array<string | Buffer | fs.Dirent>): Array<string | Buffer | fs.Dirent>;
/**
 * Make the readdir functions of a `node:fs` module return sorted listings.
 *
 * @param {Object} fsModule The `node:fs` module, or an object shaped like it
 * @returns {void}
 */
export declare function sortReaddirResults(fsModule: Object): void;
//# sourceMappingURL=directoryOrder.d.ts.map