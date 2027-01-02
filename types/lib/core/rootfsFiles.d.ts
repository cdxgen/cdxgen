import "./directoryOrder.js";
/**
 * List the files of an unpacked root file system. Several readers look for
 * files all over an image, and one list for all of them saves a walk for each.
 * Links are listed by their own name and never followed.
 *
 * @param {string} rootDir Directory holding the root file system
 * @returns {string[]} Sorted paths below the root, with forward slashes. Empty
 *   when the directory cannot be read
 */
export declare function listRootfsFiles(rootDir: string): string[];
//# sourceMappingURL=rootfsFiles.d.ts.map