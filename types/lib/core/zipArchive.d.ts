/**
 * Open a zip archive, which can have a program in front of it.
 *
 * @param {string} path Absolute path of the archive
 * @param {string} rootDir Directory that the file must be in
 * @param {number} maxTotalBytes Largest size of all the files read from it
 * @returns {{names: string[], read: (name: string, maxBytes: number) =>
 *   (string|undefined), close: () => void}|undefined} The names of its files, a
 *   reader that gives undefined for a file that is damaged or too large, and
 *   the function to call at the end. undefined when this is no such archive
 */
export declare function openZipArchive(path: string, rootDir: string, maxTotalBytes: number): {
    names: string[];
    read: (name: string, maxBytes: number) => (string | undefined);
    close: () => void;
} | undefined;
//# sourceMappingURL=zipArchive.d.ts.map