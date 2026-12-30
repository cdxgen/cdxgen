/**
 * Report that a manifest or a lock file of the project could not be parsed, or
 * that some of its entries are not in the shape the format defines. The scan
 * goes on with the other files, and the run is marked as degraded because the
 * BOM lacks what the file lists.
 *
 * @param {string|undefined} file File that could not be parsed. Nothing is
 *   reported when the caller read the text from somewhere else.
 * @param {string} ecosystem Ecosystem of the file
 * @param {Error|string} [error] Parse error, or what is wrong with the entries
 * @returns {void}
 */
export declare function reportUnparseableFile(file: string | undefined, ecosystem: string, error?: Error | string): void;
/**
 * Keep the entries of a parsed list or map that are objects, and report the
 * file when it holds any other value in their place.
 *
 * @param {unknown} entries Array or plain object of entries. Anything else
 *   other than a missing value is reported and read as empty.
 * @param {string|undefined} file File the entries were read from
 * @param {string} ecosystem Ecosystem of the file
 * @returns {Array<[string, Object]>} Key and value of each entry that is an object
 */
export declare function readableEntries(entries: unknown, file: string | undefined, ecosystem: string): Array<[string, Object]>;
//# sourceMappingURL=unparseableFile.d.ts.map