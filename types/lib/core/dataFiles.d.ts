/**
 * Reading of the JSON files that ship in `data/`.
 *
 * A shipped file that cannot be read is a broken installation. Carrying on with
 * an empty table would produce a different BOM from the same input, so every
 * failure here is an error that names the file.
 */
/** Error raised for a shipped data file that is missing or unusable. */
export declare class DataFileError extends Error {
    filePath: string;
    /**
     * @param {string} filePath Path of the file or directory
     * @param {string} reason What is wrong with it
     * @param {Error} [cause] Underlying error
     */
    constructor(filePath: string, reason: string, cause?: Error);
}
/**
 * Read and parse one JSON file of `data/`, which may be gzip-compressed. The content must be an object with
 * at least one entry, and each of the `tables` in it must be one too.
 *
 * @param {string} fileName Name of the file inside `data/`
 * @param {string[]} [tables] Keys that have to hold a table
 * @param {string} [rootDir] Directory that holds `data/`
 * @returns {Object} The parsed content
 * @throws {DataFileError} When the file is unreadable or malformed
 */
export declare function readDataJson(fileName: string, tables?: string[], rootDir?: string): Object;
//# sourceMappingURL=dataFiles.d.ts.map