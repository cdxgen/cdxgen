/**
 * How paths are shown on a terminal: relative to the current directory where
 * that is shorter, as the reader would type them.
 *
 * Layer 0 and pure.
 */
/**
 * A path relative to the current directory when the file is below it, and as
 * given otherwise.
 *
 * @param {string} path Path
 * @param {string} [cwd] Current directory
 * @returns {string} Path to show
 */
export declare function displayPath(path: string, cwd?: string): string;
/**
 * A sentence with the paths below the current directory made relative to it.
 *
 * @param {string} text Sentence
 * @param {string} [cwd] Current directory
 * @returns {string} Sentence to show
 */
export declare function displayPathsIn(text: string, cwd?: string): string;
//# sourceMappingURL=displayPath.d.ts.map