/**
 * The files of a scanned project that import one module of it (#4962). The
 * answer is given only when every import can be seen: the module belongs to a
 * private package, no file loads a module by a computed name, and no name
 * other than a relative path can reach it.
 */
import "../core/directoryOrder.js";
/**
 * Read access to the files of a scanned project. A path is looked up only when
 * it is inside the project as written, and read only when it is a regular file
 * that is still inside once its links are resolved.
 *
 * @param {string} rootDir Directory of the scanned project
 * @returns {{contains: Function, has: Function, find: Function, read: Function}}
 */
export declare function createProjectFiles(rootDir: string): {
    contains: Function;
    has: Function;
    find: Function;
    read: Function;
};
/**
 * Whether a relative specifier written in a file names the target.
 *
 * @param {string} spec Module specifier
 * @param {string} fromFile File the specifier is written in
 * @param {string} target Absolute path of the module
 * @returns {boolean}
 */
export declare function specifierNames(spec: string, fromFile: string, target: string): boolean;
/**
 * Creates the import index of one scan; the files are read once, when the
 * first module is asked about.
 *
 * @param {string} rootDir Directory of the scanned project
 * @returns {{importersOf: Function}}
 */
export declare function createProjectImports(rootDir: string): {
    importersOf: Function;
};
//# sourceMappingURL=tlsProjectImports.d.ts.map