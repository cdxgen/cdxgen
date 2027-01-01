import "../core/directoryOrder.js";
/**
 * Parse a `desc` file. Of a section that is repeated, the first counts.
 *
 * @param {string} text Text of the file
 * @returns {Object<string, string[]>} Values of each section, by its name
 *   without the percent signs
 */
export declare function parsePacmanDesc(text: string): Record<string, string[]>;
/**
 * The files in a `files` file. pacman writes them relative to the root, and a
 * directory ends with a slash.
 *
 * @param {string} text Text of the file
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths, without the directories
 */
export declare function parsePacmanFiles(text: string, maxFiles?: number): string[];
/**
 * Read the packages that pacman installed in a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and packager of every package.
 */
export declare function readPacmanInstalledDb(rootDir: string): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
//# sourceMappingURL=pacmanInstalledDb.d.ts.map