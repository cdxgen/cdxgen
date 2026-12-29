import "../core/directoryOrder.js";
/** Where opkg keeps its database, relative to the root. */
export declare const OPKG_DB_PATHS: string[];
/**
 * Parse a status or control file. A line that is neither a field nor the
 * continuation of one is skipped, and a field that a paragraph repeats keeps
 * its first value.
 *
 * @param {string} text Text of the file
 * @param {number} [maxParagraphs] Paragraphs read before the rest is left out
 * @returns {Object<string, string>[]} Fields of each paragraph, with names in
 *   lower case
 */
export declare function parseOpkgParagraphs(text: string, maxParagraphs?: number): Record<string, string>[];
/**
 * Parse the list of installed files. OpenWrt writes one path on each line, and
 * Yocto adds the mode and the target of a link after tabs.
 *
 * @param {string} text Text of a `.list` file
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths
 */
export declare function parseOpkgFileList(text: string, maxFiles?: number): string[];
/**
 * Read the packages that opkg installed in a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {Object} [options] Read options
 * @param {{id?: string, version?: string}} [options.distro] Distribution, when
 *   the caller knows it better than the release files of the filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and maintainer of every package.
 */
export declare function readOpkgInstalledDb(rootDir: string, { distro }?: {
    distro?: {
        id?: string;
        version?: string;
    };
}): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
//# sourceMappingURL=opkgInstalledDb.d.ts.map