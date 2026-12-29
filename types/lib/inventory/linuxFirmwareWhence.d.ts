import "../core/directoryOrder.js";
/**
 * Parse the text of a WHENCE file.
 *
 * @param {string} text Text of the file
 * @returns {{driver: string, description?: string, licenses: string[],
 *   files: Map<string, string|undefined>}[]} The driver entries that name
 *   files, each with the version of every file that has one
 */
export declare function parseWhence(text: string): {
    driver: string;
    description?: string;
    licenses: string[];
    files: Map<string, string | undefined>;
}[];
/**
 * Read every WHENCE file of a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {string[]} firmwareDirs Firmware directories below the root
 * @returns {{entries: Object[], unread: string[]}} The driver entries, each
 *   with the `source` it was read from, and the files that could not be read
 */
export declare function readWhenceFiles(rootDir: string, firmwareDirs: string[]): {
    entries: Object[];
    unread: string[];
};
//# sourceMappingURL=linuxFirmwareWhence.d.ts.map