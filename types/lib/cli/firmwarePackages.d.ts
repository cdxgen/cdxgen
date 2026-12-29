/**
 * Adds the packages of the root filesystems in a firmware image to the
 * component of their filesystem.
 */
/**
 * Take the directory of an extracted tree out of every text of a value, so
 * that `/tmp/x/filesystems/0.1/etc/passwd` becomes `/etc/passwd`.
 *
 * @param {*} value Value to copy
 * @param {string[]} directories Paths under which the tree is known
 * @param {number} [depth] Nesting reached so far
 * @returns {*} Copy without the directories
 */
export declare function withoutTreePaths(value: any, directories: string[], depth?: number): any;
/**
 * Nest components in a filesystem. Two filesystems of an image can hold the
 * same package, so its bom-ref begins with that of the filesystem.
 *
 * @param {Object} filesystem Component of the filesystem, changed in place
 * @param {{components?: Object[], dependencies?: Object[]}} found Components
 *   and their dependencies
 * @param {string[]} directories Paths under which the filesystem was extracted
 * @returns {Object[]} The dependencies between the nested components
 */
export declare function nestInFilesystem(filesystem: Object, found: {
    components?: Object[];
    dependencies?: Object[];
}, directories: string[]): Object[];
/**
 * Describe the extracted filesystems of an image and add the packages of those
 * that are root filesystems.
 *
 * @param {Object} report romi report of the extraction
 * @param {{byPath: Map<string, Object>, extractedDir: string,
 *   options: Object}} context Components by node, the directory that romi
 *   wrote to and the CLI options
 * @param {{describe?: Function, packages?: Function}} [readers] Functions that
 *   read a filesystem
 * @returns {Promise<{dependencies: Object[], tools: Object[]}>} Dependencies
 *   of the packages and the tools that found them
 */
export declare function addFilesystemPackages(report: Object, { byPath, extractedDir, options }: {
    byPath: Map<string, Object>;
    extractedDir: string;
    options: Object;
}, { describe, packages }?: {
    describe?: Function;
    packages?: Function;
}): Promise<{
    dependencies: Object[];
    tools: Object[];
}>;
//# sourceMappingURL=firmwarePackages.d.ts.map