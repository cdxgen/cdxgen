/**
 * Order the go.mod files of a scan and leave out the ones that belong to no
 * module of the project, so every reader of a Go tree works on the same list.
 *
 * Only the directories below the scanned one are looked at: a project checked
 * out under `/home/ci/build/` is a project, not a build output. When every
 * go.mod sits in such a directory, the scan was pointed at them and all are
 * kept. The order is by depth and then by path, so the module that becomes
 * the root component does not depend on how the file system lists entries.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string[]} goModFiles Paths of the go.mod files found below it
 * @param {Object} [options] Options
 * @param {boolean} [options.keepAll] Only order the files. Container root
 *   file systems keep projects in directories such as `/build`.
 * @returns {string[]} The go.mod files to read, the shallowest first
 */
export declare function selectGoModFiles(scanDir: string, goModFiles: string[], options?: {
    keepAll?: boolean;
}): string[];
//# sourceMappingURL=goModules.d.ts.map