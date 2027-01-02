/**
 * Whether a file of an image or a root filesystem belongs to an installed
 * package. CMake's own modules, and the package files that libraries install
 * for it under `lib/cmake`, `share/cmake-3.25` or `lib/<triplet>/cmake`, count
 * as well.
 *
 * @param {string} file Absolute path, or one relative to the working directory
 * @param {string} rootDir Root filesystem. Directories above it do not count
 * @returns {boolean} true for a file of an installed package
 */
export declare function isInsideInstalledPackage(file: string, rootDir: string): boolean;
/**
 * Leave out the build files of installed packages in the scan of an image or an
 * operating system. Such a file names what the package was developed or built
 * with, and nothing that is installed.
 *
 * @param {string[]} files Files found in the scanned directory
 * @param {string} path Scanned directory
 * @param {Object} options CLI options
 * @returns {string[]} The files of projects, which are all files in any other scan
 */
export declare function withoutInstalledPackageFiles(files: string[], path: string, options: Object): string[];
//# sourceMappingURL=installedPackagePath.d.ts.map