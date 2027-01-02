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
 * Find the manifests and lockfiles of projects. In the scan of an image or an
 * operating system those of installed packages are left out, since they name
 * what a package was developed or built with, and nothing that is installed.
 *
 * @param {string} path Scanned directory
 * @param {string} pattern Glob pattern
 * @param {Object} options CLI options
 * @returns {string[]} Files, as getAllFiles() returns them
 */
export declare function findProjectFiles(path: string, pattern: string, options: Object): string[];
//# sourceMappingURL=installedPackagePath.d.ts.map