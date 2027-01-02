export declare const MAX_COMPOSER_INSTALLED_BYTES: number;
export type ComposerVendor = {
    /**
     * Its `composer/installed.json`
     */
    file: string;
    /**
     * Vendor directory
     */
    vendorDir: string;
    /**
     * Directory of the project that installed it
     */
    projectDir: string;
    /**
     * Whether the project installs into its own
     * directory, so that its composer.lock is in the vendor directory
     */
    selfInstalled: boolean;
};
/**
 * @typedef {Object} ComposerVendor
 * @property {string} file Its `composer/installed.json`
 * @property {string} vendorDir Vendor directory
 * @property {string} projectDir Directory of the project that installed it
 * @property {boolean} selfInstalled Whether the project installs into its own
 *   directory, so that its composer.lock is in the vendor directory
 */
/**
 * Whether path is below directory.
 *
 * @param {string} directory Directory
 * @param {string} path Path
 * @returns {boolean}
 */
export declare function isBelow(directory: string, path: string): boolean;
/**
 * The vendor directory the composer.json of a directory installs into. As in
 * Composer, a `vendor-dir` of "" or "." is the directory of the composer.json.
 *
 * @param {string} directory Directory of the project
 * @param {string} scanRoot Directory the composer.json must resolve inside
 * @returns {string|undefined} Vendor directory, or undefined without a
 *   readable composer.json
 */
export declare function configuredVendorDir(directory: string, scanRoot: string): string | undefined;
/**
 * Read a `composer/installed.json`. Composer 2 writes
 * `{packages, dev, dev-package-names}`, and Composer 1 a bare array. The
 * entries are not checked.
 *
 * @param {string} installedFile composer/installed.json file
 * @param {string} [scanRoot] Directory the file must resolve inside
 * @returns {{packages: unknown[], devPackageNames: unknown[]}|undefined}
 *   undefined for JSON of another shape
 * @throws {Error} When the file cannot be read, is too large or is not JSON
 */
export declare function readComposerInstalled(installedFile: string, scanRoot?: string): {
    packages: unknown[];
    devPackageNames: unknown[];
} | undefined;
/**
 * The names of the packages that a project which installs into its own
 * directory has there, from its composer.lock and composer/installed.json.
 *
 * @param {string} directory Directory of the project
 * @param {string} scanRoot Directory the files must resolve inside
 * @returns {Set<string>} Package names in lower case
 */
export declare function composerPackageNames(directory: string, scanRoot: string): Set<string>;
/**
 * Create a test for the entries of a composer.lock that are installed. In an
 * image a lock also names what its project was developed with, or what nobody
 * installed at all.
 *
 * @param {string[]} vendorDirs Directories the project can have installed to
 * @param {string} scanRoot Directory the files must resolve inside
 * @returns {(entry: Object, isDev: boolean) => boolean}
 */
export declare function installedComposerTest(vendorDirs: string[], scanRoot: string): (entry: Object, isDev: boolean) => boolean;
/**
 * The vendor directories that hold a `composer/installed.json`, whatever they
 * are named. Without `multiProject`, only those of the scanned directory.
 *
 * A vendor directory inside another one is left out. It holds the private
 * copies an installed package bundles, as rector/rector does, and the lock or
 * installed.json of the project lists that package.
 *
 * @param {string} path Scanned path
 * @param {Object} options CLI options
 * @returns {ComposerVendor[]} Vendor directories
 */
export declare function findComposerVendors(path: string, options: Object): ComposerVendor[];
//# sourceMappingURL=composerVendor.d.ts.map