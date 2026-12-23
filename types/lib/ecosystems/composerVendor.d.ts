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
};
/**
 * @typedef {Object} ComposerVendor
 * @property {string} file Its `composer/installed.json`
 * @property {string} vendorDir Vendor directory
 * @property {string} projectDir Directory of the project that installed it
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