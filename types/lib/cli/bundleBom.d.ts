/** The feature flag that makes a JavaScript scan describe its bundles. */
export declare const BUNDLER_METADATA_FLAG = "bundler-metadata";
/**
 * Describe the bundles of a JavaScript project from the metadata their
 * bundler wrote. The BOM lists the packages whose code a bundle holds, the
 * external packages it loads with all they depend on, and, marked apart, the
 * other packages of the lockfile it is deployed with.
 *
 * @param {string} path Directory being scanned
 * @param {Object} options CLI options
 * @returns {Promise<Object|undefined>} BOM namespace data, `{ exportFailure }` when the metadata cannot be used, or undefined when there is none
 */
export declare function createBundleBom(path: string, options: Object): Promise<Object | undefined>;
//# sourceMappingURL=bundleBom.d.ts.map