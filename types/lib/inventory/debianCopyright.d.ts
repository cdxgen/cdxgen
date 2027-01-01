/**
 * Parse the copyright file of a Debian package.
 *
 * The result lists every licence the file names, for any part of the source
 * package. It does not say that all of them apply to the package.
 *
 * @param {string} text Content of the file
 * @returns {Object[]} CycloneDX licence choices, empty when none is stated
 */
export declare function parseDebianCopyright(text: string): Object[];
/**
 * Read the licences of an installed Debian package.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} packageName Name of the binary package
 * @returns {Object[]|undefined} CycloneDX licence choices, or undefined when
 *   the package has no copyright file
 */
export declare function readDebianLicenses(rootDir: string, packageName: string): Object[] | undefined;
//# sourceMappingURL=debianCopyright.d.ts.map