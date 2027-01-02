/**
 * List the packages that a `vendor.txt` pins and whose code is there. Most
 * copies have no metadata of their own. Distributions that remove the copies can
 * keep the file.
 *
 * @param {string} text Text of `_vendor/vendor.txt` or `vendored.txt`
 * @param {string} vendorFile Path of the file, for the evidence
 * @param {(module: string) => boolean} hasModule Whether a module, such as
 *   `pkg_resources` or `backports/tarfile`, is beside the file
 * @returns {Object[]} Components
 */
export declare function pinnedVendoredPackages(text: string, vendorFile: string, hasModule: (module: string) => boolean): Object[];
/**
 * List the package of a wheel and, when asked to, those it has a copy of. Only
 * packages whose files are in the wheel are listed.
 *
 * @param {string} wheel Absolute path of the wheel
 * @param {string} rootDir Directory that the wheel must be in
 * @param {boolean} withVendored Whether to list the copies too
 * @returns {Object[]|undefined} Components, or undefined when the file cannot be
 *   read as an archive
 */
export declare function readWheelPackages(wheel: string, rootDir: string, withVendored: boolean): Object[] | undefined;
/**
 * List the Python packages in a jar. Java programs that run Python code, such as
 * Metabase, have them unpacked or as wheels.
 *
 * @param {string} jar Absolute path of the jar
 * @param {string} rootDir Directory that the jar must be in
 * @returns {Promise<Object[]>} Components with purls
 */
export declare function readJarPythonPackages(jar: string, rootDir: string): Promise<Object[]>;
/**
 * List the packages in the Python programs of a root file system that are one
 * archive with a first line for the interpreter, as zipapp and PEX write them.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {Promise<{components: Object[], dependencies: Object[]}>}
 *   Components with purls, and a dependency entry for each
 */
export declare function collectPythonPrograms(rootDir: string, files: string[]): Promise<{
    components: Object[];
    dependencies: Object[];
}>;
//# sourceMappingURL=vendoredPython.d.ts.map