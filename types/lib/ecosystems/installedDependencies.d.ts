/**
 * List the packages an npm package can load at run time. Those needed for its
 * development are not installed with it, so finding one is a coincidence.
 *
 * @param {Object} manifest Parsed package.json
 * @returns {string[]} Names as they are written in node_modules
 */
export declare function npmRuntimeDependencies(manifest: Object): string[];
/**
 * Link npm packages to the copies of their dependencies that Node.js loads: the
 * one in the node_modules of the package itself, else the one in the nearest
 * directory above it.
 *
 * @param {{file: string, component: Object, requires: string[]}[]} installed
 *   Packages with the path of their package.json
 * @param {string} root Directory that was scanned. Nothing above it is read
 * @returns {Object[]} CycloneDX dependencies
 */
export declare function linkInstalledNpmPackages(installed: {
    file: string;
    component: Object;
    requires: string[];
}[], root: string): Object[];
/**
 * Whether the environment marker of a Python requirement holds for an installed
 * distribution. An extra counts as not asked for, since the metadata does not
 * tell.
 *
 * @param {string} marker Environment marker of PEP 508
 * @param {Object} [environment] Values of the marker variables that are known,
 *   and `python` with the major and minor version
 * @returns {boolean|undefined} undefined when it depends on something unknown.
 *   A marker that cannot be read does not hold
 */
export declare function evaluateMarker(marker: string, environment?: Object): boolean | undefined;
/**
 * The requirements of a distribution in a `.egg-info` directory. setuptools
 * wrote them to `requires.txt` before it began to write them to PKG-INFO. Those
 * of an extra are in a section `[name]`, and those with a marker in a section
 * `[:marker]`.
 * https://setuptools.pypa.io/en/latest/deprecated/python_eggs.html
 *
 * @param {string} text Text of `requires.txt`
 * @returns {string[]} Requirements in the form of Requires-Dist, without those
 *   of extras
 */
export declare function parseEggRequirements(text: string): string[];
/**
 * Link Python distributions to those they require in the same directory of
 * packages.
 *
 * @param {{file: string, component: Object, requires: string[]}[]} installed
 *   Distributions with the path of their METADATA, PKG-INFO or .egg-info file and their
 *   Requires-Dist values
 * @param {(component: Object) => string|undefined} refOf Gives the bom-ref that
 *   a distribution has in the BOM, if it is there
 * @returns {Object[]} CycloneDX dependencies
 */
export declare function linkInstalledPythonPackages(installed: {
    file: string;
    component: Object;
    requires: string[];
}[], refOf: (component: Object) => string | undefined): Object[];
//# sourceMappingURL=installedDependencies.d.ts.map