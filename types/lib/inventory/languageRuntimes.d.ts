import "../core/directoryOrder.js";
/**
 * Read the version of a runtime from one of its files.
 *
 * @param {string} path Absolute path of an executable or a shared library
 * @param {string} [rootDir] Root filesystem the files must be in
 * @returns {{runtime: Object, version: string, source: string}|undefined}
 */
export declare function readRuntimeVersion(path: string, rootDir?: string): {
    runtime: Object;
    version: string;
    source: string;
} | undefined;
/**
 * Find the language runtimes that no OS package owns. Each file component of one
 * gets the properties `cdx:<language>:buildVersion` and
 * `cdx:<language>:buildVersionSource`, and each version becomes one `platform`
 * component that its files depend on. pyenv, uv and perlbrew keep their
 * installations outside of `PATH`, so executables without a component count too.
 *
 * @param {Object[]} components Components of executables and shared libraries
 *   that no package owns, changed in place
 * @param {string} rootDir Root filesystem
 * @param {string[]} rootfsFiles listRootfsFiles() of it
 * @param {Set<string>} ownedFiles Paths that OS packages own, from the root
 * @returns {{components: Object[], dependencies: Object[]}} Runtimes, and the
 *   dependency entries of the files and the runtimes
 */
export declare function collectLanguageRuntimes(components: Object[], rootDir: string, rootfsFiles: string[], ownedFiles: Set<string>): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=languageRuntimes.d.ts.map