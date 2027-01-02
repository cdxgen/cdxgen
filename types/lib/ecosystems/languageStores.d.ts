/**
 * List the packages in the stores of R, LuaRocks, Julia, Dart, Haskell, opam,
 * Deno and ROS, and the JavaScript libraries of MediaWiki, in a root file system.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export declare function collectLanguageStores(rootDir: string, files: string[]): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=languageStores.d.ts.map