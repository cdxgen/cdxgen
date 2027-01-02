/**
 * Read the version that the source of a Perl module assigns to `$VERSION`, or
 * states in its `package` line. Only a literal counts: a version that is
 * computed is not known without running the module.
 *
 * @param {string} source Source of the module
 * @returns {string|undefined} Version as it is written
 */
export declare function readPerlModuleVersion(source: string): string | undefined;
/**
 * List the distributions installed into the Perl library directories of a root
 * file system, with the dependencies between them that their metadata states.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export declare function collectCpanPackages(rootDir: string, files: string[]): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=cpanInstalled.d.ts.map