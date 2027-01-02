/**
 * List the packages of the PEAR registries in a root file system.
 *
 * The purl specification has no `pear` type, so a package has the registered
 * `generic` type with its channel as the namespace, and
 * `cdx:purl:proposedType=pear`.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export declare function collectPearPackages(rootDir: string, files: string[]): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=pearRegistry.d.ts.map