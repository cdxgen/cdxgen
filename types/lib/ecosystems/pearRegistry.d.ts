/**
 * List the packages of the PEAR registries in a root file system.
 *
 * The purl specification has no `pear` type, so a package has the registered
 * `generic` type with its channel as the namespace, and
 * `cdx:purl:proposedType=pear`.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[], extensions: string[]}}
 *   Components, a dependency entry for each, and the paths of the extensions
 *   that they installed
 */
export declare function collectPearPackages(rootDir: string, files: string[]): {
    components: Object[];
    dependencies: Object[];
    extensions: string[];
};
/**
 * The PHP extensions of a root file system that nothing describes. An extension
 * that was compiled without the PECL installer leaves no name or version, only
 * its file.
 *
 * @param {string[]} files listRootfsFiles() of it
 * @param {Iterable<string>} known Paths of files that are listed already or
 *   belong to a package, with or without a slash in front
 * @returns {string[]} Paths
 */
export declare function findUnnamedPhpExtensions(files: string[], known: Iterable<string>): string[];
//# sourceMappingURL=pearRegistry.d.ts.map