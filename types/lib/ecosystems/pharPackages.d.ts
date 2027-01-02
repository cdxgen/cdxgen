/**
 * List the Composer packages in the PHP archives of a root file system, and the
 * programs the archives hold.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {Promise<{components: Object[], dependencies: Object[]}>} Components,
 *   and a dependency entry for each
 */
export declare function collectPharPackages(rootDir: string, files: string[]): Promise<{
    components: Object[];
    dependencies: Object[];
}>;
//# sourceMappingURL=pharPackages.d.ts.map