/**
 * The names a component goes by: its own, and the registry address as
 * `namespace/name`, with the target system for a module.
 *
 * @param {object} pkg Component
 * @returns {object[]}
 */
export declare function terraformIdentifiers(pkg: object): object[];
/**
 * Enrich Terraform components in place. Never throws; a failed lookup leaves
 * the component exactly as the offline pass produced it.
 *
 * @param {object[]} pkgList Components to enrich
 * @returns {Promise<object[]>} The same package list
 */
export declare function getTerraformRegistryMetadata(pkgList: object[]): Promise<object[]>;
//# sourceMappingURL=terraformRegistry.d.ts.map