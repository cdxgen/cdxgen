/**
 * Property of a component that an npm package ships. Its value is the purl of
 * the npm package, and it is repeated for each package that ships the
 * component.
 */
export declare const BUNDLED_IN_PROPERTY = "cdx:npm:bundledIn";
/**
 * Property of an npm package that ships programs packed with UPX. Its value
 * lists the files. What they were built from cannot be read, so the BOM does
 * not have it.
 */
export declare const PACKED_EXECUTABLES_PROPERTY = "cdx:npm:packedExecutables";
/**
 * The purls of the npm packages that ship a component.
 *
 * @param {Object} component Component
 * @returns {string[]} Empty for a component no npm package ships
 */
export declare function bundledIn(component: Object): string[];
/**
 * The scope of a component that several packages ship: it is needed when one
 * of them is needed.
 *
 * @param {Object[]} owners Components of the npm packages that ship it
 * @returns {string|undefined} CycloneDX scope
 */
export declare function scopeOfOwners(owners: Object[]): string | undefined;
/**
 * Raise the scope of the bundled components whose npm package became required
 * after they were collected. Their own scope never says more than that of the
 * packages that ship them.
 *
 * @param {Object[]} components Components of the BOM, changed in place
 */
export declare function inheritBundledScopes(components: Object[]): void;
//# sourceMappingURL=bundledComponents.d.ts.map