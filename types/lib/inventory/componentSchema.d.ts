/**
 * Leave out of each component, nested ones included, every member that does
 * not fit the CycloneDX schema. A component without a usable type is a
 * library. One that states neither a name nor a purl names nothing and is
 * left out, and so are a cryptographic asset without its cryptoProperties and
 * a nested component listed twice.
 *
 * @param {Object[]} components Components, cleaned in place
 * @returns {Object[]} The components to keep
 */
export declare function fitComponentsToSchema(components: Object[]): Object[];
//# sourceMappingURL=componentSchema.d.ts.map