/**
 * The path of an installed file, as a package database writes it.
 *
 * @param {string|undefined} text Absolute path, possibly with a line end
 * @returns {string|undefined} The path, or undefined when it is relative, too
 *   long, or has a parent directory or a control character in it
 */
export declare function installedFilePath(text: string | undefined): string | undefined;
/**
 * The text as a distribution id or version that a purl and a property can
 * hold.
 *
 * @param {string|undefined} text Text of a release file
 * @returns {string|undefined} Lower-case token, or undefined
 */
export declare function distroToken(text: string | undefined): string | undefined;
/**
 * Build the components and the dependency graph of the packages of one
 * database.
 *
 * @param {Object[]} records Package records; each gets its `ref`
 * @param {Object} context Facts all of them share
 * @param {string} context.database Path of the database in the filesystem
 * @param {string} context.namespace Distribution id
 * @param {(record: Object) => string|null} context.purlOf Purl of a record
 * @param {(record: Object) => Object[]} context.propertiesOf Properties of a record
 * @param {(record: Object) => Object[]} context.licensesOf CycloneDX licences
 *   of a record
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   `entries` has the bom-ref, the installed files and the maintainer of every
 *   package
 */
export declare function buildPackageInventory(records: Object[], context: {
    database: string;
    namespace: string;
    purlOf: (record: Object) => string | null;
    propertiesOf: (record: Object) => Object[];
    licensesOf: (record: Object) => Object[];
}): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
//# sourceMappingURL=installedPackages.d.ts.map