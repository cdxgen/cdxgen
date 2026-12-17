/**
 * Merges two CycloneDX dependency arrays into a single deduplicated list.
 * For each unique ref, the dependsOn and provides sets from both arrays are
 * combined. Self-referential entries pointing to the parent component are
 * removed from all dependsOn and provides lists.
 *
 * @param {Object[]} dependencies First array of dependency objects
 * @param {Object[]} newDependencies Second array of dependency objects to merge
 * @param {Object} parentComponent Parent component whose bom-ref is used to filter self-references
 * @returns {Object[]} Merged and deduplicated array of dependency objects
 */
export declare function mergeDependencies(dependencies: Object[], newDependencies: Object[], parentComponent?: Object): Object[];
/**
 * Marks npm @types packages as excluded from runtime scope.
 *
 * @param {Object[]} components CycloneDX component objects
 * @returns {Object[]} The same component array with scopes updated in place
 */
export declare function markNpmTypesPackagesAsExcluded(components?: Object[]): Object[];
/**
 * Propagates required scope through a dependency graph.
 *
 * If component A has `scope: "required"` and dependency metadata says A depends
 * on B, B is also runtime-relevant. Keep packages optional when lockfile/parser
 * metadata explicitly identifies them as development, optional, or peer-only.
 *
 * @param {Object[]} components CycloneDX component objects
 * @param {Object[]} dependencies CycloneDX dependency entries
 * @returns {Object[]} The same component array with scopes updated in place
 */
export declare function propagateRequiredScopeFromDependencies(components?: Object[], dependencies?: Object[]): Object[];
/**
 * Scopes the dependencies of type-only npm packages as optional.
 *
 * A package imported only for its TypeScript types, like an `@types` package,
 * is erased at compile time, and so is what it depends on unless a runtime
 * package depends on it too. A component below a type-only package becomes
 * optional when no dependency path from a root of the graph reaches it without
 * passing through a type-only package. A component that already has a scope,
 * from its manifest or from usage evidence, keeps it.
 *
 * @param {Object[]} components CycloneDX component objects
 * @param {Object[]} dependencies CycloneDX dependency entries
 * @returns {Object[]} The same component array with scopes updated in place
 */
export declare function markTypeOnlyDependenciesOptional(components?: Object[], dependencies?: Object[]): Object[];
/**
 * Append an entry to a list unless an entry with the same key is already in
 * it. The keys of each list are kept in an index, so the check costs the same
 * however long the list grows, where scanning the list per append would be
 * quadratic. The list must only be changed by appending: a list whose length
 * differs from the last call, because other code appended to it, is indexed
 * again.
 *
 * @param {Object[]} list List to append to, changed in place
 * @param {(entry: Object) => string} keyOf Key of an entry
 * @param {Object} entry Entry to append
 * @returns {boolean} true when the entry was appended
 */
export declare function appendUnique(list: Object[], keyOf: (entry: Object) => string, entry: Object): boolean;
/**
 * Append a `{ name, value }` property unless the same name and value pair is
 * already in the list. Empty values are not appended. The check goes through
 * `appendUnique()`, so it does not scan the list on every call.
 *
 * @param {Object[]} properties Property list, changed in place
 * @param {string} name Property name
 * @param {*} value Property value, converted to a string
 * @returns {void}
 */
export declare function appendUniqueProperty(properties: Object[], name: string, value: any): void;
/**
 * Merge CycloneDX services using bom-ref or group/name/version identity.
 *
 * @param {Object[]|Object} services Existing service list
 * @param {Object[]|Object} newServices New service list
 * @returns {Object[]} Merged and deduplicated services
 */
export declare function mergeServices(services: Object[] | Object, newServices: Object[] | Object): Object[];
/**
 * Take the bom-ref aliases trimComponents recorded since the last call, and
 * forget them.
 *
 * @returns {Map<string, string>} dropped bom-ref to the bom-ref that was kept
 */
export declare function takeDroppedRefAliases(): Map<string, string>;
/**
 * Make every dependency entry name components of the BOM. A ref that no
 * component carries is rewritten through the aliases when the alias target
 * exists; entries that end up with the same ref are merged, and a dependsOn
 * or provides list never holds a ref twice. Refs with no alias and no
 * component are left as they are and counted, so the caller can report them.
 *
 * @param {object[]} components BOM components (nested components included)
 * @param {object|undefined} parentComponent metadata component
 * @param {object[]} dependencies dependency entries, changed in place
 * @param {Map<string, string>} aliases dropped bom-ref to kept bom-ref
 * @returns {{dependencies: object[], unresolved: number}} the repaired list
 *   and how many refs still resolve to nothing
 */
export declare function reconcileDependencyRefs(components: object[], parentComponent: object | undefined, dependencies: object[], aliases: Map<string, string>): {
    dependencies: object[];
    unresolved: number;
};
/**
 * Trim duplicate components by retaining all the properties. When two
 * sightings of one component spell their bom-refs differently (case, or two
 * ref schemes for the same identity), the first sighting's ref survives and
 * every reference to the dropped ref, in the remaining components and in
 * the dependency entries, is rewritten through an alias map.
 *
 * @param {Array} components Components
 * @param {Array} [dependencies] Dependency entries, rewritten in place
 *
 * @returns {Array} Filtered components
 */
export declare function trimComponents(components: any[], dependencies?: any[]): any[];
/**
 * Filter out invalid cryptographic-asset components from a component list.
 * Removes algorithm components without a valid cryptoProperties.oid and
 * certificate components without cryptoProperties.algorithmProperties.
 *
 * @param {Object[] | undefined | null} components Array of CycloneDX components
 * @returns {Object[]} Filtered array with invalid crypto components removed
 */
export declare function filterInvalidCryptoComponents(components: Object[] | undefined | null): Object[];
/**
 * Method to check if a given dependency tree is partial or not.
 *
 * @param {Array} dependencies List of dependencies
 * @param {Number} componentsCount Number of components
 * @returns {Boolean} True if the dependency tree lacks any non-root parents without children. False otherwise.
 */
export declare function isPartialTree(dependencies: any[], componentsCount?: number): boolean;
/**
 * Re-compute and set the scope based on the dependency tree
 *
 * @param {Array} pkgList List of components
 * @param {Array} dependencies List of dependencies
 *
 * @returns {Array} Updated list
 */
export declare function recomputeScope(pkgList: any[], dependencies: any[]): any[];
/**
 * Whether a CycloneDX spec version can carry `provides` on a dependency.
 * CycloneDX 1.6 introduced the field, and an unset version is the default
 * spec version.
 *
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {boolean} True when `provides` is allowed
 */
export declare function specVersionAllowsProvides(specVersion: number | undefined): boolean;
/**
 * The dependency row that makes the subject of a scan provide every
 * cryptographic asset no other dependency row provides: the crypto found in
 * the subject's own tree, as opposed to the crypto attributed to an
 * installed library. For a container or rootfs subject this includes the
 * trust-store certificates and every other asset the image scan lists. The
 * row is built while the BOM is assembled, before the TLS and SSH facts of
 * the subject exist, so it lists everything unclaimed;
 * scopeSubjectCryptoProvides narrows it once the facts are written (#5083).
 *
 * @param {string|undefined} subjectRef bom-ref of the metadata component
 * @param {Object[]} components Every component of the BOM
 * @param {Object[][]} dependencyLists Dependency rows whose `provides` already claim assets
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {{ref: string, provides: string[]}|undefined} The row, or undefined when there is nothing to provide
 */
export declare function subjectCryptoProvidesRow(subjectRef: string | undefined, components: Object[], dependencyLists: Object[][], specVersion: number | undefined): {
    ref: string;
    provides: string[];
} | undefined;
/**
 * Settle the subject's `provides` row once the TLS and SSH facts have been
 * written and every producer (the evidence phase included) has added its
 * crypto. Crypto assets no other row claims join the row, as
 * subjectCryptoProvidesRow does while the BOM is assembled, and the row is
 * then narrowed to the crypto that is the subject's own.
 *
 * A project subject provides what its tree configures for TLS (the protocol
 * assets and the algorithms a TLS configuration names, whether or not the
 * subject carries a TLS fact: an nginx.conf under a JavaScript tree is the
 * project's own), and an SSH or IPsec protocol asset, with the algorithms
 * read from that configuration, only when the subject's own facts are about
 * that protocol. A Go module's TLS default therefore never reaches the
 * asset of an sshd_config the scan happened to see, which stays unclaimed
 * (#5083). A container or rootfs subject aggregates everything its image
 * lists and is left as it is.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @param {number|undefined} specVersion Spec version of the BOM being built
 * @returns {Object} The same BOM, with the subject's provides row settled
 */
export declare function scopeSubjectCryptoProvides(bomJson: Object, specVersion: number | undefined): Object;
//# sourceMappingURL=depsUtils.d.ts.map