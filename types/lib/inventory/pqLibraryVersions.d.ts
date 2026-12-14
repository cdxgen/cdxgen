/**
 * First-version-of-PQ-API facts per crypto library (#5008), from
 * data/crypto-pq-library-versions.json. A component the table decides
 * gains `cdx:crypto:pqc:libraryReadyFrom` (the first version offering a
 * post-quantum API) and `cdx:crypto:pqc:libraryHasPqApi` (whether the
 * component's own version reaches it) - the cheapest readiness fact a
 * migration plan has, and one no runtime table can state for a library.
 */
/**
 * Split a library version into its numeric core and whether it is a
 * prerelease. A leading `v` or `go` ("v1.24.1", "go1.24.1") is dropped.
 *
 * @param {string} version A version string
 * @returns {{core: string, prerelease: boolean}|undefined} The parts, or
 *   undefined when the version does not start with a number
 */
export declare function parseLibraryVersion(version: string): {
    core: string;
    prerelease: boolean;
} | undefined;
/**
 * Whether a library version carries the API first released in
 * `firstVersion`. A prerelease of that first version does not: the API may
 * still change before the release, and a 1.79-SNAPSHOT or a 48.0.0rc1 is
 * not the release the table names. A prerelease of a later version does.
 *
 * @param {string} version The component's version
 * @param {string} firstVersion The first release with the API
 * @returns {boolean|undefined} The answer, or undefined for a version that
 *   cannot be read
 */
export declare function versionHasPqApi(version: string, firstVersion: string): boolean | undefined;
/**
 * The PQ-library table entry deciding one component, or undefined.
 *
 * @param {Object} component
 * @returns {Object|undefined} The matched entry
 */
export declare function matchPqLibrary(component: Object): Object | undefined;
/**
 * The package and version a component moves to for its post-quantum API:
 * the first version the table names, under the package that replaces the
 * component's own when that one was discontinued (bcprov-jdk15on stopped at
 * 1.70, so its move is to bcprov-jdk18on).
 *
 * @param {Object} component A component the table decides
 * @returns {{name: string, version: string}|undefined} The target, or
 *   undefined when no row decides the component
 */
export declare function pqLibraryUpgradeTarget(component: Object): {
    name: string;
    version: string;
} | undefined;
/**
 * Enriches every component the PQ-library table decides, once per BOM.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with library-readiness properties added
 */
export declare function applyPqLibraryReadiness(bomJson: Object): Object;
//# sourceMappingURL=pqLibraryVersions.d.ts.map