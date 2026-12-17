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
 * prerelease. A leading `v` or `go` ("v1.24.1", "go1.24.1") is dropped, a
 * leading Debian or RPM epoch ("1:1.79b") is dropped, a letter release
 * suffix ("1.1.1w", "1.79b") stays out of the core without making the
 * version a prerelease, and a Debian revision ("3.0.2-0ubuntu1.18") or an
 * Alpine "-rN" stays behind the core the same way. A Debian tilde tail
 * ("3.5.0~rc1-1ubuntu1", "1.80~b1") marks a prerelease.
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
 * The Go standard library version the readiness decision reads, with the
 * source it came from. The stdlib component of a source scan is versioned
 * from the toolchain the project declares (the go.work that applies first,
 * then go.mod, the `toolchain` line before the `go` line) and from the
 * scanner's own `go env GOVERSION` only when nothing is declared, so its
 * version is the answer and `cdx:go:stdlibVersionSource` on the root says
 * which of those it was. The readiness never reads the scanner host's Go
 * beside that: the same module scanned on a machine with another Go gives
 * the same facts, and they agree with the TLS default the module's own
 * directives decide (#5083). A stdlib component the scan did not derive
 * from a module (a Go binary in an image) is read by its own version.
 *
 * @param {Object|undefined} rootComponent The BOM's metadata component
 * @param {string} componentVersion The version the stdlib component names
 * @returns {{version: string, source: string}}
 */
export declare function goStdlibReadinessVersion(rootComponent: Object | undefined, componentVersion: string): {
    version: string;
    source: string;
};
/**
 * Enriches every component the PQ-library table decides, once per BOM.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with library-readiness properties added
 */
export declare function applyPqLibraryReadiness(bomJson: Object): Object;
//# sourceMappingURL=pqLibraryVersions.d.ts.map