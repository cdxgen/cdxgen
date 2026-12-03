/**
 * Discover and parse embedded SBOMs from installed distribution metadata
 * directories and wheel files, per PEP 770. Returns merged components,
 * dependencies, and citations ready for post-processing.
 *
 * Embedded components are returned as dependencies *of* the distribution that
 * supplied them, never as orphan top-level siblings. An embedded SBOM is
 * stronger than cdxgen's inference; the upstream component wins on conflict,
 * which the merge (trimComponents) records by unioning rather than discarding.
 *
 * `components` is the flat list of every embedded component. `groups` pairs
 * each of them with the distribution that carried it, so a caller can attach
 * them to that distribution as nested components instead of emitting them at
 * the top level.
 *
 * @param {Object} input Discovery inputs
 * @param {string[]} [input.metadataFiles] Installed `*.dist-info/METADATA` paths
 * @param {string[]} [input.whlFiles] Wheel file paths
 * @param {number} [input.maxDocumentBytes] Total text of embedded documents to
 *   parse, however many distributions carry them
 * @returns {Promise<{components: Object[], groups: {distribution: string, distributionRef: (string|undefined), components: Object[]}[], dependencies: Object[], citations: Object[]}>}
 */
export declare function collectEmbeddedSboms({ metadataFiles, whlFiles, maxDocumentBytes, }?: {
    metadataFiles?: string[];
    whlFiles?: string[];
    maxDocumentBytes?: number;
}): Promise<{
    components: Object[];
    groups: {
        distribution: string;
        distributionRef: (string | undefined);
        components: Object[];
    }[];
    dependencies: Object[];
    citations: Object[];
}>;
/**
 * Attach the components an embedded SBOM declared to the distribution that
 * carried them, as nested components of it.
 *
 * An auditwheel SBOM grafts the system libraries of the build platform into a
 * manylinux wheel. Emitted flat, its rpm purls present themselves as OS
 * packages of the image, and a consumer that checks the OS consistency of a
 * BOM refuses the mix of a Debian and an AlmaLinux package. Nested under the
 * wheel, the wheel stays the only top-level component and the grafted
 * libraries travel with it.
 *
 * A group whose distribution the list does not hold has nowhere to go, and its
 * components are handed back to be emitted at the top level as before. When
 * the same distribution component occurs several times, every occurrence
 * carries the children.
 *
 * @param {{distributionRef: (string|undefined), components: Object[]}[]} groups Groups from collectEmbeddedSboms
 * @param {Object[]} pkgList Components collected for the scan, searched for the distributions
 * @returns {{pkgList: Object[], nestedCount: number, orphans: Object[]}} The components to emit at the top level (the list with the nested ones held back), how many were nested, and the components that found no distribution
 */
export declare function nestEmbeddedComponents(groups: {
    distributionRef: (string | undefined);
    components: Object[];
}[], pkgList: Object[]): {
    pkgList: Object[];
    nestedCount: number;
    orphans: Object[];
};
/**
 * Test-only export exposing internal helpers and constants for unit testing.
 *
 * Underscore-prefixed to signal that it is not part of the public API.
 *
 * @type {{ MAX_EMBEDDED_SBOM_BYTES: number, MAX_EMBEDDED_ELEMENTS: number, MAX_EMBEDDED_ELEMENTS_PER_DISTRIBUTION: number, buildEmbeddedCitation: Function, distInfoStem: Function, parseEmbeddedSbom: Function, rebaseDependencies: Function, pypiBomRef: Function, distNameVersionFromMetadata: Function }}
 */
export declare const _internals: {
    MAX_EMBEDDED_SBOM_BYTES: number;
    MAX_EMBEDDED_ELEMENTS: number;
    MAX_EMBEDDED_ELEMENTS_PER_DISTRIBUTION: number;
    buildEmbeddedCitation: Function;
    distInfoStem: Function;
    parseEmbeddedSbom: Function;
    rebaseDependencies: Function;
    pypiBomRef: Function;
    distNameVersionFromMetadata: Function;
};
//# sourceMappingURL=pep770.d.ts.map