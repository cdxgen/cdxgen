import "../core/directoryOrder.js";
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
 * @param {string} [input.scanRoot] Directory the documents must resolve inside.
 *   Defaults to the `*.dist-info` directory of each distribution
 * @param {number} [input.maxDocumentBytes] Total text of embedded documents to
 *   parse, however many distributions carry them
 * @returns {Promise<{components: Object[], groups: {distribution: string, distributionRef: (string|undefined), components: Object[]}[], dependencies: Object[], citations: Object[]}>}
 */
export declare function collectEmbeddedSboms({ metadataFiles, whlFiles, scanRoot, maxDocumentBytes, }?: {
    metadataFiles?: string[];
    whlFiles?: string[];
    scanRoot?: string;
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
 * Give embedded components the bom-refs under which the scan of the image
 * around the distributions listed the same packages already. A document can
 * use any text as a bom-ref, such as the package ids of Cargo, so the packages
 * are matched by their purls.
 *
 * @param {{groups: Object[], dependencies: Object[]}} embedded Result of
 *   collectEmbeddedSboms, changed in place
 * @param {Map<string, string>} [imageRefs] bom-refs of the image by purl
 * @returns {void}
 */
export declare function adoptImageRefs(embedded: {
    groups: Object[];
    dependencies: Object[];
}, imageRefs?: Map<string, string>): void;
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
 * components are handed back to be emitted at the top level as before.
 *
 * A bom-ref must be unique across the whole document, nested components
 * included. An embedded component is therefore nested once, under the first
 * occurrence of the first distribution that declared it; when two wheels
 * bundle the same library, the later copy is dropped and the dependency
 * entries of both embedded documents point at the one that stays. A
 * component the scan also found on its own, recognised by a bom-ref or purl
 * equal to the one the scan gave it, is handed back with the orphans, so the
 * dedupe of the whole list unions it with the inferred copy. One the document
 * names only by name and version is not matched: the scan's copy is a PyPI
 * package, and a name says nothing about which ecosystem the document meant.
 *
 * @param {{distributionRef: (string|undefined), components: Object[]}[]} groups Groups from collectEmbeddedSboms
 * @param {Object[]} pkgList Components collected for the scan, searched for the distributions
 * @param {Map<string, string>} [imageRefs] bom-refs by purl that the scan of the image around the distributions listed already
 * @returns {{pkgList: Object[], nestedCount: number, orphans: Object[]}} The components to emit at the top level (the list with the nested ones held back), how many were nested, and the components that found no distribution
 */
export declare function nestEmbeddedComponents(groups: {
    distributionRef: (string | undefined);
    components: Object[];
}[], pkgList: Object[], imageRefs?: Map<string, string>): {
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