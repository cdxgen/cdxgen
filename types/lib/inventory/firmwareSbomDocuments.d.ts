/**
 * Read an embedded CycloneDX or SPDX document.
 *
 * @param {Object} entry Entry of `sboms` in a romi report
 * @param {Object} node Node of the report that is the document
 * @param {{extractedDir: (string|undefined), source: string, budget: Object}} context
 *   Directory that `romi extract` wrote, the name of the document in messages,
 *   and a budget from createSbomElementBudget()
 * @returns {{components: Object[], dependencies: Object[]}|{failure: string}}
 *   What the document states, or why it was not read
 */
export declare function readFirmwareSbomDocument(entry: Object, node: Object, context: {
    extractedDir: (string | undefined);
    source: string;
    budget: Object;
}): {
    components: Object[];
    dependencies: Object[];
} | {
    failure: string;
};
/**
 * List the components of a document as claims, in document order. A component
 * inside another one follows it and names it by its index.
 *
 * @param {Object[]} components Components from readFirmwareSbomDocument()
 * @returns {{claims: {fields: Object, ref: (string|undefined),
 *   parent: (number|undefined)}[], skipped: number}} The claims, and the
 *   number of components that were left out
 */
export declare function documentClaims(components: Object[]): {
    claims: {
        fields: Object;
        ref: (string | undefined);
        parent: (number | undefined);
    }[];
    skipped: number;
};
//# sourceMappingURL=firmwareSbomDocuments.d.ts.map