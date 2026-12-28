/**
 * Joins the JavaScript crypto call sites of a BOM with atom's slices.
 *
 * @param {Object} slices
 * @param {Object|Object[]} [slices.reachables] atom reachables slice
 * @param {Object} [slices.usageSlice] atom usages slice
 * @param {Object} [slices.callsitesSlice] atom callsites slice
 * @param {Object[]} components Every component whose sites will be asked for,
 *   the BOM's and the ones atom's flows made
 * @param {string} [base] Analyzed directory
 * @returns {{absorbFlowSightings: Function, applyCallStacks: Function}}
 */
export declare function createJsCryptoJoin({ reachables, usageSlice, callsitesSlice }?: {
    reachables?: Object | Object[];
    usageSlice?: Object;
    callsitesSlice?: Object;
}, components?: Object[], base?: string): {
    absorbFlowSightings: Function;
    applyCallStacks: Function;
};
//# sourceMappingURL=jsCryptoFlows.d.ts.map