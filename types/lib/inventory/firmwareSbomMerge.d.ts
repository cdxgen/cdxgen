/**
 * Give a component the identity that a vendor states for it.
 *
 * @param {Object} component Component from the analysis, changed in place
 * @param {Object} claim What the vendor states
 * @param {boolean} first Whether no other SBOM has named the component yet
 */
export declare function mergeClaim(component: Object, claim: Object, first: boolean): void;
/**
 * Add what a vendor names as a component inside another one.
 *
 * @param {Object} parent Component that holds the new one, changed in place
 * @param {Object} claim What the vendor states
 * @param {string} ref bom-ref of the new component
 * @returns {Object} The new component
 */
export declare function nestClaim(parent: Object, claim: Object, ref: string): Object;
//# sourceMappingURL=firmwareSbomMerge.d.ts.map