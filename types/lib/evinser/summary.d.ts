/**
 * What an evidence analysis achieved: how many components have evidence of
 * where the code uses them, and why when none has.
 */
/**
 * Count the packages of a BOM that have evidence of use: occurrences or a call
 * stack. Cryptographic assets are not packages and are left out.
 *
 * @param {Object} bomJson BOM in the 1.x shape
 * @returns {{total: number, withEvidence: number}} Counts
 */
export declare function countEvidence(bomJson: Object): {
    total: number;
    withEvidence: number;
};
/**
 * The facts of the closing summary of an evidence analysis.
 *
 * @param {Object} run
 * @param {Object} run.bomJson Enriched BOM in the 1.x shape
 * @param {Object} run.sliceArtefacts Result of `analyzeProject`
 * @param {string} run.tool Name of the analysis tool
 * @param {number} run.toolMs Time the tool ran
 * @param {number} run.elapsedMs Time of the whole run
 * @param {string} run.output Path of the enriched BOM
 * @returns {Object} Facts for `reportRun`
 */
export declare function evidenceFacts({ bomJson, sliceArtefacts, tool, toolMs, elapsedMs, output, }: {
    bomJson: Object;
    sliceArtefacts: Object;
    tool: string;
    toolMs: number;
    elapsedMs: number;
    output: string;
}): Object;
//# sourceMappingURL=summary.d.ts.map