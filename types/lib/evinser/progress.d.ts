/**
 * The steps of an evidence analysis, reported as shared progress events.
 *
 * Only a run that asks for them with `options.reportSteps` reports them, as
 * evinse does. The evidence phase of a BOM run has steps of its own.
 */
/**
 * Run one step of an evidence analysis and report its start and its end.
 *
 * @param {Object} options Options of the analysis
 * @param {Object} step
 * @param {string} step.id Identifier of the step
 * @param {string} step.name Display name, naming the tool that runs
 * @param {(result: any) => ("ok"|"empty"|"failed")} [step.outcome] Judge the result
 * @param {() => any} fn Work of the step
 * @returns {Promise<any>} Result of `fn`
 */
export declare function evidenceStep(options: Object, { id, name, outcome }: {
    id: string;
    name: string;
    outcome?: (result: any) => ("ok" | "empty" | "failed");
}, fn: () => any): Promise<any>;
//# sourceMappingURL=progress.d.ts.map