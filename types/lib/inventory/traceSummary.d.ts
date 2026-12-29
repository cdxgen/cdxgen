/**
 * What tracebom says before a trace and after it: the command and its limits,
 * what was recorded, what the sandbox refused and why the trace may be
 * incomplete. No argument value of the traced command is repeated, since any
 * of them can be a secret.
 */
/**
 * The name of a traced command without its argument values.
 *
 * @param {string} commandStr Command line given to `--cmd`
 * @returns {string} Such as `npm install (+2 arguments)`
 */
export declare function describeCommand(commandStr: string): string;
/**
 * The line printed before the traced command starts.
 *
 * @param {Object} options tracebom's trace options
 * @returns {string} Command, limits and what the sandbox allows
 */
export declare function describeSandbox(options: Object): string;
/**
 * What the sandbox refused, one sentence for each option that would allow it.
 *
 * @param {Object[]|null|undefined} denials Refusals safer-exec reported
 * @param {Object} options tracebom's trace options
 * @returns {string[]} Sentences
 */
export declare function describeDenials(denials: Object[] | null | undefined, options: Object): string[];
/**
 * Why the trace may not show all that the command does.
 *
 * @param {Object|undefined} report Result of `getTraceReport`
 * @param {Object} options tracebom's trace options
 * @returns {string[]} Reasons, empty when nothing suggests a gap
 */
export declare function incompleteReasons(report: Object | undefined, options: Object): string[];
/**
 * The facts of the closing summary of a trace.
 *
 * @param {Object} run The finished run
 * @param {Object} run.bomJson BOM of the trace
 * @param {Object|undefined} run.report Result of `getTraceReport`
 * @param {Object} run.options tracebom's trace options
 * @param {number} run.elapsedMs Time taken
 * @returns {Object} Facts for `reportRun`, without the outputs and notes
 */
export declare function traceFacts({ bomJson, report, options, elapsedMs }: {
    bomJson: Object;
    report: Object | undefined;
    options: Object;
    elapsedMs: number;
}): Object;
//# sourceMappingURL=traceSummary.d.ts.map