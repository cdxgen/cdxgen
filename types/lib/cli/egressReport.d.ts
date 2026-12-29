/**
 * What a run under an internal package policy tells the operator when it ends:
 * the egress report, the one-line summary and the verdict of `strict`.
 *
 * Everything here is made from `policy.summary()`, so it holds counts,
 * ecosystems, tool names and hosts, and never a pattern or a package name. A
 * host is written by name only when it is a public registry or the loopback
 * interface. Any other host may be one the operator trusts, so such hosts are
 * only counted.
 */
/**
 * Exit status of a `strict` run that skipped a package tool or refused a
 * request.
 */
export declare const INTERNAL_POLICY_EXIT_CODE = 6;
/** The version of the report format, `data/egress-report.schema.json`. */
export declare const EGRESS_REPORT_VERSION = 1;
/**
 * The skipped and refused counts that fail a `strict` run.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {{skippedTools: number, refusedRequests: number}|undefined}
 *   Undefined when the run does not fail
 */
export declare function strictViolation(summary: Object): {
    skippedTools: number;
    refusedRequests: number;
} | undefined;
/**
 * The sentence that says why `strict` failed a run.
 *
 * @param {{skippedTools: number, refusedRequests: number}} violation
 * @returns {string}
 */
export declare function strictMessage({ skippedTools, refusedRequests }: {
    skippedTools: number;
    refusedRequests: number;
}): string;
/**
 * Whether the policy did anything the reader should know of. The default level
 * stays silent when it withheld, skipped and refused nothing.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {boolean}
 */
export declare function hasPolicyResult(summary: Object): boolean;
/**
 * The one line printed at the end of a run that has patterns.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {string}
 */
export declare function summaryLine(summary: Object): string;
/**
 * Build the egress report.
 *
 * @param {Object} summary `policy.summary()`, or a merge of several
 * @param {Object} [details]
 * @param {string} [details.command] Command that ran, such as `cdxgen`
 * @param {Object} [details.policy] The policy, to judge loopback hosts
 * @param {number} [details.exitCode] Exit status of the run
 * @param {number} [details.requests] Requests a server has answered
 * @returns {Object} The report
 */
export declare function buildEgressReport(summary: Object, { command, policy, exitCode, requests }?: {
    command?: string;
    policy?: Object;
    exitCode?: number;
    requests?: number;
}): Object;
/**
 * Add the counts of one policy to a running total. The level and the pattern
 * counts stay those of the total, which a server takes from the operator.
 *
 * @param {Object} total A `summary()`, changed in place
 * @param {Object} summary Another `summary()`
 * @returns {Object} The total
 */
export declare function addSummary(total: Object, summary: Object): Object;
/**
 * Write a report. A failure is printed and does not end the run.
 *
 * @param {string} reportPath Where to write it
 * @param {Object} report From `buildEgressReport`
 * @returns {boolean} True when it was written
 */
export declare function writeEgressReport(reportPath: string, report: Object): boolean;
/**
 * Arrange what a command does when it ends, however it ends: apply the exit
 * status of `strict`, print the summary line and write the egress report. The
 * work is done in an `exit` listener, so that a run that calls `process.exit`
 * or fails part way is covered too.
 *
 * @param {Object} policy The policy of the run
 * @param {Object} input
 * @param {string} input.command Command that runs
 * @param {string} [input.reportPath] `--egress-report`; CDXGEN_EGRESS_REPORT
 *   is used by the caller when the command has no such option
 * @returns {void}
 */
export declare function reportOnExit(policy: Object, { command, reportPath }: {
    command: string;
    reportPath?: string;
}): void;
/**
 * The operator's `--egress-report` path for commands without that option.
 *
 * @returns {string|undefined}
 */
export declare function environmentReportPath(): string | undefined;
/**
 * The policy of a command that takes no policy options of its own, built from
 * the environment. An invalid pattern ends the command before it asks anything
 * of anyone.
 *
 * @returns {Object} The policy
 */
export declare function environmentPolicyOrExit(): Object;
/**
 * Start the reporting of a command that takes no policy options of its own,
 * such as `cdx-verify`. Its policy is the one of the environment, which its
 * requests are checked against.
 *
 * @param {string} command Command that runs
 * @returns {Object} The policy
 */
export declare function startEnvironmentRun(command: string): Object;
//# sourceMappingURL=egressReport.d.ts.map