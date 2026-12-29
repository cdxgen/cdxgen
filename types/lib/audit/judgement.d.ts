/**
 * The verdict of a cdx-audit report and the findings behind it, grouped by
 * rule, for the terminal. Reports for machines and files are rendered by
 * `reporters.js` and are not affected.
 */
/**
 * Judge an audit report in words.
 *
 * @param {Object} report Aggregate report of `runAudit`
 * @param {Object} options
 * @param {number} options.exitCode Exit status the report leads to
 * @param {string} [options.failSeverity="high"] Threshold of a failure
 * @param {string} [options.minSeverity="low"] Lowest severity shown
 * @returns {{verdict: {ok: boolean, text: string, reason: string}, outcome: "ok"|"partial"|"failed", items: Object[], figures: {label: string, value: number}[], facts: string[], unit: string}}
 *   Verdict, what it rests on, and the figures of the severity bar
 */
export declare function judgeAuditReport(report: Object, { exitCode, failSeverity, minSeverity }: {
    exitCode: number;
    failSeverity?: string;
    minSeverity?: string;
}): {
    verdict: {
        ok: boolean;
        text: string;
        reason: string;
    };
    outcome: "ok" | "partial" | "failed";
    items: Object[];
    figures: {
        label: string;
        value: number;
    }[];
    facts: string[];
    unit: string;
};
/**
 * The console report of an audit that fits on one screen.
 *
 * @param {ReturnType<typeof judgeAuditReport>} judged Judgement of the report
 * @param {Object} view Drawing context of `renderJudgement`
 * @returns {string} Report text ending in a newline
 */
export declare function renderAuditJudgement(judged: ReturnType<typeof judgeAuditReport>, view: Object): string;
/**
 * The full console report below the verdict, for `--verbose` on a terminal.
 *
 * @param {ReturnType<typeof judgeAuditReport>} judged Judgement of the report
 * @param {string} report Text of the console report
 * @param {Object} theme Theme from `resolveTheme`
 * @returns {string} Report text
 */
export declare function withVerdict(judged: ReturnType<typeof judgeAuditReport>, report: string, theme: Object): string;
//# sourceMappingURL=judgement.d.ts.map