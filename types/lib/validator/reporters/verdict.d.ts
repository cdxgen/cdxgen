/**
 * The verdict of a command that judges a BOM, as terminal lines: whether it
 * passed, why not, and the findings grouped by rule.
 *
 * Names and messages may come from the BOM, so every control character in
 * them is written as an escape.
 */
/**
 * Count items by severity, in the order of importance.
 *
 * @param {{severity?: string}[]} items Findings or results
 * @returns {{label: string, value: number, tone: string}[]} Figures for the severity bar
 */
export declare function severityFigures(items: {
    severity?: string;
}[]): {
    label: string;
    value: number;
    tone: string;
}[];
/**
 * Fold findings by rule: the highest severity, how many components are
 * concerned and their first names. The most severe and then the largest group
 * comes first.
 *
 * @param {{rule: string, severity?: string, message?: string, names?: string[], count?: number}[]} items
 *   Findings. `count` states the number of components when only some are named.
 * @returns {{rule: string, severity: string, message: string, count: number, names: string[]}[]} Groups
 */
export declare function groupFindings(items: {
    rule: string;
    severity?: string;
    message?: string;
    names?: string[];
    count?: number;
}[]): {
    rule: string;
    severity: string;
    message: string;
    count: number;
    names: string[];
}[];
/**
 * The verdict in words, with the reason next to it.
 *
 * @param {Object} theme Theme from `resolveTheme`
 * @param {{ok: boolean, partial?: boolean, text: string, reason?: string}} verdict
 *   Verdict, where `partial` marks one that does not cover everything
 * @returns {string} One line, never cut
 */
export declare function verdictLine(theme: Object, { ok, partial, text, reason }: {
    ok: boolean;
    partial?: boolean;
    text: string;
    reason?: string;
}): string;
/**
 * The report of a judged BOM that fits on one screen: the verdict, a few lines
 * of facts, the most severe groups of findings, and what is left out.
 *
 * @param {Object} judgement What was judged
 * @param {{ok: boolean, text: string, reason?: string}} judgement.verdict Verdict
 * @param {string[]} [judgement.facts] Lines below the verdict, printed whole
 * @param {Object[]} [judgement.groups] Groups from {@link groupFindings}
 * @param {string} [judgement.unit="components"] What the groups count
 * @param {string[]} [judgement.trailer] Lines after the groups, printed whole
 * @param {string} [judgement.hint] How to see everything
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} [view.columns=80] Terminal width
 * @param {number} [view.rows=30] Terminal height
 * @returns {string} Report text without a final newline
 */
export declare function renderJudgement({ verdict, facts, groups, unit, trailer, hint }: {
    verdict: {
        ok: boolean;
        text: string;
        reason?: string;
    };
    facts?: string[];
    groups?: Object[];
    unit?: string;
    trailer?: string[];
    hint?: string;
}, { theme, columns, rows }: {
    theme: Object;
    columns?: number;
    rows?: number;
}): string;
//# sourceMappingURL=verdict.d.ts.map