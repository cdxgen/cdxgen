/**
 * Render a predictive audit report as a SARIF 2.1.0 document.
 *
 * Converts visible findings (filtered by the configured minimum severity) into
 * SARIF results and derives the rule table, producing a serialised JSON string
 * conforming to the SARIF 2.1.0 schema.
 *
 * @param {object} report Aggregate audit report
 * @param {object} [options={}] Render options including optional `minSeverity`
 * @returns {string} SARIF 2.1.0 JSON document as a string
 */
export declare function renderSarifReport(report: object, options?: object): string;
/**
 * Render an audit report as pretty JSON.
 *
 * @param {object} report aggregate report
 * @returns {string} JSON output
 */
export declare function renderJsonReport(report: object): string;
/**
 * Render a direct BOM audit report for terminal output.
 *
 * @param {object} report aggregate direct audit report
 * @param {object} options render options
 * @returns {string} console report text
 */
export declare function renderDirectBomConsoleReport(report: object, options?: object): string;
/**
 * Render a direct BOM audit report as SARIF 2.1.0 output.
 *
 * @param {object} report aggregate direct audit report
 * @param {object} [options] render options
 * @returns {string} SARIF output
 */
export declare function renderDirectBomSarifReport(report: object, options?: object): string;
/**
 * Render an audit report for terminal output.
 *
 * @param {object} report aggregate report
 * @param {object} options render options
 * @returns {string} console report text
 */
export declare function renderConsoleReport(report: object, options?: object): string;
/**
 * Render the audit report as Markdown, findings grouped by category with
 * the policy profile and the not-assessed coverage stated up front
 * (#4969): the shape a team can attach to a migration ticket. The cbom-pqc
 * findings are grouped further under the six actions of the NSA advisory,
 * in its order, as the `.pqc` view groups them. Findings below
 * `options.minSeverity` are left out, and every value read from a BOM is
 * escaped or set as a code span.
 *
 * @param {object} report aggregate report
 * @param {object} [options] render options
 * @param {string} [options.minSeverity] lowest severity to include
 * @param {string} [options.policy] policy profile to name
 * @returns {string} markdown text
 */
export declare function renderMarkdownReport(report: object, options?: {
    minSeverity?: string;
    policy?: string;
}): string;
/**
 * Render the requested report format.
 *
 * @param {string} reportType format name
 * @param {object} report aggregate report
 * @param {object} options render options
 * @returns {string} rendered report
 */
export declare function renderAuditReport(reportType: string, report: object, options?: object): string;
/**
 * Convert predictive audit results into CycloneDX annotations.
 *
 * @param {object} report aggregate audit report
 * @param {object} bomJson root CycloneDX BOM
 * @param {object} [options] annotation options
 * @returns {object[]} annotations
 */
export declare function formatPredictiveAnnotations(report: object, bomJson: object, options?: object): object[];
//# sourceMappingURL=reporters.d.ts.map