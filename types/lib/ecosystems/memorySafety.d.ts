/**
 * The shared memory-safety finding contract of rusi, golem and kosi
 * (scripts/memsafe/README.md in cdxgen-plugins-bin). Each analyzer reports
 * its findings in one shape and cdxgen projects them onto the BOM: grouped
 * per component purl as CycloneDX properties, as occurrence evidence for the
 * finding and flow sites, and, on request, as a combined SARIF 2.1.0
 * document. Finding messages name APIs and functions and never carry
 * argument values or source text, so they could be published safely, but the
 * BOM still does not receive them: the properties keep the shape of the
 * findings (rule ids, CWEs, counts, confidence) and the messages stay in the
 * tools' own outputs and in the SARIF file.
 */
export declare const MEMORY_SAFETY_FINDINGS_KEYS: {
    rusi: string;
    golem: string;
    kosi: string;
};
/**
 * The SARIF level of a finding severity, as the shared contract maps it:
 * critical and high to `error`, medium to `warning`, low to `note`.
 *
 * @param {string} severity Finding severity
 * @returns {string} SARIF level
 */
export declare function memorySafetySarifLevel(severity: string): string;
/**
 * Whether a parsed value is a finding of the shared contract. The analyzers
 * validate their own output, so this is a shape check that keeps a stray
 * value in a report section from reaching the BOM, not a full validation.
 *
 * @param {*} value Candidate value from a report
 * @param {string} tool Analyzer whose finding is being read
 * @returns {boolean} True when the value has the finding shape
 */
export declare function isMemorySafetyFinding(value: any, tool: string): boolean;
/**
 * Reads the memory-safety findings of one analyzer from its report.
 *
 * A report from a tool that produced no findings, or from a release older
 * than the memory-safety mode, carries no section and maps to an empty list,
 * so a caller never has to check for the section first.
 *
 * @param {object} [report={}] Parsed analyzer report
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @returns {Array<object>} Findings of the shared contract the report carries
 */
export declare function readMemorySafetyFindings(report?: object, tool: string): Array<object>;
/**
 * Distinct findings of one tool, in a stable order.
 *
 * The same site can reach cdxgen twice (kosi reports the all pass and the
 * reachable pass, and a re-run of evinse reads its own BOM), so findings are
 * deduplicated on the fingerprint that survives unrelated edits, plus the
 * site for a fingerprint a caller repeated across passes.
 *
 * @param {Array<object>} findings Findings of one tool
 * @returns {Array<object>} Distinct findings, ordered by rule id, file, line and column
 */
export declare function distinctMemorySafetyFindings(findings?: Array<object>): Array<object>;
/**
 * Groups memory-safety findings of one analyzer onto BOM components.
 *
 * Per component the group adds the `cdx:<tool>:memorySafety:ruleIds`,
 * `:cwes`, `:findingCount` and `:maxConfidence` properties, and collects the
 * distinct sites of the findings and their flows as occurrence evidence
 * locations; the caller that owns the BOM turns those into
 * `evidence.occurrences` without code snippets. The run's total and per-rule
 * counts land in the metadata properties. A finding that names no purl is
 * evidence about the analyzed project's own code, so it attaches to the
 * project purl the caller passes; without one it is dropped, because no
 * component carries a purl it was not born with.
 *
 * Message text, flow notes and fingerprints never enter the properties: the
 * properties describe what fired and how sure the analyzer was, and the
 * messages stay in the tool's own report and in the SARIF document.
 *
 * @param {Array<object>} findings Findings of the shared contract
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @param {object} [options={}] Maps to fill and the joins to resolve with
 * @param {(a: string) => (string|undefined)} [options.resolvePurl] Maps a
 *   finding purl to the purl of a component in this BOM
 * @param {string} [options.projectPurl] Purl of the analyzed project's
 *   component, which receives the findings of the project's own code
 * @param {Object<string, Array<object>>} [options.componentPropertiesMap={}]
 *   Component properties by purl, filled in place
 * @param {Object<string, Set<string>>} [options.purlLocationMap={}]
 *   Occurrence locations by purl, filled in place
 * @param {Array<object>} [options.metadataProperties=[]] Metadata
 *   properties, filled in place
 * @returns {{groupedPurls: string[]}} The component purls that received findings
 */
export declare function addMemorySafetyEvidence(findings: Array<object>, tool: string, { resolvePurl, projectPurl, componentPropertiesMap, purlLocationMap, metadataProperties, }?: {
    resolvePurl?: (a: string) => (string | undefined);
    projectPurl?: string;
    componentPropertiesMap?: Record<string, object[]>;
    purlLocationMap?: Record<string, Set<string>>;
    metadataProperties?: Array<object>;
}): {
    groupedPurls: string[];
};
/**
 * The SARIF run of one tool's findings, in the layout the shared contract's
 * golden document pins: fired rules only, in id order, each with its CWE,
 * kind and default level, and one result per finding with the fingerprint
 * and the flow.
 *
 * cdxgen holds no copy of the rule registry, so a rule entry derives its
 * metadata from the findings that fired: the lowest CWE they report, the
 * most severe level among them for the default configuration, and the
 * highest confidence. The analyzers' own SARIF output stays the authority
 * on the registry values; this document's job is to carry the findings of a
 * cdxgen run next to the BOM.
 *
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @param {Array<object>} toolFindings The tool's findings
 * @param {string} [srcRoot] Directory the finding files are relative to,
 *   published as the `%SRCROOT%` URI base
 * @returns {object} SARIF run
 */
export declare function memorySafetySarifRun(tool: string, toolFindings: Array<object>, srcRoot?: string): object;
/**
 * Builds the combined SARIF 2.1.0 document of a cdxgen run's memory-safety
 * findings: one run per tool that produced findings, rusi, golem and kosi in
 * that order.
 *
 * @param {Object<string, object>} [findingsByTool={}] Findings by tool name
 * @param {Object<string, string>} [srcRoots={}] Directory each tool's finding
 *   files are relative to, by tool name
 * @returns {object} SARIF 2.1.0 document
 */
export declare function buildMemorySafetySarif(findingsByTool?: Record<string, object>, srcRoots?: Record<string, string>): object;
/**
 * Writes the combined SARIF document of a run's memory-safety findings to
 * the path the `--memory-safety-sarif` option names. An empty run writes a
 * document with no runs, so a consumer of the file can rely on it existing.
 *
 * @param {string} sarifFile Path to write the document to
 * @param {Object<string, object>} [findingsByTool={}] Findings by tool name
 * @param {Object<string, string>} [srcRoots={}] Directory each tool's finding
 *   files are relative to, by tool name
 * @returns {boolean} True when the document was written
 */
export declare function writeMemorySafetySarif(sarifFile: string, findingsByTool?: Record<string, object>, srcRoots?: Record<string, string>): boolean;
/**
 * The absolute path a SARIF document is written to, resolved for the
 * caller's working directory.
 *
 * @param {string} sarifFile SARIF path from the CLI
 * @param {string} workingDir Directory the path is relative to
 * @returns {string|undefined} Absolute path, or undefined without a name
 */
export declare function resolveMemorySafetySarifFile(sarifFile: string, workingDir: string): string | undefined;
//# sourceMappingURL=memorySafety.d.ts.map