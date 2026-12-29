import "../core/directoryOrder.js";
/**
 * The .NET runtime a framework-dependent dosai needs, read from the error the
 * .NET host prints when it refuses to start dosai.
 *
 * When an older runtime is installed, the host names the exact framework
 * version it looked for. When it finds no .NET at all, it names only its own
 * version. The app host comes from the pack of the runtime the app targets, so
 * its major version is still the .NET release to install.
 *
 * @param {Object|string} resultOrOutput spawnSync result, or the text it printed
 * @returns {{version: (string|undefined), major: (string|undefined)}|undefined}
 *   The framework version, when the host named it, and the .NET major version;
 *   undefined when the output is not a .NET host launch failure
 */
export declare function dosaiDotnetRequirement(resultOrOutput: Object | string): {
    version: (string | undefined);
    major: (string | undefined);
} | undefined;
/**
 * What stopped dosai from starting, for warnings and ledger details.
 *
 * @param {{version: (string|undefined), major: (string|undefined)}} [requirement] Result of dosaiDotnetRequirement
 * @returns {string} A clause naming the missing .NET runtime when it is known
 */
export declare function dosaiDotnetRequirementDetail(requirement?: {
    version: (string | undefined);
    major: (string | undefined);
}): string;
/**
 * How to get dosai running when the .NET host refused to start it.
 *
 * @param {{version: (string|undefined), major: (string|undefined)}} [requirement] Result of dosaiDotnetRequirement
 * @returns {string} Install instructions, naming the .NET major version when it is known
 */
export declare function dosaiDotnetRequirementAdvice(requirement?: {
    version: (string | undefined);
    major: (string | undefined);
}): string;
/**
 * Translate cdxgen --exclude globs into dosai --exclude globs.
 *
 * Dosai is an evidence analyzer, so the translation follows the exclude
 * filter cdxgen already applies to atom evidence slices
 * (`globPatternsToAtomIgnoreRegex`): a relative pattern matches at any depth,
 * and an absolute pattern is anchored to the scanned directory. Dosai itself
 * uses gitignore conventions, where a pattern with a slash is anchored, so
 * relative patterns get a leading "**\/". Like the atom filter, and unlike
 * cdxgen's file discovery, excluding a directory also excludes everything
 * beneath it.
 *
 * Brace groups and numeric ranges are expanded, and comma separated lists are
 * split, since dosai reads both as literal text. Character classes, extglobs,
 * escapes, negation, and patterns that step outside the scanned directory
 * have no dosai equivalent; they are reported as skipped rather than passed
 * on as literals that match nothing. So is any pattern that still carries a
 * character outside a small allowlist, such as a literal brace group or a
 * shell metacharacter. Dosai matches case-sensitively on Linux.
 *
 * @param {string[]} excludes cdxgen exclude globs
 * @param {string} srcPath Absolute directory dosai scans
 * @returns {{patterns: string[], skipped: string[], truncated: number}} Translated patterns, dropped patterns, and how many were left out by the cap
 */
export declare function toDosaiExcludePatterns(excludes: string[], srcPath: string): {
    patterns: string[];
    skipped: string[];
    truncated: number;
};
/**
 * Check whether a language is a .NET language supported by dosai analysis.
 *
 * @param {string} language Project type or language name
 * @returns {boolean} True when the language maps to a supported .NET/dotnet identifier
 */
export declare function isDosaiDotnetLanguage(language: string): boolean;
/**
 * Read and parse a dosai JSON output file.
 *
 * @param {string} jsonFile Path to the dosai JSON file
 * @returns {Object|undefined} Parsed JSON content, or undefined when missing or invalid
 */
export declare function readDosaiJsonFile(jsonFile: string): Object | undefined;
/**
 * The `--sections` value that writes exactly the sections cdxgen reads.
 *
 * Passed as `dosaiMethodsSections` by callers that know their run will not
 * need the whole report (see {@link runsEvidenceAnalysis}); an older dosai
 * that rejects `--sections` falls back to the full report on its own.
 *
 * @returns {string} Comma-separated section list for dosai `--sections`
 */
export declare function dosaiMethodsSectionsArgument(): string;
/**
 * Whether this scan will run the evidence (evinse) analysis.
 *
 * One place answers for both the trim decision in `createCsharpBom` and the
 * evinse gate in `bin/cdxgen.js`: `--evidence` alone runs it, and so does
 * `--include-crypto` alone, after profiles are applied (`--profile research`
 * turns on both). Testing `options.evidence` alone would trim a report that
 * `--include-crypto` then needs full. An explicit `--no-evidence`
 * (`options.evidenceRefused`) turns the phase off, crypto scan or not.
 *
 * @param {Object} options Scan options after profile expansion
 * @returns {boolean} True when the scan will run evinse
 */
export declare function runsEvidenceAnalysis(options: Object): boolean;
/**
 * Whether the crypto analysis keeps its data-flow graph and a durable copy
 * of its report.
 *
 * Only an evidence run does. This is `options.evidence` on purpose, not
 * {@link runsEvidenceAnalysis}: the cbom command turns evidence on, so its
 * crypto report is kept next to the semantics slices with the flows, while
 * `--include-crypto` alone asked for the assets, not the dossier, and
 * reads neither (issue 4956).
 *
 * @param {Object} options Scan options after profile expansion
 * @returns {boolean} True when the scan runs the evidence analysis
 */
export declare function runsCryptoEvidenceAnalysis(options: Object): boolean;
/**
 * The top-level sections a dosai methods report left out, empty for a full
 * report. dosai v4 reports have no `OmittedSections`, so they count as full.
 *
 * @param {Object} [report] A dosai methods report as read by readDosaiMethodsReport
 * @returns {string[]} The omitted section names
 */
export declare function dosaiOmittedSections(report?: Object): string[];
/**
 * The top-level sections a dosai methods report file left out, read from its
 * Metadata alone. dosai writes Metadata first, so this reads only the head of
 * the file, however large the report is. A missing or unreadable file counts
 * as full: the read that follows reports it.
 *
 * @param {string} reportFile Path to the dosai methods JSON
 * @returns {string[]} The omitted section names
 */
export declare function dosaiReportFileOmittedSections(reportFile: string): string[];
/**
 * The omitted sections of a dosai methods report that cdxgen reads, so the
 * evidence built from the report lacks their input.
 *
 * @param {string[]} omittedSections Sections the report left out
 * @returns {string[]} The ones cdxgen reads
 */
export declare function dosaiSectionsCdxgenReads(omittedSections: string[]): string[];
/**
 * Whether an existing dosai methods slice is newer than the sources it
 * describes.
 *
 * A slice written by an earlier scan holds the occurrences of the sources as
 * they were then, so a slice that predates an edit must be regenerated rather
 * than reused: reusing one keeps occurrences of call sites that no longer
 * exist (issue 4675). The slice is fresh only when its mtime is not older
 * than the newest mtime among the files dosai analyses under the directory.
 * A missing slice, a slice whose mtime cannot be read, a source that cannot
 * be stat-ed, and a tree that exceeds the walk bounds all count as stale: the
 * callers regenerate the slice, which is the run a fresh scan pays anyway.
 *
 * @param {string} slicesFile Candidate dosai methods slice
 * @param {string} projectDir Directory dosai analyses
 * @param {Object} [options] Scan options; options.exclude prunes the walk
 * @returns {boolean} True when the slice is newer than every source it describes
 */
export declare function dosaiSlicesFileIsFresh(slicesFile: string, projectDir: string, options?: Object): boolean;
/**
 * The largest number of distinct method calls cdxgen keeps from one report.
 *
 * Reports in the millions of calls repeat the same call sites heavily, so the
 * aggregated rows stay far below this; the cap exists so a report whose calls
 * are all distinct degrades the occurrence evidence instead of the process.
 *
 * @returns {number} Cap on distinct kept rows
 */
export declare function maxDosaiMethodCalls(): number;
/**
 * Read a dosai methods report of any size.
 *
 * A report that fits in one JavaScript string is parsed whole. A larger one is
 * read in bounded runs, keeping the requested sections, the CallGraph nodes and
 * edges that PackageReachability references, and the MethodCalls accepted by
 * `keepMethodCall` (none when it is omitted). A kept MethodCalls row is
 * reduced to the fields cdxgen reads and aggregated by them, so a call site
 * reached many times is held once with a `CallCount`; distinct rows past
 * {@link maxDosaiMethodCalls} are dropped with one warning. Nothing cdxgen
 * reads is lost.
 *
 * @param {string} reportFile Path to the dosai methods JSON
 * @param {Object} [options] Options
 * @param {string[]} [options.sections] Sections to keep from a large report (default: every section cdxgen reads)
 * @param {Function} [options.keepMethodCall] Predicate choosing the MethodCalls to keep from a large report
 * @param {number} [options.maxMethodCalls] Cap on distinct kept MethodCalls, for tests
 * @param {number} [options.maxTextBytes] Largest report parsed whole, for tests
 * @returns {Object|undefined} Parsed report, or undefined when missing or invalid
 */
export declare function readDosaiMethodsReport(reportFile: string, options?: {
    sections?: string[];
    keepMethodCall?: Function;
    maxMethodCalls?: number;
    maxTextBytes?: number;
}): Object | undefined;
/**
 * Read a dosai data-flow report of any size.
 *
 * A report that fits in one JavaScript string is parsed whole. A larger one
 * keeps Metadata, Slices, PackageReachability, and the Nodes those reference.
 *
 * @param {string} reportFile Path to the dosai data-flow JSON
 * @param {Object} [options] Options
 * @param {number} [options.maxTextBytes] Largest report parsed whole, for tests
 * @returns {Object|undefined} Parsed report, or undefined when missing or invalid
 */
export declare function readDosaiDataFlowReport(reportFile: string, options?: {
    maxTextBytes?: number;
}): Object | undefined;
/**
 * Whether a dosai run ended because it ran out of time.
 *
 * dosai has no limit of its own: cdxgen's spawn timeout
 * (CDXGEN_TIMEOUT_MS) stops the process, which reaches the caller only as an
 * ETIMEDOUT error looking like any other failure (issue 4438).
 *
 * @param {Object} result spawnSync result
 * @returns {boolean} true when the run was stopped by the spawn timeout
 */
export declare function dosaiRunTimedOut(result: Object): boolean;
/**
 * How a dosai run was stopped before it could finish, if it was.
 *
 * Besides the spawn timeout, a run is stopped when its console output outgrows
 * CDXGEN_MAX_BUFFER (ENOBUFS) or a signal ends it, such as the kernel's
 * out-of-memory killer. A stopped run can leave its slice half written.
 *
 * @param {Object} result spawnSync result
 * @returns {"timeout"|"buffer"|"signal"|undefined} Why the run was stopped, or undefined when it ended by itself
 */
export declare function dosaiRunStopReason(result: Object): "timeout" | "buffer" | "signal" | undefined;
/**
 * Note that the .NET host's refusal to start a dosai executable has been
 * reported, so dosai runs of the same executable do not repeat the warning.
 *
 * @param {string} executable dosai executable
 */
export declare function markDosaiLaunchFailureReported(executable: string): void;
/**
 * Whether the dosai run that should have written a file was stopped (by the
 * time limit, the output buffer limit, or a signal) and already reported so.
 *
 * @param {string} outputFile Output file passed to the dosai run
 * @returns {boolean} true when the run was stopped
 */
export declare function dosaiRunWasStopped(outputFile: string): boolean;
/**
 * Whether the dosai run that should have written a file failed in a way it has
 * already reported: it was stopped (see dosaiRunWasStopped), or the .NET host
 * refused to start dosai and the warning named the missing runtime.
 *
 * @param {string} outputFile Output file passed to the dosai run
 * @returns {boolean} true when the failure has been reported
 */
export declare function dosaiFailureReported(outputFile: string): boolean;
/**
 * The dependency-flow mode a dosai dataflows or crypto run is asked for: the
 * `--dosai-dependency-flows` option, or the `DOSAI_DEPENDENCY_FLOWS` default,
 * or none, which leaves dosai's own default in place. A value outside the two
 * modes dosai knows is ignored with a warning, because passing it would only
 * be rejected.
 *
 * @param {Object} [options] Options carrying dosaiDependencyFlows
 * @returns {string|undefined} "all" or "reachable", or undefined
 */
export declare function dosaiDependencyFlowsArgument(options?: Object): string | undefined;
/**
 * Run a dosai subcommand ("methods", "dataflows", or "crypto") against a source
 * tree and write its JSON output to the given file.
 *
 * Flags cdxgen adds for its own benefit that an older dosai may not know
 * (--exclude, --sections, --crypto-dataflows, --dependency-flows,
 * --restore-output) are optional: when dosai reports them as unknown, every
 * rejected one is dropped in a single retry, later runs of the same executable
 * skip them up front, and dropping is reported once (a warning for --exclude,
 * --dependency-flows and --restore-output, whose loss changes results; a debug
 * line for the size-only flags). A run that rejects anything else has simply
 * failed.
 *
 * @param {string} command Dosai subcommand to execute
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the dosai JSON output is written
 * @param {Object} [options] Options carrying dosaiCommand, dataFlowPatterns, patternPacks, exclude globs, dosaiDependencyFlows, dosaiRestoreOutputs, or dosaiMethodsSections
 * @returns {boolean} True when the command succeeded and produced the output file, false otherwise
 */
export declare function runDosaiCommand(command: string, src: string, outputFile: string, options?: Object): boolean;
/**
 * Produce the dosai methods (call graph) slice for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the methods slice JSON is written
 * @param {Object} [options] Options forwarded to runDosaiCommand; `dosaiMethodsSections` names the top-level sections to write (see dosaiMethodsSectionsArgument), omitted for the full report
 * @returns {boolean} True when the slice was produced successfully
 */
export declare function createDosaiMethodsSlice(src: string, outputFile: string, options?: Object): boolean;
/**
 * Produce the dosai data-flow slice for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the data-flow slice JSON is written
 * @param {Object} [options] Options carrying dataFlowPatterns or patternPacks overrides
 * @returns {boolean} True when the slice was produced successfully
 */
export declare function createDosaiDataFlowSlice(src: string, outputFile: string, options?: Object): boolean;
/**
 * Produce the dosai crypto analysis output for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the crypto analysis JSON is written
 * @param {Object} [options] Options forwarded to runDosaiCommand
 * @returns {boolean} True when the analysis was produced successfully
 */
export declare function createDosaiCryptoAnalysis(src: string, outputFile: string, options?: Object): boolean;
/**
 * Run dosai crypto analysis in a temporary directory and return the parsed result.
 *
 * @param {string} src Source directory to analyze
 * @param {Object} [options] Options forwarded to createDosaiCryptoAnalysis
 * @returns {Object|undefined} Parsed crypto analysis JSON, or undefined when the analysis fails
 */
export declare function analyzeDosaiCrypto(src: string, options?: Object): Object | undefined;
/**
 * Keep the crypto report of an evidence run next to the semantics slices.
 * Exported for tests.
 *
 * @param {string} outputFile Path of the report dosai wrote in its temporary directory.
 * @param {Object} options Run options; the report persists only when `semanticsSlicesFile` names a durable location.
 * @returns {string|undefined} The durable path when the report was written there.
 */
export declare function persistDosaiCryptoReport(outputFile: string, options: Object): string | undefined;
/**
 * The tool component naming the dosai behind a methods report.
 *
 * A report that a dosai run of this process wrote names the executable that
 * wrote it, with the version that executable reports. A report reused from an
 * earlier run names the version recorded in its Metadata, or the configured
 * dosai's own version when that is a build of the same release. No component
 * is returned for a report that is missing or that no dosai wrote, such as
 * when the .NET host refused to start dosai.
 *
 * The cdxgen-plugins-bin manifest component is returned as-is only for its
 * own binary at its own version. Any other dosai gets a component built from
 * the manifest's project fields (description, licenses, references), without
 * the bundled binary's hashes or path.
 *
 * @param {string} reportFile Path of the dosai methods report
 * @param {Object} [report] The report as read, for its Metadata
 * @param {Object} [manifestComponent] dosai component of the cdxgen-plugins-bin manifest
 * @returns {Object[]} The dosai tool component, or an empty array
 */
export declare function dosaiToolComponents(reportFile: string, report?: Object, manifestComponent?: Object): Object[];
/**
 * Persist the combined native dosai report to options.semanticsSlicesFile.
 *
 * Mirrors the rusi/golem persistence contract (analyzeRusiProject /
 * analyzeGolemProject on branch feat/rusi-persist-report): when a semantics-
 * slices path is provided, the FULL native report is written there and kept so
 * downstream tools (depscan) can consume the complete methods + data-flow
 * facts that cdxgen only projects a subset of into the SBOM evidence. A
 * methods report the user supplied with --usages-slices-file is written as
 * given, with a recorded degradation when it was trimmed with --sections.
 * dotnet does not otherwise use the semantics slice (atom is never run for
 * dotnet), so the path is free to carry the combined dosai report. Returns the
 * resolved durable path when something was persisted, otherwise undefined.
 */
export declare function persistDosaiSemanticsReport(options: any, methodsSlice: any, dataFlowSlice: any): string | undefined;
/**
 * Build a purl alias map for a list of components.
 *
 * @param {Object[]} [components] Component objects with purl fields
 * @param {Object} [options] Options passed to {@link buildDosaiPurlAliasMap} (`srcPath`)
 * @returns {Map<string, string>} Map of component purls, carrying the version-free identity index
 */
export declare function buildPurlAliasMap(components?: Object[], options?: Object): Map<string, string>;
/**
 * Resolve a dosai purl to the canonical component purl, by version, and for a
 * package the BOM holds in several versions by the record's location.
 *
 * @param {string} purl Purl from a dosai report
 * @param {Map<string, string>} purlAliasMap Alias map built by buildPurlAliasMap
 * @param {string} [location] Source location of the dosai record
 * @returns {string|undefined} Canonical component purl, the input purl when the BOM has no such package,
 *          or undefined when empty or ambiguous
 */
export declare function resolveComponentPurl(purl: string, purlAliasMap: Map<string, string>, location?: string): string | undefined;
/**
 * Copy one dosai PackageReachability fact onto a component as properties.
 *
 * The occurrence/location consumers of PackageReachability read SourceLocations, EdgeIds,
 * and NodeIds only, so dosai's Confidence, EvidenceKinds, ReachabilityKind, and
 * ConfidenceReasons never reached the BOM: an unbuilt tree (Low confidence, unresolved
 * evidence) was indistinguishable from a package that really is only imported. These
 * properties carry that distinction to BOM consumers. They use the consumer-facing
 * `cdx:dosai:reachability:*` namespace - not `internal:`, which is cdxgen's private
 * bookkeeping namespace stripped or ignored by downstream tooling.
 *
 * @param {Object} component BOM component object (mutated; properties created on demand)
 * @param {Object} reachability dosai PackageReachability entry
 */
export declare function addDosaiReachabilityProperties(component: Object, reachability: Object): void;
/**
 * Attach dosai PackageReachability confidence facts to matching BOM components.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases and mutate
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @returns {number} Number of distinct components enriched
 */
export declare function applyDosaiReachabilityEvidence(methodsSlice: Object, components?: Object[], options?: {
    srcPath?: string;
}): number;
/**
 * Map a dosai methods slice to per-purl occurrence evidence.
 *
 * Extracts source locations, imported modules, and called methods from the
 * Dependencies and PackageReachability sections of the slice.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @param {number} [options.reportBytes] Size of the report file, which bounds the evidence
 *        the report may add (see createDosaiEvidenceBudget)
 * @param {string} [options.reportFile] Report file, named when evidence is left out
 * @returns {Object} Object with purlLocationMap, purlModulesMap, and purlMethodsMap keyed by purl
 */
export declare function collectDosaiPurlEvidence(methodsSlice: Object, components?: Object[], options?: {
    srcPath?: string;
    reportBytes?: number;
    reportFile?: string;
}): Object;
/**
 * Extract data-flow call frames per component purl from a dosai data-flow result.
 *
 * Frames are derived from slice and PackageReachability node ids, and grouped
 * under every purl referenced by each flow (source, sink, and intermediate).
 *
 * @param {Object} dataFlowResult Parsed dosai data-flow slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @returns {Object} Map of canonical purl to arrays of call-stack frame objects
 */
export declare function collectDosaiDataFlowFrames(dataFlowResult: Object, components?: Object[], options?: {
    srcPath?: string;
}): Object;
/**
 * Consume dosai's AiComponents[] inventory (schema 4.0.0): model identifiers,
 * on-disk model artifacts with hashes, MCP tools, prompts (redacted), and agents
 * become CycloneDX machine-learning-model / data components with modelCard data.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Array} [components] Component list to mutate in place
 * @returns {Array} The updated component list
 */
export declare function collectDosaiAiComponents(methodsSlice: Object, components?: any[]): any[];
/**
 * Consume dosai's first-class Services[] inventory (schema 4.0.0) directly: richer
 * than deriving services from ApiEndpoints alone — stable bom-refs, trust zones,
 * data classifications, providers, and per-service evidence occurrences.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object} [servicesMap] Map of service key to service definition, mutated in place
 * @returns {Object} The updated services map
 */
export declare function collectDosaiServiceComponents(methodsSlice: Object, servicesMap?: Object): Object;
/**
 * Writes the call stack and the exposing routes of dosai's crypto components.
 *
 * The routes are the ones dosai says reach each record, so they need only the
 * crypto report. A call stack needs the call graph of the methods report: it
 * is the shortest path of resolved calls from an entry point to the method
 * that holds the record. The occurrence of an operation is also given the API
 * it calls as its symbol.
 *
 * @param {Map<string, Object>} componentsByRef Crypto components by bom-ref
 * @param {Map<string, string>} componentRefByDosaiId bom-ref of each dosai record
 * @param {Object} cryptoReport Parsed dosai crypto report
 * @param {Object} [methodsReport] Parsed dosai methods report
 * @returns {void}
 */
export declare function applyDosaiCryptoReach(componentsByRef: Map<string, Object>, componentRefByDosaiId: Map<string, string>, cryptoReport: Object, methodsReport?: Object): void;
/**
 * Infer service and endpoint definitions from a dosai methods slice.
 *
 * Sanitizes API endpoint routes, derives stable service names, and records
 * `cdx:dosai:*` properties (http method, auth requirements, claim counts) per
 * service in the supplied map, mutating it in place.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object} [servicesMap] Map of service name to service definition, mutated in place
 * @returns {Object} The updated services map
 */
export declare function collectDosaiServicesFromMethods(methodsSlice: Object, servicesMap?: Object): Object;
/**
 * Normalize a services map into a sorted array of CycloneDX service objects.
 *
 * This is where evinse's service maps — dosai, golem, kosi, scalasem, an
 * OpenAPI document, and the atom usage and type detectors — become
 * `services[]`, so it is also where every endpoint is percent-encoded into the
 * iri-reference CycloneDX requires. The collectors keep the readable template
 * (`/users/{id}`); the BOM gets `/users/%7Bid%7D`.
 *
 * @param {Object} [servicesMap] Map of service name to service definition with Set-backed endpoints
 * @returns {Object[]} Array of service objects with sorted endpoint arrays and properties
 */
export declare function normalizeDosaiServiceMap(servicesMap?: Object): Object[];
//# sourceMappingURL=dosai.d.ts.map