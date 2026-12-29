/**
 * Whether the @cdxgen/safer-exec tracing runtime could be loaded. When false,
 * dynamic tracing cannot run at all, and every trace would otherwise exit 0
 * with a valid but empty BOM, hiding the broken installation (#4378).
 *
 * @returns {boolean} True when the tracing runtime is available
 */
export declare function isSaferExecAvailable(): boolean;
/** The memory limit, in MB, that tracebom asks for when none is given. */
export declare const DEFAULT_TRACE_MAX_MEMORY_MB = 512;
/** The process limit that tracebom asks for when none is given. */
export declare const DEFAULT_TRACE_MAX_PROCESSES = 64;
/** The trace timeout, in milliseconds, that tracebom uses when none is given. */
export declare const DEFAULT_TRACE_TIMEOUT_MS = 60000;
/**
 * How the next traces run for a command that reports on them.
 *
 * @param {Object} [settings] Settings
 * @param {boolean} [settings.passThrough] Give the traced program this
 *   process's input and output instead of discarding what it prints
 * @param {(entry: Object) => void} [settings.onAudit] Called for every audit
 *   entry while the program runs
 */
export declare function configureTraceRun(settings?: {
    passThrough?: boolean;
    onAudit?: (entry: Object) => void;
}): void;
/**
 * How the last trace ended, beyond what goes into the BOM.
 *
 * @returns {{exitCode: number, timedOut: boolean, programsRun: (number|undefined), denials: (Object[]|null|undefined), denialNote: (string|undefined), engineError: boolean, libraryTracingDenied: boolean, dryRunNotCaptured: boolean}|undefined}
 *   Undefined when no trace has finished
 */
export declare function getTraceReport(): {
    exitCode: number;
    timedOut: boolean;
    programsRun: (number | undefined);
    denials: (Object[] | null | undefined);
    denialNote: (string | undefined);
    engineError: boolean;
    libraryTracingDenied: boolean;
    dryRunNotCaptured: boolean;
} | undefined;
/**
 * The limits tracebom asks the sandbox for when neither the user nor a
 * safer-exec policy sets them. A strict run is refused when a limit it asks
 * for cannot be applied, which happens with a memory limit on Apple silicon
 * and with any resource limit in a container without systemd, so it gets no
 * default memory or process limit. The timeout works everywhere and is kept.
 *
 * @param {Object} [requested] - What the user asked for
 * @param {boolean} [requested.strict] - Whether the run is strict
 * @param {number} [requested.maxMemoryMB] - Memory limit in MB, if given
 * @param {number} [requested.maxProcesses] - Process limit, if given
 * @returns {{defaults: {maxMemoryMB?: number, maxProcesses?: number, timeoutMs: number}, note: string|undefined}}
 *   The defaults, and the line that tells the user which of them a strict run
 *   left out
 */
export declare function defaultSandboxLimits({ strict, maxMemoryMB, maxProcesses, }?: {
    strict?: boolean;
    maxMemoryMB?: number;
    maxProcesses?: number;
}): {
    defaults: {
        maxMemoryMB?: number;
        maxProcesses?: number;
        timeoutMs: number;
    };
    note: string | undefined;
};
/**
 * Parses a command string into command and arguments array.
 * @param {string} cmdStr - Command string to parse
 * @returns {{cmd: string, args: string[]}} Parsed command and arguments
 */
export declare function parseCommand(cmdStr: string): {
    cmd: string;
    args: string[];
};
/**
 * Custom cdxgen resolver for @cdxgen/safer-exec binary dependency.
 * Validates existence and ensures executable permissions to prevent EACCES issues.
 *
 * @returns {string|undefined} Path to the resolved binary or undefined if not found
 */
export declare function resolveSaferExecBinary(): string | undefined;
/**
 * Executes a command under safer-exec tracing and returns an array of loaded library paths
 * and collected HTTP access entries.
 *
 * @param {string} commandStr - Command to execute and trace
 * @param {string} [workingDir] - Working directory for the command
 * @param {Object} [options] - Additional sandbox options
 * @param {string[]} [options.readPaths] - Extra filesystem read paths merged with READ_PATHS
 * @param {string[]} [options.writePaths] - Sandbox write paths (default: [tmpdir()])
 * @param {number} [options.maxMemoryMB] - Max memory in MB, not requested when omitted
 * @param {number} [options.maxCPUCores] - Max CPU cores as fractional number
 * @param {number} [options.maxProcesses] - Max process count, not requested when omitted
 * @param {number} [options.timeoutMs] - Trace timeout in ms, not requested when omitted
 * @param {{maxMemoryMB?: number, maxProcesses?: number, timeoutMs?: number}} [options.defaultLimits] - Limits that a policy and the options above replace
 * @param {boolean} [options.disableNetwork] - Disable network in sandbox (default: true)
 * @param {boolean} [options.traceHTTPURLs] - Enable eBPF-based HTTP URL tracing (Linux only)
 * @param {number} [options.tracePeriod] - Stop tracing after N seconds (for long-running commands)
 * @param {boolean} [options.sanitizeEnv] - Strip sensitive env vars before sandboxed execution
 * @param {boolean} [options.enableDiff] - Enable filesystem mutation diffing
 * @param {boolean} [options.strict] - Treat sandbox setup warnings as hard errors
 * @param {string[]} [options.allowHosts] - Hostnames to allow network access to
 * @param {number[]} [options.allowPorts] - TCP ports to allow
 * @param {string[]} [options.allowUrls] - URL-based allow rules (Linux, requires traceHTTPURLs)
 * @param {boolean} [options.blockFork] - Prevent forking new processes
 * @param {boolean} [options.traceExec] - Log every child process spawned
 * @param {string[]} [options.allowExec] - Executables the command is allowed to run
 * @param {string[]} [options.blockExec] - Executables to block from running
 * @param {boolean} [options.proxyEgress] - Route egress through safer-exec's hostname-pinning proxy (network stays enabled; only allowHosts are reachable)
 * @param {boolean} [options.allowLoopback] - Allow loopback connections
 * @param {boolean} [options.dryRun] - Deny every filesystem and network side effect and collect a dry-run report
 * @param {string} [options.policy] - Named safer-exec ecosystem policy (npm, pypi, maven, ...)
 * @param {string} [options.policyFile] - Path to a safer-exec JSON policy file
 * @param {boolean} [options.blockInterpreters] - Block interpreters with sandbox or task-port exemptions (macOS)
 * @param {boolean} [options.denyPersistenceWrites] - Deny writes to auto-execution and persistence locations
 * @param {boolean} [options.privateTmp] - Private tmpfs /tmp and /var/tmp (Linux)
 * @param {string} [options.protectHome] - Home isolation: read-only, tmpfs, or off (Linux)
 * @returns {Promise<{libPaths: string[], httpAccessEntries: Object[], cryptoEntries?: Object[], cryptoComponents?: Object[], cryptoResult?: Object, egressEntries?: Object[], dryRunSummary?: Object}>} Collected libraries, HTTP URLs, crypto observations, proxy egress decisions, and the dry-run summary
 * @throws {Error} When the @cdxgen/safer-exec tracing runtime is not installed
 *   (for example after pruning it from a standalone payload), or when the
 *   trace itself fails, since the BOM would otherwise silently be empty
 */
export declare function executeAndTrace(commandStr: string, workingDir?: string, options?: {
    readPaths?: string[];
    writePaths?: string[];
    maxMemoryMB?: number;
    maxCPUCores?: number;
    maxProcesses?: number;
    timeoutMs?: number;
    defaultLimits?: {
        maxMemoryMB?: number;
        maxProcesses?: number;
        timeoutMs?: number;
    };
    disableNetwork?: boolean;
    traceHTTPURLs?: boolean;
    tracePeriod?: number;
    sanitizeEnv?: boolean;
    enableDiff?: boolean;
    strict?: boolean;
    allowHosts?: string[];
    allowPorts?: number[];
    allowUrls?: string[];
    blockFork?: boolean;
    traceExec?: boolean;
    allowExec?: string[];
    blockExec?: string[];
    proxyEgress?: boolean;
    allowLoopback?: boolean;
    dryRun?: boolean;
    policy?: string;
    policyFile?: string;
    blockInterpreters?: boolean;
    denyPersistenceWrites?: boolean;
    privateTmp?: boolean;
    protectHome?: string;
}): Promise<{
    libPaths: string[];
    httpAccessEntries: Object[];
    cryptoEntries?: Object[];
    cryptoComponents?: Object[];
    cryptoResult?: Object;
    egressEntries?: Object[];
    dryRunSummary?: Object;
}>;
/**
 * Formats the safer-exec engine messages carried in result.messages. Those
 * records arrive over a private report channel, so a traced command cannot
 * forge them by printing look-alike lines to stderr. Warnings are rebuilt as
 * "safer-exec: warning: ..." lines, de-duplicated, and every error record is
 * kept in order, each rebuilt as a "safer-exec: ..." line, so no failure is
 * dropped when the engine reports more than one. Records at a level this
 * build does not know are relayed as warnings rather than dropped silently.
 * Info records are ignored, since they include the sandboxed process's own
 * exit notice. Control characters in the message text are escaped, because
 * that text can interpolate second-order data such as config paths and
 * environment variable names.
 *
 * @param {{level: string, text: string}[]} messages Engine messages from a safer-exec run
 * @returns {{warnings: string[], error: string|undefined}} Unique engine warnings, and the engine's error if any
 */
export declare function engineMessages(messages: {
    level: string;
    text: string;
}[]): {
    warnings: string[];
    error: string | undefined;
};
/**
 * Extracts the egress proxy's decisions from a safer-exec audit log.
 * "proxy-connect" targets are "host:port"; "proxy-violation" targets are
 * "CONNECT host:port" or "METHOD http://host[:port]/path". Only the authority
 * is kept, never a path or query.
 *
 * @param {Object[]} auditLog - safer-exec audit entries
 * @returns {{host: string, port: number, protocol: string, decision: string}[]} Unique egress decisions
 */
export declare function parseEgressEntries(auditLog: Object[]): {
    host: string;
    port: number;
    protocol: string;
    decision: string;
}[];
/**
 * Groups HTTP access entries into a CycloneDX services-ready map.
 * Each unique (host, port, protocol) combination becomes a service.
 *
 * @param {Object[]} httpAccessEntries - Collected HTTP access entries
 * @returns {Object.<string, { endpoints: Set<string>, properties: Object[] }>} Services map
 */
export declare function groupHttpEntriesToServices(httpAccessEntries: Object[]): Record<string, {
    endpoints: Set<string>;
    properties: Object[];
}>;
//# sourceMappingURL=traceRunner.d.ts.map