/**
 * Option groups that cdxgen reads without owning them.
 */

/**
 * The options of evinse that cdxgen hands to the evidence phase of its own
 * runs, such as those of golem and rusi.
 */
export const EVINSE_PASS_THROUGH = Object.freeze([
  "with-data-flow",
  "with-reachables",
  "with-deep-jar-collector",
  "skip-maven-collector",
  "annotate",
  "force",
  "golem-command",
  "golem-callgraph",
  "golem-dataflow",
  "golem-dataflow-callgraph",
  "golem-dataflow-patterns",
  "golem-dataflow-pattern-packs",
  "golem-dataflow-max-slices",
  "golem-dataflow-workers",
  "golem-dataflow-large-repo-functions",
  "golem-dataflow-max-function-instructions",
  "golem-dataflow-max-trace-nodes",
  "golem-dataflow-max-trace-edges",
  "golem-dataflow-skip-generated",
  "golem-dataflow-skip-tests",
  "golem-max-procs",
  "golem-memory-limit",
  "golem-progress",
  "golem-patterns",
  "golem-tags",
  "golem-overlay",
  "golem-mod",
  "golem-goexperiment",
  "golem-tests",
  "golem-include-stdlib",
  "golem-cgo",
  "golem-memory-safety",
  "rusi-command",
  "rusi-mode",
  "rusi-backend",
  "rusi-toolchain",
  "rusi-callgraph",
  "rusi-dataflow",
  "rusi-patterns",
  "rusi-deps",
  "rusi-memory-safety",
]);

/** The options of EVINSE_PASS_THROUGH whose values cdxgen checks itself. */
const CHECKED_PASS_THROUGH = new Set(["golem-mod"]);

/**
 * Copy option definitions without their defaults and choices, so that declaring
 * them changes neither a value nor what is accepted. The options in
 * CHECKED_PASS_THROUGH, which cdxgen reads too, keep their choices.
 *
 * @param {Record<string, object>} definitions Option definitions by name
 * @param {readonly string[]} names Options to copy
 * @returns {Record<string, object>} The copied definitions
 */
export function passThrough(definitions, names) {
  const copies = {};
  for (const name of names) {
    const definition = definitions[name];
    if (definition) {
      const { choices, default: _default, ...rest } = definition;
      copies[name] = {
        ...rest,
        ...(choices && CHECKED_PASS_THROUGH.has(name) && { choices }),
        topic: "analysis",
      };
    }
  }
  return copies;
}

/** Options of dynamic tracing that `cdxgen -t dynamic` reads. */
const TRACE_OPTIONS = {
  "trace-cmd": ["string", "Command to run and trace."],
  "trace-working-dir": ["string", "Working directory of the traced command."],
  "trace-period": ["number", "Stop tracing after this many seconds."],
  "trace-timeout-ms": ["number", "Trace timeout in milliseconds."],
  "trace-max-processes": ["number", "Maximum processes in the sandbox."],
  "trace-crypto": ["boolean", "Trace cryptographic libraries."],
  "trace-crypto-probe-mode": ["string", "tls-only or operations."],
  "trace-exec": ["boolean", "Log every child process."],
  "trace-dry-run": ["boolean", "Deny every write and network connection."],
  "trace-strict": ["boolean", "Treat sandbox setup warnings as errors."],
  "trace-disable-network": ["boolean", "Disable network in the sandbox."],
  "trace-enable-diff": ["boolean", "Track filesystem changes."],
  "trace-block-fork": ["boolean", "Prevent the command from forking."],
  "trace-block-interpreters": ["boolean", "Block exempted interpreters."],
  "trace-deny-persistence-writes": [
    "boolean",
    "Deny writes to persistence locations.",
  ],
  "trace-private-tmp": ["boolean", "Use private temporary directories."],
  "trace-protect-home": ["string", "Isolate the home directory."],
  "trace-proxy-egress": ["boolean", "Route traffic through the egress proxy."],
  "trace-allow-loopback": ["boolean", "Allow loopback connections."],
  "trace-allow-hidden": ["boolean", "Allow hidden files."],
  "trace-policy": ["string", "Named safer-exec ecosystem policy."],
  "trace-policy-file": ["string", "safer-exec JSON policy file."],
};

/**
 * The tracing options that `cdxgen -t dynamic` reads. The tracebom command is
 * the documented interface for them.
 *
 * @returns {Record<string, object>} Option definitions by name
 */
export function traceOptions() {
  return Object.fromEntries(
    Object.entries(TRACE_OPTIONS).map(([name, [type, description]]) => [
      name,
      { type, description: `${description} See tracebom.`, topic: "tracing" },
    ]),
  );
}

/**
 * The options that every command has for what it shows while it runs.
 *
 * @returns {Record<string, object>} Option definitions by name
 */
export function consoleOptions() {
  return {
    verbose: {
      count: true,
      description:
        "Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE)",
      topic: "general",
    },
    quiet: {
      alias: "q",
      type: "boolean",
      default: false,
      description:
        "Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent)",
      topic: "general",
    },
    progress: {
      type: "boolean",
      default: true,
      description:
        "Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS)",
      topic: "general",
    },
    plain: {
      type: "boolean",
      description:
        "One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN)",
      topic: "general",
    },
    color: {
      description:
        "When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR)",
      choices: ["auto", "always", "never"],
      default: "auto",
      topic: "general",
    },
    "log-format": {
      description:
        "Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT)",
      choices: ["text", "json"],
      default: "text",
      topic: "general",
    },
  };
}
