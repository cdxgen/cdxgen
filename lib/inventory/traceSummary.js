/**
 * What tracebom says before a trace and after it: the command and its limits,
 * what was recorded, what the sandbox refused and why the trace may be
 * incomplete. No argument value of the traced command is repeated, since any
 * of them can be a secret.
 */

import { toolDisplayName } from "../core/progress.js";
import { parseCommand } from "./traceRunner.js";

const MAX_LISTED = 8;

const list = (values) => {
  const unique = [...new Set(values)];
  const shown = unique.slice(0, MAX_LISTED).join(", ");
  return unique.length > MAX_LISTED
    ? `${shown} and ${unique.length - MAX_LISTED} more`
    : shown;
};

const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

/**
 * The name of a traced command without its argument values.
 *
 * @param {string} commandStr Command line given to `--cmd`
 * @returns {string} Such as `npm install (+2 arguments)`
 */
export function describeCommand(commandStr) {
  const { cmd, args } = parseCommand(`${commandStr ?? ""}`);
  const name = toolDisplayName(cmd, args) || "command";
  const hidden = args.length - (name.includes(" ") ? 1 : 0);
  return hidden > 0 ? `${name} (+${plural(hidden, "argument")})` : name;
}

/**
 * The line printed before the traced command starts.
 *
 * @param {Object} options tracebom's trace options
 * @returns {string} Command, limits and what the sandbox allows
 */
export function describeSandbox(options) {
  const defaults = options.traceDefaultLimits || {};
  const memory = options.traceMaxMemoryMB ?? defaults.maxMemoryMB;
  const processes = options.traceMaxProcesses ?? defaults.maxProcesses;
  const timeout = options.traceTimeoutMs ?? defaults.timeoutMs;
  const limits = [];
  if (memory > 0) {
    limits.push(`${memory} MB of memory`);
  }
  if (processes > 0) {
    limits.push(`${processes} process${processes === 1 ? "" : "es"}`);
  }
  if (options.tracePeriod > 0) {
    limits.push(`stopped after ${options.tracePeriod} s`);
  } else if (timeout > 0) {
    limits.push(`timeout ${Math.round(timeout / 1000)} s`);
  }
  const allows = [];
  if (options.traceProxyEgress) {
    const hosts = options.traceAllowHosts || [];
    allows.push(
      hosts.length ? `network to ${list(hosts)}` : "no host on the network",
    );
  } else {
    allows.push(options.traceDisableNetwork ? "no network" : "network");
  }
  const writes = options.traceWritePaths || [];
  allows.push(
    writes.length
      ? `writes to ${list(writes)}`
      : "writes to the temporary directory",
  );
  if (options.traceDryRun) {
    allows.splice(0, allows.length, "no writes and no network (dry run)");
  }
  return `Tracing ${describeCommand(options.traceCmd)}. Limits: ${limits.join(", ") || "none"}. The sandbox allows ${allows.join(" and ")}.`;
}

// The option that lets a refused operation through.
function allowingOption(operation, options) {
  const what = `${operation ?? ""}`.toLowerCase();
  if (/connect|network|proxy|http/.test(what)) {
    return "--allow-host";
  }
  if (/bind|listen/.test(what)) {
    return "--allow-listen";
  }
  if (/fork/.test(what)) {
    return options.traceBlockFork ? "removing --block-fork" : undefined;
  }
  if (/exec/.test(what)) {
    return options.traceBlockExec?.length
      ? "removing it from --block-exec"
      : "--allow-exec";
  }
  if (/write|create|unlink|delete|rename|mkdir|chmod/.test(what)) {
    return "--write-paths";
  }
  if (/read|open|stat/.test(what)) {
    return "--read-paths";
  }
  return undefined;
}

/**
 * What the sandbox refused, one sentence for each option that would allow it.
 *
 * @param {Object[]|null|undefined} denials Refusals safer-exec reported
 * @param {Object} options tracebom's trace options
 * @returns {string[]} Sentences
 */
export function describeDenials(denials, options) {
  const byOption = new Map();
  for (const denial of denials || []) {
    const option = allowingOption(denial?.operation, options);
    const target = denial?.path
      ? denial.path
      : denial?.host
        ? `${denial.host}${denial.port ? `:${denial.port}` : ""}`
        : `${denial?.operation ?? "an operation"}`;
    const targets = byOption.get(option) || [];
    targets.push(target);
    byOption.set(option, targets);
  }
  return [...byOption].map(
    ([option, targets]) =>
      `The sandbox refused ${list(targets)}.${option ? ` Allow it with ${option}.` : ""}`,
  );
}

/**
 * Why the trace may not show all that the command does.
 *
 * @param {Object|undefined} report Result of `getTraceReport`
 * @param {Object} options tracebom's trace options
 * @returns {string[]} Reasons, empty when nothing suggests a gap
 */
export function incompleteReasons(report, options) {
  if (!report) {
    return [];
  }
  const reasons = [];
  if (report.timedOut) {
    reasons.push(
      options.tracePeriod > 0
        ? "the command was stopped at the end of --trace-period"
        : "the command reached the --timeout and was stopped",
    );
  } else if (report.exitCode !== 0) {
    reasons.push(`the command failed with code ${report.exitCode}`);
  }
  if (report.engineError) {
    reasons.push("the sandbox reported an error");
  }
  if (report.libraryTracingDenied) {
    reasons.push("library tracing needs an elevated prompt");
  }
  if (report.dryRunNotCaptured) {
    reasons.push("the dry run could not record what was attempted");
  }
  return reasons;
}

function recorded(bomJson) {
  const components = bomJson?.components || [];
  const crypto = (type) =>
    components.filter(
      (component) => component.cryptoProperties?.assetType === type,
    );
  const hosts = [];
  for (const service of bomJson?.services || []) {
    for (const endpoint of service.endpoints || []) {
      try {
        hosts.push(new URL(endpoint).hostname);
      } catch {
        // An endpoint that is not a URL names no host.
      }
    }
  }
  return {
    libraries: components.filter((component) => component.type === "library")
      .length,
    hosts: [...new Set(hosts)],
    tlsVersions: crypto("protocol")
      .map((component) => {
        const version = component.cryptoProperties.protocolProperties?.version;
        return version ? `TLS ${version}` : component.name;
      })
      .filter(Boolean),
    algorithms: crypto("algorithm").map((component) => component.name),
  };
}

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
export function traceFacts({ bomJson, report, options, elapsedMs }) {
  const found = recorded(bomJson);
  const reasons = incompleteReasons(report, options);
  const gaps = describeDenials(report?.denials, options);
  if (report?.denials === null) {
    gaps.push(
      `What the sandbox refused is not known here.${report.denialNote ? ` ${report.denialNote}` : ""}`,
    );
  }
  if (report && report.programsRun === undefined) {
    gaps.push(
      "Child processes were not listed. Add --trace-exec to list them.",
    );
  }
  if (reasons.length) {
    gaps.unshift(`The trace is incomplete: ${reasons.join("; ")}.`);
  }
  const parts = [
    `${found.libraries} librar${found.libraries === 1 ? "y" : "ies"}`,
  ];
  if (report?.programsRun !== undefined) {
    parts.push(`${plural(report.programsRun, "program")} run`);
  }
  parts.push(found.hosts.length ? `hosts ${list(found.hosts)}` : "no hosts");
  if (found.tlsVersions.length) {
    parts.push(list(found.tlsVersions));
  }
  if (found.algorithms.length) {
    parts.push(`algorithms ${list(found.algorithms)}`);
  }
  let ended = "";
  if (report) {
    ended = report.timedOut
      ? " was stopped"
      : ` exited with code ${report.exitCode}`;
  }
  const total =
    (bomJson?.components?.length || 0) + (bomJson?.services?.length || 0);
  return {
    command: "tracebom",
    outcome: reasons.length ? "partial" : total ? "ok" : "empty",
    headline: `${describeCommand(options.traceCmd)}${ended}: ${parts.join(", ")}`,
    total,
    unit: "components and services",
    elapsedMs,
    gaps,
  };
}
