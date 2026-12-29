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

import { dirname, resolve } from "node:path";
import process from "node:process";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { safeExistsSync, safeMkdirSync, safeWriteSync } from "../core/fs.js";
import {
  currentPackagePolicy,
  findPublicRegistry,
} from "../core/packagePolicy.js";
import { CDXGEN_VERSION } from "../core/state.js";
import { ui } from "../core/ui.js";

/**
 * Exit status of a `strict` run that skipped a package tool or refused a
 * request.
 */
export const INTERNAL_POLICY_EXIT_CODE = 6;

/** The version of the report format, `data/egress-report.schema.json`. */
export const EGRESS_REPORT_VERSION = 1;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const sum = (values) => values.reduce((total, count) => total + count, 0);

/** The hosts that may be named, and how many requests went to the others. */
function describeHosts(counts, policy) {
  const hosts = [];
  const others = [];
  for (const [host, count] of Object.entries(counts)) {
    const registry = findPublicRegistry(host);
    const loopback = LOOPBACK_HOSTS.has(host);
    if ((registry || loopback) && !(loopback && policy?.isTrustedHost(host))) {
      hosts.push({
        host,
        label: registry ? registry.ecosystem : "loopback",
        count,
      });
    } else {
      others.push(count);
    }
  }
  hosts.sort((a, b) => a.host.localeCompare(b.host));
  return { hosts, otherHosts: { hosts: others.length, count: sum(others) } };
}

/**
 * The skipped and refused counts that fail a `strict` run.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {{skippedTools: number, refusedRequests: number}|undefined}
 *   Undefined when the run does not fail
 */
export function strictViolation(summary) {
  if (summary.level !== "strict" || !(summary.active || summary.registryOnly)) {
    return undefined;
  }
  const skippedTools = sum(
    summary.tools
      .filter((tool) => ["unsafe", "unconfinable"].includes(tool.verdict))
      .map((tool) => tool.count),
  );
  const refusedRequests = summary.refused.total;
  return skippedTools || refusedRequests
    ? { skippedTools, refusedRequests }
    : undefined;
}

/**
 * The sentence that says why `strict` failed a run.
 *
 * @param {{skippedTools: number, refusedRequests: number}} violation
 * @returns {string}
 */
export function strictMessage({ skippedTools, refusedRequests }) {
  return `Internal package policy strict: ${skippedTools} package tool run(s) skipped and ${refusedRequests} request(s) refused, so the BOM may be incomplete.`;
}

/**
 * Whether the policy did anything the reader should know of. The default level
 * stays silent when it withheld, skipped and refused nothing.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {boolean}
 */
export function hasPolicyResult(summary) {
  if (!summary.active && !summary.registryOnly) {
    return false;
  }
  return (
    summary.registryOnly ||
    summary.level !== "safe" ||
    summary.suppressed.total > 0 ||
    summary.refused.total > 0 ||
    summary.tools.some((tool) =>
      ["unsafe", "made-safe", "unconfinable"].includes(tool.verdict),
    )
  );
}

/**
 * The one line printed at the end of a run that has patterns.
 *
 * @param {Object} summary `policy.summary()`
 * @returns {string}
 */
export function summaryLine(summary) {
  const toolCount = (verdict) =>
    sum(
      summary.tools
        .filter((tool) => tool.verdict === verdict)
        .map((tool) => tool.count),
    );
  // Under metadata-only an unsafe tool runs.
  const unsafe =
    summary.level === "metadata-only" ? "run although unsafe" : "skipped";
  const line = `Internal packages (${summary.level}): ${summary.suppressed.total} lookup(s) withheld, ${toolCount("unsafe")} package tool run(s) ${unsafe}, ${toolCount("made-safe")} made safe, ${summary.refused.total} request(s) refused.`;
  if (!summary.registryOnly) {
    return line;
  }
  const reasons = [
    ...new Set(summary.tools.map((tool) => tool.reason).filter(Boolean)),
  ];
  return `${line} ${toolCount("unconfinable")} run(s) skipped because they could not be confined${reasons.length ? ` (${reasons.join("; ")})` : ""}.`;
}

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
export function buildEgressReport(
  summary,
  { command = "cdxgen", policy, exitCode, requests } = {},
) {
  return {
    reportVersion: EGRESS_REPORT_VERSION,
    cdxgenVersion: CDXGEN_VERSION,
    command,
    ...(exitCode === undefined ? {} : { exitCode }),
    ...(requests === undefined ? {} : { serverRequests: requests }),
    policy: {
      level: summary.level,
      active: summary.active,
      detect: summary.detect,
      patternCounts: summary.patternCounts,
      invalidDetectedPatterns: summary.invalidDetectedPatterns,
      trustedHostCount: summary.trustedHostCount,
      ...(summary.registryOnly ? { registryOnly: true } : {}),
    },
    requests: {
      total: sum(Object.values(summary.requests)),
      ...describeHosts(summary.requests, policy),
    },
    suppressed: summary.suppressed,
    refused: {
      total: summary.refused.total,
      byEcosystem: summary.refused.byEcosystem,
      ...describeHosts(summary.refused.byHost, policy),
    },
    tools: summary.tools,
  };
}

const addCounts = (into, from) => {
  for (const [key, count] of Object.entries(from)) {
    into[key] = (into[key] || 0) + count;
  }
  return into;
};

/**
 * Add the counts of one policy to a running total. The level and the pattern
 * counts stay those of the total, which a server takes from the operator.
 *
 * @param {Object} total A `summary()`, changed in place
 * @param {Object} summary Another `summary()`
 * @returns {Object} The total
 */
export function addSummary(total, summary) {
  total.active ||= summary.active;
  if (summary.registryOnly) {
    total.registryOnly = true;
  }
  total.invalidDetectedPatterns += summary.invalidDetectedPatterns;
  total.trustedHostCount = Math.max(
    total.trustedHostCount,
    summary.trustedHostCount,
  );
  for (const key of ["suppressed", "refused"]) {
    total[key].total += summary[key].total;
    for (const [name, counts] of Object.entries(summary[key])) {
      if (name !== "total") {
        addCounts(total[key][name], counts);
      }
    }
  }
  for (const tool of summary.tools) {
    const known = total.tools.find(
      (entry) =>
        entry.tool === tool.tool &&
        entry.verdict === tool.verdict &&
        entry.remediationId === tool.remediationId &&
        entry.reason === tool.reason,
    );
    if (known) {
      known.count += tool.count;
    } else {
      total.tools.push({ ...tool });
    }
  }
  addCounts(total.requests, summary.requests);
  return total;
}

/**
 * Write a report. A failure is printed and does not end the run.
 *
 * @param {string} reportPath Where to write it
 * @param {Object} report From `buildEgressReport`
 * @returns {boolean} True when it was written
 */
export function writeEgressReport(reportPath, report) {
  try {
    const file = resolve(reportPath);
    if (!safeExistsSync(dirname(file))) {
      safeMkdirSync(dirname(file), { recursive: true });
    }
    safeWriteSync(file, `${JSON.stringify(report, null, 2)}\n`);
    return true;
  } catch (err) {
    console.error(
      `Unable to write the egress report (${err?.code || "write error"}).`,
    );
    return false;
  }
}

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
export function reportOnExit(policy, { command, reportPath }) {
  // The working directory of the run may change before it ends.
  const file = reportPath ? resolve(String(reportPath)) : undefined;
  process.once("exit", (code) => {
    const summary = policy.summary();
    let exitCode = process.exitCode || code;
    const violation = strictViolation(summary);
    if (violation) {
      console.error(strictMessage(violation));
      if (!exitCode) {
        exitCode = INTERNAL_POLICY_EXIT_CODE;
        process.exitCode = exitCode;
      }
    }
    if (hasPolicyResult(summary) || DEBUG_MODE || ui.level >= 2) {
      console.error(summaryLine(summary));
    }
    if (file) {
      writeEgressReport(
        file,
        buildEgressReport(summary, { command, policy, exitCode }),
      );
    }
  });
}

/**
 * The operator's `--egress-report` path for commands without that option.
 *
 * @returns {string|undefined}
 */
export function environmentReportPath() {
  return readEnvironmentVariable("CDXGEN_EGRESS_REPORT") || undefined;
}

/**
 * The policy of a command that takes no policy options of its own, built from
 * the environment. An invalid pattern ends the command before it asks anything
 * of anyone.
 *
 * @returns {Object} The policy
 */
export function environmentPolicyOrExit() {
  try {
    return currentPackagePolicy();
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}

/**
 * Start the reporting of a command that takes no policy options of its own,
 * such as `cdx-verify`. Its policy is the one of the environment, which its
 * requests are checked against.
 *
 * @param {string} command Command that runs
 * @returns {Object} The policy
 */
export function startEnvironmentRun(command) {
  const policy = environmentPolicyOrExit();
  reportOnExit(policy, { command, reportPath: environmentReportPath() });
  return policy;
}
