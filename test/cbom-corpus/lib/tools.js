/** The analyzers cdxgen starts as processes, and how a run of each is judged. */

import { basename } from "node:path";

export const TOOLS = [
  "atom",
  "dosai",
  "golem",
  "kosi",
  "rusi",
  "trustinspector",
];

const OVERRIDES = {
  atom: "ATOM_CMD",
  dosai: "DOSAI_CMD",
  golem: "GOLEM_CMD",
  kosi: "KOSI_CMD",
  rusi: "RUSI_CMD",
  trustinspector: "TRUSTINSPECTOR_CMD",
};

/** @returns {string|undefined} the analyzer a command line starts */
export function toolOf(command, args = [], env = process.env) {
  for (const [tool, variable] of Object.entries(OVERRIDES)) {
    if (env[variable] && command === env[variable]) {
      return tool;
    }
  }
  const name = basename(command).toLowerCase();
  const found = TOOLS.find((tool) => name.startsWith(tool));
  if (found) {
    return found;
  }
  // atom is started through its Node.js launcher.
  return args.some((value) =>
    value.replaceAll("\\", "/").includes("/@appthreat/atom/"),
  )
    ? "atom"
    : undefined;
}

/**
 * Why the run of a case does not count, or undefined when every analyzer the
 * case needs ran to completion.
 *
 * @param {string[]} required analyzers the case needs
 * @param {Object[]} invocations lines the probe wrote
 */
export function notRunReason(required = [], invocations = []) {
  const reasons = [];
  for (const tool of required) {
    const runs = invocations.filter((entry) => entry.tool === tool);
    if (!runs.length) {
      reasons.push(`${tool} was not started (missing or disabled)`);
      continue;
    }
    for (const run of runs) {
      if (run.error) {
        reasons.push(`${tool} could not be started (${run.error})`);
      } else if (run.signal) {
        reasons.push(`${tool} was killed by ${run.signal}`);
      } else if (run.status !== 0) {
        reasons.push(`${tool} exited with status ${run.status}`);
      } else if (["missing", "empty", "unreadable"].includes(run.report)) {
        reasons.push(`${tool} left a report that is ${run.report}`);
      } else if (run.degraded) {
        reasons.push(`${tool} marked its report as degraded (${run.degraded})`);
      }
    }
  }
  return reasons.length ? [...new Set(reasons)].join("; ") : undefined;
}
