/**
 * Preloaded into the cdxgen process of a case (`node --import`). It writes one
 * line per analyzer process cdxgen starts, with the exit status and whether
 * the report it was asked to write exists. The runner reads these lines to
 * tell a tool that found nothing from a tool that did not run.
 */

import childProcess from "node:child_process";
import { appendFileSync, readFileSync, statSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";

import { toolOf } from "./tools.js";

const logFile = process.env.CBOM_CORPUS_SPAWN_LOG;
const OUTPUT_OPTIONS = new Set(["--o", "--out", "--slice-outfile"]);

function reportState(args) {
  const at = args.findIndex((value) => OUTPUT_OPTIONS.has(value));
  if (at < 0 || !args[at + 1]) {
    return {};
  }
  try {
    if (!statSync(args[at + 1]).size) {
      return { report: "empty" };
    }
  } catch {
    return { report: "missing" };
  }
  try {
    const parsed = JSON.parse(readFileSync(args[at + 1], "utf-8"));
    return { report: "written", degraded: parsed?.stats?.degraded };
  } catch {
    return { report: "unreadable" };
  }
}

if (logFile) {
  const spawnSync = childProcess.spawnSync;
  childProcess.spawnSync = function probed(command, args, ...rest) {
    const result = spawnSync.call(this, command, args, ...rest);
    const list = Array.isArray(args) ? args.map(String) : [];
    const tool = toolOf(String(command), list);
    // Version checks are not analysis runs.
    if (tool && !list.includes("--version") && !list.includes("version")) {
      appendFileSync(
        logFile,
        `${JSON.stringify({
          tool,
          status: result.status,
          signal: result.signal ?? undefined,
          error: result.error?.code,
          ...reportState(list),
        })}\n`,
      );
    }
    return result;
  };
  syncBuiltinESMExports();
}
