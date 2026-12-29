#!/usr/bin/env node

import "../lib/core/directoryOrder.js";
import "../lib/ecosystems/preflight/index.js";

import { dirname } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import {
  finalizeAuditReport,
  runAudit,
  splitCliList,
  timeBudgetUsageError,
} from "../lib/audit/index.js";
import {
  judgeAuditReport,
  renderAuditJudgement,
  withVerdict,
} from "../lib/audit/judgement.js";
import { createProgressTracker } from "../lib/audit/progress.js";
import { exitOnArgumentProblems } from "../lib/cli/argumentChecks.js";
import {
  environmentReportPath,
  reportOnExit,
} from "../lib/cli/egressReport.js";
import { exitOnHelpRequest } from "../lib/cli/help.js";
import { auditOptions } from "../lib/cli/options/audit.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { reportMessage } from "../lib/core/messages.js";
import { getNoteGroups } from "../lib/core/notes.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../lib/core/packagePolicy.js";
import {
  retrieveCdxgenVersion,
  safeExistsSync,
  safeMkdirSync,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";

exitOnHelpRequest("cdx-audit");

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .options(auditOptions())
  // Named first, so a mistyped option is not reported as a missing one.
  .check((argv) => {
    exitOnArgumentProblems({
      command: "cdx-audit",
      parser: _yargs,
      args: argv,
      positionals: { max: 0 },
    });
    return true;
  })
  .check((argv) => {
    if (!argv.bom && !argv.bomDir) {
      throw new Error("Specify --bom or --bom-dir.");
    }
    if (argv.bom && argv.bomDir) {
      throw new Error("Use either --bom or --bom-dir, not both.");
    }
    if (argv.output && argv.reportFile) {
      throw new Error("Use either --report-file or --output, not both.");
    }
    if (argv.includeTrusted && argv.onlyTrusted) {
      throw new Error(
        "Use either --include-trusted or --only-trusted, not both.",
      );
    }
    const timeBudgetError = timeBudgetUsageError(argv.timeBudgetMinutes);
    if (timeBudgetError) {
      throw new Error(timeBudgetError);
    }
    return true;
  })
  .completion("completion", "Generate bash/zsh completion")
  .epilogue("for documentation, visit https://cdxgen.github.io/cdxgen")
  .scriptName("cdx-audit")
  .version(retrieveCdxgenVersion())
  .help()
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// Standard output carries the report and nothing else.
const commandUi = setupCommandUi(args);

// One policy covers the whole run, built before anything is asked of a
// registry so that a mistake in a pattern stops the run.
// Everything cdx-audit scans is third-party code, so no host that such code
// names is trusted.
let packagePolicy;
try {
  packagePolicy = createPackagePolicy({
    options: {
      internalPackagePrefix: args.internalPackagePrefix,
      internalPackagePrefixFile: args.internalPackagePrefixFile,
      internalRegistry: args.internalRegistry,
      internalPackagePolicy: args.internalPackagePolicy,
      internalPackageDetect: args.internalPackageDetect,
      internalRegistryOnly: args.internalRegistryOnly,
      secureMode: true,
    },
  });
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
reportOnExit(packagePolicy, {
  command: "cdx-audit",
  reportPath: args.egressReport || environmentReportPath(),
});

/**
 * Print or write rendered report output.
 *
 * @param {string} output rendered output
 * @param {string | undefined} outputPath optional file path
 * @returns {void}
 */
function writeOrPrint(output, outputPath) {
  if (!outputPath) {
    process.stdout.write(output);
    return;
  }
  const parentDir = dirname(outputPath);
  if (!safeExistsSync(parentDir)) {
    safeMkdirSync(parentDir, { recursive: true });
  }
  safeWriteSync(outputPath, output);
}

withPackagePolicy(packagePolicy, async () => {
  const startedAt = Date.now();
  const progressTracker = createProgressTracker();
  let summary;
  try {
    const reportFile = args.reportFile || args.output;
    const report = await runAudit({
      aiProvenance: args.aiProvenance,
      gitAiNotesRef: args.gitAiNotesRef,
      allowlistFile: args.allowlistFile,
      bom: args.bom,
      bomDir: args.bomDir,
      categories: splitCliList(args.categories),
      directBomAudit: args.directBomAudit,
      failSeverity: args.failSeverity,
      fetchRegistryMetadata: args.fetchRegistryMetadata === true,
      introspect: args.introspect === true,
      licensePolicy: args.licensePolicy,
      maxTargets: args.maxTargets,
      minSeverity: args.minSeverity,
      offline: args.offline === true,
      onProgress: progressTracker.onProgress,
      prioritizeDirectRuntime: args.prioritizeDirectRuntime,
      policy: args.policy,
      privateNamespace: splitCliList(args.privateNamespace),
      report: args.report,
      reportsDir: args.reportsDir,
      rulesDir: args.rulesDir,
      scope: args.scope === "required" ? "required" : undefined,
      skipDefaultBranchRecheck: args.skipDefaultBranchRecheck,
      timeBudgetMinutes: args.timeBudgetMinutes,
      trusted: args.onlyTrusted
        ? "only"
        : args.includeTrusted
          ? "include"
          : undefined,
      trustedSelectionHelp:
        "Use --include-trusted to include them or --only-trusted to audit just those packages.",
      workspaceDir: args.workspaceDir,
    });
    const finalized = finalizeAuditReport(report, {
      failSeverity: args.failSeverity,
      minSeverity: args.minSeverity,
      report: args.report,
    });
    const judged = judgeAuditReport(report, {
      exitCode: finalized.exitCode,
      failSeverity: args.failSeverity,
      minSeverity: args.minSeverity,
    });
    // A terminal gets the verdict and the findings by rule. A pipe or a file
    // gets the whole report.
    let output = finalized.output;
    if (args.report === "console" && !reportFile && process.stdout.isTTY) {
      output =
        commandUi.level > 1
          ? withVerdict(judged, output, commandUi.theme)
          : renderAuditJudgement(judged, {
              theme: commandUi.theme,
              columns: process.stdout.columns,
              rows: process.stdout.rows,
            });
    }
    progressTracker.stop();
    writeOrPrint(output, reportFile);
    summary = {
      command: "cdx-audit",
      outcome: judged.outcome,
      headline: `${judged.verdict.text}: ${judged.verdict.reason}`,
      figures: judged.figures,
      unit: judged.unit,
      elapsedMs: Date.now() - startedAt,
      notes: getNoteGroups(),
      outputs: reportFile ? [{ label: "Report", path: reportFile }] : [],
    };
    // exitCode instead of process.exit lets a piped stdout write drain before
    // the process ends, and the finally block below still runs.
    process.exitCode = finalized.exitCode;
  } catch (error) {
    progressTracker.stop();
    const message = reportMessage("CDX1153", { reason: error.message });
    // The catalogue bounds a value, so a long error is also printed whole.
    if (!message.what.includes(error.message.replace(/\s+/g, " ").trim())) {
      console.error(error.message);
    }
    summary = {
      command: "cdx-audit",
      outcome: "failed",
      headline: "Not audited: the audit could not run",
      elapsedMs: Date.now() - startedAt,
    };
    // exitCode instead of process.exit lets pending stderr output drain.
    process.exitCode = 1;
  } finally {
    progressTracker.stop();
    if (summary) {
      reportRun(summary);
    }
  }
});
