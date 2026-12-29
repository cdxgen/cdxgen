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
import {
  environmentReportPath,
  reportOnExit,
} from "../lib/cli/egressReport.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { INTERNAL_PACKAGE_OPTIONS } from "../lib/core/internalPackageOptions.js";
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
import { logProgressRecords } from "../lib/validator/reporters/verdict.js";

const args = yargs(hideBin(process.argv))
  .option("bom", {
    description: "Path to a CycloneDX JSON BOM file.",
    type: "string",
  })
  .option("bom-dir", {
    description: "Directory containing one or more CycloneDX JSON BOM files.",
    type: "string",
  })
  .option("workspace-dir", {
    description:
      "Optional directory to reuse git clones for purl-to-source enrichment. With --direct-bom-audit, the git history under this directory is also read for AI provenance.",
    type: "string",
  })
  .option("reports-dir", {
    description:
      "Optional directory to store generated per-purl SBOMs and findings.",
    type: "string",
  })
  .option("direct-bom-audit", {
    default: false,
    description:
      "Evaluate audit rules directly against the supplied BOM(s) instead of running only the predictive dependency audit.",
    type: "boolean",
  })
  .option("ai-provenance", {
    default: true,
    description:
      "Detect AI/LLM/agent authorship and tool-use signals during audit. Enabled by default. Pass --no-ai-provenance to disable.",
    type: "boolean",
  })
  .option("git-ai-notes-ref", {
    type: "string",
    default: "refs/notes/ai",
    description:
      "Git notes reference path for git-ai line-level attribution. AI human-oversight / process-rigor evaluation runs automatically alongside AI provenance. Set GITHUB_TOKEN / GITLAB_TOKEN to enrich with pull/merge request review data.",
  })
  .option("rules-dir", {
    description:
      "Directory containing additional YAML audit rules (merged with built-in). Applies to direct BOM audit and predictive child-SBOM rule evaluation.",
    type: "string",
  })
  .option("report", {
    choices: ["console", "json", "sarif", "markdown"],
    default: "console",
    description: "Output format.",
  })
  .option("report-file", {
    alias: "o",
    description: "Write the report to this file. Defaults to stdout.",
    type: "string",
  })
  .option("categories", {
    description:
      "Comma-separated rule categories. In predictive mode this applies to generated child SBOMs (default: ai-agent, ci-permission, dependency-source, package-integrity). In direct BOM audit mode it applies to the supplied BOM(s) themselves (default: obom-runtime for OBOMs, all categories otherwise).",
    type: "string",
  })
  .option("min-severity", {
    choices: ["low", "medium", "high", "critical"],
    default: "low",
    description:
      "Minimum final target severity to include in console, SARIF or markdown output.",
    type: "string",
  })
  .option("fail-severity", {
    choices: ["low", "medium", "high", "critical"],
    default: "high",
    description:
      "Exit with code 3 when any target reaches this final severity or above.",
    type: "string",
  })
  .option("max-targets", {
    description:
      "Optional safety limit for the number of unique npm/PyPI purls to analyze.",
    type: "number",
  })
  .option("scope", {
    choices: ["all", "required"],
    default: "all",
    description:
      "Target selection scope. Use 'required' to scan only components with CycloneDX scope=required (missing scope is treated as required).",
    type: "string",
  })
  .option("include-trusted", {
    default: false,
    description:
      "Include packages already marked with trusted publishing metadata in predictive audit target selection.",
    type: "boolean",
  })
  .option("only-trusted", {
    default: false,
    description:
      "Restrict predictive audit target selection to packages marked with trusted publishing metadata.",
    type: "boolean",
  })
  .option("prioritize-direct-runtime", {
    default: true,
    description:
      "Prioritize direct runtime dependencies ahead of optional, development-only, or platform-specific transitive packages during target selection.",
    type: "boolean",
  })
  .option("allowlist-file", {
    description:
      "Optional JSON array or newline-delimited file of purl prefixes to exclude from predictive audit target selection in addition to the built-in well-known allowlist.",
    type: "string",
  })
  .option("private-namespace", {
    description:
      "Comma-separated private package namespaces or name prefixes; repeat the option to add more. An npm scope (@acme, or acme for a scoped package) matches that scope exactly; other names match exactly or at a -, _, . or / boundary, PyPI names after PEP 503 normalisation and Cargo names with _ read as -. In direct BOM audit mode the public registry is asked about each matching name and one it holds is reported as a dependency-confusion finding. Predictive mode only marks the matching components and counts them in its summary; it does not ask the public registries, so it reports no finding for them.",
    type: "string",
  })
  .option("fetch-registry-metadata", {
    default: false,
    description:
      "Direct BOM audit mode: look the BOM's npm, PyPI and Cargo components up in their registries before the rules run, so the rules that read registry metadata (deprecation, yanked releases, missing versions, package age) can evaluate a BOM generated without it. Makes network requests; ignored with --offline.",
    type: "boolean",
  })
  .option("offline", {
    default: false,
    description:
      "Run without any network access. Direct BOM audit mode skips the registry lookups, the OCI registry probes and the forge API requests of AI oversight, and still reads the local git history for AI provenance; predictive mode plans its targets and reports every target as skipped with the reason.",
    type: "boolean",
  })
  .option("time-budget-minutes", {
    description:
      "Stop starting new work once this many minutes have passed since the run began. The clock covers the registry lookups too. Predictive mode reports the targets it did not start as skipped and skips default-branch rechecks; direct BOM audit mode skips the remaining registry and public-registry lookups. The summary sets timeBudgetExhausted and counts what was cut.",
    type: "number",
  })
  .option("skip-default-branch-recheck", {
    default: false,
    description:
      "Skip rechecking critical/high findings against the default branch to detect issues already fixed upstream.",
    type: "boolean",
  })
  .option("policy", {
    default: "nist-ir-8547",
    description:
      "Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default) or cnsa-2.0. The profile selects which pack rules apply; every other category is unaffected.",
    type: "string",
    choices: ["nist-ir-8547", "cnsa-2.0"],
  })
  .option("license-policy", {
    description:
      "Path to a license compliance policy YAML file. Evaluates every component license in the BOM(s) and reports prohibited and warning-level violations as a separate table. Error-level (prohibited) violations cause a non-zero exit.",
    type: "string",
  })
  .option("introspect", {
    description:
      "Include a build-fidelity introspection verdict for each audited BOM. The BOM was not generated by this run, so the verdict rests on BOM structure alone.",
    type: "boolean",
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
  .option(
    "internal-package-prefix",
    INTERNAL_PACKAGE_OPTIONS["internal-package-prefix"],
  )
  .option(
    "internal-package-prefix-file",
    INTERNAL_PACKAGE_OPTIONS["internal-package-prefix-file"],
  )
  .option("internal-registry", INTERNAL_PACKAGE_OPTIONS["internal-registry"])
  .option(
    "internal-package-policy",
    INTERNAL_PACKAGE_OPTIONS["internal-package-policy"],
  )
  .option(
    "internal-package-detect",
    INTERNAL_PACKAGE_OPTIONS["internal-package-detect"],
  )
  .option(
    "internal-registry-only",
    INTERNAL_PACKAGE_OPTIONS["internal-registry-only"],
  )
  .option("egress-report", INTERNAL_PACKAGE_OPTIONS["egress-report"])
  .option("quiet", {
    alias: "q",
    type: "boolean",
    description: "Show errors only, apart from the report.",
  })
  .option("verbose", {
    count: true,
    description:
      "Show more detail, including the full tables of the console report.",
  })
  .option("progress", {
    type: "boolean",
    default: true,
    description: "Live progress. Pass --no-progress for static lines.",
  })
  .option("plain", {
    type: "boolean",
    description: "One line per event and nothing redrawn.",
  })
  .option("color", {
    choices: ["auto", "always", "never"],
    default: "auto",
    description: "When to colour the output.",
  })
  .option("log-format", {
    choices: ["text", "json"],
    default: "text",
    description: "Format of the messages on the diagnostic stream.",
  })
  .completion("completion", "Generate bash/zsh completion")
  .epilogue("for documentation, visit https://cdxgen.github.io/cdxgen")
  .scriptName("cdx-audit")
  .version(retrieveCdxgenVersion())
  .help()
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// Standard output carries the report and nothing else.
const commandUi = setupCommandUi(args);
logProgressRecords(commandUi);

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
