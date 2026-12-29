#!/usr/bin/env node
import "../lib/core/directoryOrder.js";

import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { exitOnArgumentProblems } from "../lib/cli/argumentChecks.js";
import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { exitOnHelpRequest } from "../lib/cli/help.js";
import { createHBom } from "../lib/cli/index.js";
import { hbomOptions } from "../lib/cli/options/hbom.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { invokedCommandPath } from "../lib/core/invocation.js";
import { thoughtLog } from "../lib/core/logger.js";
import { getNoteGroups } from "../lib/core/notes.js";
import {
  DEBUG_MODE,
  isDryRun,
  retrieveCdxgenVersion,
  safeExistsSync,
  safeMkdirSync,
  safeWriteSync,
  setActivityContext,
  setDryRunMode,
} from "../lib/ecosystems/utils.js";
import { getOutputDirectory } from "../lib/helpers/exportUtils.js";
import {
  formatReadLossNotice,
  loadBomForAnalysis,
  thoughtLogReadLosses,
} from "../lib/inventory/cyclonedx20.js";
import { printActivitySummary } from "../lib/inventory/display.js";
import {
  ensureNoMixedHbomProjectTypes,
  ensureSupportedHbomSpecVersion,
  hasHbomProjectType,
  listHbomCommands,
} from "../lib/inventory/hbom.js";
import {
  getHbomHardwareClassCounts,
  getHbomPrivilegeGuidance,
  getHbomSummary,
} from "../lib/inventory/hbomAnalysis.js";
import {
  importProtobomModule,
  isProtoBomPath,
} from "../lib/inventory/protobomLoader.js";
import { validateBom } from "../lib/validator/bomValidator.js";

function determineHbomCommandName() {
  const invokedScriptName = basename(invokedCommandPath() || "hbom").replace(
    /\.(?:[cm]?js|exe)$/u,
    "",
  );
  return invokedScriptName || "hbom";
}

const hbomCommandName = determineHbomCommandName();

exitOnHelpRequest("hbom", { dryRun: isDryRun }, hbomCommandName);

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .parserConfiguration({
    "boolean-negation": true,
    "greedy-arrays": false,
    "parse-numbers": true,
    "short-option-groups": false,
  })
  .usage("$0 [command] [options]")
  .command(
    "diagnostics",
    "Identify HBOM collector missing-command and permission-denied issues from a live run or an existing HBOM JSON file.",
  )
  .command(
    "commands",
    "Print the native commands HBOM can run on every supported platform as JSON, without running any of them.",
  )
  .options(hbomOptions({ dryRun: isDryRun }))
  .array("type")
  .example([
    ["$0", "Generate an HBOM file for the current host"],
    ["$0 -p", "Print the generated HBOM to stdout"],
    ["$0 --platform linux --arch amd64", "Override target selection"],
    [
      "$0 --privileged --pretty",
      "Enable privileged enrichment: sudo retries on Linux, the elevated-only batch on Windows (run from an administrator prompt)",
    ],
    [
      "$0 diagnostics",
      "Run a live HBOM diagnostic pass and summarize missing commands or permission-sensitive enrichments",
    ],
    [
      "$0 diagnostics --input hbom.json",
      "Summarize missing commands or permission-denied enrichments from an existing HBOM file",
    ],
  ])
  .epilogue(
    "Set CDXGEN_ALLOWED_COMMANDS to a comma-separated list of command names or exact paths to limit the commands HBOM may run. '$0 commands' lists them.",
  )
  .scriptName(hbomCommandName)
  .version(retrieveCdxgenVersion())
  .alias("v", "version")
  .help(false)
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

exitOnArgumentProblems({
  command: hbomCommandName,
  parser: _yargs,
  args: args,
  positionals: { max: 1, commands: ["diagnostics", "commands"] },
});

startEnvironmentRun("hbom");

// stdout carries the payload and nothing else; every diagnostic goes to the
// live region's stream. Without the shim a `--print`/`--json` document shares
// stdout with progress messages and cannot be piped into a parser.
setupCommandUi(args);

if (args.help) {
  console.log(`${retrieveCdxgenVersion()}\n`);
  _yargs.showHelp();
  process.exit(0);
}

const requestedTypes = args.type?.length ? args.type : ["hbom"];
const selectedCommand = `${args._?.[0] ?? "generate"}`;

try {
  ensureNoMixedHbomProjectTypes(requestedTypes);
  ensureSupportedHbomSpecVersion(args.specVersion);
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
if (!hasHbomProjectType(requestedTypes)) {
  console.error(
    `The '${hbomCommandName}' command only supports the 'hbom' or 'hardware' project type.`,
  );
  process.exit(1);
}

const options = {
  arch: args.arch,
  command: selectedCommand,
  commandName: hbomCommandName,
  // yargs turns `--no-command-enrichment` into `commandEnrichment: false` and
  // leaves `noCommandEnrichment` at its default, so forward both spellings.
  commandEnrichment: args.commandEnrichment,
  dryRun: args.dryRun,
  input: args.input ? resolve(args.input) : undefined,
  noCommandEnrichment: args.noCommandEnrichment,
  includeRuntime: args.includeRuntime,
  json: args.json,
  output: resolve(args.output),
  platform: args.platform,
  plistEnrichment: args.plistEnrichment,
  pretty: args.pretty,
  print: args.print,
  privileged: args.privileged,
  exportProto: args.exportProto,
  firmwareImageBoms: args.firmwareImageBoms,
  protoBinFile: resolve(args.protoBinFile),
  projectType: [requestedTypes[0]],
  sensitive: args.sensitive,
  specVersion: args.specVersion,
  strict: args.strict,
  timeout: args.timeout,
  validate: args.validate,
};

setDryRunMode(options.dryRun);
setActivityContext({
  projectType: requestedTypes[0],
  sourcePath: process.cwd(),
});

if (options.dryRun) {
  thoughtLog(
    "HBOM dry-run mode is enabled. I must keep collection read-only, block command enrichment, and avoid filesystem writes.",
  );
}

function groupDiagnosticsByIssue(issue, commandDiagnostics = []) {
  const groupedDiagnostics = new Map();

  for (const entry of commandDiagnostics) {
    if (entry?.issue !== issue) {
      continue;
    }
    const commandName = `${entry.command ?? entry.id ?? "command"}`;
    const hint = `${entry.installHint ?? entry.privilegeHint ?? ""}`.trim();
    const message = `${entry.message ?? ""}`.trim();
    const groupingKey = [commandName, issue, hint, message].join("\u0000");
    const currentEntry = groupedDiagnostics.get(groupingKey) ?? {
      command: commandName,
      count: 0,
      hint: hint || undefined,
      message: message || undefined,
    };
    currentEntry.count += 1;
    groupedDiagnostics.set(groupingKey, currentEntry);
  }

  return [...groupedDiagnostics.values()].sort((firstEntry, secondEntry) =>
    firstEntry.command.localeCompare(secondEntry.command),
  );
}

function buildFormattedDiagnosticLines(groupedEntries = []) {
  return groupedEntries.flatMap((entry) => {
    const headline = `- ${entry.command}${entry.count > 1 ? ` (${entry.count} invocations)` : ""}`;
    const detailParts = [];
    if (entry.message) {
      detailParts.push(entry.message);
    }
    if (entry.hint) {
      detailParts.push(`Hint: ${entry.hint}`);
    }
    if (!detailParts.length) {
      return [headline];
    }
    return [headline, ...detailParts.map((value) => `  ${value}`)];
  });
}

// What the collectors could not read, each with the way to include it.
function describeGaps(summary) {
  const gaps = [];
  const names = (values) => values.join(", ");
  if (summary.permissionDeniedCount) {
    const guidance =
      summary.platform === "darwin"
        ? "Run with sudo to include it."
        : getHbomPrivilegeGuidance(summary.platform);
    gaps.push(
      `${summary.permissionDeniedCount} enrichment(s) need more rights (${names(summary.permissionDeniedCommands)}). ${guidance}`,
    );
  }
  if (summary.missingCommandCount) {
    gaps.push(
      `${summary.missingCommandCount} command(s) are not installed (${names(summary.missingCommands)}).`,
    );
  }
  return gaps;
}

function reportHbomRun(bomJson, startedAt) {
  const summary = getHbomSummary(bomJson);
  const total = summary.componentCount;
  const gaps = describeGaps(summary);
  const followUpCommand = options.print
    ? `${hbomCommandName} diagnostics`
    : `${hbomCommandName} diagnostics --input ${options.output}`;
  let outcome = "ok";
  if (!total) {
    outcome = "empty";
  } else if (summary.actionableDiagnosticCount) {
    outcome = "partial";
  }
  reportRun({
    command: hbomCommandName,
    outcome,
    total,
    unit: "components",
    figures: getHbomHardwareClassCounts(bomJson.components).map((entry) => ({
      label: entry.hardwareClass,
      value: entry.count,
    })),
    elapsedMs: Date.now() - startedAt,
    notes: getNoteGroups(),
    outputs: options.dryRun
      ? []
      : [
          ...(options.print ? [] : [{ label: "HBOM", path: options.output }]),
          ...(options.exportProto
            ? [{ label: "Protobuf", path: options.protoBinFile }]
            : []),
        ],
    next: summary.actionableDiagnosticCount ? followUpCommand : undefined,
    gaps,
  });
}

async function loadBomFromInputFile(inputFile) {
  if (!inputFile || !safeExistsSync(inputFile)) {
    throw new Error(`HBOM input file not found: ${inputFile}`);
  }
  if (isProtoBomPath(inputFile)) {
    const { readBinary } = await importProtobomModule(
      hbomCommandName,
      "protobuf BOM input",
    );
    return readBinary(inputFile, true);
  }
  // A CycloneDX 2.0 document is summarised from its 1.x-shaped model.
  const { internalBom, losses } = loadBomForAnalysis(
    JSON.parse(readFileSync(inputFile, { encoding: "utf8" })),
  );
  if (losses.length) {
    // Standard output carries the report, which may be read as JSON.
    console.error(formatReadLossNotice(losses));
    thoughtLogReadLosses(hbomCommandName, losses);
  }
  return internalBom;
}

function printHbomDiagnosticsReport(bomJson) {
  const hbomSummary = getHbomSummary(bomJson);
  if (options.json) {
    // A machine-readable report is a payload too, not a diagnostic.
    process.stdout.write(
      `${JSON.stringify(
        {
          actionableDiagnosticCount: hbomSummary.actionableDiagnosticCount,
          architecture: hbomSummary.architecture,
          collectorProfile: hbomSummary.collectorProfile,
          commandDiagnosticCount: hbomSummary.commandDiagnosticCount,
          commandDiagnostics: hbomSummary.commandDiagnostics,
          commandErrorCount: hbomSummary.commandErrorCount,
          diagnosticIssues: hbomSummary.diagnosticIssues,
          installHints: hbomSummary.installHints,
          metadataName: hbomSummary.metadataName,
          missingCommandCount: hbomSummary.missingCommandCount,
          missingCommands: hbomSummary.missingCommands,
          partialSupportCount: hbomSummary.partialSupportCount,
          permissionDeniedCommands: hbomSummary.permissionDeniedCommands,
          permissionDeniedCount: hbomSummary.permissionDeniedCount,
          platform: hbomSummary.platform,
          privilegeHints: hbomSummary.privilegeHints,
          requiresPrivilegedEnrichment:
            hbomSummary.requiresPrivilegedEnrichment,
          timeoutCount: hbomSummary.timeoutCount,
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  const missingCommands = groupDiagnosticsByIssue(
    "missing-command",
    hbomSummary.commandDiagnostics,
  );
  const permissionDeniedCommands = groupDiagnosticsByIssue(
    "permission-denied",
    hbomSummary.commandDiagnostics,
  );

  console.log("HBOM diagnostics summary");
  console.log(
    `Target: ${hbomSummary.platform ?? "unknown"}/${hbomSummary.architecture ?? "unknown"}`,
  );
  if (hbomSummary.collectorProfile) {
    console.log(`Collector profile: ${hbomSummary.collectorProfile}`);
  }
  if (hbomSummary.metadataName) {
    console.log(`Host: ${hbomSummary.metadataName}`);
  }
  console.log(`Total diagnostics: ${hbomSummary.commandDiagnosticCount}`);
  console.log(`Missing commands: ${hbomSummary.missingCommandCount}`);
  console.log(`Permission denied: ${hbomSummary.permissionDeniedCount}`);
  console.log(`Partial support: ${hbomSummary.partialSupportCount}`);
  console.log(`Timeouts: ${hbomSummary.timeoutCount}`);
  console.log(`Other command errors: ${hbomSummary.commandErrorCount}`);

  if (!hbomSummary.commandDiagnosticCount) {
    console.log("No HBOM collector diagnostics were found.");
    return;
  }

  if (missingCommands.length) {
    console.log("\nMissing commands:");
    for (const line of buildFormattedDiagnosticLines(missingCommands)) {
      console.log(line);
    }
  }

  if (permissionDeniedCommands.length) {
    console.log("\nPermission-sensitive enrichments:");
    for (const line of buildFormattedDiagnosticLines(
      permissionDeniedCommands,
    )) {
      console.log(line);
    }
  }

  if (hbomSummary.requiresPrivilegedEnrichment) {
    console.log(`\n${getHbomPrivilegeGuidance(hbomSummary.platform)}`);
  }
}

async function runDiagnosticsCommand() {
  if (options.includeRuntime) {
    thoughtLog(
      "The diagnostics subcommand focuses on HBOM collector gaps only, so I will skip the merged runtime host view.",
    );
  }
  const bomJson = options.input
    ? await loadBomFromInputFile(options.input)
    : (
        await createHBom(process.cwd(), {
          ...options,
          includeRuntime: false,
          print: false,
          validate: false,
        })
      ).bomJson;
  printHbomDiagnosticsReport(bomJson);
}

(async () => {
  if (selectedCommand === "commands") {
    // The list is the payload, so it bypasses the console shim.
    process.stdout.write(
      `${JSON.stringify(await listHbomCommands(), null, 2)}\n`,
    );
    return;
  }
  if (selectedCommand === "diagnostics") {
    await runDiagnosticsCommand();
    if (options.dryRun || DEBUG_MODE) {
      printActivitySummary();
    }
    return;
  }
  thoughtLog(
    "Let's generate a Hardware Bill-of-Materials (HBOM) for this host.",
  );
  if (options.includeRuntime) {
    thoughtLog(
      "Let's also collect the runtime inventory so I can build a merged HBOM+OBOM host view without guessing relationships.",
    );
  }
  const startedAt = Date.now();
  const { bomJson } = await createHBom(process.cwd(), options);
  if (options.validate && !(await validateBom(bomJson))) {
    process.exit(1);
  }
  const output = JSON.stringify(bomJson, null, options.pretty ? 2 : null);
  if (options.print) {
    // The document is the payload, so it bypasses the console shim.
    process.stdout.write(`${output}\n`);
  } else {
    const outputDirectory = getOutputDirectory(options.output);
    if (outputDirectory && !safeExistsSync(outputDirectory)) {
      safeMkdirSync(outputDirectory, { recursive: true });
    }
    safeWriteSync(options.output, output);
    thoughtLog(`Let's save the HBOM file to '${options.output}'.`);
  }
  if (options.exportProto) {
    const protoOutputDirectory = getOutputDirectory(options.protoBinFile);
    if (protoOutputDirectory && !safeExistsSync(protoOutputDirectory)) {
      safeMkdirSync(protoOutputDirectory, { recursive: true });
    }
    const { writeBinary } = await importProtobomModule(
      hbomCommandName,
      "protobuf export",
    );
    writeBinary(bomJson, options.protoBinFile);
    thoughtLog(
      `Let's also save the HBOM protobuf binary to '${options.protoBinFile}'.`,
    );
  }
  reportHbomRun(bomJson, startedAt);
  if (options.dryRun || DEBUG_MODE) {
    printActivitySummary();
  }
})().catch((error) => {
  if (options.dryRun || DEBUG_MODE) {
    printActivitySummary();
  }
  console.error(error.message || error);
  process.exit(1);
});
