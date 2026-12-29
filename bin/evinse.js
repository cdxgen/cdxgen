#!/usr/bin/env node
// Evinse (Evinse Verification Is Nearly SBOM Evidence)

import "../lib/core/directoryOrder.js";
import "../lib/ecosystems/preflight/index.js";

import fs from "node:fs";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import {
  environmentReportPath,
  reportOnExit,
} from "../lib/cli/egressReport.js";
import { detectRoutesForRun } from "../lib/cli/packageRun.js";
import { readEnvironmentVariable } from "../lib/core/activity.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { INTERNAL_PACKAGE_OPTIONS } from "../lib/core/internalPackageOptions.js";
import { reportMessage } from "../lib/core/messages.js";
import { getNoteGroups } from "../lib/core/notes.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../lib/core/packagePolicy.js";
import { onProgress } from "../lib/core/progress.js";
import { restoreConsole } from "../lib/core/ui.js";
import { safeExistsSync } from "../lib/ecosystems/utils.js";
import {
  analyzeProject,
  createEvinseFile,
  loadEvinseInputBom,
  prepareDB,
  reportEvinseInputLosses,
} from "../lib/evinser/evinser.js";
import { evidenceStep } from "../lib/evinser/progress.js";
import { evidenceFacts } from "../lib/evinser/summary.js";
import {
  getNonCycloneDxErrorMessage,
  isCycloneDx20SpecVersion,
  isCycloneDxBom,
} from "../lib/inventory/bomUtils.js";
import { loadBomForAnalysis } from "../lib/inventory/cyclonedx20.js";
import {
  printCallStack,
  printOccurrences,
  printReachables,
  printServices,
} from "../lib/inventory/display.js";
import { validateBom } from "../lib/validator/bomValidator.js";
import { logProgressRecords } from "../lib/validator/reporters/verdict.js";

const args = yargs(hideBin(process.argv))
  .env("EVINSE")
  .option("input", {
    alias: "i",
    description: "Input SBOM file. Default bom.json",
    default: "bom.json",
  })
  .option("output", {
    alias: "o",
    description: "Output file. Default bom.evinse.json",
    default: "bom.evinse.json",
  })
  .option("language", {
    alias: "l",
    description: "Application language",
    default: "java",
    choices: [
      "java",
      "jar",
      "kotlin",
      "kt",
      "js",
      "ts",
      "javascript",
      "nodejs",
      "py",
      "python",
      "android",
      "go",
      "golang",
      "rust",
      "rs",
      "rust-lang",
      "csharp",
      "cs",
      "c",
      "cpp",
      "dotnet",
      "php",
      "swift",
      "ios",
      "ruby",
      "scala",
      "vb",
      "vbnet",
      "visualbasic",
      "f#",
      "fs",
      "fsharp",
    ],
  })
  .option("profile", {
    description:
      "Evidence profile. The research profile enables data-flow and crypto analysis where supported.",
    default: "generic",
    choices: ["generic", "research"],
  })
  .option("deep", {
    description:
      "Enable deeper evidence collection. For Go, this enables Golem data-flow with performance safeguards so crypto flows can be captured.",
    default: false,
    type: "boolean",
  })
  .option("compile-commands", {
    description:
      "Path to the compile_commands.json of a C/C++ build, or a directory holding one, for atom to parse each file as its build does. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode.",
    type: "string",
  })
  .option("golem-command", {
    description: "Use a specific golem binary for Go Evinse analysis.",
    default: readEnvironmentVariable("GOLEM_CMD"),
  })
  .option("golem-callgraph", {
    description: "Golem call graph mode for Go Evinse analysis.",
    choices: ["none", "static", "cha", "rta", "vta"],
    default: "static",
  })
  .option("golem-dataflow", {
    description:
      "Golem data-flow mode for Go Evinse analysis. Defaults to all with --with-data-flow, research profile, or --deep, and none otherwise.",
    choices: ["none", "security", "crypto", "all"],
    default: "all",
  })
  .option("golem-dataflow-callgraph", {
    description:
      "Golem call graph mode used only for data-flow dynamic summary replay.",
    default: "static",
    choices: ["none", "static", "cha", "rta", "vta"],
  })
  .option("golem-dataflow-patterns", {
    description: "Custom Golem data-flow pattern JSON file.",
  })
  .option("golem-dataflow-pattern-packs", {
    description:
      "Comma-separated Golem data-flow pattern packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud.",
  })
  .option("golem-dataflow-max-slices", {
    description: "Maximum Golem data-flow slices to emit.",
    type: "number",
  })
  .option("golem-dataflow-workers", {
    description:
      "Golem data-flow worker count. Defaults to a capped CPU count for predictable performance.",
    type: "number",
  })
  .option("golem-dataflow-large-repo-functions", {
    description:
      "Function count at which Golem large-repo data-flow safeguards apply.",
    type: "number",
  })
  .option("golem-dataflow-max-function-instructions", {
    description:
      "Skip Golem per-function data-flow materialization above this SSA instruction count in large repos.",
    type: "number",
  })
  .option("golem-dataflow-max-trace-nodes", {
    description: "Maximum ordered Golem data-flow node IDs retained per trace.",
    type: "number",
  })
  .option("golem-dataflow-max-trace-edges", {
    description: "Maximum ordered Golem data-flow edge IDs retained per trace.",
    type: "number",
  })
  .option("golem-dataflow-skip-generated", {
    description: "Skip generated files during Golem data-flow analysis.",
    type: "boolean",
  })
  .option("golem-dataflow-skip-tests", {
    description:
      "Skip test/example/benchmark files during Golem data-flow analysis.",
    type: "boolean",
  })
  .option("golem-max-procs", {
    description:
      "Maximum Go scheduler threads for Golem. Defaults to a capped CPU count when data-flow is enabled.",
    type: "number",
  })
  .option("golem-memory-limit", {
    description: "Optional Golem Go soft memory limit such as 4GiB or 800MiB.",
  })
  .option("golem-progress", {
    description: "Emit coarse Golem progress logs to stderr during analysis.",
    default: false,
    type: "boolean",
  })
  .option("golem-patterns", {
    description: "Comma-separated go/packages patterns for golem.",
    default: "./...",
  })
  .option("golem-tags", {
    description: "Comma-separated Go build tags for golem.",
  })
  .option("golem-tests", {
    description: "Include Go test variants in golem analysis.",
    default: false,
    type: "boolean",
  })
  .option("golem-cgo", {
    description:
      "Let golem load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code. Off by default; a Go toolchain older than go1.26.11 or go1.27.4 turns #cgo directives into commands run on the scanning host.",
    default: false,
    type: "boolean",
  })
  .option("golem-memory-safety", {
    description:
      "Run golem's memory-safety inventory for Go projects, whose findings follow the shared rusi/golem/kosi contract. Needs a golem whose analyze help documents --memory-safety; an older one analyzes without the inventory. Implied by --memory-safety-sarif.",
    default: false,
    type: "boolean",
  })
  .option("rusi-command", {
    description: "Use a specific rusi binary for Rust Evinse analysis.",
    default: readEnvironmentVariable("RUSI_CMD"),
  })
  .option("rusi-mode", {
    description: "Rusi analysis mode.",
    choices: ["analyze", "cryptos"],
    default: "analyze",
  })
  .option("rusi-backend", {
    description: "Rusi analysis backend.",
    choices: ["stable", "compiler"],
    default: "stable",
  })
  .option("rusi-toolchain", {
    description:
      "Rust toolchain for the Rusi compiler backend (e.g., auto, nightly, stable).",
    default: "auto",
  })
  .option("rusi-callgraph", {
    description: "Rusi call graph mode.",
    choices: ["none", "static"],
    default: "static",
  })
  .option("rusi-dataflow", {
    description:
      "Rusi data-flow mode. Defaults to security with --with-data-flow, research profile, or --deep, and none otherwise.",
    choices: ["none", "security", "security-deps"],
  })
  .option("rusi-patterns", {
    description: "Custom Rusi data-flow pattern JSON file.",
  })
  .option("rusi-deps", {
    description:
      "Analyze the resolved dependency crates too, so a call into a dependency resolves into dependency evidence and reuse of the dependency analysis between runs pays off. Implied by --profile research; needs a rusi that documents --deps. The dependency package cache lives under the cdxgen cache directory unless RUSI_CACHE_DIR is set, and is disabled by --no-cache and in secure mode.",
    default: false,
    type: "boolean",
  })
  .option("rusi-memory-safety", {
    description:
      "Run rusi's memory-safety analysis for Rust projects, whose findings follow the shared rusi/golem/kosi contract. Needs a rusi that documents the memory-safety command; the compiler backend it drives makes the pass slower than the analyze run.",
    default: false,
    type: "boolean",
  })
  .option("memory-safety-sarif", {
    description:
      "Write the memory-safety findings of the run as one combined SARIF 2.1.0 document (one run per tool that produced findings) to this path, alongside the enriched BOM. For Go it implies --golem-memory-safety.",
    type: "string",
  })
  .option("cache", {
    type: "boolean",
    default: true,
    description:
      "Use on-disk caches, such as rusi's dependency package cache. Pass --no-cache to run without them.",
  })
  .option("force", {
    description: "Force creation of the database",
    default: false,
    type: "boolean",
  })
  .option("skip-maven-collector", {
    description:
      "Skip collecting jars from maven and gradle caches. Can speedup re-runs if the data was cached previously.",
    default: false,
    type: "boolean",
  })
  .option("install-deps", {
    description:
      "Let evinse run the project's own build tools, such as Maven and SwiftPM, to collect evidence. On by default, and off in secure mode. Pass --no-install-deps for projects you do not trust.",
    type: "boolean",
  })
  .option("with-deep-jar-collector", {
    description:
      "Enable collection of all jars from maven cache directory. Useful to improve the recall for callstack evidence.",
    default: false,
    type: "boolean",
  })
  .option("annotate", {
    description: "Include contents of atom slices as annotations",
    default: false,
    type: "boolean",
  })
  .option("with-data-flow", {
    description: "Enable inter-procedural data-flow slicing.",
    default: false,
    type: "boolean",
  })
  .option("with-reachables", {
    description:
      "Enable auto-tagged reachable slicing. Requires SBOM generated with --deep mode.",
    default: false,
    type: "boolean",
  })
  .option("exclude", {
    alias: "exclude-regex",
    description:
      "Additional glob pattern(s) to ignore during Atom evidence generation.",
    nargs: 1,
    type: "array",
  })
  .option("no-ignore", {
    type: "boolean",
    default: false,
    description: "Disable default ignore lists during scanning.",
  })
  .option("dosai-dependency-flows", {
    type: "string",
    choices: ["all", "reachable"],
    description:
      "Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set.",
  })
  .option("usages-slices-file", {
    description: "Use an existing usages slices file.",
    default: "usages.slices.json",
  })
  .option("callsites-slices-file", {
    description: "Use an existing callsites slices file.",
  })
  .option("scalasem-command", {
    description:
      "Use a specific scalasem script for Scala evidence analysis. Defaults to SCALASEM_CMD.",
    default: readEnvironmentVariable("SCALASEM_CMD"),
  })
  .option("scalasem-include-tests", {
    description:
      "Include test sources in the Scala semantic evidence, tagged with their usage scope.",
    default: false,
    type: "boolean",
  })
  .option("scalasem", {
    description:
      "Run the Scala semantic analyzer for Scala projects. Use --no-scalasem to skip it and keep the plain BOM.",
    default: true,
    type: "boolean",
  })
  .option("data-flow-slices-file", {
    description: "Use an existing data-flow slices file.",
    default: "data-flow.slices.json",
  })
  .option("reachables-slices-file", {
    description: "Use an existing reachables slices file.",
    default: "reachables.slices.json",
  })
  .option("semantics-slices-file", {
    description: "Use an existing semantics slices file.",
    default: "semantics.slices.json",
  })
  .option("openapi-spec-file", {
    description: "Use an existing openapi specification file (SaaSBOM).",
    default: "openapi.json",
  })
  .option("print", {
    alias: "p",
    type: "boolean",
    description: "Print the evidences as table",
  })
  .example([
    [
      "$0 -i bom.json -o bom.evinse.json -l java .",
      "Generate a Java SBOM with evidence for the current directory",
    ],
    [
      "$0 -i bom.json -o bom.evinse.json -l java --with-reachables .",
      "Generate a Java SBOM with occurrence and reachable evidence for the current directory",
    ],
    [
      "$0 -i bom.json -o bom.evinse.json -l rust --with-data-flow --rusi-backend compiler .",
      "Generate a Rust SBOM with Rusi data-flow and compiler-backed evidence",
    ],
  ])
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
    description: "Show errors only.",
  })
  .option("verbose", {
    count: true,
    description: "Show more detail.",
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
  .scriptName("evinse")
  .version()
  .help("h")
  .alias("h", "help")
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// The diagnostic stream carries progress and messages. Standard output holds
// only the tables of --print.
const commandUi = setupCommandUi(args);
logProgressRecords(commandUi);
const startedAt = Date.now();
args.reportSteps = true;

// Each step is a phase of the console, committed with the time it took.
const phases = new Map();
let toolName;
let toolMs = 0;
onProgress((event) => {
  if (event.type === "step.started") {
    phases.set(event.id, commandUi.phase(event.name || event.id));
  } else if (event.type === "step.finished") {
    const tool = event.name?.split(" with ")[1];
    if (tool) {
      toolName = tool;
      toolMs += event.elapsedMs || 0;
    }
    const phase = phases.get(event.id);
    phases.delete(event.id);
    if (event.outcome === "failed") {
      phase?.fail(event.reason);
    } else {
      phase?.succeed(event.outcome === "empty" ? "no result" : undefined);
    }
  }
});

if (readEnvironmentVariable("CDXGEN_NODE_OPTIONS")) {
  process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS || ""} ${process.env.CDXGEN_NODE_OPTIONS}`;
}

// `--no-cache` is a front-end for CDXGEN_NO_CACHE, which every on-disk cache
// reads. Declared as `cache` (default true) so yargs' boolean negation
// produces the flag.
if (args.cache === false) {
  process.env.CDXGEN_NO_CACHE = "true";
}

// One policy covers the whole run, built before anything is asked of a
// registry so that a mistake in a pattern stops the run.
// The CDXGEN_INTERNAL_* variables apply as well as the EVINSE_* ones.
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
    },
  });
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
reportOnExit(packagePolicy, {
  command: "evinse",
  reportPath: args.egressReport || environmentReportPath(),
});
function ensureCycloneDxInput(inputFile) {
  if (!safeExistsSync(inputFile)) {
    return;
  }
  let bomJson;
  try {
    bomJson = JSON.parse(fs.readFileSync(inputFile, "utf8"));
  } catch (error) {
    reportMessage("CDX1151", { file: inputFile, reason: error.message });
    process.exit(1);
  }
  if (!isCycloneDxBom(bomJson)) {
    console.error(getNonCycloneDxErrorMessage(bomJson, "evinse"));
    process.exit(1);
  }
}
ensureCycloneDxInput(args.input);
// A CycloneDX 2.0 input is read into the 1.x internal model once, here. The
// model goes to prepareDB, analyzeProject and createEvinseFile as
// `inputBomJson`, so the analysis works on the 1.x shape, and the evinser's
// postProcess pass writes the result back at 2.0.
if (safeExistsSync(args.input)) {
  try {
    const { bomJson: inputBom, losses } = loadEvinseInputBom(args);
    if (isCycloneDx20SpecVersion(inputBom?.specVersion)) {
      args.specVersion = "2.0";
      args.inputBomJson = inputBom;
      reportEvinseInputLosses(losses);
    }
  } catch {
    // ensureCycloneDxInput already reported the parse failure.
  }
}
withPackagePolicy(packagePolicy, async () => {
  // The routes of the project are known before the first package tool.
  detectRoutesForRun(args._?.[0] || process.cwd());
  // First, prepare the database by cataloging jars and other libraries
  const dbObjMap = await evidenceStep(
    args,
    { id: "prepare", name: "Preparing" },
    () => prepareDB(args),
  );
  if (dbObjMap) {
    // Analyze the project using atom. Convert package namespaces to purl using the db
    const sliceArtefacts = await analyzeProject(dbObjMap, args);
    // Create the SBOM with Evidence
    const bomJson = await evidenceStep(
      args,
      { id: "match", name: "Matching the results to components" },
      () => createEvinseFile(sliceArtefacts, args),
    );
    // Validate our final SBOM
    if (!(await validateBom(bomJson))) {
      reportMessage("CDX1103");
      process.exit(1);
    }
    // The counts and the print helpers walk the 1.x shape; a 2.0 result is
    // read back.
    const printBom = loadBomForAnalysis(bomJson).internalBom;
    const summary = evidenceFacts({
      bomJson: printBom,
      sliceArtefacts,
      tool: toolName || "atom",
      toolMs,
      elapsedMs: Date.now() - startedAt,
      output: args.output,
    });
    // The closing summary states the reason itself, so these are not listed
    // again among its notes.
    const reported = [];
    if (summary.outcome === "empty") {
      reported.push("CDX1950");
      reportMessage("CDX1950", { reason: summary.reason });
    } else if (summary.outcome === "failed") {
      reported.push("CDX1903");
      reportMessage("CDX1903");
    }
    if (args.print) {
      // The tables are a result and stay on standard output.
      restoreConsole();
      printOccurrences(printBom);
      printCallStack(printBom);
      printReachables(sliceArtefacts);
      printServices(printBom);
    }
    reportRun({
      ...summary,
      notes: getNoteGroups().filter((group) => !reported.includes(group.kind)),
    });
  }
});
