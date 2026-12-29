#!/usr/bin/env node
// Evinse (Evinse Verification Is Nearly SBOM Evidence)

import "../lib/core/directoryOrder.js";
import "../lib/ecosystems/preflight/index.js";

import fs from "node:fs";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { exitOnArgumentProblems } from "../lib/cli/argumentChecks.js";
import {
  environmentReportPath,
  reportOnExit,
} from "../lib/cli/egressReport.js";
import { exitOnHelpRequest } from "../lib/cli/help.js";
import { evinseOptions } from "../lib/cli/options/evinse.js";
import { detectRoutesForRun } from "../lib/cli/packageRun.js";
import { readEnvironmentVariable } from "../lib/core/activity.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../lib/core/packagePolicy.js";
import { safeExistsSync } from "../lib/ecosystems/utils.js";
import {
  analyzeProject,
  createEvinseFile,
  loadEvinseInputBom,
  prepareDB,
  reportEvinseInputLosses,
} from "../lib/evinser/evinser.js";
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

exitOnHelpRequest("evinse");

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .env("EVINSE")
  .options(evinseOptions())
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
  .completion("completion", "Generate bash/zsh completion")
  .epilogue("for documentation, visit https://cdxgen.github.io/cdxgen")
  .scriptName("evinse")
  .version()
  .help("h")
  .alias("h", "help")
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

exitOnArgumentProblems({
  command: "evinse",
  parser: _yargs,
  args: args,
  positionals: { max: 1 },
});

const evinseArt = `
███████╗██╗   ██╗██╗███╗   ██╗███████╗███████╗
██╔════╝██║   ██║██║████╗  ██║██╔════╝██╔════╝
█████╗  ██║   ██║██║██╔██╗ ██║███████╗█████╗
██╔══╝  ╚██╗ ██╔╝██║██║╚██╗██║╚════██║██╔══╝
███████╗ ╚████╔╝ ██║██║ ╚████║███████║███████╗
╚══════╝  ╚═══╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
`;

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
console.log(evinseArt);
function ensureCycloneDxInput(inputFile) {
  if (!safeExistsSync(inputFile)) {
    return;
  }
  let bomJson;
  try {
    bomJson = JSON.parse(fs.readFileSync(inputFile, "utf8"));
  } catch (error) {
    console.error(`Unable to parse '${inputFile}' as JSON: ${error.message}`);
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
  const dbObjMap = await prepareDB(args);
  if (dbObjMap) {
    // Analyze the project using atom. Convert package namespaces to purl using the db
    const sliceArtefacts = await analyzeProject(dbObjMap, args);
    // Create the SBOM with Evidence
    const bomJson = await createEvinseFile(sliceArtefacts, args);
    // Validate our final SBOM
    if (!(await validateBom(bomJson))) {
      process.exit(1);
    }
    if (args.print) {
      // The print helpers walk the 1.x shape; a 2.0 result is read back.
      const printBom = loadBomForAnalysis(bomJson).internalBom;
      printOccurrences(printBom);
      printCallStack(printBom);
      printReachables(sliceArtefacts);
      printServices(printBom);
    }
  }
});
