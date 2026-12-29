#!/usr/bin/env node

import "../lib/core/directoryOrder.js";

import fs from "node:fs";
import { dirname } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { reportMessage } from "../lib/core/messages.js";
import {
  retrieveCdxgenVersion,
  safeExistsSync,
  safeMkdirSync,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";
import {
  deriveSpdxOutputPath,
  deriveSpecVersionOutputPath,
} from "../lib/helpers/exportUtils.js";
import {
  getNonCycloneDxErrorMessage,
  isCycloneDx20SpecVersion,
  isCycloneDxBom,
  toCycloneDxSpecVersionString,
} from "../lib/inventory/bomUtils.js";
import {
  CDX20_INTERNAL_SECTIONS_KEY,
  listReadLosses,
  loadBomForAnalysis,
  renderCycloneDx20WithReport,
} from "../lib/inventory/cyclonedx20.js";
import { hardwareRenderContext } from "../lib/inventory/hbomLoader.js";
import {
  importProtobomModule,
  isProtoBomPath,
} from "../lib/inventory/protobomLoader.js";
import { sortBomCollections } from "../lib/stages/postgen/sortBom.js";
import { convertCycloneDxToSpdx } from "../lib/stages/postgen/spdxConverter.js";
import {
  applySpecVersionCompatibility,
  diffMissingLeafPaths,
  diffRemovedFieldPaths,
} from "../lib/stages/postgen/specVersionCompat.js";
import { validateBom, validateSpdx } from "../lib/validator/bomValidator.js";

// cdxgen bundles CycloneDX JSON schemas for these versions only, so a
// conversion to any other version is written without a schema check.
const VALIDATABLE_SPEC_VERSIONS = new Set(["1.6", "1.7", "2.0"]);
// The 2.0 renderer reads the 1.x model of these versions; older input has
// shapes it does not convert (a 1.5 tools array, a single identity object).
const CDX20_SOURCE_SPEC_VERSIONS = new Set(["1.6", "1.7", "2.0"]);

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .option("input", {
    alias: "i",
    default: "bom.json",
    description: "Input CycloneDX BOM JSON or protobuf file.",
  })
  .option("output", {
    alias: "o",
    description:
      "Output file. Defaults to <input>.spdx.json, or <input>-<to>.<ext> when --to names a CycloneDX version.",
  })
  .option("to", {
    default: "spdx",
    description:
      "Conversion target. 'spdx' exports SPDX 3.0.1 JSON-LD. A CycloneDX spec version (1.5, 1.6, 1.7, 2.0) cross-converts the BOM to that version instead.",
  })
  .option("validate", {
    type: "boolean",
    default: true,
    description:
      "Validate the converted output against its schema. Pass --no-validate to skip.",
  })
  .option("fail-on-loss", {
    type: "boolean",
    default: false,
    description:
      "Exit 2, without writing the output, when the conversion loses data: a CycloneDX 2.0 input's read losses for a 1.x or SPDX target, values the 2.0 render drops, dependency references it leaves out, or field paths the target version does not define.",
  })
  .option("json-pretty", {
    type: "boolean",
    default: false,
    description: "Pretty-print generated JSON output.",
  })
  .option("quiet", {
    alias: "q",
    type: "boolean",
    default: false,
    description: "Show errors only. (Env: CDXGEN_LOG_LEVEL=silent)",
  })
  .option("verbose", {
    count: true,
    description: "Show more detail. Repeat for debug output.",
  })
  .option("progress", {
    type: "boolean",
    default: true,
    description: "Live progress. Pass --no-progress for static output.",
  })
  .option("plain", {
    type: "boolean",
    description: "One line per event and nothing redrawn. (Env: CDXGEN_PLAIN)",
  })
  .option("color", {
    choices: ["auto", "always", "never"],
    default: "auto",
    description: "When to colorize output. (Env: NO_COLOR, FORCE_COLOR)",
  })
  .option("log-format", {
    choices: ["text", "json"],
    default: "text",
    description: "Diagnostic log format. (Env: CDXGEN_LOG_FORMAT)",
  })
  .completion("completion", "Generate bash/zsh completion")
  .epilogue("for documentation, visit https://cdxgen.github.io/cdxgen")
  .scriptName("cdx-convert")
  .version(retrieveCdxgenVersion())
  .help()
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// stdout carries the payload and nothing else; every diagnostic goes to the
// live region's stream. Without the shim a `--print`/`--json` document shares
// stdout with progress messages and cannot be piped into a parser.
setupCommandUi(args);
const startedAt = Date.now();

// A failure ends in one line with a code, below the lines that explain it.
const exitWithFailure = () => {
  reportMessage("CDX1171", { file: args.input });
  process.exit(1);
};

const loadCycloneDxBom = async (inputPath) => {
  if (!safeExistsSync(inputPath)) {
    console.error(`Input file '${inputPath}' not found.`);
    exitWithFailure();
  }
  const isProtoInput = isProtoBomPath(inputPath);
  try {
    if (isProtoInput) {
      const { readBinary } = await importProtobomModule(
        "cdx-convert",
        "protobuf BOM input",
      );
      return readBinary(inputPath, true);
    }
    return JSON.parse(fs.readFileSync(inputPath, "utf8"));
  } catch (error) {
    const inputType = isProtoInput ? "protobuf" : "JSON";
    console.error(
      `Failed to parse '${inputPath}' as CycloneDX ${inputType}: ${error.message}`,
    );
    exitWithFailure();
  }
};

const ensureOutputParent = (outputPath) => {
  const outputParent = dirname(outputPath);
  if (outputParent && outputParent !== "." && !safeExistsSync(outputParent)) {
    safeMkdirSync(outputParent, { recursive: true });
  }
};

const targetSpecVersion = toCycloneDxSpecVersionString(args.to);
const isSpdxTarget = `${args.to}`.trim().toLowerCase() === "spdx";
if (!isSpdxTarget && !targetSpecVersion) {
  console.error(
    `Unsupported conversion target '${args.to}'. Pass --to spdx for an SPDX 3.0.1 export, or a CycloneDX spec version such as 1.5, 1.6, 1.7 or 2.0.`,
  );
  exitWithFailure();
}
const isCdx20Target = !isSpdxTarget && targetSpecVersion === "2.0";

const bomJson = await loadCycloneDxBom(args.input);

if (!isCycloneDxBom(bomJson)) {
  console.error(getNonCycloneDxErrorMessage(bomJson, "cdx-convert"));
  exitWithFailure();
}
// A 2.0 input reads into the 1.x-shaped internal model first; the losses say
// what of the input that model (and so any 1.x or SPDX output) cannot hold.
let analysis;
try {
  analysis = loadBomForAnalysis(bomJson);
} catch (err) {
  console.error(`cdx-convert: ${args.input}: ${err.message}`);
  exitWithFailure();
}
const { internalBom, losses } = analysis;
const isCdx20Input =
  isCycloneDx20SpecVersion(bomJson?.specVersion) || !!bomJson?.specFormat;
const cdxSpecVersion = isCdx20Input
  ? "2.0"
  : toCycloneDxSpecVersionString(bomJson?.specVersion);
if (isCdx20Target && !CDX20_SOURCE_SPEC_VERSIONS.has(cdxSpecVersion)) {
  console.error(
    `cdx-convert --to 2.0 reads CycloneDX 1.6, 1.7 or 2.0 input, and '${args.input}' is CycloneDX ${bomJson?.specVersion ?? "(no specVersion)"}. Convert it with --to 1.7 first, then convert that file to 2.0.`,
  );
  exitWithFailure();
}

// The losses are printed, whatever the target, as listReadLosses bounds them;
// --fail-on-loss counts the ones the output really lacks.
let lostCount = 0;
if (losses.length) {
  const targetLabel = isSpdxTarget
    ? "the SPDX 3.0.1 export lacks what they name"
    : isCdx20Target
      ? "the 2.0 output keeps what the read model carries for 2.0, and any difference is reported below"
      : `the CycloneDX ${targetSpecVersion} output lacks what they name`;
  console.warn(
    `Reading the CycloneDX 2.0 input into cdxgen's 1.x model reported ${losses.length} loss(es); ${targetLabel}:`,
  );
  const listedLosses = listReadLosses(losses);
  for (const loss of listedLosses) {
    console.warn(`  - ${loss.pointer || "(root)"}: ${loss.reason}`);
  }
  if (listedLosses.length < losses.length) {
    console.warn(
      `  … and ${losses.length - listedLosses.length} more, not listed`,
    );
  }
  if (!isCdx20Target) {
    lostCount += losses.length;
  }
}
// The dependency statements of a BOM, one string for each entry, `dependsOn`
// member and `provides` member.
const dependencyStatements = (bom) =>
  new Set(
    (Array.isArray(bom?.dependencies) ? bom.dependencies : []).flatMap(
      (dependency) => [
        JSON.stringify([dependency?.ref]),
        ...["dependsOn", "provides"].flatMap((key) =>
          (Array.isArray(dependency?.[key]) ? dependency[key] : []).map((ref) =>
            JSON.stringify([dependency.ref, key, ref]),
          ),
        ),
      ],
    ),
  );
// Every bom-ref a value declares, at any depth.
const declaredRefs = (value) => {
  const refs = new Set();
  const pending = [value];
  while (pending.length) {
    const current = pending.pop();
    if (!current || typeof current !== "object") {
      continue;
    }
    if (current["bom-ref"]) {
      refs.add(current["bom-ref"]);
    }
    for (const child of Object.values(current)) {
      pending.push(child);
    }
  }
  return refs;
};
const failIfLost = () => {
  if (args.failOnLoss && lostCount > 0) {
    console.error(
      `--fail-on-loss is set and the conversion lost data (${lostCount} loss(es) above).`,
    );
    reportMessage("CDX1172", { file: args.input });
    process.exit(2);
  }
};

// The one line that says what was written, and how much it could not carry.
const reportConversion = (from, to, outputPath) => {
  const lost = lostCount ? `; ${lostCount} value(s) not carried over` : "";
  reportRun({
    command: "cdx-convert",
    outcome: lostCount ? "partial" : "ok",
    headline: `Converted ${args.input}: CycloneDX ${from} to ${to}, written to ${outputPath}${lost}`,
    total: 1,
    unit: "BOMs",
    elapsedMs: Date.now() - startedAt,
  });
};

if (isSpdxTarget) {
  if (!["1.6", "1.7", "2.0"].includes(cdxSpecVersion)) {
    console.error(
      `Unsupported CycloneDX specVersion '${bomJson?.specVersion}'. cdx-convert supports CycloneDX 1.6, 1.7 and 2.0 input and exports SPDX 3.0.1.`,
    );
    exitWithFailure();
  }
  const declared = declaredRefs(internalBom);
  const lostStatements = [...dependencyStatements(internalBom)].filter(
    (statement) => {
      const [ref, key, target] = JSON.parse(statement);
      return (
        key === "provides" ||
        !declared.has(ref) ||
        (key && !declared.has(target))
      );
    },
  );
  if (lostStatements.length) {
    console.warn(
      `The SPDX export leaves out ${lostStatements.length} dependency reference(s): SPDX has no equivalent of 'provides', and a reference must name a component of the document.`,
    );
    lostCount += lostStatements.length;
  }
  failIfLost();

  const spdxJson = convertCycloneDxToSpdx(internalBom, args);
  if (!spdxJson) {
    console.error("Conversion failed: unable to generate SPDX output.");
    exitWithFailure();
  }

  if (args.validate && !validateSpdx(spdxJson)) {
    console.error("SPDX validation failed for the converted output.");
    exitWithFailure();
  }

  const outputPath = args.output || deriveSpdxOutputPath(args.input);
  ensureOutputParent(outputPath);
  safeWriteSync(
    outputPath,
    JSON.stringify(spdxJson, null, args.jsonPretty ? 2 : null),
  );
  reportConversion(cdxSpecVersion, "SPDX 3.0.1", outputPath);
} else {
  const outputPath =
    args.output || deriveSpecVersionOutputPath(args.input, targetSpecVersion);
  if (outputPath === args.input) {
    console.error(
      `Refusing to overwrite the input BOM '${args.input}'. Pass an explicit -o.`,
    );
    exitWithFailure();
  }

  // The same normalizer the postgen stage applies to freshly generated BOMs, so
  // `cdx-convert --to 1.6` and `cdxgen --spec-version 1.6` agree on the result.
  const convertedModel = applySpecVersionCompatibility(
    structuredClone(internalBom),
    { specVersion: targetSpecVersion },
  );
  // A reference to something the document does not hold, or that the target
  // version has no component type for, is left out.
  const keptStatements = dependencyStatements(convertedModel);
  const lostStatements = [...dependencyStatements(internalBom)].filter(
    (statement) => !keptStatements.has(statement),
  );
  if (lostStatements.length) {
    console.warn(
      `The CycloneDX ${targetSpecVersion} output leaves out ${lostStatements.length} dependency reference(s) whose component it does not contain, or that the version does not define.`,
    );
    lostCount += lostStatements.length;
  }
  let convertedBomJson = convertedModel;
  if (isCdx20Target) {
    // A 1.6/1.7 input is sorted, as postProcess sorts before its render, so
    // `cdx-convert --to 2.0` and `cdxgen --spec-version 2.0` agree on the
    // order. A 2.0 input keeps its own order: sorting would reorder the
    // objects the read model keeps as 2.0 originals, and they would no
    // longer render back unchanged.
    if (!isCdx20Input) {
      sortBomCollections(convertedModel);
    }
    // The optional cdx-hbom hardware mapper, as cdxgen --spec-version 2.0
    // uses it, so both render an HBOM the same way.
    const { bomJson: rendered, report } = renderCycloneDx20WithReport(
      convertedModel,
      await hardwareRenderContext(convertedModel),
    );
    convertedBomJson = rendered;
    const dropLabels = Object.keys(report.drops);
    const dropCount = dropLabels.reduce(
      (sum, label) => sum + report.drops[label],
      0,
    );
    if (dropCount) {
      console.warn(
        `Rendering CycloneDX 2.0 dropped ${dropCount} value(s) the 2.0 format has no place for:`,
      );
      for (const label of dropLabels) {
        console.warn(`  - ${label} ×${report.drops[label]}`);
      }
      lostCount += dropCount;
    }
    if (isCdx20Input) {
      // The read model carries 2.0-only content for 2.0 output, so a 2.0 to
      // 2.0 conversion loses only what is missing from the output.
      // Only the field paths are printed, with their counts: a dropped value
      // may be a URL with credentials, a command line or an environment
      // value, and it must not reach the log.
      const missing = diffMissingLeafPaths(bomJson, convertedBomJson);
      const missingCount = [...missing.values()].reduce(
        (sum, count) => sum + count,
        0,
      );
      if (missingCount) {
        console.warn(
          `The CycloneDX 2.0 output lacks ${missingCount} value(s) of the input (member order ignored):`,
        );
        for (const [path, count] of missing) {
          console.warn(`  - ${path} ×${count}`);
        }
        lostCount += missingCount;
      }
    }
  } else {
    sortBomCollections(convertedBomJson);
    const removedFieldPaths = diffRemovedFieldPaths(
      internalBom,
      convertedBomJson,
    )
      // The internal sections key is a transport detail of the 1.x model,
      // not a document field, so it never counts as dropped data.
      .filter(
        (fieldPath) => !fieldPath.startsWith(CDX20_INTERNAL_SECTIONS_KEY),
      );
    if (removedFieldPaths.length) {
      console.warn(
        `Converting to CycloneDX ${targetSpecVersion} dropped ${removedFieldPaths.length} field path(s) that version does not define:`,
      );
      for (const fieldPath of removedFieldPaths) {
        console.warn(`  - ${fieldPath}`);
      }
      lostCount += removedFieldPaths.length;
    }
  }
  failIfLost();

  if (args.validate) {
    if (VALIDATABLE_SPEC_VERSIONS.has(targetSpecVersion)) {
      if (!(await validateBom(convertedBomJson))) {
        console.error(
          `CycloneDX ${targetSpecVersion} validation failed for the converted output.`,
        );
        exitWithFailure();
      }
    } else {
      console.warn(
        `Skipping schema validation: cdxgen bundles CycloneDX schemas for ${[...VALIDATABLE_SPEC_VERSIONS].join(", ")} only.`,
      );
    }
  }

  ensureOutputParent(outputPath);
  if (isProtoBomPath(outputPath)) {
    const { writeBinary } = await importProtobomModule(
      "cdx-convert",
      "protobuf BOM output",
    );
    writeBinary(convertedBomJson, outputPath, targetSpecVersion);
  } else {
    safeWriteSync(
      outputPath,
      JSON.stringify(convertedBomJson, null, args.jsonPretty ? 2 : null),
    );
  }
  reportConversion(
    cdxSpecVersion,
    `CycloneDX ${targetSpecVersion}`,
    outputPath,
  );
}
