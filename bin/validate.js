#!/usr/bin/env node

/**
 * cdx-validate CLI — structural, deep, and compliance validation for
 * CycloneDX SBOMs.
 *
 * Exit codes:
 *   0 — all checks pass (or no findings >= --fail-severity).
 *   1 — configuration error (bad input, missing file, unknown reporter).
 *   2 — schema validation failed (in --strict mode).
 *   3 — compliance findings at or above --fail-severity.
 *   4 — signature verification was requested and failed.
 *
 * A document that is not a CycloneDX BOM exits 1. When it carries a format
 * identifier or a spec version, the report is still written, since its
 * schema check names the member that is wrong.
 */

import "../lib/core/directoryOrder.js";

import fs from "node:fs";
import { dirname, join } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { reportMessage } from "../lib/core/messages.js";
import { escapeControlCharacters } from "../lib/core/text.js";
import {
  dirNameStr,
  retrieveCdxgenVersion,
  safeExistsSync,
  safeMkdirSync,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";
import { displayValue } from "../lib/helpers/bomSigner.js";
import {
  getNonCycloneDxErrorMessage,
  isCycloneDxBom,
  isSpdxJsonLd,
} from "../lib/inventory/bomUtils.js";
import {
  formatReadLossNotice,
  thoughtLogReadLosses,
} from "../lib/inventory/cyclonedx20.js";
import {
  importProtobomModule,
  isProtoBomPath,
} from "../lib/inventory/protobomLoader.js";
import { addImageScanTarget } from "../lib/managers/docker.js";
import { getBomWithOras } from "../lib/managers/oci.js";
import { parseStrictJson } from "../lib/parsers/strictJson.js";
import { shouldFail, validateBomAdvanced } from "../lib/validator/index.js";
import { formatSummary } from "../lib/validator/reporters/console.js";
import { render as renderReport } from "../lib/validator/reporters/index.js";
import {
  groupFindings,
  logProgressRecords,
  renderJudgement,
  severityFigures,
  verdictLine,
} from "../lib/validator/reporters/verdict.js";

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .option("input", {
    alias: "i",
    default: "bom.json",
    description: "Input SBOM JSON or protobuf file, or an OCI reference.",
  })
  .option("platform", {
    description:
      "Platform to use when resolving an OCI reference (passed to oras).",
  })
  .option("report", {
    alias: "r",
    default: "console",
    choices: ["console", "json", "sarif", "annotations"],
    description: "Output format.",
  })
  .option("report-file", {
    alias: "o",
    description:
      "Write the report to this file. Defaults to stdout. Required for the 'annotations' reporter when you want to save the annotated BOM.",
  })
  .option("schema", {
    type: "boolean",
    default: true,
    description:
      "Run the CycloneDX JSON-schema validation. Pass --no-schema to skip.",
  })
  .option("deep", {
    type: "boolean",
    default: true,
    description:
      "Run the deep purl/ref/metadata checks from lib/validator/bomValidator.js. Pass --no-deep to skip.",
  })
  .option("benchmark", {
    alias: "b",
    type: "string",
    description:
      "Comma-separated list of compliance benchmark aliases to include in the scorecards (scvs, scvs-l1, scvs-l2, scvs-l3, cra, cisa, cisa-ai, cbom-completeness). Defaults to all; cbom-completeness is scored by default only for a BOM with cryptographic assets.",
  })
  .option("categories", {
    type: "string",
    description:
      "Comma-separated list of compliance rule categories to evaluate (compliance-scvs, compliance-cra, compliance-cisa, compliance-cisa-ai, cbom-completeness). Defaults to all; the cbom-completeness rules run by default only on a BOM with cryptographic assets.",
  })
  .option("min-severity", {
    type: "string",
    default: "info",
    choices: ["info", "low", "medium", "high", "critical"],
    description:
      "Drop findings below this severity from the output (benchmark scoring is unaffected).",
  })
  .option("fail-severity", {
    type: "string",
    default: "high",
    choices: ["info", "low", "medium", "high", "critical"],
    description:
      "Exit with code 3 when any failing finding is at or above this severity.",
  })
  .option("include-manual", {
    type: "boolean",
    default: true,
    description:
      "Include non-automatable manual-review findings in the output. Pass --no-include-manual to hide them.",
  })
  .option("include-pass", {
    type: "boolean",
    default: false,
    description:
      "Include passing findings in the output (useful for audits). Defaults to false.",
  })
  .option("public-key", {
    description:
      "Path to a PEM public key. When set, cdx-validate also verifies the BOM signature.",
  })
  .option("secret-key", {
    description:
      "Path to the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option.",
  })
  .option("nested-signatures", {
    type: "boolean",
    default: true,
    description:
      "Also verify component, service, and annotation signatures, as cdx-verify does. Pass --no-nested-signatures to verify only the root signature.",
  })
  .option("require-signature", {
    type: "boolean",
    description:
      "Exit non-zero (4) when signature verification fails. Needs --public-key or --secret-key, and is on by default when one is given; pass --no-require-signature to only report the result.",
  })
  .option("strict", {
    type: "boolean",
    default: false,
    description:
      "Treat a failing schema or deep validation as a non-zero exit (code 2).",
  })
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
  .scriptName("cdx-validate")
  .version(retrieveCdxgenVersion())
  .help()
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// The policy of the environment applies, and the registry of an image the
// operator names may be asked about that image.
const packagePolicy = startEnvironmentRun("cdx-validate");
if (typeof (args.input ?? args._?.[0]) === "string") {
  addImageScanTarget(args.input ?? args._?.[0], packagePolicy);
}

// stdout carries the report and nothing else; messages from the validators
// go to the diagnostic stream so `-r json` and `-r sarif` stay parseable.
const commandUi = setupCommandUi(args);
logProgressRecords(commandUi);
const startedAt = Date.now();

/**
 * Loads the BOM. When signatures are verified, the text must also pass
 * parseStrictJson(), and `strictError` explains why it did not.
 */
async function loadBom(input, platform, strict, requireSignature) {
  if (safeExistsSync(input)) {
    try {
      if (isProtoBomPath(input)) {
        const { readBinary } = await importProtobomModule(
          "cdx-validate",
          "protobuf BOM input",
        );
        return { bomJson: readBinary(input, true) };
      }
      const bytes = fs.readFileSync(input);
      const bomJson = JSON.parse(bytes.toString("utf8"));
      if (strict) {
        try {
          parseStrictJson(bytes);
        } catch (err) {
          return { bomJson, strictError: err.message };
        }
      }
      return { bomJson };
    } catch (err) {
      reportMessage("CDX1151", { file: input, reason: err.message });
      process.exit(1);
    }
  }
  if (
    input.includes(":") ||
    input.includes("docker") ||
    input.includes("ghcr")
  ) {
    let strictError;
    const download = commandUi.phase("Downloading the attached BOM");
    try {
      const bom = await getBomWithOras(
        input,
        platform,
        strict ? { checkBytes: parseStrictJson } : {},
      );
      download.succeed();
      if (bom) return { bomJson: bom };
    } catch (err) {
      download.fail();
      if (requireSignature) {
        console.error(
          escapeControlCharacters(
            `cdx-validate: signature verification failed — the attached BOM cannot be verified: ${err.message}`,
          ),
        );
        process.exit(4);
      }
      strictError = err.message;
    }
    if (strictError) {
      const bom = await getBomWithOras(input, platform);
      if (bom) return { bomJson: bom, strictError };
    }
  }
  reportMessage("CDX1150", { path: `'${input}'` });
  process.exit(1);
  return undefined;
}

function loadKeyFile(path, label, encoding) {
  if (path === undefined) return null;
  if (typeof path !== "string" || !path.trim()) {
    reportMessage("CDX1006", {
      reason: `${label} needs exactly one file path`,
    });
    process.exit(1);
  }
  if (!safeExistsSync(path)) {
    reportMessage("CDX1152", { file: `'${path}'`, reason: "not found" });
    process.exit(1);
  }
  const content = fs.readFileSync(path, encoding);
  if (!content.toString().trim()) {
    reportMessage("CDX1152", {
      file: `'${path}'`,
      reason: "the file is empty",
    });
    process.exit(1);
  }
  return content;
}

function splitCsv(value) {
  if (!value) return undefined;
  return value
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

function writeOrPrint(content, outputPath) {
  if (!outputPath) {
    process.stdout.write(`${content}\n`);
    return;
  }
  const parent = dirname(outputPath);
  if (parent && !safeExistsSync(parent)) {
    safeMkdirSync(parent, { recursive: true });
  }
  safeWriteSync(outputPath, content);
}

function isLocalProtoBomInput(input) {
  if (!safeExistsSync(input)) {
    return false;
  }
  return isProtoBomPath(input);
}

/**
 * True for a JSON object that is not a CycloneDX BOM but reads as an attempt
 * at one: it is no other known format, and it has a format identifier or a
 * spec version. The specification's own invalid-bomformat example is such a
 * document.
 */
function readsAsCycloneDx(bomJson) {
  if (!bomJson || typeof bomJson !== "object" || isSpdxJsonLd(bomJson)) {
    return false;
  }
  return (
    bomJson.specFormat !== undefined ||
    bomJson.bomFormat !== undefined ||
    bomJson.specVersion !== undefined
  );
}

/**
 * What keeps a document readsAsCycloneDx accepted from being a CycloneDX
 * BOM: its format identifier, or the spec version it names.
 *
 * @param {object} bomJson Document as given
 * @returns {string} The second sentence of the refusal
 */
function cycloneDxDefect(bomJson) {
  const formatKey =
    bomJson.specFormat !== undefined
      ? "specFormat"
      : bomJson.bomFormat !== undefined
        ? "bomFormat"
        : undefined;
  if (formatKey === undefined) {
    return " It has no specFormat or bomFormat member.";
  }
  if (bomJson[formatKey] !== "CycloneDX") {
    return ` Its ${formatKey} is ${JSON.stringify(bomJson[formatKey])}, not "CycloneDX".`;
  }
  if (bomJson.specVersion === undefined) {
    return " It names no specVersion.";
  }
  return ` It names specVersion ${JSON.stringify(bomJson.specVersion)}, which this release does not validate.`;
}

const keyGiven = args.publicKey !== undefined || args.secretKey !== undefined;
const requireSignature = args.requireSignature ?? keyGiven;
if (requireSignature && !keyGiven) {
  // Without a trusted key nothing is verified, so the requirement could never
  // be met; refuse to run rather than silently pass, as cdx-verify does.
  reportMessage("CDX1006", {
    reason:
      "--require-signature needs the trusted key, --public-key <file> or --secret-key <file>",
  });
  process.exit(1);
}
const { bomJson, strictError } = await loadBom(
  args.input,
  args.platform,
  keyGiven,
  requireSignature,
);
if (args.publicKey !== undefined && args.secretKey !== undefined) {
  reportMessage("CDX1006", {
    reason: "use either --public-key or --secret-key",
  });
  process.exit(1);
}
const publicKeyStr = loadKeyFile(args.publicKey, "Public key", "utf8");
const secretKey = loadKeyFile(args.secretKey, "Shared secret");
const verificationRequested = keyGiven;
const inputIsLocalProtoBom = isLocalProtoBomInput(args.input);
const isBom = isCycloneDxBom(bomJson);
if (!isBom && !readsAsCycloneDx(bomJson)) {
  console.error(
    escapeControlCharacters(
      getNonCycloneDxErrorMessage(bomJson, "cdx-validate"),
    ),
  );
  process.exit(1);
}

if (inputIsLocalProtoBom && verificationRequested) {
  console.error(
    "cdx-validate: protobuf BOM input does not currently preserve JSF signature blocks. Verify signatures against the source JSON BOM instead.",
  );
  process.exit(requireSignature ? 4 : 1);
}

const report = await validateBomAdvanced(bomJson, {
  schema: args.schema,
  deep: args.deep,
  benchmarks: splitCsv(args.benchmark),
  categories: splitCsv(args.categories),
  minSeverity: args.minSeverity,
  includeManual: args.includeManual,
  includePass: args.includePass,
  publicKey: publicKeyStr ?? undefined,
  secretKey: secretKey ?? undefined,
  nestedSignatures: args.nestedSignatures,
});
if (strictError && verificationRequested) {
  report.signatureVerified = false;
  report.signatureEntries = null;
  report.signatureDetails = {
    error: `the BOM cannot be verified: ${strictError}`,
  };
}

const { shouldFail: fail, reason } = shouldFail(report, {
  failSeverity: args.failSeverity,
  strict: args.strict,
  requireSignature,
});
const failing = report.findings.filter(
  (finding) => finding.status === "fail" || finding.severity === "critical",
);
const verdict = judge();
// A terminal gets the verdict and the findings by rule. A pipe or a file gets
// the whole report.
const onTerminal =
  args.report === "console" && !args.reportFile && process.stdout.isTTY;

/**
 * The verdict in words, in the order of precedence of the exit status.
 *
 * @returns {{ok: boolean, text: string, reason: string, partial?: boolean}}
 */
function judge() {
  const failed = (why) => ({ ok: false, text: "Failed", reason: why });
  if (!isBom) {
    return failed("the document is not a CycloneDX BOM");
  }
  if (requireSignature && report.signatureVerified !== true) {
    return failed(
      `signature not verified, ${report.signatureDetails?.error || "no matching key"}`,
    );
  }
  if (args.strict && report.schemaValid === false) {
    return failed("schema validation failed");
  }
  if (fail) {
    return failed(reason.replace(/\.$/, ""));
  }
  const problems = [];
  if (report.schemaValid === false) {
    problems.push("the schema check failed");
  }
  if (report.deepValid === false) {
    problems.push("the deep checks failed");
  }
  if (verificationRequested && report.signatureVerified !== true) {
    problems.push("the signature was not verified");
  }
  return problems.length
    ? {
        ok: true,
        partial: true,
        text: "Passed",
        reason: `but ${problems.join(" and ")}`,
      }
    : {
        ok: true,
        text: "Passed",
        reason: `no failing control at ${args.failSeverity} severity or above`,
      };
}

/**
 * The verdict, the counts and the findings by rule, on one screen.
 *
 * @returns {string} Report text
 */
function judgementText() {
  const manual = report.findings.filter(
    (finding) => finding.status === "manual",
  );
  const scores = (report.benchmarks || []).map(
    (benchmark) => `${benchmark.id} ${benchmark.scorePct}%`,
  );
  const facts = [formatSummary(report.summary)];
  if (scores.length) {
    facts.push(`Automatable scores: ${scores.join(", ")}`);
  }
  if (manual.length) {
    facts.push(`${manual.length} controls need a manual review`);
  }
  for (const error of report.validationErrors || []) {
    facts.push(`Validator error during ${error.stage}: ${error.message}`);
  }
  return renderJudgement(
    {
      verdict,
      facts,
      groups: groupFindings(
        failing.map((finding) => ({
          rule: finding.ruleId,
          severity: finding.severity,
          message: finding.message,
          count:
            Object.entries(finding.evidence || {}).find(([key]) =>
              /^missing\w*Count$/.test(key),
            )?.[1] || 0,
          names: (finding.locations || []).map(
            (location) => location.purl || location.bomRef || location.file,
          ),
        })),
      ),
      hint: "--verbose shows the full tables, -o <file> writes the whole report",
    },
    {
      theme: commandUi.theme,
      columns: process.stdout.columns,
      rows: process.stdout.rows,
    },
  );
}

let output;
try {
  const { version: pkgVersion } = JSON.parse(
    fs.readFileSync(join(dirNameStr, "package.json"), "utf8"),
  );
  output = renderReport(args.report, report, {
    bomJson,
    toolName: "cdx-validate",
    toolVersion: pkgVersion,
    pretty: true,
  });
  if (onTerminal) {
    output =
      commandUi.level > 1
        ? `${verdictLine(commandUi.theme, verdict)}\n${output}`
        : judgementText();
  }
} catch (err) {
  console.error(escapeControlCharacters(err.message));
  process.exit(1);
}

writeOrPrint(output, args.reportFile);

for (const e of report.validationErrors || []) {
  console.error(
    escapeControlCharacters(
      e.stage === "read"
        ? `cdx-validate: ${e.message}`
        : `cdx-validate: ${e.stage} validation threw: ${e.message}`,
    ),
  );
}
for (const { path: refPath, ref } of report.cryptoRefErrors || []) {
  console.error(
    escapeControlCharacters(
      `cdx-validate: unresolved crypto reference at ${refPath}: ${ref}`,
    ),
  );
}
for (const { ref, count, paths } of report.duplicateBomRefs || []) {
  const where =
    paths?.length === 2
      ? `${paths[0]} and ${paths[1]}`
      : (paths || []).join(", ");
  console.error(
    escapeControlCharacters(
      `cdx-validate: duplicate bom-ref '${ref}' at ${where} (${count} occurrences)`,
    ),
  );
}
// Content the deep checks accept with a warning, such as a cryptographic
// asset without an oid. Reported, never a reason to exit non-zero.
for (const message of report.deepWarnings || []) {
  console.error(escapeControlCharacters(`cdx-validate: warning: ${message}`));
}
// The deep checks and compliance rules read the 1.x-shaped model of a 2.0
// input; the losses name the parts of the input they never saw. stderr,
// because stdout may carry the json or sarif report.
if (report.readLosses?.length) {
  console.error(
    escapeControlCharacters(formatReadLossNotice(report.readLosses)),
  );
  thoughtLogReadLosses("cdx-validate", report.readLosses);
}

// The checks below claim the exit code in this order of precedence.
let exitStatus;
if (!isBom) {
  console.error(
    escapeControlCharacters(
      `${getNonCycloneDxErrorMessage(bomJson, "cdx-validate")}${cycloneDxDefect(bomJson)}`,
    ),
  );
  exitStatus = 1;
}
if (
  exitStatus === undefined &&
  report.signatureVerified === false &&
  verificationRequested
) {
  console.error(
    escapeControlCharacters(
      `cdx-validate: signature verification failed — ${report.signatureDetails?.error || "no matching key"}.`,
    ),
  );
  if (requireSignature) {
    exitStatus = 4;
  }
}
const unverifiedEntries = (report.signatureEntries || []).filter(
  (entry) => !entry.verified,
);
if (report.signatureVerified && unverifiedEntries.length) {
  console.error(
    `cdx-validate: warning — ${unverifiedEntries.length} of ${report.signatureEntries.length} signature entries did not verify with the given key: ${unverifiedEntries.map((entry) => `entry ${entry.index}${entry.keyId === undefined ? "" : ` (keyId '${displayValue(entry.keyId)}')`}`).join(", ")}.`,
  );
}

if (exitStatus === undefined && args.strict && report.schemaValid === false) {
  console.error("cdx-validate: schema validation failed.");
  exitStatus = 2;
}

if (exitStatus === undefined && fail) {
  console.error(escapeControlCharacters(`cdx-validate: ${reason}`));
  exitStatus = 3;
}

// exitCode instead of process.exit lets a report written to a pipe drain
// before the process ends, as bin/audit.js does.
process.exitCode = exitStatus ?? 0;
reportRun({
  command: "cdx-validate",
  outcome: verdict.ok ? (verdict.partial ? "partial" : "ok") : "failed",
  headline: `${verdict.text}: ${escapeControlCharacters(verdict.reason)}`,
  figures: severityFigures(failing),
  unit: "findings",
  elapsedMs: Date.now() - startedAt,
  outputs: args.reportFile ? [{ label: "Report", path: args.reportFile }] : [],
});
