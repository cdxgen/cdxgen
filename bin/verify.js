#!/usr/bin/env node

import "../lib/core/directoryOrder.js";

import fs from "node:fs";
import { join } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { readEnvironmentVariable } from "../lib/core/activity.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { escapeControlCharacters } from "../lib/core/text.js";
import {
  dirNameStr,
  retrieveCdxgenVersion,
  safeExistsSync,
} from "../lib/ecosystems/utils.js";
import {
  displayValue,
  loadSharedSecret,
  loadVerificationKey,
  verifyBomSignatures,
} from "../lib/helpers/bomSigner.js";
import {
  unsupportedEd448KeyReason,
  verifyJssBom,
} from "../lib/helpers/jssSigner.js";
import {
  getNonCycloneDxErrorMessage,
  isCycloneDx20SpecVersion,
  isCycloneDxBom,
} from "../lib/inventory/bomUtils.js";
import { isProtoBomPath } from "../lib/inventory/protobomLoader.js";
import { addImageScanTarget } from "../lib/managers/docker.js";
import { getBomWithOras } from "../lib/managers/oci.js";
import { parseStrictJson } from "../lib/parsers/strictJson.js";
import {
  logProgressRecords,
  verdictLine,
} from "../lib/validator/reporters/verdict.js";

const dirName = dirNameStr;

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .option("input", {
    alias: "i",
    default: "bom.json",
    description:
      "Input CycloneDX JSON or protobuf BOM to verify. Default bom.json",
  })
  .option("platform", {
    description: "The platform to validate. No default",
  })
  .option("public-key", {
    type: "array",
    string: true,
    description:
      "Trusted public key in PEM format. Repeat to trust several keys; a signature entry verifies when one of them verifies it. CycloneDX 2.0 (JSS) documents need at least one: the public_key embedded in a JSS entry is never trusted on its own, and an entry whose public_key is one of these keys must verify with it.",
  })
  .option("secret-key", {
    type: "string",
    description:
      "File holding the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option. Not supported for CycloneDX 2.0 (JSS) documents.",
  })
  .option("deep", {
    type: "boolean",
    default: true,
    description:
      "Strictly verify all nested component, service, and annotation signatures against the provided keys (at 2.0: inventories, their components, compositions, and annotations). Pass --no-deep to verify only the root signature.",
  })
  .option("require-all", {
    type: "boolean",
    default: false,
    description:
      "Require every entry of a signers or chain signature to verify with one of the keys, instead of at least one. At 2.0 every JSS signature object, countersignatures included, must verify with one of the keys, and every key must verify a root signature object.",
  })
  .option("allow-nested-only", {
    type: "boolean",
    default: false,
    description:
      "Accept a BOM without a root signature when every component, service, and annotation carries a signature that verifies (at 2.0: every inventory, inventory component, composition, and annotation). No signature then covers the other members of the BOM.",
  })
  .option("quiet", {
    alias: "q",
    type: "boolean",
    description: "Show errors only, apart from the result.",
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
  .scriptName("cdx-verify")
  .version(retrieveCdxgenVersion())
  .help(false)
  .option("help", {
    alias: "h",
    type: "boolean",
    description: "Show help",
  })
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

// The policy of the environment applies, and the registry of an image the
// operator names may be asked about that image.
const packagePolicy = startEnvironmentRun("cdx-verify");
if (typeof args.input === "string") {
  addImageScanTarget(args.input, packagePolicy);
}

if (args.help) {
  console.log(`${retrieveCdxgenVersion()}\n`);
  _yargs.showHelp();
  process.exit(0);
}

if (args.version) {
  const packageJsonAsString = fs.readFileSync(
    join(dirName, "..", "package.json"),
    "utf-8",
  );
  const packageJson = JSON.parse(packageJsonAsString);

  console.log(packageJson.version);
  process.exit(0);
}

if (readEnvironmentVariable("CDXGEN_NODE_OPTIONS")) {
  process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS || ""} ${process.env.CDXGEN_NODE_OPTIONS}`;
}

const commandUi = setupCommandUi(args);
logProgressRecords(commandUi);
const startedAt = Date.now();

// The messages below quote text from the BOM, such as member names, key ids
// and algorithm names. They are printed without colour on standard output, so
// every control character is written as an escape and cannot rewrite what the
// terminal shows.
function printLine(message) {
  process.stdout.write(`${escapeControlCharacters(String(message))}\n`);
}

/**
 * Say the verdict before the details of the verification, on a terminal.
 *
 * @param {boolean} ok Whether the signatures verified
 * @param {string} [reason] Why not
 */
function announce(ok, reason) {
  if (commandUi.interactive && commandUi.level > 0) {
    commandUi.print(
      verdictLine(commandUi.theme, {
        ok,
        text: ok ? "Verified" : "Not verified",
        reason,
      }),
    );
  }
}

/**
 * Report the verdict as the last lines on the diagnostic stream.
 *
 * @param {boolean} ok Whether the signatures verified
 * @param {string} [reason] Why not, or what else the reader should know
 * @param {boolean} [partial] Verified, with signatures that did not verify
 */
function conclude(ok, reason, partial = false) {
  const text = ok ? "Verified" : "Not verified";
  const why = reason?.replace(/\.$/, "");
  reportRun({
    command: "cdx-verify",
    outcome: ok ? (partial ? "partial" : "ok") : "failed",
    headline: escapeControlCharacters(
      why ? `${text}: ${why}` : `${text}: the signatures match the key`,
    ),
    elapsedMs: Date.now() - startedAt,
  });
}

/** Print why the BOM cannot be verified, and stop. */
function refuse(message) {
  printLine(message);
  conclude(false, message);
  process.exit(1);
}

async function getBom(args) {
  if (safeExistsSync(args.input)) {
    if (isProtoBomPath(args.input)) {
      refuse(
        "cdx-verify: protobuf BOM input does not currently preserve JSF signature blocks. Verify signatures against the source JSON BOM instead.",
      );
    }
    try {
      return parseStrictJson(fs.readFileSync(args.input));
    } catch (error) {
      refuse(`Failed to parse '${args.input}': ${error.message}`);
    }
  }
  if (
    args.input.includes(":") ||
    args.input.includes("docker") ||
    args.input.includes("ghcr")
  ) {
    try {
      return await getBomWithOras(args.input, args.platform, {
        checkBytes: parseStrictJson,
      });
    } catch (error) {
      refuse(
        `Failed to parse the BOM attached to '${args.input}': ${error.message}`,
      );
    }
  }
  return undefined;
}

const publicKeyFiles = args.publicKey || [];
if (publicKeyFiles.length && args.secretKey) {
  refuse("Use either --public-key or --secret-key, not both.");
}
if (!publicKeyFiles.length && !args.secretKey) {
  refuse(
    "Name the trusted key with --public-key <file>, or --secret-key <file> for HMAC signatures.",
  );
}

const bomJson = await getBom(args);

if (!bomJson) {
  refuse(`${args.input} is invalid!`);
}
if (!isCycloneDxBom(bomJson)) {
  refuse(getNonCycloneDxErrorMessage(bomJson, "cdx-verify"));
}
// A CycloneDX 2.0 document carries JSS signatures (ITU-T X.590).
const isJssBom =
  isCycloneDx20SpecVersion(bomJson.specVersion) ||
  bomJson.specFormat !== undefined;
if (isJssBom && args.secretKey) {
  refuse(
    "--secret-key is not supported for CycloneDX 2.0 (JSS) signatures: X.590 clause 6.2.2 says HMAC algorithms SHOULD NOT be used, and cdx-verify does not verify them. Pass the signer's --public-key instead.",
  );
}

const verificationKeys = [];
for (const keyFile of args.secretKey ? [args.secretKey] : publicKeyFiles) {
  if (!safeExistsSync(keyFile)) {
    refuse(
      args.secretKey
        ? `Shared secret '${keyFile}' for signature verification is missing!`
        : `Public key '${keyFile}' for signature verification is missing!`,
    );
  }
  if (!args.secretKey) {
    const reason = unsupportedEd448KeyReason(
      fs.readFileSync(keyFile),
      "cdx-verify",
    );
    if (reason) {
      refuse(`Unable to use '${keyFile}': ${reason}`);
    }
  }
  try {
    verificationKeys.push(
      args.secretKey
        ? loadSharedSecret(fs.readFileSync(keyFile))
        : loadVerificationKey(fs.readFileSync(keyFile, "utf8")),
    );
  } catch (error) {
    refuse(`Unable to use '${keyFile}': ${error.message}`);
  }
}

function describeEntry(node, entry) {
  const parts = [displayValue(entry.algorithm)];
  if (entry.keyId !== undefined) {
    parts.push(`keyId '${displayValue(entry.keyId)}'`);
  }
  const position =
    node.form === "single" ? "" : `${node.form}[${entry.index}] `;
  return `${position}(${parts.join(", ")})`;
}

function printRejections(node) {
  for (const reason of node.reasons) {
    printLine(`  - ${reason}`);
  }
  for (const entry of node.entries) {
    for (const reason of entry.reasons) {
      printLine(
        `  - ${node.form === "single" ? "" : `${node.form}[${entry.index}]: `}${reason}`,
      );
    }
  }
}

function describeJssResult(result) {
  const role = result.depth > 0 ? "countersignature" : "signature";
  return `${result.path} ${role} (${displayValue(result.algorithm)})`;
}

function printJssResults(results, prefix = "") {
  for (const result of results) {
    if (result.status === "verified") {
      printLine(
        `  ✓ ${prefix}${describeJssResult(result)} verified with key #${result.keyIndex + 1}: ${publicKeyFiles[result.keyIndex]}`,
      );
    } else {
      printLine(
        `  - ${prefix}${describeJssResult(result)} ${result.status}: ${result.reason || "not verified"}`,
      );
    }
  }
}

if (isJssBom) {
  // JSS verification (X.590 clause 8.1, countersignatures clause 7.2) with
  // the trusted --public-key values only (clause 8.1.3 "fetch it from a
  // trusted source"); the same --deep, --require-all and
  // --allow-nested-only policy as the JSF path below.
  let jssReport;
  try {
    jssReport = verifyJssBom(bomJson, {
      publicKeys: verificationKeys,
      deep: args.deep,
      requireAll: args.requireAll,
      allowNestedOnly: args.allowNestedOnly,
    });
  } catch (error) {
    refuse(`JSS verification failed: ${error.message}`);
  }
  const jssResults = [
    ...jssReport.results,
    ...jssReport.nested.flatMap((item) => item.results),
  ];
  const jssFailure = jssReport.valid
    ? undefined
    : jssReport.errors[0] ||
      jssReport.root?.reasons?.[0] ||
      jssReport.nested.find((item) => !item.valid)?.reasons?.[0] ||
      jssResults.find((result) => result.status !== "verified")?.reason ||
      "no signature matched the key";
  announce(jssReport.valid, jssFailure);
  for (const error of jssReport.errors) {
    printLine(error);
  }
  // The every-key rule applies to the root signatures, or to each nested
  // member of a BOM that --allow-nested-only accepts without them.
  const everyKeyMember =
    jssReport.root ??
    (args.allowNestedOnly
      ? jssReport.nested.find((item) => !item.keysMatched.every(Boolean))
      : undefined);
  if (args.requireAll && everyKeyMember) {
    everyKeyMember.keysMatched.forEach((matched, index) => {
      if (!matched) {
        printLine(`  - key #${index + 1}: ${publicKeyFiles[index]}`);
      }
    });
  }
  if (jssReport.root) {
    printLine(
      jssReport.root.valid
        ? "BOM JSS signatures:"
        : "BOM signature is invalid!",
    );
    for (const reason of jssReport.root.reasons) {
      printLine(`  - ${reason}`);
    }
    printJssResults(jssReport.root.results);
  } else if (!args.allowNestedOnly) {
    printLine(
      "Pass --allow-nested-only to accept a BOM whose inventories, components, compositions, and annotations are all signed.",
    );
  }
  const invalidNested = jssReport.nested.filter((item) => !item.valid);
  for (const item of invalidNested) {
    printLine(`${item.path} signature is invalid!`);
    for (const reason of item.reasons) {
      printLine(`  - ${reason}`);
    }
    printJssResults(item.results);
  }
  if (invalidNested.length) {
    printLine("One or more nested signatures are invalid!");
    if (jssReport.root?.valid) {
      printLine(
        "The root signature verifies with this key. Nested signatures belong to the party that created them, so pass --no-deep to verify only the root signature with this key.",
      );
    }
  }
  if (!jssReport.valid) {
    conclude(false, jssFailure);
    process.exit(1);
  }
  const unverified = jssResults.filter(
    (result) => result.status !== "verified",
  );
  if (unverified.length) {
    printLine(
      `Warning: ${unverified.length} JSS signature object(s) did not verify with the given key(s). Pass --require-all to fail in that case.`,
    );
  }
  if (!jssReport.root) {
    printLine(`✓ ${jssReport.nested.length} nested signature(s) are valid!`);
  }
  printLine("JSS signature(s) verified successfully.");
  conclude(
    true,
    unverified.length
      ? `${unverified.length} other signature object(s) did not verify with the given key(s)`
      : undefined,
    unverified.length > 0,
  );
  process.exit(0);
}

const report = verifyBomSignatures(bomJson, verificationKeys, {
  deep: args.deep,
  allowNestedOnly: args.allowNestedOnly,
  requireAll: args.requireAll,
});

const failure = report.verified
  ? undefined
  : report.errors[0] ||
    report.root?.reasons?.[0] ||
    report.root?.entries.find((entry) => !entry.verified)?.reasons[0] ||
    report.nested.find((item) => !item.verified)?.reasons?.[0] ||
    report.nested
      .flatMap((item) => item.entries)
      .find((entry) => !entry.verified)?.reasons[0] ||
    (bomJson.signature
      ? "no signature matched the key"
      : "the BOM has no root signature");
announce(report.verified, failure);

for (const error of report.errors) {
  printLine(error);
}
const keyFiles = args.secretKey ? [args.secretKey] : publicKeyFiles;
// The every-key rule applies to the root signature, or to each nested
// signature of a BOM that --allow-nested-only accepts without one.
const everyKeyNode =
  report.root ??
  (args.allowNestedOnly
    ? report.nested.find(
        (item) => item.form && !item.keysMatched.every(Boolean),
      )
    : undefined);
if (args.requireAll && everyKeyNode?.form) {
  everyKeyNode.keysMatched.forEach((matched, index) => {
    if (!matched) {
      printLine(`  - key #${index + 1}: ${keyFiles[index]}`);
    }
  });
}
const invalidNested = report.nested.filter((item) => !item.verified);
for (const item of invalidNested) {
  printLine(`${item.label} signature is invalid!`);
  printRejections(item);
}
if (invalidNested.length) {
  printLine("One or more nested signatures are invalid!");
  if (report.root?.verified) {
    printLine(
      "The root signature verifies with this key. Nested signatures belong to the party that created them, so pass --no-deep to verify only the root signature with this key.",
    );
  }
}
if (report.root && !report.root.verified) {
  printLine("BOM signature is invalid!");
  printRejections(report.root);
  if (!report.root.reasons.length && !report.root.match) {
    printLine(
      "If this BOM was signed with cdxgen 13.2.0 or earlier, re-sign it with this version of cdx-sign.",
    );
  }
}
if (!report.root && !bomJson.signature && !args.allowNestedOnly) {
  printLine(
    "Pass --allow-nested-only to accept a BOM whose components, services, and annotations are all signed.",
  );
}
for (const notice of report.notices) {
  printLine(`Note: ${notice}`);
}
if (!report.verified) {
  conclude(false, failure);
  process.exit(1);
}

if (report.root) {
  const rootMatch = report.root.match;
  const identifier = rootMatch.keyId
    ? `KeyId: '${displayValue(rootMatch.keyId)}'`
    : `Algorithm: '${rootMatch.algorithm}'`;
  printLine(`✓ Signature is valid! (Matched ${identifier})`);
  const unverified = report.root.entries.filter((entry) => !entry.verified);
  if (unverified.length) {
    printLine(
      `Warning: ${unverified.length} of ${report.root.entries.length} ${report.root.form} entries did not verify with the given key(s). Pass --require-all to fail in that case.`,
    );
    for (const entry of unverified) {
      printLine(
        `  - ${describeEntry(report.root, entry)}: ${entry.reasons[0] || "not verified"}`,
      );
    }
  }
} else {
  printLine(`✓ ${report.nested.length} nested signature(s) are valid!`);
}
const MAX_LISTED_ENTRIES = 10;
const unverifiedNested = report.nested.flatMap((item) =>
  item.entries
    .filter((entry) => !entry.verified)
    .map(
      (entry) =>
        `${item.label} ${describeEntry(item, entry)}: ${entry.reasons[0] || "not verified"}`,
    ),
);
if (unverifiedNested.length) {
  printLine(
    `Warning: ${unverifiedNested.length} nested signature entries did not verify with the given key(s). Pass --require-all to fail in that case.`,
  );
  for (const line of unverifiedNested.slice(0, MAX_LISTED_ENTRIES)) {
    printLine(`  - ${line}`);
  }
  if (unverifiedNested.length > MAX_LISTED_ENTRIES) {
    printLine(`  - and ${unverifiedNested.length - MAX_LISTED_ENTRIES} more`);
  }
}
const unverifiedCount =
  unverifiedNested.length +
  (report.root?.entries.filter((entry) => !entry.verified).length || 0);
conclude(
  true,
  unverifiedCount
    ? `${unverifiedCount} other signature entries did not verify with the given key(s)`
    : undefined,
  unverifiedCount > 0,
);
