/**
 * Options of the cdx-validate command.
 */

import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the cdx-validate command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function validateOptions() {
  return {
    input: {
      alias: "i",
      default: "bom.json",
      description: "Input SBOM JSON or protobuf file, or an OCI reference.",
      topic: "output",
    },
    platform: {
      description:
        "Platform to use when resolving an OCI reference (passed to oras).",
      topic: "output",
    },
    report: {
      alias: "r",
      default: "console",
      choices: ["console", "json", "sarif", "annotations"],
      description: "Output format.",
      topic: "output",
    },
    "report-file": {
      alias: "o",
      description:
        "Write the report to this file. Defaults to stdout. Required for the 'annotations' reporter when you want to save the annotated BOM.",
      topic: "output",
    },
    schema: {
      type: "boolean",
      default: true,
      description:
        "Run the CycloneDX JSON-schema validation. Pass --no-schema to skip.",
      topic: "audit",
    },
    deep: {
      type: "boolean",
      default: true,
      description:
        "Run the deep purl/ref/metadata checks from lib/validator/bomValidator.js. Pass --no-deep to skip.",
      topic: "audit",
    },
    benchmark: {
      alias: "b",
      type: "string",
      description:
        "Comma-separated list of compliance benchmark aliases to include in the scorecards (scvs, scvs-l1, scvs-l2, scvs-l3, cra, cisa, cisa-ai, cbom-completeness). Defaults to all; cbom-completeness is scored by default only for a BOM with cryptographic assets.",
      topic: "audit",
    },
    categories: {
      type: "string",
      description:
        "Comma-separated list of compliance rule categories to evaluate (compliance-scvs, compliance-cra, compliance-cisa, compliance-cisa-ai, cbom-completeness). Defaults to all; the cbom-completeness rules run by default only on a BOM with cryptographic assets.",
      topic: "audit",
    },
    "min-severity": {
      type: "string",
      default: "info",
      choices: ["info", "low", "medium", "high", "critical"],
      description:
        "Drop findings below this severity from the output (benchmark scoring is unaffected).",
      topic: "audit",
    },
    "fail-severity": {
      type: "string",
      default: "high",
      choices: ["info", "low", "medium", "high", "critical"],
      description:
        "Exit with code 3 when any failing finding is at or above this severity.",
      topic: "audit",
    },
    "include-manual": {
      type: "boolean",
      default: true,
      description:
        "Include non-automatable manual-review findings in the output. Pass --no-include-manual to hide them.",
      topic: "audit",
    },
    "include-pass": {
      type: "boolean",
      default: false,
      description:
        "Include passing findings in the output (useful for audits). Defaults to false.",
      topic: "audit",
    },
    "public-key": {
      description:
        "Path to a PEM public key. When set, cdx-validate also verifies the BOM signature.",
      topic: "signing",
    },
    "secret-key": {
      description:
        "Path to the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option.",
      topic: "signing",
    },
    "nested-signatures": {
      type: "boolean",
      default: true,
      description:
        "Also verify component, service, and annotation signatures, as cdx-verify does. Pass --no-nested-signatures to verify only the root signature.",
      topic: "signing",
    },
    "require-signature": {
      type: "boolean",
      description:
        "Exit non-zero (4) when signature verification fails. Needs --public-key or --secret-key, and is on by default when one is given; pass --no-require-signature to only report the result.",
      topic: "signing",
    },
    strict: {
      type: "boolean",
      default: false,
      description:
        "Treat a failing schema or deep validation as a non-zero exit (code 2).",
      topic: "audit",
    },
    ...consoleOptions(),
  };
}
