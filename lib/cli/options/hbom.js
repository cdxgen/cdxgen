/**
 * Options of the hbom command.
 */

import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the hbom command
 *
 * @param {object} [context] Runtime facts that change the defaults
 * @param {boolean} [context.dryRun] Dry-run mode is active
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function hbomOptions({ dryRun = false } = {}) {
  return {
    output: {
      alias: "o",
      default: "hbom.json",
      description: "Output file. Default hbom.json",
      type: "string",
      topic: "output",
    },
    print: {
      alias: "p",
      description:
        "Print the generated HBOM to stdout instead of writing a file.",
      type: "boolean",
      default: false,
      topic: "output",
    },
    pretty: {
      description: "Pretty-print the generated HBOM JSON.",
      type: "boolean",
      default: true,
      topic: "output",
    },
    validate: {
      description: "Validate the generated HBOM using the CycloneDX schema.",
      type: "boolean",
      default: true,
      topic: "output",
    },
    "export-proto": {
      description:
        "Serialize and export the generated HBOM as a protobuf binary.",
      type: "boolean",
      default: false,
      topic: "output",
    },
    "proto-bin-file": {
      description: "Path for the serialized protobuf HBOM binary.",
      type: "string",
      default: "hbom.cdx",
      topic: "output",
    },
    "dry-run": {
      description:
        "Read-only mode. Report the requested HBOM collection and block host probing plus filesystem writes.",
      type: "boolean",
      default: dryRun,
      topic: "hardware",
    },
    "spec-version": {
      choices: [1.7],
      default: 1.7,
      description:
        "CycloneDX specification version to use. HBOM currently supports 1.7 only.",
      type: "number",
      topic: "output",
    },
    platform: {
      description: "Override platform selection.",
      type: "string",
      topic: "hardware",
    },
    arch: {
      description: "Override architecture selection.",
      type: "string",
      topic: "hardware",
    },
    sensitive: {
      description: "Include raw identifiers instead of redacted defaults.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    "no-command-enrichment": {
      description: "Disable optional command-based enrichment.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    "include-runtime": {
      description:
        "Collect OBOM runtime inventory alongside the HBOM and emit a merged host view with strict topology links.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    "firmware-image-boms": {
      description:
        "BOM of a firmware image, written by cdxgen -t firmware, to link to the firmware of this host by ESRT GUID. Repeat the flag for several files.",
      nargs: 1,
      type: "array",
      topic: "hardware",
    },
    privileged: {
      description:
        "Enable privileged enrichment for documented permission-sensitive sources. Linux: privileged enrichment and non-interactive sudo retries. Windows: the TPM, BitLocker, storage-reliability and Secure Boot batch, which only an already-elevated (Run as administrator) session can read; HBOM never prompts for UAC and records permission-denied diagnostics otherwise. No effect on macOS.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    "plist-enrichment": {
      description:
        "Enable additional plist-based enrichment. Darwin only; ignored on Linux and Windows.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    strict: {
      description:
        "Fail instead of returning partial results when enrichment fails.",
      type: "boolean",
      default: false,
      topic: "hardware",
    },
    timeout: {
      description:
        "Per-command timeout in milliseconds. Increase this on slower hosts such as Raspberry Pi systems.",
      type: "number",
      topic: "hardware",
    },
    type: {
      description:
        "Compatibility project type flag. Only 'hbom' or 'hardware' are accepted.",
      topic: "hardware",
    },
    input: {
      alias: "i",
      description:
        "Read an existing HBOM JSON or protobuf file instead of collecting a fresh live inventory. Primarily useful with the diagnostics command.",
      type: "string",
      topic: "output",
    },
    json: {
      description:
        "Print the diagnostics summary as JSON instead of human-readable text. Only applies to the diagnostics command.",
      type: "boolean",
      default: false,
      topic: "output",
    },
    ...consoleOptions(),
    help: {
      alias: "h",
      description: "Show help",
      type: "boolean",
      topic: "general",
    },
  };
}
