/**
 * Options of the cdx-convert command.
 */

import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the cdx-convert command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function convertOptions() {
  return {
    input: {
      alias: "i",
      default: "bom.json",
      description: "Input CycloneDX BOM JSON or protobuf file.",
      topic: "output",
    },
    output: {
      alias: "o",
      description:
        "Output file. Defaults to <input>.spdx.json, or <input>-<to>.<ext> when --to names a CycloneDX version.",
      topic: "output",
    },
    to: {
      default: "spdx",
      description:
        "Conversion target. 'spdx' exports SPDX 3.0.1 JSON-LD. A CycloneDX spec version (1.5, 1.6, 1.7, 2.0) cross-converts the BOM to that version instead.",
      topic: "output",
    },
    validate: {
      type: "boolean",
      default: true,
      description:
        "Validate the converted output against its schema. Pass --no-validate to skip.",
      topic: "output",
    },
    "fail-on-loss": {
      type: "boolean",
      default: false,
      description:
        "Exit 2, without writing the output, when the conversion loses data: a CycloneDX 2.0 input's read losses for a 1.x or SPDX target, values the 2.0 render drops, dependency references it leaves out, or field paths the target version does not define.",
      topic: "output",
    },
    "json-pretty": {
      type: "boolean",
      default: false,
      description: "Pretty-print generated JSON output.",
      topic: "output",
    },
    ...consoleOptions(),
  };
}
