/**
 * Options of the cdx-verify command.
 */

import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the cdx-verify command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function verifyOptions() {
  return {
    input: {
      alias: "i",
      default: "bom.json",
      description:
        "Input CycloneDX JSON or protobuf BOM to verify. Default bom.json",
      topic: "output",
    },
    platform: {
      description: "The platform to validate. No default",
      topic: "output",
    },
    "public-key": {
      type: "array",
      string: true,
      description:
        "Trusted public key in PEM format. Repeat to trust several keys; a signature entry verifies when one of them verifies it. CycloneDX 2.0 (JSS) documents need at least one: the public_key embedded in a JSS entry is never trusted on its own, and an entry whose public_key is one of these keys must verify with it.",
      topic: "signing",
    },
    "secret-key": {
      type: "string",
      description:
        "File holding the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option. Not supported for CycloneDX 2.0 (JSS) documents.",
      topic: "signing",
    },
    deep: {
      type: "boolean",
      default: true,
      description:
        "Strictly verify all nested component, service, and annotation signatures against the provided keys (at 2.0: inventories, their components, compositions, and annotations). Pass --no-deep to verify only the root signature.",
      topic: "signing",
    },
    "require-all": {
      type: "boolean",
      default: false,
      description:
        "Require every entry of a signers or chain signature to verify with one of the keys, instead of at least one. At 2.0 every JSS signature object, countersignatures included, must verify with one of the keys, and every key must verify a root signature object.",
      topic: "signing",
    },
    "allow-nested-only": {
      type: "boolean",
      default: false,
      description:
        "Accept a BOM without a root signature when every component, service, and annotation carries a signature that verifies (at 2.0: every inventory, inventory component, composition, and annotation). No signature then covers the other members of the BOM.",
      topic: "signing",
    },
    ...consoleOptions(),
    help: {
      alias: "h",
      type: "boolean",
      description: "Show help",
      topic: "general",
    },
  };
}
