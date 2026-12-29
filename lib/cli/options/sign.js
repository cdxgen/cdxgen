/**
 * Options of the cdx-sign command.
 */
import { readEnvironmentVariable } from "../../core/activity.js";
import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the cdx-sign command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function signOptions() {
  return {
    input: {
      alias: "i",
      default: "bom.json",
      description: "Input SBOM json to sign.",
      topic: "output",
    },
    output: {
      alias: "o",
      description: "Output signed SBOM json. Defaults to overwriting input.",
      topic: "output",
    },
    "private-key": {
      alias: "k",
      description:
        "Private key in PEM format, or the shared secret file for HS256, HS384, and HS512.",
      topic: "signing",
    },
    algorithm: {
      alias: "a",
      default: readEnvironmentVariable("SBOM_SIGN_ALGORITHM"),
      defaultDescription:
        "SBOM_SIGN_ALGORITHM, else RS512 for JSF (1.x) or derived from the key for JSS (2.0)",
      description:
        "Signature algorithm (e.g., RS512, ES256, Ed25519). It must match the key type. For a CycloneDX 2.0 (JSS) document it defaults to ES256/ES384/ES512 by curve, RS256 for rsa, PS256 for rsa-pss, Ed25519 or Ed448.",
      topic: "signing",
    },
    mode: {
      alias: "m",
      default: readEnvironmentVariable("SBOM_SIGN_MODE") || "replace",
      choices: ["replace", "signers", "chain"],
      description:
        "Signature mode. Use 'signers' for multi-signing, 'chain' for sequential chaining. At 2.0 (JSS), 'replace' removes every existing JSS signature, 'signers' appends a root signature (X.590 clause 7.1), and 'chain' countersigns the only root signature (X.590 clause 7.2).",
      topic: "signing",
    },
    "verify-existing-with": {
      type: "array",
      string: true,
      description:
        "Public key (PEM) of an earlier signer. Before a new entry is appended, every existing chain entry (--mode chain), or at least one existing entry (--mode signers), must verify with one of these keys.",
      topic: "signing",
    },
    "allow-unverified-history": {
      type: "boolean",
      default: false,
      description:
        "With --mode chain or signers, append even when the existing signature entries cannot be verified with --verify-existing-with.",
      topic: "signing",
    },
    "embed-public-key": {
      type: "boolean",
      default: true,
      description:
        "Embed the signer's public key in the root signature, which binds the signature to that key. Not used for HMAC (HS*) algorithms. Pass --no-embed-public-key to leave it out.",
      topic: "signing",
    },
    "key-id": {
      description:
        "Optional identifier for the key (keyId) to embed in the signature block.",
      topic: "signing",
    },
    "sign-components": {
      type: "boolean",
      description:
        "Sign granular components. Defaults to true, or false when appending a signers or chain signature to a signed BOM.",
      topic: "signing",
    },
    "sign-services": {
      type: "boolean",
      description:
        "Sign granular services. Defaults to true, or false when appending a signers or chain signature to a signed BOM.",
      topic: "signing",
    },
    "sign-annotations": {
      type: "boolean",
      description:
        "Sign granular annotations. Defaults to true, or false when appending a signers or chain signature to a signed BOM.",
      topic: "signing",
    },
    attach: {
      type: "string",
      description:
        "Attach the signed SBOM to the specified OCI image reference natively.",
      topic: "output",
    },
    ...consoleOptions(),
  };
}
