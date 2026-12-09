// Certificate signature check done from the raw bytes, so the answer does not
// depend on how much of X.509 the runtime's own certificate class supports.
// The child's signature value is verified over its stored tbsCertificate
// bytes with the parent's SubjectPublicKeyInfo (RFC 5280 section 4.1.1), with
// the digest and padding taken from the signatureAlgorithm OID: PKCS #1 v1.5
// (RFC 8017, RFC 3279, RFC 8692 for SHA-3), RSASSA-PSS (RFC 4055, RFC 8692),
// ECDSA (RFC 3279, RFC 5758, RFC 8692), Ed25519 and Ed448 (RFC 8410), and DSA
// (RFC 3279, RFC 5758). Nothing here throws.

import { constants, createPublicKey, verify } from "node:crypto";

import { oidOf, readChildren, readInteger, readTLV } from "./derWalk.js";
import {
  PROBE_KEYS,
  MESSAGE as PROBE_MESSAGE,
  PROBE_SIGNATURES,
} from "./signatureProbeVectors.js";

// Keys past these sizes cost milliseconds per check; a certificate chain has
// no use for them, so a signature under one is left unchecked.
const MAX_DSA_P_BITS = 3072;
const MAX_RSA_BITS = 16384;
const MAX_RSA_EXPONENT = 1n << 64n;

const RSA_FAMILY = new Set(["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"]);
const OID_EC = "1.2.840.10045.2.1";
const OID_DSA = "1.2.840.10040.4.1";
const OID_PSS = "1.2.840.113549.1.1.10";
const OID_MGF1 = "1.2.840.113549.1.1.8";

const HASH_BY_OID = {
  "1.2.840.113549.2.5": "md5",
  "1.3.14.3.2.26": "sha1",
  "2.16.840.1.101.3.4.2.4": "sha224",
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
  "2.16.840.1.101.3.4.2.7": "sha3-224",
  "2.16.840.1.101.3.4.2.8": "sha3-256",
  "2.16.840.1.101.3.4.2.9": "sha3-384",
  "2.16.840.1.101.3.4.2.10": "sha3-512",
};
// signatureAlgorithm OID -> [family, digest]. A null digest is the
// algorithms that sign the message itself.
const SIGNATURE_ALGORITHMS = {
  "1.2.840.113549.1.1.4": ["rsa", "md5"],
  "1.2.840.113549.1.1.5": ["rsa", "sha1"],
  "1.3.14.3.2.29": ["rsa", "sha1"],
  "1.2.840.113549.1.1.14": ["rsa", "sha224"],
  "1.2.840.113549.1.1.11": ["rsa", "sha256"],
  "1.2.840.113549.1.1.12": ["rsa", "sha384"],
  "1.2.840.113549.1.1.13": ["rsa", "sha512"],
  "2.16.840.1.101.3.4.3.13": ["rsa", "sha3-224"],
  "2.16.840.1.101.3.4.3.14": ["rsa", "sha3-256"],
  "2.16.840.1.101.3.4.3.15": ["rsa", "sha3-384"],
  "2.16.840.1.101.3.4.3.16": ["rsa", "sha3-512"],
  "1.2.840.10045.4.1": ["ec", "sha1"],
  "1.2.840.10045.4.3.1": ["ec", "sha224"],
  "1.2.840.10045.4.3.2": ["ec", "sha256"],
  "1.2.840.10045.4.3.3": ["ec", "sha384"],
  "1.2.840.10045.4.3.4": ["ec", "sha512"],
  "2.16.840.1.101.3.4.3.9": ["ec", "sha3-224"],
  "2.16.840.1.101.3.4.3.10": ["ec", "sha3-256"],
  "2.16.840.1.101.3.4.3.11": ["ec", "sha3-384"],
  "2.16.840.1.101.3.4.3.12": ["ec", "sha3-512"],
  "1.2.840.10040.4.3": ["dsa", "sha1"],
  "2.16.840.1.101.3.4.3.1": ["dsa", "sha224"],
  "2.16.840.1.101.3.4.3.2": ["dsa", "sha256"],
  "2.16.840.1.101.3.4.3.3": ["dsa", "sha384"],
  "2.16.840.1.101.3.4.3.4": ["dsa", "sha512"],
  "1.3.101.112": ["ed25519", null],
  "1.3.101.113": ["ed448", null],
  "2.16.840.1.101.3.4.3.17": ["ml-dsa", null],
  "2.16.840.1.101.3.4.3.18": ["ml-dsa", null],
  "2.16.840.1.101.3.4.3.19": ["ml-dsa", null],
};

const KEY_FAMILY_OIDS = {
  ed25519: "1.3.101.112",
  ed448: "1.3.101.113",
  "ml-dsa": undefined,
};

// The OIDs a verifier has no implementation for, named exactly: the FIPS
// 204 and 205 signature OIDs (2.16.840.1.101.3.4.3.17 to .31), the ML-KEM
// keys (2.16.840.1.101.3.4.4.1 to .3; the ML-KEM arc is .4, not the
// signature arc), the RFC 10073 composite signatures (1.3.6.1.5.5.7.6.37
// to .54), and the composite keys registered under
// 2.16.840.1.114027.80.x. The NIST arc also carries the classical DSA,
// ECDSA and RSA names at .1 to .16, so the arc as a whole is not PQ: a
// key named by one of those is a key this verifier knows, and a mismatch
// with it is checked and failed rather than unchecked (issue 4983).
const UNCHECKED_KEY_OIDS = new Set([
  "2.16.840.1.101.3.4.3.17",
  "2.16.840.1.101.3.4.3.18",
  "2.16.840.1.101.3.4.3.19",
  "2.16.840.1.101.3.4.3.20",
  "2.16.840.1.101.3.4.3.21",
  "2.16.840.1.101.3.4.3.22",
  "2.16.840.1.101.3.4.3.23",
  "2.16.840.1.101.3.4.3.24",
  "2.16.840.1.101.3.4.3.25",
  "2.16.840.1.101.3.4.3.26",
  "2.16.840.1.101.3.4.3.27",
  "2.16.840.1.101.3.4.3.28",
  "2.16.840.1.101.3.4.3.29",
  "2.16.840.1.101.3.4.3.30",
  "2.16.840.1.101.3.4.3.31",
  "2.16.840.1.101.3.4.4.1",
  "2.16.840.1.101.3.4.4.2",
  "2.16.840.1.101.3.4.4.3",
  "1.3.6.1.5.5.7.6.37",
  "1.3.6.1.5.5.7.6.38",
  "1.3.6.1.5.5.7.6.39",
  "1.3.6.1.5.5.7.6.40",
  "1.3.6.1.5.5.7.6.41",
  "1.3.6.1.5.5.7.6.42",
  "1.3.6.1.5.5.7.6.43",
  "1.3.6.1.5.5.7.6.44",
  "1.3.6.1.5.5.7.6.45",
  "1.3.6.1.5.5.7.6.46",
  "1.3.6.1.5.5.7.6.47",
  "1.3.6.1.5.5.7.6.48",
  "1.3.6.1.5.5.7.6.49",
  "1.3.6.1.5.5.7.6.50",
  "1.3.6.1.5.5.7.6.51",
  "1.3.6.1.5.5.7.6.52",
  "1.3.6.1.5.5.7.6.53",
  "1.3.6.1.5.5.7.6.54",
]);
const UNCHECKED_KEY_PREFIXES = ["2.16.840.1.114027.80."];

function knownKeyOid(oid) {
  return (
    typeof oid === "string" &&
    !UNCHECKED_KEY_OIDS.has(oid) &&
    !UNCHECKED_KEY_PREFIXES.some((prefix) => oid.startsWith(prefix))
  );
}

// RSASSA-PSS-params (RFC 4055 section 3.1). Absent fields take the RFC
// defaults: SHA-1, MGF1 with SHA-1, a salt of 20 octets, trailer 1.
function pssParameters(der, algorithm) {
  const parts = readChildren(der, algorithm).items;
  const params = parts[1];
  const result = { hash: "sha1", mgfHash: "sha1", saltLength: 20 };
  if (!params) {
    return result;
  }
  if (params.tag === 0x05 && params.contentEnd === params.contentStart) {
    return result;
  }
  if (params.tag !== 0x30) {
    return undefined;
  }
  for (const field of readChildren(der, params).items) {
    const inner = readTLV(der, field.contentStart, field.contentEnd);
    if (!inner) {
      return undefined;
    }
    if (field.tag === 0xa0) {
      result.hash = HASH_BY_OID[oidOf(der, inner)];
    } else if (field.tag === 0xa1) {
      if (oidOf(der, inner) !== OID_MGF1) {
        return undefined;
      }
      const hashAlgorithm = readChildren(der, inner).items[1];
      result.mgfHash = HASH_BY_OID[oidOf(der, hashAlgorithm)];
    } else if (field.tag === 0xa2) {
      const salt = readInteger(der, inner);
      if (salt === undefined || salt < 0n || salt > 65535n) {
        return undefined;
      }
      result.saltLength = Number(salt);
    } else if (field.tag === 0xa3) {
      if (readInteger(der, inner) !== 1n) {
        return undefined;
      }
    } else {
      return undefined;
    }
  }
  if (!result.hash || !result.mgfHash || result.hash !== result.mgfHash) {
    // Node cannot set a mask function digest apart from the message digest.
    return undefined;
  }
  return result;
}

// Whether the running runtime verifies a known-good signature for a key
// family and digest. A runtime whose crypto library lacks the digest may
// return false for a valid signature rather than throw (Bun with RSA and
// SHA-3), and a false would read as "not signed by this key". Families with
// no vector are not probed. One probe per family and digest, cached.
const probeResults = new Map();

function runtimeVerifies(family, digest) {
  const signatureBase64 = PROBE_SIGNATURES[family]?.[digest];
  if (!signatureBase64) {
    return true;
  }
  const cacheKey = `${family}:${digest}`;
  let result = probeResults.get(cacheKey);
  if (result === undefined) {
    try {
      const key = createPublicKey({
        key: Buffer.from(PROBE_KEYS[family === "ec" ? "ec" : "rsa"], "base64"),
        format: "der",
        type: "spki",
      });
      const signature = Buffer.from(signatureBase64, "base64");
      result =
        family === "rsa-pss"
          ? verify(
              digest,
              PROBE_MESSAGE,
              {
                key,
                padding: constants.RSA_PKCS1_PSS_PADDING,
                saltLength: 20,
              },
              signature,
            ) === true
          : verify(digest, PROBE_MESSAGE, key, signature) === true;
    } catch {
      result = false;
    }
    probeResults.set(cacheKey, result);
  }
  return result;
}

// Parsed parent keys, by the SPKI buffer they came from; null for a key that
// does not parse or is too large to check.
const parentKeys = new WeakMap();

function parentKey(parentSpki) {
  let key = parentKeys.get(parentSpki);
  if (key === undefined) {
    try {
      key = createPublicKey({ key: parentSpki, format: "der", type: "spki" });
      const details = key.asymmetricKeyDetails || {};
      if (
        (key.asymmetricKeyType === "dsa" &&
          details.modulusLength > MAX_DSA_P_BITS) ||
        ((key.asymmetricKeyType === "rsa" ||
          key.asymmetricKeyType === "rsa-pss") &&
          (details.modulusLength > MAX_RSA_BITS ||
            details.publicExponent > MAX_RSA_EXPONENT))
      ) {
        key = null;
      }
    } catch {
      key = null;
    }
    parentKeys.set(parentSpki, key);
  }
  return key;
}

/**
 * Check one certificate signature from raw bytes.
 *
 * @param {object} signed `{tbs, algorithm, signature}`: the child's stored
 *   tbsCertificate TLV bytes, its outer signatureAlgorithm TLV bytes and the
 *   signature BIT STRING TLV bytes
 * @param {Buffer} parentSpki the issuer's SubjectPublicKeyInfo DER
 * @param {string} [parentKeyOid] the OID of that key's algorithm, when known
 * @returns {boolean|undefined} true when the signature verifies, false when it
 *   was checked and does not (or the key family cannot have made it),
 *   undefined when it could not be checked here
 */
export function verifyCertificateSignature(signed, parentSpki, parentKeyOid) {
  try {
    const { tbs, algorithm, signature } = signed || {};
    if (!tbs || !algorithm || !signature || !parentSpki) {
      return undefined;
    }
    const algorithmTlv = readTLV(algorithm, 0, algorithm.length);
    const oid = oidOf(algorithm, algorithmTlv);
    const signatureTlv = readTLV(signature, 0, signature.length);
    if (!oid || signatureTlv?.tag !== 0x03) {
      return undefined;
    }
    // A signature BIT STRING with unused bits cannot be a whole signature.
    const unused = signature[signatureTlv.contentStart];
    if (signatureTlv.contentEnd <= signatureTlv.contentStart + 1) {
      return false;
    }
    if (unused !== 0) {
      return false;
    }
    const signatureBytes = signature.subarray(
      signatureTlv.contentStart + 1,
      signatureTlv.contentEnd,
    );
    let family;
    let digest;
    let pss;
    if (oid === OID_PSS) {
      pss = pssParameters(algorithm, algorithmTlv);
      if (!pss) {
        return undefined;
      }
      family = "rsa-pss";
      digest = pss.hash;
    } else if (SIGNATURE_ALGORITHMS[oid]) {
      [family, digest] = SIGNATURE_ALGORITHMS[oid];
    } else {
      return undefined;
    }
    if (parentKeyOid) {
      const expected =
        family === "rsa" || family === "rsa-pss"
          ? RSA_FAMILY.has(parentKeyOid)
          : family === "ec"
            ? parentKeyOid === OID_EC
            : family === "dsa"
              ? parentKeyOid === OID_DSA
              : family === "ml-dsa"
                ? parentKeyOid === oid
                : parentKeyOid === KEY_FAMILY_OIDS[family];
      if (!expected) {
        // A key this table does not know (a composite of RFC 10073, say)
        // cannot be checked, which is not the same as a signature that was
        // checked and failed: a known key of another family is a mismatch.
        return knownKeyOid(parentKeyOid) ? false : undefined;
      }
    }
    if (!runtimeVerifies(family, digest)) {
      return undefined;
    }
    const key = parentKey(parentSpki);
    if (!key) {
      return undefined;
    }
    if (family === "rsa-pss") {
      return verify(
        digest,
        tbs,
        {
          key,
          padding: constants.RSA_PKCS1_PSS_PADDING,
          saltLength: pss.saltLength,
        },
        signatureBytes,
      );
    }
    return verify(digest, tbs, key, signatureBytes);
  } catch {
    return undefined;
  }
}
