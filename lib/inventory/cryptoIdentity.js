// One identity for every cryptographic algorithm, whichever producer finds it
// (issue 4930). Every producer names an algorithm and builds its bom-ref
// through canonicalAlgorithm() here; none of them assembles a
// `crypto/algorithm/` string itself, so a code call, a certificate, a key
// file and a traced TLS group land on one component.
//
// The identity is (OID, parameter set). For a post-quantum algorithm the OID
// already names the parameter set, so the ref carries none. A classical key
// algorithm splits by key size and curve (RSA-2048 and RSA-3072 are separate
// components, as are ECDSA on P-256 and on P-384), and a size or curve the
// producer never saw keeps the family-level component: the size is never
// guessed. A signature algorithm is one component per signature OID.

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { recordDegradation } from "../core/buildLedger.js";
import { thoughtLog } from "../core/logger.js";
import { dirNameStr } from "../core/paths.js";
import { registerRunReset } from "../core/runState.js";
import {
  classicalSecurityStrength,
  curveSecurityStrength,
  namedGroupBits,
  resolveAlgorithmFamily,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";
import {
  classicalQuantumSecurityLevel,
  registryNameOfOidName,
} from "./cryptoRegistryNames.js";
import { curveInfo, SM2_CURVE_OID } from "./ecCurves.js";

const pqTable = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-pq-algorithms.json"), "utf-8"),
);

// The post-quantum table by OID: the registry name, its family and primitive,
// the parameter set, the NIST quantum security category, and the toolchain
// names the table records.
export const PQ_ALGORITHMS = pqTable.algorithms;

const PQ_BY_OID = new Map(PQ_ALGORITHMS.map((entry) => [entry.oid, entry]));

// The toolchain spellings of a post-quantum name, to its OID: the registry
// name, the Node type string, the WebCrypto name, the OpenSSL, Java and
// .NET names. "ML-DSA-65" and "ml-dsa-65" are one algorithm; matching is by
// the exact spelling and by the compact-upper form, so "ML_DSA_65" and
// "mldsa65" (the .NET shape) resolve too.
const PQ_OID_BY_NAME = new Map();
for (const entry of PQ_ALGORITHMS) {
  const names = [
    entry.name,
    entry.nodeType,
    entry.webCryptoName,
    entry.openSslName,
    entry.javaName,
    entry.dotNetName,
    // The stateful hash-based schemes name their parameter set in the
    // signature rather than the OID; each set name resolves to the scheme.
    ...Object.keys(entry.parameterSets || {}),
  ];
  for (const name of names) {
    if (typeof name !== "string" || !name) {
      continue;
    }
    PQ_OID_BY_NAME.set(name, entry.oid);
    PQ_OID_BY_NAME.set(name.toUpperCase().replace(/[^A-Z0-9]/g, ""), entry.oid);
  }
}

/**
 * The OID a post-quantum algorithm name spells, or undefined when the name
 * is not one the table records.
 *
 * @param {string} name detected algorithm name
 * @returns {string|undefined} dotted OID
 */
export function pqAlgorithmOidByName(name) {
  if (typeof name !== "string" || !name) {
    return undefined;
  }
  const exact = PQ_OID_BY_NAME.get(name);
  if (exact) {
    return exact;
  }
  return PQ_OID_BY_NAME.get(name.toUpperCase().replace(/[^A-Z0-9]/g, ""));
}

// The parameter sets the stateful hash-based rows carry, to their own NIST
// category. The OID of an HSS-LMS, XMSS or XMSSMT signature names the
// scheme, not the set, so a detection that spells the set refines the
// scheme row's identity (NIST SP 800-208 sections 4 and 5).
const PQ_PARAMETER_SETS = new Map();
for (const entry of PQ_ALGORITHMS) {
  for (const [set, refinement] of Object.entries(entry.parameterSets || {})) {
    const record = {
      entry,
      parameterSet: set,
      nistQuantumSecurityLevel: refinement.nistQuantumSecurityLevel,
    };
    PQ_PARAMETER_SETS.set(set, record);
    PQ_PARAMETER_SETS.set(set.toUpperCase().replace(/[^A-Z0-9]/g, ""), record);
  }
}

// The set-name prefixes the stateful rows spell, derived from the rows: a
// set name starts with its scheme token, then a separator, then the hash
// function of the set, and the hash functions of one row (SHA256 and SHAKE
// for LMS, SHA2 and SHAKE256 for XMSS and XMSSMT) share their first
// letters. `LMS_SHA`, `LMOTS_SHA`, `XMSS-SHA` and `XMSSMT-SHA` are
// therefore the shape a name states when it names a set of one of the
// schemes; a name with the shape that matches no set below is reported as
// a set the table does not know instead of vanishing (issue 4949).
const STATEFUL_SET_NAME_PREFIXES = new Map();
for (const entry of PQ_ALGORITHMS) {
  const sets = Object.keys(entry.parameterSets || {});
  if (!sets.length) {
    continue;
  }
  const hashTokens = sets.map((set) => set.split(/[_-]/)[1] ?? "");
  const commonHash = hashTokens.reduce((common, token) => {
    let end = 0;
    while (end < common.length && common[end] === token[end]) {
      end += 1;
    }
    return common.slice(0, end);
  });
  for (const set of sets) {
    const separatorAt = set.search(/[_-]/);
    const prefix = set.slice(0, separatorAt + 1) + commonHash;
    STATEFUL_SET_NAME_PREFIXES.set(
      prefix.toUpperCase().replace(/[^A-Z0-9]/g, ""),
      entry.name,
    );
  }
}

// The unknown set names already reported in this run, so a name that
// several producers see records the degradation once.
const UNKNOWN_STATEFUL_SETS_REPORTED = new Set();

/**
 * Record the degradation for a detected name that states a parameter set of
 * a stateful scheme the table knows but lists no such set for. The name
 * still resolves to no identity: nothing is guessed, and the loss is stated.
 *
 * @param {string} name detected algorithm name
 * @param {string} [scheme] scheme name an OID resolved to; when given, only
 *   the prefixes that map to that scheme match, so a name that states
 *   another scheme's set records nothing. A sighting by name alone passes
 *   none and keeps matching any stateful scheme.
 */
function noteUnknownStatefulSet(name, scheme) {
  if (typeof name !== "string" || !name) {
    return;
  }
  const compact = name.toUpperCase().replace(/[^A-Z0-9]/g, "");
  for (const [prefix, prefixScheme] of STATEFUL_SET_NAME_PREFIXES) {
    if (scheme !== undefined && prefixScheme !== scheme) {
      continue;
    }
    if (!compact.startsWith(prefix)) {
      continue;
    }
    if (UNKNOWN_STATEFUL_SETS_REPORTED.has(compact)) {
      return;
    }
    UNKNOWN_STATEFUL_SETS_REPORTED.add(compact);
    thoughtLog(
      `Skipping a detected name that states a ${prefixScheme} parameter set the identity table does not list: ${name}`,
    );
    recordDegradation("crypto.identity.set-unrecognized", {
      ecosystem: "generic",
      impact: "none",
      detail: `The detected name "${name}" states a parameter set of the ${prefixScheme} scheme that the identity table does not list, so it contributes no component to the CBOM.`,
    });
    return;
  }
}

// One degradation per name per run: a process that performs several runs,
// such as the server, reports the name again in the next scan.
registerRunReset("inventory:crypto-identity-unknown-sets", () =>
  UNKNOWN_STATEFUL_SETS_REPORTED.clear(),
);

/**
 * The parameter-set refinement a detected name states for a scheme row,
 * or undefined when the name names no set of that row. The compact-upper
 * form matches too, so "XMSSMT-SHAKE256_20/2_256" and
 * "xmssmtshake25620_2256" resolve the same way the toolchain names do.
 *
 * @param {object} pqRow the scheme row of the PQ table
 * @param {string} name the detected algorithm name
 * @returns {{parameterSet: string, nistQuantumSecurityLevel: number}|undefined}
 */
function pqParameterSetRefinement(pqRow, name) {
  if (!pqRow?.parameterSets || typeof name !== "string" || !name) {
    return undefined;
  }
  const record =
    PQ_PARAMETER_SETS.get(name) ??
    PQ_PARAMETER_SETS.get(name.toUpperCase().replace(/[^A-Z0-9]/g, ""));
  return record?.entry === pqRow ? record : undefined;
}

/**
 * The post-quantum table entry for an OID.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {object|undefined} table entry, or undefined for a classical OID
 */
export function pqAlgorithmEntry(oid) {
  return PQ_BY_OID.get(oid);
}

/**
 * Whether an OID names a post-quantum algorithm: a FIPS 203/204/205 set, its
 * pre-hash form, an RFC 10073 composite, or a stateful hash-based signature
 * (HSS/LMS RFC 8554 with the X.509 identifier of RFC 9708, XMSS and XMSS^MT
 * RFC 8391 with the X.509 identifiers of RFC 9802; NIST SP 800-208). A
 * composite key or signature counts as post-quantum material even though no
 * NIST category is assigned to the combination.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is post-quantum
 */
export function isPostQuantumAlgorithmOid(oid) {
  return PQ_BY_OID.has(oid);
}

/**
 * Whether an OID names a key form that RFC 9881 section 8.3 forbids in X.509
 * certificates (HashML-DSA). A certificate carrying one is reported, not
 * rejected: the CBOM states facts.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the key form must not appear in a certificate
 */
export function x509KeyForbiddenInCertificate(oid) {
  return PQ_BY_OID.get(oid)?.x509SpkiForbidden === true;
}

// Public-key OIDs (RFC 8017, RFC 5480, RFC 8410, FIPS 186-4) and the names
// Go's crypto/x509 prints, which the certificate producers agreed on. An EC
// key resolves its curve from the SPKI, never from the key size.
const KEY_NAMES_BY_OID = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.2.840.10045.2.1": "ECDSA",
  "1.2.840.10040.4.1": "DSA",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "1.3.101.110": "X25519",
  "1.3.101.111": "X448",
};

// Classical signature OIDs to the names Go's crypto/x509 prints, so both
// producers agree (RFC 8017 for RSASSA, RFC 5480 for ECDSA, RFC 8410 for
// EdDSA). Go names neither GM/T signature, so those two follow the names in
// data/crypto-oid.json; cryptoRegistryNames.js notes where Bouncy Castle reads
// 1.2.156.10197.1.504 differently.
const SIGNATURE_NAMES_BY_OID = {
  "1.2.840.113549.1.1.4": "MD5-RSA",
  "1.2.840.113549.1.1.5": "SHA1-RSA",
  "1.2.840.113549.1.1.11": "SHA256-RSA",
  "1.2.840.113549.1.1.12": "SHA384-RSA",
  "1.2.840.113549.1.1.13": "SHA512-RSA",
  "1.2.840.113549.1.1.14": "SHA224-RSA",
  "1.2.840.10045.4.1": "ECDSA-SHA1",
  "1.2.840.10045.4.3.1": "ECDSA-SHA224",
  "1.2.840.10045.4.3.2": "ECDSA-SHA256",
  "1.2.840.10045.4.3.3": "ECDSA-SHA384",
  "1.2.840.10045.4.3.4": "ECDSA-SHA512",
  "1.2.840.10040.4.3": "DSA-SHA1",
  "2.16.840.1.101.3.4.3.2": "DSA-SHA256",
  "1.2.156.10197.1.501": "SM2withSM3",
  "1.2.156.10197.1.504": "SM3withRSA",
  // GOST R 34.10 signatures (RFC 4491 and RFC 9215), which neither Go nor the
  // registry data names.
  "1.2.643.2.2.3": "GOSTR3411-94-with-GOSTR3410-2001",
  "1.2.643.7.1.1.3.2": "GOSTR3410-2012-256",
  "1.2.643.7.1.1.3.3": "GOSTR3410-2012-512",
};

// RSASSA-PSS OID 1.2.840.113549.1.1.10 names both a key type and a signature
// scheme, and every producer resolves it to one component: the scheme name,
// with no size split. The key size stays on the key component that carries
// the key, so no fact is lost.
const RSASSA_PSS_OID = "1.2.840.113549.1.1.10";

// The classical signature algorithm OIDs: the RSA, ECDSA, DSA and SM2
// signatures the signature name table lists, and the other classical
// signature OIDs a certificate states: PKCS #1 v1.5 with MD2, SHA-512/224
// and SHA-512/256 (RFC 8017), with SHA-3 (NIST CSOR), RSASSA-PSS (whose OID
// doubles as the signature algorithm of a PSS certificate), DSA with SHA-224
// and SHA-3, ECDSA with SHA-3, RSASSA-PSS and ECDSA with SHAKE (RFC 8692),
// Ed25519 and Ed448 (RFC 8410), and GOST R 34.10-2001 and 34.10-2012
// (RFC 4491, RFC 9215). The rsaEncryption, id-ecPublicKey and id-dsa key
// OIDs are included too, because a CBOM may name the key family's
// algorithm asset as the signature algorithm. An OID outside this set is not
// thereby classical: an unsigned certificate (id-alg-unsigned, RFC 9925) and
// a Merkle tree certificate proof (id-alg-mtcProof,
// draft-ietf-plants-merkle-tree-certs) carry no classical signature a chain
// can re-issue, and neither does a scheme the tables do not know.
const CLASSICAL_SIGNATURE_OIDS = new Set([
  ...Object.keys(SIGNATURE_NAMES_BY_OID),
  "1.2.840.113549.1.1.1",
  "1.2.840.113549.1.1.2",
  "1.2.840.113549.1.1.15",
  "1.2.840.113549.1.1.16",
  RSASSA_PSS_OID,
  "2.16.840.1.101.3.4.3.13",
  "2.16.840.1.101.3.4.3.14",
  "2.16.840.1.101.3.4.3.15",
  "2.16.840.1.101.3.4.3.16",
  "1.2.840.10040.4.1",
  "2.16.840.1.101.3.4.3.1",
  "2.16.840.1.101.3.4.3.5",
  "2.16.840.1.101.3.4.3.6",
  "2.16.840.1.101.3.4.3.7",
  "2.16.840.1.101.3.4.3.8",
  "1.2.840.10045.2.1",
  "2.16.840.1.101.3.4.3.9",
  "2.16.840.1.101.3.4.3.10",
  "2.16.840.1.101.3.4.3.11",
  "2.16.840.1.101.3.4.3.12",
  "1.3.6.1.5.5.7.6.30",
  "1.3.6.1.5.5.7.6.31",
  "1.3.6.1.5.5.7.6.32",
  "1.3.6.1.5.5.7.6.33",
  "1.3.101.112",
  "1.3.101.113",
  "1.2.643.2.2.3",
  "1.2.643.7.1.1.3.2",
  "1.2.643.7.1.1.3.3",
]);

/**
 * Whether an OID names a classical signature algorithm the tables know.
 * The complement of the post-quantum and classical tables together is not
 * classical: it holds the schemes no table classifies, and the OIDs that
 * state no signature at all.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is a known classical signature algorithm
 */
export function isClassicalSignatureAlgorithmOid(oid) {
  return CLASSICAL_SIGNATURE_OIDS.has(oid);
}

// The OIDs a certificate may state when it carries no signature to verify:
// id-alg-unsigned (RFC 9925) says the signatureValue is a zero-length BIT
// STRING, and id-alg-noSignature (RFC 5272) says the signature is not
// present. The signature OID of such a certificate classifies neither way.
const NO_SIGNATURE_OIDS = new Set(["1.3.6.1.5.5.7.6.36", "1.3.6.1.5.5.7.6.2"]);

/**
 * Whether an OID states that a certificate carries no signature.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID names the absence of a signature
 */
export function isNoSignatureAlgorithmOid(oid) {
  return NO_SIGNATURE_OIDS.has(oid);
}

// The public-key OIDs of the classical key-pair families (RSA, RSASSA-PSS,
// ECDSA, DSA, Ed25519 and Ed448), the keys a post-quantum-signed
// certificate can still bind, and whose signing trust a re-key moves.
const CLASSICAL_KEY_OIDS = new Set([
  "1.2.840.113549.1.1.1",
  RSASSA_PSS_OID,
  "1.2.840.10045.2.1",
  "1.2.840.10040.4.1",
  "1.3.101.112",
  "1.3.101.113",
]);

/**
 * Whether an OID names a classical key-pair algorithm the tables know. The
 * agreement-only OIDs (X25519, X448) and the schemes no table knows are
 * not key pairs a certificate re-key moves.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is a known classical key algorithm
 */
export function isClassicalKeyAlgorithmOid(oid) {
  return CLASSICAL_KEY_OIDS.has(oid);
}

export { KEY_NAMES_BY_OID, SIGNATURE_NAMES_BY_OID };

/**
 * Build the bom-ref of an algorithm identity. The parameter set is the part
 * after the OID; a post-quantum algorithm encodes its parameter set in the
 * OID and carries none.
 *
 * @param {string} name canonical algorithm name
 * @param {string} oid dotted algorithm OID
 * @param {string} [parameterSetId] parameter-set suffix, omitted for PQ
 * @returns {string} bom-ref
 */
export function buildAlgorithmBomRef(name, oid, parameterSetId) {
  const suffix = parameterSetId ? `-${encodeURIComponent(parameterSetId)}` : "";
  return `crypto/algorithm/${encodeURIComponent(name)}@${oid}${suffix}`;
}

/**
 * The bom-ref of an algorithm component that has no OID (AES-CTR, or AES of
 * an unknown size): the name is all that identifies it.
 *
 * @param {string} name algorithm name
 * @returns {string} bom-ref
 */
export function buildNamedAlgorithmBomRef(name) {
  return `crypto/algorithm/${encodeURIComponent(name)}@${encodeURIComponent(name)}`;
}

// The names the toolchains use for the five NIST curves, mapped to the short
// form the certificate producers agreed on ("ECDSA-P256").
const NIST_CURVE_ALIASES = {
  P192: "P192",
  SECP192R1: "P192",
  PRIME192V1: "P192",
  P224: "P224",
  SECP224R1: "P224",
  P256: "P256",
  PRIME256V1: "P256",
  SECP256R1: "P256",
  P384: "P384",
  SECP384R1: "P384",
  P521: "P521",
  SECP521R1: "P521",
};

/**
 * The short form a curve contributes to a classical EC name and ref: P256
 * for the NIST prime curves, otherwise the registry name (secp256k1,
 * brainpoolP256r1). SM2 is its own algorithm, not a curve suffix.
 *
 * @param {string} [curveOid] named-curve OID from a DER walk
 * @param {string} [curveName] curve name a producer saw, when it has no OID
 * @returns {string|undefined} short name, or undefined when unknown or SM2
 */
export function curveShortName(curveOid, curveName) {
  if (curveOid === SM2_CURVE_OID) {
    return undefined;
  }
  const info = curveInfo(curveOid);
  if (info) {
    return info.nist ? `P${info.bits}` : info.name;
  }
  // No OID: accept the names the toolchains use for the NIST curves, and
  // keep every other spelling verbatim. Node spells P-256, OpenSSL
  // prime256v1, the registry secp256r1; all are one curve.
  const compact = String(curveName || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
  const nist = NIST_CURVE_ALIASES[compact];
  if (nist) {
    return nist;
  }
  const raw = String(curveName || "").trim();
  return raw || undefined;
}

/**
 * Name a classical key algorithm the way the BOM model requires, from the
 * SPKI OID and the parameters the producer saw, never from a platform name
 * for an algorithm it may not know. Post-quantum names come from the shared
 * table; RSA-PSS always resolves to the scheme name RSASSA-PSS, whatever the
 * key size. Unknown algorithms keep their dotted OID.
 *
 * @param {object} context `{oid, curveOid, curve, bits}` from the DER walk,
 *   the report or the source analysis
 * @returns {string|undefined} key name such as `ML-DSA-65`, `RSA-2048`, `ECDSA-P256`
 */
export function keyAlgorithmName(context) {
  const oid = context?.oid;
  if (!oid) {
    return undefined;
  }
  const pq = PQ_BY_OID.get(oid);
  if (pq) {
    return pq.name;
  }
  // The key name keeps the size: the public-key components and the
  // trustinspector contract are named "RSA-PSS-2048". The algorithm
  // component for this OID stays one RSASSA-PSS (see canonicalAlgorithm),
  // which is why this function is not what builds component identities.
  if (oid === RSASSA_PSS_OID) {
    const pssBits = Number(context?.bits);
    return Number.isInteger(pssBits) && pssBits > 0
      ? `RSA-PSS-${pssBits}`
      : "RSA-PSS";
  }
  const bits = Number(context?.bits);
  const hasBits = Number.isInteger(bits) && bits > 0;
  if (oid === "1.2.840.113549.1.1.1") {
    return hasBits ? `RSA-${bits}` : "RSA";
  }
  if (oid === "1.2.840.10040.4.1") {
    return hasBits ? `DSA-${bits}` : "DSA";
  }
  if (oid === "1.2.840.10045.2.1") {
    // The curve comes from the SPKI or the caller's name, never from the
    // size: secp256k1, SM2 and the brainpool curves are not NIST P-curves.
    // An unknown curve and explicit parameters leave the family name.
    if (context?.curveOid === SM2_CURVE_OID) {
      return "SM2";
    }
    const short = curveShortName(context?.curveOid, context?.curve);
    if (!short) {
      return "ECDSA";
    }
    return `ECDSA-${short}`;
  }
  return KEY_NAMES_BY_OID[oid] || registryName(oid) || oid;
}

/**
 * The short key-type name the certificate's algorithm property carries, the
 * same spellings the trustinspector binary reports for the same key: the
 * classical families by their common name, the SM2 curve by its own, the
 * post-quantum table name for a PQ OID, and the dotted OID when nothing
 * else names the key. Unlike keyAlgorithmName this
 * carries no size, so both producers write one value per key type.
 *
 * @param {object} context `{oid, curveOid}` from the DER walk or the report
 * @returns {string|undefined} key type such as `RSA`, `ECDSA`, `SM2`, `ML-DSA-65`
 */
export function publicKeyType(context) {
  const oid = context?.oid;
  if (!oid) {
    return undefined;
  }
  const pq = PQ_BY_OID.get(oid);
  if (pq) {
    return pq.name;
  }
  if (oid === "1.2.840.113549.1.1.1" || oid === RSASSA_PSS_OID) {
    return "RSA";
  }
  if (oid === "1.2.840.10040.4.1") {
    return "DSA";
  }
  if (oid === "1.2.840.10045.2.1") {
    return context?.curveOid === SM2_CURVE_OID ? "SM2" : "ECDSA";
  }
  return KEY_NAMES_BY_OID[oid] || registryName(oid) || oid;
}

// The name the algorithm component of an OID carries, for the OIDs the short
// tables above do not list.
function registryName(oid) {
  return canonicalAlgorithm({ oid })?.name;
}

/**
 * Name a signature algorithm: the post-quantum table first (an ML-DSA
 * certificate signs with the key's algorithm), then Go's classical names,
 * then the name of the OID's algorithm component, then the dotted OID. Never
 * "0" or "unknown".
 *
 * @param {object} context `{oid}` or a trusted producer name
 * @returns {string|undefined} signature name such as `ML-DSA-65`, `SHA256-RSA`
 */
export function signatureAlgorithmName(context) {
  const oid = context?.oid;
  if (!oid) {
    return undefined;
  }
  return (
    PQ_BY_OID.get(oid)?.name ||
    SIGNATURE_NAMES_BY_OID[oid] ||
    registryName(oid) ||
    oid
  );
}

/**
 * The algorithmProperties an OID alone decides: primitive, parameter set and
 * NIST quantum security level from the shared table for a post-quantum
 * algorithm; the category the standard states for a classical one (0 for an
 * algorithm a quantum computer breaks, the AES and SHA categories for a
 * symmetric cipher or a digest) and nothing where the standard states none.
 * The size and curve variants are the caller's to add.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {object|undefined} `{primitive, parameterSetIdentifier, nistQuantumSecurityLevel}` when known
 */
export function algorithmComponentMetadata(oid) {
  const pq = PQ_BY_OID.get(oid);
  if (pq) {
    return {
      primitive: pq.primitive,
      parameterSetIdentifier: pq.parameterSet,
      nistQuantumSecurityLevel: pq.nistQuantumSecurityLevel,
    };
  }
  const identity = canonicalAlgorithm({ oid });
  if (identity && identity.nistQuantumSecurityLevel !== undefined) {
    return { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel };
  }
  return undefined;
}

// Key agreement over an EC key (RFC 5480 id-ecPublicKey is one OID for ECDSA
// and ECDH keys). The family follows what the code does with the key: ECDH
// when key agreement is the only use seen, ECDSA when signing is seen or
// nothing is seen (a certificate or key file states no use). The identity,
// the OID plus the curve, stays one component either way.
const EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";

/**
 * The algorithm family of an id-ecPublicKey component from the operations
 * seen for it. ECDH when a key derivation is seen and no signing, verifying
 * or tagging is; ECDSA otherwise, including when nothing is seen.
 *
 * @param {string} oid dotted algorithm OID of the component
 * @param {string[]} [cryptoFunctions] operations seen for the component
 * @returns {string|undefined} `"ECDH"` or `"ECDSA"` for an id-ecPublicKey
 *   component, undefined for every other OID
 */
export function ecPublicKeyFamily(oid, cryptoFunctions = []) {
  if (oid !== EC_PUBLIC_KEY_OID) {
    return undefined;
  }
  const functions = new Set(cryptoFunctions);
  const signs = ["sign", "verify", "tag"].some((fn) => functions.has(fn));
  return functions.has("keyderive") && !signs ? "ECDH" : "ECDSA";
}

/**
 * Set the family, primitive and name of an id-ecPublicKey component from the
 * operations recorded on it. The name follows the family (`ECDH-P384` for a
 * key only used for agreement, `ECDSA-P384` otherwise); the bom-ref names the
 * key (`EC-P384`) and does not change. Components with any other OID are
 * left alone.
 *
 * @param {object} component cryptographic-asset component
 * @param {string[]} [operations] the operations to read instead of the
 *   component's own cryptoFunctions, for a producer whose use fact is a
 *   certificate's keyUsage rather than a recorded operation
 * @returns {string|undefined} the family set, or undefined when none applies
 */
export function applyEcPublicKeyFamily(component, operations = undefined) {
  const crypto = component?.cryptoProperties;
  const algorithmProperties = crypto?.algorithmProperties;
  if (!algorithmProperties) {
    return undefined;
  }
  const family = ecPublicKeyFamily(
    crypto.oid,
    operations ?? algorithmProperties.cryptoFunctions,
  );
  if (!family) {
    return undefined;
  }
  algorithmProperties.algorithmFamily = family;
  if (family === "ECDH") {
    algorithmProperties.primitive = "key-agree";
  } else if (algorithmProperties.primitive === "key-agree") {
    delete algorithmProperties.primitive;
  }
  if (typeof component.name === "string") {
    component.name = component.name.replace(/^ECD(?:SA|H)(?=-|$)/, family);
  }
  return family;
}

// A key-agreement algorithm the registry lists by its lower-case name
// (`x25519|x448`) belongs to the ECDH family, which no name rule finds.
const FAMILY_BY_NAME = new Map([
  ["x25519", "ECDH"],
  ["x448", "ECDH"],
]);

function classicalIdentity({
  oid,
  name,
  family,
  primitive,
  parameterSetIdentifier,
  bomRefParameterSet,
  ellipticCurve,
  keyFamily,
  refName = name,
}) {
  return {
    kind: "classical",
    name,
    oid,
    algorithmFamily:
      family ??
      FAMILY_BY_NAME.get(name) ??
      // SHAKE and KMAC (128, 256) are SHA-3 family variants in the registry.
      (/^(?:SHAKE|KMAC)(?:128|256)$/.test(name) ? "SHA-3" : undefined) ??
      resolveAlgorithmFamily(name) ??
      // RC2-CBC, IDEA-CBC: the registry names a mode after the family.
      resolveAlgorithmFamily(name.split("-")[0]),
    primitive,
    parameterSetIdentifier,
    // The strength SP 800-57 Table 2 states for the key size the identity
    // carries (a modulus, a curve or a named group), so a key-derived
    // component states the level CBS-003 compares. A size between two rows
    // gets the lower row's strength (classicalSecurityStrength).
    classicalSecurityLevel: classicalLevel(keyFamily, {
      parameterSetIdentifier,
      ellipticCurve,
    }),
    // The category the standard states for the name, or none: an algorithm
    // that is not recognised never defaults to 0.
    nistQuantumSecurityLevel: classicalQuantumSecurityLevel(name),
    ellipticCurve,
    identityKey: `${oid}|${bomRefParameterSet || ""}`,
    bomRef: buildAlgorithmBomRef(refName, oid, bomRefParameterSet),
  };
}

// The classical security strength of an identity's key size: the modulus of
// an rsa or ff key, the curve size of an ec key, a named group's prime.
function classicalLevel(keyFamily, algorithmProperties) {
  if (keyFamily === "ec") {
    return curveSecurityStrength(algorithmProperties.ellipticCurve);
  }
  if (keyFamily === "rsa" || keyFamily === "ff") {
    const bits = /^\d+$/.test(
      String(algorithmProperties.parameterSetIdentifier ?? ""),
    )
      ? Number(algorithmProperties.parameterSetIdentifier)
      : namedGroupBits(algorithmProperties.parameterSetIdentifier);
    return classicalSecurityStrength(keyFamily, bits);
  }
  return undefined;
}

const RSA_KEY_OID = "1.2.840.113549.1.1.1";
const DSA_KEY_OID = "1.2.840.10040.4.1";
const RSA_X500_OID = "2.5.8.1.1";
const ID_ECDH_OID = "1.3.132.1.12";
const X25519_OID = "1.3.101.110";
const X448_OID = "1.3.101.111";
const ED25519_OID = "1.3.101.112";
const ED448_OID = "1.3.101.113";

// The modulus length of an RSA or DSA key from what the producer passed.
function modulusSuffix(context, oid) {
  const fromBits = Number(context.keyBits);
  const hasBits = Number.isInteger(fromBits) && fromBits > 0;
  if (context.parameterSet === undefined || context.parameterSet === null) {
    return hasBits ? String(fromBits) : undefined;
  }
  const fromSet = Number(context.parameterSet);
  if (!Number.isInteger(fromSet) || fromSet <= 0) {
    throw new TypeError(
      `canonicalAlgorithm: parameterSet ${JSON.stringify(context.parameterSet)} is not a modulus length for OID ${oid}`,
    );
  }
  if (hasBits && fromBits !== fromSet) {
    throw new TypeError(
      `canonicalAlgorithm: keyBits ${fromBits} and parameterSet ${fromSet} disagree for OID ${oid}`,
    );
  }
  return String(fromSet);
}

function ecKeyIdentity(oid, defaultBase, context) {
  const short = curveShortName(context.curveOid, context.curve);
  const curveResolution = short ? resolveEllipticCurve(short) : undefined;
  const base = oid === ID_ECDH_OID ? "ECDH" : defaultBase;
  return classicalIdentity({
    oid,
    name: short ? `${base}-${short}` : base,
    family: base,
    ellipticCurve: curveResolution?.ellipticCurve,
    keyFamily: "ec",
    bomRefParameterSet: short,
    parameterSetIdentifier: oid === ID_ECDH_OID ? short : undefined,
    // An id-ecPublicKey key is one identity whether the code signs or agrees
    // with it, so its ref names the key, not the use.
    refName:
      oid === EC_PUBLIC_KEY_OID ? (short ? `EC-${short}` : "EC") : undefined,
  });
}

// A name and an OID the producer passed together that name different
// algorithms: the OID is kept and the name is recorded, so a reader can see
// the producer disagreed with itself.
function withDivergence(identity, context) {
  if (typeof context.name === "string" && context.name) {
    const named = pqAlgorithmOidByName(context.name);
    if (named && named !== identity.oid) {
      identity.divergence = `name ${context.name} resolves to OID ${named}, kept OID ${identity.oid}`;
    }
  }
  return identity;
}

/**
 * One identity for an algorithm: the canonical name, its bom-ref, and every
 * algorithmProperties field the identity alone decides. The producer passes
 * what it saw; the identity never guesses a size or a curve it was not
 * given. Returns undefined when the OID (or the only name given) maps to no
 * algorithm, so the caller skips the detection rather than emitting a
 * component without an OID.
 *
 * @param {object} context What the producer saw
 * @param {string} [context.oid] dotted algorithm OID
 * @param {string} [context.name] detected algorithm name, used to find the OID
 * @param {string} [context.curve] curve name the producer saw
 * @param {string} [context.curveOid] curve OID from a DER walk, over the name
 * @param {number} [context.keyBits] RSA or DSA modulus length, or the length
 *   of a Diffie-Hellman prime, in bits
 * @param {string} [context.parameterSet] parameter-set string for a generic
 *   OID (a Diffie-Hellman group, say), carried into the ref as-is
 * @param {string} [context.role] `"key"` or `"signature"`; informational
 * @returns {object|undefined} `{name, bomRef, oid, kind, algorithmFamily,
 *   primitive, parameterSetIdentifier, nistQuantumSecurityLevel,
 *   ellipticCurve, identityKey}`
 */
export function canonicalAlgorithm(context = {}) {
  const identity = resolveIdentity(context);
  return identity ? withDivergence(identity, context) : identity;
}

function resolveIdentity(context) {
  const oid =
    context.oid ||
    (typeof context.name === "string"
      ? oidOfName(context.name) || pqAlgorithmOidByName(context.name)
      : undefined);
  if (!oid) {
    // A name that states a parameter set of a stateful scheme but matches
    // no set of the table: the identity stays undefined (nothing is
    // guessed) and the run records the name instead of losing it in
    // silence (issue 4949).
    noteUnknownStatefulSet(context.name);
    return undefined;
  }
  const pq = PQ_BY_OID.get(oid);
  if (pq) {
    // For a post-quantum algorithm the OID already names the parameter set,
    // so the ref carries none and the producer's own spelling of the name
    // (a Node type string, a WebCrypto name) is replaced by the registry's.
    // The stateful hash-based schemes are the exception: their OID names the
    // scheme and the signature names the set, so a detected set refines the
    // identity and joins the ref.
    const refinement = pqParameterSetRefinement(pq, context.name);
    if (pq.parameterSets && !refinement) {
      // A producer that passes the scheme OID together with the set name
      // (golem, rusi and kosi all pass both) lands here when the name states
      // a set the table does not list: the sighting resolves at scheme level,
      // so the set would vanish without a note on the road the real
      // producers take (issue 4949). The note is restricted to the row's own
      // scheme, and the identity stays the scheme-level one.
      noteUnknownStatefulSet(context.name, pq.name);
    }
    const parameterSet = refinement?.parameterSet ?? pq.parameterSet;
    return {
      kind: pq.kind,
      name: pq.name,
      oid,
      algorithmFamily: pq.family,
      primitive: pq.primitive,
      parameterSetIdentifier: parameterSet,
      nistQuantumSecurityLevel:
        refinement?.nistQuantumSecurityLevel ?? pq.nistQuantumSecurityLevel,
      ellipticCurve: undefined,
      // A refined identity keys its set beside the OID: two XMSS signatures
      // of different sets are two keys, and one that names no set stays a
      // third. Without the set in the key every sighting of the scheme
      // collapsed into one component and the sets were lost in the merge.
      identityKey: refinement?.parameterSet
        ? `${oid}|${refinement.parameterSet}`
        : oid,
      bomRef: buildAlgorithmBomRef(pq.name, oid, refinement?.parameterSet),
    };
  }
  if (oid === RSASSA_PSS_OID) {
    return classicalIdentity({
      oid,
      name: "RSASSA-PSS",
      family: resolveAlgorithmFamily("RSASSA-PSS"),
      primitive: "signature",
    });
  }
  if (oid === RSA_X500_OID) {
    // The X.500 `rsa` algorithm is the family-level RSA key (rusi and
    // scalasem report it for a call that never states a size).
    return resolveIdentity({ ...context, oid: RSA_KEY_OID });
  }
  if (oid === RSA_KEY_OID || oid === DSA_KEY_OID) {
    // RSA and DSA split by modulus length; a length the producer never saw
    // keeps the family-level component. The length comes from keyBits or,
    // for a producer that only has a parameter-set string, from that; a
    // parameter set that is not a length is an error, not an ignored field.
    const suffix = modulusSuffix(context, oid);
    const base = oid === RSA_KEY_OID ? "RSA" : "DSA";
    return classicalIdentity({
      oid,
      name: suffix ? `${base}-${suffix}` : base,
      // A plain RSA key names no CycloneDX family (the enum has the RSASSA
      // and RSAES schemes, not the key type); DSA has one.
      ...(oid === DSA_KEY_OID ? { family: "DSA" } : {}),
      keyFamily: oid === RSA_KEY_OID ? "rsa" : "ff",
      parameterSetIdentifier: suffix,
      bomRefParameterSet: suffix,
    });
  }
  if (oid === EC_PUBLIC_KEY_OID) {
    // An EC key splits by curve; the curve goes to ellipticCurve and into
    // the ref, never guessed from the key size. SM2 is its own algorithm.
    if (context.curveOid === SM2_CURVE_OID) {
      // SM2 is its own identity, distinct from a curve-less ECDSA key on
      // the same OID: SM2 is the parameter set, in the field and in the ref.
      return classicalIdentity({
        oid,
        name: "SM2",
        parameterSetIdentifier: "SM2",
        bomRefParameterSet: "SM2",
      });
    }
    return ecKeyIdentity(oid, "ECDSA", context);
  }
  // A bare curve finding (rusi reports `P-256`) names no algorithm: it maps
  // to the EC key algorithm with the curve set.
  if (oid !== EC_PUBLIC_KEY_OID && curveInfo(oid)) {
    return ecKeyIdentity(EC_PUBLIC_KEY_OID, "ECDSA", {
      ...context,
      curveOid: oid,
    });
  }
  if (oid === X25519_OID || oid === X448_OID) {
    // RFC 7748: the algorithm runs on a Montgomery curve, and the registry
    // names the curve (other/Curve25519, other/Curve448), so the identity
    // states it and a curve-reading policy finds the use.
    return classicalIdentity({
      oid,
      name: oid === X25519_OID ? "x25519" : "x448",
      ellipticCurve: oid === X25519_OID ? "other/Curve25519" : "other/Curve448",
      keyFamily: "ec",
    });
  }
  if (oid === ED25519_OID || oid === ED448_OID) {
    // RFC 8032: the signature runs on an Edwards curve, named the way the
    // registry names it (other/Ed25519, other/Ed448).
    return classicalIdentity({
      oid,
      name: oid === ED25519_OID ? "Ed25519" : "Ed448",
      ellipticCurve: oid === ED25519_OID ? "other/Ed25519" : "other/Ed448",
      keyFamily: "ec",
    });
  }
  if (KEY_NAMES_BY_OID[oid]) {
    return classicalIdentity({ oid, name: KEY_NAMES_BY_OID[oid] });
  }
  const signatureName = SIGNATURE_NAMES_BY_OID[oid];
  if (signatureName && !KEY_NAMES_BY_OID[oid]) {
    // A signature-only OID is one component, named the way Go names it.
    return classicalIdentity({
      oid,
      name: signatureName,
      family: resolveAlgorithmFamily(signatureName),
      primitive: "signature",
    });
  }
  // A generic classical OID: the data/crypto-oid.json name, spelled the way
  // the CycloneDX registry spells it, and a parameter set the producer
  // states (a DH group, say) splits the identity. A curve the producer saw,
  // and no stated group, splits it the same way an EC key is split: two
  // ECDH curves are two identities.
  const oidName = nameOfOid(oid);
  if (oidName) {
    const registryName = registryNameOfOidName(oidName) || oidName;
    if (oid === ID_ECDH_OID) {
      return ecKeyIdentity(oid, "ECDH", context);
    }
    const isDiffieHellman = registryName === "FFDH";
    // A Diffie-Hellman key file states its prime, which stands for the group
    // the way a modulus does for RSA.
    const parameterSet =
      context.parameterSet ||
      (isDiffieHellman ? modulusSuffix({ keyBits: context.keyBits }) : "");
    const suffix = parameterSet
      ? String(parameterSet)
      : curveShortName(context.curveOid, context.curve);
    const curveResolution =
      suffix && !parameterSet ? resolveEllipticCurve(suffix) : undefined;
    // The registry names a sized RSA-OAEP and a Diffie-Hellman group
    // `RSA-OAEP-2048` and `FFDH-2048`, so the size stays visible in the name.
    // The parameter set of PBKDF2 is its digest: `PBKDF2-SHA-256`.
    const sizedName =
      suffix && ["RSA-OAEP", "FFDH", "PBKDF2"].includes(registryName)
        ? `${registryName}-${suffix}`
        : registryName;
    return classicalIdentity({
      oid,
      name: sizedName,
      parameterSetIdentifier: suffix,
      bomRefParameterSet: suffix,
      ellipticCurve: curveResolution?.ellipticCurve,
      keyFamily: isDiffieHellman ? "ff" : undefined,
    });
  }
  return undefined;
}

// The data/crypto-oid.json spellings by OID. Several names share an OID
// (Ed25519 and ed25519); the shortest, then alphabetically first, wins, so
// the choice cannot depend on object key order.
let cryptoOids;
let namesByOid;
function loadCryptoOids() {
  if (namesByOid) {
    return namesByOid;
  }
  cryptoOids = JSON.parse(
    readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
  );
  namesByOid = new Map();
  for (const [name, entry] of Object.entries(cryptoOids)) {
    if (!entry?.oid) {
      continue;
    }
    const first = namesByOid.get(entry.oid);
    if (
      first === undefined ||
      name.length < first.length ||
      (name.length === first.length && name < first)
    ) {
      namesByOid.set(entry.oid, name);
    }
  }
  return namesByOid;
}

function nameOfOid(oid) {
  return loadCryptoOids().get(oid);
}

// Registry spelling to OID, so a name this module produces (`AES-256-GCM`,
// `SHA-256`) resolves back to the identity it came from. A registry name two
// OIDs share maps to null and resolves to nothing rather than to a guess.
let oidsByRegistryName;

function oidOfRegistryName(name) {
  if (!oidsByRegistryName) {
    loadCryptoOids();
    oidsByRegistryName = new Map();
    for (const [oidName, entry] of Object.entries(cryptoOids)) {
      const registryName = entry?.oid && registryNameOfOidName(oidName);
      if (!registryName || registryName === oidName) {
        continue;
      }
      const known = oidsByRegistryName.get(registryName);
      oidsByRegistryName.set(
        registryName,
        known === undefined || known === entry.oid ? entry.oid : null,
      );
    }
  }
  return oidsByRegistryName.get(name) || undefined;
}

function oidOfName(name) {
  loadCryptoOids();
  return cryptoOids[name]?.oid || oidOfRegistryName(name);
}
