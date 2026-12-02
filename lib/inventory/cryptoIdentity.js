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

import { dirNameStr } from "../core/paths.js";
import {
  resolveAlgorithmFamily,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";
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
  for (const name of [
    entry.name,
    entry.nodeType,
    entry.webCryptoName,
    entry.openSslName,
    entry.javaName,
    entry.dotNetName,
  ]) {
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
 * pre-hash form, or an RFC 10082 composite. A composite key or signature
 * counts as post-quantum material even though no NIST category is assigned to
 * the combination.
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
// EdDSA).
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
};

// RSASSA-PSS OID 1.2.840.113549.1.1.10 names both a key type and a signature
// scheme, and every producer resolves it to one component: the scheme name,
// with no size split. The key size stays on the key component that carries
// the key, so no fact is lost.
const RSASSA_PSS_OID = "1.2.840.113549.1.1.10";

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
function curveShortName(curveOid, curveName) {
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
  return KEY_NAMES_BY_OID[oid] || oid;
}

/**
 * Name a signature algorithm: the post-quantum table first (an ML-DSA
 * certificate signs with the key's algorithm), then Go's classical names,
 * then the dotted OID. Never "0" or "unknown".
 *
 * @param {object} context `{oid}` or a trusted producer name
 * @returns {string|undefined} signature name such as `ML-DSA-65`, `SHA256-RSA`
 */
export function signatureAlgorithmName(context) {
  const oid = context?.oid;
  if (!oid) {
    return undefined;
  }
  return PQ_BY_OID.get(oid)?.name || SIGNATURE_NAMES_BY_OID[oid] || oid;
}

/**
 * The algorithmProperties an OID alone decides: primitive, parameter set and
 * NIST quantum security level from the shared table for a post-quantum
 * algorithm; level 0 for a classical one, which is a fact, not a policy. The
 * size and curve variants are the caller's to add.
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
  if (
    KEY_NAMES_BY_OID[oid] ||
    SIGNATURE_NAMES_BY_OID[oid] ||
    oid === RSASSA_PSS_OID
  ) {
    return { nistQuantumSecurityLevel: 0 };
  }
  return undefined;
}

function classicalIdentity({
  oid,
  name,
  family,
  primitive,
  parameterSetIdentifier,
  bomRefParameterSet,
  ellipticCurve,
}) {
  return {
    kind: "classical",
    name,
    oid,
    algorithmFamily: family ?? resolveAlgorithmFamily(name),
    primitive,
    parameterSetIdentifier,
    nistQuantumSecurityLevel: 0,
    ellipticCurve,
    identityKey: `${oid}|${bomRefParameterSet || ""}`,
    bomRef: buildAlgorithmBomRef(name, oid, bomRefParameterSet),
  };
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
 * @param {number} [context.keyBits] RSA or DSA modulus length in bits
 * @param {string} [context.parameterSet] parameter-set string for a generic
 *   OID (a Diffie-Hellman group, say), carried into the ref as-is
 * @param {string} [context.role] `"key"` or `"signature"`; informational
 * @returns {object|undefined} `{name, bomRef, oid, kind, algorithmFamily,
 *   primitive, parameterSetIdentifier, nistQuantumSecurityLevel,
 *   ellipticCurve, identityKey}`
 */
export function canonicalAlgorithm(context = {}) {
  const oid =
    context.oid ||
    (typeof context.name === "string"
      ? oidOfName(context.name) || pqAlgorithmOidByName(context.name)
      : undefined);
  if (!oid) {
    return undefined;
  }
  const pq = PQ_BY_OID.get(oid);
  if (pq) {
    // For a post-quantum algorithm the OID already names the parameter set,
    // so the ref carries none and the producer's own spelling of the name
    // (a Node type string, a WebCrypto name) is replaced by the registry's.
    return {
      kind: pq.kind,
      name: pq.name,
      oid,
      algorithmFamily: pq.family,
      primitive: pq.primitive,
      parameterSetIdentifier: pq.parameterSet,
      nistQuantumSecurityLevel: pq.nistQuantumSecurityLevel,
      ellipticCurve: undefined,
      identityKey: oid,
      bomRef: buildAlgorithmBomRef(pq.name, oid),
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
  if (oid === "1.2.840.113549.1.1.1" || oid === "1.2.840.10040.4.1") {
    // RSA and DSA split by modulus length; a length the producer never saw
    // keeps the family-level component.
    const bits = Number(context.keyBits);
    const suffix =
      Number.isInteger(bits) && bits > 0 ? String(bits) : undefined;
    const base = oid === "1.2.840.113549.1.1.1" ? "RSA" : "DSA";
    return classicalIdentity({
      oid,
      name: suffix ? `${base}-${suffix}` : base,
      parameterSetIdentifier: suffix,
      bomRefParameterSet: suffix,
    });
  }
  if (oid === "1.2.840.10045.2.1") {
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
    const short = curveShortName(context.curveOid, context.curve);
    const curveResolution = short ? resolveEllipticCurve(short) : undefined;
    return classicalIdentity({
      oid,
      name: short ? `ECDSA-${short}` : "ECDSA",
      ellipticCurve: curveResolution?.ellipticCurve,
      bomRefParameterSet: short,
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
  // A generic classical OID: the data/crypto-oid.json name is the canonical
  // spelling, and a parameter set the producer states (a DH group, say)
  // splits the identity. A curve the producer saw, and no stated group,
  // splits it the same way an EC key is split: two ECDH curves are two
  // identities.
  const genericName = nameOfOid(oid);
  if (genericName) {
    const suffix = context.parameterSet
      ? String(context.parameterSet)
      : curveShortName(context.curveOid, context.curve);
    const curveResolution =
      suffix && !context.parameterSet
        ? resolveEllipticCurve(suffix)
        : undefined;
    return classicalIdentity({
      oid,
      name: genericName,
      parameterSetIdentifier: suffix,
      bomRefParameterSet: suffix,
      ellipticCurve: curveResolution?.ellipticCurve,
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

function oidOfName(name) {
  loadCryptoOids();
  return cryptoOids[name]?.oid;
}
