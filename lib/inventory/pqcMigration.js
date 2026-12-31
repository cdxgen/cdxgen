/**
 * Migration status of cryptographic assets (cdxgen/cdxgen#4592).
 *
 * The facts come from data/pqc-migration.json, which records the statuses and
 * dates of the NIST Cryptographic Algorithm Transitions page. The page
 * supersedes the transition guidelines of SP 800-131A and NIST IR 8547;
 * IR 8547 remains the source for what the page does not say, such as the
 * treatment of hybrid schemes. The data file holds two things: classes, which
 * say what an asset is and list its members (algorithm families, OIDs and
 * normalised names), and schedules, which say when NIST deprecates and
 * disallows it. This module classifies a component, selects its schedule and
 * builds the properties and the risk entry; it holds no date or status.
 *
 * Classification of an algorithm asset (cryptoProperties.assetType
 * `algorithm`), first match wins. A hybrid combiner (primitive `combiner`) is
 * not classified: IR 8547 section 3.2.1 approves a composite scheme with one
 * approved input, so the OID of one input does not decide it.
 *
 * 1. `algorithmProperties.algorithmFamily`. A quantum-safe family (SHA-2,
 *    SHA-3, AES, ML-KEM, …) is safe, except its 112-bit members (SHA-224,
 *    SHA-512/224, SHA3-224), which are recognised by OID or name.
 * 2. `cryptoProperties.oid` (rsaEncryption, id-ecPublicKey, the RSA, ECDSA,
 *    EdDSA and DSA signature OIDs, X25519/X448, DH, …).
 * 3. The component name, lower case with only letters and digits kept
 *    ("SHA-512/224" is `sha512224`), then resolveAlgorithmFamily(name). A
 *    name that resolves to a hash family but names a DSA, RSA or ECDSA
 *    signature ("SHA256withDSA", "dsa-with-sha256", "RSA-SHA-512") is that
 *    signature algorithm, not its digest.
 * 4. The scheme in front of a curve or group ("ECMQV-P-256", "FFDH-modp14"),
 *    or an elliptic curve as the whole name or OID ("nistp256"). For a curve
 *    alone the primitive says whether it signs or establishes keys.
 *
 * Two classes depend on more than the algorithm. An HMAC, key derivation
 * function or DRBG is a `legacy-hash-construction` when its OID, name or
 * parameter set states SHA-1 or a 224-bit hash; a construction that states no
 * hash is not classified, because no default is guessed. An rsaEncryption
 * that encrypts with PKCS #1 v1.5 or no padding is
 * `key-transport-not-approved`, as RSAES-PKCS1-v1_5 is.
 *
 * A class whose members have a key family (rsa, ff, ec) is checked against
 * the smallest key size that NIST does not disallow (112 bits of classical
 * strength: RSA and finite-field 2048, elliptic curve 224). An algorithm with
 * a known smaller key, and a public or private key asset
 * (`related-crypto-material`) whose size is smaller, is classed
 * `below-minimum-strength` instead. The key size of an RSA or finite-field
 * algorithm comes from the first of these that gives a plausible key size (at
 * least 512): a trailing number in its name ("RSA-1024") unless it follows a
 * hash token ("RSASSA-PSS-SHA-512", "sha512WithRSAEncryption-512"), a group
 * name ("ffdhe2048", "modp2048"), or its `parameterSetIdentifier` (a digest
 * size such as "256" on an RSA signature is not a key size). The size of an
 * elliptic-curve algorithm is the subgroup order of its curve, see
 * algorithmCurve. A key asset is checked with its own size against the base
 * class of its algorithm, so a 4096-bit key of an algorithm named "RSA-1024"
 * is not reported again.
 *
 * The schedules are ordered from the strictest to the least strict and the
 * first that applies is used, so ECDSA with SHA-1 on P-384 is disallowed by
 * its digest, and ECDSA with SHA-224 on P-256 follows its curve.
 *
 * The likelihood and impact levels are the fixed per-class rating the data
 * file records. No confidence is emitted (the rating is not a measurement)
 * and no organisational fact is invented: no owner, status or responses.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { effectiveCertificateProperty } from "./certificateDerivedProps.js";
import { flattenComponents } from "./componentTree.js";
import {
  namedGroupBits,
  registryCurveSize,
  resolveAlgorithmFamily,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";
import { isPostQuantumAlgorithmOid } from "./cryptoIdentity.js";
import { getPropertyValue } from "./inventoryStats.js";
import {
  algorithmGroupKeys,
  applyStatedGroupProperties,
  classicalStatedGroups,
  tlsGroupKey,
} from "./statedTlsGroups.js";
import { isBelowTls13 } from "./tlsGroupConfig.js";
import { HYBRID_GROUP_HALVES } from "./tracedCrypto.js";

// The components may come from a BOM another tool wrote, where any member can
// hold null, a list, a number or a string instead of what the schema asks for.
const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const recordOf = (value) => (isRecord(value) ? value : {});
const listOf = (value) => (Array.isArray(value) ? value : []);
const textOf = (value) =>
  typeof value === "string" || typeof value === "number"
    ? `${value}`
    : undefined;
const propertiesOf = (component) =>
  listOf(component?.properties).filter(isRecord);
const assetTypeOf = (component) =>
  recordOf(component?.cryptoProperties).assetType;

// The algorithmProperties the classification reads.
const ALGORITHM_FIELDS = Object.freeze([
  "algorithmFamily",
  "primitive",
  "ellipticCurve",
  "curve",
  "parameterSetIdentifier",
  "padding",
]);

/**
 * The parts of an asset the classification reads, each of the expected type
 * or absent. The functions below that classify an algorithm take this form.
 *
 * @param {Object} component A component
 * @returns {{name?: string, properties: Object[], cryptoProperties: {assetType: *, oid?: string, algorithmProperties: Object}}}
 *   The readable asset
 */
function readableAsset(component) {
  const { assetType, oid, algorithmProperties } = recordOf(
    component?.cryptoProperties,
  );
  const stated = recordOf(algorithmProperties);
  const readable = {};
  for (const field of ALGORITHM_FIELDS) {
    const value = textOf(stated[field]);
    if (value !== undefined) {
      readable[field] = value;
    }
  }
  return {
    name: textOf(component?.name),
    properties: propertiesOf(component),
    cryptoProperties: {
      assetType,
      oid: textOf(oid),
      algorithmProperties: readable,
    },
  };
}

/** Prefix of every risk refId this module derives. */
export const PQC_RISK_REF_ID_PREFIX = "risk-pqc-";

const pqcData = JSON.parse(
  readFileSync(join(dirNameStr, "data", "pqc-migration.json"), "utf-8"),
);

// The replacement API and its first runtime version per language
// (data/crypto-pq-runtime-api.json), for the migration target of a
// quantum-vulnerable component whose language is known.
const runtimeApiData = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-pq-runtime-api.json"), "utf-8"),
);

const pqAlgorithms = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-pq-algorithms.json"), "utf-8"),
).algorithms;

/**
 * The key size of an RFC 7919 group name ("ffdhe2048"), as
 * data/pqc-migration.json records it.
 *
 * @param {string} name Group or algorithm name
 * @returns {number|undefined} The group's key size in bits
 */
export function namedGroupKeySize(name) {
  return NAMED_GROUP_KEY_SIZES.get(compactAlgorithmName(name));
}

const QUANTUM_SAFE_FAMILIES = new Set(pqcData.quantumSafeFamilies);

/**
 * Whether an algorithm asset is post-quantum or otherwise quantum-safe by
 * design: a post-quantum OID (FIPS 203/204/205, a composite, LMS or XMSS),
 * or a family data/pqc-migration.json lists as quantum-safe (ML-KEM,
 * ML-DSA, SLH-DSA, AES, SHA-2, ...), read from algorithmFamily or resolved
 * from the name. Quantum-safe is not the same as approved: SHA-224, or HMAC
 * with SHA-1, is quantum-safe and still has a class.
 *
 * @param {Object} component An algorithm component
 * @returns {boolean} true for a quantum-safe algorithm
 */
export function isQuantumSafeAlgorithm(component) {
  const { name, cryptoProperties } = readableAsset(component);
  if (isPostQuantumAlgorithmOid(cryptoProperties.oid || "")) {
    return true;
  }
  const family =
    cryptoProperties.algorithmProperties.algorithmFamily ||
    resolveAlgorithmFamily(name || "");
  return Boolean(family) && QUANTUM_SAFE_FAMILIES.has(family);
}
const HASH_FAMILIES = new Set(["SHA-1", "SHA-2", "SHA-3"]);
const NAMED_GROUP_KEY_SIZES = new Map(
  Object.entries(pqcData.namedGroupKeySizes).filter(
    ([name]) => !name.startsWith("$"),
  ),
);
const UNCLASSIFIED_PRIMITIVES = new Set(pqcData.unclassifiedPrimitives);
const BELOW_MINIMUM_CLASS = "below-minimum-strength";
const SYMMETRIC_112_CLASS = "symmetric-112-bit";
const KEY_MATERIAL_TYPES = new Set(["public-key", "private-key", "key"]);
const SIGNATURE_CLASS = "quantum-vulnerable-signature";
const KEY_ESTABLISHMENT_CLASS = "quantum-vulnerable-key-establishment";
const PUBLIC_KEY_CLASS = "quantum-vulnerable-public-key";
const KEY_TRANSPORT_CLASS = "key-transport-not-approved";
const LEGACY_CONSTRUCTION_CLASS = "legacy-hash-construction";
const QUANTUM_VULNERABLE_CLASSES = new Set([
  SIGNATURE_CLASS,
  KEY_ESTABLISHMENT_CLASS,
  PUBLIC_KEY_CLASS,
]);
// The classes of the algorithms a certificate key or key pair can have.
const ASYMMETRIC_KEY_CLASSES = new Set([
  ...QUANTUM_VULNERABLE_CLASSES,
  "dsa-generation-not-approved",
]);
const HASH_CLASSES = new Set(["hash-sha1", SYMMETRIC_112_CLASS]);
const { construction: LEGACY_CONSTRUCTION } =
  pqcData.classes[LEGACY_CONSTRUCTION_CLASS];
const { encryption: UNAPPROVED_ENCRYPTION } =
  pqcData.classes[KEY_TRANSPORT_CLASS];
const SCHEDULES = new Map(
  pqcData.schedules.map((schedule) => [schedule.id, schedule]),
);
const DEFAULT_VALIDITY_CUTOFF =
  SCHEDULES.get("quantum-vulnerable").validityCutoff;
const PLAUSIBLE_KEY_SIZES = Object.freeze({
  rsa: [512, 65536],
  ff: [512, 65536],
  ec: [160, 571],
});

function buildLookup(member) {
  const lookup = new Map();
  for (const [className, definition] of Object.entries(pqcData.classes)) {
    for (const [key, keyFamily] of Object.entries(definition[member] || {})) {
      lookup.set(key, keyFamily ? { className, keyFamily } : { className });
    }
  }
  return lookup;
}

const BY_FAMILY = buildLookup("families");
const BY_OID = buildLookup("oids");
const BY_NAME = buildLookup("names");

const isDigits = (text) =>
  typeof text === "string" &&
  text.length > 0 &&
  [...text].every((ch) => ch >= "0" && ch <= "9");

/**
 * A name in lower case with only ASCII letters and digits kept, the form the
 * `names` tables of data/pqc-migration.json use.
 *
 * @param {string} name Algorithm or key name
 * @returns {string} The compact name, empty for no name
 */
export function compactAlgorithmName(name) {
  let compact = "";
  for (const ch of `${name ?? ""}`.toLowerCase()) {
    if ((ch >= "a" && ch <= "z") || (ch >= "0" && ch <= "9")) {
      compact += ch;
    }
  }
  return compact;
}

/** Is this name segment a digest name ("SHA", "sha512WithRSAEncryption")? */
function isHashToken(segment) {
  const compact = compactAlgorithmName(segment);
  return compact.startsWith("sha") || compact === "hash";
}

/**
 * "RSA-2048" is `{base: "RSA", size: 2048}`; other names have no size. A
 * trailing number after a hash token is a digest size, so
 * "RSASSA-PSS-SHA-512" has no size.
 */
function splitNamedKeySize(name) {
  const text = `${name ?? ""}`;
  const index = Math.max(text.lastIndexOf("-"), text.lastIndexOf("_"));
  const tail = index > 0 ? text.slice(index + 1) : "";
  if (!isDigits(tail) || tail.length > 5) {
    return { base: text };
  }
  const head = text.slice(0, index);
  const previous = head.slice(
    Math.max(
      head.lastIndexOf("-"),
      head.lastIndexOf("_"),
      head.lastIndexOf("/"),
    ) + 1,
  );
  if (isHashToken(previous)) {
    return { base: text };
  }
  return { base: head, size: Number(tail) };
}

const SIGNATURE_FAMILY_BY_TOKEN = Object.freeze([
  ["ecdsa", "ECDSA"],
  ["dsa", "DSA"],
  ["rsa", "RSASSA-PKCS1"],
]);

/**
 * The signature family of a name that pairs a hash with DSA, RSA or ECDSA:
 * "SHA256withDSA", "dsa-with-sha256", "RSA-SHA-512". ECDSA is checked before
 * DSA, which it contains.
 */
function signatureFamilyOfHashName(name) {
  const compact = compactAlgorithmName(name);
  const tokens = `${name ?? ""}`
    .toLowerCase()
    .split(/[-_/ ]/u)
    .filter(Boolean);
  const hasHashToken = tokens.some(isHashToken);
  for (const [token, family] of SIGNATURE_FAMILY_BY_TOKEN) {
    if (
      compact.includes(`with${token}`) ||
      compact.startsWith(`${token}with`) ||
      (hasHashToken && tokens.includes(token))
    ) {
      return family;
    }
  }
  return undefined;
}

function lookupCompactName(name) {
  const compact = compactAlgorithmName(name);
  return compact ? BY_NAME.get(compact) : undefined;
}

function lookupName(name) {
  const { base } = splitNamedKeySize(name);
  const byName = lookupCompactName(name) ?? lookupCompactName(base);
  if (byName) {
    return byName;
  }
  let family = resolveAlgorithmFamily(name) ?? resolveAlgorithmFamily(base);
  if (!family || HASH_FAMILIES.has(family)) {
    family = signatureFamilyOfHashName(name) ?? family;
  }
  return family ? BY_FAMILY.get(family) : undefined;
}

/** The first run of digits in a curve name ("secg/secp192r1" is 192). */
function curveBits(curve) {
  const size = registryCurveSize(curve);
  if (size !== undefined) {
    return size;
  }
  const text = `${curve ?? ""}`;
  let digits = "";
  for (const ch of text.slice(text.lastIndexOf("/") + 1)) {
    if (ch >= "0" && ch <= "9") {
      digits += ch;
    } else if (digits) {
      break;
    }
  }
  return digits && digits.length <= 4 ? Number(digits) : undefined;
}

function plausibleKeySize(size, keyFamily) {
  const range = PLAUSIBLE_KEY_SIZES[keyFamily];
  return range && size >= range[0] && size <= range[1] ? size : undefined;
}

/**
 * The key size a name states: a trailing number ("RSA-2048") or an RFC 7919
 * group ("ffdhe2048"), undefined otherwise.
 *
 * @param {string} name Algorithm or key name
 * @returns {number|undefined} The key size in bits
 */
export function namedKeySize(name) {
  return (
    splitNamedKeySize(name).size ??
    NAMED_GROUP_KEY_SIZES.get(compactAlgorithmName(name))
  );
}

/**
 * The key size of an algorithm component for a key family, from the first of
 * a trailing number in its name, its parameterSetIdentifier (a digest size
 * is not a key size and does not pass) or its curve name that gives a
 * plausible size for the family.
 *
 * @param {object} component A component with cryptoProperties
 * @param {string} keyFamily rsa, ff or ec
 * @returns {number|undefined} The key size in bits
 */
export function algorithmKeySize(component, keyFamily) {
  const { name, cryptoProperties } = readableAsset(component);
  const algorithm = cryptoProperties.algorithmProperties;
  const parameterSet = algorithm.parameterSetIdentifier ?? "";
  const candidates = [
    namedKeySize(name),
    isDigits(parameterSet) ? Number(parameterSet) : undefined,
    keyFamily === "ec"
      ? curveBits(algorithm.ellipticCurve ?? algorithm.curve)
      : undefined,
  ];
  for (const candidate of candidates) {
    const size =
      candidate === undefined
        ? undefined
        : plausibleKeySize(candidate, keyFamily);
    if (size !== undefined) {
      return size;
    }
  }
  return undefined;
}

const DIGEST_SEPARATORS = new Set(["-", "_", "/", " "]);

/** Is the hash at this place the one of an MGF1 ("MGF1-SHA1", "MGF1withSHA1")? */
function isMaskDigest(text, at) {
  const before = compactAlgorithmName(text.slice(Math.max(0, at - 12), at));
  return before.endsWith("mgf1") || before.endsWith("mgf1with");
}

/**
 * The hash functions a name states, as normalised names: "sha1", "sha224",
 * "sha512224", "sha3224", "md5" and so on. The digits after "sha" are read as
 * one number, so "SHA-192" and "SHA-1024" are not SHA-1, and "HMAC-SHA1-96"
 * is. A hash that belongs to the mask generation function ("MGF1-SHA1",
 * "MGF1withSHA1") is not the digest of the algorithm and is left out.
 *
 * @param {string} name Algorithm name or parameter set
 * @returns {Set<string>} The normalised hash names
 */
function statedDigests(name) {
  const text = `${name ?? ""}`.toLowerCase();
  const digests = new Set();
  const digitsFrom = (start) => {
    let end = start;
    while (text[end] >= "0" && text[end] <= "9") {
      end += 1;
    }
    return text.slice(start, end);
  };
  const skipSeparator = (at) => (DIGEST_SEPARATORS.has(text[at]) ? at + 1 : at);
  for (
    let at = text.indexOf("sha");
    at >= 0;
    at = text.indexOf("sha", at + 3)
  ) {
    const start = skipSeparator(at + 3);
    const digits = digitsFrom(start);
    if (!digits || isMaskDigest(text, at)) {
      continue;
    }
    const next = digitsFrom(skipSeparator(start + digits.length));
    if (digits === "2" || digits === "3") {
      if (next) {
        digests.add(digits === "2" ? `sha${next}` : `sha3${next}`);
      }
    } else if (digits === "2224") {
      digests.add("sha224");
    } else if (digits === "512" && (next === "224" || next === "256")) {
      digests.add(`sha512${next}`);
    } else {
      digests.add(`sha${digits}`);
    }
  }
  for (let at = text.indexOf("md"); at >= 0; at = text.indexOf("md", at + 2)) {
    const digits = digitsFrom(at + 2);
    if (digits && !isMaskDigest(text, at)) {
      digests.add(`md${digits}`);
    }
  }
  return digests;
}

// The digest an OID of a signature class fixes, for the digests a schedule
// names. The other signature OIDs state a digest no schedule depends on.
const DIGEST_BY_SIGNATURE_OID = new Map([
  ["1.2.840.113549.1.1.2", "md2"],
  ["1.2.840.113549.1.1.3", "md4"],
  ["1.2.840.113549.1.1.4", "md5"],
  ["1.2.840.113549.1.1.5", "sha1"],
  ["1.2.840.10045.4.1", "sha1"],
  ["1.2.840.113549.1.1.14", "sha224"],
  ["1.2.840.10045.4.3.1", "sha224"],
  ["1.2.840.113549.1.1.15", "sha512224"],
  ["2.16.840.1.101.3.4.3.9", "sha3224"],
  ["2.16.840.1.101.3.4.3.13", "sha3224"],
]);

function registryCurve(name) {
  const curve = resolveEllipticCurve(name).ellipticCurve;
  const bits = curve ? registryCurveSize(curve) : undefined;
  return bits === undefined ? undefined : { curve, bits };
}

/**
 * The curve a name states among its other parts: "ECDSA-P256",
 * "ecdsa-sha2-nistp256", "ECDH-brainpoolP256r1", "ECDSA-K-409", "Ed25519ph".
 */
function curveInName(name) {
  const compact = compactAlgorithmName(name);
  for (const [part, curve] of Object.entries(pqcData.impliedCurves.nameParts)) {
    if (compact.includes(part)) {
      return registryCurve(curve);
    }
  }
  const parts = `${name ?? ""}`.split(/[^A-Za-z0-9]/u).filter(Boolean);
  for (const [index, part] of parts.entries()) {
    const spelling =
      part.length === 1 ? `${part}-${parts[index + 1] ?? ""}` : part;
    const known = isDigits(spelling) ? undefined : registryCurve(spelling);
    if (known) {
      return known;
    }
  }
  return undefined;
}

/**
 * The curve of an elliptic-curve algorithm and the bit length of its
 * subgroup order, from the first of: the stated curve
 * (`ellipticCurve`, or `curve` of 1.6), an OID that fixes or names a curve,
 * the component name, and `parameterSetIdentifier`. A bare number ("ECDSA-256"
 * or a parameter set of "384") is a curve size only when it cannot be the
 * size of the digest: an ecdsa-with-SHA* OID and a name with the same digest
 * size rule it out.
 *
 * @param {Object} component An algorithm component
 * @returns {{curve?: string, bits: number}|undefined} The curve, without a
 *   name when only its size is known, or undefined when no curve is stated
 */
function algorithmCurve(component) {
  const { oid, algorithmProperties } = component.cryptoProperties;
  const stated = algorithmProperties.ellipticCurve ?? algorithmProperties.curve;
  const parameterSet = algorithmProperties.parameterSetIdentifier;
  const known =
    registryCurve(stated) ??
    curveInName(stated) ??
    registryCurve(pqcData.impliedCurves.oids[oid] ?? oid) ??
    curveInName(component.name) ??
    curveInName(parameterSet);
  if (known) {
    return known;
  }
  const digests = [...statedDigests(component.name)];
  const sizes = [curveBits(stated)];
  if (BY_OID.get(oid)?.className !== SIGNATURE_CLASS) {
    sizes.push(
      ...[
        // "ECDH-ES+HKDF-256" states the size of the digest of its HKDF.
        compactAlgorithmName(component.name).includes("hkdf")
          ? undefined
          : namedKeySize(component.name),
        isDigits(`${parameterSet ?? ""}`) ? Number(parameterSet) : undefined,
      ].filter((size) => !digests.some((digest) => digest.endsWith(`${size}`))),
    );
  }
  const bits = sizes.find(
    (size) => size !== undefined && plausibleKeySize(size, "ec"),
  );
  return bits === undefined ? undefined : { bits };
}

/** The size of a finite-field group: "modp2048", "modp14", "modp1024s160". */
function groupBits(name) {
  const compact = compactAlgorithmName(name);
  const digits = compact.startsWith("modp")
    ? compact.slice("modp".length).split("s")[0]
    : "";
  return isDigits(digits) && plausibleKeySize(Number(digits), "ff")
    ? Number(digits)
    : namedGroupBits(compact);
}

/** The digests the name or OID of a signature algorithm states. */
const signatureDigestsOf = (component, match) =>
  match.className === SIGNATURE_CLASS
    ? statedDigests(component.name).add(
        DIGEST_BY_SIGNATURE_OID.get(component.cryptoProperties.oid),
      )
    : new Set();

const isEllipticCurveMatch = (match) =>
  match.keyFamily === "ec" ||
  // EdDSA, X25519 and X448 carry no key family, because their curves are all
  // above the minimum size.
  (!match.keyFamily && QUANTUM_VULNERABLE_CLASSES.has(match.className));

/**
 * The first schedule of data/pqc-migration.json that applies to a classified
 * asset.
 *
 * @param {Object} component The component
 * @param {{className: string, keyFamily?: string}} match Its class
 * @param {{curve?: string, bits: number}} [curve] The curve it runs on
 * @param {Set<string>} [digests] The digests of a signature algorithm
 * @returns {string} The schedule id
 */
function scheduleIdOf(
  component,
  match,
  curve,
  digests = signatureDigestsOf(component, match),
) {
  const { algorithmProperties } = component.cryptoProperties;
  const quantumVulnerable = QUANTUM_VULNERABLE_CLASSES.has(match.className);
  const onCurve = quantumVulnerable && isEllipticCurveMatch(match);
  const names = [
    compactAlgorithmName(component.name),
    compactAlgorithmName(algorithmProperties?.parameterSetIdentifier),
  ];
  return pqcData.schedules.find(({ appliesTo }) => {
    const { curveBits: range } = appliesTo;
    return (
      appliesTo.classes?.includes(match.className) ||
      appliesTo.signatureDigests?.some((digest) => digests.has(digest)) ||
      (quantumVulnerable &&
        (appliesTo.algorithmFamilies?.includes(
          algorithmProperties?.algorithmFamily,
        ) ||
          appliesTo.names?.includes(names[0]))) ||
      (match.keyFamily === "ff" &&
        appliesTo.groups?.some((group) =>
          names.some((name) => name.endsWith(group)),
        )) ||
      (onCurve &&
        ((match.className === KEY_ESTABLISHMENT_CLASS &&
          appliesTo.keyEstablishmentCurves?.includes(curve?.curve)) ||
          (range && curve?.bits >= range.min && curve.bits <= range.max) ||
          appliesTo.curves?.includes(curve?.curve) ||
          (appliesTo.unknownCurve && !curve)))
    );
  }).id;
}

/** Apply the minimum key size to a key-family classification. */
function withStrengthCheck(match, keySize) {
  const minimumKeySize = pqcData.minimumKeySizes[match.keyFamily];
  if (keySize !== undefined && minimumKeySize && keySize < minimumKeySize) {
    return {
      className: BELOW_MINIMUM_CLASS,
      keyFamily: match.keyFamily,
      keySize,
      minimumKeySize,
    };
  }
  return { ...match };
}

/** Is this an HMAC, KDF or DRBG that states SHA-1 or a 224-bit hash? */
function isLegacyConstruction(component) {
  const algorithm = component.cryptoProperties.algorithmProperties;
  const compact = compactAlgorithmName(component.name);
  if (
    !LEGACY_CONSTRUCTION.families.includes(algorithm?.algorithmFamily) &&
    !LEGACY_CONSTRUCTION.nameParts.some((part) => compact.includes(part))
  ) {
    return false;
  }
  const digests = statedDigests(component.name).union(
    statedDigests(algorithm?.parameterSetIdentifier),
  );
  return LEGACY_CONSTRUCTION.digests.some((digest) => digests.has(digest));
}

/** Does this rsaEncryption encrypt with a padding SP 800-56B rules out? */
function isUnapprovedEncryption(component) {
  const algorithm = component.cryptoProperties.algorithmProperties;
  const paddings = [
    algorithm?.padding,
    ...component.properties
      .filter((property) => property.name === "cdx:crypto:padding")
      .map((property) => textOf(property.value)),
  ].map((padding) => (padding ?? "").toLowerCase());
  return (
    algorithm?.primitive === UNAPPROVED_ENCRYPTION.primitive &&
    UNAPPROVED_ENCRYPTION.paddings.some((padding) => paddings.includes(padding))
  );
}

/**
 * The class of a component that names a curve or a finite-field group: an
 * algorithm with its curve or group ("ECMQV-P-256", "FFDH-modp14",
 * "EC-P256"), or a curve alone as the name or OID.
 */
function lookupCurveOrGroup(component) {
  const { oid, algorithmProperties } = component.cryptoProperties;
  const [scheme, ...parameters] = `${component.name ?? ""}`.split(/[-_ ]/u);
  const schemeMatch = parameters.length ? lookupCompactName(scheme) : undefined;
  if (schemeMatch?.keyFamily === "ff" && groupBits(parameters.join("-"))) {
    return schemeMatch;
  }
  const schemeOnCurve =
    schemeMatch?.keyFamily === "ec" && curveInName(component.name);
  if (schemeOnCurve && schemeMatch.className !== PUBLIC_KEY_CLASS) {
    return schemeMatch;
  }
  if (!schemeOnCurve && !registryCurve(component.name) && !registryCurve(oid)) {
    return undefined;
  }
  const primitive = algorithmProperties?.primitive;
  return {
    className:
      primitive === "signature"
        ? SIGNATURE_CLASS
        : ["key-agree", "kem"].includes(primitive)
          ? KEY_ESTABLISHMENT_CLASS
          : PUBLIC_KEY_CLASS,
    keyFamily: "ec",
  };
}

/**
 * The class of an algorithm asset before the minimum key size is applied, or
 * undefined when it is unclassified.
 */
function baseAlgorithmClass(component) {
  const cryptoProperties = component.cryptoProperties;
  const algorithm = cryptoProperties.algorithmProperties;
  const family = algorithm?.algorithmFamily;
  if (UNCLASSIFIED_PRIMITIVES.has(algorithm?.primitive)) {
    return undefined;
  }
  let match;
  if (family && QUANTUM_SAFE_FAMILIES.has(family)) {
    match =
      BY_OID.get(cryptoProperties.oid) ?? lookupCompactName(component.name);
    if (
      match?.className !== SYMMETRIC_112_CLASS &&
      match?.className !== LEGACY_CONSTRUCTION_CLASS
    ) {
      match = undefined;
    }
  } else {
    match =
      (family && BY_FAMILY.get(family)) ||
      BY_OID.get(cryptoProperties.oid) ||
      lookupName(component.name) ||
      (family ? undefined : lookupCurveOrGroup(component));
  }
  // "Hash_DRBG-SHA-1" resolves to the family of its hash.
  if (
    (!match || HASH_CLASSES.has(match.className)) &&
    isLegacyConstruction(component)
  ) {
    return { className: LEGACY_CONSTRUCTION_CLASS };
  }
  if (!match) {
    return undefined;
  }
  if (
    match.className === PUBLIC_KEY_CLASS &&
    match.keyFamily === "rsa" &&
    isUnapprovedEncryption(component)
  ) {
    return { className: KEY_TRANSPORT_CLASS, keyFamily: "rsa" };
  }
  // The MQV family covers the finite-field and the elliptic-curve scheme.
  if (
    family === "MQV" &&
    (algorithm.ellipticCurve ||
      algorithm.curve ||
      compactAlgorithmName(component.name).startsWith("ecmqv"))
  ) {
    return { ...match, keyFamily: "ec" };
  }
  return { ...match };
}

/** The curve and the key size an algorithm of a key family states. */
function algorithmStrength(component, match) {
  const curve = isEllipticCurveMatch(match)
    ? algorithmCurve(component)
    : undefined;
  let keySize = curve?.bits;
  if (match.keyFamily === "rsa" || match.keyFamily === "ff") {
    keySize = algorithmKeySize(component, match.keyFamily);
  }
  if (match.keyFamily === "ff") {
    keySize ??=
      groupBits(component.name) ??
      groupBits(`${component.name ?? ""}`.split(/[-_ ]/u).at(-1)) ??
      groupBits(
        component.cryptoProperties.algorithmProperties.parameterSetIdentifier,
      );
  }
  return { curve, keySize };
}

function classifyAlgorithm(component) {
  const match = baseAlgorithmClass(component);
  if (!match) {
    return undefined;
  }
  const { curve, keySize } = algorithmStrength(component, match);
  const classified = match.keyFamily
    ? withStrengthCheck(match, keySize)
    : match;
  return {
    ...classified,
    schedule: scheduleIdOf(component, classified, curve),
  };
}

/**
 * The bom-refs of the algorithms a key names, through the deprecated
 * `algorithmRef` or through the `relatedCryptographicAssets` list that
 * replaced it in 1.7.
 */
function keyAlgorithmRefs(material) {
  return [
    ...(material?.algorithmRef ? [material.algorithmRef] : []),
    ...(Array.isArray(material?.relatedCryptographicAssets)
      ? material.relatedCryptographicAssets
          .filter((asset) => asset?.type === "algorithm" && asset.ref)
          .map((asset) => asset.ref)
      : []),
  ];
}

function classifyKey(component, algorithmsByRef, baseClasses) {
  const material = recordOf(
    component.cryptoProperties.relatedCryptoMaterialProperties,
  );
  if (!KEY_MATERIAL_TYPES.has(material.type)) {
    return undefined;
  }
  // The generation algorithm comes first in the list, and every entry is of
  // the key's own family, so the first algorithm that classifies decides.
  const algorithmRefs = keyAlgorithmRefs(material);
  let match;
  let algorithm;
  for (const algorithmRef of algorithmRefs) {
    const candidate = algorithmsByRef.get(algorithmRef);
    if (!isRecord(candidate?.cryptoProperties)) {
      continue;
    }
    // Any number of keys refer to one algorithm, and classifying it costs
    // the length of its name: do it once per algorithm, not once per key.
    if (!baseClasses.has(candidate)) {
      baseClasses.set(candidate, baseAlgorithmClass(readableAsset(candidate)));
    }
    algorithm = algorithm || candidate;
    match = match || baseClasses.get(candidate);
    if (match) {
      break;
    }
  }
  if (!algorithm) {
    match = lookupName(textOf(component.name));
  }
  const keySize =
    typeof material.size === "number"
      ? material.size
      : namedKeySize(textOf(component.name));
  if (!match?.keyFamily || keySize === undefined) {
    return undefined;
  }
  const checked = withStrengthCheck(match, keySize);
  return checked.className === BELOW_MINIMUM_CLASS
    ? { ...checked, schedule: scheduleIdOf(readableAsset(component), checked) }
    : undefined;
}

/**
 * Classify one cryptographic-asset component. Algorithm assets get their
 * class and the id of the schedule that applies to them; key assets are
 * classified only when their size is below the minimum NIST requires (the
 * algorithm asset carries the quantum risk).
 *
 * @param {object} component A component with cryptoProperties
 * @param {Map<string, object>} [algorithmsByRef] Components by bom-ref, to
 *   resolve a key's `algorithmRef`
 * @param {Map<object, object|undefined>} [baseClasses] The base class of each
 *   algorithm a key referred to so far. Pass the same map for every asset of
 *   one BOM so that an algorithm is classified once, however many keys refer
 *   to it
 * @returns {{className: string, keyFamily?: string, keySize?: number, minimumKeySize?: number, schedule: string}|undefined}
 *   The class and schedule, or undefined when the asset is unclassified
 */
export function classifyPqcCryptoAsset(
  component,
  algorithmsByRef = new Map(),
  baseClasses = new Map(),
) {
  const assetType = assetTypeOf(component);
  if (assetType === "algorithm") {
    return classifyAlgorithm(readableAsset(component));
  }
  if (assetType === "related-crypto-material") {
    return classifyKey(component, algorithmsByRef, baseClasses);
  }
  return undefined;
}

/**
 * The cryptographic-asset components of a BOM, nested ones included.
 *
 * @param {Object} bomJson A BOM
 * @returns {Object[]} The cryptographic-asset components
 */
export function cryptoAssetComponents(bomJson) {
  return flattenComponents(bomJson?.components).filter(
    (component) => component.type === "cryptographic-asset",
  );
}

/**
 * Build the risks.risks[] entries for the quantum-vulnerable and weak
 * cryptographic assets of a 1.x-shaped internal BOM: one per asset with a
 * bom-ref (an asset without one could not be referenced from `affects`), in
 * component order, unique by refId.
 *
 * @param {object} internalBom The internal model
 * @returns {object[]} Risk entries shaped for the draft's
 *   #/$defs/cyclonedx-risk-2.0/$defs/risk; empty when nothing is at risk
 */
export function collectPqcRisks(internalBom) {
  const components = flattenComponents(internalBom?.components);
  const byRef = new Map();
  for (const component of components) {
    if (typeof component["bom-ref"] === "string") {
      byRef.set(component["bom-ref"], component);
    }
  }
  const baseClasses = new Map();
  const risks = [];
  const seen = new Set();
  for (const component of components) {
    const bomRef = component["bom-ref"];
    if (typeof bomRef !== "string" || !bomRef.length) {
      continue;
    }
    const classification = classifyPqcCryptoAsset(
      component,
      byRef,
      baseClasses,
    );
    const refId = `${PQC_RISK_REF_ID_PREFIX}${bomRef}`;
    if (classification && !seen.has(refId)) {
      seen.add(refId);
      risks.push(buildRiskEntry(component, classification, refId));
    }
  }
  return risks;
}

/**
 * The replacement a class calls for, following the use the class
 * records: ML-KEM for key establishment, ML-DSA for signatures, and both
 * when the class is the public-key one whose use the algorithm alone does
 * not decide. The parameter sets follow NIST's default recommendations
 * (ML-KEM-768, ML-DSA-65); a CNSA 2.0 reader substitutes ML-KEM-1024 and
 * ML-DSA-87, and the property keeps NIST's defaults because cdxgen writes
 * no organisational fact.
 */
const REPLACEMENT_BY_CLASS = Object.freeze({
  "quantum-vulnerable-key-establishment": "ML-KEM-768",
  "key-transport-not-approved": "ML-KEM-768",
  "quantum-vulnerable-signature": "ML-DSA-65",
  "quantum-vulnerable-public-key":
    "ML-KEM-768 (key establishment) or ML-DSA-65 (signatures)",
});

// The language a component's evidence names: the source location the
// analysers attach and the analyser's own source-type marker.
const LANGUAGE_BY_EXTENSION = Object.freeze({
  ".js": "node",
  ".mjs": "node",
  ".cjs": "node",
  ".ts": "node",
  ".tsx": "node",
  ".jsx": "node",
  ".go": "go",
});

/**
 * The language a component's evidence names: the source location the
 * analysers attach and the analyser's own source-type marker (node for the
 * JavaScript sources, go for Go), or undefined when the evidence names
 * neither.
 *
 * @param {object} component A component with evidence or properties
 * @returns {string|undefined} node, go, or undefined
 */
export function componentLanguage(component) {
  const sourceType = getPropertyValue(component, "cdx:crypto:sourceType");
  if (
    typeof sourceType === "string" &&
    // The JWK files a scan reads are collected by the JavaScript walk, so
    // a JWK source names the same language a call source does (issue 5015).
    (sourceType.startsWith("js-ast:") || sourceType === "jwk-file")
  ) {
    return "node";
  }
  const locations = [
    getPropertyValue(component, "cdx:crypto:sourceLocation"),
    getPropertyValue(component, "cdx:golem:crypto:sourceLocation"),
    listOf(recordOf(component.evidence).occurrences).map(
      (occurrence) => occurrence?.location,
    ),
  ].flat();
  for (const location of locations) {
    if (typeof location !== "string" || !location.length) {
      continue;
    }
    const file = location.split(":")[0];
    for (const [extension, language] of Object.entries(LANGUAGE_BY_EXTENSION)) {
      if (file.endsWith(extension)) {
        return language;
      }
    }
  }
  return undefined;
}

/**
 * The replacement API and the runtime version that first offers it, for a
 * quantum-vulnerable component and its replacement family. The api strings
 * of data/crypto-pq-runtime-api.json use {set} for the parameter set of the
 * replacement the class names (768 for ML-KEM-768, 65 for ML-DSA-65).
 *
 * @param {object} component A classified algorithm component
 * @param {string} className The class of the component
 * @param {string} replacement The replacement algorithm of the class
 * @returns {{api: string, minRuntime: string}|undefined} The API facts, or
 *   undefined when the language is unknown or the runtime offers no row
 */
function replacementApi(component, className, replacement) {
  const language = componentLanguage(component);
  if (!language) {
    return undefined;
  }
  // The parameter set of the replacement the class calls for, read from
  // data/crypto-pq-algorithms.json; the public-key class names two
  // replacements and states no single set, so no API is claimed for it.
  const algorithm = pqAlgorithms.find((entry) => entry.name === replacement);
  const parameterSet = algorithm?.parameterSet;
  if (!parameterSet || className === "quantum-vulnerable-public-key") {
    return undefined;
  }
  const family = algorithm?.family;
  const row = family
    ? runtimeApiData.runtimes[language]?.[family.toLowerCase()]
    : undefined;
  if (!row?.api || !row.minVersion) {
    return undefined;
  }
  return {
    api: row.api.split("{set}").join(parameterSet),
    minRuntime: `${language}@${row.minVersion}`,
  };
}

/**
 * Write the migration target of every quantum-vulnerable public-key asset: the
 * replacement algorithm its class calls for, and, when the
 * component's language is known, the replacement API and the first runtime
 * version that provides it (cdxgen/cdxgen#4958). Runs once per BOM from
 * postProcess, after applyPqcComponentProperties, and again when evinse
 * writes the enriched BOM; a second run replaces the replacement properties
 * it wrote the first time instead of adding them again. A component without
 * the class property gains nothing.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the replacement properties added
 */
export function applyPqcReplacementProperties(bomJson) {
  const components = flattenComponents(bomJson?.components);
  if (!components.length) {
    return bomJson;
  }
  for (const component of components) {
    const className = getPropertyValue(component, "cdx:crypto:pqc:class");
    const replacement = className && REPLACEMENT_BY_CLASS[className];
    if (!replacement) {
      continue;
    }
    const properties = [
      { name: "cdx:crypto:pqc:replacement", value: replacement },
    ];
    const api = replacementApi(component, className, replacement);
    if (api) {
      properties.push(
        { name: "cdx:crypto:pqc:replacementApi", value: api.api },
        {
          name: "cdx:crypto:pqc:replacementMinRuntime",
          value: api.minRuntime,
        },
      );
    }
    // The pass runs from postProcess and again when evinse writes the
    // enriched BOM, so earlier replacement properties are replaced rather
    // than repeated.
    component.properties = [
      ...propertiesOf(component).filter(
        (property) => !REPLACEMENT_PROPERTY_NAMES.has(property.name),
      ),
      ...properties,
    ];
  }
  return bomJson;
}

const REPLACEMENT_PROPERTY_NAMES = new Set([
  "cdx:crypto:pqc:replacement",
  "cdx:crypto:pqc:replacementApi",
  "cdx:crypto:pqc:replacementMinRuntime",
]);

/**
 * Write the classification of every classified asset onto the asset itself,
 * as the cdx:crypto:pqc:* properties the 2.0 risk entries carry
 * (cdxgen/cdxgen#4950). Runs once per BOM from postProcess, so a CycloneDX
 * 1.5 to 1.7 document says what NIST's status for new protection is and when
 * the algorithm is deprecated and disallowed, and an audit rule that reads
 * `cdx:crypto:pqc:class` works on every spec version. An unclassified asset
 * gains nothing, matching the risks section.
 *
 * The properties repeat the risk entry's, so both outputs stay one fact set.
 * Classification properties a component already carries (the class, its
 * status, dates, source and transition, and the hybrid-constituent mark) are
 * removed and computed again, so a foreign BOM cannot hand-write its own
 * exemption and a second run gives the same result as the first. The
 * hybrid-constituent marks are then written by
 * applyHybridConstituentProperties.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the classification properties added
 */
export function applyPqcComponentProperties(bomJson) {
  const components = flattenComponents(bomJson?.components);
  if (!components.length) {
    return bomJson;
  }
  const byRef = new Map();
  for (const component of components) {
    if (typeof component["bom-ref"] === "string") {
      byRef.set(component["bom-ref"], component);
    }
  }
  const baseClasses = new Map();
  for (const component of components) {
    // A classification this pass did not compute is not trusted: a foreign
    // BOM audited directly could hand-write its own exemption (#5051
    // review H1). Strip and recompute; generated BOMs never carry these
    // before this pass, so the recompute is idempotent there.
    if (component.properties) {
      component.properties = propertiesOf(component).filter(
        (property) => !CLASSIFICATION_PROPERTY_NAMES.has(property.name),
      );
    }
    const classification = classifyPqcCryptoAsset(
      component,
      byRef,
      baseClasses,
    );
    if (classification) {
      component.properties = [
        ...(component.properties || []),
        ...buildPqcProperties(classification),
      ];
    }
  }
  applyHybridConstituentProperties(bomJson, byRef);
  applyStatedGroupProperties(components);
  return bomJson;
}

// The keys of a cryptoProperties object whose values name other assets by
// bom-ref: a string ending in "Ref" (algorithmRef, signatureAlgorithmRef,
// subjectPublicKeyRef), the string arrays of a cipher suite or the 1.6
// cryptoRefArray, and the `ref` of a relatedCryptographicAssets entry.
const REF_ARRAY_KEYS = new Set(["algorithms", "cryptoRefArray"]);

// The IKEv2 transform lists name their algorithm as `algorithm` in the 1.7
// object form, and as a bare string in the deprecated array form.
function collectIkev2Refs(transforms, into) {
  for (const transform of ["encr", "prf", "integ", "ke", "auth"]) {
    const entries = transforms?.[transform];
    for (const entry of Array.isArray(entries) ? entries : []) {
      const ref = typeof entry === "string" ? entry : entry?.algorithm;
      if (typeof ref === "string") {
        into.push(ref);
      }
    }
  }
  return into;
}

function collectCryptoRefs(value, key, into) {
  if (key === "ikev2TransformTypes") {
    return collectIkev2Refs(value, into);
  }
  if (typeof value === "string") {
    if (key && (key.endsWith("Ref") || key === "ref")) {
      into.push(value);
    }
    return into;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      if (typeof entry === "string") {
        if (REF_ARRAY_KEYS.has(key)) {
          into.push(entry);
        }
      } else {
        collectCryptoRefs(entry, key, into);
      }
    }
    return into;
  }
  if (value && typeof value === "object") {
    for (const [childKey, child] of Object.entries(value)) {
      collectCryptoRefs(child, childKey, into);
    }
  }
  return into;
}

/**
 * The bom-refs a cryptographic asset names in its cryptoProperties: the
 * algorithms of its cipher suites and IKEv2 transforms, its algorithmRef and
 * other `*Ref` fields, and its relatedCryptographicAssets entries.
 *
 * @param {Object} component A component
 * @returns {string[]} The referenced bom-refs, in document order
 */
export function cryptoReferences(component) {
  return collectCryptoRefs(component?.cryptoProperties, undefined, []);
}

const PQ_PRIMITIVE_BY_OID = new Map(
  pqAlgorithms
    .filter((algorithm) => algorithm.oid)
    .map((algorithm) => [algorithm.oid, algorithm.primitive]),
);
const PQ_PRIMITIVE_BY_FAMILY = new Map([
  ["ML-KEM", "kem"],
  ["ML-DSA", "signature"],
  ["SLH-DSA", "signature"],
  ["LMS", "signature"],
  ["XMSS", "signature"],
]);

// Whether a component is a post-quantum KEM ("kem"), a post-quantum signature
// ("signature") or neither. A foreign BOM may name the algorithm without its
// OID.
const postQuantumPrimitive = (component) => {
  const { name, cryptoProperties } = readableAsset(component);
  if (cryptoProperties.assetType !== "algorithm") {
    return undefined;
  }
  return (
    PQ_PRIMITIVE_BY_OID.get(cryptoProperties.oid) ??
    PQ_PRIMITIVE_BY_FAMILY.get(
      cryptoProperties.algorithmProperties.algorithmFamily ||
        resolveAlgorithmFamily(name || ""),
    )
  );
};

// The post-quantum partner that makes a hybrid of a classical half, by the
// class of the half. The public-key class says nothing about its use, so the
// combiner decides.
const PARTNER_PRIMITIVES = Object.freeze({
  [KEY_ESTABLISHMENT_CLASS]: ["kem"],
  [SIGNATURE_CLASS]: ["signature"],
  [PUBLIC_KEY_CLASS]: ["kem", "signature"],
});

/**
 * Whether a component is a hybrid combiner: an algorithm whose primitive is
 * `combiner`, or one named after a hybrid TLS group (X25519MLKEM768,
 * SecP256r1MLKEM768, SecP384r1MLKEM1024) that a foreign BOM described with
 * another primitive.
 *
 * @param {Object} component A component
 * @returns {boolean} true for a combiner
 */
export function isHybridCombiner(component) {
  return (
    assetTypeOf(component) === "algorithm" &&
    (component.cryptoProperties.algorithmProperties?.primitive === "combiner" ||
      Object.hasOwn(HYBRID_GROUP_HALVES, component.name || ""))
  );
}

/**
 * Marks the classical half of a hybrid combiner (#5051): a quantum-vulnerable
 * algorithm whose every use in the BOM is as a half of a combiner with a
 * post-quantum partner gains
 * `cdx:crypto:pqc:hybridConstituent=<partner OID or name>`. The partner of a
 * key-establishment algorithm is ML-KEM (the x25519 of an X25519MLKEM768
 * combiner a TLS protocol then depends on, or of an IKE proposal with
 * `ke1_mlkem768`). The partner of a signature algorithm is ML-DSA, SLH-DSA or
 * a stateful hash-based signature. A plain public-key algorithm takes either.
 * IR 8547 section 3.2 allows a hybrid scheme with one approved part, so that
 * half is not a quantum-vulnerable use on its own; the migration rules read
 * the mark and stay silent on it.
 *
 * A use is a `dependsOn` entry of the dependency graph, a cipher suite's
 * algorithms or IKEv2 transform, an `algorithmRef` or other `*Ref` field, a
 * relatedCryptographicAssets entry, and a classical group a protocol states
 * in its cipher suites' tlsGroups, which uses the component of that group.
 * A `provides` entry is not a use: CycloneDX 1.7 states that a component
 * which implements another component does not imply that the implementation
 * is in use, so a library that
 * provides x25519, or that provides the combiner, does not by that edge
 * alone count as using either one (#5057). One use from anything but a
 * qualifying combiner (a TLS 1.2 protocol that depends on x25519 directly)
 * leaves the algorithm unmarked, so it keeps its findings. A combiner's
 * halves are its `dependsOn` row; a combiner named after a hybrid TLS
 * group with no row of its own takes the halves its group name states,
 * matched by name.
 *
 * @param {Object} bomJson The BOM model
 * @param {Map<string, Object>} [byRef] bom-ref to component, rebuilt when omitted
 * @returns {Object} The same BOM
 */
export function applyHybridConstituentProperties(bomJson, byRef) {
  const components = flattenComponents(bomJson?.components);
  if (!components.length) {
    return bomJson;
  }
  const refs =
    byRef ||
    new Map(
      components
        .filter((component) => typeof component["bom-ref"] === "string")
        .map((component) => [component["bom-ref"], component]),
    );
  // Every referrer of every bom-ref: the referring component, or undefined
  // for a dependency row whose ref names no component.
  const referrers = new Map();
  const addReference = (targetRef, referrer) => {
    if (typeof targetRef !== "string" || !refs.has(targetRef)) {
      return;
    }
    if (!referrers.has(targetRef)) {
      referrers.set(targetRef, []);
    }
    referrers.get(targetRef).push(referrer);
  };
  const dependsOnByRef = new Map();
  for (const dependency of listOf(bomJson?.dependencies)) {
    const container =
      typeof dependency?.ref === "string"
        ? refs.get(dependency.ref)
        : undefined;
    // Only dependsOn counts as a use here. A provides edge says the
    // referring component implements the target, which CycloneDX 1.7
    // states does not imply the implementation is in use (#5057).
    const targets = listOf(dependency?.dependsOn).map((entry) =>
      typeof entry === "string" ? entry : entry?.ref,
    );
    for (const target of targets) {
      // A dependency row that names its own ref as a target is not a use
      // of the algorithm by another component, so it is excluded here in
      // the same way a self-reference through cryptoReferences is (#5057).
      if (target !== dependency?.ref) {
        addReference(target, container);
      }
    }
    // The combiner's halves below read this map, so it excludes the row's
    // own ref on the same terms as the referrers map above: a combiner
    // listing itself in dependsOn must not count itself as one of its
    // halves.
    const ownTargets = targets.filter((target) => target !== dependency?.ref);
    if (container && ownTargets.length) {
      dependsOnByRef.set(dependency.ref, [
        ...(dependsOnByRef.get(dependency.ref) || []),
        ...ownTargets,
      ]);
    }
  }
  const byGroupKey = new Map();
  for (const component of components) {
    for (const key of new Set(algorithmGroupKeys(component))) {
      if (!byGroupKey.has(key)) {
        byGroupKey.set(key, []);
      }
      byGroupKey.get(key).push(component["bom-ref"]);
    }
  }
  for (const component of components) {
    for (const target of cryptoReferences(component)) {
      if (target !== component["bom-ref"]) {
        addReference(target, component);
      }
    }
    if (component.cryptoProperties?.assetType === "protocol") {
      for (const group of classicalStatedGroups(component)) {
        for (const target of byGroupKey.get(tlsGroupKey(group)) || []) {
          addReference(target, component);
        }
      }
    }
  }
  // The halves of each combiner, and the combiners that have a
  // post-quantum partner among them.
  const byCompactName = new Map();
  for (const component of components) {
    if (component.cryptoProperties?.assetType === "algorithm") {
      const compact = compactAlgorithmName(textOf(component.name));
      if (compact && !byCompactName.has(compact)) {
        byCompactName.set(compact, component);
      }
    }
  }
  const qualifyingCombiners = new Map();
  for (const component of components) {
    if (!isHybridCombiner(component)) {
      continue;
    }
    let halves = (dependsOnByRef.get(component["bom-ref"]) || [])
      .map((ref) => refs.get(ref))
      .filter(Boolean);
    if (!halves.length) {
      halves = (
        Object.hasOwn(HYBRID_GROUP_HALVES, component.name || "")
          ? HYBRID_GROUP_HALVES[component.name]
          : []
      )
        .map((name) => byCompactName.get(compactAlgorithmName(name)))
        .filter(Boolean);
      for (const half of halves) {
        addReference(half["bom-ref"], component);
      }
    }
    const partners = new Map();
    for (const half of halves) {
      const primitive = postQuantumPrimitive(half);
      if (primitive && !partners.has(primitive)) {
        partners.set(primitive, half);
      }
    }
    // A server or client held below TLS 1.3 cannot use the pair it lists.
    const outOfReach = (referrers.get(component["bom-ref"]) || []).some(
      isBelowTls13,
    );
    if (halves.length >= 2 && partners.size && !outOfReach) {
      qualifyingCombiners.set(component, partners);
    }
  }
  // The partner a combiner gives a half of a class, if it has a fitting one.
  const partnerIn = (combiner, primitives) => {
    const partners = qualifyingCombiners.get(combiner);
    return primitives.map((name) => partners?.get(name)).find(Boolean);
  };
  for (const component of components) {
    const className = getPropertyValue(component, "cdx:crypto:pqc:class");
    const primitives = Object.hasOwn(PARTNER_PRIMITIVES, className ?? "")
      ? PARTNER_PRIMITIVES[className]
      : undefined;
    if (
      component.cryptoProperties?.assetType !== "algorithm" ||
      isHybridCombiner(component) ||
      !primitives ||
      getPropertyValue(component, "cdx:crypto:pqc:hybridConstituent")
    ) {
      continue;
    }
    const uses = referrers.get(component["bom-ref"]) || [];
    if (
      !uses.length ||
      !uses.every((referrer) => partnerIn(referrer, primitives)) ||
      foundApartFrom(component, uses)
    ) {
      continue;
    }
    const partner = partnerIn(uses[0], primitives);
    component.properties.push({
      name: "cdx:crypto:pqc:hybridConstituent",
      // The partner OID, not its display name: a foreign BOM may spell
      // ML-KEM-1024 any way it likes, and PQC-010 keys on the OID.
      value: partner.cryptoProperties?.oid || partner.name || "post-quantum",
    });
  }
  return bomJson;
}

// The lines an asset was found on.
const placesOf = (component) => [
  ...listOf(recordOf(component?.evidence).occurrences)
    .filter((occurrence) => occurrence?.line)
    .map((occurrence) => `${occurrence.location}:${occurrence.line}`),
  ...propertiesOf(component)
    .filter((property) => property.name === "cdx:crypto:sourceLocation")
    .map((property) => String(property.value).replace(/^(.*:\d+):\d+$/, "$1")),
];

// Whether a half was also found where none of its combiners was, such as a
// key the code generates on its own: a use no reference records.
const foundApartFrom = (half, combiners) => {
  const paired = new Set(combiners.flatMap(placesOf));
  return paired.size > 0 && placesOf(half).some((place) => !paired.has(place));
};

const fillTemplate = (template, values) =>
  Object.entries(values).reduce(
    (text, [key, value]) => text.split(`{${key}}`).join(`${value}`),
    template,
  );

const PROPERTY_FIELDS = Object.freeze([
  ["status", "cdx:crypto:pqc:status"],
  ["deprecatedAfter", "cdx:crypto:pqc:deprecatedAfter"],
  ["disallowedAfter", "cdx:crypto:pqc:disallowedAfter"],
  ["transition", "cdx:crypto:pqc:transition"],
]);

// The properties the classification owns. disallowedIn is not written; a BOM
// from an earlier version may carry it.
const CLASSIFICATION_PROPERTY_NAMES = new Set([
  "cdx:crypto:pqc:class",
  ...PROPERTY_FIELDS.map(([, name]) => name),
  "cdx:crypto:pqc:disallowedIn",
  "cdx:crypto:pqc:source",
  "cdx:crypto:pqc:hybridConstituent",
]);

/** The cdx:crypto:pqc:* properties of one classification, class first. */
function buildPqcProperties(classification) {
  const definition = pqcData.classes[classification.className];
  const schedule = SCHEDULES.get(classification.schedule);
  return [
    { name: "cdx:crypto:pqc:class", value: classification.className },
    ...PROPERTY_FIELDS.filter(([field]) => schedule[field]).map(
      ([field, name]) => ({ name, value: schedule[field] }),
    ),
    {
      name: "cdx:crypto:pqc:source",
      value: `${pqcData.source.document}. ${definition.source}. ${schedule.source}.`,
    },
  ];
}

function buildRiskEntry(component, classification, refId) {
  const definition = pqcData.classes[classification.className];
  const label =
    typeof component.name === "string" && component.name.length
      ? component.name
      : textOf(
          component.cryptoProperties.algorithmProperties?.algorithmFamily,
        ) || "algorithm";
  const { transition } = SCHEDULES.get(classification.schedule);
  const properties = buildPqcProperties(classification);
  return {
    refId,
    name: `${definition.riskName}: ${label}`,
    statement: fillTemplate(definition.statement, { transition }),
    domains: [{ type: "security" }],
    affects: [component["bom-ref"]],
    inherentRisk: {
      likelihood: { level: definition.likelihood },
      impacts: [{ level: definition.impact }],
      rationale: fillTemplate(definition.rationale, {
        algorithm: label,
        size: classification.keySize,
        minimum: classification.minimumKeySize,
        transition,
      }),
    },
    properties,
    externalReferences: [pqcData.source.url, definition.url]
      .filter(Boolean)
      .map((url) => ({ type: "documentation", url })),
  };
}

const algorithmStandIn = (name, oid) => ({
  name,
  cryptoProperties: { assetType: "algorithm", ...(oid ? { oid } : {}) },
});
const NAMELESS_ASSET = readableAsset({});

/** The earliest of some cutoffs, without the ones that are undefined. */
const earliestCutoff = (cutoffs) =>
  cutoffs.reduce(
    (earliest, cutoff) =>
      cutoff && (!earliest || cutoff < earliest) ? cutoff : earliest,
    undefined,
  );

// The cutoff of a key of a class. The digest of a signature algorithm says
// nothing about the key, so an RSA-3072 key that signed with SHA-1 keeps the
// cutoff of its size.
const cutoffOfKey = (asset, match, curve, keySize) =>
  SCHEDULES.get(
    scheduleIdOf(asset, withStrengthCheck(match, keySize), curve, new Set()),
  ).validityCutoff;

/**
 * What an algorithm says of the keys it is used with: the class, the curve,
 * the cutoff, and the cutoff its name alone gives whatever the key size (the
 * groups of RFC 5114). Undefined for an algorithm that has no key pair.
 */
function algorithmKeyFacts(component) {
  const asset = readableAsset(component);
  const base = baseAlgorithmClass(asset);
  // The padding of an encryption is not a fact about its key.
  const match =
    base?.className === KEY_TRANSPORT_CLASS
      ? { ...base, className: PUBLIC_KEY_CLASS }
      : base;
  if (!match || !ASYMMETRIC_KEY_CLASSES.has(match.className)) {
    return undefined;
  }
  const { curve, keySize } = algorithmStrength(asset, match);
  return {
    match,
    curve,
    keySize,
    cutoff: cutoffOfKey(asset, match, curve, keySize),
    namedCutoff: cutoffOfKey(asset, match),
  };
}

/** The cutoff of a key with its own size or curve, given its algorithm. */
function cutoffOfSizedKey(facts, size, namedCurve) {
  const { match } = facts;
  if (isEllipticCurveMatch(match)) {
    const curve =
      facts.curve ?? namedCurve ?? (size ? { bits: size } : undefined);
    return earliestCutoff([
      facts.namedCutoff,
      cutoffOfKey(NAMELESS_ASSET, match, curve, curve?.bits),
    ]);
  }
  const keySize = size || facts.keySize;
  return earliestCutoff([
    facts.namedCutoff,
    cutoffOfKey(NAMELESS_ASSET, match, undefined, keySize),
  ]);
}

/**
 * The lookups transitionValidityCutoff needs, built once per BOM. The facts of
 * a component are kept after the first read, because any number of keys can
 * name one algorithm and any number of certificates one key or one issuer:
 * the cutoffs of all of them then cost time linear in the size of the BOM.
 *
 * @param {Object} bomJson A BOM
 * @returns {{byRef: Map<string, Object>, keysBySpki: Map<string, Object>, dependsOn: Map<string, string[]>, keyFacts: Map<Object, Object>, certifiedCutoffs: Map<Object, string|undefined>}}
 *   The index
 */
export function createTransitionIndex(bomJson) {
  const index = {
    byRef: new Map(),
    keysBySpki: new Map(),
    dependsOn: new Map(),
    keyFacts: new Map(),
    certifiedCutoffs: new Map(),
  };
  for (const component of flattenComponents(bomJson?.components)) {
    const ref = component["bom-ref"];
    if (typeof ref !== "string" || index.byRef.has(ref)) {
      continue;
    }
    index.byRef.set(ref, component);
    const spki = ref.split("@spki-sha256:")[1];
    if (spki) {
      index.keysBySpki.set(spki, component);
    }
  }
  for (const dependency of listOf(bomJson?.dependencies)) {
    if (typeof dependency?.ref !== "string") {
      continue;
    }
    if (!index.dependsOn.has(dependency.ref)) {
      index.dependsOn.set(dependency.ref, []);
    }
    for (const entry of listOf(dependency.dependsOn)) {
      index.dependsOn
        .get(dependency.ref)
        .push(typeof entry === "string" ? entry : entry?.ref);
    }
  }
  return index;
}

/**
 * The cutoff of a key, or of an algorithm that stands for one, and the size it
 * states. The cutoff is undefined when nothing says which kind of key it is.
 */
function keyFactsOf(component, index) {
  if (!index.keyFacts.has(component)) {
    index.keyFacts.set(component, readKeyFacts(component, index));
  }
  return index.keyFacts.get(component);
}

function readKeyFacts(component, index) {
  const assetType = assetTypeOf(component);
  if (assetType === "algorithm") {
    return algorithmKeyFacts(component) ?? {};
  }
  if (assetType !== "related-crypto-material") {
    return {};
  }
  const material = recordOf(
    component.cryptoProperties.relatedCryptoMaterialProperties,
  );
  const algorithm = keyAlgorithmRefs(material)
    .map((ref) => index.byRef.get(ref))
    .find((target) => assetTypeOf(target) === "algorithm");
  const name = textOf(component.name);
  const stated = algorithm ? keyFactsOf(algorithm, index) : undefined;
  const facts = stated?.match
    ? stated
    : algorithmKeyFacts(algorithmStandIn(name));
  // A number at the end of a name can be a counter ("ca-key-2").
  const size =
    typeof material.size === "number"
      ? material.size
      : plausibleKeySize(namedKeySize(name), facts?.match.keyFamily);
  return {
    size,
    cutoff: facts && cutoffOfSizedKey(facts, size, curveInName(name)),
  };
}

/** The bom-refs a certificate gives for a kind of related asset. */
function relatedRefs(certificateProperties, type) {
  return listOf(certificateProperties.relatedCryptographicAssets)
    .filter(
      (asset) =>
        typeof asset?.ref === "string" &&
        compactAlgorithmName(textOf(asset.type)) === type,
    )
    .map((asset) => asset.ref);
}

const certificatePropertiesOf = (certificate) =>
  recordOf(certificate.cryptoProperties.certificateProperties);

// The facts of the key an OID property of a certificate names.
const oidKeyFacts = (certificate, name, index) =>
  algorithmKeyFacts(
    algorithmStandIn(
      "",
      effectiveCertificateProperty(certificate, name, index.byRef),
    ),
  );

/** The cutoff of the key a certificate certifies. */
function certifiedKeyCutoff(certificate, index) {
  if (!index.certifiedCutoffs.has(certificate)) {
    const properties = certificatePropertiesOf(certificate);
    const byOid = oidKeyFacts(
      certificate,
      "cdx:crypto:publicKeyAlgorithmOid",
      index,
    );
    const keyCutoffs = [
      ...relatedRefs(properties, "publickey"),
      properties.subjectPublicKeyRef,
    ]
      .map((ref) => index.byRef.get(ref))
      .filter(Boolean)
      .map((key) => {
        const { cutoff, size } = keyFactsOf(key, index);
        // The certificate may say what the key itself leaves out.
        return cutoff ?? (byOid && cutoffOfSizedKey(byOid, size));
      });
    index.certifiedCutoffs.set(
      certificate,
      earliestCutoff([byOid?.cutoff, ...keyCutoffs]),
    );
  }
  return index.certifiedCutoffs.get(certificate);
}

/** The cutoff of the key that signed a certificate, as far as it is known. */
function signingKeyCutoff(certificate, index) {
  const properties = certificatePropertiesOf(certificate);
  // An Ed25519 signature states the curve of the issuer's key; an
  // ecdsa-with-SHA* one does not, unless its component names a curve.
  const byOid = oidKeyFacts(
    certificate,
    "cdx:crypto:signatureAlgorithmOid",
    index,
  );
  const signers = [
    ...relatedRefs(properties, "algorithm"),
    properties.signatureAlgorithmRef,
  ].map((ref) => index.byRef.get(ref));
  for (const property of propertiesOf(certificate)) {
    if (property.name === "cdx:crypto:issuerSpkiSha256") {
      signers.push(index.keysBySpki.get(property.value));
    }
  }
  // A certificate depends on the certificate or the key that signed it.
  const issuers = (index.dependsOn.get(certificate["bom-ref"]) || [])
    .map((ref) => index.byRef.get(ref))
    .filter((issuer) => {
      if (assetTypeOf(issuer) !== "certificate") {
        signers.push(issuer);
        return false;
      }
      const { subjectName } = certificatePropertiesOf(issuer);
      return (
        !subjectName ||
        !properties.issuerName ||
        subjectName === properties.issuerName
      );
    });
  return earliestCutoff([
    byOid?.cutoff,
    ...signers.filter(Boolean).map((key) => keyFactsOf(key, index).cutoff),
    ...issuers.map((issuer) => certifiedKeyCutoff(issuer, index)),
  ]);
}

/**
 * The first moment at which a certificate or key outlives the next change of
 * its NIST status. It is the `validityCutoff` of the schedule its key is on: a
 * key NIST disallows today (RSA-1024, P-192, DSA) has a cutoff that has
 * passed, a key on a curve under 384 bits has that of the `curve-under-384`
 * schedule (disallowed after 2027), and every other key that of the
 * `quantum-vulnerable` schedule (deprecated after 2028). A certificate takes
 * the earliest cutoff of its own key and of its issuer's key, when the BOM
 * says which that is. The digest of the signature does not count. Whether the
 * asset is quantum-vulnerable at all is for the caller to decide.
 *
 * @param {Object} asset A certificate, key or algorithm component
 * @param {ReturnType<typeof createTransitionIndex>} index The index of its BOM
 * @returns {string|undefined} An RFC 3339 timestamp, or undefined when the
 *   asset is not a cryptographic asset
 */
export function transitionValidityCutoff(asset, index) {
  const assetType = assetTypeOf(asset);
  if (!assetType) {
    return undefined;
  }
  const cutoff =
    assetType === "certificate"
      ? earliestCutoff([
          certifiedKeyCutoff(asset, index),
          signingKeyCutoff(asset, index),
        ])
      : keyFactsOf(asset, index).cutoff;
  return cutoff ?? DEFAULT_VALIDITY_CUTOFF;
}

/**
 * Whether a cutoff is the one of the keys NIST disallows today, rather than
 * the date of a coming change.
 *
 * @param {string} cutoff A value transitionValidityCutoff returned
 * @returns {boolean} true for a key that is disallowed already
 */
export function isDisallowedCutoff(cutoff) {
  return cutoff === SCHEDULES.get("disallowed").validityCutoff;
}
