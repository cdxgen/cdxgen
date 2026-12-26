/**
 * CNSA 2.0 and CNSA 1.0 status of cryptographic assets (cdxgen/cdxgen#4951).
 *
 * The facts come from data/cnsa-algorithms.json: the members of the CNSA 2.0
 * suite (AES-256, SHA-384, SHA-512, ML-KEM-1024, ML-DSA-87, LMS and XMSS),
 * the classical algorithms the transition terms still allow (RSA and
 * finite-field key establishment at 3072 bits or more, the P-384 and P-521
 * curves), and the algorithms the 2 December 2026 NSA advisory asks
 * organisations to flag as outside both suites (DSA, EdDSA, curves other
 * than P-384 and P-521, finite-field DH below 3072 bits, pairing-based
 * schemes, ML-KEM-512 and 768, ML-DSA-44 and 65, AES-128). Every row cites
 * the document that states it; this module adds no fact of its own.
 *
 * An asset resolves to `cnsa-2.0`, `cnsa-1.0` or `outside-cnsa` through, in
 * order: its OID, its post-quantum family and parameter set, its curve, its
 * compact name, its family, and its key size. A component that matches no
 * row carries no status: membership is never guessed, so an unknown
 * algorithm or a KDF family the suites say nothing about stays unlabelled
 * rather than being reported as a finding. An algorithm in both suites (AES,
 * SHA-384) records the stronger cnsa-2.0 status; the row note says the
 * CNSA 1.0 suite names it too.
 *
 * applyCnsaStatusProperties runs once per BOM from postProcess and writes
 * `cdx:crypto:cnsa:status` on the algorithm and key assets that resolve, so
 * a rule such as the CNSA profile's outside-CNSA rule reads one property on
 * either spec version.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { flattenComponents } from "./componentTree.js";
import {
  registryCurveSize,
  resolveAlgorithmFamily,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";
import { getPropertyValue } from "./inventoryStats.js";
import {
  algorithmKeySize,
  compactAlgorithmName,
  namedGroupKeySize,
  namedKeySize,
} from "./pqcMigration.js";
import {
  algorithmGroupKeys,
  classifyTlsGroup,
  statedTlsGroups,
  tlsGroupKey,
} from "./statedTlsGroups.js";
import { tlsGroupAlgorithmComponents } from "./tlsGroupConfig.js";
import { HYBRID_GROUP_HALVES } from "./tracedCrypto.js";

const cnsaData = JSON.parse(
  readFileSync(join(dirNameStr, "data", "cnsa-algorithms.json"), "utf-8"),
);
const classicalStrength = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "crypto-classical-strength.json"),
    "utf-8",
  ),
);

export const CNSA_STATUS_PROPERTY = "cdx:crypto:cnsa:status";
export const CNSA_GROUPS_OUTSIDE_PROPERTY = "cdx:crypto:cnsa:groupsOutside";
// ML-KEM-1024: the classical half of a hybrid with it is not reported.
const ML_KEM_1024_OID = "2.16.840.1.101.3.4.4.3";
const KEY_MATERIAL_TYPES = new Set(["public-key", "private-key", "key"]);
const STATUS_VALUES = new Set(["cnsa-2.0", "cnsa-1.0", "outside-cnsa"]);

const BY_OID = new Map(cnsaData.algorithms.map((row) => [row.oid, row]));
const PARAMETER_SET_ROWS = new Map();
for (const row of cnsaData.parameterSets) {
  const sets = Array.isArray(row.parameterSet)
    ? row.parameterSet
    : row.parameterSet
      ? [row.parameterSet]
      : [];
  for (const set of sets) {
    PARAMETER_SET_ROWS.set(`${row.family}|${set}`, row);
  }
  // A family-wide row (SLH-DSA, LMS, XMSS) answers any parameter set of the
  // family that no specific row named.
  if (!sets.length) {
    PARAMETER_SET_ROWS.set(`family|${row.family}`, row);
  }
}
const BY_NAME = new Map(
  cnsaData.names.map((row) => [compactAlgorithmName(row.name), row]),
);
const PREFIX_NAMES = cnsaData.names
  .filter((row) => row.prefix)
  .map((row) => [compactAlgorithmName(row.name), row]);
const CURVE_ROWS = cnsaData.curves.map((row) => [
  new Set([row.curve, ...(row.aliases || [])].map(compactAlgorithmName)),
  row,
]);
const FAMILY_ROWS = new Map(cnsaData.families.map((row) => [row.family, row]));

// The prime lengths of the named Diffie-Hellman groups, from
// data/crypto-classical-strength.json (RFC 7919 ffdhe and RFC 3526 MODP).
const LOCAL_GROUP_KEY_SIZES = new Map(
  Object.entries(classicalStrength.namedGroups || {}).filter(
    ([key, value]) =>
      !key.startsWith("$") && key !== "source" && typeof value === "number",
  ),
);

/**
 * The group length a component states: the parameter set ("modp14",
 * "ffdhe3072") first, then the name ("RSA-2048").
 */
function groupKeySize(component) {
  const parameterSet = compactAlgorithmName(
    component.cryptoProperties?.algorithmProperties?.parameterSetIdentifier,
  );
  const fromParameterSet = parameterSet
    ? (LOCAL_GROUP_KEY_SIZES.get(parameterSet) ??
      namedGroupKeySize(parameterSet))
    : undefined;
  return (
    fromParameterSet ??
    namedKeySize(component.name) ??
    LOCAL_GROUP_KEY_SIZES.get(compactAlgorithmName(component.name)) ??
    namedGroupKeySize(component.name)
  );
}

// A key-size threshold applies only to a name that states a key size for the
// RSA or finite-field family; a trailing number on any other name is not a
// modulus ("EC-P256" is a curve, "ML-DSA-65" a parameter set).
const RSA_NAME_PREFIX = "rsa";
const FF_NAME_PREFIXES = ["ffdh", "ffdhe", "modp", "dh"];

function nameStatesKeySize(name, keyFamily) {
  const compact = compactAlgorithmName(name);
  if (!compact) {
    return false;
  }
  return keyFamily === "rsa"
    ? compact.startsWith(RSA_NAME_PREFIX)
    : FF_NAME_PREFIXES.some((prefix) => compact.startsWith(prefix));
}

// A classical signature scheme named with its digest: RSA or ECDSA with a
// digest the suites name (SHA-384 or SHA-512) is a CNSA 1.0 scheme, every
// other digest is outside. SHA-3 and the truncated SHA-512/224 and
// SHA-512/256 are checked first because their compact names ("sha3384",
// "sha512256") contain "sha384" or "sha512". RSA encryption schemes are key establishment and decide by
// modulus, not by digest, so they stay out of this scan.
const SIGNATURE_TOKENS = ["rsa", "ecdsa"];
const DIGEST_TOKENS = [
  ["sha3224", "outside-cnsa"],
  ["sha3256", "outside-cnsa"],
  ["sha3384", "outside-cnsa"],
  ["sha3512", "outside-cnsa"],
  ["sha512224", "outside-cnsa"],
  ["sha512256", "outside-cnsa"],
  ["sha384", "cnsa-1.0"],
  ["sha512", "cnsa-1.0"],
  ["sha256", "outside-cnsa"],
  ["sha224", "outside-cnsa"],
  ["sha1", "outside-cnsa"],
  ["md5", "outside-cnsa"],
  ["md4", "outside-cnsa"],
  ["md2", "outside-cnsa"],
];

const isDigits = (text) =>
  text.length > 0 && [...text].every((ch) => ch >= "0" && ch <= "9");

/**
 * The modulus a name states anywhere among its segments, for a name that
 * also names a digest ("RSA-1024-SHA384" is 1024). A number that follows a
 * digest segment is the digest size, and a number outside 512 to 65536 bits
 * is not a modulus.
 */
function namedModulusSize(name) {
  const segments = `${name ?? ""}`.split(/[-_/ ]/u).filter(Boolean);
  for (let i = 1; i < segments.length; i++) {
    const previous = compactAlgorithmName(segments[i - 1]);
    if (!isDigits(segments[i]) || previous.startsWith("sha")) {
      continue;
    }
    const size = Number(segments[i]);
    if (size >= 512 && size <= 65536) {
      return size;
    }
  }
  return undefined;
}

/**
 * The status the modulus in a name decides before any digest it names: a
 * modulus below the threshold is outside both suites whatever the digest,
 * so "RSA-1024-SHA384" is outside-cnsa even though SHA-384 is in CNSA 1.0.
 * A modulus at or above the threshold decides nothing here and leaves the
 * digest to decide.
 */
function belowThresholdNamedStatus(name) {
  for (const keyFamily of ["rsa", "ff"]) {
    if (!nameStatesKeySize(name, keyFamily)) {
      continue;
    }
    const size = namedKeySize(name) ?? namedModulusSize(name);
    const status = thresholdStatus(keyFamily, size);
    if (
      status !== undefined &&
      status === cnsaData.thresholds[keyFamily].belowStatus
    ) {
      return status;
    }
  }
  return undefined;
}

function signatureDigestStatus(name) {
  const compact = compactAlgorithmName(name);
  if (!compact || compact.includes("rsaes") || compact.includes("pss")) {
    return undefined;
  }
  const signature = SIGNATURE_TOKENS.find((token) => compact.includes(token));
  if (!signature) {
    return undefined;
  }
  for (const [digest, status] of DIGEST_TOKENS) {
    if (compact.includes(digest)) {
      return status;
    }
  }
  return undefined;
}

function rowStatus(row) {
  return STATUS_VALUES.has(row.status) ? row.status : undefined;
}

// A composite signature (RFC 10073) has no CNSA status of its own: CNSA 2.0
// names ML-DSA-87 and no composite, and the classical half of a name such as
// MLDSA65-ECDSA-P384-SHA512 is not the CNSA 1.0 scheme its tokens spell.
const COMPOSITE_FAMILY = "Composite-ML-DSA";
// The RFC 10073 composite ML-DSA signature OIDs, 1.3.6.1.5.5.7.6.37 to .54.
const COMPOSITE_OID_PREFIX = "1.3.6.1.5.5.7.6.";
const COMPOSITE_OID_ARCS = [37, 54];

function isCompositeSignature(component) {
  const oid = `${component.cryptoProperties?.oid ?? ""}`;
  if (oid.startsWith(COMPOSITE_OID_PREFIX)) {
    const arc = oid.slice(COMPOSITE_OID_PREFIX.length);
    if (/^\d+$/.test(arc)) {
      const value = Number(arc);
      return value >= COMPOSITE_OID_ARCS[0] && value <= COMPOSITE_OID_ARCS[1];
    }
  }
  return (
    component.cryptoProperties?.algorithmProperties?.algorithmFamily ===
      COMPOSITE_FAMILY ||
    resolveAlgorithmFamily(component.name || "") === COMPOSITE_FAMILY
  );
}

function curveKey(component) {
  const algorithmProperties = component.cryptoProperties?.algorithmProperties;
  return (
    algorithmProperties?.ellipticCurve ??
    algorithmProperties?.curve ??
    component.cryptoProperties?.curve
  );
}

/**
 * The curve row a curve name or OID matches. The name is read with and
 * without its namespace ("secg/secp384r1" and "nist/P-384" both match the
 * P-384 row), and a curve OID ("1.3.132.0.34") matches the row that lists it.
 */
function curveRow(curve) {
  const text = `${curve ?? ""}`;
  const candidates = [
    compactAlgorithmName(text),
    compactAlgorithmName(text.slice(text.lastIndexOf("/") + 1)),
  ];
  for (const [aliases, row] of CURVE_ROWS) {
    if (candidates.some((candidate) => aliases.has(candidate))) {
      return row;
    }
  }
  return undefined;
}

/**
 * The curve a component names outside its curve fields: an OID that is a
 * curve OID, then a parameter set or name ("ECDSA-P384", "EC-P256",
 * "secp384r1") that resolves to a curve of the CycloneDX enum, whole or
 * from one of its trailing segments. A name that resolves only to free text
 * is not a curve ("RSA-2048" stays curveless).
 */
function impliedCurve(component) {
  const cryptoProperties = component.cryptoProperties;
  if (cryptoProperties.oid && curveRow(cryptoProperties.oid)) {
    return cryptoProperties.oid;
  }
  const texts = [
    cryptoProperties.algorithmProperties?.parameterSetIdentifier,
    component.name,
  ];
  for (const text of texts) {
    if (typeof text !== "string" || !text) {
      continue;
    }
    const segments = text.split(/[-_ ]/u).filter(Boolean);
    for (let i = 0; i < segments.length; i++) {
      const candidate = segments.slice(i).join("-");
      const resolved = resolveEllipticCurve(candidate).ellipticCurve;
      if (resolved) {
        return resolved;
      }
    }
  }
  return undefined;
}

function resolveCurveStatus(component) {
  const stated = curveKey(component);
  const curve = stated || impliedCurve(component);
  if (!curve) {
    return undefined;
  }
  const row = curveRow(curve);
  if (row) {
    return rowStatus(row);
  }
  // The advisory names P-384 and P-521 and no other curve; any curve the
  // component does name is therefore outside both suites.
  return "outside-cnsa";
}

function thresholdStatus(keyFamily, size) {
  const threshold = cnsaData.thresholds[keyFamily];
  if (!threshold?.minKeySize || typeof size !== "number") {
    return undefined;
  }
  return size >= threshold.minKeySize
    ? threshold.status
    : threshold.belowStatus;
}

function resolveAlgorithmStatus(component) {
  const cryptoProperties = component.cryptoProperties;
  const algorithmProperties = cryptoProperties.algorithmProperties || {};
  const oid = cryptoProperties.oid;
  // A composite is decided by its OID or family before any curve or name
  // token: the classical half its name spells is not the suite's scheme.
  if (isCompositeSignature(component)) {
    return undefined;
  }
  if (oid && BY_OID.has(oid)) {
    const row = BY_OID.get(oid);
    if (row.threshold) {
      if (row.threshold === "ec-curve") {
        const status = resolveCurveStatus(component);
        if (status !== undefined) {
          return status;
        }
      } else {
        const size =
          algorithmKeySize(component, row.threshold) ?? groupKeySize(component);
        const status = thresholdStatus(row.threshold, size);
        if (status !== undefined) {
          return status;
        }
      }
    } else {
      return rowStatus(row);
    }
  }
  const family = algorithmProperties.algorithmFamily;
  if (family) {
    const set = `${algorithmProperties.parameterSetIdentifier ?? ""}`;
    const parameterRow =
      PARAMETER_SET_ROWS.get(`${family}|${set}`) ??
      PARAMETER_SET_ROWS.get(`family|${family}`);
    if (parameterRow) {
      return rowStatus(parameterRow);
    }
    const status = resolveCurveStatus(component);
    if (status !== undefined) {
      return status;
    }
    const familyRow = FAMILY_ROWS.get(family);
    if (familyRow) {
      return rowStatus(familyRow);
    }
  } else {
    // A component without a family may still name its curve, in a curve
    // field, its OID, its parameter set or its name ("EC-P256", "P-384").
    const status = resolveCurveStatus(component);
    if (status !== undefined) {
      return status;
    }
  }
  const compact = compactAlgorithmName(component.name);
  if (compact) {
    const belowThreshold = belowThresholdNamedStatus(component.name);
    if (belowThreshold) {
      return belowThreshold;
    }
    const exact = BY_NAME.get(compact);
    if (exact) {
      return rowStatus(exact);
    }
    for (const [prefix, row] of PREFIX_NAMES) {
      if (compact.startsWith(prefix)) {
        return rowStatus(row);
      }
    }
    const digestStatus = signatureDigestStatus(component.name);
    if (digestStatus) {
      return digestStatus;
    }
  }
  // A key algorithm that carries no family, curve or OID row: the modulus
  // in its name is what the suites ask for ("RSA-3072", "modp3072").
  for (const keyFamily of ["rsa", "ff"]) {
    if (!nameStatesKeySize(component.name, keyFamily)) {
      continue;
    }
    const status = thresholdStatus(keyFamily, groupKeySize(component));
    if (status !== undefined) {
      return status;
    }
  }
  return undefined;
}

// The curve sizes the suites accept. A key on an elliptic curve of any other
// size is outside both suites, whichever curve it is on.
const CNSA_CURVE_SIZES = new Set(
  cnsaData.curves
    .filter((row) => row.status !== "outside-cnsa")
    .map((row) => registryCurveSize(row.curve)),
);
// The words a key's name adds to the name of its algorithm.
const KEY_NAME_WORDS = new Set(["key", "public", "private"]);

/**
 * The key family whose size threshold a key's name asks for, from a whole
 * segment of the name: "id_rsa" and "RSA-3072 key" are RSA, "DH key" and
 * "ffdhe3072" finite-field, and "dhcp-server" neither.
 */
function namedThresholdFamily(name) {
  for (const segment of name.toLowerCase().split(/[^a-z0-9]+/u)) {
    if (segment.startsWith(RSA_NAME_PREFIX)) {
      return "rsa";
    }
    if (/^(?:dh|ffdhe?|modp)\d*$/u.test(segment)) {
      return "ff";
    }
  }
  return undefined;
}

/**
 * The status of a key that refers to no algorithm. Its OID, or else its name,
 * has to say which family the key belongs to: a size alone is no evidence of
 * RSA, because 384 is also an elliptic-curve size and 20736 the size of an
 * ML-DSA-87 key.
 */
function resolveKeyOwnStatus(component, statedSize) {
  const oid =
    component.cryptoProperties.oid ??
    getPropertyValue(component, "cdx:crypto:keyAlgorithmOid");
  const name = `${component.name}`
    .split(/[-_ ]/u)
    .filter((word) => word && !KEY_NAME_WORDS.has(word.toLowerCase()))
    .join("-");
  const algorithm = { name, cryptoProperties: { ...(oid ? { oid } : {}) } };
  if (isCompositeSignature(algorithm)) {
    return undefined;
  }
  const size =
    typeof statedSize === "number" ? statedSize : namedKeySize(component.name);
  const row = BY_OID.get(oid);
  if (row?.threshold === "ec-curve") {
    return (
      resolveCurveStatus({ name, cryptoProperties: {} }) ??
      (typeof size === "number" && !CNSA_CURVE_SIZES.has(size)
        ? "outside-cnsa"
        : undefined)
    );
  }
  if (row) {
    return row.threshold
      ? thresholdStatus(row.threshold, size)
      : rowStatus(row);
  }
  const keyFamily = oid ? undefined : namedThresholdFamily(name);
  if (keyFamily) {
    return thresholdStatus(keyFamily, size);
  }
  return resolveAlgorithmFamily(name) || impliedCurve(algorithm)
    ? resolveAlgorithmStatus(algorithm)
    : undefined;
}

function resolveKeyStatus(component, algorithmsByRef, statusesByRef) {
  const material = component.cryptoProperties.relatedCryptoMaterialProperties;
  if (!KEY_MATERIAL_TYPES.has(material?.type)) {
    return undefined;
  }
  const algorithmRefs = [
    ...(material.algorithmRef ? [material.algorithmRef] : []),
    ...(Array.isArray(material.relatedCryptographicAssets)
      ? material.relatedCryptographicAssets
          .filter((asset) => asset?.type === "algorithm" && asset.ref)
          .map((asset) => asset.ref)
      : []),
  ];
  for (const algorithmRef of algorithmRefs) {
    if (statusesByRef.has(algorithmRef)) {
      return statusesByRef.get(algorithmRef);
    }
    const candidate = algorithmsByRef.get(algorithmRef);
    if (candidate?.cryptoProperties) {
      const status = resolveAlgorithmStatus(candidate);
      statusesByRef.set(algorithmRef, status);
      if (status !== undefined) {
        return status;
      }
    }
  }
  // Either form of the reference counts, so that a 1.x key and the 2.0 form
  // of it, which only has relatedCryptographicAssets, read alike.
  if (algorithmRefs.length || !component.name) {
    return undefined;
  }
  return resolveKeyOwnStatus(component, material.size);
}

/**
 * The CNSA status of one cryptographic-asset component: `cnsa-2.0`,
 * `cnsa-1.0` or `outside-cnsa`, or undefined when no data row decides it.
 *
 * @param {object} component A component with cryptoProperties
 * @param {Map<string, object>} [algorithmsByRef] Components by bom-ref, to
 *   resolve a key's `algorithmRef`
 * @param {Map<string, string|undefined>} [statusesByRef] The resolved status
 *   of each algorithm so far; pass the same map for every asset of one BOM
 *   so that an algorithm is resolved once however many keys refer to it
 * @returns {string|undefined} The status, or undefined
 */
export function cnsaStatus(
  component,
  algorithmsByRef = new Map(),
  statusesByRef = new Map(),
) {
  const assetType = component?.cryptoProperties?.assetType;
  if (assetType === "algorithm") {
    return resolveAlgorithmStatus(component);
  }
  if (assetType === "related-crypto-material") {
    return resolveKeyStatus(component, algorithmsByRef, statusesByRef);
  }
  return undefined;
}

/**
 * Whether a recognised TLS group is outside both suites, decided from the
 * algorithms the group runs. A recognised group with no algorithm row (a
 * brainpool curve, secp256k1, a pre-standard hybrid) is outside.
 */
function isGroupOutsideCnsa(group) {
  const algorithms = tlsGroupAlgorithmComponents("", "", [group], 1);
  if (!algorithms.length) {
    return true;
  }
  if (
    algorithms.some(
      (algorithm) => algorithm.cryptoProperties.oid === ML_KEM_1024_OID,
    )
  ) {
    return false;
  }
  return algorithms.some(
    (algorithm) => cnsaStatus(algorithm) === "outside-cnsa",
  );
}

// A component PQC-010 reports, and so one that already states a group's use.
// A signature over the same curve is another use and does not count.
function reportsOutsideKeyEstablishment(component) {
  const primitive =
    component.cryptoProperties?.algorithmProperties?.primitive || "";
  return (
    getPropertyValue(component, CNSA_STATUS_PROPERTY) === "outside-cnsa" &&
    getPropertyValue(component, "cdx:crypto:pqc:hybridConstituent") !==
      ML_KEM_1024_OID &&
    primitive !== "signature"
  );
}

// The stated groups of one protocol that are outside both suites and that no
// reported component stands for. A hybrid group is also covered when each of
// its halves is reported.
function unreportedGroupsOutside(component, represented) {
  const isRepresented = (name) => represented.has(tlsGroupKey(name));
  return statedTlsGroups(component).filter(
    (group) =>
      classifyTlsGroup(group) !== "unassessed" &&
      !isRepresented(group) &&
      !(
        Object.hasOwn(HYBRID_GROUP_HALVES, group) &&
        HYBRID_GROUP_HALVES[group].every(isRepresented)
      ) &&
      isGroupOutsideCnsa(group),
  );
}

/**
 * Write `cdx:crypto:cnsa:status` onto every algorithm and key asset a data
 * row decides. A status the component already carries is removed and
 * computed again, so a foreign BOM cannot hand-write its own and a second
 * run gives the same result as the first; an asset no row decides is left
 * without one. A protocol asset whose tlsGroups name a group outside both
 * suites that no component reports gains `cdx:crypto:cnsa:groupsOutside`,
 * recomputed in the same way.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the status properties added
 */
export function applyCnsaStatusProperties(bomJson) {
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
  const statusesByRef = new Map();
  for (const component of components) {
    // Recompute rather than trust a status the BOM arrived with (#5051):
    // a foreign BOM could hand-write `outside-cnsa` away. Generated BOMs
    // never carry it before this pass, so this stays idempotent there.
    if (component.properties?.length) {
      component.properties = component.properties.filter(
        (property) =>
          property.name !== CNSA_STATUS_PROPERTY &&
          property.name !== CNSA_GROUPS_OUTSIDE_PROPERTY,
      );
    }
    const status = cnsaStatus(component, byRef, statusesByRef);
    if (status !== undefined) {
      component.properties = [
        ...(component.properties || []),
        { name: CNSA_STATUS_PROPERTY, value: status },
      ];
    }
  }
  const represented = new Set(
    components
      .filter(reportsOutsideKeyEstablishment)
      .flatMap(algorithmGroupKeys),
  );
  for (const component of components) {
    if (component.cryptoProperties?.assetType !== "protocol") {
      continue;
    }
    const outside = unreportedGroupsOutside(component, represented);
    if (outside.length) {
      component.properties = [
        ...(component.properties || []),
        { name: CNSA_GROUPS_OUTSIDE_PROPERTY, value: outside.join(",") },
      ];
    }
  }
  return bomJson;
}
