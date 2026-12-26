/**
 * Post-quantum migration risk for cryptographic assets (cdxgen/cdxgen#4592).
 *
 * The facts come from data/pqc-migration.json: the classes of NIST IR 8547
 * (final, October 2026) Tables 2, 4 and 8 and section 4.1.3, plus FIPS 186-5
 * for DSA, each with its members (algorithm families, OIDs and normalised
 * names), the transition the source states and the rationale text. This
 * module classifies a component and builds the risk entry; it adds no fact of
 * its own.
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
 *
 * A class whose members have a key family (rsa, ff, ec) is checked against
 * the minimum key size of IR 8547 Tables 2 and 4 (112 bits of classical
 * strength: RSA and finite-field 2048, elliptic curve 224). An algorithm with
 * a known smaller key, and a public or private key asset
 * (`related-crypto-material`) whose size is smaller, is classed
 * `below-minimum-strength` instead. The key size of an algorithm comes from
 * the first of these that gives a plausible key size (at least 512 for rsa
 * and ff, 160 to 571 for ec): a trailing number in its name ("RSA-1024")
 * unless it follows a hash token ("RSASSA-PSS-SHA-512",
 * "sha512WithRSAEncryption-512"), an RFC 7919 group name ("ffdhe2048"), its
 * `parameterSetIdentifier` (a digest size such as "256" on an RSA signature
 * is not a key size) or the bit size in its curve name. A key asset is
 * checked with its own size against the base class of its algorithm, so a
 * 4096-bit key of an algorithm named "RSA-1024" is not reported again.
 *
 * The likelihood and impact levels are the fixed per-class rating the data
 * file records. No confidence is emitted (the rating is not a measurement)
 * and no organisational fact is invented: no owner, status or responses.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import {
  registryCurveSize,
  resolveAlgorithmFamily,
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
 * from the name. Such an asset carries no IR 8547 class.
 *
 * @param {Object} component An algorithm component
 * @returns {boolean} true for a quantum-safe algorithm
 */
export function isQuantumSafeAlgorithm(component) {
  if (isPostQuantumAlgorithmOid(component?.cryptoProperties?.oid || "")) {
    return true;
  }
  const family =
    component?.cryptoProperties?.algorithmProperties?.algorithmFamily ||
    resolveAlgorithmFamily(component?.name || "");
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
  const algorithm = component.cryptoProperties?.algorithmProperties || {};
  const parameterSet = `${algorithm.parameterSetIdentifier ?? ""}`;
  const candidates = [
    namedKeySize(component.name),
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

/** Apply the IR 8547 minimum key size to a key-family classification. */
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

/**
 * The class of an algorithm asset before the minimum key size is applied, or
 * undefined when it is quantum-safe or unclassified.
 */
function baseAlgorithmClass(component) {
  const cryptoProperties = component.cryptoProperties;
  const family = cryptoProperties.algorithmProperties?.algorithmFamily;
  if (
    UNCLASSIFIED_PRIMITIVES.has(cryptoProperties.algorithmProperties?.primitive)
  ) {
    return undefined;
  }
  if (family && QUANTUM_SAFE_FAMILIES.has(family)) {
    const refined =
      BY_OID.get(cryptoProperties.oid) ?? lookupCompactName(component.name);
    return refined?.className === SYMMETRIC_112_CLASS
      ? { ...refined }
      : undefined;
  }
  const match =
    (family && BY_FAMILY.get(family)) ||
    BY_OID.get(cryptoProperties.oid) ||
    lookupName(component.name);
  return match ? { ...match } : undefined;
}

function classifyAlgorithm(component) {
  const match = baseAlgorithmClass(component);
  if (!match?.keyFamily) {
    return match;
  }
  return withStrengthCheck(match, algorithmKeySize(component, match.keyFamily));
}

function classifyKey(component, algorithmsByRef, baseClasses) {
  const material = component.cryptoProperties.relatedCryptoMaterialProperties;
  if (!KEY_MATERIAL_TYPES.has(material?.type)) {
    return undefined;
  }
  // A key names its algorithm through the deprecated `algorithmRef`, or
  // through the `relatedCryptographicAssets` list that replaced it in 1.7.
  // The generation algorithm comes first there, and every entry is of the
  // key's own family, so the first algorithm that classifies decides.
  const algorithmRefs = [
    ...(material.algorithmRef ? [material.algorithmRef] : []),
    ...(Array.isArray(material.relatedCryptographicAssets)
      ? material.relatedCryptographicAssets
          .filter((asset) => asset?.type === "algorithm" && asset.ref)
          .map((asset) => asset.ref)
      : []),
  ];
  let match;
  let algorithm;
  for (const algorithmRef of algorithmRefs) {
    const candidate = algorithmsByRef.get(algorithmRef);
    if (!candidate?.cryptoProperties) {
      continue;
    }
    // Any number of keys refer to one algorithm, and classifying it costs
    // the length of its name: do it once per algorithm, not once per key.
    if (!baseClasses.has(candidate)) {
      baseClasses.set(candidate, baseAlgorithmClass(candidate));
    }
    algorithm = algorithm || candidate;
    match = match || baseClasses.get(candidate);
    if (match) {
      break;
    }
  }
  if (!algorithm?.cryptoProperties) {
    match = lookupName(component.name);
  }
  const keySize =
    typeof material.size === "number"
      ? material.size
      : namedKeySize(component.name);
  if (!match?.keyFamily || keySize === undefined) {
    return undefined;
  }
  const checked = withStrengthCheck(match, keySize);
  return checked.className === BELOW_MINIMUM_CLASS ? checked : undefined;
}

/**
 * Classify one cryptographic-asset component. Algorithm assets get their
 * IR 8547 class; key assets are classified only when their size is below the
 * IR 8547 minimum (the algorithm asset carries the quantum risk).
 *
 * @param {object} component A component with cryptoProperties
 * @param {Map<string, object>} [algorithmsByRef] Components by bom-ref, to
 *   resolve a key's `algorithmRef`
 * @param {Map<object, object|undefined>} [baseClasses] The base class of each
 *   algorithm a key referred to so far. Pass the same map for every asset of
 *   one BOM so that an algorithm is classified once, however many keys refer
 *   to it
 * @returns {{className: string, keyFamily?: string, keySize?: number, minimumKeySize?: number}|undefined}
 *   The class, or undefined when the asset is quantum-safe or unclassified
 */
export function classifyPqcCryptoAsset(
  component,
  algorithmsByRef = new Map(),
  baseClasses = new Map(),
) {
  const assetType = component?.cryptoProperties?.assetType;
  if (assetType === "algorithm") {
    return classifyAlgorithm(component);
  }
  if (assetType === "related-crypto-material") {
    return classifyKey(component, algorithmsByRef, baseClasses);
  }
  return undefined;
}

/**
 * Every component of a components array and of the `components` nested in
 * them, depth first, parents before their children.
 *
 * @param {Object[]} components A components array; anything else is empty
 * @param {Object[]} [into] The array to append to
 * @returns {Object[]} The flattened components
 */
export function flattenComponents(components, into = []) {
  for (const component of Array.isArray(components) ? components : []) {
    if (component && typeof component === "object") {
      into.push(component);
      flattenComponents(component.components, into);
    }
  }
  return into;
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
 * The replacement an IR 8547 class calls for, following the use the class
 * records: ML-KEM for key establishment, ML-DSA for signatures, and both
 * when the class is the public-key one whose use the algorithm alone does
 * not decide. The parameter sets follow NIST's default recommendations
 * (ML-KEM-768, ML-DSA-65); a CNSA 2.0 reader substitutes ML-KEM-1024 and
 * ML-DSA-87, and the property keeps NIST's defaults because cdxgen writes
 * no organisational fact.
 */
const REPLACEMENT_BY_CLASS = Object.freeze({
  "quantum-vulnerable-key-establishment": "ML-KEM-768",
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
    component.evidence?.occurrences?.map((occurrence) => occurrence.location),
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
 * @param {string} className The IR 8547 class of the component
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
 * Write the migration target of every quantum-vulnerable asset: the
 * replacement algorithm its IR 8547 class calls for, and, when the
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
      ...(component.properties || []).filter(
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
 * Write the IR 8547 classification of every classified asset onto the asset
 * itself, as the cdx:crypto:pqc:* properties the 2.0 risk entries carry
 * (cdxgen/cdxgen#4950). Runs once per BOM from postProcess, so a CycloneDX
 * 1.5 to 1.7 document says which IR 8547 table applies and when the
 * algorithm is deprecated and disallowed, and an audit rule that reads
 * `cdx:crypto:pqc:class` works on every spec version. Quantum-safe and
 * unclassified assets gain nothing, matching the risks section.
 *
 * The properties repeat the risk entry's, so both outputs stay one fact set.
 * Classification properties a component already carries (the class, its
 * dates, source and transition, and the hybrid-constituent mark) are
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
    if (component.properties?.length) {
      const classificationProps = new Set([
        "cdx:crypto:pqc:class",
        "cdx:crypto:pqc:deprecatedAfter",
        "cdx:crypto:pqc:disallowedAfter",
        "cdx:crypto:pqc:disallowedIn",
        "cdx:crypto:pqc:transition",
        "cdx:crypto:pqc:source",
        "cdx:crypto:pqc:hybridConstituent",
      ]);
      component.properties = component.properties.filter(
        (property) => !classificationProps.has(property.name),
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

const isQuantumResistantKem = (component) => {
  if (component?.cryptoProperties?.assetType !== "algorithm") {
    return false;
  }
  if (isPostQuantumAlgorithmOid(component.cryptoProperties?.oid || "")) {
    return true;
  }
  // A foreign BOM may name the ML-KEM half without its OID.
  const family =
    component.cryptoProperties?.algorithmProperties?.algorithmFamily ||
    resolveAlgorithmFamily(component.name || "");
  return family === "ML-KEM";
};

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
    component?.cryptoProperties?.assetType === "algorithm" &&
    (component.cryptoProperties?.algorithmProperties?.primitive ===
      "combiner" ||
      Object.hasOwn(HYBRID_GROUP_HALVES, component.name || ""))
  );
}

/**
 * Marks the classical half of a hybrid combiner (#5051): a
 * quantum-vulnerable key-establishment algorithm whose every use in the BOM
 * is as a half of a combiner with a post-quantum partner (the x25519 of an
 * X25519MLKEM768 combiner a TLS protocol then depends on) gains
 * `cdx:crypto:pqc:hybridConstituent=<partner OID or name>`. IR 8547 section
 * 3.2.1 approves a composite scheme with one approved input, so that half is
 * not a quantum-vulnerable key establishment on its own; the migration rules
 * read the mark and stay silent on it.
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
  for (const dependency of bomJson?.dependencies || []) {
    const container =
      typeof dependency?.ref === "string"
        ? refs.get(dependency.ref)
        : undefined;
    // Only dependsOn counts as a use here. A provides edge says the
    // referring component implements the target, which CycloneDX 1.7
    // states does not imply the implementation is in use (#5057).
    const targets = (dependency?.dependsOn || []).map((entry) =>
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
    const ownTargets = targets.filter((target) => target !== dependency.ref);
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
      const compact = compactAlgorithmName(component.name);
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
    const partner = halves.find(isQuantumResistantKem);
    // A server or client held below TLS 1.3 cannot use the pair it lists.
    const outOfReach = (referrers.get(component["bom-ref"]) || []).some(
      isBelowTls13,
    );
    if (halves.length >= 2 && partner && !outOfReach) {
      qualifyingCombiners.set(component, partner);
    }
  }
  for (const component of components) {
    if (
      component.cryptoProperties?.assetType !== "algorithm" ||
      isHybridCombiner(component) ||
      getPropertyValue(component, "cdx:crypto:pqc:class") !==
        "quantum-vulnerable-key-establishment" ||
      getPropertyValue(component, "cdx:crypto:pqc:hybridConstituent")
    ) {
      continue;
    }
    const uses = referrers.get(component["bom-ref"]) || [];
    if (
      !uses.length ||
      !uses.every((referrer) => qualifyingCombiners.has(referrer)) ||
      foundApartFrom(component, uses)
    ) {
      continue;
    }
    const partner = qualifyingCombiners.get(uses[0]);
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
  ...(component?.evidence?.occurrences || [])
    .filter((occurrence) => occurrence.line)
    .map((occurrence) => `${occurrence.location}:${occurrence.line}`),
  ...(component?.properties || [])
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
  ["deprecatedAfter", "cdx:crypto:pqc:deprecatedAfter"],
  ["disallowedAfter", "cdx:crypto:pqc:disallowedAfter"],
  ["disallowedIn", "cdx:crypto:pqc:disallowedIn"],
  ["transition", "cdx:crypto:pqc:transition"],
  ["source", "cdx:crypto:pqc:source"],
]);

/** The cdx:crypto:pqc:* properties of one classification, class first. */
function buildPqcProperties(classification) {
  const definition = pqcData.classes[classification.className];
  const properties = [
    { name: "cdx:crypto:pqc:class", value: classification.className },
  ];
  for (const [field, name] of PROPERTY_FIELDS) {
    if (definition[field]) {
      properties.push({ name, value: definition[field] });
    }
  }
  return properties;
}

function buildRiskEntry(component, classification, refId) {
  const definition = pqcData.classes[classification.className];
  const label =
    typeof component.name === "string" && component.name.length
      ? component.name
      : component.cryptoProperties?.algorithmProperties?.algorithmFamily ||
        "algorithm";
  const properties = buildPqcProperties(classification);
  return {
    refId,
    name: `${definition.riskName}: ${label}`,
    statement: definition.statement,
    domains: [{ type: "security" }],
    affects: [component["bom-ref"]],
    inherentRisk: {
      likelihood: { level: definition.likelihood },
      impacts: [{ level: definition.impact }],
      rationale: fillTemplate(definition.rationale, {
        algorithm: label,
        size: classification.keySize,
        minimum: classification.minimumKeySize,
      }),
    },
    properties,
    externalReferences: [
      { type: "documentation", url: definition.url || pqcData.source.url },
    ],
  };
}
