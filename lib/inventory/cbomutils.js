import { readFileSync } from "node:fs";
import { join } from "node:path";

import { DEBUG_MODE } from "../core/activity.js";
import { compareCodeUnits } from "../core/compare.js";
import { thoughtLog } from "../core/logger.js";
import { dirNameStr } from "../core/paths.js";
import { detectJsCryptoInventory, JOSE_COMPOSITE_LABELS } from "./analyzer.js";
import {
  applyAlgorithmProperties,
  resolveAlgorithmPrimitive,
} from "./cryptoAlgorithmFamily.js";
import {
  applyEcPublicKeyFamily,
  buildAlgorithmBomRef,
  canonicalAlgorithm,
  pqAlgorithmEntry,
  pqAlgorithmOidByName,
} from "./cryptoIdentity.js";
import { appendUnique, appendUniqueProperty } from "./depsUtils.js";
import {
  canonicalDigestName,
  dsaSchemeForDigest,
  ecdsaSchemeForDigest,
  rsaSignatureSchemeForDigest,
} from "./digestNames.js";
import { analyzeDosaiCrypto } from "./dosai.js";
import {
  convertOSQueryResults,
  createOccurrenceEvidence,
  formatOccurrenceEvidence,
} from "./evidenceUtils.js";
import { tryBuildPurl } from "./purl.js";
import { PQ_GROUPS } from "./tlsGroupConfig.js";

const cbomosDbQueries = JSON.parse(
  readFileSync(join(dirNameStr, "data", "cbomosdb-queries.json"), "utf-8"),
);
const cbomCryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);
// The JOSE labels the source analysis resolves to WebCrypto algorithms, with
// the size, digest or curve the label carries and the companions a composite
// label adds. Mapped in data/jose-algorithms.json so the labels, their
// parameters and their companions stay one table. The lookup is
// by the upper-cased label, the way a detection reaches the table.
const JOSE_ALGORITHMS = new Map(
  Object.entries(
    JSON.parse(
      readFileSync(join(dirNameStr, "data", "jose-algorithms.json"), "utf-8"),
    ).algorithms,
  ).map(([label, entry]) => [label.toUpperCase(), entry]),
);
// The directory segments that hold tests rather than shipped code, and the
// file-name shapes the existing test-path helper in lib/inventory/envcontext.js
// matches, so a crypto use a test file makes reads as test-scoped the same way
// the rest of the tree does. Paths are scan-relative with forward slashes.
const TEST_SCOPE_DIR_SEGMENTS = new Set([
  "test",
  "tests",
  "__tests__",
  "tap",
  "test-d",
  "spec",
]);
const TEST_SCOPE_FILE_PATTERNS = [
  /(^|\/)(test|spec)_[^/]+$/i,
  /[._-](test|spec|tests|specs)\.[A-Za-z0-9]+$/i,
];

/**
 * Whether a scanned file lives under a test directory or is named the way the
 * existing test-file patterns match, so the crypto asset only that file uses
 * can carry the test scope. The path is scan-relative with forward slashes,
 * the form every source-analysis location already uses, so the same decision
 * holds on Windows and POSIX.
 *
 * @param {string} relativePath Scan-relative file path
 * @returns {boolean} True when the path names a test file
 */
export function isTestScopePath(relativePath) {
  const normalized = String(relativePath || "").replaceAll("\\", "/");
  if (!normalized) {
    return false;
  }
  const segments = normalized.split("/");
  for (let index = 0; index < segments.length - 1; index++) {
    if (TEST_SCOPE_DIR_SEGMENTS.has(segments[index])) {
      return true;
    }
  }
  return TEST_SCOPE_FILE_PATTERNS.some((pattern) => pattern.test(normalized));
}

/**
 * Method to collect crypto and ssl libraries from the OS.
 *
 * @param {Object} options
 * @returns osPkgsList Array of OS crypto packages
 */
export function collectOSCryptoLibs(options, executeOsQueryFn) {
  let osPkgsList = [];
  // `executeOsQueryFn` is injected from a layer above stages. A caller that
  // forgets to pass it should lose the OS crypto section, not abort the whole
  // SBOM part-way through post-processing.
  if (typeof executeOsQueryFn !== "function") {
    thoughtLog(
      "No osquery executor was injected, so OS crypto libraries are skipped.",
    );
    return osPkgsList;
  }
  for (const queryCategory of Object.keys(cbomosDbQueries)) {
    const queryObj = cbomosDbQueries[queryCategory];
    const results = executeOsQueryFn(queryObj.query);
    const dlist = convertOSQueryResults(
      queryCategory,
      queryObj,
      results,
      false,
    );
    if (dlist?.length) {
      osPkgsList = osPkgsList.concat(dlist);
      // Should we downgrade from cryptographic-asset to data for < 1.6 spec
      if (options?.specVersion && options.specVersion < 1.6) {
        for (const apkg of osPkgsList) {
          if (apkg.type === "cryptographic-asset") {
            apkg.type = "data";
          }
        }
      }
    }
  }
  return osPkgsList;
}

function cleanStr(str) {
  return str.toLowerCase().replace(/[^0-9a-z ]/gi, "");
}

// OpenSSL aliases and alternate spellings, lower-cased, mapped to the
// data/crypto-oid.json name that carries the same OID. The OIDs come from the
// OpenSSL object registry (crypto/objects/objects.txt), and an alias such as
// `des3` names the cipher OpenSSL resolves it to (`des-ede3-cbc`).
const OPENSSL_NAME_ALIASES = new Map([
  ["blake2b-512", "blake2b512"],
  ["blake2s-256", "blake2s256"],
  ["chacha20-poly1305", "chaCha20Poly1305"],
  ["des-ede", "des-EDE"],
  ["des-ede-ecb", "des-EDE"],
  ["des-ede3-cbc", "des-EDE3-CBC"],
  ["des3", "des-EDE3-CBC"],
  ["des3-wrap", "cms3DESwrap"],
  ["dh", "dhKeyAgreement"],
  ["ec", "ecPublicKey"],
  ["ecdh", "id-ecDH"],
  ["id-ecpublickey", "ecPublicKey"],
  ["id-smime-alg-cms3deswrap", "cms3DESwrap"],
  ["keccak-kmac-128", "kmacShake128"],
  ["keccak-kmac-256", "kmacShake256"],
  ["keccak-kmac128", "kmacShake128"],
  ["keccak-kmac256", "kmacShake256"],
  ["kmac128", "kmacShake128"],
  ["kmac256", "kmacShake256"],
  ["ripemd", "ripemd160"],
  ["ripemd-160", "ripemd160"],
  ["ripemd160withrsa", "rsaSignatureWithripemd160"],
  ["rmd160", "ripemd160"],
  ["rsa-md5", "md5WithRSAEncryption"],
  ["rsa-pss", "rsassa-pss"],
  ["rsa-ripemd160", "rsaSignatureWithripemd160"],
  ["rsa-sha1-2", "sha1WithRSA"],
  ["rsa-sha512/224", "sha512-224WithRSAEncryption"],
  ["rsa-sha512/256", "sha512-256WithRSAEncryption"],
  ["rsa-sm3", "sm3WithRSAEncryption"],
  ["sha-512/224", "sha-512/224"],
  ["sha-512/256", "sha-512/256"],
  ["sha2-224", "sha-224"],
  ["sha2-256", "sha-256"],
  ["sha2-384", "sha-384"],
  ["sha2-512", "sha-512"],
  ["sha2-512/224", "sha-512/224"],
  ["sha2-512/256", "sha-512/256"],
  ["sha512-224", "sha-512/224"],
  ["sha512-224withrsaencryption", "sha512-224WithRSAEncryption"],
  ["sha512-256", "sha-512/256"],
  ["sha512-256withrsaencryption", "sha512-256WithRSAEncryption"],
  ["shake-128", "shake128"],
  ["shake-256", "shake256"],
  ["sm3withrsaencryption", "sm3WithRSAEncryption"],
  ["sm4", "sm4-cbc"],
  ["sm4-cfb128", "sm4-cfb"],
  ["sm4-ecb", "sms4_ecb"],
  ["sm4-ofb128", "sm4-ofb"],
  ["ssl3-md5", "md5"],
  ["ssl3-sha1", "sha-1"],
  ["x448", "curveX448"],
  ...["224", "256", "384", "512"].map((bits) => [
    `rsa-sha3-${bits}`,
    `id-rsassa-pkcs1-v1_5-with-sha3-${bits}`,
  ]),
]);
// Block cipher families whose OpenSSL names are `<family>-<bits>-<mode>`,
// `<family><bits>-<mode>` or a bare `<family><bits>` (CBC), mapped to the
// table's spelling of the mode. A mode with no OID, such as AES-CTR, CFB1,
// CFB8, OCB, SIV or GCM-SIV, has no entry and stays unmapped.
const AES_TABLE_MODES = {
  cbc: "CBC",
  ccm: "CCM",
  cfb: "CFB",
  ecb: "ECB",
  gcm: "GCM",
  ofb: "OFB",
  wrap: "wrap",
  "wrap-pad": "wrap-pad",
  xts: "XTS",
};
const BLOCK_CIPHER_TABLE_NAMES = {
  aes: (bits, mode) =>
    Object.hasOwn(AES_TABLE_MODES, mode)
      ? `aes${bits}-${AES_TABLE_MODES[mode]}`
      : undefined,
  aria: (bits, mode) => `aria${bits}-${mode}`,
  camellia: (bits, mode) => `camellia${bits}-${mode}`,
};
const BLOCK_CIPHER_KEY_BITS = new Set(["128", "192", "256"]);
const RSA_SHA_BITS = new Set(["1", "224", "256", "384", "512"]);
const HKDF_TABLE_NAMES = {
  256: "hkdfWithSha256",
  384: "hkdfWithSha384",
  512: "hkdfWithSha512",
};
// HMAC constructions keyed by the digest name, so `createHmac('sha256')`
// records HMAC-SHA-256 (1.2.840.113549.2.9) and never SHA-256 itself.
const HMAC_DIGEST_TABLE_NAMES = {
  "sha-1": "hmacWithSHA1",
  "sha-224": "hmacWithSHA224",
  "sha-256": "hmacWithSHA256",
  "sha-384": "hmacWithSHA384",
  "sha-512": "hmacWithSHA512",
  "sha3-224": "id-hmacWithSHA3-224",
  "sha3-256": "id-hmacWithSHA3-256",
  "sha3-384": "id-hmacWithSHA3-384",
  "sha3-512": "id-hmacWithSHA3-512",
  md5: "hmacMD5",
};
// The JWE key-management `alg` values: whatever call they appear in, they
// encrypt a key, so the recorded operation is encryption, never signature.
const JOSE_JWE_ALG_PATTERN =
  /^RSA1_5$|^RSA-OAEP(?:-256|-384|-512)?$|^A(?:128|192|256)KW$|^A(?:128|192|256)GCMKW$|^ECDH-ES(?:\+A(?:128|192|256)KW)?$|^PBES2-HS(?:256|384|512)\+A(?:128|192|256)KW$/;
// The detection sources of the JOSE libraries.
const JOSE_SOURCE_PATTERN = /^(?:js-ast:)?(?:jose|jsonwebtoken)(?:\.|$)/;
// The value a `cdx:crypto:sourceType` property carries for one detection
// source. A JWK file is a file the scan read, not source the parser read,
// so its source type carries no js-ast prefix (issue 5015); every call the
// parser read keeps the prefix.
const sourceTypeValueOf = (source) =>
  source === "jwk-file" ? source : `js-ast:${source}`;
// The operation a JWE key-management algorithm performs in a call: ECDH-ES
// derives the content key (its +A*KW forms add a key wrap as a companion),
// the others encrypt it, or decrypt it on the receiving side.
function jweAlgorithmOperation(upperName, operation) {
  if (upperName.startsWith("ECDH-ES")) {
    return "keyderive";
  }
  return operation === "decrypt" || operation === "verify"
    ? "decrypt"
    : "encrypt";
}
// Node key types that the OID table names differently from the key type.
const NODE_KEY_TYPE_NAMES = new Map([
  ["rsa", "rsaEncryption"],
  ["rsa-pss", "rsassa-pss"],
  ["dh", "dhKeyAgreement"],
  ["x448", "curveX448"],
]);

function rsaSignatureTableName(bits) {
  if (!RSA_SHA_BITS.has(bits)) {
    return undefined;
  }
  // The table names the SHA-1 scheme (1.2.840.113549.1.1.5) differently.
  return bits === "1"
    ? "sha1-with-rsa-signature"
    : `sha${bits}WithRSAEncryption`;
}

function blockCipherTableName(lowerName) {
  const cipherName = lowerName.startsWith("id-")
    ? lowerName.slice(3)
    : lowerName;
  for (const [family, tableName] of Object.entries(BLOCK_CIPHER_TABLE_NAMES)) {
    if (!cipherName.startsWith(family)) {
      continue;
    }
    let rest = cipherName.slice(family.length);
    if (rest.startsWith("-")) {
      rest = rest.slice(1);
    }
    const bits = rest.slice(0, 3);
    const modePart = rest.slice(3);
    if (!BLOCK_CIPHER_KEY_BITS.has(bits)) {
      return undefined;
    }
    let mode;
    if (modePart === "") {
      mode = "cbc";
    } else if (modePart.startsWith("-")) {
      mode = modePart.slice(1);
    } else {
      return undefined;
    }
    const candidate = tableName(bits, mode);
    return candidate && cbomCryptoOids[candidate] ? candidate : undefined;
  }
  return undefined;
}

/**
 * Map the OpenSSL algorithm names that Node.js crypto accepts
 * (`aes-256-gcm`, `id-aes256-GCM`, `camellia-128-cbc`, `RSA-SHA256`,
 * `sha1WithRSAEncryption`, `ec`, `des3`) to the names of
 * data/crypto-oid.json.
 *
 * @param {string} lowerName Lower-cased algorithm name
 * @returns {string|undefined} The table name, or undefined
 */
function normalizeOpenSslAlgorithmName(lowerName) {
  const aliasName = OPENSSL_NAME_ALIASES.get(lowerName);
  if (aliasName) {
    return aliasName;
  }
  const cipherName = blockCipherTableName(lowerName);
  if (cipherName) {
    return cipherName;
  }
  const parts = lowerName.split("-");
  if (parts.length === 2 && parts[0] === "rsa" && parts[1].startsWith("sha")) {
    return rsaSignatureTableName(parts[1].slice(3));
  }
  const compactName = lowerName.replaceAll("-", "");
  const rsaSuffix = "withrsaencryption";
  if (compactName.startsWith("sha") && compactName.endsWith(rsaSuffix)) {
    return rsaSignatureTableName(compactName.slice(3, -rsaSuffix.length));
  }
  return undefined;
}

function webCryptoHashBits(hash) {
  const compactHash = String(hash || "")
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
  return /^SHA(1|224|256|384|512)$/.test(compactHash)
    ? compactHash.slice(3)
    : undefined;
}

/**
 * Map a WebCrypto algorithm name, with the hash and key length its algorithm
 * object names, to a name of data/crypto-oid.json. `ECDSA` without a hash is
 * a key, and with one a signature scheme.
 *
 * @param {string} upperName Upper-cased algorithm name
 * @param {number|undefined} keyLength Key length in bits
 * @param {string|undefined} hash Hash name, such as `SHA-256`
 * @returns {string|undefined} The table name, or undefined
 */
function normalizeWebCryptoAlgorithmName(upperName, keyLength, hash) {
  const bits = webCryptoHashBits(hash);
  switch (upperName) {
    case "ECDSA":
      return bits ? `ecdsaWithSHA${bits}` : "ecPublicKey";
    case "HKDF":
      return HKDF_TABLE_NAMES[bits];
    case "HMAC":
      return bits ? `hmacWithSHA${bits}` : undefined;
    case "RSA-OAEP":
      return "id-RSAES-OAEP";
    case "RSA-PSS":
      return "rsassa-pss";
    case "RSASSA-PKCS1-V1_5":
      return bits ? rsaSignatureTableName(bits) : "rsaEncryption";
    case "X448":
      return "curveX448";
    case "AES-KW":
      return BLOCK_CIPHER_KEY_BITS.has(String(keyLength))
        ? `aes${keyLength}-wrap`
        : undefined;
    default:
      return undefined;
  }
}

function normalizeDetectedCryptoAlgorithmName(
  name,
  primitive,
  keyLength,
  hash,
) {
  const normalizedName = normalizeAlgorithmNameSpelling(
    name,
    primitive,
    keyLength,
    hash,
  );
  // The table spells some algorithms twice (Ed25519 and ed25519, one OID);
  // one spelling per OID keeps the components and the key links to them
  // from colliding when bom-refs are compared without case.
  const lowerName = normalizedName?.toLowerCase();
  if (
    lowerName &&
    lowerName !== normalizedName &&
    cbomCryptoOids[lowerName]?.oid &&
    cbomCryptoOids[lowerName].oid === cbomCryptoOids[normalizedName]?.oid
  ) {
    return lowerName;
  }
  return normalizedName;
}

function normalizeAlgorithmNameSpelling(name, primitive, keyLength, hash) {
  const trimmedName = String(name || "").trim();
  if (!trimmedName) {
    return undefined;
  }
  const upperName = trimmedName.toUpperCase();
  const compactName = upperName.replace(/[^A-Z0-9]/g, "");
  const lowerName = trimmedName.toLowerCase();
  const normalizedLower = lowerName.replace(/[ _]/g, "-");
  // A JOSE label resolves through data/jose-algorithms.json, which carries
  // the table name, the size, digest or curve the label states, and the
  // companions of a composite label. The composite CBC-HS labels resolve
  // through their companions in expandSourceCryptoUsage instead: their key
  // material is the combined key, so a plain mapping would name one part
  // with the other's size.
  const joseEntry = JOSE_ALGORITHMS.get(upperName);
  if (joseEntry?.table && !JOSE_COMPOSITE_LABELS.has(upperName)) {
    return joseEntry.table;
  }
  if (/^A(128|192|256)GCM$/.test(compactName)) {
    return `aes${compactName.slice(1, 4)}-GCM`;
  }
  if (/^A(128|192|256)GCMKW$/.test(compactName)) {
    return `aes${compactName.slice(1, 4)}-GCM`;
  }
  if (/^A(128|192|256)KW$/.test(compactName)) {
    return `aes${compactName.slice(1, 4)}-wrap`;
  }
  if (/^SHA(1|224|256|384|512)$/.test(compactName)) {
    return `sha-${compactName.slice(3)}`;
  }
  if (/^SHA3(224|256|384|512)$/.test(compactName)) {
    return `sha3-${compactName.slice(4)}`;
  }
  if (compactName === "PBKDF2") {
    return "PBKDF2";
  }
  if (compactName === "SCRYPT") {
    return "scrypt";
  }
  if (
    normalizedLower === "aes-gcm" &&
    typeof keyLength === "number" &&
    [128, 192, 256].includes(keyLength)
  ) {
    return `aes${keyLength}-GCM`;
  }
  if (
    normalizedLower === "aes-cbc" &&
    typeof keyLength === "number" &&
    [128, 192, 256].includes(keyLength)
  ) {
    return `aes${keyLength}-CBC`;
  }
  if (
    normalizedLower === "aes-ctr" &&
    typeof keyLength === "number" &&
    [128, 192, 256].includes(keyLength)
  ) {
    return `aes${keyLength}-CTR`;
  }
  const webCryptoName = normalizeWebCryptoAlgorithmName(
    upperName,
    keyLength,
    hash,
  );
  if (webCryptoName && cbomCryptoOids[webCryptoName]) {
    return webCryptoName;
  }
  const openSslName = normalizeOpenSslAlgorithmName(lowerName);
  if (openSslName) {
    return openSslName;
  }
  if (cbomCryptoOids[trimmedName]) {
    return trimmedName;
  }
  if (cbomCryptoOids[normalizedLower]) {
    return normalizedLower;
  }
  if (primitive === "algorithm" && cbomCryptoOids[upperName]) {
    return upperName;
  }
  return trimmedName;
}

// Algorithm bom-refs are built by canonicalAlgorithm() in
// lib/inventory/cryptoIdentity.js, the one identity every producer shares
// (issue 4930). No code path here assembles a crypto/algorithm/ string.

function cryptoMaterialBomRef(id, materialType) {
  return `crypto/material/${encodeURIComponent(materialType || "unknown")}@${encodeURIComponent(id || "unknown")}`;
}

function dosaiMaterialCryptoType(materialType) {
  switch (String(materialType || "").toLowerCase()) {
    case "key-or-secret":
      return "secret-key";
    case "iv-or-nonce":
      return "initialization-vector";
    case "private-key-or-certificate":
      return "private-key";
    default:
      return "unknown";
  }
}

// A spelling the runtime refuses: an upper-case or mixed-case form of a
// Node PQ key-type string passed to a node:crypto call that takes the
// lower-case type string (generateKeyPair, createPrivateKey and
// createPublicKey with asymmetricKeyType, and the like). Node 26 throws
// ERR_INVALID_ARG_VALUE for these. WebCrypto matches algorithm names without
// regard to case (checked on Node 26: ML-KEM-768, ml-kem-768 and Ml-Kem-768
// all generate a key), so no spelling given to subtle.* is refused. Only the
// post-quantum names have such a split.
export function isRuntimeRejectedSpelling(name, source) {
  if (typeof source !== "string" || !source.startsWith("node:crypto.")) {
    return false;
  }
  const raw = String(name || "");
  if (!raw || raw === raw.toLowerCase()) {
    return false;
  }
  return pqAlgorithmEntry(raw.replace(/[^A-Za-z0-9]/g, "").toLowerCase())
    ? true
    : pqAlgorithmOidByName(raw) !== undefined;
}

function usageLocationValue(usage) {
  if (typeof usage?.lineNumber !== "number") {
    return undefined;
  }
  return `${usage.fileName || "<inline>"}:${usage.lineNumber}${typeof usage.columnNumber === "number" ? `:${usage.columnNumber}` : ""}`;
}

/**
 * The parameters of a key that the algorithm name does not already state:
 * the RSA or Diffie-Hellman modulus length, a Diffie-Hellman group, or the
 * elliptic curve. Two keys of one algorithm with different parameters become
 * two components. The curve goes to ellipticCurve, the others to
 * parameterSetIdentifier.
 *
 * @param {Object} usage Detected algorithm usage
 * @returns {{id: string, parameterSetIdentifier?: string}|undefined} The parameter set
 */
function usageParameterSet(usage) {
  if (typeof usage?.modulusLength === "number") {
    const id = String(usage.modulusLength);
    return { id, parameterSetIdentifier: id };
  }
  if (
    typeof usage?.parameterSetIdentifier === "string" &&
    usage.parameterSetIdentifier
  ) {
    return {
      id: usage.parameterSetIdentifier,
      parameterSetIdentifier: usage.parameterSetIdentifier,
    };
  }
  if (typeof usage?.namedCurve === "string" && usage.namedCurve) {
    return { id: usage.namedCurve };
  }
  return undefined;
}

/**
 * The skipped algorithm names no component of the same family and mode
 * covers. A call that states no key length leaves `AES-GCM` without an OID,
 * but the BOM still holds `AES-128-GCM` from a call that states one, so the
 * name is not a gap the reader needs to see.
 *
 * @param {Set<string>} unmappedNames Distinct names skipped
 * @param {Object[]} components Components built from the same detections
 * @returns {string[]} Sorted names that produced no component of their family
 */
function unmatchedSkippedNames(unmappedNames, components) {
  const covered = new Set();
  for (const component of components) {
    const properties = component.cryptoProperties?.algorithmProperties;
    const family = String(properties?.algorithmFamily || "").toUpperCase();
    if (component.cryptoProperties?.assetType !== "algorithm" || !family) {
      continue;
    }
    if (properties.mode) {
      covered.add(`${family}-${String(properties.mode).toUpperCase()}`);
    } else if (properties.primitive === "key-wrap") {
      covered.add(`${family}-KW`);
    } else {
      covered.add(family);
    }
  }
  return [...unmappedNames]
    .filter((name) => !covered.has(String(name).toUpperCase()))
    .sort(compareCodeUnits);
}

/**
 * Log a detected algorithm that is left out of the BOM because no OID maps
 * its name, so a skipped detection can be told apart from an unused
 * algorithm.
 *
 * @param {Set<string>} unmappedNames Distinct names skipped so far
 * @param {string} normalizedName The algorithm name without an OID
 * @param {Object} usage Detected algorithm usage
 */
function recordUnmappedAlgorithmName(unmappedNames, normalizedName, usage) {
  unmappedNames.add(normalizedName);
  thoughtLog(
    `Skipping algorithm "${normalizedName}" at ${usageLocationValue(usage) || "<unknown location>"}: no OID is known for it.`,
  );
}

function reportUnmappedAlgorithmNames(unmappedNames) {
  if (!unmappedNames.size || !DEBUG_MODE) {
    return;
  }
  const names = Array.from(unmappedNames).sort(compareCodeUnits);
  console.warn(
    `Skipped ${names.length} detected algorithm name(s) without an OID mapping: ${names.join(", ")}.`,
  );
}

// What the occurrence says about the call that produced it: the primitive
// of that usage and how the call wrote the algorithm name. These are facts of
// one call, so they live on the occurrence and not on the component the call
// shares with other calls (issue 4930).
function occurrenceContext(usage) {
  const parts = [];
  if (usage.nameSource) {
    parts.push(`nameSource=${usage.nameSource}`);
  }
  if (usage.nameSourceDetail) {
    parts.push(`nameSourceDetail=${usage.nameSourceDetail}`);
  }
  if (usage.primitive) {
    parts.push(`primitive=${usage.primitive}`);
  }
  return parts.length ? parts.join("; ") : undefined;
}

function mergeAlgorithmComponentEvidence(component, usage, options) {
  const locationValue = usageLocationValue(usage);
  // The occurrence is always recorded: it is how a reader finds the call,
  // and it keeps the algorithm entry's occurrences the union of every
  // producer's locations when a certificate or key file shares the identity.
  const occurrence = usage.fileName
    ? createOccurrenceEvidence(usage.fileName, {
        additionalContext: occurrenceContext(usage),
        ...(typeof usage.lineNumber === "number"
          ? { line: usage.lineNumber }
          : {}),
        ...(usage.source ? { symbol: usage.source } : {}),
      })
    : undefined;
  const evidence = component.evidence || {};
  if (occurrence) {
    const occurrences = evidence.occurrences || [];
    appendUnique(occurrences, occurrenceKey, occurrence);
    evidence.occurrences = occurrences;
    component.evidence = evidence;
  }
  if (!options?.evidence) {
    return component;
  }
  const identity = Array.isArray(evidence.identity)
    ? (evidence.identity[0] ?? {
        field: "name",
        confidence: 1,
        concludedValue: component.name,
        methods: [],
      })
    : (evidence.identity ?? {
        field: "name",
        confidence: 1,
        concludedValue: component.name,
        methods: [],
      });
  const methodValue = occurrence
    ? formatOccurrenceEvidence(occurrence)
    : locationValue || component.name;
  identity.methods = identity.methods || [];
  // A name the source would only use as a fallback default carries lower
  // identity confidence than a literal spelling. The field confidence is the
  // best any method reaches, so a component whose every sighting is a
  // default reads 0.5 and one literal sighting lifts it to 1.
  const methodConfidence = usage.nameSource === "default" ? 0.5 : 1;
  const hadMethods = identity.methods.length > 0;
  appendUnique(identity.methods, evidenceMethodKey, {
    technique: "source-code-analysis",
    confidence: methodConfidence,
    value: methodValue,
  });
  // The running maximum, not a pass over every method for every use, which
  // would be quadratic in the number of uses of one algorithm.
  identity.confidence = hadMethods
    ? Math.max(identity.confidence ?? 0, methodConfidence)
    : methodConfidence;
  evidence.identity = identity;
  component.evidence = evidence;
  return component;
}

// One occurrence per distinct call site: location, position and symbol.
const occurrenceKey = (occurrence) =>
  JSON.stringify([
    occurrence.location,
    occurrence.line,
    occurrence.offset,
    occurrence.symbol,
    occurrence.additionalContext,
  ]);

// A stable key function, so that appendUnique() keeps one index per list.
const evidenceMethodKey = (method) =>
  JSON.stringify([method.technique, method.value]);

function normalizeCryptoComponentEvidence(component, options) {
  if (!component?.evidence?.identity) {
    return component;
  }
  if (
    options?.specVersion >= 1.6 &&
    !Array.isArray(component.evidence.identity)
  ) {
    component.evidence.identity = [component.evidence.identity];
  }
  if (
    options?.specVersion === 1.5 &&
    Array.isArray(component.evidence.identity)
  ) {
    component.evidence.identity = component.evidence.identity[0];
  }
  return component;
}

function mergeAlgorithmComponentUsage(component, usage, src, options) {
  const sourceFile = usage.fileName ? join(src, usage.fileName) : undefined;
  const properties = component.properties || [];
  const locationValue = usageLocationValue(usage);
  if (sourceFile) {
    appendUniqueProperty(properties, "internal:SrcFile", sourceFile);
  }
  if (usage.primitive) {
    appendUniqueProperty(properties, "cdx:crypto:primitive", usage.primitive);
  }
  if (usage.source) {
    const sourceType =
      usage.source === "dosai" ? undefined : sourceTypeValueOf(usage.source);
    if (sourceType) {
      appendUniqueProperty(properties, "cdx:crypto:sourceType", sourceType);
    }
  }
  if (locationValue) {
    appendUniqueProperty(
      properties,
      "cdx:crypto:sourceLocation",
      locationValue,
    );
  }
  if (usage.runtimeConfigurable) {
    appendUniqueProperty(properties, "cdx:crypto:runtimeConfigurable", "true");
  }
  if (usage.padding) {
    appendUniqueProperty(properties, "cdx:crypto:padding", usage.padding);
  }
  component.properties = properties;
  mergeAlgorithmComponentEvidence(component, usage, options);
  return component;
}

function normalizeDosaiCryptoNames(cryptoObject) {
  const rawName = cryptoObject?.Name || cryptoObject;
  const names = new Set([rawName]);
  const cleanName = String(rawName || "").trim();
  if (!cleanName) {
    return [];
  }
  if (cleanName.includes("/")) {
    for (const part of cleanName
      .split("/")
      .map((candidate) => candidate.trim())
      .filter(Boolean)) {
      names.add(part);
    }
  }
  if (/^SHA-?256$/i.test(cleanName)) {
    names.add("sha-256");
  } else if (/^SHA-?384$/i.test(cleanName)) {
    names.add("sha-384");
  } else if (/^SHA-?512$/i.test(cleanName)) {
    names.add("sha-512");
  } else if (/^SHA-?1$/i.test(cleanName)) {
    names.add("sha-1");
  }
  const context = [
    cryptoObject?.Symbol,
    cryptoObject?.Code,
    cryptoObject?.Algorithm,
  ]
    .filter(Boolean)
    .join(" ");
  if (/^SHA-?2$/i.test(cleanName)) {
    if (/SHA-?256/i.test(context)) {
      names.add("sha-256");
    }
    if (/SHA-?384/i.test(context)) {
      names.add("sha-384");
    }
    if (/SHA-?512/i.test(context)) {
      names.add("sha-512");
    }
  }
  // dosai reports the post-quantum families under their generic names and no
  // generic OID exists for any of them, so the parameter set has to come from
  // the call-site context (dosai's Code field carries the source line, e.g.
  // "MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65)"). Without a parameter set the
  // asset stays unmapped and is skipped rather than emitted with a wrong OID.
  if (/^ML-?DSA$/i.test(cleanName)) {
    const parameterSet = context.match(/(?:MLDsa|ML-DSA-)(44|65|87)\b/i);
    if (parameterSet) {
      names.add(`ml-dsa-${parameterSet[1]}`);
    }
  }
  if (/^ML-?KEM$/i.test(cleanName)) {
    const parameterSet = context.match(/(?:MLKem|ML-KEM-)(512|768|1024)\b/i);
    if (parameterSet) {
      names.add(`ml-kem-${parameterSet[1]}`);
    }
  }
  if (/^SLH-?DSA$/i.test(cleanName)) {
    // .NET spells it SlhDsaSha2_128s; NIST SLH-DSA-SHA2-128s. The hash family
    // is required: SHA2 and SHAKE have distinct OIDs, so a context naming only
    // the size, such as SLH-DSA-192f, resolves to no single parameter set.
    const parameterSet = context.match(
      /(?:SlhDsa|SLH-DSA-)(SHA2|SHAKE)[-_]?(128|192|256)(s|f)\b/i,
    );
    if (parameterSet) {
      names.add(
        `slh-dsa-${parameterSet[1].toLowerCase()}-${parameterSet[2]}${parameterSet[3].toLowerCase()}`,
      );
    }
  }
  return Array.from(names);
}

function dosaiCryptoUsage(assetOrOperation) {
  const location = assetOrOperation.Location || {};
  return {
    fileName: location.Path || location.FileName,
    lineNumber: location.LineNumber || undefined,
    columnNumber: location.ColumnNumber || undefined,
    // The family ("symmetric", "asymmetric", "hash") is the primitive;
    // an operation's OperationType ("use", "encrypt/decrypt",
    // "sign/encrypt") says what the call does, not which primitive it is,
    // and never names a primitive (issue 4956).
    primitive: assetOrOperation.Family || undefined,
    source: "dosai",
  };
}

function addDosaiProperties(component, dosaiObject, evidenceType) {
  const properties = component.properties || [];
  const addProperty = (name, value) => {
    appendUniqueProperty(properties, name, value);
  };
  addProperty("cdx:crypto:sourceType", `dosai:${evidenceType}`);
  addProperty("cdx:dosai:crypto:id", dosaiObject.Id);
  addProperty("cdx:dosai:crypto:strength", dosaiObject.Strength);
  addProperty("cdx:dosai:crypto:storage", dosaiObject.Storage);
  addProperty(
    "cdx:dosai:crypto:reachableFromEntryPoint",
    dosaiObject.ReachableFromEntryPoint,
  );
  if (dosaiObject.EntryPointIds?.length) {
    addProperty(
      "cdx:dosai:crypto:entryPointCount",
      dosaiObject.EntryPointIds.length,
    );
  }
  if (dosaiObject.DataFlowSliceIds?.length) {
    addProperty(
      "cdx:dosai:crypto:dataFlowSliceIds",
      dosaiObject.DataFlowSliceIds.join(","),
    );
  }
  component.properties = properties;
}

// The CycloneDX 1.7 cryptoFunctions enum, in schema order; the operations of
// every usage of a component are unioned in this order.
const CRYPTO_FUNCTIONS_ORDER = [
  "generate",
  "keygen",
  "encrypt",
  "decrypt",
  "digest",
  "tag",
  "keyderive",
  "sign",
  "verify",
  "encapsulate",
  "decapsulate",
];
// The primitive a usage implies when the algorithm identity alone decides
// nothing: an RSA key only ever encrypted with is public-key encryption, one
// only ever signed with is a signature. Key derivation and key generation
// imply no primitive of their own.
const PRIMITIVE_BY_USAGE_OPERATION = new Map([
  ["digest", "hash"],
  ["tag", "mac"],
  ["sign", "signature"],
  ["verify", "signature"],
  ["encrypt", "pke"],
  ["decrypt", "pke"],
  ["encapsulate", "kem"],
  ["decapsulate", "kem"],
]);
const ASYMMETRIC_ENCRYPTION_PATTERN = /rsa|elgamal|sm2|ecies/i;
const CIPHER_MODE_SUFFIX_PATTERN = /(?:^|[-_])(ecb|cbc|cfb|ofb|ctr|gcm|ccm)$/i;

/**
 * The primitive the operations of one usage imply, when they agree on one: the
 * call's own operation and the key usages it asks for.
 *
 * @param {Object} record Usage record
 * @param {string} algorithmName Normalized algorithm name
 * @returns {string|undefined} The implied primitive
 */
function impliedUsagePrimitive(record, algorithmName) {
  const implied = new Set(
    [record.operation, ...(record.usageOperations || [])]
      .map((operation) => PRIMITIVE_BY_USAGE_OPERATION.get(operation))
      // Encryption implies public-key encryption only for an asymmetric
      // family; a symmetric cipher the table lacks stays undecided.
      .filter(
        (primitive) =>
          primitive &&
          (primitive !== "pke" ||
            ASYMMETRIC_ENCRYPTION_PATTERN.test(algorithmName || "")),
      ),
  );
  return implied.size === 1 ? [...implied][0] : undefined;
}

function hmacConstructionName(digestName) {
  const normalizedDigest = normalizeDetectedCryptoAlgorithmName(digestName);
  return normalizedDigest
    ? HMAC_DIGEST_TABLE_NAMES[normalizedDigest]
    : undefined;
}

function hkdfConstructionName(digestName) {
  const bits = webCryptoHashBits(digestName);
  return bits ? HKDF_TABLE_NAMES[bits] : undefined;
}

/**
 * The further algorithms a composite JOSE name carries, read from
 * data/jose-algorithms.json: the digest of an RSASSA-PSS signature or an
 * RSA-OAEP encryption, the AES key wrap of an ECDH-ES composite, the PBKDF2,
 * its HMAC and the key wrap of a PBES2 composite, or the HMAC a CBC-HS
 * composite authenticates with.
 *
 * @param {string} rawName JOSE algorithm name as written
 * @returns {Object[]} `{ name, role, operation }` records of the companions
 */
function joseUsageCompanions(rawName) {
  const upperName = String(rawName || "").toUpperCase();
  const companions = [];
  for (const companion of JOSE_ALGORITHMS.get(upperName)?.companions || []) {
    companions.push({
      name: companion.table,
      role: companion.role || "algorithm",
      operation: companion.operation,
    });
  }
  return companions;
}

/**
 * Expand one detected usage into the records the OID table consumes: the
 * HMAC and HKDF constructions record their construction and their digest,
 * the composite JWE `enc` values are skipped whole, and a composite JOSE name
 * adds the algorithms it is made of.
 *
 * @param {Object} usage Detected algorithm usage
 * @param {Set<string>} unmappedNames Names skipped so far
 * @returns {Object[]} The records to aggregate
 */
function expandSourceCryptoUsage(usage, unmappedNames) {
  const records = [];
  if (usage.scheme === "hmac" || usage.scheme === "hkdf") {
    const constructionName =
      usage.scheme === "hmac"
        ? hmacConstructionName(usage.name)
        : hkdfConstructionName(usage.name);
    if (!constructionName || !cbomCryptoOids[constructionName]) {
      recordUnmappedAlgorithmName(
        unmappedNames,
        `${usage.scheme} with ${usage.name}`,
        usage,
      );
      return records;
    }
    records.push({ ...usage, name: constructionName, scheme: undefined });
    records.push({
      ...usage,
      name: usage.name,
      role: "hash",
      operation: undefined,
      scheme: undefined,
      source: `${usage.source}:hash`,
    });
    return records;
  }
  const upperName = String(usage.name || "").toUpperCase();
  if (usage.role === "algorithm" && upperName === "DIR") {
    // The `dir` algorithm states no algorithm: the content key is applied
    // directly, so there is nothing to record.
    return records;
  }
  if (usage.role === "algorithm" && JOSE_COMPOSITE_LABELS.has(upperName)) {
    // A128CBC-HS256 and its siblings are authenticated composite encodings.
    // The label states both parts and their sizes, so the block cipher it
    // encrypts with and the HMAC it authenticates with are recorded here,
    // each with the parameters the label carries. The mapping
    // lives in data/jose-algorithms.json; a key-type record of the combined
    // content key keeps the plain name, which maps to no OID and is skipped.
    const entry = JOSE_ALGORITHMS.get(upperName);
    if (!entry?.table || !cbomCryptoOids[entry.table]?.oid) {
      recordUnmappedAlgorithmName(unmappedNames, usage.name, usage);
      return records;
    }
    const compositeOperation = usage.operation ?? entry.operation;
    // The label names the composite on every part, so a part the audit reads
    // alone (the CBC cipher) is known to be authenticated by its sibling.
    const compositeRecords = [
      {
        ...usage,
        name: entry.table,
        operation: compositeOperation,
        composite: usage.name,
      },
    ];
    for (const companion of joseUsageCompanions(usage.name)) {
      compositeRecords.push({
        ...usage,
        name: companion.name,
        role: companion.role,
        operation: companion.operation,
        keyLength: undefined,
        namedCurve: undefined,
        composite: usage.name,
        source: `${usage.source}:jose`,
      });
    }
    return compositeRecords;
  }
  // A JOSE label states the curve of an EC scheme and the digest an RSA
  // scheme runs with: the label record takes them when the site named none
  // of its own, so ES256 reads as ECDSA over P-256 wherever it is stated.
  const joseEntry = JOSE_ALGORITHMS.get(upperName);
  let mainUsage = usage;
  if (
    joseEntry?.ellipticCurve &&
    usage.role !== "hash" &&
    usage.namedCurve === undefined
  ) {
    mainUsage = { ...usage, namedCurve: joseEntry.ellipticCurve };
  }
  records.push(mainUsage);
  // The hash a signature scheme was resolved with is its companion: the
  // sha-256 of a null digest that the key turned into sha256WithRSAEncryption
  // is recorded with it, so a migration report finds the digest too.
  if (usage.companionHash) {
    records.push({
      ...usage,
      name: usage.companionHash,
      role: "hash",
      operation: undefined,
      scheme: undefined,
      companionHash: undefined,
      padding: undefined,
      // The key's parameters belong to the scheme, not to its digest.
      keyLength: undefined,
      modulusLength: undefined,
      namedCurve: undefined,
      parameterSetIdentifier: undefined,
      source: `${usage.source}:hash`,
    });
  }
  // JOSE names are read as JOSE where a JOSE library states them, or where
  // the site pairs the label with the algorithm itself: a JOSE algorithm
  // table entry, or a switch case whose body builds the algorithm. The
  // WebCrypto `RSA-OAEP` takes its digest from the key, not the JOSE default.
  const joseStated =
    usage.role === "algorithm" &&
    (usage.joseLabel || JOSE_SOURCE_PATTERN.test(usage.source));
  if (joseStated) {
    // A JWE key-management algorithm encrypts or decrypts a content key, and
    // ECDH-ES derives one, whatever the call that states it is named.
    if (JOSE_JWE_ALG_PATTERN.test(upperName)) {
      records[records.length - 1] = {
        ...mainUsage,
        operation: jweAlgorithmOperation(upperName, mainUsage.operation),
      };
    }
    for (const companion of joseUsageCompanions(usage.name)) {
      records.push({
        ...mainUsage,
        name: companion.name,
        role: companion.role,
        operation: companion.operation,
        source: `${usage.source}:jose`,
      });
    }
  }
  return records;
}

/**
 * The algorithm a use of a key resolves to when the call names no algorithm
 * of its own: the scheme the key type decides (an RSA key with a SHA-256
 * digest signs with sha256WithRSAEncryption), or the key's own algorithm
 * (x25519 derived with, ML-KEM-768 encapsulated with). The key type always
 * decides the scheme over a digest name that states one, so `RSA-SHA256`
 * given beside an EC key is ECDSA with SHA-256. The padding refines an RSA
 * scheme: PSS makes rsassa-pss, it never makes one. A digest the table
 * cannot pair with the key type names no scheme, and the digest stays a
 * hash; the key still links to its own algorithm.
 *
 * @param {Object} use Detected key use
 * @param {Object} site The key site the use resolved to
 * @returns {{name: string, hash?: string}|undefined} The algorithm, with the digest that is only a hash
 */
function keyUseAlgorithmName(use, site) {
  const keyAlgorithm = site?.algorithm;
  const keyTypeName = String(keyAlgorithm?.name || "");
  if (!keyTypeName) {
    // A key of no stated type (createPublicKey, createPrivateKey, a callback
    // half) still says RSA through the four raw RSA calls: the call alone
    // decides, OAEP by default and by the padding it states.
    if (
      NODE_RSA_CALL_NAMES.has(use.callName) &&
      (use.operation === "encrypt" || use.operation === "decrypt")
    ) {
      return !use.padding || use.padding === "oaep"
        ? { name: "id-RSAES-OAEP" }
        : { name: "rsaEncryption" };
    }
    return undefined;
  }
  const lowerType = keyTypeName.toLowerCase();
  const digestName = canonicalDigestName(use.hash);
  switch (use.operation) {
    case "tag":
      if (lowerType === "hmac") {
        const construction = hmacConstructionName(keyAlgorithm.hash || "");
        return construction ? { name: construction } : undefined;
      }
      return undefined;
    case "keyderive":
    case "encapsulate":
    case "decapsulate":
      return lowerType === "rsa" ? undefined : { name: keyTypeName };
    case "encrypt":
    case "decrypt":
      // The four raw RSA calls are RSA encryption: OAEP by default and by
      // RSA_PKCS1_OAEP_PADDING, PKCS #1 v1.5 and raw by their padding, and
      // an unknown padding stays plain RSA encryption.
      if (lowerType === "rsa") {
        return !use.padding || use.padding === "oaep"
          ? { name: "id-RSAES-OAEP" }
          : { name: "rsaEncryption" };
      }
      return { name: keyTypeName };
    case "sign":
    case "verify": {
      // A JOSE name (ES256, PS384, RS256, EdDSA) or a bare scheme name
      // (ed25519, ml-dsa-65) states the whole signature scheme; `rsa` does
      // not and needs the digest.
      if (
        /^(ES(?:256|384|512)|PS(?:256|384|512)|RS(?:256|384|512)|EdDSA|ed25519|Ed25519|ed448|Ed448|ML-DSA|ml-dsa|SLH-DSA|slh-dsa)/.test(
          keyTypeName,
        )
      ) {
        return { name: keyTypeName };
      }
      // Ed25519 and Ed448 sign without a digest; every other key here signs
      // with one, taken from the call, or from the key when the call passes
      // none.
      if (lowerType === "rsa-pss") {
        return {
          name: "rsassa-pss",
          hash:
            digestName ||
            canonicalDigestName(keyAlgorithm.hashAlgorithm) ||
            "sha-256",
        };
      }
      if (lowerType === "rsa") {
        if (use.padding === "pss") {
          return { name: "rsassa-pss", hash: digestName || "sha-256" };
        }
        if (use.padding === "unknown") {
          return { name: "rsaEncryption" };
        }
        const scheme = rsaSignatureSchemeForDigest(digestName || "sha-256");
        return scheme
          ? { name: scheme, hash: digestName || "sha-256" }
          : undefined;
      }
      if (lowerType === "dsa") {
        const scheme = dsaSchemeForDigest(digestName || "sha-256");
        return scheme
          ? { name: scheme, hash: digestName || "sha-256" }
          : undefined;
      }
      if (lowerType === "ec") {
        const scheme = ecdsaSchemeForDigest(digestName || "sha-256");
        return scheme
          ? { name: scheme, hash: digestName || "sha-256" }
          : undefined;
      }
      return undefined;
    }
    default:
      return undefined;
  }
}

// The four raw RSA calls of node:crypto, whose key argument alone says RSA.
const NODE_RSA_CALL_NAMES = new Set([
  "node:crypto.publicEncrypt",
  "node:crypto.privateDecrypt",
  "node:crypto.privateEncrypt",
  "node:crypto.publicDecrypt",
]);

// The padding one RSA usage runs with, in the enum the padding is recorded
// with. OAEP usages are oaep, PSS is the scheme itself and states no
// padding, the PKCS #1 v1.5 signature schemes run pkcs1v15, and an RSA
// encryption or signature the padding of which the source does not decide
// is unknown.
const RSA_PKCS1_SCHEME_PATTERN =
  /(?:WithRSAEncryption$|^sha1-with-rsa-signature$|^id-rsassa-pkcs1-v1_5-with-sha3-)/i;
function rsaUsagePaddingOf(resolutionName, usePadding) {
  if (resolutionName === "rsassa-pss") {
    return undefined;
  }
  if (resolutionName === "id-RSAES-OAEP") {
    return "oaep";
  }
  if (resolutionName === "rsaEncryption") {
    return usePadding || "unknown";
  }
  if (RSA_PKCS1_SCHEME_PATTERN.test(resolutionName)) {
    return usePadding || "pkcs1v15";
  }
  return undefined;
}

function algorithmModeFromName(name, primitive) {
  if (
    primitive !== "block-cipher" &&
    primitive !== "ae" &&
    primitive !== "stream-cipher"
  ) {
    return undefined;
  }
  const match = CIPHER_MODE_SUFFIX_PATTERN.exec(String(name || ""));
  return match ? match[1].toLowerCase() : undefined;
}

/**
 * The bom-ref of the algorithm component a key site or a use of it resolves
 * to, or undefined when no OID maps the name or the component does not exist.
 *
 * @param {string} rawName Algorithm name as the source states it
 * @param {Object} [params] Key parameters that pick the component variant
 * @returns {string|undefined} The bom-ref
 */
function algorithmComponentRef(rawName, params = {}) {
  let name = String(rawName || "").trim();
  if (
    (params.role === "key-type" || params.keyType) &&
    NODE_KEY_TYPE_NAMES.has(name)
  ) {
    name = NODE_KEY_TYPE_NAMES.get(name);
  }
  const normalizedName = normalizeDetectedCryptoAlgorithmName(
    name,
    undefined,
    params.keyLength,
    params.hash,
  );
  if (!normalizedName) {
    return undefined;
  }
  const algorithmMetadata = cbomCryptoOids[normalizedName];
  if (!algorithmMetadata?.oid) {
    return undefined;
  }
  return canonicalAlgorithm({
    oid: algorithmMetadata.oid,
    keyBits: params.modulusLength,
    curve: params.namedCurve,
    parameterSet:
      params.parameterSetIdentifier ??
      (params.modulusLength !== undefined
        ? String(params.modulusLength)
        : undefined),
  })?.bomRef;
}

/**
 * Whether a use's algorithm is the algorithm the key was made for, so the
 * use shares the key's parameter set.
 *
 * @param {string} useName Algorithm the use resolved to
 * @param {string} keyName Algorithm or key type of the key site
 * @returns {boolean} True when both name the same table entry
 */
function sameAlgorithm(useName, keyName) {
  if (!useName || !keyName) {
    return false;
  }
  const normalize = (name) =>
    normalizeDetectedCryptoAlgorithmName(
      NODE_KEY_TYPE_NAMES.get(String(name)) || name,
    );
  const useNormalized = normalize(useName);
  return Boolean(useNormalized) && useNormalized === normalize(keyName);
}

/**
 * Build the key components of the JS key sites: one component per site and
 * material type, linked to the algorithm of the site and the algorithms of
 * the operations the key flows into, and to the other half of a pair. No key
 * value, fingerprint or id is ever written: the source is not a key store.
 *
 * @param {Object} keys The aggregated key sites and uses
 * @param {Object[]} keyUseLinks `{ site, part, ref }` of every key use, with the component it landed on
 * @param {Map<string, Object>} componentsByRef The algorithm components by bom-ref
 * @param {string} src The scanned directory
 * @param {Object} options Collection options
 * @returns {Object[]} Key components, unsorted
 */
function buildKeyComponents(keys, keyUseLinks, componentsByRef, src, options) {
  if (!keys?.sites?.length) {
    return [];
  }
  const linksBySite = new Map();
  for (const link of keyUseLinks) {
    if (link.ref) {
      const siteLinks = linksBySite.get(link.site) || [];
      siteLinks.push(link);
      linksBySite.set(link.site, siteLinks);
    }
  }
  const components = [];
  keys.sites.forEach((site, siteIndex) => {
    const locationValue =
      typeof site.line === "number"
        ? `${site.fileName}:${site.line}:${site.column ?? 0}`
        : site.fileName;
    // The bom-ref of a key component: the site's file, line and column, and,
    // for a JWKS that carries several keys on one line, the key's index, so
    // the keys stay separate components (issue 5015).
    function relatedCryptoRefFor(site, materialType) {
      const keyIndex = site.keyIndex === undefined ? "" : `:${site.keyIndex}`;
      return `crypto/related-crypto-material/${materialType}/js:${site.fileName}:${site.line}:${site.column ?? 0}${keyIndex}`;
    }

    const pairRefFor = (materialType) => ({
      type:
        materialType === "public-key"
          ? "publicKey"
          : materialType === "private-key"
            ? "privateKey"
            : "material",
      ref: relatedCryptoRefFor(site, materialType),
    });
    for (const materialType of site.materialTypes || []) {
      const pairRefs = (site.materialTypes || [])
        .filter((otherType) => otherType !== materialType)
        .map(pairRefFor);
      const bomRef = relatedCryptoRefFor(site, materialType);
      const properties = [];
      for (const origin of site.origins?.length
        ? site.origins
        : [{ kind: "unknown" }]) {
        appendUniqueProperty(properties, "cdx:crypto:keyOrigin", origin.kind);
      }
      for (const origin of site.origins || []) {
        const differsFromSite =
          typeof origin.line === "number" &&
          (origin.line !== site.line || origin.column !== site.column);
        if (origin.kind === "file" && origin.path) {
          appendUniqueProperty(properties, "cdx:crypto:keyPath", origin.path);
          if (differsFromSite) {
            appendUniqueProperty(
              properties,
              "cdx:crypto:keyOriginLocation",
              `${site.fileName}:${origin.line}:${origin.column ?? 0}`,
            );
          }
        } else if (origin.kind === "environment" && origin.envVar) {
          appendUniqueProperty(
            properties,
            "cdx:crypto:keyEnvironmentVariable",
            origin.envVar,
          );
          if (differsFromSite) {
            appendUniqueProperty(
              properties,
              "cdx:crypto:keyOriginLocation",
              `${site.fileName}:${origin.line}:${origin.column ?? 0}`,
            );
          }
        } else if (
          ["literal", "parameter", "derived", "unwrapped"].includes(
            origin.kind,
          ) &&
          differsFromSite
        ) {
          appendUniqueProperty(
            properties,
            "cdx:crypto:keyOriginLocation",
            `${site.fileName}:${origin.line}:${origin.column ?? 0}`,
          );
        }
      }
      appendUniqueProperty(
        properties,
        "cdx:crypto:keyScope",
        site.scope || "unknown",
      );
      appendUniqueProperty(
        properties,
        "cdx:crypto:sourceType",
        sourceTypeValueOf(site.source),
      );
      appendUniqueProperty(
        properties,
        "cdx:crypto:sourceLocation",
        locationValue,
      );
      appendUniqueProperty(
        properties,
        "internal:SrcFile",
        join(src, site.fileName),
      );
      // A key only the tests generate or hold is test scope.
      if (isTestScopePath(site.fileName)) {
        appendUniqueProperty(properties, "cdx:crypto:testOnly", "true");
      }
      // The generation or import algorithm first, then the algorithms of the
      // operations this half flows into, then the other half of a pair.
      const relatedAssets = [];
      if (site.algorithm?.name) {
        // An HMAC key made by createHmac names its digest; the key belongs
        // to the HMAC construction.
        const generationName =
          site.algorithm.scheme === "hmac"
            ? hmacConstructionName(site.algorithm.name)
            : site.algorithm.name;
        const generationRef = algorithmComponentRef(generationName, {
          ...site.algorithm,
          keyType: true,
        });
        if (generationRef && componentsByRef.has(generationRef)) {
          relatedAssets.push({ type: "algorithm", ref: generationRef });
        }
      }
      for (const link of linksBySite.get(siteIndex) || []) {
        if (link.part === "private" && materialType !== "private-key") {
          continue;
        }
        if (link.part === "public" && materialType !== "public-key") {
          continue;
        }
        if (
          componentsByRef.has(link.ref) &&
          !relatedAssets.some((asset) => asset.ref === link.ref)
        ) {
          relatedAssets.push({ type: "algorithm", ref: link.ref });
        }
      }
      for (const pairRef of pairRefs) {
        if (
          pairRef.ref !== bomRef &&
          !relatedAssets.some((asset) => asset.ref === pairRef.ref)
        ) {
          relatedAssets.push({ type: pairRef.type, ref: pairRef.ref });
        }
      }
      const relatedCryptoMaterialProperties = {
        type: materialType,
        ...(typeof site.size === "number" ? { size: site.size } : {}),
        ...(site.format ? { format: site.format } : {}),
        ...(relatedAssets.length
          ? { relatedCryptographicAssets: relatedAssets }
          : {}),
      };
      const component = {
        type: "cryptographic-asset",
        name: `${materialType}@${locationValue}`,
        "bom-ref": bomRef,
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties,
        },
        properties,
      };
      if (options?.evidence) {
        component.evidence = {
          occurrences: [
            {
              location: site.fileName,
              ...(typeof site.line === "number" ? { line: site.line } : {}),
              symbol: site.source,
            },
          ],
        };
      }
      components.push(component);
    }
  });
  return components;
}

// One protocol component per ecdhCurve setting site, the same shape the
// config-file reader emits (issue 4927): the groups keep the tlsGroupConfig
// naming, and a setting the environment decides is marked.

function buildTlsGroupComponents(settings, src) {
  if (!settings?.length) {
    return [];
  }
  // One protocol component per setting site: a server and a client in one
  // file are separate configurations, and the order of a list is the
  // preference order, so each list keeps its order and is never merged with
  // another call's list. The bom-ref carries file, line and column.
  const components = [];
  const seenRefs = new Set();
  for (const setting of settings) {
    const file = setting.fileName || "<inline>";
    const line = setting.line ?? 0;
    const column = setting.column ?? 0;
    const bomRef = `crypto/protocol/tls-config/js:${encodeURIComponent(file)}:${line}:${column}`;
    if (seenRefs.has(bomRef)) {
      continue;
    }
    seenRefs.add(bomRef);
    const groups = setting.groups;
    const hybridPq = groups.some((group) => PQ_GROUPS.has(group));
    const properties = [
      {
        name: "cdx:crypto:tls:configuredGroups",
        value: groups.join(","),
      },
      {
        name: "cdx:crypto:tls:configuredHybridPq",
        value: String(hybridPq),
      },
      { name: "cdx:crypto:tls:configSource", value: "js-ast" },
      { name: "cdx:crypto:tls:settingSource", value: setting.source },
      {
        name: "cdx:crypto:sourceLocation",
        value: `${file}:${line}${column ? `:${column}` : ""}`,
      },
    ];
    if (setting.runtimeConfigurable) {
      properties.push({
        name: "cdx:crypto:runtimeConfigurable",
        value: "true",
      });
    }
    properties.push({ name: "internal:SrcFile", value: join(src, file) });
    // A TLS setting only a test file configures is test scope.
    if (setting.fileName && isTestScopePath(setting.fileName)) {
      properties.push({ name: "cdx:crypto:testOnly", value: "true" });
    }
    components.push({
      name: `${file.split(/[\\/]/).pop() || file}:${line}`,
      type: "cryptographic-asset",
      "bom-ref": bomRef,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls" },
      },
      properties,
      evidence: {
        occurrences: [
          {
            location: file,
            ...(line ? { line } : {}),
            symbol: setting.source,
          },
        ],
      },
    });
  }
  return components.sort((left, right) =>
    compareCodeUnits(left["bom-ref"], right["bom-ref"]),
  );
}

/**
 * Build cryptographic-asset components by running source-level JS crypto
 * detection over the given directory. The primitive of every algorithm comes
 * from what the algorithm identity alone decides, whatever order the files
 * that use it sort in; only when the identity decides nothing does the
 * agreement of all its usages decide, and an algorithm nobody's usages pin
 * down carries no primitive rather than `unknown`.
 *
 * @param {string} src Path to the source directory to scan.
 * @param {object} [options] Collection options forwarded to the detector and evidence normalizer.
 * @param {boolean} [options.deep] When true, perform a deep scan including nested directories.
 * @returns {Promise<Object[]>} Sorted array of cryptographic-asset component objects.
 */
// The package directory a file relative to the scan root belongs to when
// it sits inside an installed library: the path up to and including the
// innermost node_modules segment plus the package name, so
// "node_modules/@scope/pkg/dist/x.js" reads "node_modules/@scope/pkg".
// Undefined for the project's own files.
function nodeModulesPackageDir(fileName) {
  const segments = String(fileName || "").split("/");
  const marker = segments.lastIndexOf("node_modules");
  if (marker === -1 || marker >= segments.length - 1) {
    return undefined;
  }
  const first = segments[marker + 1];
  const packageName =
    first.startsWith("@") && segments.length > marker + 2
      ? `${first}/${segments[marker + 2]}`
      : first;
  return `${segments.slice(0, marker + 1).join("/")}/${packageName}`;
}

// The npm purl of an installed library, from the package.json in the
// package directory. A library without a readable package.json attributes
// nothing: a guessed purl is worse than none.
function nodeModulesPackagePurl(src, packageDir, purlCache) {
  const cached = purlCache.get(packageDir);
  if (cached !== undefined) {
    return cached;
  }
  let purl;
  try {
    const manifest = JSON.parse(
      readFileSync(join(src, packageDir, "package.json"), "utf-8"),
    );
    if (typeof manifest.name === "string" && manifest.name) {
      const built = tryBuildPurl({
        type: "npm",
        namespace: manifest.name.includes("/")
          ? manifest.name.split("/")[0]
          : undefined,
        name: manifest.name.includes("/")
          ? manifest.name.split("/")[1]
          : manifest.name,
        version:
          typeof manifest.version === "string" ? manifest.version : undefined,
      });
      // The provides ref names the component, so it is the purl the way
      // cdxgen builds npm bom-refs: decoded, so a scoped package reads
      // pkg:npm/@scope/pkg@1.0.0 and not the encoded form, which no
      // component carries and the merge would drop (issue 4963).
      purl = built ? decodeURIComponent(built.toString()) : undefined;
    }
  } catch {
    purl = undefined;
  }
  purlCache.set(packageDir, purl ?? null);
  return purl ?? undefined;
}

/**
 * The npm purl of the installed library that owns a scanned file, when the
 * file sits inside a node_modules tree of the scan root and a package.json
 * names that library. Undefined for the project's own files and for a
 * library without a readable package.json: a guessed purl is worse than
 * none, and only a confident mapping may attribute crypto to a dependency
 *.
 *
 * @param {string} src Scan root the relative path is taken from
 * @param {string} relativeFile Scan-relative file path with forward slashes
 * @param {Map<string, string|undefined>} [purlCache] Cache shared by the callers of one scan
 * @returns {string|undefined} Decoded npm purl of the owning package
 */
export function nodeModulesPurlForFile(
  src,
  relativeFile,
  purlCache = new Map(),
) {
  const packageDir = nodeModulesPackageDir(relativeFile);
  if (!packageDir) {
    return undefined;
  }
  return nodeModulesPackagePurl(src, packageDir, purlCache);
}

// The directories a JavaScript build writes its output to. A directory name
// alone proves nothing (a hand-written tree may keep its sources in lib/), so
// a build-output occurrence is dropped only when the same identity shows up
// at the same relative position under the sibling src/ directory.
const BUILD_OUTPUT_DIRS = new Set(["dist", "build", "lib"]);

// Where a path sits relative to the src/ or build-output directory it hangs
// from: the directories before it, and the path after it. Undefined when the
// path carries no such segment, or the segment is the last one (a file named
// dist or src is not a directory).
function scopeSegmentKey(relativePath, segmentName) {
  const segments = String(relativePath || "").split("/");
  const index = segments.indexOf(segmentName);
  if (index === -1 || index === segments.length - 1) {
    return undefined;
  }
  return {
    prefix: segments.slice(0, index).join("/"),
    rest: segments.slice(index + 1).join("/"),
  };
}

// The source extensions a compiled extension can come from: TypeScript
// compiles to JavaScript, and JavaScript may be shipped as written.
const SOURCE_EXTENSIONS_BY_OUTPUT_EXTENSION = new Map([
  [".js", [".ts", ".tsx", ".js", ".jsx"]],
  [".jsx", [".tsx", ".jsx"]],
  [".mjs", [".mts", ".mjs"]],
  [".cjs", [".cts", ".cjs"]],
]);

// The paths a build-output file may be a compiled copy of: the same tree
// with the build-output directory replaced by src/ and the extension a
// compiler maps to the output's.
function sourceCounterpartsOf(relativePath) {
  const segments = String(relativePath || "").split("/");
  const buildIndex = segments.findIndex((segment) =>
    BUILD_OUTPUT_DIRS.has(segment),
  );
  if (buildIndex === -1 || buildIndex === segments.length - 1) {
    return [];
  }
  const fileName = segments[segments.length - 1];
  const dotIndex = fileName.lastIndexOf(".");
  const extensions = SOURCE_EXTENSIONS_BY_OUTPUT_EXTENSION.get(
    dotIndex === -1 ? "" : fileName.slice(dotIndex),
  );
  if (!extensions) {
    return [];
  }
  const base = [
    ...segments.slice(0, buildIndex),
    "src",
    ...segments.slice(buildIndex + 1, -1),
    fileName.slice(0, dotIndex),
  ].join("/");
  return extensions.map((extension) => `${base}${extension}`);
}

/**
 * Drop the build-output duplicates from the aggregated usages of every
 * algorithm identity, so a tree that keeps both src/ and its compiled output
 * counts each call site once. The comparison is path-based and conservative:
 * a usage under dist/, build/ or lib/ is dropped only when the same identity
 * has a usage at the same relative position under the sibling src/ directory,
 * so a tree that ships only its build output keeps every occurrence it has.
 * Usages are changed in place.
 *
 * @param {Map<string, Object[]>} usagesByRef Aggregated usages per algorithm bom-ref
 * @returns {void}
 */
function dropBuildOutputDuplicates(usagesByRef) {
  // The source files each identity is used in, decided before anything is
  // dropped so the result cannot depend on the order of the scan.
  const sourceFilesByRef = new Map();
  for (const [bomRef, usages] of usagesByRef) {
    for (const { record } of usages) {
      if (scopeSegmentKey(record.fileName, "src")) {
        const files = sourceFilesByRef.get(bomRef) || new Set();
        files.add(record.fileName);
        sourceFilesByRef.set(bomRef, files);
      }
    }
  }
  for (const [bomRef, usages] of usagesByRef) {
    const sourceFiles = sourceFilesByRef.get(bomRef);
    if (!sourceFiles?.size) {
      continue;
    }
    const kept = usages.filter(({ record }) => {
      return !sourceCounterpartsOf(record.fileName).some((counterpart) =>
        sourceFiles.has(counterpart),
      );
    });
    if (kept.length !== usages.length) {
      usagesByRef.set(bomRef, kept);
    }
  }
}

/**
 * Build cryptographic-asset components from the JavaScript and TypeScript
 * source scan, through the shared algorithm-identity and usage-merging
 * helpers.
 *
 * The scan reads the project's own files. Library internals are scanned
 * only when the caller turns `includeCryptoNodeModules` on, and the crypto
 * uses found there are attributed to the package that owns them: the
 * returned `dependencies` give every affected npm purl a `provides` row
 * naming the crypto components (issue 4963). The option is crypto-specific
 * on purpose: the generic `includeNodeModulesDir` option controls
 * dependency discovery for every ecosystem, and a crypto scan must never
 * change that.
 *
 * @param {string} src Path to the source directory used for evidence attribution.
 * @param {object} [options] Collection options forwarded to the analyzer and evidence normalizer.
 * @returns {Promise<{components: Object[], dependencies: Object[], skippedAlgorithms: string[]}>} Sorted crypto components, the library attribution rows, and the distinct detected algorithm names no OID maps.
 */
export async function collectSourceCryptoComponents(src, options = {}) {
  const inventory = await detectJsCryptoInventory(src, {
    deep: Boolean(options.deep),
    exclude: options.exclude,
    noIgnore: options.noIgnore,
    includeNodeModules: options.includeCryptoNodeModules === true,
  });
  const componentsByRef = new Map();
  const unmappedNames = new Set();
  // Uses of tracked keys name algorithms of their own (the JOSE scheme of a
  // jwt.sign call) or resolve to the key's algorithm; they aggregate like any
  // other usage.
  const sourceUsages = [...(inventory.algorithms || [])];
  const usagesAtCall = new Map();
  const callKey = (usage) =>
    `${usage.fileName}:${usage.lineNumber}:${usage.columnNumber}:${usage.source}`;
  for (const usage of sourceUsages) {
    const atCall = usagesAtCall.get(callKey(usage)) || [];
    atCall.push(usage);
    usagesAtCall.set(callKey(usage), atCall);
  }
  // The key links: each key use lands on one algorithm component, decided
  // here once so the key component links exactly the component the usage
  // was aggregated into.
  const keyUseLinks = [];
  for (const use of inventory.keys?.uses || []) {
    for (const ref of use.refs || []) {
      if (typeof ref.site !== "number") {
        continue;
      }
      const site = inventory.keys.sites[ref.site];
      const resolution = use.algorithmName
        ? { name: use.algorithmName }
        : keyUseAlgorithmName(use, site);
      if (!resolution) {
        continue;
      }
      // A use of the key's own algorithm (an RSA-OAEP key encrypting, an
      // ECDH key deriving) shares the key's parameter set.
      const keyParameters = sameAlgorithm(
        resolution.name,
        site?.algorithm?.name,
      )
        ? {
            modulusLength: site.algorithm.modulusLength,
            namedCurve: site.algorithm.namedCurve,
            parameterSetIdentifier: site.algorithm.parameterSetIdentifier,
          }
        : {};
      keyUseLinks.push({ site: ref.site, part: ref.part });
      // The call's own record of the same algorithm (the { name: 'RSA-OAEP' }
      // of subtle.encrypt) takes the key's parameters too, so the call lands
      // on one component.
      if (Object.values(keyParameters).some((value) => value !== undefined)) {
        for (const callUsage of usagesAtCall.get(
          `${use.fileName}:${use.line}:${use.column}:${use.callName}`,
        ) || []) {
          if (sameAlgorithm(callUsage.name, resolution.name)) {
            for (const [field, value] of Object.entries(keyParameters)) {
              if (value !== undefined && callUsage[field] === undefined) {
                callUsage[field] = value;
              }
            }
          }
        }
      }
      sourceUsages.push({
        name: resolution.name,
        role: "algorithm",
        operation: use.operation,
        source: use.callName,
        lineNumber: use.line,
        columnNumber: use.column,
        fileName: use.fileName,
        keyUseLink: keyUseLinks.length - 1,
        ...keyParameters,
        ...(use.scheme ? { scheme: use.scheme } : {}),
        ...(resolution.hash ? { companionHash: resolution.hash } : {}),
        padding: rsaUsagePaddingOf(resolution.name, use.padding),
      });
    }
  }
  const usagesByRef = new Map();
  for (const usage of sourceUsages) {
    const expanded = expandSourceCryptoUsage(usage, unmappedNames);
    for (const record of expanded) {
      let normalizedName;
      if (record.role === "key-type") {
        const mappedName =
          NODE_KEY_TYPE_NAMES.get(String(record.name)) || record.name;
        normalizedName = normalizeDetectedCryptoAlgorithmName(
          mappedName,
          undefined,
          record.keyLength,
          record.hash,
        );
      } else {
        normalizedName = normalizeDetectedCryptoAlgorithmName(
          record.name,
          record.producerPrimitive,
          record.keyLength,
          record.hash,
        );
      }
      if (!normalizedName) {
        continue;
      }
      const algorithmMetadata =
        cbomCryptoOids[normalizedName] || cbomCryptoOids[record.name];
      if (!algorithmMetadata?.oid) {
        recordUnmappedAlgorithmName(unmappedNames, normalizedName, record);
        continue;
      }
      // The primitive the identity decides, else the usage's own operation;
      // recorded per usage so a consumer reading the properties sees the
      // primitive of that usage alone.
      const intrinsicPrimitive = resolveAlgorithmPrimitive(
        normalizedName,
        algorithmMetadata.oid,
      );
      // A bare digest given to sign, verify or a MAC names only the hash: the
      // key decides the scheme, so the digest takes no operation of the call.
      // A digest authenticated through a MAC is the tag operation of the MAC.
      let effectiveRecord = record;
      if (record.role === "algorithm" || record.role === "key-type") {
        if (
          (intrinsicPrimitive === "hash" || intrinsicPrimitive === "xof") &&
          ["sign", "verify", "tag"].includes(record.operation)
        ) {
          effectiveRecord = {
            ...record,
            role: "hash",
            operation: undefined,
          };
        } else if (intrinsicPrimitive === "mac") {
          // A MAC key asked for `sign` or `verify` computes or checks a tag.
          const asTag = (operation) =>
            operation === "sign" || operation === "verify" ? "tag" : operation;
          effectiveRecord = {
            ...record,
            operation: asTag(record.operation),
            ...(record.usageOperations
              ? {
                  usageOperations: [
                    ...new Set(record.usageOperations.map(asTag)),
                  ],
                }
              : {}),
          };
        }
      }
      const perUsagePrimitive =
        intrinsicPrimitive ??
        (effectiveRecord.role === "algorithm" ||
        effectiveRecord.role === "key-type"
          ? impliedUsagePrimitive(effectiveRecord, normalizedName)
          : undefined);
      // One identity per (OID, parameter set), whatever spelling the call
      // used: the registry name and the ref come from the identity, and for
      // a post-quantum algorithm so do the parameter set and the level.
      const identity = canonicalAlgorithm({
        oid: algorithmMetadata.oid,
        keyBits: record.modulusLength,
        curve: record.namedCurve,
        // RSA and DSA carry their modulus in keyBits; every other generic
        // OID (RSA-OAEP, Diffie-Hellman) takes the modulus length as its
        // parameter set, exactly what the ref suffix did before.
        parameterSet:
          record.parameterSetIdentifier ??
          (record.modulusLength !== undefined
            ? String(record.modulusLength)
            : undefined),
      });
      if (!identity) {
        recordUnmappedAlgorithmName(unmappedNames, normalizedName, record);
        continue;
      }
      const bomRef = identity.bomRef;
      // The first expanded record is the usage's own algorithm; the rest
      // are companions (a digest, a key wrap) the key is not used with.
      if (usage.keyUseLink !== undefined && record === expanded[0]) {
        keyUseLinks[usage.keyUseLink].ref = bomRef;
      }
      // A spelling the runtime refuses (Node's PQ type strings are
      // lower-case; the upper-case form is WebCrypto's) is recorded so a
      // reader knows the call would not run as written.
      const runtimeRejected = isRuntimeRejectedSpelling(
        record.name,
        record.source,
      );
      const usages = usagesByRef.get(bomRef) || [];
      usages.push({
        record: {
          ...effectiveRecord,
          primitive: perUsagePrimitive,
          producerPrimitive: record.producerPrimitive,
          ...(runtimeRejected ? { nameSource: "runtime-rejected" } : {}),
        },
        normalizedName,
        algorithmMetadata,
        identity,
        intrinsicPrimitive,
      });
      usagesByRef.set(bomRef, usages);
    }
  }
  // A tree that ships both src/ and its compiled output would count every
  // call site twice; the compiled copy of a call the source still carries is
  // dropped here, before the usages merge into components.
  dropBuildOutputDuplicates(usagesByRef);
  for (const [bomRef, usages] of usagesByRef) {
    const first = usages[0];
    const normalizedName = first.normalizedName;
    const algorithmMetadata = first.algorithmMetadata;
    const identity = first.identity;
    const component = componentsByRef.get(bomRef) || {
      type: "cryptographic-asset",
      name: identity.name,
      "bom-ref": bomRef,
      description:
        algorithmMetadata.description ||
        "algorithm detected in source analysis",
      cryptoProperties: {
        assetType: "algorithm",
        oid: algorithmMetadata.oid,
        algorithmProperties: {
          ...(identity.algorithmFamily
            ? { algorithmFamily: identity.algorithmFamily }
            : {}),
          ...(identity.parameterSetIdentifier
            ? { parameterSetIdentifier: identity.parameterSetIdentifier }
            : {}),
          ...(identity.nistQuantumSecurityLevel !== undefined
            ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
            : {}),
          ...(identity.ellipticCurve
            ? { ellipticCurve: identity.ellipticCurve }
            : {}),
        },
      },
      properties: [],
    };
    const operations = new Set();
    // The properties and the evidence list the usages in call order, so the
    // order is normalized: by the position in the file, then by the call,
    // which cannot depend on the order the files sort in.
    const orderedUsages = [...usages].sort(
      (left, right) =>
        compareCodeUnits(
          left.record.fileName || "",
          right.record.fileName || "",
        ) ||
        (left.record.lineNumber ?? 0) - (right.record.lineNumber ?? 0) ||
        (left.record.columnNumber ?? 0) - (right.record.columnNumber ?? 0) ||
        compareCodeUnits(left.record.source || "", right.record.source || "") ||
        compareCodeUnits(left.record.name || "", right.record.name || ""),
    );
    for (const { record } of orderedUsages) {
      mergeAlgorithmComponentUsage(component, record, src, options);
      if (record.role === "algorithm" || record.role === "key-type") {
        if (record.operation) {
          operations.add(record.operation);
        }
      }
      for (const usageOperation of record.usageOperations || []) {
        operations.add(usageOperation);
      }
    }
    // Test scope: a component whose every located use sits in a test
    // directory is what the tests exercise, not what the shipped code runs.
    // One use outside the test tree, or a use with no recorded
    // location, keeps the mark off.
    if (
      usages.every(
        ({ record }) =>
          typeof record.fileName === "string" &&
          record.fileName &&
          isTestScopePath(record.fileName),
      )
    ) {
      appendUniqueProperty(component.properties, "cdx:crypto:testOnly", "true");
    }
    // A component that exists only as a part of a composite label
    // (A128CBC-HS256: AES-CBC encrypts, HMAC authenticates, RFC 7518
    // section 5.2) names the labels. One use outside a composite keeps the
    // mark off, since that use has no authenticating sibling.
    if (usages.every(({ record }) => typeof record.composite === "string")) {
      for (const label of [
        ...new Set(usages.map(({ record }) => record.composite)),
      ].sort(compareCodeUnits)) {
        appendUniqueProperty(
          component.properties,
          "cdx:crypto:composite",
          label,
        );
      }
    }
    // The primitive, decided after every usage of the component has been
    // collected so the result cannot depend on the order the files sort in.
    const primitive =
      first.intrinsicPrimitive ??
      impliedUsagePrimitive(
        {
          usageOperations: usages
            .filter(
              ({ record }) =>
                record.role === "algorithm" || record.role === "key-type",
            )
            .flatMap(({ record }) => [
              record.operation,
              ...(record.usageOperations || []),
            ]),
        },
        normalizedName,
      );
    component.cryptoProperties.algorithmProperties ||= {};
    const algorithmProperties = component.cryptoProperties.algorithmProperties;
    if (primitive) {
      algorithmProperties.primitive = primitive;
    }
    const mode = algorithmModeFromName(normalizedName, primitive);
    if (mode) {
      algorithmProperties.mode = mode;
    }
    const usagePaddings = new Set(
      usages.map(({ record }) => record.padding).filter(Boolean),
    );
    if (usagePaddings.size === 1) {
      algorithmProperties.padding = [...usagePaddings][0];
    }
    const cryptoFunctions = CRYPTO_FUNCTIONS_ORDER.filter((fn) =>
      operations.has(fn),
    );
    if (cryptoFunctions.length) {
      algorithmProperties.cryptoFunctions = cryptoFunctions;
    }
    const parameterSet = usageParameterSet(first.record);
    if (parameterSet?.parameterSetIdentifier) {
      algorithmProperties.parameterSetIdentifier ||=
        parameterSet.parameterSetIdentifier;
    }
    applyAlgorithmProperties(component, {
      name: identity.name,
      primitive: first.record.producerPrimitive,
      curve: first.record.namedCurve,
    });
    // One id-ecPublicKey identity serves ECDSA and ECDH keys: key agreement
    // as the only use seen makes it ECDH, anything else keeps ECDSA.
    applyEcPublicKeyFamily(component);
    if (identity.divergence) {
      appendUniqueProperty(
        component.properties,
        "cdx:crypto:divergence",
        identity.divergence,
      );
    }
    componentsByRef.set(bomRef, component);
  }
  reportUnmappedAlgorithmNames(unmappedNames);
  const keyComponents = buildKeyComponents(
    inventory.keys,
    keyUseLinks,
    componentsByRef,
    src,
    options,
  );
  const tlsComponents = buildTlsGroupComponents(inventory.tlsGroups, src);
  const components = [
    ...componentsByRef.values(),
    ...keyComponents,
    ...tlsComponents,
  ];
  components.forEach((component) => {
    normalizeCryptoComponentEvidence(component, options);
  });
  // Library attribution: a crypto use inside node_modules provides the
  // component of the package that owns the file, so the inventory reads
  // "jose provides ECDSA-SHA256", not "the application uses Ed448" (issue
  // 4963). The key components carry the site file in their ref, so the
  // same pass covers them by that name.
  const providesByPurl = new Map();
  const purlCache = new Map();
  const attribute = (fileName, bomRef) => {
    const packageDir = nodeModulesPackageDir(fileName);
    if (!packageDir) {
      return;
    }
    const purl = nodeModulesPackagePurl(src, packageDir, purlCache);
    if (!purl) {
      return;
    }
    const refs = providesByPurl.get(purl) || new Set();
    refs.add(bomRef);
    providesByPurl.set(purl, refs);
  };
  for (const [bomRef, usages] of usagesByRef) {
    for (const { record } of usages) {
      attribute(record.fileName, bomRef);
    }
  }
  // The key components name their site file in the ref
  // (crypto/related-crypto-material/<type>/js:<file>:<line>:<col>), so a
  // key found in an installed library attributes the same way.
  for (const component of components) {
    const ref = component["bom-ref"];
    if (
      typeof ref !== "string" ||
      !ref.startsWith("crypto/related-crypto-material/")
    ) {
      continue;
    }
    const marker = ref.indexOf("/js:");
    if (marker === -1) {
      continue;
    }
    const rest = ref.slice(marker + 4);
    const fileName = rest.split(":").slice(0, -2).join(":");
    attribute(fileName, ref);
  }
  const dependencies = [...providesByPurl]
    .map(([purl, refs]) => ({
      ref: purl,
      provides: [...refs].sort((left, right) => compareCodeUnits(left, right)),
    }))
    .sort((left, right) => compareCodeUnits(left.ref, right.ref));
  return {
    components: components.sort((left, right) =>
      compareCodeUnits(
        `${left.name}:${left["bom-ref"]}`,
        `${right.name}:${right["bom-ref"]}`,
      ),
    ),
    dependencies,
    // The distinct algorithm names a detection carried that no OID maps, so
    // the BOM can show the gap the debug log tells.
    skippedAlgorithms: unmatchedSkippedNames(unmappedNames, components),
  };
}

// The key size a DOSAI-CRYPTO-WEAK-KEY-SIZE finding states lives in its
// summary text ("RSA key size 1024 bits is below 2048"); dosai 5.0.0
// carries no structured field for it, so the one number the message
// states is read here and nowhere else.
const DOSAI_KEY_SIZE_SUMMARY = /^(.+?) key size (\d+) bits is below (\d+)/;

// One value per finding: the rule id, the severity and the CWE when dosai
// states one, joined so the three cannot be re-paired wrongly after the
// deduplication of the separate lists (issue 4956).
function dosaiFindingDetail(finding) {
  return [
    finding.RuleId ?? "unknown",
    finding.Severity ?? "unknown",
    finding.Cwe ?? "",
  ].join("|");
}

// Where a mapped dosai asset or operation sits, so a finding with no
// AssetIds and no OperationIds can still find its entry: dosai's Roslyn
// path reports its ECB-mode, weak-key-size and PBKDF2 findings with empty
// id lists (issue 4956), and dropping them would hide the misuse the
// tool exists to name.
function dosaiFindingSiteIndex(cryptoObjects, componentRefByDosaiId) {
  const sites = [];
  for (const cryptoObject of cryptoObjects) {
    const ref = cryptoObject.Id
      ? componentRefByDosaiId.get(cryptoObject.Id)
      : undefined;
    const location = cryptoObject.Location;
    if (!ref || !location?.Path || !Number.isInteger(location.LineNumber)) {
      continue;
    }
    sites.push({
      ref,
      path: String(location.Path).split("\\").join("/"),
      line: location.LineNumber,
      methodId: cryptoObject.MethodId || undefined,
    });
  }
  sites.sort((left, right) => left.line - right.line);
  return sites;
}

// The bom-refs of the sites closest to the line: every site at the minimal
// distance, and among equal distances the earlier line first.
function dosaiNearestSites(sites, line) {
  if (!sites.length || !Number.isInteger(line)) {
    return [];
  }
  let nearest = Number.POSITIVE_INFINITY;
  for (const site of sites) {
    const distance = Math.abs(site.line - line);
    if (distance < nearest) {
      nearest = distance;
    }
  }
  return sites
    .filter((site) => Math.abs(site.line - line) === nearest)
    .map((site) => site.ref);
}

/**
 * Attach each dosai crypto finding to the entries it names: the rule code,
 * the CWE and the severity travel with it, and a weak-key-size finding
 * carries the key size its summary states (issue 4956).
 *
 * A finding whose AssetIds, OperationIds and MaterialIds name nothing is
 * not dropped: dosai 5.0.0 reports its ECB-mode, weak-key-size and
 * PBKDF2 findings that way. It joins by location and line to the asset or
 * operation on that line, then to the nearest one in the same method. The
 * join ends there: a methodless finding must not land on the entry some
 * other method of the file happens to hold. What still matches nothing
 * comes back to the caller, which states it on the project component.
 *
 * @param {Object[]} findings dosai CryptoFinding rows
 * @param {Map<string, Object>} componentsByRef BOM-ref to component map
 * @param {Map<string, string>} componentRefByDosaiId dosai Id to bom-ref map
 * @param {Object[]} cryptoObjects The mapped assets and operations, with their locations and method ids
 * @returns {Object[]} Findings that matched no entry
 */
function attachDosaiFindings(
  findings,
  componentsByRef,
  componentRefByDosaiId,
  cryptoObjects,
) {
  const orphans = [];
  const sites = dosaiFindingSiteIndex(cryptoObjects, componentRefByDosaiId);
  for (const finding of findings || []) {
    if (!finding?.RuleId) {
      continue;
    }
    const refs = new Set();
    for (const id of [
      ...(finding.AssetIds || []),
      ...(finding.OperationIds || []),
      ...(finding.MaterialIds || []),
    ]) {
      const ref = componentRefByDosaiId.get(id);
      if (ref) {
        refs.add(ref);
      }
    }
    if (!refs.size) {
      const path = String(finding.Location?.Path || "")
        .split("\\")
        .join("/");
      const line = finding.Location?.LineNumber;
      // The asset or operation on the finding's own line first.
      for (const ref of dosaiNearestSites(
        sites.filter((site) => site.path === path && site.line === line),
        line,
      )) {
        refs.add(ref);
      }
      // Then the nearest one in the same method. The join ends here: a
      // finding whose method names no entry is stated on the project
      // component, not on the nearest site another method of the file
      // holds (issue 4956).
      if (!refs.size && finding.MethodId) {
        for (const ref of dosaiNearestSites(
          sites.filter(
            (site) => site.methodId === finding.MethodId && site.path === path,
          ),
          line,
        )) {
          refs.add(ref);
        }
      }
      if (!refs.size) {
        orphans.push(finding);
        continue;
      }
    }
    const keySize = DOSAI_KEY_SIZE_SUMMARY.exec(finding.Summary || "");
    for (const ref of refs) {
      const component = componentsByRef.get(ref);
      if (!component) {
        continue;
      }
      appendUniqueProperty(
        component.properties,
        "cdx:dosai:crypto:finding",
        finding.RuleId,
      );
      appendUniqueProperty(
        component.properties,
        "cdx:dosai:crypto:findingSeverity",
        finding.Severity,
      );
      appendUniqueProperty(
        component.properties,
        "cdx:dosai:crypto:findingCwe",
        finding.Cwe,
      );
      // The code, the severity and the CWE travel as one property: three
      // deduplicated lists cannot be re-paired after the fact (issue
      // 4956).
      appendUniqueProperty(
        component.properties,
        "cdx:dosai:crypto:findingDetail",
        dosaiFindingDetail(finding),
      );
      if (keySize) {
        appendUniqueProperty(
          component.properties,
          "cdx:dosai:crypto:keySizeBits",
          keySize[2],
        );
      }
    }
  }
  return orphans;
}

/**
 * Build cryptographic-asset components from dosai crypto analysis output,
 * mapping detected algorithms, operations, and key materials into CycloneDX
 * components.
 *
 * @param {string} src Path to the source directory used for evidence attribution.
 * @param {object} [options] Collection options forwarded to the analyzer and evidence normalizer.
 * @returns {Promise<{components: Object[], metadataProperties: Object[]}>} Sorted crypto components, and the findings that matched no entry as properties for the project component.
 */
export async function collectDosaiCryptoComponents(src, options = {}) {
  const dosaiCrypto = analyzeDosaiCrypto(src, options);
  if (!dosaiCrypto) {
    return [];
  }
  const componentsByRef = new Map();
  // The bom-ref each dosai Id produced, so a finding's AssetIds and
  // OperationIds reach the entries they name (issue 4956).
  const componentRefByDosaiId = new Map();
  const unmappedNames = new Set();
  const cryptoObjects = [
    ...(dosaiCrypto.Assets || []).filter(
      (asset) => asset.AssetType === "algorithm",
    ),
    ...(dosaiCrypto.Operations || []).map((operation) => ({
      ...operation,
      Name: operation.Algorithm,
    })),
  ];
  for (const cryptoObject of cryptoObjects) {
    for (const candidateName of normalizeDosaiCryptoNames(cryptoObject)) {
      const normalizedName = normalizeDetectedCryptoAlgorithmName(
        candidateName,
        "algorithm",
      );
      const algorithmMetadata =
        cbomCryptoOids[normalizedName] || cbomCryptoOids[candidateName];
      if (!algorithmMetadata?.oid) {
        recordUnmappedAlgorithmName(
          unmappedNames,
          normalizedName || candidateName,
          dosaiCryptoUsage(cryptoObject),
        );
        continue;
      }
      const identity = canonicalAlgorithm({ oid: algorithmMetadata.oid });
      if (!identity) {
        recordUnmappedAlgorithmName(
          unmappedNames,
          normalizedName || candidateName,
          dosaiCryptoUsage(cryptoObject),
        );
        continue;
      }
      const bomRef = identity.bomRef;
      const component = componentsByRef.get(bomRef) || {
        type: "cryptographic-asset",
        name: identity.name,
        "bom-ref": bomRef,
        description:
          algorithmMetadata.description ||
          "Cryptographic algorithm detected by dosai source analysis",
        cryptoProperties: {
          assetType: "algorithm",
          oid: algorithmMetadata.oid,
          algorithmProperties: {
            ...(identity.algorithmFamily
              ? { algorithmFamily: identity.algorithmFamily }
              : {}),
            ...(identity.parameterSetIdentifier
              ? { parameterSetIdentifier: identity.parameterSetIdentifier }
              : {}),
            ...(identity.nistQuantumSecurityLevel !== undefined
              ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
              : {}),
          },
        },
        properties: [],
      };
      mergeAlgorithmComponentUsage(
        component,
        dosaiCryptoUsage(cryptoObject),
        src,
        options,
      );
      addDosaiProperties(
        component,
        cryptoObject,
        cryptoObject.OperationType ? "operation" : "asset",
      );
      applyAlgorithmProperties(component, {
        name: identity.name,
        primitive: dosaiCryptoUsage(cryptoObject).primitive,
      });
      componentsByRef.set(bomRef, component);
      if (cryptoObject.Id) {
        componentRefByDosaiId.set(cryptoObject.Id, bomRef);
      }
    }
  }
  reportUnmappedAlgorithmNames(unmappedNames);
  for (const material of dosaiCrypto.Materials || []) {
    if (!material.Id) {
      continue;
    }
    const cdxMaterialType = dosaiMaterialCryptoType(material.MaterialType);
    const bomRef = cryptoMaterialBomRef(material.Id, material.MaterialType);
    const materialName =
      material.Name || material.Id || `dosai-${material.MaterialType}`;
    const component = componentsByRef.get(bomRef) || {
      type: "cryptographic-asset",
      name: materialName,
      "bom-ref": bomRef,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: cdxMaterialType,
          ...(material.Fingerprint ? { id: material.Fingerprint } : {}),
        },
      },
      properties: [],
    };
    mergeAlgorithmComponentUsage(
      component,
      dosaiCryptoUsage(material),
      src,
      options,
    );
    addDosaiProperties(component, material, "material");
    componentsByRef.set(bomRef, component);
    componentRefByDosaiId.set(material.Id, bomRef);
  }
  const orphanFindings = attachDosaiFindings(
    dosaiCrypto.Findings,
    componentsByRef,
    componentRefByDosaiId,
    cryptoObjects,
  );
  const components = Array.from(componentsByRef.values());
  components.forEach((component) => {
    normalizeCryptoComponentEvidence(component, options);
  });
  // A finding that matched no entry is still stated: its code, severity
  // and CWE go on the project component, so the BOM never reads as if the
  // tool had nothing to say (issue 4956).
  const metadataProperties = [];
  for (const finding of orphanFindings) {
    for (const [name, value] of [
      ["cdx:dosai:crypto:finding", finding.RuleId],
      ["cdx:dosai:crypto:findingSeverity", finding.Severity],
      ["cdx:dosai:crypto:findingCwe", finding.Cwe],
      ["cdx:dosai:crypto:findingDetail", dosaiFindingDetail(finding)],
    ]) {
      if (value !== undefined && value !== null && `${value}`.length) {
        appendUniqueProperty(metadataProperties, name, `${value}`);
      }
    }
  }
  return {
    components: components.sort((left, right) =>
      compareCodeUnits(
        `${left.name}:${left["bom-ref"]}`,
        `${right.name}:${right["bom-ref"]}`,
      ),
    ),
    metadataProperties,
  };
}

/**
 * Find crypto algorithm in the given code snippet
 *
 * cleanStr fuses the snippet's identifiers into one lowercase string
 * (`prepare_for_save(iv` becomes `prepareforsaveiv`), so a plain substring
 * test reads short algorithm names inside unrelated identifiers (`rsa` in
 * `for_save`). A name therefore matches only where a cleanStr word begins:
 * the snippet's start, right after any character cleanStr strips or keeps as
 * a separator, or at a lowercase-to-uppercase change in the original text
 * (`SHA256withRSA`, `HmacSHA256`, `PBKDF2WithHmacSHA256`,
 * `generateRsaKeyPair`). Boundaries are computed from the original string
 * before it is lowercased, so case changes survive the cleanStr fusion.
 * Letter/digit changes do not start a word: they added no match on any
 * reviewed form or corpus snippet, while splitting every digit-bearing
 * identifier (`md5`, `base64`) into false word starts. Fused forms the names
 * themselves are written in still match: `algorithms.AES(key)` and
 * `AESGCM(key)` yield `aes`, `AES-256-GCM` yields `aes256-GCM`,
 * `createHash("sha256")` yields `sha-256`. All-uppercase fused forms
 * (`HMACSHA256`) still hide every name but the run's first.
 *
 * @param {string} code Code snippet
 * @returns {Array} Arary of crypto algorithm objects with oid and description
 */
export function findCryptoAlgos(code) {
  if (typeof code !== "string" || !code) {
    return [];
  }
  const cleanChars = [];
  // canStart[i] is true when cleanChars[i] begins a maximal [0-9a-z] word,
  // either in the original text or at a lower-to-uppercase change in it
  const canStart = [];
  let inWord = false;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    const lower = ch.toLowerCase();
    const isWordChar =
      lower.length === 1 &&
      ((lower >= "0" && lower <= "9") || (lower >= "a" && lower <= "z"));
    if (isWordChar) {
      cleanChars.push(lower);
      const prev = i > 0 ? code[i - 1] : "";
      const caseStart = /[a-z]/.test(prev) && /[A-Z]/.test(ch);
      canStart.push(!inWord || caseStart);
      inWord = true;
    } else {
      inWord = false;
    }
  }
  const cleanCode = cleanChars.join("");
  const cryptoAlgos = [];
  for (const algoName of Object.keys(cbomCryptoOids)) {
    const needle = cleanStr(algoName);
    if (!needle) {
      continue;
    }
    let pos = cleanCode.indexOf(needle);
    for (; pos !== -1; pos = cleanCode.indexOf(needle, pos + 1)) {
      if (canStart[pos]) {
        // The OID registry's `hmacSHA` is HMAC with SHA-1. In `HmacSHA256`
        // it is only the prefix of a longer name, and reporting HMAC-SHA-1
        // there would state a digest the code does not use.
        if (
          algoName === "hmacSHA" &&
          /^hmacsha(?!1(?!\d))\d/.test(cleanCode.slice(pos, pos + 12))
        ) {
          continue;
        }
        // The ref, and for a post-quantum algorithm the name too, come from
        // the shared identity, so a snippet-detected algorithm is the same
        // component the certificate and source passes emit.
        const identity = canonicalAlgorithm({
          oid: cbomCryptoOids[algoName].oid,
        });
        cryptoAlgos.push({
          ...cbomCryptoOids[algoName],
          name: identity?.name || algoName,
          ref:
            identity?.bomRef ||
            buildAlgorithmBomRef(algoName, cbomCryptoOids[algoName].oid),
        });
        break;
      }
    }
  }
  return cryptoAlgos;
}
