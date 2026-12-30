// Certificate identity model shared by every cdxgen producer: the
// trustinspector rootfs/host reports, the source-directory scan, and (later)
// observed TLS chains. One certificate is one component wherever it appears,
// keyed by its whole-DER SHA-256; one public key is one component keyed by
// its SPKI SHA-256, so cross-signed twins share it.

import { createHash, X509Certificate } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { basename, extname, join } from "node:path";

import { thoughtLog } from "../core/logger.js";
import { dirNameStr } from "../core/paths.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import { boundUntrustedName } from "../core/untrustedText.js";
import { parseAllDocuments } from "../core/yaml.js";
import { xml2js } from "../parsers/xml.js";
import {
  decodePemBody,
  derEntries,
  derPrivateKeyAlgorithm,
  derPrivateKeyFormat,
  javaKeystoreMagic,
  pemEntries,
  readJavaKeystore,
  readPkcs7Entries,
  sniffDerContainer,
} from "./certificateEntries.js";
import {
  inspectSpki,
  MAX_CERT_DER_BYTES,
  readCertificateFields,
  rfc3339DateTime,
  strictIssues,
  walkCertificate,
} from "./certificateParse.js";
import {
  applyEcPublicKeyFamily,
  canonicalAlgorithm,
  isPostQuantumAlgorithmOid,
  keyAlgorithmName,
  pqAlgorithmEntry,
  publicKeyType,
  signatureAlgorithmName,
  x509KeyForbiddenInCertificate,
} from "./cryptoIdentity.js";
import { unionOccurrences } from "./cryptoMerge.js";
import { curveInfo, SM2_CURVE_OID } from "./ecCurves.js";
import {
  isOpenPgpKeyPacketHead,
  isOpenSshContainerHead,
  KEY_MATERIAL_HEAD_BYTES,
  parseEncryptedPkcs8Header,
  readKeyMaterialHead,
  readOpenPgpKeys,
  readOpenSshContainer,
} from "./keyMaterial.js";
import { splitPemBlocks } from "./pemBlocks.js";
import { privateKeySpkiSha256, readPublicKeyEntries } from "./publicKeys.js";
import { verifyCertificateSignature } from "./signatureVerify.js";

export { splitPemBlocks };

// Pairwise issuer verification is quadratic; past this many certificates in
// one collection the pass is skipped (trustinspector applies the same cap).
const ISSUER_LINK_LIMIT = 5000;
// Every certificate carrying a child's issuer name is a candidate issuer and
// one signature check costs up to milliseconds (P-521), so the checks in one
// collection are capped as well: a normal collection needs about one per
// certificate, while N same-named certificates would need N * (N - 1).
const ISSUER_VERIFY_LIMIT = 5000;

/**
 * A budget of signature checks, shared by the self-signed checks made while
 * records are built and by {@link linkFallbackIssuers}, so one collection
 * spends at most ISSUER_VERIFY_LIMIT checks in all.
 *
 * @returns {{left: number}} a fresh budget
 */
export function createVerifyBudget() {
  return { left: ISSUER_VERIFY_LIMIT };
}
const SAN_DISPLAY_LIMIT = 20;

function isHex(value) {
  return typeof value === "string" && /^[0-9a-fA-F]+$/.test(value);
}

export function toLowerHex(value) {
  return isHex(value) ? value.toLowerCase() : undefined;
}

// A SHA-256 digest is 64 hex characters; anything else from a report is not
// a usable identity.
function toLowerSha256(value) {
  const hex = toLowerHex(value);
  return hex?.length === 64 ? hex : undefined;
}

// Serial numbers are lowercase hex with no colons and no DER zero padding
// BigInt normalisation strips both.
export function normalizeSerialHex(value) {
  if (typeof value !== "string" || !/^[0-9a-fA-F]+$/.test(value)) {
    return undefined;
  }
  try {
    return BigInt(`0x${value}`).toString(16);
  } catch {
    return value.toLowerCase();
  }
}

export function serialDecimalToHex(value) {
  if (typeof value !== "string" || !/^[0-9]+$/.test(value)) {
    return undefined;
  }
  try {
    return BigInt(value).toString(16);
  } catch {
    return undefined;
  }
}

/**
 * Decode the certificates of a PEM bundle (RFC 7468) into DER buffers: the
 * `CERTIFICATE`, `X509 CERTIFICATE` and `TRUSTED CERTIFICATE` blocks and the
 * certificates of PKCS#7 blocks. A block whose base64 is invalid is not
 * decoded (see {@link pemEntries} for the entries that keep it as unreadable).
 *
 * @param {string} text PEM file contents
 * @returns {Buffer[]} DER buffers in file order
 */
export function pemCertificateDerBlocks(text) {
  if (typeof text !== "string" || !text.includes("-----BEGIN ")) {
    return [];
  }
  return pemEntries(Buffer.from(text, "utf-8").toString("latin1"))
    .filter((entry) => entry.der)
    .map((entry) => entry.der);
}

// Private-key PEM labels are matched by header line only; the body is never
// decoded. The format names are the one vocabulary the
// private-key producers share: a format, never an algorithm.
const PRIVATE_KEY_LABELS = new Set([
  "RSA PRIVATE KEY",
  "EC PRIVATE KEY",
  "DSA PRIVATE KEY",
  "PRIVATE KEY",
  "ENCRYPTED PRIVATE KEY",
  "OPENSSH PRIVATE KEY",
]);

export function privateKeyPemFormat(text) {
  for (const block of splitPemBlocks(text)) {
    if (PRIVATE_KEY_LABELS.has(block.label)) {
      return privateKeyBlockFormat(block.label);
    }
  }
  return undefined;
}

function privateKeyBlockFormat(label) {
  switch (label) {
    case "RSA PRIVATE KEY":
    case "DSA PRIVATE KEY":
      // The OpenSSL traditional container of a DSA key, like PKCS#1 for
      // RSA: nine and six INTEGER SEQUENCEs.
      return "PKCS1";
    case "EC PRIVATE KEY":
      return "SEC1";
    case "PRIVATE KEY":
      return "PKCS8";
    case "ENCRYPTED PRIVATE KEY":
      return "ENCRYPTED-PKCS8";
    default:
      return "OpenSSH";
  }
}

// The public key encoding length of the post-quantum parameter sets, in
// bytes, keyed by the parameter sets the shared table names (`65` of
// ML-DSA-65, `SHA2-128s` of SLH-DSA-SHA2-128s): data/crypto-pq-key-sizes.json.
let pqPublicKeySizes;

function pqPublicKeySizeBytes(parameterSet) {
  pqPublicKeySizes ??= JSON.parse(
    readFileSync(join(dirNameStr, "data", "crypto-pq-key-sizes.json"), "utf-8"),
  ).publicKeySizes;
  return pqPublicKeySizes[parameterSet];
}

/**
 * The `size` a private-key component states, or undefined when the
 * classification names no algorithm with a size: a key the walk could not
 * read states none, and is never given one. The modulus of an RSA or DSA
 * key and the curve of an EC key come from the DER or container walk
 * (keyBits), Ed25519 is 256 and Ed448 is 456 (RFC 8032), X25519 is 256 and
 * X448 is 448 (RFC 7748), and a
 * post-quantum key gets the length of its public key encoding in bits
 * (FIPS 204 Table 2, FIPS 203 Table 3, FIPS 205 section 9.1). CycloneDX
 * defines the size of a key as its length, "which correlates to its
 * cryptographic strength" (cyclonedx.org/use-cases/cryptographic-key), and
 * trustinspector states the same number for the same key: both read the
 * platform Size() of the key and multiply by eight. The security strength
 * of a post-quantum key stays where the identity keeps it
 * (nistQuantumSecurityLevel on the algorithm component); it never travels
 * as the size.
 *
 * @param {object} classification a {@link classifyCryptoFile} result with
 *   `kind: "private-key"`
 * @returns {number|undefined} size in bits
 */
export function privateKeyMaterialSize(classification) {
  if (Number.isInteger(classification?.keyBits) && classification.keyBits > 0) {
    return classification.keyBits;
  }
  const oid = classification?.keyAlgorithmOid;
  if (!oid) {
    return undefined;
  }
  if (oid === "1.3.101.112" || oid === "1.3.101.110") {
    return 256;
  }
  if (oid === "1.3.101.111") {
    return 448;
  }
  if (oid === "1.3.101.113") {
    return 456;
  }
  const pq = pqAlgorithmEntry(oid);
  if (pq) {
    const bytes = pqPublicKeySizeBytes(pq.parameterSet);
    if (Number.isInteger(bytes) && bytes > 0) {
      return bytes * 8;
    }
    return undefined;
  }
  // An EC key read from its SEC 1 or PKCS#8 form carries its curve; the
  // curve names the size.
  if (classification?.keyCurveOid) {
    return curveInfo(classification.keyCurveOid)?.bits;
  }
  return undefined;
}

// The algorithm facts of a PEM private key: the first private
// key block the DER walk reads names the algorithm, the curve of an EC key
// and the modulus or prime length. An OPENSSH key names the algorithm in
// its unencrypted public section; an encrypted PKCS#8 is a
// fact of the format alone. No key value is ever read.
// The algorithm facts of one private-key PEM block, never its key bytes.
function privateKeyBlockFacts(block) {
  if (block.label === "OPENSSH PRIVATE KEY") {
    const decoded = decodePemBody(block.body);
    return decoded ? readOpenSshContainer(decoded) : {};
  }
  if (block.label === "ENCRYPTED PRIVATE KEY") {
    // The unencrypted header names the encryption of the file (issue
    // 4964); the key algorithm stays unknown.
    const decoded = decodePemBody(block.body);
    return decoded
      ? { keyEncrypted: true, ...parseEncryptedPkcs8Header(decoded) }
      : {};
  }
  // The headers of an encrypted traditional PEM key (RFC 1421) state that it
  // is encrypted and with which cipher; the body cannot be read.
  if (block.body.startsWith("Proc-Type: 4,ENCRYPTED")) {
    const cipher = /DEK-Info: ([A-Z0-9-]{1,32}),/.exec(block.body)?.[1];
    return {
      keyEncrypted: true,
      ...(cipher ? { cipher: cipher.toLowerCase() } : {}),
    };
  }
  try {
    return derPrivateKeyAlgorithmFacts(decodePemBody(block.body));
  } catch {
    return {};
  }
}

/**
 * Every private key of a PEM text, in file order: the container format and
 * the algorithm facts each block states (algorithm OID, curve, size,
 * encryption header). A bundle may carry several keys, and each is its own
 * fact. No key bytes are returned.
 *
 * @param {string} pemText PEM text
 * @returns {object[]} One `{format, ...facts}` per private-key block
 */
export function pemPrivateKeys(pemText) {
  const keys = [];
  for (const block of splitPemBlocks(pemText)) {
    if (PRIVATE_KEY_LABELS.has(block.label)) {
      keys.push({
        format: privateKeyBlockFormat(block.label),
        ...privateKeyBlockFacts(block),
      });
    }
  }
  return keys;
}

// The algorithm facts of a DER private key, or none.
function derPrivateKeyAlgorithmFacts(der) {
  if (!Buffer.isBuffer(der) || !der.length) {
    return {};
  }
  const facts = derPrivateKeyAlgorithm(der);
  if (!facts?.keyAlgorithmOid) {
    return {};
  }
  const spkiSha256 = privateKeySpkiSha256(der);
  return {
    keyAlgorithmOid: facts.keyAlgorithmOid,
    ...(spkiSha256 ? { spkiSha256 } : {}),
    ...(facts.curveOid ? { keyCurveOid: facts.curveOid } : {}),
    ...(Number.isInteger(facts.keyBits) && facts.keyBits > 0
      ? { keyBits: facts.keyBits }
      : {}),
  };
}

/**
 * The canonical identity a private-key classification names: the same
 * identity the public key and the certificate of the same key carry, so a
 * PEM private key links to one algorithm component with them.
 *
 * @param {object} classificationOrMaterial a result of
 *   {@link classifyCryptoFile} with `kind: "private-key"`, or the material
 *   a producer passes to the private-key component builder
 * @returns {object|undefined} The identity, or undefined when the facts
 *   name no known algorithm
 */
export function privateKeyFileIdentity(classificationOrMaterial) {
  const record = classificationOrMaterial;
  if (!record?.keyAlgorithmOid) {
    return undefined;
  }
  return canonicalAlgorithm({
    oid: record.keyAlgorithmOid,
    curveOid: record.keyCurveOid,
    keyBits: record.keyBits,
  });
}

/**
 * A PEM public key (RFC 7468 PUBLIC KEY label) also classifies a matched
 * file as key material rather than a certificate.
 *
 * @param {string} text file contents
 * @returns {boolean} true when a PUBLIC KEY block is present
 */
export function hasPemPublicKey(text) {
  return splitPemBlocks(text).some((block) => block.label === "PUBLIC KEY");
}

/**
 * Walk a certificate DER far enough to learn what the platform parsers may
 * not report: the SubjectPublicKeyInfo (for the SPKI hash and key algorithm
 * OID), the outer signature algorithm OID, the X.509 version, the subject and
 * issuer name DER (byte equality = self-issued), and the SKI/AKI key
 * identifiers (RFC 5280 sections 4.1, 4.2.1.1, 4.2.1.2). Malformed input
 * yields undefined; nothing throws.
 *
 * @param {Buffer} der certificate DER, at most MAX_CERT_DER_BYTES
 * @returns {object|undefined} parsed fields
 */
export function parseCertificateDer(der) {
  if (
    !Buffer.isBuffer(der) ||
    der.length === 0 ||
    der.length > MAX_CERT_DER_BYTES
  ) {
    return undefined;
  }
  const walk = walkCertificate(der);
  if (!walk) {
    return undefined;
  }
  return walkedFields(walk);
}

function walkedFields(walk) {
  const fields = readCertificateFields(walk);
  const key = fields.key;
  return {
    version: fields.version ?? 1,
    keyAlgorithmOid: fields.keyAlgorithmOid,
    curveOid: key.curveOid,
    signatureAlgorithmOid: fields.signatureAlgorithmOid,
    rsaKeyBits:
      fields.keyAlgorithmOid === "1.2.840.113549.1.1.1"
        ? key.keyBits
        : undefined,
    ecKeyBits:
      fields.keyAlgorithmOid === "1.2.840.10045.2.1" ? key.keyBits : undefined,
    spkiDer: fields.spkiDer,
    subjectDer: fields.subjectDer,
    issuerDer: fields.issuerDer,
    subjectKeyId: fields.subjectKeyId,
    authorityKeyId: fields.authorityKeyId,
  };
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

// keyAlgorithmName, signatureAlgorithmName, algorithmComponentMetadata and
// the bom-ref they build live in lib/inventory/cryptoIdentity.js, the one
// identity every producer shares. The identity splits classical keys by size
// and curve, so RSA-2048 and RSA-3072 are separate components whoever saw
// them.

// The curve a report-backed key record names, when its OID is unknown: the
// key name is this module's own contract spelling ("ECDSA-P256"), so the
// short form is recoverable and the report path and the DER walk land on
// one identity.
function curveContextFromKeyName(keyName) {
  if (keyName === "SM2") {
    return { curveOid: SM2_CURVE_OID };
  }
  return String(keyName || "").startsWith("ECDSA-")
    ? { curve: keyName.slice(6) }
    : {};
}

// The canonical identity of a certificate's or key file's public key. The
// DER walk supplies the curve OID and the key size; a report supplies the
// key name, which carries the curve for EC keys.
function keyAlgorithmIdentity(record) {
  return canonicalAlgorithm({
    oid: record.keyAlgorithmOid,
    curveOid: record.keyCurveOid,
    keyBits: record.keyBits,
    // The set name a stateful key states in its key body refines the
    // scheme-level identity.
    name: record.keyParameterSet,
    ...curveContextFromKeyName(record.keyName),
  });
}

// The keyUsage bits that state the key signs something (RFC 5280 section
// 4.2.1.3; nonRepudiation is contentCommitment's older name). A CA key
// certified for certificate or CRL signing signs things even when
// digitalSignature is clear.
const SIGNING_KEY_USAGE_BITS = new Set([
  "digitalSignature",
  "nonRepudiation",
  "contentCommitment",
  "keyCertSign",
  "cRLSign",
]);

// The keyUsage fact of a certificate or key file, as `{agreement, signing}`;
// a record without a keyUsage fact gives none, and the family decision then
// stays with the operations the code is seen to perform.
function keyUsageSignalOf(record) {
  const usages = record?.keyUsage;
  if (!Array.isArray(usages) || !usages.length) {
    return undefined;
  }
  return {
    agreement: usages.includes("keyAgreement"),
    signing: usages.some((usage) => SIGNING_KEY_USAGE_BITS.has(usage)),
  };
}

function certificateBomRef(name, certSha256) {
  return `crypto/certificate/${encodeURIComponent(name)}@sha256:${certSha256}`;
}

function publicKeyBomRef(keyName, spkiSha256) {
  return `crypto/public-key/${encodeURIComponent(keyName)}@spki-sha256:${spkiSha256}`;
}

function prop(name, value) {
  return { name, value: String(value) };
}

function sortedUnique(values) {
  return [...new Set(values.filter((value) => value !== undefined))].sort();
}

// Node renders the subject as one RDN per line in certificate order; Go's
// pkix.Name.String() (the contract's format) emits the reverse order joined
// by commas. Reversing Node's lines reproduces Go's string byte for byte for
// the attributes Node exposes.
function _normalizeDn(dn) {
  if (typeof dn !== "string") {
    return undefined;
  }
  const lines = dn
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (!lines.length) {
    return undefined;
  }
  return lines.reverse().join(",");
}

export function commonNameFromDn(dn) {
  if (typeof dn !== "string") {
    return undefined;
  }
  // Both Node's newline-per-RDN form and the joined single-line form; a
  // comma escaped per RFC 4514 ("Foo\, Inc") stays inside its value.
  const parts = dn
    .split(/\n|(?<!\\),/)
    .map((part) => part.trim().replace(/\\(.)/g, "$1"))
    .filter(Boolean);
  const cn = parts.find((part) => part.startsWith("CN="));
  if (cn) {
    return cn.slice(3);
  }
  const first = parts.find(Boolean);
  if (!first) {
    return undefined;
  }
  const eq = first.indexOf("=");
  return eq >= 0 ? first.slice(eq + 1) : first;
}

// ---------------------------------------------------------------------------
// Certificate records and the collector
// ---------------------------------------------------------------------------

function emptyRecord(certSha256) {
  return {
    certSha256,
    spkiSha256: undefined,
    spkiSha256Base64: undefined,
    name: undefined,
    subject: undefined,
    issuer: undefined,
    serialHex: undefined,
    version: undefined,
    isCA: undefined,
    selfSigned: undefined,
    selfSignedUnverified: undefined,
    role: undefined,
    pathLen: undefined,
    subjectKeyId: undefined,
    authorityKeyId: undefined,
    notValidBefore: undefined,
    notValidAfter: undefined,
    fileExtension: undefined,
    keyName: undefined,
    keyBits: undefined,
    keyCurveOid: undefined,
    keyAlgorithmOid: undefined,
    keyParameterSet: undefined,
    signatureAlgorithm: undefined,
    signatureAlgorithmOid: undefined,
    keyUsage: undefined,
    extKeyUsage: undefined,
    dnsNames: undefined,
    ocspServers: undefined,
    issuingCertificateUrls: undefined,
    crlDistributionPoints: undefined,
    policyOids: undefined,
    hasNameConstraints: undefined,
    trustAcceptedPurposes: undefined,
    trustRejectedPurposes: undefined,
    hostStores: undefined,
    issuers: undefined,
    issuersUnverified: undefined,
    hashes: undefined,
    algorithm: undefined,
    keyStrength: undefined,
    trustDomain: undefined,
    parseIssues: undefined,
    readable: undefined,
    rsaPublicExponent: undefined,
    occurrences: [],
  };
}

// The files a trustinspector material was found in.
function materialPaths(material) {
  return Array.isArray(material.paths) && material.paths.length
    ? material.paths
    : material.path
      ? [material.path]
      : [];
}

/**
 * Normalise a trustinspector material (report-1 or report-2) into a
 * certificate record. Returns undefined for non-certificate kinds.
 *
 * @param {object} material trustinspector material
 * @param {object} [context] `{locationRoot}` to relativise container paths,
 *   or `{mapLocation}` to relativise a source-scan path to the scan root;
 *   `certificatesInFile` (a Map of path to the number of certificate
 *   materials in that file) decides whether file digests are kept
 * @returns {object|undefined} record
 */
export function certRecordFromTrustInspector(material, context = {}) {
  if (material?.kind !== "certificate") {
    return undefined;
  }
  const certSha256 =
    toLowerSha256(material.certSha256) ||
    toLowerSha256(material.fingerprint) ||
    toLowerSha256(material.sha256);
  if (!certSha256) {
    return undefined;
  }
  const record = emptyRecord(certSha256);
  record.spkiSha256 = toLowerSha256(material.spkiSha256);
  record.spkiSha256Base64 = material.spkiSha256Base64;
  record.serialHex =
    normalizeSerialHex(material.serialHex) ||
    serialDecimalToHex(material.serial);
  record.subject =
    typeof material.subject === "string" ? material.subject : undefined;
  record.issuer =
    typeof material.issuer === "string" ? material.issuer : undefined;
  // The name is part of the bom-ref, so it comes from the subject by the rule
  // the Node reader applies, and a certificate is named alike with or without
  // the plugin. trustinspector 4.2.0 names a certificate without a CN after
  // the first RDN in DER order, its country ("ES" for
  // "OU=AC RAIZ FNMT-RCM,O=FNMT-RCM,C=ES"), where the most specific RDN names
  // it; its name is only used when the subject gives none.
  record.name =
    commonNameFromDn(record.subject || "") ||
    (typeof material.name === "string" && material.name) ||
    undefined;
  record.notValidBefore = rfc3339DateTime(material.createdAt);
  record.notValidAfter = rfc3339DateTime(material.expiresAt);
  record.fileExtension = material.fileExtension;
  record.version = material.version;
  record.isCA = typeof material.isCA === "boolean" ? material.isCA : undefined;
  record.selfSigned =
    material.selfSigned === undefined
      ? undefined
      : Boolean(material.selfSigned);
  record.selfSignedUnverified = material.selfSignedUnverified
    ? true
    : undefined;
  record.role = material.role;
  record.pathLen = material.pathLen;
  record.subjectKeyId = toLowerHex(material.subjectKeyId);
  record.authorityKeyId = toLowerHex(material.authorityKeyId);
  record.keyName = material.keyName;
  record.keyBits = material.keyBits;
  record.keyAlgorithmOid = material.keyAlgorithmOid;
  record.keyParameterSet = material.keyParameterSet;
  record.signatureAlgorithm = producerSignatureName(
    material.signatureAlgorithm,
    material.signatureAlgorithmOid,
  );
  record.signatureAlgorithmOid = material.signatureAlgorithmOid;
  record.keyUsage = Array.isArray(material.keyUsage)
    ? [...material.keyUsage]
    : undefined;
  record.extKeyUsage = Array.isArray(material.extKeyUsage)
    ? [...material.extKeyUsage]
    : undefined;
  record.dnsNames = Array.isArray(material.dnsNames)
    ? [...material.dnsNames]
    : undefined;
  record.ocspServers = Array.isArray(material.ocspServers)
    ? [...material.ocspServers]
    : undefined;
  record.issuingCertificateUrls = Array.isArray(material.issuingCertificateUrls)
    ? [...material.issuingCertificateUrls]
    : undefined;
  record.crlDistributionPoints = Array.isArray(material.crlDistributionPoints)
    ? [...material.crlDistributionPoints]
    : undefined;
  record.policyOids = Array.isArray(material.policyOids)
    ? [...material.policyOids]
    : undefined;
  record.hasNameConstraints = material.hasNameConstraints ? true : undefined;
  record.trustAcceptedPurposes = Array.isArray(material.trustAcceptedPurposes)
    ? [...material.trustAcceptedPurposes]
    : undefined;
  record.trustRejectedPurposes = Array.isArray(material.trustRejectedPurposes)
    ? [...material.trustRejectedPurposes]
    : undefined;
  record.hostStores = Array.isArray(material.hostStores)
    ? [...material.hostStores]
    : undefined;
  record.issuers = Array.isArray(material.issuers)
    ? [...material.issuers]
    : undefined;
  record.issuersUnverified = Array.isArray(material.issuersUnverified)
    ? [...material.issuersUnverified]
    : undefined;
  record.algorithm = material.algorithm;
  record.keyStrength = material.keyStrength;
  record.trustDomain = material.trustDomain;
  record.parseIssues = Array.isArray(material.parseIssues)
    ? [...new Set(material.parseIssues.filter(isIssueCode))].sort()
    : undefined;
  // The report flags the HashML-DSA key forms since trustinspector reads the
  // shared table; the fallback path below may add the same code.
  if (x509KeyForbiddenInCertificate(record.keyAlgorithmOid)) {
    record.parseIssues = [
      ...new Set([
        ...(record.parseIssues || []),
        "hash-ml-dsa-key-in-certificate",
      ]),
    ].sort();
  }
  if (record.parseIssues && !record.parseIssues.length) {
    record.parseIssues = undefined;
  }
  record.readable = material.readable === false ? false : undefined;
  record.rsaPublicExponent = isExponentText(material.rsaPublicExponent)
    ? material.rsaPublicExponent
    : undefined;
  // File digests describe a file, not a certificate: they only survive on a
  // certificate that is in one file and where that file holds no other
  // certificate entry. A bundle's digest names the bundle, not the
  // certificate. `certificatesInFile` counts the certificate materials per
  // path; without it (a lone material) the file is taken to hold one.
  const paths = materialPaths(material);
  const certificatesInFile = context.certificatesInFile?.get(paths[0]) ?? 1;
  if (paths.length === 1 && certificatesInFile === 1 && material.sha256) {
    record.hashes = [
      ...(material.sha1 && isHex(material.sha1)
        ? [{ alg: "SHA-1", content: material.sha1.toLowerCase() }]
        : []),
      { alg: "SHA-256", content: material.sha256.toLowerCase() },
    ];
  }
  for (const location of paths) {
    record.occurrences.push({
      location: context.mapLocation
        ? context.mapLocation(location)
        : containerRelativePath(location, context.locationRoot),
      sourceType: material.sourceType,
    });
  }
  if (Array.isArray(material.sourceTypes) && material.sourceTypes.length) {
    record.sourceTypes = [...material.sourceTypes];
  } else if (material.sourceType) {
    record.sourceTypes = [material.sourceType];
  }
  return record;
}

// Parse issue codes are a fixed vocabulary (docs/CBOM_CERTIFICATES.md); a
// value from a report that does not look like one is dropped rather than
// copied into the BOM, because a parser message can carry certificate
// content.
function isIssueCode(value) {
  return (
    typeof value === "string" &&
    /^[a-z][a-z0-9-]*(:[0-9]+(\.[0-9]+)*)?$/.test(value)
  );
}

function isExponentText(value) {
  return (
    typeof value === "string" &&
    (value === "oversized" || /^[1-9][0-9]{0,1300}$/.test(value))
  );
}

/**
 * Build the record of a certificate entry that no reader could parse: not
 * even the structural walk succeeded (corrupt base64, truncated DER, a
 * SEQUENCE that is not shaped like a certificate). The component still
 * exists so the inventory shows that the file holds something.
 *
 * @param {string} certSha256 SHA-256 of the entry (the PEM block text, or
 *   the entry's bytes in a binary container)
 * @param {object} [context] `{location, sourceType, fileBase, index, fileExtension}`
 * @returns {object} record with `readable: false`
 */
export function certRecordUnreadable(certSha256, context = {}) {
  const record = emptyRecord(certSha256);
  const base =
    context.fileBase ||
    basename(String(context.location || "")) ||
    "certificate";
  record.name = `${base}#${context.index || 1}`;
  record.readable = false;
  record.parseIssues = ["malformed-encoding"];
  record.fileExtension = context.fileExtension;
  addOccurrence(record, context);
  return record;
}

function addOccurrence(record, context) {
  if (context.location) {
    record.occurrences.push({
      location: context.location,
      sourceType: context.sourceType,
    });
    record.sourceTypes = context.sourceType ? [context.sourceType] : [];
  }
}

function guarded(read) {
  try {
    return read();
  } catch {
    return undefined;
  }
}

// The signature name of a producer's certificate entry. A producer that only
// has the OID (Go names neither Ed448 nor SHA-224 with ECDSA, for example)
// gets the name the Node reader gives the same certificate.
function producerSignatureName(name, oid) {
  const unnamed = !name || name === "0" || /^\d+(\.\d+)+$/.test(name);
  return unnamed ? (signatureAlgorithmName({ oid }) ?? name) : name;
}

/**
 * Build a certificate record from certificate DER (Node fallback path). The
 * structural walk supplies every identity field, so a certificate Node
 * refuses is still described; `parseIssues` lists why a strict parser
 * refuses it. Each Node getter is read on its own guard, because one
 * certificate Node cannot format (an empty subjectAltName, say) must not
 * stop the run. Never throws: bytes the walk cannot read give an unreadable
 * record.
 *
 * @param {Buffer} der certificate DER
 * @param {object} [context] `{location, sourceType, trailing, fileBase, index}`;
 *   `trailing` marks bytes after the certificate inside one PEM block
 * @returns {object} record
 */
export function certRecordFromDer(der, context = {}) {
  try {
    return buildCertificateRecord(der, context);
  } catch {
    return certRecordUnreadable(
      sha256Hex(Buffer.isBuffer(der) ? der : Buffer.alloc(0)),
      context,
    );
  }
}

function buildCertificateRecord(der, context) {
  const walk = Buffer.isBuffer(der) ? walkCertificate(der) : undefined;
  if (!walk) {
    return certRecordUnreadable(
      sha256Hex(Buffer.isBuffer(der) ? der : Buffer.alloc(0)),
      context,
    );
  }
  const fields = readCertificateFields(walk);
  const key = fields.key;
  const spkiHash = createHash("sha256").update(fields.spkiDer);
  const record = emptyRecord(sha256Hex(walk.der));
  record.spkiSha256 = spkiHash.copy().digest("hex");
  record.spkiSha256Base64 = spkiHash.digest("base64");
  record.subjectKeyId = fields.subjectKeyId;
  record.authorityKeyId = fields.authorityKeyId;
  record.version = fields.version;
  record.keyAlgorithmOid = fields.keyAlgorithmOid;
  record.signatureAlgorithmOid = fields.signatureAlgorithmOid;
  record.subject = fields.subject || undefined;
  record.issuer = fields.issuer || undefined;
  record.serialHex = fields.serialHex;
  record.notValidBefore = fields.notValidBefore;
  record.notValidAfter = fields.notValidAfter;
  // Without a basicConstraints extension a certificate is not a CA.
  record.isCA = fields.isCA ?? false;
  record.pathLen = Number.isInteger(fields.pathLen)
    ? fields.pathLen
    : undefined;
  // The usage bits come from the walk (RFC 5280 sections 4.2.1.3 and
  // 4.2.1.12), the same names the trustinspector report carries, so a
  // certificate one parser refuses keeps them too.
  record.keyUsage = fields.keyUsage?.length ? fields.keyUsage : undefined;
  record.extKeyUsage = fields.extKeyUsage?.length
    ? fields.extKeyUsage
    : undefined;
  record.dnsNames = fields.dnsNames?.length ? fields.dnsNames : undefined;
  record.rsaPublicExponent = key.rsaPublicExponent;
  record.der = walk.der;
  record.walked = {
    subjectDer: fields.subjectDer,
    issuerDer: fields.issuerDer,
    spkiDer: fields.spkiDer,
    keyAlgorithmOid: fields.keyAlgorithmOid,
    signed: {
      tbs: walk.buffer.subarray(walk.tbs.start, walk.tbs.next),
      algorithm: walk.buffer.subarray(
        walk.outerAlgorithm.start,
        walk.outerAlgorithm.next,
      ),
      signature: walk.buffer.subarray(
        walk.signature.start,
        walk.signature.next,
      ),
    },
    subjectKeyId: fields.subjectKeyId,
    authorityKeyId: fields.authorityKeyId,
  };
  const issues = strictIssues(walk, { trailing: Boolean(context.trailing) });
  record.parseIssues = issues.length ? [...new Set(issues)].sort() : undefined;
  const x509 = guarded(() => new X509Certificate(walk.der));
  // Names, serial and validity come from the walk so both readers give one
  // rendering (Go's pkix.Name.String()) whether or not Node accepts the
  // certificate; Node is used for the signature checks below, and for the
  // basic constraints and signature OID when the walk did not reach them.
  if (x509) {
    if (!record.signatureAlgorithmOid) {
      const sigOid = guarded(() => x509.signatureAlgorithmOid);
      if (typeof sigOid === "string") {
        record.signatureAlgorithmOid = sigOid;
      }
    }
  }
  record.signatureAlgorithm =
    fields.pssSignatureName ??
    signatureAlgorithmName({ oid: record.signatureAlgorithmOid });
  // The size comes from the SubjectPublicKeyInfo so both readers report the
  // same number; the platform is asked only for algorithms the walk has no
  // size for (post-quantum keys keep their table names and no size).
  record.keyBits = key.keyBits;
  if (
    record.keyBits === undefined &&
    x509 &&
    !keyAlgorithmName({ oid: record.keyAlgorithmOid })
  ) {
    const bits = guarded(() => x509.publicKey?.asymmetricKeySize);
    if (Number.isInteger(bits) && bits > 0) {
      record.keyBits = bits;
    }
  }
  record.keyName = keyAlgorithmName({
    oid: record.keyAlgorithmOid,
    curveOid: key.curveOid,
    bits: record.keyBits,
  });
  // The curve OID decides the EC identity component; the walk is the only
  // reader that has it.
  record.keyCurveOid = key.curveOid;
  // The stateful keys state their parameter set in the key body (RFC 9708
  // and RFC 9802 section 5), which the walk reads.
  record.keyParameterSet = key.parameterSet;
  // RFC 9881 section 8.3 forbids the HashML-DSA key forms in certificates.
  // The certificate is still inventoried: the issue states the fact.
  if (x509KeyForbiddenInCertificate(record.keyAlgorithmOid)) {
    record.parseIssues = [
      ...new Set([
        ...(record.parseIssues || []),
        "hash-ml-dsa-key-in-certificate",
      ]),
    ].sort();
  }
  record.name =
    commonNameFromDn(record.subject || "") ||
    basename(String(context.location || "")) ||
    undefined;
  record.x509 = x509;
  classifySelfIssued(record, context.verifyBudget);
  record.fileExtension = context.fileExtension;
  addOccurrence(record, context);
  return record;
}

/**
 * Build the components of the keys an OpenPGP file holds: one per primary
 * key and per subkey of an armoured or binary key or keyring. The key id
 * names a component and its fingerprint keys the bom-ref, so the binary and
 * the armoured copy of one key are one component with every path it was read
 * from. A secret key is a private-key component described from its public
 * part. A file whose packets name no key that can be read stays one
 * component keyed on the digest of the file.
 *
 * @param {Buffer} bytes file contents
 * @param {object} [context] `{location, sourceType, trustDomain}`
 * @returns {{component: object, identity: object|undefined}[]} components,
 *   each with the algorithm identity its algorithmRef names
 */
export function openPgpKeyComponents(bytes, context = {}) {
  const location = context.location;
  const readable = readOpenPgpKeys(bytes).filter((key) => key.fingerprint);
  const properties = [
    ...(location ? [{ name: "internal:SrcFile", value: location }] : []),
    ...(context.sourceType
      ? [prop("cdx:crypto:sourceType", context.sourceType)]
      : []),
    ...(context.trustDomain
      ? [prop("cdx:crypto:trustDomain", context.trustDomain)]
      : []),
  ];
  if (!readable.length) {
    const fileSha256 = createHash("sha256").update(bytes).digest("hex");
    const fileBase = basename(String(location || "")) || "key";
    const type = bytes.includes("BEGIN PGP PRIVATE KEY BLOCK")
      ? "private-key"
      : "public-key";
    return [
      {
        component: {
          name: fileBase,
          type: "cryptographic-asset",
          version: fileSha256,
          "bom-ref": `crypto/related-crypto-material/${type}/${encodeURIComponent(fileBase)}@sha256:${fileSha256}`,
          hashes: [{ alg: "SHA-256", content: fileSha256 }],
          cryptoProperties: {
            assetType: "related-crypto-material",
            relatedCryptoMaterialProperties: { type, format: "OpenPGP" },
          },
          ...(location ? { evidence: { occurrences: [{ location }] } } : {}),
          properties,
        },
        identity: undefined,
      },
    ];
  }
  return readable.map((facts) => openPgpComponent(facts, location, properties));
}

/**
 * The component of the first key of an OpenPGP file (see
 * {@link openPgpKeyComponents}).
 *
 * @param {Buffer} bytes file contents
 * @param {object} [context] `{location, sourceType, trustDomain}`
 * @returns {object} component
 */
export function openPgpKeyComponent(bytes, context = {}) {
  return openPgpKeyComponents(bytes, context)[0].component;
}

function openPgpComponent(facts, location, fileProperties) {
  const context = {
    oid: facts.keyAlgorithmOid,
    curveOid: facts.keyCurveOid,
  };
  const identity = facts.keyAlgorithmOid
    ? canonicalAlgorithm({ ...context, keyBits: facts.keyBits })
    : undefined;
  const algorithm = facts.keyAgreement
    ? "ECDH"
    : facts.keyAlgorithmName || publicKeyType(context);
  const type = facts.secret ? "private-key" : "public-key";
  const properties = [
    ...fileProperties,
    { name: "cdx:crypto:keyId", value: facts.keyId },
    { name: "cdx:crypto:fingerprint", value: facts.fingerprint },
    ...(facts.primaryKeyId
      ? [{ name: "cdx:crypto:primaryKeyId", value: facts.primaryKeyId }]
      : []),
    ...(algorithm ? [{ name: "cdx:crypto:algorithm", value: algorithm }] : []),
    ...(Number.isInteger(facts.keyBits)
      ? [{ name: "cdx:crypto:keyStrength", value: String(facts.keyBits) }]
      : []),
    ...(facts.createdAt
      ? [{ name: "cdx:crypto:createdAt", value: facts.createdAt }]
      : []),
    ...(facts.expiresAt
      ? [{ name: "cdx:crypto:expiresAt", value: facts.expiresAt }]
      : []),
    ...(facts.secret
      ? [prop("cdx:crypto:keyEncrypted", facts.keyEncrypted)]
      : []),
  ];
  return {
    component: {
      name: facts.keyId,
      type: "cryptographic-asset",
      version: facts.fingerprint,
      "bom-ref": `crypto/related-crypto-material/${type}/${encodeURIComponent(facts.keyId)}@pgp-fingerprint:${facts.fingerprint}`,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type,
          format: "OpenPGP",
          ...(Number.isInteger(facts.keyBits) ? { size: facts.keyBits } : {}),
          id: facts.keyId,
          fingerprint: { alg: "SHA-1", content: facts.fingerprint },
          ...(identity?.bomRef ? { algorithmRef: identity.bomRef } : {}),
        },
      },
      ...(location ? { evidence: { occurrences: [{ location }] } } : {}),
      properties,
    },
    identity,
  };
}

// The one format vocabulary of the private-key producers:
// PKCS8, PKCS1, SEC1, OpenSSH, ENCRYPTED-PKCS8, SPKI, OpenPGP, PKCS12,
// JKS, JCEKS, BKS. A report that spells a private-key format as an
// algorithm family (`RSA`, `EC`) or in upper case (`OPENSSH`) is mapped
// onto it, so both readers of one file name the format the same way.
const REPORT_PRIVATE_KEY_FORMATS = new Map([
  ["RSA", "PKCS1"],
  ["EC", "SEC1"],
  ["DSA", "PKCS1"],
  ["OPENSSH", "OpenSSH"],
  ["ENCRYPTED-RSA", "PKCS1"],
  ["ENCRYPTED-EC", "SEC1"],
  ["ENCRYPTED-DSA", "PKCS1"],
]);

/**
 * The format name a private-key component states: the report label mapped
 * onto the shared vocabulary, or the label itself when it already is one.
 *
 * @param {string|undefined} format a format label from a report or a reader
 * @returns {string|undefined} the vocabulary name
 */
export function privateKeyFormatName(format) {
  if (!format) {
    return undefined;
  }
  return REPORT_PRIVATE_KEY_FORMATS.get(format) || format;
}

// The facts a private-key component carries as properties: the hash of the
// public key the file states, the encryption state, the KDF, the cipher and,
// for an encrypted PKCS#8, the PRF and iteration count its unencrypted header
// names. Names, counts and that hash only; no key value, salt or option bytes
// ever travel.
export function privateKeyContainerProperties(material) {
  const spkiSha256 = toLowerSha256(material?.spkiSha256);
  const keyBlobSha256 = toLowerSha256(material?.keyBlobSha256);
  return [
    ...(spkiSha256 ? [prop("cdx:crypto:spkiSha256", spkiSha256)] : []),
    ...(keyBlobSha256 ? [prop("cdx:crypto:keyBlobSha256", keyBlobSha256)] : []),
    ...(material?.keyEncrypted === undefined
      ? []
      : [prop("cdx:crypto:keyEncrypted", material.keyEncrypted)]),
    ...(material?.kdf ? [prop("cdx:crypto:kdf", material.kdf)] : []),
    ...(material?.cipher && material.cipher !== "none"
      ? [prop("cdx:crypto:cipher", material.cipher)]
      : []),
    ...(material?.prf ? [prop("cdx:crypto:prf", material.prf)] : []),
    ...(Number.isInteger(material?.kdfIterations)
      ? [prop("cdx:crypto:kdfIterations", material.kdfIterations)]
      : []),
  ];
}

/**
 * Build the records of the entries a file or container holds (see
 * {@link classifyCryptoFile}): one record per entry, in file order. An entry
 * the structural walk could not read becomes an unreadable record named
 * `<file name>#<position>`.
 *
 * @param {object[]} entries certificate entries
 * @param {object} context `{location, sourceType, fileBase, fileExtension,
 *   verifyBudget}`, the budget being a {@link createVerifyBudget} result
 * @returns {object[]} records
 */
export function recordsFromEntries(entries, context = {}) {
  return (entries || []).map((entry, position) => {
    const entryContext = { ...context, index: position + 1 };
    if (!entry.der) {
      return certRecordUnreadable(entry.unreadableSha256, entryContext);
    }
    const record = certRecordFromDer(entry.der, {
      ...entryContext,
      trailing: entry.trailing,
    });
    if (entry.trustAccepted?.length) {
      record.trustAcceptedPurposes = [...entry.trustAccepted];
    }
    if (entry.trustRejected?.length) {
      record.trustRejectedPurposes = [...entry.trustRejected];
    }
    return record;
  });
}

// JSON legally carries unpaired surrogates, which encodeURIComponent (the
// bom-ref builders) rejects with URIError; a presenter's free-text fields are
// made well-formed (unpaired surrogates become U+FFFD) instead of failing
// the whole BOM.
export function toWellFormedText(value) {
  return typeof value === "string" && value ? value.toWellFormed() : undefined;
}

// Serial numbers are at most 20 octets (RFC 5280 section 4.1.2.2); a longer
// hex string is not a serial any conformant certificate carries.
const MAX_SERIAL_HEX_CHARS = 64;

/**
 * Normalise one certificate of the chain a server presented in a TLS ≤ 1.2
 * handshake, as safer-exec's crypto result relays it (leaf first). The entry
 * carries no DER: identity is the two SHA-256 digests, and the server's
 * ordering is untrusted input, so the record carries no issuer edges and no
 * SKI/AKI. Fields safer-exec already classified
 * (selfSigned, keyName, signatureAlgorithm) are taken as given; `role` is
 * re-derived from them with the same rule as the DER path.
 *
 * @param {object} entry safer-exec CertChainEntry
 * @param {object} [context] `{host}` the safer-exec `host:port` the chain was
 *   presented to; the occurrence `tls://<host>` is omitted without it
 * @returns {object|undefined} record, or undefined when the entry has no
 *   usable certificate hash
 */
export function certRecordFromObservedChainEntry(entry, context = {}) {
  const certSha256 = toLowerSha256(entry?.certSha256);
  if (!certSha256) {
    return undefined;
  }
  const record = emptyRecord(certSha256);
  record.spkiSha256 = toLowerSha256(entry.spkiSha256);
  record.spkiSha256Base64 =
    typeof entry.spkiSha256Base64 === "string"
      ? entry.spkiSha256Base64
      : undefined;
  record.subject = toWellFormedText(entry.subject);
  record.issuer = toWellFormedText(entry.issuer);
  // Named from the subject exactly as the DER path names it, so a CN-less
  // certificate gets one bom-ref from both producers (safer-exec's own name
  // takes the first RDN in DER order, cdxgen the first in RFC 4514 order).
  record.name =
    (record.subject && commonNameFromDn(record.subject)) ||
    toWellFormedText(entry.name);
  record.serialHex =
    typeof entry.serialNumber === "string" &&
    entry.serialNumber.length <= MAX_SERIAL_HEX_CHARS
      ? normalizeSerialHex(entry.serialNumber)
      : undefined;
  record.version = Number.isInteger(entry.version) ? entry.version : undefined;
  record.notValidBefore = rfc3339DateTime(entry.notValidBefore);
  record.notValidAfter = rfc3339DateTime(entry.notValidAfter);
  record.signatureAlgorithmOid =
    typeof entry.signatureAlgorithmOid === "string" &&
    entry.signatureAlgorithmOid
      ? entry.signatureAlgorithmOid
      : undefined;
  record.signatureAlgorithm = producerSignatureName(
    toWellFormedText(entry.signatureAlgorithm),
    record.signatureAlgorithmOid,
  );
  record.keyName = toWellFormedText(entry.keyName);
  record.keyBits =
    Number.isInteger(entry.keyBits) &&
    entry.keyBits > 0 &&
    entry.keyBits <= 16384
      ? entry.keyBits
      : undefined;
  record.keyAlgorithmOid =
    typeof entry.keyAlgorithmOid === "string" && entry.keyAlgorithmOid
      ? entry.keyAlgorithmOid
      : undefined;
  record.isCA = typeof entry.isCA === "boolean" ? entry.isCA : undefined;
  record.selfSigned =
    typeof entry.selfSigned === "boolean" ? entry.selfSigned : undefined;
  record.selfSignedUnverified = entry.selfSignedUnverified ? true : undefined;
  record.role =
    record.selfSigned && (record.isCA || record.version === 1)
      ? "root"
      : record.isCA
        ? "intermediate"
        : "leaf";
  const host = typeof context.host === "string" ? context.host.trim() : "";
  if (host) {
    record.occurrences.push({
      location: `tls://${host}`,
      sourceType: "observed-tls",
    });
    record.sourceTypes = ["observed-tls"];
  }
  return record;
}

// Determine selfSigned/role. Signature verification
// uses the platform only inside try/catch; when it cannot check (unsupported
// algorithm, MD5), a self-issued certificate (subject DER == issuer DER, AKI
// absent or equal to SKI) still counts as self-signed and is marked
// selfSignedUnverified.
function classifySelfIssued(record, budget) {
  const walked = record.walked;
  if (!walked) {
    return;
  }
  const selfIssued =
    walked.subjectDer.length === walked.issuerDer.length &&
    walked.subjectDer.equals(walked.issuerDer);
  let verified = false;
  // A certificate the platform refuses cannot be checked either.
  let couldNotCheck = false;
  if (selfIssued) {
    // The signature is checked from the raw bytes, so the answer does not
    // depend on the runtime's certificate class. A signature that was
    // checked and failed is NOT self-signed; one that cannot be checked
    // (unsupported algorithm or key) is judged by the key identifiers.
    let result;
    if (!budget || budget.left > 0) {
      if (budget) {
        budget.left--;
      }
      result = verifyCertificateSignature(
        walked.signed,
        walked.spkiDer,
        walked.keyAlgorithmOid,
      );
    }
    verified = result === true;
    couldNotCheck = result === undefined;
  }
  let unverified = false;
  if (selfIssued && !verified && couldNotCheck) {
    // Self-issued: the AKI is absent or equals the SKI.
    const keyIdsChain =
      !walked.authorityKeyId || walked.authorityKeyId === walked.subjectKeyId;
    if (keyIdsChain) {
      unverified = true;
    }
  }
  record.selfIssued = selfIssued;
  if (verified || unverified) {
    record.selfSigned = true;
    record.selfSignedUnverified = unverified && !verified ? true : undefined;
  } else {
    record.selfSigned = false;
  }
  if (record.selfSigned) {
    record.role = record.isCA || record.version === 1 ? "root" : "leaf";
  } else if (record.isCA) {
    record.role = "intermediate";
  } else {
    record.role = "leaf";
  }
}

/**
 * Pairwise issuer linking over records parsed in one collection
 * (`certRecordFromDer` output). A verified edge needs the signature to check;
 * an uncheckable signature over chained names and key identifiers goes to
 * issuersUnverified. A certificate seen more than once is linked once and
 * its other sightings get the same result. Capped at ISSUER_LINK_LIMIT
 * certificates and ISSUER_VERIFY_LIMIT signature checks; past either cap the
 * remaining records stay unlinked.
 *
 * @param {object[]} records records from certRecordFromDer
 * @param {{left: number}} [budget] checks left for this collection
 */
export function linkFallbackIssuers(records, budget = createVerifyBudget()) {
  const parsed = records.filter((record) => record?.walked);
  if (parsed.length > ISSUER_LINK_LIMIT) {
    return;
  }
  // One record per certificate: another sighting of the same DER is neither
  // another candidate issuer nor another child to check.
  const firstBySha = new Map();
  for (const record of parsed) {
    if (!firstBySha.has(record.certSha256)) {
      firstBySha.set(record.certSha256, record);
    }
  }
  const parentsBySubject = new Map();
  for (const record of firstBySha.values()) {
    const subject = record.walked.subjectDer.toString("hex");
    if (!parentsBySubject.has(subject)) {
      parentsBySubject.set(subject, []);
    }
    parentsBySubject.get(subject).push(record);
  }
  let budgetSpent = false;
  for (const child of firstBySha.values()) {
    const verified = [];
    const unverified = [];
    const candidates =
      parentsBySubject.get(child.walked.issuerDer.toString("hex")) || [];
    for (const parent of candidates) {
      if (parent === child) {
        continue;
      }
      const keyIdsChain =
        !child.walked.authorityKeyId ||
        !parent.walked.subjectKeyId ||
        child.walked.authorityKeyId === parent.walked.subjectKeyId;
      if (!keyIdsChain) {
        // checkIssued() rejects mismatched key identifiers too.
        continue;
      }
      if (budget.left <= 0) {
        budgetSpent = true;
        break;
      }
      budget.left--;
      const result = verifyCertificateSignature(
        child.walked.signed,
        parent.walked.spkiDer,
        parent.walked.keyAlgorithmOid,
      );
      const signatureOk = result === true;
      const threw = result === undefined;
      if (signatureOk) {
        verified.push(parent.certSha256);
      } else if (threw && !child.selfIssued) {
        // Only a signature the runtime cannot check lands here; one that was
        // checked and failed means "not signed by this key" and is dropped.
        unverified.push(parent.spkiSha256);
      }
    }
    if (budgetSpent) {
      // As past ISSUER_LINK_LIMIT: this child and the ones after it stay
      // unlinked rather than carrying a partial answer.
      thoughtLog(
        `Issuer linking stopped after ${ISSUER_VERIFY_LIMIT} signature checks; the remaining certificates of this collection are left unlinked.`,
      );
      break;
    }
    child.issuers = verified.sort();
    child.fallbackUnverifiedIssuerSpkis = sortedUnique(unverified);
  }
  for (const record of parsed) {
    const first = firstBySha.get(record.certSha256);
    if (record !== first && Array.isArray(first.issuers)) {
      record.issuers = [...first.issuers];
      record.fallbackUnverifiedIssuerSpkis = [
        ...first.fallbackUnverifiedIssuerSpkis,
      ];
    }
  }
}

// The key type on cdx:crypto:algorithm comes from the key OID whichever
// producer read the certificate, so the plugin and the Node reader agree. An
// EC key whose curve neither producer stated keeps the plugin's name, which
// tells SM2 apart from ECDSA.
function certificateKeyType(record) {
  if (record.keyAlgorithmOid === "1.2.840.10045.2.1" && !record.keyCurveOid) {
    return record.algorithm || "ECDSA";
  }
  return (
    publicKeyType({
      oid: record.keyAlgorithmOid,
      curveOid: record.keyCurveOid,
    }) || record.algorithm
  );
}

/**
 * Relativise a host path against a scan root so producers agree on
 * locations: `/tmp/x/rootfs/etc/ssl` with root `/tmp/x/rootfs` becomes
 * `/etc/ssl`.
 *
 * @param {string} location host or already-relative path
 * @param {string} [root] scan root to strip
 * @returns {string} normalised container-style path
 */
export function containerRelativePath(location, root) {
  if (typeof location !== "string" || !location) {
    return undefined;
  }
  let normalized = location.replace(/\\/g, "/");
  if (root) {
    let cleanedRoot = root.replace(/\\/g, "/");
    let end = cleanedRoot.length;
    while (end > 1 && cleanedRoot[end - 1] === "/") {
      end--;
    }
    cleanedRoot = cleanedRoot.slice(0, end);
    const rootPrefix = `${cleanedRoot}/`;
    if (normalized.startsWith(rootPrefix)) {
      normalized = normalized.slice(rootPrefix.length - 1);
    }
  }
  if (!normalized.startsWith("/")) {
    normalized = `/${normalized}`;
  }
  return normalized;
}

function mergeRecords(existing, incoming, seenLocations) {
  // A certificate trusted in one file and revoked in another is revoked.
  if (incoming.knownHostsMarker === "revoked") {
    existing.knownHostsMarker = "revoked";
  }
  const fieldNames = [
    "spkiSha256",
    "spkiSha256Base64",
    "subject",
    "issuer",
    "serialHex",
    "version",
    "isCA",
    "selfSigned",
    "role",
    "pathLen",
    "subjectKeyId",
    "authorityKeyId",
    "notValidBefore",
    "notValidAfter",
    "fileExtension",
    "keyName",
    "keyBits",
    "keyCurveOid",
    "keyAlgorithmOid",
    "signatureAlgorithm",
    "signatureAlgorithmOid",
    "keyUsage",
    "extKeyUsage",
    "dnsNames",
    "ocspServers",
    "issuingCertificateUrls",
    "crlDistributionPoints",
    "policyOids",
    "hasNameConstraints",
    "trustAcceptedPurposes",
    "trustRejectedPurposes",
    "hostStores",
    "algorithm",
    "keyStrength",
    "trustDomain",
    "parseIssues",
    "rsaPublicExponent",
    "name",
    "blobOnly",
    "keyFormat",
    "certificateFormat",
    "sshCertificateType",
    "sshKeyId",
    "sshPrincipals",
    "sshPrincipalCount",
    "neverExpires",
    "signerKey",
  ];
  for (const fieldName of fieldNames) {
    if (
      existing[fieldName] === undefined &&
      incoming[fieldName] !== undefined
    ) {
      existing[fieldName] = incoming[fieldName];
    }
  }
  if (
    existing.selfSignedUnverified === undefined &&
    incoming.selfSignedUnverified
  ) {
    existing.selfSignedUnverified = incoming.selfSignedUnverified;
  }
  if (existing.issuers === undefined && Array.isArray(incoming.issuers)) {
    existing.issuers = incoming.issuers;
  } else if (
    Array.isArray(existing.issuers) &&
    Array.isArray(incoming.issuers)
  ) {
    existing.issuers = sortedUnique(existing.issuers.concat(incoming.issuers));
  }
  if (Array.isArray(incoming.fallbackUnverifiedIssuerSpkis)) {
    existing.fallbackUnverifiedIssuerSpkis = sortedUnique(
      (existing.fallbackUnverifiedIssuerSpkis || []).concat(
        incoming.fallbackUnverifiedIssuerSpkis,
      ),
    );
  }
  if (Array.isArray(incoming.issuersUnverified)) {
    existing.issuersUnverified = sortedUnique(
      (existing.issuersUnverified || []).concat(incoming.issuersUnverified),
    );
  }
  // A certificate copied into several Secrets keeps every name. The set is
  // carried between merges, so many Secrets sharing one stay linear.
  const secretNames = secretNamesOfRecord(incoming);
  if (secretNames.length) {
    existing.k8sSecretNames ||= new Set(secretNamesOfRecord(existing));
    for (const name of secretNames) {
      existing.k8sSecretNames.add(name);
    }
  }
  // Insertion order is preserved (deduplicated): the report's "first"
  // sourceType stays the first.
  existing.sourceTypes = [
    ...new Set((existing.sourceTypes || []).concat(incoming.sourceTypes || [])),
  ];
  for (const occurrence of incoming.occurrences) {
    if (!seenLocations.has(occurrence.location)) {
      existing.occurrences.push(occurrence);
      seenLocations.add(occurrence.location);
    }
  }
  // A certificate one reader could not read and another could is readable.
  if (existing.readable === false && incoming.readable !== false) {
    existing.readable = undefined;
  }
  if (!existing.hashes?.length && incoming.hashes?.length) {
    existing.hashes = incoming.hashes;
  }
  // File digests describe one file; a certificate merged across producers
  // with several locations carries none.
  if (existing.hashes?.length && existing.occurrences.length > 1) {
    delete existing.hashes;
  }
}

function buildCertificateExtensions(record) {
  if (
    record.role === undefined &&
    !record.keyUsage?.length &&
    !record.extKeyUsage?.length
  ) {
    return undefined;
  }
  const extensions = [];
  // Extensions are only emitted when the certificate can carry them and the
  // producer observed the constraint positively: a v1 certificate has no
  // extensions at all (RFC 5280 section 4.1.2.1), and "not a CA" is not the
  // same statement as "basicConstraints says CA:FALSE".
  const isCA =
    record.role === "root" || record.role === "intermediate" || record.isCA;
  if (record.version !== 1 && isCA) {
    // RFC 5280 section 4.2.1.9.
    let value = "CA:TRUE";
    if (Number.isInteger(record.pathLen)) {
      value += `, pathlen:${record.pathLen}`;
    }
    extensions.push({
      commonExtensionName: "basicConstraints",
      commonExtensionValue: value,
    });
  }
  if (record.keyUsage?.length) {
    // RFC 5280 section 4.2.1.3 names.
    extensions.push({
      commonExtensionName: "keyUsage",
      commonExtensionValue: record.keyUsage.join(","),
    });
  }
  if (record.extKeyUsage?.length) {
    // RFC 5280 section 4.2.1.12; unknown purposes keep their dotted OID.
    extensions.push({
      commonExtensionName: "extendedKeyUsage",
      commonExtensionValue: record.extKeyUsage.join(","),
    });
  }
  if (record.subjectKeyId) {
    extensions.push({
      commonExtensionName: "subjectKeyIdentifier",
      commonExtensionValue: record.subjectKeyId,
    });
  }
  if (record.authorityKeyId) {
    extensions.push({
      commonExtensionName: "authorityKeyIdentifier",
      commonExtensionValue: record.authorityKeyId,
    });
  }
  // RFC 5280 sections 4.2.1.13 and 4.2.2.1. The URLs are text chosen by the
  // issuer and may carry a userinfo or a signed query string, so they are
  // emitted without either.
  const aia = [];
  for (const url of record.issuingCertificateUrls || []) {
    aia.push(`caIssuers=${sanitizeBomUrl(url)}`);
  }
  for (const url of record.ocspServers || []) {
    aia.push(`ocsp=${sanitizeBomUrl(url)}`);
  }
  if (aia.length) {
    extensions.push({
      commonExtensionName: "authorityInformationAccess",
      commonExtensionValue: aia.join("; "),
    });
  }
  if (record.crlDistributionPoints?.length) {
    extensions.push({
      commonExtensionName: "crlDistributionPoints",
      commonExtensionValue: record.crlDistributionPoints
        .map((url) => sanitizeBomUrl(url))
        .join(" "),
    });
  }
  if (record.policyOids?.length) {
    extensions.push({
      commonExtensionName: "certificatePolicies",
      commonExtensionValue: record.policyOids.join(","),
    });
  }
  if (record.role === "leaf" && record.dnsNames?.length) {
    const shown = record.dnsNames.slice(0, SAN_DISPLAY_LIMIT);
    const suffix =
      record.dnsNames.length > SAN_DISPLAY_LIMIT
        ? ` +${record.dnsNames.length - SAN_DISPLAY_LIMIT} more`
        : "";
    extensions.push({
      commonExtensionName: "subjectAlternativeName",
      commonExtensionValue: `${shown.join(", ")}${suffix}`,
    });
  }
  if (record.hasNameConstraints) {
    extensions.push({
      customExtensionName: "nameConstraints",
      customExtensionValue: "present",
    });
  }
  return extensions.length ? extensions : undefined;
}

function certificateComponent(
  record,
  issuerSpkis,
  unverifiedIssuerSpkis,
  publicKeyRef,
) {
  const name = record.name || "certificate";
  const ref = certificateBomRef(name, record.certSha256);
  const occurrences = record.occurrences
    .slice()
    .sort((left, right) => left.location.localeCompare(right.location));
  const extensions = buildCertificateExtensions(record);
  const signatureAlgorithmRef = canonicalAlgorithm({
    oid: record.signatureAlgorithmOid,
    role: "signature",
  })?.bomRef;
  const relatedAssets = [
    ...(publicKeyRef ? [{ type: "publicKey", ref: publicKeyRef }] : []),
    ...(signatureAlgorithmRef && record.signatureAlgorithm
      ? [{ type: "algorithm", ref: signatureAlgorithmRef }]
      : []),
  ];
  const properties = [
    ...(record.spkiSha256
      ? [
          prop(
            record.blobOnly
              ? "cdx:crypto:keyBlobSha256"
              : "cdx:crypto:spkiSha256",
            record.spkiSha256,
          ),
        ]
      : []),
    ...(record.sshCertificateType
      ? [prop("cdx:crypto:ssh:certificateType", record.sshCertificateType)]
      : []),
    ...(record.sshKeyId ? [prop("cdx:crypto:ssh:keyId", record.sshKeyId)] : []),
    ...(record.sshPrincipals || []).map((name) =>
      prop("cdx:crypto:ssh:principal", name),
    ),
    ...(record.sshPrincipalCount === undefined
      ? []
      : [prop("cdx:crypto:ssh:principalCount", record.sshPrincipalCount)]),
    ...(record.knownHostsMarker
      ? [prop("cdx:crypto:ssh:knownHostsMarker", record.knownHostsMarker)]
      : []),
    ...(record.neverExpires
      ? [prop("cdx:crypto:ssh:certificateNeverExpires", "true")]
      : []),
    prop("cdx:crypto:fingerprint", record.certSha256),
    ...(record.role ? [prop("cdx:crypto:certRole", record.role)] : []),
    ...(record.selfSigned === undefined
      ? []
      : [prop("cdx:crypto:selfSigned", record.selfSigned)]),
    ...(record.selfSignedUnverified
      ? [prop("cdx:crypto:selfSignedUnverified", true)]
      : []),
    ...(record.isCA === undefined
      ? []
      : [prop("cdx:crypto:isCA", record.isCA)]),
    ...(Number.isInteger(record.pathLen)
      ? [prop("cdx:crypto:pathLen", record.pathLen)]
      : []),
    ...(record.subjectKeyId
      ? [prop("cdx:crypto:subjectKeyId", record.subjectKeyId)]
      : []),
    ...(record.authorityKeyId
      ? [prop("cdx:crypto:authorityKeyId", record.authorityKeyId)]
      : []),
    ...issuerSpkis.map((spki) => prop("cdx:crypto:issuerSpkiSha256", spki)),
    ...unverifiedIssuerSpkis.map((spki) =>
      prop("cdx:crypto:unverifiedIssuerSpkiSha256", spki),
    ),
    ...(record.signatureAlgorithm
      ? [prop("cdx:crypto:signatureAlgorithm", record.signatureAlgorithm)]
      : []),
    ...(record.signatureAlgorithmOid
      ? [prop("cdx:crypto:signatureAlgorithmOid", record.signatureAlgorithmOid)]
      : []),
    ...(record.keyAlgorithmOid
      ? [prop("cdx:crypto:publicKeyAlgorithmOid", record.keyAlgorithmOid)]
      : []),
    ...(record.keyParameterSet
      ? [prop("cdx:crypto:parameterSet", record.keyParameterSet)]
      : []),
    ...(record.trustAcceptedPurposes?.length
      ? [
          prop(
            "cdx:crypto:trustAcceptedPurposes",
            record.trustAcceptedPurposes.join(","),
          ),
        ]
      : []),
    ...(record.trustRejectedPurposes?.length
      ? [
          prop(
            "cdx:crypto:trustRejectedPurposes",
            record.trustRejectedPurposes.join(","),
          ),
        ]
      : []),
    ...(record.hostStores?.length
      ? [prop("cdx:crypto:hostStore", record.hostStores.join(","))]
      : []),
    ...(certificateKeyType(record)
      ? [prop("cdx:crypto:algorithm", certificateKeyType(record))]
      : []),
    ...(record.keyStrength
      ? [prop("cdx:crypto:keyStrength", record.keyStrength)]
      : []),
    ...(record.trustDomain
      ? [prop("cdx:crypto:trustDomain", record.trustDomain)]
      : []),
    ...secretNamesOfRecord(record).map((name) =>
      prop("cdx:crypto:k8sSecretName", name),
    ),
    ...(record.parseIssues?.length
      ? [
          prop(
            "cdx:crypto:parseIssues",
            [...record.parseIssues].sort().join(","),
          ),
        ]
      : []),
    ...(record.readable === false
      ? [prop("cdx:crypto:certificateReadable", "false")]
      : []),
    ...sourceTypeProperties(record.sourceTypes),
    ...(occurrences.length
      ? [prop("internal:SrcFile", srcFileOfLocation(occurrences[0].location))]
      : []),
  ];
  const component = {
    "bom-ref": ref,
    name,
    type: "cryptographic-asset",
    version: record.certSha256,
    // An unreadable entry has nothing but its digest: the SHA-256 of the
    // entry (PEM block text or container bytes), not of a file.
    ...(record.readable === false
      ? { hashes: [{ alg: "SHA-256", content: record.certSha256 }] }
      : record.hashes?.length
        ? { hashes: record.hashes }
        : {}),
    description: record.subject || occurrences[0]?.location,
    cryptoProperties: {
      assetType: "certificate",
      algorithmProperties: {
        executionEnvironment: "unknown",
        implementationPlatform: "unknown",
      },
      certificateProperties: {
        ...(record.serialHex ? { serialNumber: record.serialHex } : {}),
        ...(record.subject ? { subjectName: record.subject } : {}),
        ...(record.issuer ? { issuerName: record.issuer } : {}),
        ...(record.notValidBefore
          ? { notValidBefore: record.notValidBefore }
          : {}),
        ...(record.notValidAfter
          ? { notValidAfter: record.notValidAfter }
          : {}),
        certificateFormat: record.certificateFormat || "X.509",
        ...(record.fileExtension
          ? { certificateFileExtension: record.fileExtension }
          : {}),
        fingerprint: { alg: "SHA-256", content: record.certSha256 },
        ...(relatedAssets.length
          ? { relatedCryptographicAssets: relatedAssets }
          : {}),
      },
    },
    ...(occurrences.length
      ? {
          evidence: {
            occurrences: occurrences.map(({ location }) => ({ location })),
          },
        }
      : {}),
    properties,
  };
  if (extensions?.length) {
    component.cryptoProperties.certificateProperties.certificateExtensions =
      extensions;
  }
  return component;
}

// Whether every sighting states keyUsage with keyAgreement and no sighting
// states a signing bit. A sighting without a keyUsage fact counts as
// signing-capable, so one such sighting breaks the count.
function sightingsAreAgreementOnly(sightings) {
  return (
    sightings.length > 0 &&
    sightings.every((signal) => signal?.agreement && !signal.signing)
  );
}

// The name of a public-key component: a key seen only under agreement-only
// sightings is renamed from its ECDSA table name to its ECDH family (issue
// 5016), and the ref follows the name. Every other key keeps its table
// name. The count reads the per-sighting signals, not the union of usages,
// so it says the same thing whichever order the certificates arrived in.
function publicKeyKeyNameOf(keyRecord) {
  const keyName = keyRecord.keyName || "public-key";
  if (
    sightingsAreAgreementOnly(keyRecord.usageSightings || []) &&
    String(keyName).startsWith("ECDSA-")
  ) {
    return `ECDH-${keyName.slice(6)}`;
  }
  return keyName;
}

function publicKeyComponent(keyRecord) {
  const keyName = publicKeyKeyNameOf(keyRecord);
  const ref = publicKeyBomRef(keyName, keyRecord.spkiSha256);
  const algorithmRef = keyAlgorithmIdentity(keyRecord)?.bomRef;
  const occurrences = keyRecord.occurrences
    .slice()
    .sort((left, right) => left.location.localeCompare(right.location));
  const parseIssues = keyRecord.parseIssues?.size
    ? [...keyRecord.parseIssues].sort()
    : [];
  // The encoding the component names: SPKI when a certificate (or an SPKI
  // file) holds the key, since that is the form the bom-ref hashes.
  const formats = keyRecord.formats?.size ? [...keyRecord.formats].sort() : [];
  const format = formats.includes("SPKI") ? "SPKI" : formats[0] || "SPKI";
  const properties = [
    prop(
      keyRecord.blobOnly ? "cdx:crypto:keyBlobSha256" : "cdx:crypto:spkiSha256",
      keyRecord.spkiSha256,
    ),
    ...(keyRecord.spkiSha256Base64
      ? [prop("cdx:crypto:spkiSha256Base64", keyRecord.spkiSha256Base64)]
      : []),
    ...(keyRecord.keyAlgorithmOid
      ? [prop("cdx:crypto:publicKeyAlgorithmOid", keyRecord.keyAlgorithmOid)]
      : []),
    ...(keyRecord.rsaPublicExponent
      ? [prop("cdx:crypto:rsaPublicExponent", keyRecord.rsaPublicExponent)]
      : []),
    ...(keyRecord.keyParameterSet
      ? [prop("cdx:crypto:parameterSet", keyRecord.keyParameterSet)]
      : []),
    ...(parseIssues.length
      ? [prop("cdx:crypto:parseIssues", parseIssues.join(","))]
      : []),
    ...(keyRecord.keyFileFormats?.size
      ? [
          prop(
            "cdx:crypto:keyFileFormats",
            [...keyRecord.keyFileFormats].sort().join(","),
          ),
        ]
      : []),
    ...sourceTypeProperties(keyRecord.sourceTypes || [keyRecord.sourceType]),
    ...[...(keyRecord.knownHostsMarkers || [])]
      .sort()
      .map((marker) => prop("cdx:crypto:ssh:knownHostsMarker", marker)),
  ];
  // A pure post-quantum key carries no size: its OID states the parameter
  // set, and the FIPS key sizes are not comparable. A composite key keeps
  // its classical size.
  const isPostQuantum =
    keyAlgorithmIdentity(keyRecord)?.kind !== "composite" &&
    isPostQuantumAlgorithmOid(keyRecord.keyAlgorithmOid);
  return {
    "bom-ref": ref,
    name: keyName,
    type: "cryptographic-asset",
    version: keyRecord.spkiSha256,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        ...(!isPostQuantum && Number.isInteger(keyRecord.keyBits)
          ? { size: keyRecord.keyBits }
          : {}),
        format,
        fingerprint: { alg: "SHA-256", content: keyRecord.spkiSha256 },
        ...(keyRecord.subjectKeyId && !keyRecord.pin
          ? { id: keyRecord.subjectKeyId }
          : {}),
        ...(algorithmRef ? { algorithmRef } : {}),
      },
    },
    ...(occurrences.length
      ? {
          evidence: {
            occurrences: occurrences.map(({ location }) => ({ location })),
          },
        }
      : {}),
    properties,
  };
}

// The algorithm component of one canonical identity: the name, ref and
// every identity-decided algorithmProperties field come from
// canonicalAlgorithm, and the occurrences of the certificates and key files
// that carry the identity are attached by the collector.
function algorithmComponent(identity) {
  return {
    "bom-ref": identity.bomRef,
    name: identity.name,
    type: "cryptographic-asset",
    cryptoProperties: {
      assetType: "algorithm",
      oid: identity.oid,
      algorithmProperties: {
        ...(identity.algorithmFamily
          ? { algorithmFamily: identity.algorithmFamily }
          : {}),
        ...(identity.primitive ? { primitive: identity.primitive } : {}),
        ...(identity.parameterSetIdentifier
          ? { parameterSetIdentifier: identity.parameterSetIdentifier }
          : {}),
        ...(identity.nistQuantumSecurityLevel !== undefined
          ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
          : {}),
        ...(identity.classicalSecurityLevel !== undefined
          ? { classicalSecurityLevel: identity.classicalSecurityLevel }
          : {}),
        ...(identity.ellipticCurve
          ? { ellipticCurve: identity.ellipticCurve }
          : {}),
      },
    },
    properties: [],
  };
}

/**
 * Collects certificate records from any producer, deduplicates them by
 * certificate SHA-256 and builds the shared component model: one certificate
 * component per certificate, one public-key component per SPKI, algorithm
 * components, and verified issuer `dependsOn` edges.
 */
export class CertificateCollector {
  constructor() {
    this.recordsBySha = new Map();
    // Seen occurrence locations per merged certificate, kept between merges
    // so a certificate found in many files (the same TLS secret in thousands
    // of manifests) deduplicates in linear, not quadratic, time.
    this.locationsBySha = new Map();
    this.pins = [];
    this.publicKeys = [];
    // The algorithm identities of private-key files, each with the location
    // it was read from; they join the shared algorithm components in build.
    this.privateKeyIdentities = [];
  }

  addRecord(record) {
    if (!record?.certSha256) {
      return;
    }
    const existing = this.recordsBySha.get(record.certSha256);
    if (existing) {
      let seenLocations = this.locationsBySha.get(record.certSha256);
      if (!seenLocations) {
        seenLocations = new Set(
          existing.occurrences.map((occ) => occ.location),
        );
        this.locationsBySha.set(record.certSha256, seenLocations);
      }
      mergeRecords(existing, record, seenLocations);
    } else {
      this.recordsBySha.set(record.certSha256, record);
    }
  }

  addRecords(records) {
    for (const record of records || []) {
      this.addRecord(record);
    }
  }

  addTrustInspectorMaterials(materials, context) {
    // One certificate material is one certificate entry, so the number of
    // materials that list a path is the number of certificates in that file.
    const certificatesInFile = new Map();
    for (const material of materials || []) {
      if (material?.kind === "certificate") {
        for (const path of new Set(materialPaths(material))) {
          certificatesInFile.set(path, (certificatesInFile.get(path) || 0) + 1);
        }
      }
    }
    for (const material of materials || []) {
      this.addRecord(
        certRecordFromTrustInspector(material, {
          ...context,
          certificatesInFile,
        }),
      );
    }
  }

  /**
   * Add a key found in a public key file (see {@link publicKeyRecordsFromEntries}).
   * It becomes the same public-key component a certificate's key becomes, so
   * a key seen in both places is one component with every occurrence.
   *
   * @param {object} keyRecord one record from publicKeyRecordsFromEntries
   */
  addPublicKey(keyRecord) {
    if (keyRecord?.certSha256) {
      this.addRecord(keyRecord);
    } else if (keyRecord?.spkiSha256) {
      this.publicKeys.push(keyRecord);
    }
  }

  /**
   * Add the algorithm identity of a private-key file (see
   * {@link privateKeyFileIdentity}). It becomes the same algorithm component
   * the key's certificate and public key name, so a private key links to the
   * algorithm it holds even when no public half of the key was read.
   *
   * @param {object} identity a canonicalAlgorithm identity
   * @param {string} location the file the key was read from
   */
  addPrivateKeyIdentity(identity, location) {
    if (identity?.bomRef && location) {
      this.privateKeyIdentities.push({ identity, location });
    }
  }

  /**
   * Add the algorithm identity a key file names, whatever kind of key it
   * holds: a private key (addPrivateKeyIdentity) or a public key such as an
   * OpenPGP one, whose algorithmRef must resolve to the component this
   * collector builds.
   *
   * @param {object} identity a canonicalAlgorithm identity
   * @param {string} location the file the key was read from
   */
  addAlgorithmIdentity(identity, location) {
    this.addPrivateKeyIdentity(identity, location);
  }

  addPin({ spkiSha256, location }) {
    const normalized = toLowerHex(spkiSha256);
    if (normalized && location) {
      this.pins.push({ spkiSha256: normalized, location });
    }
  }

  /**
   * Build the shared model. Deterministic: components and dependency lists
   * are sorted, and no map iteration order reaches the output.
   *
   * @returns {{components: object[], dependencies: object[]}}
   */
  build() {
    const records = [...this.recordsBySha.values()];
    const bySha = this.recordsBySha;
    const components = [];
    const dependencies = [];
    const publicKeyRecords = new Map();
    // Seen occurrence locations per public key, so a key shared by many
    // certificates (a CA key every observed server presented) deduplicates
    // in linear, not quadratic, time.
    const keyRecordLocations = new Map();
    // One algorithm identity per (OID, parameter set), with the
    // occurrences of every certificate and key file that carries it. A
    // certificate the DER walk read knows the curve OID and the key size; a
    // report knows the key name, which names the curve for EC keys, so both
    // land on the same identity.
    const algorithmIdentities = new Map();
    // usageSignal is the keyUsage fact of the records that carry the
    // identity. The family decision reads every sighting, so agreement
    // counts sightings that state keyAgreement: a sighting without a
    // keyUsage fact states no use, which leaves signing open and the key
    // in its signing family.
    const addAlgorithmIdentity = (identity, occurrences, usageSignal) => {
      if (!identity) {
        return;
      }
      let existing = algorithmIdentities.get(identity.identityKey);
      if (!existing) {
        existing = {
          identity,
          occurrences: [],
          usageSignal: { signing: false, sightings: 0, agreementSightings: 0 },
        };
        algorithmIdentities.set(identity.identityKey, existing);
      }
      existing.usageSignal.sightings += 1;
      if (usageSignal?.agreement) {
        existing.usageSignal.agreementSightings += 1;
      }
      if (usageSignal?.signing) {
        existing.usageSignal.signing = true;
      }
      const seen = new Set(existing.occurrences);
      for (const occurrence of occurrences) {
        if (!seen.has(occurrence)) {
          seen.add(occurrence);
          existing.occurrences.push(occurrence);
        }
      }
    };
    const mergeKey = (record) => {
      let keyRecord = publicKeyRecords.get(record.spkiSha256);
      if (!keyRecord) {
        keyRecord = {
          spkiSha256: record.spkiSha256,
          spkiSha256Base64: record.spkiSha256Base64,
          keyName: record.keyName,
          keyBits: record.keyBits,
          keyCurveOid: record.keyCurveOid,
          keyAlgorithmOid: record.keyAlgorithmOid,
          rsaPublicExponent: record.rsaPublicExponent,
          subjectKeyId: record.subjectKeyId,
          blobOnly: record.blobOnly,
          sourceType: record.keySourceType || "certificate",
          sourceTypes: [],
          formats: new Set(),
          keyFileFormats: new Set(),
          parseIssues: new Set(),
          knownHostsMarkers: new Set(),
          occurrences: [],
        };
        publicKeyRecords.set(record.spkiSha256, keyRecord);
        keyRecordLocations.set(record.spkiSha256, new Set());
      }
      const sourceType = record.keySourceType || "certificate";
      if (!keyRecord.sourceTypes.includes(sourceType)) {
        keyRecord.sourceTypes.push(sourceType);
      }
      keyRecord.formats.add(record.keyFormat || "SPKI");
      if (record.keyFormat) {
        keyRecord.keyFileFormats.add(record.keyFormat);
      }
      for (const issue of record.keyParseIssues || []) {
        keyRecord.parseIssues.add(issue);
      }
      if (record.knownHostsMarker) {
        keyRecord.knownHostsMarkers ||= new Set();
        keyRecord.knownHostsMarkers.add(record.knownHostsMarker);
      }
      if (!keyRecord.keyName && record.keyName) {
        keyRecord.keyName = record.keyName;
      }
      if (keyRecord.keyBits === undefined && record.keyBits !== undefined) {
        keyRecord.keyBits = record.keyBits;
      }
      if (!keyRecord.keyCurveOid && record.keyCurveOid) {
        keyRecord.keyCurveOid = record.keyCurveOid;
      }
      if (!keyRecord.keyAlgorithmOid && record.keyAlgorithmOid) {
        keyRecord.keyAlgorithmOid = record.keyAlgorithmOid;
      }
      if (!keyRecord.rsaPublicExponent && record.rsaPublicExponent) {
        keyRecord.rsaPublicExponent = record.rsaPublicExponent;
      }
      // The set a stateful key states in its key body refines the
      // algorithm identity the component points at.
      if (!keyRecord.keyParameterSet && record.keyParameterSet) {
        keyRecord.keyParameterSet = record.keyParameterSet;
      }
      if (!keyRecord.subjectKeyId && record.subjectKeyId) {
        keyRecord.subjectKeyId = record.subjectKeyId;
      }
      if (!keyRecord.spkiSha256Base64 && record.spkiSha256Base64) {
        keyRecord.spkiSha256Base64 = record.spkiSha256Base64;
      }
      const seenLocations = keyRecordLocations.get(record.spkiSha256);
      for (const occurrence of record.occurrences) {
        if (!seenLocations.has(occurrence.location)) {
          seenLocations.add(occurrence.location);
          keyRecord.occurrences.push(occurrence);
        }
      }
      if (record.keyAlgorithmOid) {
        keyRecord.keyUsage ||= [];
        for (const usage of record.keyUsage || []) {
          if (!keyRecord.keyUsage.includes(usage)) {
            keyRecord.keyUsage.push(usage);
          }
        }
        // Each sighting contributes the usage fact of its own certificate,
        // not the union the merged record carries: the union makes the
        // family depend on which certificate was merged first (issue
        // 5016). A sighting without a keyUsage fact contributes no signal,
        // which counts as signing-capable.
        const sightingSignal = keyUsageSignalOf(record);
        keyRecord.usageSightings ||= [];
        keyRecord.usageSightings.push(sightingSignal);
        const keyIdentity =
          keyAlgorithmIdentity(keyRecord) || keyAlgorithmIdentity(record);
        addAlgorithmIdentity(
          keyIdentity,
          keyRecord.occurrences.map((occurrence) => occurrence.location),
          sightingSignal,
        );
      }
    };
    // Certificates merge before key files, so the name, and with it the
    // bom-ref, comes from the certificate when there is one.
    for (const record of records) {
      if (record.spkiSha256) {
        mergeKey(record);
      }
      if (record.signatureAlgorithmOid) {
        addAlgorithmIdentity(
          canonicalAlgorithm({
            oid: record.signatureAlgorithmOid,
            role: "signature",
          }),
          record.occurrences.map((occurrence) => occurrence.location),
        );
      }
    }
    for (const keyFileRecord of this.publicKeys) {
      mergeKey(keyFileRecord);
    }
    // The identities of private-key files join the shared algorithm
    // components with an occurrence of the file each was read from.
    for (const { identity, location } of this.privateKeyIdentities) {
      addAlgorithmIdentity(identity, [location]);
    }
    for (const pin of this.pins) {
      let keyRecord = publicKeyRecords.get(pin.spkiSha256);
      if (!keyRecord) {
        keyRecord = {
          spkiSha256: pin.spkiSha256,
          sourceType: "pin",
          sourceTypes: [],
          pin: true,
          occurrences: [],
        };
        publicKeyRecords.set(pin.spkiSha256, keyRecord);
        keyRecordLocations.set(pin.spkiSha256, new Set());
      }
      keyRecord.pin = true;
      keyRecord.sourceType = "pin";
      if (!keyRecord.sourceTypes.includes("pin")) {
        keyRecord.sourceTypes.push("pin");
      }
      const seenLocations = keyRecordLocations.get(pin.spkiSha256);
      if (!seenLocations.has(pin.location)) {
        seenLocations.add(pin.location);
        keyRecord.occurrences.push({ location: pin.location });
      }
    }
    const publicKeyRefs = new Map(
      [...publicKeyRecords.values()].map((keyRecord) => [
        keyRecord.spkiSha256,
        publicKeyBomRef(publicKeyKeyNameOf(keyRecord), keyRecord.spkiSha256),
      ]),
    );
    for (const record of records) {
      const issuerSpkis = [];
      const unverifiedSpkis = [];
      for (const issuerSha of record.issuers || []) {
        const issuer = bySha.get(issuerSha);
        if (issuer?.spkiSha256) {
          issuerSpkis.push(issuer.spkiSha256);
        }
      }
      for (const issuerSha of record.issuersUnverified || []) {
        const issuer = bySha.get(issuerSha);
        if (issuer?.spkiSha256) {
          unverifiedSpkis.push(issuer.spkiSha256);
        }
      }
      unverifiedSpkis.push(...(record.fallbackUnverifiedIssuerSpkis || []));
      // The CA of an SSH certificate is a key, not a certificate.
      const signer = record.signerKey;
      const signerProperties = [];
      if (signer?.verified !== false) {
        const unchecked = signer?.verified === undefined;
        if (signer && !signer.blobOnly) {
          (unchecked ? unverifiedSpkis : issuerSpkis).push(signer.hash);
        } else if (signer) {
          signerProperties.push(
            prop(
              unchecked
                ? "cdx:crypto:unverifiedIssuerKeyBlobSha256"
                : "cdx:crypto:issuerKeyBlobSha256",
              signer.hash,
            ),
          );
        }
      }
      components.push(
        certificateComponent(
          record,
          sortedUnique(issuerSpkis),
          sortedUnique(unverifiedSpkis),
          record.spkiSha256 ? publicKeyRefs.get(record.spkiSha256) : undefined,
        ),
      );
      components.at(-1).properties.push(...signerProperties);
      const issuerRefs = sortedUnique([
        ...(record.issuers || [])
          .map((issuerSha) => bySha.get(issuerSha))
          .filter((issuer) => issuer)
          .map((issuer) =>
            certificateBomRef(issuer.name || "certificate", issuer.certSha256),
          ),
        ...(signer?.verified === true ? [publicKeyRefs.get(signer.hash)] : []),
      ]);
      if (issuerRefs.length) {
        dependencies.push({
          ref: certificateBomRef(
            record.name || "certificate",
            record.certSha256,
          ),
          dependsOn: issuerRefs,
        });
      }
    }
    for (const keyRecord of publicKeyRecords.values()) {
      components.push(publicKeyComponent(keyRecord));
    }
    for (const {
      identity,
      occurrences,
      usageSignal,
    } of algorithmIdentities.values()) {
      const component = algorithmComponent(identity);
      // Every sighting of an id-ecPublicKey key states key agreement and
      // none states a signing use: the key is an ECDH key, not a signing
      // one. A sighting without a keyUsage fact counts as
      // signing-capable, so one agreement-only certificate next to a
      // certificate that states no use keeps the signing name. The family
      // helper renames the component from the function; the key identity,
      // the OID plus the curve, stays one component.
      if (
        usageSignal.sightings > 0 &&
        usageSignal.sightings === usageSignal.agreementSightings &&
        !usageSignal.signing
      ) {
        applyEcPublicKeyFamily(component, ["keyderive"]);
      }
      // An unknown OID gets no algorithm component; its OID stays a property.
      if (occurrences.length) {
        component.evidence = {
          occurrences: [...new Set(occurrences)]
            .sort((left, right) => left.localeCompare(right))
            .map((location) => ({ location })),
        };
      }
      components.push(component);
    }
    components.sort((left, right) =>
      left["bom-ref"].localeCompare(right["bom-ref"]),
    );
    dependencies.sort((left, right) => left.ref.localeCompare(right.ref));
    return { components, dependencies };
  }
}

const K8S_SECRET_NAME_PROPERTY = "cdx:crypto:k8sSecretName";

// The names of the Secrets a certificate record was read from, sorted.
function secretNamesOfRecord(record) {
  if (record.k8sSecretNames) {
    return [...record.k8sSecretNames].sort();
  }
  return record.k8sSecretName ? [record.k8sSecretName] : [];
}

// Puts the Secret name entries of a merged component back in order, in the
// places they hold among the other properties.
function sortSecretNameProperties(properties = []) {
  const names = properties
    .filter((property) => property.name === K8S_SECRET_NAME_PROPERTY)
    .sort((left, right) => (left.value < right.value ? -1 : 1));
  let next = 0;
  for (let i = 0; i < properties.length; i++) {
    if (properties[i].name === K8S_SECRET_NAME_PROPERTY) {
      properties[i] = names[next++];
    }
  }
}

// Properties the model defines as repeatable: one entry
// per value, so a merge keeps every one.
const REPEATABLE_PROPERTIES = new Set([
  "cdx:crypto:issuerSpkiSha256",
  "cdx:crypto:unverifiedIssuerSpkiSha256",
  "cdx:crypto:sourceType",
  // One entry per private-key entry of a keystore, and one per trust
  // domain a key installed in several of them is trusted in.
  "cdx:crypto:privateKeyEntry",
  "cdx:crypto:trustDomain",
  // One entry per name an OpenSSH certificate is valid for.
  "cdx:crypto:ssh:principal",
  // One entry per Kubernetes Secret that holds the certificate.
  K8S_SECRET_NAME_PROPERTY,
  // A host key may be marked revoked in one file and as an authority in
  // another.
  "cdx:crypto:ssh:knownHostsMarker",
]);

const SOURCE_TYPE_PROPERTY = "cdx:crypto:sourceType";

/**
 * The file a certificate occurrence lives in. A Kubernetes secret occurrence
 * is `<file>#data.tls.crt` (or `#stringData.ca.crt`); the file path is what
 * internal:SrcFile records.
 *
 * @param {string} location occurrence location
 * @returns {string} file path without the secret key fragment
 */
export function srcFileOfLocation(location) {
  // Secrets are only read from YAML and JSON files, so a certificate file
  // whose own name contains "#data." keeps its full path.
  return String(location).replace(
    /(\.(?:ya?ml|json))#(?:data|stringData)\.[^#/]+$/i,
    "$1",
  );
}

/**
 * One `cdx:crypto:sourceType` property per distinct producer, sorted, so the
 * value set (not the order the producers ran in) is what a BOM records.
 *
 * @param {string[]} [values] sourceType values
 * @returns {{name: string, value: string}[]} properties
 */
function sourceTypeProperties(values) {
  return [...new Set((values || []).filter(Boolean))]
    .sort()
    .map((value) => ({ name: SOURCE_TYPE_PROPERTY, value }));
}

// Collapse every sourceType property of a component into one sorted,
// deduplicated block at the position of the first.
function normalizeSourceTypeProperties(component) {
  const properties = component.properties;
  if (!Array.isArray(properties)) {
    return;
  }
  const first = properties.findIndex((p) => p?.name === SOURCE_TYPE_PROPERTY);
  if (first === -1) {
    return;
  }
  const block = sourceTypeProperties(
    properties
      .filter((p) => p?.name === SOURCE_TYPE_PROPERTY)
      .map((p) => p.value),
  );
  component.properties = [
    ...properties.slice(0, first),
    ...block,
    ...properties.slice(first).filter((p) => p?.name !== SOURCE_TYPE_PROPERTY),
  ];
}

// Certificates listed for one private key. A key shared by more of them keeps
// its link to the public key, which every one of them links to as well, so
// many copies of a key and many certificates of it stay a short list.
const MAX_CERTIFICATES_PER_PRIVATE_KEY = 100;

/**
 * Link every private key of a BOM to the certificates and the public key
 * component that carry the same public key. The link is a dependency of the
 * private key, as a keystore depends on the certificates it holds, so every
 * spec version states it. Keys and certificates match by the SHA-256 of the
 * SubjectPublicKeyInfo, wherever in the scan each was read; a private key
 * whose file does not state its public key has no hash and gets no link.
 * Running it again adds nothing.
 *
 * @param {object} bomJson BOM whose components are final
 * @returns {object} the same BOM
 */
export function linkPrivateKeysToCertificates(bomJson) {
  const privateKeys = [];
  const holders = new Map();
  for (const component of bomJson?.components || []) {
    const ref = component?.["bom-ref"];
    const assetType = component?.cryptoProperties?.assetType;
    if (
      !ref ||
      (assetType !== "certificate" && assetType !== "related-crypto-material")
    ) {
      continue;
    }
    // A key without a SubjectPublicKeyInfo is matched by the hash of its
    // SSH key blob, which the two kinds of hash never confuse.
    const hashOf = (name) =>
      toLowerSha256(
        component.properties?.find((property) => property.name === name)?.value,
      );
    const blobSha256 = hashOf("cdx:crypto:keyBlobSha256");
    const hash =
      hashOf("cdx:crypto:spkiSha256") || (blobSha256 && `blob:${blobSha256}`);
    if (!hash) {
      continue;
    }
    const type =
      component.cryptoProperties.relatedCryptoMaterialProperties?.type;
    if (type === "private-key") {
      privateKeys.push({ ref, hash });
    } else if (assetType === "certificate" || type === "public-key") {
      let held = holders.get(hash);
      if (!held) {
        held = { certificates: [], publicKeys: [] };
        holders.set(hash, held);
      }
      (assetType === "certificate" ? held.certificates : held.publicKeys).push(
        ref,
      );
    }
  }
  const linked = privateKeys.filter(({ hash }) => holders.has(hash));
  if (!linked.length) {
    return bomJson;
  }
  for (const held of holders.values()) {
    held.targets = [
      ...held.certificates.sort().slice(0, MAX_CERTIFICATES_PER_PRIVATE_KEY),
      ...held.publicKeys,
    ];
  }
  bomJson.dependencies ||= [];
  const entries = new Map(
    bomJson.dependencies.map((dependency) => [dependency.ref, dependency]),
  );
  for (const { ref, hash } of linked) {
    let entry = entries.get(ref);
    if (!entry) {
      entry = { ref, dependsOn: [] };
      entries.set(ref, entry);
      bomJson.dependencies.push(entry);
    }
    entry.dependsOn = [
      ...new Set([...(entry.dependsOn || []), ...holders.get(hash).targets]),
    ].sort();
  }
  return bomJson;
}

/**
 * Index built certificate components by occurrence location, so a keystore
 * file can be linked to the certificates it holds with one lookup. A scan of
 * every component per keystore would be quadratic in a root filesystem made
 * of thousands of one-certificate keystore files.
 *
 * @param {object[]} components built components, certificates included
 * @param {(location: string) => string} [normalizeLocation] location normaliser, applied to every occurrence
 * @returns {Map<string, string[]>} sorted certificate bom-refs per location
 */
export function certificateRefsByLocation(
  components,
  normalizeLocation = (location) => location,
) {
  const refsByLocation = new Map();
  for (const component of components || []) {
    if (
      component?.cryptoProperties?.assetType !== "certificate" ||
      !component["bom-ref"]
    ) {
      continue;
    }
    const locations = new Set(
      (component.evidence?.occurrences || []).map((occurrence) =>
        normalizeLocation(occurrence.location),
      ),
    );
    for (const location of locations) {
      const refs = refsByLocation.get(location);
      if (refs) {
        refs.push(component["bom-ref"]);
      } else {
        refsByLocation.set(location, [component["bom-ref"]]);
      }
    }
  }
  for (const refs of refsByLocation.values()) {
    refs.sort();
  }
  return refsByLocation;
}

/**
 * Fold a component into one that describes the same asset: the union of
 * their occurrences (sorted, one per location), the properties the first
 * does not have, and the first's source file kept in step with its evidence.
 * File digests describe one file, so a certificate found in several files no
 * longer has them.
 *
 * @param {object} existing component that stays in the BOM; it is changed
 * @param {object} component component whose evidence and properties are added
 * @returns {object} existing
 */
export function mergeCryptoComponentInto(existing, component) {
  existing.evidence = existing.evidence || {};
  // Union by call site with context parts merged (review B3): a
  // location-only first-wins dedupe dropped the richer occurrence
  // (nameSource/cryptoFunction) whenever a context-less sighting of the
  // same file sorted first.
  existing.evidence.occurrences = unionOccurrences([
    ...(existing.evidence?.occurrences || []),
    ...(component.evidence?.occurrences || []),
  ]);
  // The component builder keys internal:SrcFile on the first sorted
  // occurrence; keep a merged component consistent with its own evidence.
  const srcFileProperty = (existing.properties || []).find(
    (property) => property.name === "internal:SrcFile",
  );
  if (srcFileProperty && existing.evidence.occurrences.length) {
    srcFileProperty.value = srcFileOfLocation(
      existing.evidence.occurrences[0].location,
    );
  }
  if (
    existing.evidence.occurrences.length > 1 &&
    !(existing.properties || []).some(
      (property) => property.name === "cdx:crypto:certificateReadable",
    )
  ) {
    delete existing.hashes;
  }
  const propertyNames = new Set(
    (existing.properties || []).map((property) => property.name),
  );
  const seenValues = new Set(
    (existing.properties || []).map(
      (property) => `${property.name}=${property.value}`,
    ),
  );
  for (const property of component.properties || []) {
    const key = `${property.name}=${property.value}`;
    // Repeatable properties (one entry per issuer key) merge by value,
    // everything else by name.
    const duplicate = REPEATABLE_PROPERTIES.has(property.name)
      ? seenValues.has(key)
      : propertyNames.has(property.name);
    if (!duplicate) {
      (existing.properties ||= []).push(property);
      propertyNames.add(property.name);
      seenValues.add(key);
    }
  }
  sortSecretNameProperties(existing.properties);
  normalizeSourceTypeProperties(existing);
  return existing;
}

/**
 * Merge already-built certificate/public-key components that describe the
 * same asset (same bom-ref), unioning occurrences and properties. Used at the
 * final assembly step where producer component lists meet.
 *
 * @param {object[]} components component list, possibly with crypto duplicates
 * @returns {object[]} component list with certificate duplicates merged
 */
export function mergeDuplicateCryptoComponents(components) {
  if (!Array.isArray(components)) {
    return components;
  }
  const output = [];
  const cryptoByRef = new Map();
  for (const component of components) {
    if (component?.type !== "cryptographic-asset" || !component["bom-ref"]) {
      output.push(component);
      continue;
    }
    const existing = cryptoByRef.get(component["bom-ref"]);
    if (!existing) {
      cryptoByRef.set(component["bom-ref"], component);
      output.push(component);
      continue;
    }
    mergeCryptoComponentInto(existing, component);
  }
  return output;
}

// ---------------------------------------------------------------------------
// Kubernetes TLS secrets and Android certificate pins
// ---------------------------------------------------------------------------

// A kubernetes.io/tls Secret carries `tls.crt` (a PEM bundle) and `ca.crt`
// either base64-encoded in `.data` or as plain PEM text in `.stringData`;
// when both define a key, `stringData` wins, as the API server applies it
// over `data`. `tls.key` is private and never read.
// https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets
function parseYamlDocuments(yamlText) {
  const documents = [];
  // Merge keys (`<<: *base`) are resolved, as kubectl does.
  for (const doc of parseAllDocuments(yamlText, { merge: true })) {
    // A malformed document does not hide the ones around it.
    if (doc.errors?.length) {
      continue;
    }
    try {
      documents.push(doc.toJS());
    } catch {
      // alias limits and the like: skip this document only
    }
  }
  return documents;
}

const K8S_CERT_KEYS = ["tls.crt", "ca.crt"];
// Bound on lists nested in lists. The number of items needs none: it grows
// with the file, and the YAML parser bounds what aliases add.
const MAX_K8S_LIST_DEPTH = 8;

// The kubernetes.io/tls Secrets of the parsed documents, in file order: a
// document that is a Secret, and the items of a `List` (what
// `kubectl get -o yaml` writes) or a `SecretList`. The items of a SecretList
// may omit `kind`.
function kubernetesTlsSecrets(documents) {
  const secrets = [];
  const visit = (node, inSecretList, depth) => {
    if (!node || typeof node !== "object") {
      return;
    }
    if (node.kind === "List" || node.kind === "SecretList") {
      if (depth >= MAX_K8S_LIST_DEPTH || !Array.isArray(node.items)) {
        return;
      }
      for (const item of node.items) {
        visit(item, node.kind === "SecretList", depth + 1);
      }
      return;
    }
    const isSecret =
      node.kind === "Secret" ||
      (inSecretList && (node.kind === undefined || node.kind === null));
    if (isSecret && node.type === "kubernetes.io/tls") {
      secrets.push(node);
    }
  };
  for (const document of documents) {
    visit(document, false, 0);
  }
  return secrets;
}

// The text of a Secret value: a `!!binary` tag yields bytes.
function secretValue(section, key) {
  const value = section[key];
  return value instanceof Uint8Array
    ? Buffer.from(value).toString("utf-8")
    : value;
}

/**
 * The certificate records of the kubernetes.io/tls Secrets in a manifest.
 *
 * @param {string} text manifest text, YAML or, for a `.json` file, JSON
 * @param {object} [options] `{file?: string}` location of the manifest
 * @returns {object[]} certificate records with their `k8sSecretName`
 */
export function kubernetesTlsSecretRecords(text, { file } = {}) {
  let documents;
  try {
    documents = file?.toLowerCase().endsWith(".json")
      ? [JSON.parse(text.replace(/^\uFEFF/, ""))]
      : parseYamlDocuments(text);
  } catch {
    return [];
  }
  const results = [];
  for (const doc of kubernetesTlsSecrets(documents)) {
    const data = doc.data && typeof doc.data === "object" ? doc.data : {};
    const stringData =
      doc.stringData && typeof doc.stringData === "object"
        ? doc.stringData
        : {};
    const secretName =
      typeof doc.metadata?.name === "string" ? doc.metadata.name : "";
    for (const key of K8S_CERT_KEYS) {
      let pem;
      let section;
      const plain = secretValue(stringData, key);
      // A key stringData states, even as empty or null, replaces the one in
      // data.
      if (
        Object.hasOwn(stringData, key) &&
        (typeof plain === "string" || plain === null)
      ) {
        pem = plain;
        section = "stringData";
      } else {
        const encoded = secretValue(data, key);
        if (typeof encoded === "string") {
          pem = Buffer.from(encoded, "base64").toString("utf-8");
        }
        section = "data";
      }
      if (!pem) {
        continue;
      }
      const records = recordsFromEntries(
        pemEntries(Buffer.from(pem, "utf-8").toString("latin1")),
        {
          location: file ? `${file}#${section}.${key}` : `${section}.${key}`,
          sourceType: "k8s-secret",
          fileBase: file ? basename(file) : undefined,
          fileExtension: "crt",
        },
      );
      for (const record of records) {
        if (secretName) {
          record.k8sSecretName = secretName;
        }
        results.push(record);
      }
    }
  }
  return results;
}

// Text by its byte order mark, without the mark. Windows PowerShell 5 writes
// redirected output as UTF-16LE.
function decodeByBom(bytes) {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    return bytes.toString("utf16le", 2);
  }
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    // A copy, as swap16 works in place and takes whole code units only.
    const units = Buffer.from(bytes.subarray(2, bytes.length & ~1));
    return units.swap16().toString("utf16le");
  }
  const hasBom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  return bytes.toString("utf-8", hasBom ? 3 : 0);
}

// Whether the first bytes of a JSON file look like a Kubernetes object.
function looksLikeKubernetesJson(head) {
  if (!head) {
    return false;
  }
  const text = decodeByBom(head).trimStart();
  return (
    text.startsWith("{") &&
    (text.includes('"apiVersion"') || text.includes('"kind"'))
  );
}

/**
 * Whether a file is to be read for Kubernetes TLS Secrets: any YAML file, and
 * a JSON file whose first bytes look like a Kubernetes object, as JSON files
 * are many and large.
 *
 * @param {string} file path of the file
 * @param {object} [options] `{knownRegular?: boolean}` when the caller has
 *   seen from the directory entry that the file is a regular one
 * @returns {boolean} whether to read the file
 */
export function isKubernetesManifestFile(file, { knownRegular = false } = {}) {
  const lower = file.toLowerCase();
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
    return true;
  }
  if (!lower.endsWith(".json")) {
    return false;
  }
  try {
    return looksLikeKubernetesJson(
      readKeyMaterialHead(
        knownRegular ? file : realpathSync(file),
        KEY_MATERIAL_HEAD_BYTES,
        { knownRegular },
      ),
    );
  } catch {
    return false;
  }
}

/**
 * {@link kubernetesTlsSecretRecords} of the bytes of a manifest, in UTF-8 or
 * UTF-16.
 *
 * @param {Buffer} bytes file content, left unchanged
 * @param {object} [options] `{file?: string}` location of the manifest
 * @returns {object[]} certificate records
 */
export function kubernetesTlsSecretRecordsFromBytes(bytes, options) {
  const text = decodeByBom(bytes);
  // The Secret type has to be there before a parser runs; YAML and JSON
  // strings may write its slash as `\/`.
  if (
    !text.includes("kubernetes.io/tls") &&
    !text.includes("kubernetes.io\\/tls")
  ) {
    return [];
  }
  return kubernetesTlsSecretRecords(text, options);
}

// Android network security config pins the base64 SHA-256 of a SPKI:
// <pin-set><pin digest="SHA-256">BASE64==</pin></pin-set> under
// <domain-config>. https://developer.android.com/privacy-and-security/security-config
export function androidNetworkSecurityConfigPins(xmlText, { file } = {}) {
  let parsed;
  try {
    parsed = xml2js(xmlText, {
      compact: true,
      textKey: "_",
      attributesKey: "$",
    });
  } catch {
    return [];
  }
  const root = parsed?.["network-security-config"];
  if (!root) {
    return [];
  }
  const pins = [];
  const visit = (node) => {
    if (!node || typeof node !== "object") {
      return;
    }
    if (Array.isArray(node)) {
      for (const child of node) {
        visit(child);
      }
      return;
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === "pin" && typeof value === "object") {
        const entries = Array.isArray(value) ? value : [value];
        for (const entry of entries) {
          const digest = entry?.$?.digest;
          const text = typeof entry?._ === "string" ? entry._.trim() : "";
          if (digest === "SHA-256" && text) {
            try {
              const digestBuffer = Buffer.from(text, "base64");
              // A SHA-256 digest is exactly 32 bytes; anything else is not
              // a usable pin.
              if (digestBuffer.length === 32) {
                pins.push({
                  spkiSha256: digestBuffer.toString("hex"),
                  location: file,
                });
              }
            } catch {
              // invalid base64 pin is skipped
            }
          }
        }
      } else {
        visit(value);
      }
    }
  };
  visit(root);
  return pins;
}

// ---------------------------------------------------------------------------
// Content classification for the source-directory scan
// ---------------------------------------------------------------------------

const GPG_LABELS = new Set([
  "PGP PUBLIC KEY BLOCK",
  "PGP PRIVATE KEY BLOCK",
  "PGP MESSAGE",
]);

/**
 * Classify a matched file by its content: certificates (PEM bundle or DER),
 * a PEM private-key header, a GPG key, a PEM public key, or a keystore
 * container the fallback cannot read. Nothing is decoded beyond what the
 * header lines and a bounded DER walk reveal.
 *
 * @param {Buffer} bytes file contents (already size-capped by the caller)
 * @returns {object} one of `{kind:"certificates", ders}`,
 *   `{kind:"private-key", format}`, `{kind:"gpg"}`, `{kind:"public-key"}`,
 *   `{kind:"keystore", format}` or `{kind:"unknown"}`
 */
export function classifyCryptoFile(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0) {
    return { kind: "unknown" };
  }
  try {
    return classifyBytes(bytes);
  } catch {
    return { kind: "unknown" };
  }
}

function certificatesResult(entries, extra = {}) {
  return {
    kind: "certificates",
    entries,
    ders: entries.filter((entry) => entry.der).map((entry) => entry.der),
    ...extra,
  };
}

function classifyBytes(bytes) {
  const asText = bytes.toString("utf-8");
  if (asText.includes("-----BEGIN ")) {
    const blocks = splitPemBlocks(asText);
    const entries = pemEntries(bytes.toString("latin1"));
    const publicKeys = readPublicKeyEntries(bytes);
    // Every private key block of the file, in order. `privateKey` (and the
    // top-level facts of a key-only file) is the first; `privateKeys` holds
    // each one, so a bundle of several keys records them all.
    const privateKeys = pemPrivateKeys(asText);
    if (entries.length) {
      // A bundle carrying both certificates and a private key (the usual
      // server cert+key PEM) keeps both facts: the private key block's
      // algorithm and size travel beside the certificate entries instead
      // of being dropped behind them (#4964).
      return certificatesResult(entries, {
        ...(publicKeys.length ? { publicKeys } : {}),
        ...(privateKeys.length
          ? { privateKey: privateKeys[0], privateKeys }
          : {}),
      });
    }
    if (privateKeys.length) {
      return {
        kind: "private-key",
        ...privateKeys[0],
        privateKeys,
        ...(publicKeys.length ? { publicKeys } : {}),
      };
    }
    if (blocks.some((block) => GPG_LABELS.has(block.label))) {
      return { kind: "gpg" };
    }
    if (publicKeys.length || hasPemPublicKey(asText)) {
      return {
        kind: "public-key",
        ...(publicKeys.length ? { publicKeys } : {}),
      };
    }
    return { kind: "unknown" };
  }
  const java = readJavaKeystore(bytes);
  if (java) {
    return {
      kind: "keystore",
      ...java,
      ders: java.entries.filter((entry) => entry.der).map((entry) => entry.der),
    };
  }
  // The first two bytes of the Java keystore magics; the rest of a short or
  // damaged header cannot be framed.
  const javaPrefix = javaKeystoreMagic(bytes)?.format;
  if (javaPrefix) {
    return {
      kind: "keystore",
      format: javaPrefix,
      entries: [],
      ders: [],
      privateKeyEntries: 0,
      secretKeyEntries: 0,
      keyPairings: [],
      complete: false,
    };
  }
  // An OpenSSH private key container (PROTOCOL.key). The unencrypted public
  // section names the cipher, the KDF and the key; the private
  // section is never read.
  if (isOpenSshContainerHead(bytes)) {
    return {
      kind: "private-key",
      format: "OpenSSH",
      ...readOpenSshContainer(bytes),
    };
  }
  // A binary OpenPGP key: the same facts the armoured form gives, read
  // from its key packets. Bytes whose first octet only masks
  // a key packet, and a key whose packet is cut short, are not key
  // material: nothing can be read from them, so they name no component.
  if (isOpenPgpKeyPacketHead(bytes)) {
    return readOpenPgpKeys(bytes).length
      ? { kind: "gpg" }
      : { kind: "unknown" };
  }
  if (bytes[0] === 0x30) {
    const container = sniffDerContainer(bytes);
    if (container === "PKCS7") {
      const entries = readPkcs7Entries(bytes);
      if (entries) {
        return certificatesResult(entries, { format: "PKCS7" });
      }
    }
    if (container === "PKCS12") {
      return { kind: "keystore", format: container };
    }
    const entries = derEntries(bytes);
    if (entries) {
      return certificatesResult(entries);
    }
    const privateFormat = derPrivateKeyFormat(bytes);
    if (privateFormat) {
      return {
        kind: "private-key",
        format: privateFormat,
        ...(privateFormat === "ENCRYPTED-PKCS8"
          ? { keyEncrypted: true, ...parseEncryptedPkcs8Header(bytes) }
          : derPrivateKeyAlgorithmFacts(bytes)),
      };
    }
  }
  const publicKeys = readPublicKeyEntries(bytes);
  if (publicKeys.length) {
    return { kind: "public-key", publicKeys };
  }
  return { kind: "unknown" };
}

/**
 * Build the public-key records of the keys a file holds (see
 * {@link classifyCryptoFile}, `publicKeys`): one record per key, in file
 * order, for {@link CertificateCollector#addPublicKey}. The key is named, sized
 * and checked from its SubjectPublicKeyInfo exactly as the key of a
 * certificate is, and a key that is not shaped like one is left out.
 *
 * @param {object[]} entries `publicKeys` of a classification
 * @param {object} context `{location}` of the file
 * @returns {object[]} key records
 */
export function publicKeyRecordsFromEntries(entries, context = {}) {
  const records = [];
  for (const listed of entries || []) {
    try {
      // Every key of a revoked-key file is marked as an `@revoked` line is.
      const entry = context.revoked
        ? { ...listed, knownHostsMarker: "revoked" }
        : listed;
      if (entry.certificate) {
        records.push(...sshCertificateRecords(entry, context));
        continue;
      }
      const record = publicKeyRecordFromEntry(entry, context);
      if (record) {
        records.push(record);
      }
    } catch {
      // A key that cannot be described is skipped.
    }
  }
  return records;
}

// The records of one SSH certificate: the certificate itself, which carries
// its key into a public-key component as an X.509 record does, and the CA
// key that signed it, as a key of the same file. The component is named by its
// type; the key ID and the principals are properties.
function sshCertificateRecords(entry, context) {
  const certificate = entry.certificate;
  const key = publicKeyRecordFromEntry(
    { ...certificate.key, knownHostsMarker: entry.knownHostsMarker },
    context,
  );
  const signer = publicKeyRecordFromEntry(certificate.signer, context);
  if (!key || !signer) {
    return [];
  }
  const record = emptyRecord(certificate.certSha256);
  record.name = certificate.type;
  record.certificateFormat = "OpenSSH";
  record.sshCertificateType = certificate.certificateType;
  record.sshKeyId = boundUntrustedName(certificate.keyId);
  // An empty principal is kept, because it is not the same as none.
  record.sshPrincipals = [
    ...new Set(certificate.principals.map(boundUntrustedName)),
  ];
  record.sshPrincipalCount = certificate.principalCount;
  record.neverExpires = certificate.neverExpires || undefined;
  record.notValidBefore = unixDateTime(certificate.validAfter);
  record.notValidAfter = unixDateTime(certificate.validBefore);
  record.role = "leaf";
  record.isCA = false;
  record.selfSigned =
    certificate.signatureVerified === true &&
    signer.spkiSha256 === key.spkiSha256;
  for (const field of [
    "spkiSha256",
    "blobOnly",
    "keyName",
    "keyBits",
    "keyCurveOid",
    "keyAlgorithmOid",
    "rsaPublicExponent",
    "knownHostsMarker",
    "keyFormat",
  ]) {
    record[field] = key[field];
  }
  record.signatureAlgorithmOid = certificate.signatureAlgorithmOid;
  record.signatureAlgorithm = canonicalAlgorithm({
    oid: certificate.signatureAlgorithmOid,
    role: "signature",
  })?.name;
  record.signerKey = {
    hash: signer.spkiSha256,
    blobOnly: signer.blobOnly,
    verified: certificate.signatureVerified,
  };
  if (certificate.signatureVerified === false) {
    record.parseIssues = ["invalid-signature"];
  }
  const fileExtension = extname(context.location || "").slice(1);
  record.fileExtension = fileExtension || undefined;
  addOccurrence(record, {
    location: context.location,
    sourceType: context.sourceType,
  });
  return [record, signer];
}

const unixDateTime = (seconds) =>
  seconds === undefined ? undefined : rfc3339DateTime(new Date(seconds * 1000));

function publicKeyRecordFromEntry(entry, context) {
  const occurrences = context.location
    ? [{ location: context.location, sourceType: "public-key-file" }]
    : [];
  const base = {
    keyFormat: entry.format,
    keySourceType: "public-key-file",
    occurrences,
    ...(entry.knownHostsMarker
      ? { knownHostsMarker: entry.knownHostsMarker }
      : {}),
  };
  if (entry.composite) {
    // A composite SSH key has no SPKI either; its OID names the signature
    // algorithm, which marks the key post-quantum. A composite states no
    // size.
    return {
      ...base,
      spkiSha256: entry.blobSha256,
      blobOnly: true,
      keyName: entry.composite.name,
      keyAlgorithmOid: entry.composite.algorithmOid,
    };
  }
  if (entry.securityKey) {
    // No SPKI exists for an OpenSSH security key: the SHA-256 of the key blob
    // stands in for the SPKI hash. The key inside it is checked as the SPKI
    // of its curve.
    return {
      ...base,
      spkiSha256: entry.blobSha256,
      blobOnly: true,
      keyName: entry.securityKey.name,
      keyBits: entry.securityKey.bits,
      keyAlgorithmOid: entry.securityKey.algorithmOid,
      keyCurveOid: entry.securityKey.curveOid,
      keyParseIssues: inspectSpki(entry.securityKey.verifySpki)?.issues,
    };
  }
  const inspected = inspectSpki(entry.spkiDer);
  if (!inspected) {
    return undefined;
  }
  const { info, issues } = inspected;
  const spkiHash = createHash("sha256").update(entry.spkiDer);
  return {
    ...base,
    spkiSha256: spkiHash.copy().digest("hex"),
    spkiSha256Base64: spkiHash.digest("base64"),
    keyAlgorithmOid: info.algorithmOid,
    keyBits: info.keyBits,
    keyName: keyAlgorithmName({
      oid: info.algorithmOid,
      curveOid: info.curveOid,
      bits: info.keyBits,
    }),
    rsaPublicExponent: info.rsaPublicExponent,
    // The stateful keys state their parameter set in the key body, which
    // readPublicKeyInfo reads.
    keyParameterSet: info.parameterSet,
    keyParseIssues: entry.issue ? [entry.issue] : issues,
  };
}

/**
 * What a reader could tell about a keystore, as the `keystoreReadable`
 * value: `undefined` when every certificate was read and the store holds no
 * private key, `"true"` when every certificate was read and the store holds
 * private-key entries, `"partial"` when some were read and `"false"` when
 * none were. The Node reader reads JKS and JCEKS; any other container is
 * unreadable to it.
 *
 * @param {object} classification result of {@link classifyCryptoFile} for a keystore
 * @returns {{state: string|undefined, privateKeyEntries: number}} state and key entry count
 */
export function keystoreReadability(classification) {
  const privateKeyEntries = Number.isInteger(classification?.privateKeyEntries)
    ? classification.privateKeyEntries
    : 0;
  if (classification?.format !== "JKS" && classification?.format !== "JCEKS") {
    return { state: "false", privateKeyEntries };
  }
  if (classification.complete) {
    return { state: privateKeyEntries ? "true" : undefined, privateKeyEntries };
  }
  return {
    state: classification.entries?.some(
      (entry) => entry.der || entry.unreadableSha256,
    )
      ? "partial"
      : "false",
    privateKeyEntries,
  };
}

// A private-key entry of a keystore is named by the SHA-256 of the
// certificate it is paired with. The alias and the localKeyId are names
// chosen by whoever made the store and stay out of the BOM; an entry with no
// paired certificate is counted by `cdx:crypto:privateKeyEntries` only.
function keystoreEntryLabel(entry) {
  const digest = entry?.certSha256
    ? toLowerHex(entry.certSha256) || entry.certSha256
    : undefined;
  return typeof digest === "string" && digest ? `sha256:${digest}` : undefined;
}

/**
 * The properties a keystore component carries besides `internal:SrcFile`.
 * Each private-key entry is described by the SHA-256 of the certificate it is
 * paired with (by alias in a JKS, by localKeyId in a PKCS#12), and a
 * secret-key entry through its count, algorithm and size.
 *
 * @param {object} material `{sourceType, state, privateKeyEntries,
 *   secretKeyEntries, secretKeyAlgorithm, secretKeySize, keyPairings}`; an
 *   undefined `state` means the keystore was read completely
 * @returns {{name: string, value: string}[]} properties
 */
export function keystoreProperties(material) {
  return [
    ...(material?.sourceType
      ? [prop("cdx:crypto:sourceType", material.sourceType)]
      : []),
    ...(material?.state
      ? [prop("cdx:crypto:keystoreReadable", material.state)]
      : []),
    ...(Number.isInteger(material?.privateKeyEntries) &&
    material.privateKeyEntries > 0
      ? [prop("cdx:crypto:privateKeyEntries", material.privateKeyEntries)]
      : []),
    ...(Number.isInteger(material?.secretKeyEntries) &&
    material.secretKeyEntries > 0
      ? [
          prop("cdx:crypto:secretKeyEntries", material.secretKeyEntries),
          ...(material?.secretKeyAlgorithm
            ? [
                prop(
                  "cdx:crypto:secretKeyAlgorithm",
                  material.secretKeyAlgorithm,
                ),
              ]
            : []),
          ...(Number.isInteger(material?.secretKeySize)
            ? [prop("cdx:crypto:secretKeySize", material.secretKeySize)]
            : []),
        ]
      : []),
    ...(Array.isArray(material?.keyPairings)
      ? [
          ...new Set(
            material.keyPairings
              .map((pairing) => keystoreEntryLabel(pairing))
              .filter(Boolean),
          ),
        ].map((label) => prop("cdx:crypto:privateKeyEntry", label))
      : []),
  ];
}
