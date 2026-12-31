// JCA and JCE algorithm names to the identity contexts the shared tables
// resolve (canonicalAlgorithm in lib/inventory/cryptoIdentity.js).
//
// The Java and Kotlin producers see the spellings the JCA Standard Names
// document fixes: transformations ("<alg>/<mode>/<padding>" and
// "RSA/ECB/OAEPWith<hash>AndMGF1Padding"), the key-pair, key-generator and
// Mac names ("RSA", "EC", "DESede", "HmacSHA256", "PBKDF2WithHmacSHA256"),
// and the signature schemes ("<hash>with<RSA|ECDSA|DSA>"). Those spellings
// are not the OID-registry ones data/crypto-oid.json keys on, so a bare
// name resolves nothing; this table maps the name only, and the caller
// passes the key size or curve it saw as further context (keyBits, curve).
// A transformation's mode and padding are the caller's fields, never part
// of the identity.
//
// Sources: the "Standard Names" section of the JCA Architecture Reference
// (docs.oracle.com/en/java/javase/24/security/oracle-providers.html) for
// the names, and the RFC the resolved name carries for the OID.

import { registryNameOfOidName } from "./cryptoRegistryNames.js";

// The JCA digest spellings and the OID-registry names they resolve to.
const JCA_DIGESTS = new Map([
  ["MD2", "md2"],
  ["MD5", "md5"],
  ["SHA", "sha-1"],
  ["SHA1", "sha-1"],
  ["SHA-1", "sha-1"],
  ["SHA224", "sha-224"],
  ["SHA-224", "sha-224"],
  ["SHA256", "sha-256"],
  ["SHA-256", "sha-256"],
  ["SHA384", "sha-384"],
  ["SHA-384", "sha-384"],
  ["SHA512", "sha-512"],
  ["SHA-512", "sha-512"],
  ["SHA512/224", "sha-512/224"],
  ["SHA-512/224", "sha-512/224"],
  ["SHA512/256", "sha-512/256"],
  ["SHA-512/256", "sha-512/256"],
  ["SHA3-224", "sha3-224"],
  ["SHA3-256", "sha3-256"],
  ["SHA3-384", "sha3-384"],
  ["SHA3-512", "sha3-512"],
]);

// <hash>withRSA and the RSASSA-PKCS1 v1.5 scheme OIDs, the PKCS 1 names
// (RFC 8017) rsaSignatureSchemeForDigest also picks, so SHA1withRSA is the
// same sha1WithRSAEncryption identity (1.2.840.113549.1.1.5) a certificate
// or a JavaScript createSign call gives, not the OIW 1.3.14.3.2.29 arc. The SHA-512/t rows are the
// "SHA512/224withRSA" and "SHA512/256withRSA" names the Standard Names
// document lists for Signature; data/crypto-oid.json spells the schemes
// sha512-224WithRSAEncryption (1.2.840.113549.1.1.15) and
// sha512-256WithRSAEncryption (1.2.840.113549.1.1.16).
const JCA_WITH_RSA = new Map([
  ["MD5", "md5WithRSAEncryption"],
  ["SHA", "sha1-with-rsa-signature"],
  ["SHA1", "sha1-with-rsa-signature"],
  ["SHA-1", "sha1-with-rsa-signature"],
  ["SHA224", "sha224WithRSAEncryption"],
  ["SHA-224", "sha224WithRSAEncryption"],
  ["SHA256", "sha256WithRSAEncryption"],
  ["SHA-256", "sha256WithRSAEncryption"],
  ["SHA384", "sha384WithRSAEncryption"],
  ["SHA-384", "sha384WithRSAEncryption"],
  ["SHA512", "sha512WithRSAEncryption"],
  ["SHA-512", "sha512WithRSAEncryption"],
  ["SHA512/224", "sha512-224WithRSAEncryption"],
  ["SHA-512/224", "sha512-224WithRSAEncryption"],
  ["SHA512/256", "sha512-256WithRSAEncryption"],
  ["SHA-512/256", "sha512-256WithRSAEncryption"],
]);

// <hash>withECDSA and the RFC 5758 scheme OIDs the registry spells
// ecdsaWithSHA*.
const JCA_WITH_ECDSA = new Map([
  ["SHA", "ecdsaWithSHA1"],
  ["SHA1", "ecdsaWithSHA1"],
  ["SHA-1", "ecdsaWithSHA1"],
  ["SHA224", "ecdsaWithSHA224"],
  ["SHA-224", "ecdsaWithSHA224"],
  ["SHA256", "ecdsaWithSHA256"],
  ["SHA-256", "ecdsaWithSHA256"],
  ["SHA384", "ecdsaWithSHA384"],
  ["SHA-384", "ecdsaWithSHA384"],
  ["SHA512", "ecdsaWithSHA512"],
  ["SHA-512", "ecdsaWithSHA512"],
]);

// <hash>withDSA and the FIPS 186 scheme OIDs the registry spells
// dsaWithSha*.
const JCA_WITH_DSA = new Map([
  ["SHA", "dsaWithSha1"],
  ["SHA1", "dsaWithSha1"],
  ["SHA-1", "dsaWithSha1"],
  ["SHA224", "dsaWithSha224"],
  ["SHA-224", "dsaWithSha224"],
  ["SHA256", "dsaWithSha256"],
  ["SHA-256", "dsaWithSha256"],
  ["SHA384", "dsaWithSha384"],
  ["SHA-384", "dsaWithSha384"],
  ["SHA512", "dsaWithSha512"],
  ["SHA-512", "dsaWithSha512"],
]);

// The PBKDF2 names of a prefix, each with the registry name of its digest.
function pbkdf2Rows(prefix, digests) {
  return [...digests].map((digest) => [
    `${prefix}${compactUpperCase(digest)}`,
    {
      name: "PBKDF2",
      parameterSet: registryNameOfOidName(JCA_DIGESTS.get(digest)),
    },
  ]);
}

// The JCA names that carry a context on their own. Keys are compact upper
// case, so "DESede" and "desede" match the same row.
const JCA_CONTEXTS = new Map([
  // Cipher base names.
  ["AES", { name: "aes" }],
  ["DES", { name: "des" }],
  // Triple DES: the JCA name is DESede, the OID the one des-EDE3-CBC
  // carries (1.2.840.113549.3.7).
  ["DESEDE", { name: "des-EDE3-CBC" }],
  ["ARCFOUR", { name: "rc4" }],
  ["RC4", { name: "rc4" }],
  // Key pairs, key agreement, key generator names.
  ["RSA", { oid: "1.2.840.113549.1.1.1" }],
  ["EC", { oid: "1.2.840.10045.2.1" }],
  ["ECDSA", { oid: "1.2.840.10045.2.1" }],
  ["DSA", { oid: "1.2.840.10040.4.1" }],
  ["ED25519", { name: "Ed25519" }],
  ["ED448", { name: "Ed448" }],
  ["X25519", { name: "x25519" }],
  ["X448", { oid: "1.3.101.111" }],
  // Diffie-Hellman, PKCS #3 dhKeyAgreement.
  ["DH", { oid: "1.2.840.113549.1.3.1" }],
  ["DIFFIEHELLMAN", { oid: "1.2.840.113549.1.3.1" }],
  // HKDF (RFC 8619).
  ["HKDFSHA256", { name: "hkdfWithSha256" }],
  ["HKDFSHA384", { name: "hkdfWithSha384" }],
  ["HKDFSHA512", { name: "hkdfWithSha512" }],
  // Macs (RFC 2104 via the PKCS 1 OIDs; HMAC-SHA-1 keeps the OIW arc).
  ["HMACMD5", { name: "hmacMD5" }],
  ["HMACSHA1", { name: "hmacWithSHA1" }],
  ["HMACSHA224", { name: "hmacWithSHA224" }],
  ["HMACSHA256", { name: "hmacWithSHA256" }],
  ["HMACSHA384", { name: "hmacWithSHA384" }],
  ["HMACSHA512", { name: "hmacWithSHA512" }],
  ["HMACSHA3-224", { name: "id-hmacWithSHA3-224" }],
  ["HMACSHA3-256", { name: "id-hmacWithSHA3-256" }],
  ["HMACSHA3-384", { name: "id-hmacWithSHA3-384" }],
  ["HMACSHA3-512", { name: "id-hmacWithSHA3-512" }],
  // The PBKDF2 schemes. The OID names the construction (RFC 8018), and the
  // digest of the pseudorandom function is its parameter set.
  ["PBKDF2", { name: "PBKDF2" }],
  ...pbkdf2Rows("PBKDF2WITHHMAC", JCA_DIGESTS.keys()),
  ...pbkdf2Rows(
    "PBEWITHHMAC",
    [...JCA_DIGESTS.keys()].filter((digest) => /^SHA-?\d/.test(digest)),
  ),
  // RSASSA-PSS: the bare name, "NONEwithRSASSA-PSS" and the
  // "<hash>withRSASSA-PSS" spellings; the scheme OID names them all and
  // the salt length travels in the scheme's own parameters, never here.
  ["RSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["NONEWITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA1WITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA224WITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA256WITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA384WITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA512WITHRSASSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  // The provider spellings "<hash>withRSA/PSS" and "<hash>withRSAandMGF1"
  // (Bouncy Castle) name the same RSASSA-PSS scheme.
  ["SHA1WITHRSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA224WITHRSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA256WITHRSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA384WITHRSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA512WITHRSAPSS", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA1WITHRSAANDMGF1", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA224WITHRSAANDMGF1", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA256WITHRSAANDMGF1", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA384WITHRSAANDMGF1", { oid: "1.2.840.113549.1.1.10" }],
  ["SHA512WITHRSAANDMGF1", { oid: "1.2.840.113549.1.1.10" }],
]);

function compactUpperCase(name) {
  return String(name || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

/**
 * The identity context a JCA or JCE algorithm name resolves to, for
 * canonicalAlgorithm. The digest and scheme rows are generated from the
 * <hash>with<key family> tables above. Returns undefined for a name the
 * table does not know, so the caller decides what an unresolved detection
 * means.
 *
 * @param {string} name a JCA algorithm or transformation name
 * @returns {{name?: string, oid?: string, parameterSet?: string}|undefined} identity context
 */
export function jcaAlgorithmContext(name) {
  const raw = String(name || "").trim();
  if (!raw) {
    return undefined;
  }
  const resolve = (base) => {
    const compact = compactUpperCase(base);
    const direct = JCA_CONTEXTS.get(compact);
    if (direct) {
      return direct;
    }
    // Standard names are not case-sensitive ("Note: Standard names are not
    // case-sensitive", Java Security Standard Algorithm Names,
    // docs.oracle.com/en/java/javase/24/docs/specs/security/standard-names.html),
    // and the JDK provider registers the dash-less "SHA512/224" and
    // "SHA512/256" as aliases of the MessageDigest rows "SHA-512/224" and
    // "SHA-512/256" (sun/security/util/KnownOIDs.java). The table is keyed
    // in the document's upper-case spelling, so the lookup reads the upper
    // case before the compact form: the compact form strips every
    // separator, and "sha-512/256" that misses both key shapes fell
    // through to the transformation split below, whose base resolved it to
    // plain SHA-512 (issue 4955).
    const digestRow =
      JCA_DIGESTS.get(base) ??
      JCA_DIGESTS.get(base.toUpperCase()) ??
      JCA_DIGESTS.get(compact.replaceAll("-", "_"));
    if (digestRow) {
      return { name: digestRow };
    }
    // "<hash>with<family>" and its reversed provider spellings
    // ("<family>with<hash>"). The conjunction's case is the provider's
    // choice ("SHA256withRSA", "SHA256WithRSA", "SHA256WITHRSA"), so the
    // match reads it case-insensitively and the family is normalised
    // (issue 4955). The digest part may carry a slash of its own
    // ("SHA512/256withRSA", a name the Standard Names document lists), so
    // the whole name must reach the match: the transformation split below
    // would resolve its base to a plain SHA-512 digest instead of the
    // signature scheme (issue 4955).
    const withMatch = /^(.+?)with(RSA|ECDSA|DSA)$/i.exec(base);
    if (withMatch) {
      const digest = withMatch[1];
      const family = withMatch[2].toUpperCase();
      const table =
        family === "RSA"
          ? JCA_WITH_RSA
          : family === "ECDSA"
            ? JCA_WITH_ECDSA
            : JCA_WITH_DSA;
      const scheme =
        table.get(digest) ??
        table.get(digest.toUpperCase()) ??
        table.get(compactUpperCase(digest));
      if (scheme) {
        return { name: scheme };
      }
    }
    return undefined;
  };
  // The whole name resolves first: a digest name itself carries a slash
  // ("SHA-512/256", "SHA-512/224"), and only a Cipher transformation
  // splits into algorithm/mode/padding (issue 4955).
  const whole = resolve(raw);
  if (whole || !raw.includes("/")) {
    return whole;
  }
  return resolve(raw.split("/")[0].trim());
}
