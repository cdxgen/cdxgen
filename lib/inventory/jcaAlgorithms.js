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

// <hash>withRSA and the RSASSA-PKCS1 v1.5 scheme OIDs. SHA-1 keeps the OIW
// spelling the registry carries; the others resolve through their RFC 4055
// (RSASSA-PSS excepted) and PKCS 1 names.
const JCA_WITH_RSA = new Map([
  ["MD5", "md5WithRSAEncryption"],
  ["SHA", "sha1WithRSA"],
  ["SHA1", "sha1WithRSA"],
  ["SHA-1", "sha1WithRSA"],
  ["SHA224", "sha224WithRSAEncryption"],
  ["SHA-224", "sha224WithRSAEncryption"],
  ["SHA256", "sha256WithRSAEncryption"],
  ["SHA-256", "sha256WithRSAEncryption"],
  ["SHA384", "sha384WithRSAEncryption"],
  ["SHA-384", "sha384WithRSAEncryption"],
  ["SHA512", "sha512WithRSAEncryption"],
  ["SHA-512", "sha512WithRSAEncryption"],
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
  // The PBKDF2 schemes; the OID names the construction and the PRF hash
  // travels in the caller's name (RFC 8018).
  ["PBKDF2", { name: "PBKDF2" }],
  ["PBKDF2WITHHMACSHA1", { name: "PBKDF2" }],
  ["PBKDF2WITHHMACSHA224", { name: "PBKDF2" }],
  ["PBKDF2WITHHMACSHA256", { name: "PBKDF2" }],
  ["PBKDF2WITHHMACSHA384", { name: "PBKDF2" }],
  ["PBKDF2WITHHMACSHA512", { name: "PBKDF2" }],
  ["PBEWITHHMACSHA1", { name: "PBKDF2" }],
  ["PBEWITHHMACSHA224", { name: "PBKDF2" }],
  ["PBEWITHHMACSHA256", { name: "PBKDF2" }],
  ["PBEWITHHMACSHA384", { name: "PBKDF2" }],
  ["PBEWITHHMACSHA512", { name: "PBKDF2" }],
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
 * @returns {{name?: string, oid?: string}|undefined} identity context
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
    const digestRow =
      JCA_DIGESTS.get(base) ?? JCA_DIGESTS.get(compact.replaceAll("-", "_"));
    if (digestRow) {
      return { name: digestRow };
    }
    // "<hash>with<family>" and its reversed provider spellings
    // ("<family>with<hash>"). The conjunction's case is the provider's
    // choice ("SHA256withRSA", "SHA256WithRSA", "SHA256WITHRSA"), so the
    // match reads it case-insensitively and the family is normalised
    // (issue 4955).
    const withMatch = /^([^/]+?)with(RSA|ECDSA|DSA)$/i.exec(base);
    if (withMatch) {
      const digest = withMatch[1];
      const family = withMatch[2].toUpperCase();
      const table =
        family === "RSA"
          ? JCA_WITH_RSA
          : family === "ECDSA"
            ? JCA_WITH_ECDSA
            : JCA_WITH_DSA;
      const scheme = table.get(digest) ?? table.get(compactUpperCase(digest));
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
