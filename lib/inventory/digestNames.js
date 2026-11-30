/**
 * The digest names Node.js accepts and the signature schemes they pair with.
 *
 * `crypto.sign` and the factory names of createSign and createVerify take any
 * OpenSSL digest spelling: `sha256`, `SHA-256`, `sha3-256`, `sha512-256`,
 * `md5`, and the `RSA-` prefixed aliases such as `RSA-SHA256`, which name the
 * digest, not the scheme. The canonical names here are the hash names of
 * data/crypto-oid.json, and the scheme tables map one digest and one key type
 * to the scheme the pair signs with.
 *
 * @param {string} digestName Digest name as the source states it
 * @returns {string|undefined} The canonical hash name, or undefined
 */
export function canonicalDigestName(digestName) {
  const trimmedName = String(digestName || "").trim();
  if (!trimmedName) {
    return undefined;
  }
  const upperName = trimmedName.toUpperCase();
  // An `RSA-` prefixed name is a digest alias of OpenSSL: RSA-SHA256 is
  // SHA-256, and it signs with an EC or DSA key like any other digest.
  const strippedName = /^RSA-(.+)$/.exec(upperName)?.[1] ?? upperName;
  const compactName = strippedName.replace(/[^A-Z0-9]/g, "");
  if (/^SHA3(224|256|384|512)$/.test(compactName)) {
    return `sha3-${compactName.slice(4)}`;
  }
  if (/^SHA512(224|256)$/.test(compactName)) {
    return `sha-512/${compactName.slice(6)}`;
  }
  if (/^SHA(224|256|384|512)$/.test(compactName)) {
    return `sha-${compactName.slice(3)}`;
  }
  if (compactName === "SHA" || compactName === "SHA1") {
    return "sha-1";
  }
  if (compactName === "MD5") {
    return "md5";
  }
  return undefined;
}

/**
 * The RSASSA-PKCS1-v1_5 scheme one digest pairs with, or undefined when the
 * digest is no RSA signature digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export function rsaSignatureSchemeForDigest(digestName) {
  switch (digestName) {
    case "md5":
      return "md5WithRSAEncryption";
    case "sha-1":
      return "sha1-with-rsa-signature";
    case "sha-224":
      return "sha224WithRSAEncryption";
    case "sha-256":
      return "sha256WithRSAEncryption";
    case "sha-384":
      return "sha384WithRSAEncryption";
    case "sha-512":
      return "sha512WithRSAEncryption";
    case "sha-512/224":
      return "sha512-224WithRSAEncryption";
    case "sha-512/256":
      return "sha512-256WithRSAEncryption";
    case "sha3-224":
      return "id-rsassa-pkcs1-v1_5-with-sha3-224";
    case "sha3-256":
      return "id-rsassa-pkcs1-v1_5-with-sha3-256";
    case "sha3-384":
      return "id-rsassa-pkcs1-v1_5-with-sha3-384";
    case "sha3-512":
      return "id-rsassa-pkcs1-v1_5-with-sha3-512";
    default:
      return undefined;
  }
}

/**
 * The ECDSA scheme one digest pairs with, or undefined when the digest is no
 * ECDSA digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export function ecdsaSchemeForDigest(digestName) {
  switch (digestName) {
    case "sha-1":
      return "ecdsaWithSHA1";
    case "sha-224":
      return "ecdsaWithSHA224";
    case "sha-256":
      return "ecdsaWithSHA256";
    case "sha-384":
      return "ecdsaWithSHA384";
    case "sha-512":
      return "ecdsaWithSHA512";
    case "sha3-224":
      return "id-ecdsa-with-sha3-224";
    case "sha3-256":
      return "id-ecdsa-with-sha3-256";
    case "sha3-384":
      return "id-ecdsa-with-sha3-384";
    case "sha3-512":
      return "id-ecdsa-with-sha3-512";
    default:
      return undefined;
  }
}

/**
 * The DSA scheme one digest pairs with, or undefined when the digest is no
 * DSA digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export function dsaSchemeForDigest(digestName) {
  switch (digestName) {
    case "sha-1":
      return "dsaWithSha1";
    case "sha-224":
      return "dsaWithSha224";
    case "sha-256":
      return "dsaWithSha256";
    case "sha-384":
      return "dsaWithSha384";
    case "sha-512":
      return "dsaWithSha512";
    case "sha3-224":
      return "id-dsa-with-sha3-224";
    case "sha3-256":
      return "id-dsa-with-sha3-256";
    case "sha3-384":
      return "id-dsa-with-sha3-384";
    case "sha3-512":
      return "id-dsa-with-sha3-512";
    default:
      return undefined;
  }
}
