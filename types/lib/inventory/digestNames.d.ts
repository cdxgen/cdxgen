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
export declare function canonicalDigestName(digestName: string): string | undefined;
/**
 * The RSASSA-PKCS1-v1_5 scheme one digest pairs with, or undefined when the
 * digest is no RSA signature digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export declare function rsaSignatureSchemeForDigest(digestName: string): string | undefined;
/**
 * The ECDSA scheme one digest pairs with, or undefined when the digest is no
 * ECDSA digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export declare function ecdsaSchemeForDigest(digestName: string): string | undefined;
/**
 * The DSA scheme one digest pairs with, or undefined when the digest is no
 * DSA digest.
 *
 * @param {string} digestName Canonical hash name
 * @returns {string|undefined} The scheme name of the OID table
 */
export declare function dsaSchemeForDigest(digestName: string): string | undefined;
//# sourceMappingURL=digestNames.d.ts.map