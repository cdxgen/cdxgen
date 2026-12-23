/**
 * Whether a file name is one ssh records trusted host keys in.
 *
 * @param {string} base file name without directories
 * @returns {boolean}
 */
export declare function isKnownHostsFileName(base: string): boolean;
/**
 * The SHA-256 of the SubjectPublicKeyInfo of a DER private key, which is the
 * hash the certificate and the public key file of the same key carry. Only
 * the public numbers the file states are used: the modulus and exponent of an
 * RSA key, the public point of an EC key, the domain parameters and public
 * value of a DSA key and the publicKey field of an RFC 5958 key. A file
 * without them, such as an Ed25519 key in the RFC 5208 form, has no hash,
 * because the public key would have to be computed from the private one.
 *
 * @param {Buffer} der decoded key bytes
 * @returns {string|undefined} lowercase hex digest
 */
export declare function privateKeySpkiSha256(der: Buffer): string | undefined;
/**
 * The SHA-256 of the SubjectPublicKeyInfo of an SSH public key blob, the form
 * an OpenSSH private key container states its public key in.
 *
 * @param {Buffer} blob public key blob (RFC 4253 section 6.6)
 * @returns {string|undefined} lowercase hex digest, undefined for a key type
 *   that has no SubjectPublicKeyInfo
 */
export declare function sshBlobSpkiSha256(blob: Buffer): string | undefined;
/**
 * The hash that identifies the key of an SSH public key blob:
 * `{spkiSha256}`, or `{keyBlobSha256}` for a key type that has no
 * SubjectPublicKeyInfo (a security key or a composite key).
 *
 * @param {Buffer} blob public key blob
 * @returns {object|undefined} undefined when the blob is not one whole key
 */
export declare function sshBlobKeyHash(blob: Buffer): object | undefined;
/**
 * Read the public keys a file holds. Each entry is `{format, spkiDer}` (the
 * SubjectPublicKeyInfo of the key, built from its numbers when the file
 * encodes it another way) or, for an OpenSSH security key,
 * `{format, securityKey: {name, bits}, blobSha256}`, or, for a composite key,
 * `{format, composite: {name, algorithmOid}, blobSha256}`, or, for an
 * OpenSSH certificate, `{format, certificate}`. A key of a marked
 * known_hosts line also has `knownHostsMarker`. A key whose numbers are
 * not minimal as written carries `issue: "invalid-public-key"`. `format` is `SPKI`,
 * `PKCS1`, `OpenSSH` or `SSH2`. A file that is not a public key file, and
 * any key in it that does not parse, gives no entry.
 *
 * @param {Buffer} bytes file contents, already size-capped
 * @returns {object[]} entries in file order
 */
export declare function readPublicKeyEntries(bytes: Buffer): object[];
//# sourceMappingURL=publicKeys.d.ts.map