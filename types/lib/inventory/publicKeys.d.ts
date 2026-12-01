/**
 * Read the public keys a file holds. Each entry is `{format, spkiDer}` (the
 * SubjectPublicKeyInfo of the key, built from its numbers when the file
 * encodes it another way) or, for an OpenSSH security key,
 * `{format, securityKey: {name, bits}, blobSha256}`. A key whose numbers are
 * not minimal as written carries `issue: "invalid-public-key"`. `format` is `SPKI`,
 * `PKCS1`, `OpenSSH` or `SSH2`. A file that is not a public key file, and
 * any key in it that does not parse, gives no entry.
 *
 * @param {Buffer} bytes file contents, already size-capped
 * @returns {object[]} entries in file order
 */
export declare function readPublicKeyEntries(bytes: Buffer): object[];
//# sourceMappingURL=publicKeys.d.ts.map