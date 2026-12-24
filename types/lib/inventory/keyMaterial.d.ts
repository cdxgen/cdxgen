/**
 * Whether a file starts like an OpenSSH private key container.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the OpenSSH magic is present
 */
export declare function isOpenSshContainerHead(head: Buffer): boolean;
/**
 * Whether a file starts like a binary OpenPGP key: its first packet is a
 * key packet (RFC 9580 section 4.3) with a plausible length, a version
 * between 3 and 6 and a public-key algorithm the RFC defines. Random bytes
 * pass the tag test once in four, so the stricter head keeps a tree of
 * binary files from being read whole. An armoured key starts with the PEM
 * header of its armour and is a PEM hit instead.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head is a key packet
 */
export declare function isOpenPgpKeyPacketHead(head: Buffer): boolean;
/**
 * Whether the first bytes of a file name key material: a PEM header, an
 * OpenSSH certificate line, an OpenSSH container, an OpenPGP key packet (armoured keys start with the
 * PEM header of their armour), a DER certificate, a DER container the
 * certificate walk recognises (PKCS#7, PKCS#12) or a bare DER key. Header
 * bytes only; a hit means the caller reads the file and classifies it.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head names key material
 */
export declare function looksLikeKeyMaterial(head: Buffer): boolean;
/**
 * Read the unencrypted header of an EncryptedPrivateKeyInfo: the KDF, its
 * PRF and iteration count, and the cipher the key is encrypted with. The
 * key algorithm stays unknown: the header names the encryption of the
 * file, not the key inside it. The salt is never read or emitted.
 *
 * @param {Buffer} der the decoded EncryptedPrivateKeyInfo
 * @returns {object} `{kdf, prf?, cipher?, kdfIterations?}`, empty when the
 *   shape is not a PBES2 header this reader knows
 */
export declare function parseEncryptedPkcs8Header(der: Buffer): object;
/**
 * Read at most `maxBytes` from the start of a regular file: the head the
 * content sniff reads, so a walk over a tree never opens every file in
 * full. The cap bounds the read, not the file: a five-kilobyte PEM of a
 * post-quantum key is read up to the head and classified whole by the
 * caller. Files that are not regular (directories, FIFOs, devices,
 * sockets) are never read. A file that cannot be opened (no read
 * permission, removed mid-walk) yields undefined.
 *
 * With `knownRegular` the caller has already learned from the directory
 * entry that the path is a regular file, so the size lookup is skipped. The
 * open then refuses a symbolic link and does not block on a FIFO, and the
 * descriptor is checked before it is read.
 *
 * @param {string} absolutePath file to read
 * @param {number} maxBytes head size in bytes
 * @param {object} [options] `{knownRegular?: boolean}`
 * @returns {Buffer|undefined} the head, or undefined when nothing was read
 */
export declare function readKeyMaterialHead(absolutePath: string, maxBytes: number, { knownRegular }?: object): Buffer | undefined;
export declare const KEY_MATERIAL_HEAD_BYTES = 4096;
/**
 * Read the unencrypted public part of an OpenSSH private key container: the
 * cipher and KDF names, and the first public key blob, which names the
 * algorithm and its size or curve. The reader stops at the end of the
 * public key blob; the encrypted private section that follows is never
 * read, decrypted or emitted. Anything damaged yields the facts read so
 * far, and a wrong answer is never guessed.
 *
 * @param {Buffer} bytes the decoded container
 * @returns {object} `{keyAlgorithmOid, keyCurveOid?, keyBits?, spkiSha256?,
 *   keyBlobSha256?, cipher?, kdf?}`, empty when no fact could be read
 */
export declare function readOpenSshContainer(bytes: Buffer): object;
/**
 * Read every key of an OpenPGP file, armoured or binary: each primary key
 * of a keyring and each of its subkeys, with the algorithm, the size or
 * curve, the key id and fingerprint, the creation time and the expiry the
 * newest self-signature states. A secret key packet is read only as far as
 * its public part and the octet that says whether the rest is encrypted.
 *
 * @param {Buffer} bytes file contents (armoured or binary)
 * @returns {object[]} one `{keyAlgorithmOid, keyCurveOid?, keyBits?, keyId?,
 *   fingerprint?, createdAt?, expiresAt?, secret?, keyEncrypted?, subkey?,
 *   primaryKeyId?}` per key, in file order; a key of a version other than 4
 *   carries its `keyVersion` alone
 */
export declare function readOpenPgpKeys(bytes: Buffer): object[];
/**
 * The facts of the first primary key of an OpenPGP file (see
 * {@link readOpenPgpKeys}).
 *
 * @param {Buffer} bytes file contents (armoured or binary)
 * @returns {object} the facts, empty when no key packet is read
 */
export declare function readOpenPgpKey(bytes: Buffer): object;
//# sourceMappingURL=keyMaterial.d.ts.map