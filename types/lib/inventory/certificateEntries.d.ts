export declare const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
export declare const OID_PKCS7_DATA = "1.2.840.113549.1.7.1";
/**
 * The finite-field Diffie-Hellman key algorithms: dhKeyAgreement of PKCS#3 and
 * dhpublicnumber of X9.42 (RFC 3279 section 2.3.3).
 */
export declare const DH_KEY_OIDS: Set<string>;
/**
 * Find PEM blocks anywhere in a text, the way trustinspector does: a BEGIN
 * marker, the END marker with the same label, and no other BEGIN in
 * between. A BEGIN without its END is skipped and the scan goes on after it.
 * The END markers are indexed once and read with one cursor per label, so
 * the scan is linear in the size of the text however many BEGIN markers it
 * holds.
 *
 * @param {string} text file contents decoded as Latin-1 (one character per
 *   byte, so `raw` hashes to the bytes in the file)
 * @param {number} [limit] attempts and blocks
 * @returns {{label: string, raw: string, body: string}[]} blocks in file
 *   order; `raw` runs from the first `-` of BEGIN through the last `-` of END
 */
export declare function scanPemBlocks(text: string, limit?: number): {
    label: string;
    raw: string;
    body: string;
}[];
/**
 * Decode a PEM body by the strict rules of RFC 7468: the base64 alphabet
 * only, padded. RFC 1421 header lines (`Name: value`) before the data are
 * skipped, as Go's pem.Decode skips them. Node's own base64 decoder silently
 * drops invalid characters, which would turn a corrupt block into a wrong
 * certificate.
 *
 * @param {string} body text between the BEGIN and END lines
 * @returns {Buffer|undefined} decoded bytes, undefined when the data is not valid base64
 */
export declare function decodePemBody(body: string): Buffer | undefined;
/**
 * Read the trust and reject lists of the X509_CERT_AUX that follows the
 * certificate in an OpenSSL `TRUSTED CERTIFICATE` block (x509_x509a.c:
 * `trust SEQUENCE OF OID`, `reject [0] SEQUENCE OF OID`). Elements are
 * walked one by one so a field this reader does not need cannot hide the
 * lists.
 *
 * @param {Buffer} aux the bytes after the certificate
 * @returns {{accepted: string[], rejected: string[]}} sorted purpose names
 */
export declare function parseCertificateAux(aux: Buffer): {
    accepted: string[];
    rejected: string[];
};
/**
 * Certificate entries of a PKCS#7 SignedData (RFC 5652 section 5.1): every
 * SEQUENCE in the optional `certificates [0]` set.
 *
 * @param {Buffer} bytes DER ContentInfo
 * @returns {object[]|undefined} entries, undefined when the bytes are not a SignedData
 */
export declare function readPkcs7Entries(bytes: Buffer): object[] | undefined;
/**
 * Certificate entries of a PEM text: the blocks labelled `CERTIFICATE`,
 * `X509 CERTIFICATE` and `TRUSTED CERTIFICATE`, and the certificates of
 * `PKCS7` and `CMS` blocks.
 *
 * @param {string} text file contents decoded as Latin-1
 * @returns {object[]} entries in file order
 */
export declare function pemEntries(text: string): object[];
/**
 * Whether the first bytes of a file are those of a DER or BER certificate:
 * SEQUENCE { SEQUENCE { [0] version OPTIONAL, serial INTEGER, signature
 * AlgorithmIdentifier, issuer Name, validity SEQUENCE { Time. The head may
 * end before the certificate does. An issuer that runs past the head is
 * accepted when it starts like a name.
 *
 * @param {Buffer} head first bytes of a file
 * @returns {boolean} true when the head is that of a certificate
 */
export declare function looksLikeCertificateHead(head: Buffer): boolean;
/**
 * Whether bytes begin like a Certificate: SEQUENCE { SEQUENCE { [0] version
 * or INTEGER serial, SEQUENCE { OID ... That tells a damaged certificate
 * from a private key, a CSR, a certificate revocation list or any other
 * SEQUENCE, and it reads element headers only, so a private key body is never
 * decoded.
 *
 * @param {Buffer} data bytes at the start of a DER element
 * @returns {boolean} true when the prefix is shaped like a certificate
 */
export declare function looksLikeCertificatePrefix(data: Buffer): boolean;
/**
 * Certificate entries of a DER file: every top-level element that is shaped
 * like a certificate, walked on its own so one bad element does not hide the
 * others. A certificate revocation list is passed over. The walk stops at
 * the first other element that is not shaped like a certificate (a private
 * key, a CSR, a trailing newline or padding), so what follows is neither read
 * nor hashed. An element that is cut short but
 * begins like a certificate is one unreadable entry.
 *
 * @param {Buffer} bytes file contents
 * @returns {object[]|undefined} entries, undefined when the first element is
 *   not a certificate
 */
export declare function derEntries(bytes: Buffer): object[] | undefined;
/**
 * Name the kind of a DER container from its outer element only: `PKCS7` for
 * a SignedData ContentInfo, `PKCS12` for a PFX.
 *
 * @param {Buffer} der file contents
 * @returns {string|undefined} container format
 */
export declare function sniffDerContainer(der: Buffer): string | undefined;
/**
 * Whether the element tags are those of a PKCS#1 RSAPrivateKey (RFC 8017
 * appendix A.1.2): nine INTEGERs, and after them the SEQUENCE of further
 * primes when the key has more than two.
 *
 * @param {number[]} tags tags of the elements inside the outer SEQUENCE
 * @returns {boolean} true for an RSA private key
 */
export declare function isRsaPrivateKeyTags(tags: number[]): boolean;
/**
 * Name a DER private key from the tags of its outer elements, never from
 * its contents: PKCS#1 RSAPrivateKey (nine INTEGERs), the DSA variant (six
 * INTEGERs, the same OpenSSL traditional shape), SEC 1 ECPrivateKey
 * (INTEGER, OCTET STRING), PKCS#8 (INTEGER, SEQUENCE, OCTET STRING) and
 * EncryptedPrivateKeyInfo (SEQUENCE, OCTET STRING). The names are the one
 * format vocabulary of the private-key producers: a format,
 * never an algorithm, so a DER PKCS#8 key is never called RSA.
 *
 * @param {Buffer} der file contents
 * @returns {string|undefined} `PKCS1`, `SEC1`, `PKCS8`, `ENCRYPTED-PKCS8`
 */
export declare function derPrivateKeyFormat(der: Buffer): string | undefined;
/**
 * The algorithm facts a DER private key names, read without decoding the
 * key: the AlgorithmIdentifier of a PKCS#8 PrivateKeyInfo (RFC 5208, in
 * the one-shot form RFC 5958 gives), the
 * [0] parameters of an RFC 5915 SEC1 EC key, or the shape of a PKCS#1 RSA
 * (RFC 8017) or DSA key. An encrypted container (RFC 5958
 * EncryptedPrivateKeyInfo) names the encryption of the file, not the key,
 * and is not walked here. No key value is ever read.
 *
 * @param {Buffer} der decoded key bytes
 * @returns {{keyAlgorithmOid: string, curveOid?: string, keyBits?: number}|undefined}
 *   undefined when the shape is none of the reader's
 */
export declare function derPrivateKeyAlgorithm(der: Buffer): {
    keyAlgorithmOid: string;
    curveOid?: string;
    keyBits?: number;
} | undefined;
/**
 * Name the Java keystore format a file starts like. The first two octets
 * name the format; `complete` is true when all four octets of the magic are
 * present, which is what a reader needs to frame the store, while a head
 * that stops after two octets still names the format.
 *
 * @param {Buffer} bytes first bytes of a file
 * @returns {{format: string, complete: boolean}|undefined} the format, or
 *   undefined when no keystore magic starts the bytes
 */
export declare function javaKeystoreMagic(bytes: Buffer): {
    format: string;
    complete: boolean;
} | undefined;
/**
 * List the certificates of a JKS or JCEKS keystore: trusted-certificate
 * entries and the certificate chain of every private-key entry. Each
 * private-key entry is paired with its certificate through the alias both
 * carry (the alias is stored in the clear); the encrypted key bytes are
 * skipped by length and never read. The integrity digest is not read.
 *
 * @param {Buffer} bytes file contents
 * @returns {{format: string, entries: object[], privateKeyEntries: number, secretKeyEntries: number, keyPairings: object[], complete: boolean}|undefined}
 *   undefined when the bytes carry neither magic; `complete` is false when
 *   the walk stopped early (truncation, a JCEKS secret-key entry) or an entry
 *   is unreadable; `keyPairings` pairs a private-key entry's alias with the
 *   SHA-256 of the first certificate of its chain, when a chain was read
 */
export declare function readJavaKeystore(bytes: Buffer): {
    format: string;
    entries: object[];
    privateKeyEntries: number;
    secretKeyEntries: number;
    keyPairings: object[];
    complete: boolean;
} | undefined;
//# sourceMappingURL=certificateEntries.d.ts.map