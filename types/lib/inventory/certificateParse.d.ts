export declare const MAX_CERT_DER_BYTES: number;
/**
 * Walk one certificate. Accepts BER lengths and indefinite-length
 * encodings. A DER private key, a PKCS container or any other SEQUENCE that
 * is not shaped like a certificate gives undefined.
 *
 * @param {Buffer} buffer bytes holding the certificate at `offset`
 * @param {number} [offset] start of the outer SEQUENCE
 * @param {number} [end] exclusive end
 * @returns {object|undefined} spans and fields of the certificate
 */
export declare function walkCertificate(buffer: Buffer, offset?: number, end?: number): object | undefined;
/**
 * Read the SubjectPublicKeyInfo: the algorithm, its parameters and the size
 * the key states. A key that cannot be decoded keeps its algorithm and has
 * no size.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {object} `{algorithmOid, curveOid, explicitParameters, keyBits,
 *   rsaPublicExponent, damaged, ...}`
 */
export declare function readPublicKeyInfo(walk: object): object;
/**
 * Format an instant as an RFC 3339 UTC date-time without a fraction. A
 * string is parsed as a date, a Date is used as it is.
 *
 * @param {Date|string|undefined} date instant to format
 * @returns {string|undefined} `YYYY-MM-DDTHH:MM:SSZ`, or undefined for a
 *   missing or invalid date and for a year outside 0000-9999 (RFC 3339
 *   allows a four-digit year only; toISOString prints expanded years as
 *   +YYYYYY/-YYYYYY, which no schema date-time accepts)
 */
export declare function rfc3339DateTime(date: Date | string | undefined): string | undefined;
/**
 * Read a validity time as RFC 3339 UTC. With `strict` the format must be one
 * Go's parser accepts; without it a missing zone, missing seconds and a
 * fraction are read as well.
 *
 * @param {Buffer} der input buffer
 * @param {object} tlv UTCTime or GeneralizedTime
 * @param {boolean} strict apply the strict formats
 * @returns {string|undefined} time, or undefined when it cannot be read
 */
export declare function readCertTime(der: Buffer, tlv: object, strict?: boolean): string | undefined;
/**
 * List the extensions of a walked certificate. Each Extension is read the way
 * parseExtension of crypto/x509 reads it: the OID, the criticality when a
 * BOOLEAN follows, the extnValue OCTET STRING, and nothing after them. An
 * entry whose OID or value cannot be read is left out.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {{list: object[], issue: string|undefined}} `{oid, critical,
 *   start, end}` per extension (start and end bound the extnValue content),
 *   and the parse issue of the first entry the reference refuses, before it
 *   looks at any value: an unreadable entry, a criticality that is not one
 *   octet of 0x00 or 0xff, or an OID that appeared before
 */
export declare function readExtensions(walk: object): {
    list: object[];
    issue: string | undefined;
};
/**
 * Read a SubjectPublicKeyInfo that is not inside a certificate (a public key
 * file) and apply the checks made of the key in one: the result has the
 * fields {@link readPublicKeyInfo} gives and the fixed code from the shared
 * list, or none when a strict parser accepts the key and its value is sound.
 *
 * @param {Buffer} spkiDer one SubjectPublicKeyInfo, as stored
 * @returns {{info: object, issues: string[]}|undefined} the key and its
 *   parse issues; undefined when the bytes are not shaped like an SPKI
 */
export declare function inspectSpki(spkiDer: Buffer): {
    info: object;
    issues: string[];
} | undefined;
/**
 * Say why a strict parser would refuse a walked certificate, as the first
 * fixed code from the shared list (see docs/CBOM_CERTIFICATES.md), and what
 * else is wrong with it: a public key that does not decode although such a
 * parser does not notice, a key that protects nothing, whether or not the
 * certificate is refused, and bytes after the certificate. An empty list
 * means none of these applies.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @param {object} [options] `{trailing}` true when bytes followed the
 *   certificate inside one PEM block
 * @returns {string[]} issue codes
 */
export declare function strictIssues(walk: object, { trailing }?: object): string[];
/**
 * Read every identity field the walk can reach: names, serial, validity,
 * key, signature algorithm, key identifiers, basic constraints and DNS
 * names. A field that cannot be read is left out.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {object} fields
 */
export declare function readCertificateFields(walk: object): object;
export declare const EXT_KEY_USAGE_NAMES: {
    "2.5.29.37.0": string;
    "1.3.6.1.5.5.7.3.1": string;
    "1.3.6.1.5.5.7.3.2": string;
    "1.3.6.1.5.5.7.3.3": string;
    "1.3.6.1.5.5.7.3.4": string;
    "1.3.6.1.5.5.7.3.5": string;
    "1.3.6.1.5.5.7.3.6": string;
    "1.3.6.1.5.5.7.3.7": string;
    "1.3.6.1.5.5.7.3.8": string;
    "1.3.6.1.5.5.7.3.9": string;
    "1.3.6.1.4.1.311.10.3.3": string;
    "2.16.840.1.113730.4.1": string;
    "1.3.6.1.4.1.311.2.1.22": string;
    "1.3.6.1.4.1.311.61.1.1": string;
};
//# sourceMappingURL=certificateParse.d.ts.map