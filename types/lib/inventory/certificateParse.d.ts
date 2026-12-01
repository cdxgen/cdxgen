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
 * List the extensions of a walked certificate.
 *
 * @param {object} walk result of {@link walkCertificate}
 * @returns {{list: object[], ok: boolean}} `{oid, critical, start, end}` per
 *   extension (start and end bound the extnValue content)
 */
export declare function readExtensions(walk: object): {
    list: object[];
    ok: boolean;
};
/**
 * Say why a strict parser would refuse a walked certificate, as the first
 * fixed code from the shared list (see docs/CBOM_CERTIFICATES.md). An empty
 * list means a strict parser accepts it.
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
//# sourceMappingURL=certificateParse.d.ts.map