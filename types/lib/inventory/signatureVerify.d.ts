/**
 * Check one certificate signature from raw bytes.
 *
 * @param {object} signed `{tbs, algorithm, signature}`: the child's stored
 *   tbsCertificate TLV bytes, its outer signatureAlgorithm TLV bytes and the
 *   signature BIT STRING TLV bytes
 * @param {Buffer} parentSpki the issuer's SubjectPublicKeyInfo DER
 * @param {string} [parentKeyOid] the OID of that key's algorithm, when known
 * @returns {boolean|undefined} true when the signature verifies, false when it
 *   was checked and does not (or the key family cannot have made it),
 *   undefined when it could not be checked here
 */
export declare function verifyCertificateSignature(signed: object, parentSpki: Buffer, parentKeyOid?: string): boolean | undefined;
//# sourceMappingURL=signatureVerify.d.ts.map