/**
 * The cdx:crypto: certificate facts a BOM written by another tool states
 * only in CycloneDX fields (cdxgen/cdxgen#5058). The certificate rules and
 * the post-quantum views read `cdx:crypto:certRole`,
 * `cdx:crypto:publicKeyAlgorithmOid`, `cdx:crypto:signatureAlgorithmOid` and
 * `cdx:crypto:signatureAlgorithm`, which cdxgen writes itself. A CBOM
 * that carries the same facts as
 * `certificateProperties.relatedCryptographicAssets` (and the deprecated
 * `signatureAlgorithmRef`/`subjectPublicKeyRef` in 1.6 documents) plus the
 * `basicConstraints` extension says nothing to those readers until the
 * facts are derived. This module derives them from the CycloneDX fields;
 * a property the component already carries always wins. The one
 * exception is spelling: a stated OID property whose value is a padded
 * dotted OID is rewritten in normalized form, because the audit rules
 * read the property directly and the algorithm tables list the
 * normalized spelling.
 */
/**
 * The certRole, publicKeyAlgorithmOid, signatureAlgorithmOid and
 * signatureAlgorithm a certificate component states in CycloneDX fields,
 * each undefined when the document does not say. The signature OID comes
 * from the `algorithm` related asset (falling back to the deprecated
 * `signatureAlgorithmRef`); the public key OID from the `publicKey`
 * related asset (falling back to `subjectPublicKeyRef`); the role from
 * the `basicConstraints` extension and the issuer and subject names. The
 * signature name is the algorithm asset's own name, falling back to the
 * algorithm tables for the OID, which names a scheme the tables do not
 * know by its dotted OID.
 *
 * @param {Object} certificate A certificate component
 * @param {Map} [byRef] bom-ref to component map used to resolve references
 * @returns {{certRole: (string|undefined), publicKeyAlgorithmOid: (string|undefined), signatureAlgorithmOid: (string|undefined), signatureAlgorithm: (string|undefined)}}
 *   the derived facts
 */
export declare function derivedCertificateFacts(certificate: Object, byRef?: Map<any, any>): {
    certRole: (string | undefined);
    publicKeyAlgorithmOid: (string | undefined);
    signatureAlgorithmOid: (string | undefined);
    signatureAlgorithm: (string | undefined);
};
/**
 * The value of a `cdx:crypto:` certificate property, derived from the
 * CycloneDX fields when the component does not carry the property itself.
 * A property already present always wins.
 *
 * @param {Object} certificate A certificate component
 * @param {string} name Property name, such as `cdx:crypto:certRole`
 * @param {Map} [byRef] bom-ref to component map used to resolve references
 * @returns {(string|undefined)} The property value, or undefined
 */
export declare function effectiveCertificateProperty(certificate: Object, name: string, byRef?: Map<any, any>): (string | undefined);
/**
 * Write the derived certificate facts onto every certificate component
 * that does not already carry them, so the audit rules read the same
 * facts on a foreign CBOM as on one cdxgen wrote. Properties already
 * present keep their values, except that a padded stated OID is
 * rewritten in normalized form as described at the top of this module;
 * the same rewrite applies to the OID properties of algorithm assets,
 * which receive no derived certificate facts.
 *
 * @param {Object} bomJson The BOM model to complete (mutated in place)
 * @returns {number} Count of properties added
 */
export declare function applyDerivedCertificateProperties(bomJson: Object): number;
//# sourceMappingURL=certificateDerivedProps.d.ts.map