/**
 * Resolve the primitive an algorithm's identity alone decides, from the
 * data/crypto-oid.json name (or its OID). Returns undefined when the name does
 * not decide a primitive (an ambiguous identity such as rsaEncryption, a bare
 * key type such as ecPublicKey or aes, or an unknown name), so the caller can
 * leave the field unset or let the usages decide.
 *
 * @param {string} name Algorithm name as it appears in data/crypto-oid.json
 * @param {string} [oid] Algorithm OID, checked when the name is unknown
 * @returns {string|undefined} A CycloneDX 1.7 primitive enum value, or undefined
 */
export declare function resolveAlgorithmPrimitive(name: string, oid?: string): string | undefined;
/**
 * Resolve a detected algorithm name to a CycloneDX 1.7 `algorithmFamily` enum
 * value. Returns undefined when no rule matches, so the caller can leave the
 * field unset rather than emitting an invalid value.
 *
 * @param {string} name Detected or OID algorithm name
 * @returns {string|undefined} A valid algorithmFamily enum value, or undefined
 */
export declare function resolveAlgorithmFamily(name: string): string | undefined;
/**
 * Resolve a curve name to the CycloneDX 1.7 `ellipticCurve` enum. When the
 * name cannot be mapped to the enum, the deprecated 1.6 free-text `curve`
 * property is returned instead so the cryptographic fact is preserved.
 *
 * @param {string} curveName Detected curve name
 * @returns {Object} `{ ellipticCurve }` when mappable, `{ curve }` when only
 *   the deprecated free-text form is available, or `{}` when no curve is named.
 */
export declare function resolveEllipticCurve(curveName: string): Object;
/**
 * Apply resolved algorithm-family and curve properties to a cryptographic
 * component's `cryptoProperties.algorithmProperties`. The component is mutated
 * in place. The primitive comes from what the algorithm identity decides
 * (resolveAlgorithmPrimitive) whenever the name or OID settles it, whatever a
 * producer passed or an earlier call kept, so one algorithm resolves to the
 * same primitive in any collection order. Only when the identity decides
 * nothing does the producer's primitive stand.
 *
 * @param {Object} component A CycloneDX cryptographic-asset component
 * @param {Object} context Detected context
 * @param {string} [context.name] Algorithm name used to resolve the family
 * @param {string} [context.primitive] Cryptographic primitive (e.g. "signature")
 * @param {string} [context.curve] Curve name to resolve
 * @returns {Object} The mutated component
 */
export declare function applyAlgorithmProperties(component: Object, context?: {
    name?: string;
    primitive?: string;
    curve?: string;
}): Object;
//# sourceMappingURL=cryptoAlgorithmFamily.d.ts.map