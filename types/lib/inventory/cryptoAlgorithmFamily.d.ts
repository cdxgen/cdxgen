declare const ALGORITHM_FAMILIES: Set<any>;
export { ALGORITHM_FAMILIES as algorithmFamilies };
declare const FAMILY_RULES: (string | ((c: any) => any))[][];
export { FAMILY_RULES as familyRules };
/**
 * The order size of a registry curve that is not pairing-friendly, for a
 * curve whose name states no size or another number
 * (`id-tc26-gost-3410-12-512-paramSetA`, `Curve4417`).
 *
 * @param {string} curve Curve name, alias, OID or enum value
 * @returns {number|undefined} The order size in bits
 */
export declare function registryCurveSize(curve: string): number | undefined;
/**
 * The classical security strength SP 800-57 Part 1 Rev. 5 Table 2 gives a
 * key size, or undefined for a size that is not a positive integer or a
 * family the table does not cover.
 *
 * Each row of the table is the smallest size that reaches its strength, so
 * a size between two rows gets the strength of the largest row at or below
 * it: an RSA-4096 key reaches the 128 bits of the 3072-bit row but not the
 * 192 bits of the 7680-bit row, and a 521-bit curve is in the 512-and-above
 * row. The first row of the table reads "<= 80": a 1024-bit modulus or a
 * 160-bit curve gives at most 80 bits. A key below that row (RSA-512,
 * RSA-768, a 112-bit curve) is weaker still, and the table states no
 * smaller value, so it gets 80 as well: the most the table allows it, an
 * upper bound rather than an estimate. That keeps it below the 112 bits
 * NIST still approves, so CBS-003 reports it with the 1024-bit keys.
 *
 * @param {string} keyFamily rsa, ff or ec
 * @param {number|undefined} keySize Modulus length or curve size in bits
 * @returns {number|undefined} The strength in bits
 */
export declare function classicalSecurityStrength(keyFamily: string, keySize: number | undefined): number | undefined;
/**
 * The classical security strength of an elliptic curve named by its curve
 * name: the RFC 7748 strength of the 25519 and 448 curves, otherwise the SP
 * 800-57 strength of the curve size in the name.
 *
 * @param {string} curve Curve name ("nist/P-256", "other/Ed25519", "X448")
 * @returns {number|undefined} The strength in bits
 */
export declare function curveSecurityStrength(curve: string): number | undefined;
/**
 * The prime length of a named Diffie-Hellman group ("ffdhe3072", "modp14"),
 * or undefined for any other name.
 *
 * @param {string} name Group name
 * @returns {number|undefined} The prime length in bits
 */
export declare function namedGroupBits(name: string): number | undefined;
/**
 * The size of a curve: 255 for the 25519 curves and 448 for the 448 curves,
 * the order size for another registry curve outside the pairing-friendly
 * ones, otherwise the first run of 3 to 4 digits in the name ("BLS12-381" is
 * 381), or undefined when the name states no size.
 *
 * @param {string} curve Curve or parameter-set name
 * @returns {number|undefined} The curve size in bits
 */
export declare function curveDigits(curve: string): number | undefined;
/**
 * The key size an algorithm component states through its own identity: the
 * curve size for an elliptic-curve family, the modulus for a name or
 * parameter set that states one for the RSA and finite-field families. A
 * parameter set on its own decides nothing (a digest size such as "256" on
 * a signature is not a key size), so the name or family must say which
 * family the size belongs to.
 *
 * @param {Object} component A component with cryptoProperties
 * @returns {{keyFamily: string, keySize: number, curve?: string}|undefined}
 *   The family and size, with the curve name for an elliptic-curve key, or
 *   undefined when the component states no key size
 */
export declare function statedKeySize(component: Object): {
    keyFamily: string;
    keySize: number;
    curve?: string;
} | undefined;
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
 * Every algorithm name the primitive tables know, sorted, so the drift test
 * can check each name against the registry's family enum.
 *
 * @returns {string[]} The data/crypto-oid.json names of the primitive tables
 */
export declare function algorithmPrimitiveNames(): string[];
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
 * Apply resolved algorithm-family, curve and classical-security-level
 * properties to a cryptographic component's
 * `cryptoProperties.algorithmProperties`. The component is mutated in place.
 * The primitive comes from what the algorithm identity decides
 * (resolveAlgorithmPrimitive) whenever the name or OID settles it, whatever a
 * producer passed or an earlier call kept, so one algorithm resolves to the
 * same primitive in any collection order. Only when the identity decides
 * nothing does the producer's primitive stand. The family and the classical
 * security level are filled in the same way: a value a producer passed is
 * never overwritten, and the level is set only when the component's own
 * identity states a key size (see classicalSecurityStrength for how sizes
 * between and below the SP 800-57 Table 2 rows are read).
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