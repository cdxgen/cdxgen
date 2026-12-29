export declare const PQ_ALGORITHMS: any;
/**
 * The OID a post-quantum algorithm name spells, or undefined when the name
 * is not one the table records.
 *
 * @param {string} name detected algorithm name
 * @returns {string|undefined} dotted OID
 */
export declare function pqAlgorithmOidByName(name: string): string | undefined;
/**
 * The post-quantum table entry for an OID.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {object|undefined} table entry, or undefined for a classical OID
 */
export declare function pqAlgorithmEntry(oid: string): object | undefined;
/**
 * Whether an OID names a post-quantum algorithm: a FIPS 203/204/205 set, its
 * pre-hash form, an RFC 10073 composite, or a stateful hash-based signature
 * (HSS/LMS RFC 8554 with the X.509 identifier of RFC 9708, XMSS and XMSS^MT
 * RFC 8391 with the X.509 identifiers of RFC 9802; NIST SP 800-208). A
 * composite key or signature counts as post-quantum material even though no
 * NIST category is assigned to the combination.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is post-quantum
 */
export declare function isPostQuantumAlgorithmOid(oid: string): boolean;
/**
 * Whether an OID names a key form that RFC 9881 section 8.3 forbids in X.509
 * certificates (HashML-DSA). A certificate carrying one is reported, not
 * rejected: the CBOM states facts.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the key form must not appear in a certificate
 */
export declare function x509KeyForbiddenInCertificate(oid: string): boolean;
declare const KEY_NAMES_BY_OID: {
    "1.2.840.113549.1.1.1": string;
    "1.2.840.113549.1.1.10": string;
    "1.2.840.10045.2.1": string;
    "1.2.840.10040.4.1": string;
    "1.3.101.112": string;
    "1.3.101.113": string;
    "1.3.101.110": string;
    "1.3.101.111": string;
};
declare const SIGNATURE_NAMES_BY_OID: {
    "1.2.840.113549.1.1.4": string;
    "1.2.840.113549.1.1.5": string;
    "1.2.840.113549.1.1.11": string;
    "1.2.840.113549.1.1.12": string;
    "1.2.840.113549.1.1.13": string;
    "1.2.840.113549.1.1.14": string;
    "1.2.840.10045.4.1": string;
    "1.2.840.10045.4.3.1": string;
    "1.2.840.10045.4.3.2": string;
    "1.2.840.10045.4.3.3": string;
    "1.2.840.10045.4.3.4": string;
    "1.2.840.10040.4.3": string;
    "2.16.840.1.101.3.4.3.2": string;
    "1.2.156.10197.1.501": string;
    "1.2.156.10197.1.504": string;
    "1.2.643.2.2.3": string;
    "1.2.643.7.1.1.3.2": string;
    "1.2.643.7.1.1.3.3": string;
};
/**
 * Whether an OID names a classical signature algorithm the tables know.
 * The complement of the post-quantum and classical tables together is not
 * classical: it holds the schemes no table classifies, and the OIDs that
 * state no signature at all.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is a known classical signature algorithm
 */
export declare function isClassicalSignatureAlgorithmOid(oid: string): boolean;
/**
 * Whether an OID states that a certificate carries no signature.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID names the absence of a signature
 */
export declare function isNoSignatureAlgorithmOid(oid: string): boolean;
/**
 * Whether an OID names a classical key-pair algorithm the tables know. The
 * agreement-only OIDs (X25519, X448) and the schemes no table knows are
 * not key pairs a certificate re-key moves.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {boolean} true when the OID is a known classical key algorithm
 */
export declare function isClassicalKeyAlgorithmOid(oid: string): boolean;
export { KEY_NAMES_BY_OID, SIGNATURE_NAMES_BY_OID };
/**
 * Build the bom-ref of an algorithm identity. The parameter set is the part
 * after the OID; a post-quantum algorithm encodes its parameter set in the
 * OID and carries none.
 *
 * @param {string} name canonical algorithm name
 * @param {string} oid dotted algorithm OID
 * @param {string} [parameterSetId] parameter-set suffix, omitted for PQ
 * @returns {string} bom-ref
 */
export declare function buildAlgorithmBomRef(name: string, oid: string, parameterSetId?: string): string;
/**
 * The bom-ref of an algorithm component that has no OID (AES-CTR, or AES of
 * an unknown size): the name is all that identifies it.
 *
 * @param {string} name algorithm name
 * @returns {string} bom-ref
 */
export declare function buildNamedAlgorithmBomRef(name: string): string;
/**
 * The short form a curve contributes to a classical EC name and ref: P256
 * for the NIST prime curves, otherwise the registry name (secp256k1,
 * brainpoolP256r1). SM2 is its own algorithm, not a curve suffix.
 *
 * @param {string} [curveOid] named-curve OID from a DER walk
 * @param {string} [curveName] curve name a producer saw, when it has no OID
 * @returns {string|undefined} short name, or undefined when unknown or SM2
 */
export declare function curveShortName(curveOid?: string, curveName?: string): string | undefined;
/**
 * Name a classical key algorithm the way the BOM model requires, from the
 * SPKI OID and the parameters the producer saw, never from a platform name
 * for an algorithm it may not know. Post-quantum names come from the shared
 * table; RSA-PSS always resolves to the scheme name RSASSA-PSS, whatever the
 * key size. Unknown algorithms keep their dotted OID.
 *
 * @param {object} context `{oid, curveOid, curve, bits}` from the DER walk,
 *   the report or the source analysis
 * @returns {string|undefined} key name such as `ML-DSA-65`, `RSA-2048`, `ECDSA-P256`
 */
export declare function keyAlgorithmName(context: object): string | undefined;
/**
 * The short key-type name the certificate's algorithm property carries, the
 * same spellings the trustinspector binary reports for the same key: the
 * classical families by their common name, the SM2 curve by its own, the
 * post-quantum table name for a PQ OID, and the dotted OID when nothing
 * else names the key. Unlike keyAlgorithmName this
 * carries no size, so both producers write one value per key type.
 *
 * @param {object} context `{oid, curveOid}` from the DER walk or the report
 * @returns {string|undefined} key type such as `RSA`, `ECDSA`, `SM2`, `ML-DSA-65`
 */
export declare function publicKeyType(context: object): string | undefined;
/**
 * Name a signature algorithm: the post-quantum table first (an ML-DSA
 * certificate signs with the key's algorithm), then Go's classical names,
 * then the name of the OID's algorithm component, then the dotted OID. Never
 * "0" or "unknown".
 *
 * @param {object} context `{oid}` or a trusted producer name
 * @returns {string|undefined} signature name such as `ML-DSA-65`, `SHA256-RSA`
 */
export declare function signatureAlgorithmName(context: object): string | undefined;
/**
 * The algorithmProperties an OID alone decides: primitive, parameter set and
 * NIST quantum security level from the shared table for a post-quantum
 * algorithm; the category the standard states for a classical one (0 for an
 * algorithm a quantum computer breaks, the AES and SHA categories for a
 * symmetric cipher or a digest) and nothing where the standard states none.
 * The size and curve variants are the caller's to add.
 *
 * @param {string} oid dotted algorithm OID
 * @returns {object|undefined} `{primitive, parameterSetIdentifier, nistQuantumSecurityLevel}` when known
 */
export declare function algorithmComponentMetadata(oid: string): object | undefined;
/**
 * The algorithm family of an id-ecPublicKey component from the operations
 * seen for it. ECDH when a key derivation is seen and no signing, verifying
 * or tagging is; ECDSA otherwise, including when nothing is seen.
 *
 * @param {string} oid dotted algorithm OID of the component
 * @param {string[]} [cryptoFunctions] operations seen for the component
 * @returns {string|undefined} `"ECDH"` or `"ECDSA"` for an id-ecPublicKey
 *   component, undefined for every other OID
 */
export declare function ecPublicKeyFamily(oid: string, cryptoFunctions?: string[]): string | undefined;
/**
 * Set the family, primitive and name of an id-ecPublicKey component from the
 * operations recorded on it. The name follows the family (`ECDH-P384` for a
 * key only used for agreement, `ECDSA-P384` otherwise); the bom-ref names the
 * key (`EC-P384`) and does not change. Components with any other OID are
 * left alone.
 *
 * @param {object} component cryptographic-asset component
 * @param {string[]} [operations] the operations to read instead of the
 *   component's own cryptoFunctions, for a producer whose use fact is a
 *   certificate's keyUsage rather than a recorded operation
 * @returns {string|undefined} the family set, or undefined when none applies
 */
export declare function applyEcPublicKeyFamily(component: object, operations?: string[]): string | undefined;
/**
 * One identity for an algorithm: the canonical name, its bom-ref, and every
 * algorithmProperties field the identity alone decides. The producer passes
 * what it saw; the identity never guesses a size or a curve it was not
 * given. Returns undefined when the OID (or the only name given) maps to no
 * algorithm, so the caller skips the detection rather than emitting a
 * component without an OID.
 *
 * @param {object} context What the producer saw
 * @param {string} [context.oid] dotted algorithm OID
 * @param {string} [context.name] detected algorithm name, used to find the OID
 * @param {string} [context.curve] curve name the producer saw
 * @param {string} [context.curveOid] curve OID from a DER walk, over the name
 * @param {number} [context.keyBits] RSA or DSA modulus length, or the length
 *   of a Diffie-Hellman prime, in bits
 * @param {string} [context.parameterSet] parameter-set string for a generic
 *   OID (a Diffie-Hellman group, say), carried into the ref as-is
 * @param {string} [context.role] `"key"` or `"signature"`; informational
 * @returns {object|undefined} `{name, bomRef, oid, kind, algorithmFamily,
 *   primitive, parameterSetIdentifier, nistQuantumSecurityLevel,
 *   ellipticCurve, identityKey}`
 */
export declare function canonicalAlgorithm(context?: {
    oid?: string;
    name?: string;
    curve?: string;
    curveOid?: string;
    keyBits?: number;
    parameterSet?: string;
    role?: string;
}): object | undefined;
//# sourceMappingURL=cryptoIdentity.d.ts.map