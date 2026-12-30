/**
 * Check the public point of an elliptic curve key the way Go's crypto/x509
 * does, which reads the uncompressed form only (SEC 1 section 2.3.3) and
 * wants both coordinates below p and the point on the curve.
 *
 * @param {string} curveOid named curve
 * @param {Buffer} point content of the subjectPublicKey BIT STRING
 * @returns {string|undefined} the parse issue: `ec-unsupported-curve`,
 *   `ec-compressed-point` or `ec-invalid-point`
 */
export declare function ecPointIssue(curveOid: string, point: Buffer): string | undefined;
/**
 * Whether a key of an algorithm with fixed-length public keys and no
 * parameters (X25519, X448, Ed25519, Ed448, ML-DSA, ML-KEM, SLH-DSA) breaks
 * either rule.
 *
 * @param {string} algorithmOid key algorithm
 * @param {boolean} hasParameters whether the AlgorithmIdentifier has any
 * @param {number} length bytes of the key
 * @returns {string|undefined} `invalid-public-key`, or undefined when the
 *   shape is right or the algorithm is another one
 */
export declare function rawKeyShapeIssue(algorithmOid: string, hasParameters: boolean, length: number): string | undefined;
/**
 * Check the value of a key whose shape {@link rawKeyShapeIssue} accepts.
 * A small-order point (`low-order-public-key`) and a key whose polynomial
 * vector is zero (`zero-public-key`) decode, but anyone can forge a signature
 * for them or compute the shared secret. A key its standard says does not
 * decode is `invalid-public-key`. An X25519 or X448 value that is not
 * reduced, or on the twist, is no issue: RFC 7748 section 5 says to accept
 * it.
 *
 * @param {string} algorithmOid key algorithm
 * @param {Buffer} key content of the subjectPublicKey BIT STRING
 * @returns {string|undefined} the parse issue
 */
export declare function rawKeyValueIssue(algorithmOid: string, key: Buffer): string | undefined;
//# sourceMappingURL=publicKeyChecks.d.ts.map