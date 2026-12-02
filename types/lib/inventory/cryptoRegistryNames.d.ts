/**
 * The CycloneDX registry spelling of an OID-registry algorithm name.
 *
 * @param {string} name name from data/crypto-oid.json, such as `aes256-GCM`
 * @returns {string|undefined} registry name such as `AES-256-GCM`, or
 *   undefined when no rule recognises the name
 */
export declare function registryNameOfOidName(name: string): string | undefined;
/**
 * The NIST quantum security category a classical algorithm name states, or
 * undefined when the standard states none. Never defaults to 0: an unknown
 * algorithm has no category rather than a false one.
 *
 * 0 means a quantum computer (or a classical attack) breaks the algorithm:
 * RSA, DSA, finite-field and elliptic-curve algorithms, and MD5, SHA-1, DES,
 * 3DES and RC4. Block ciphers and their modes take the category of their key
 * size (AES-128 1, AES-192 3, AES-256 5, and the same for the ciphers that
 * state a key size in the name). A digest takes its collision category.
 * HMAC, KDFs and XOFs carry none: NIST does not assign one.
 *
 * @param {string} name registry name of the algorithm
 * @returns {number|undefined} category 0 to 5, or undefined
 */
export declare function classicalQuantumSecurityLevel(name: string): number | undefined;
//# sourceMappingURL=cryptoRegistryNames.d.ts.map