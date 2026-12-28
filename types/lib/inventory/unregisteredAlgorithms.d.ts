/**
 * Describe an algorithm that the source scan reports without an OID, because
 * none is registered for it or the source states no size, digest or mode to
 * pick one. Nothing is added to what the name states.
 *
 * @param {string} name Algorithm name, in any spelling
 * @returns {{name: string, primitive: string, mode?: string, parameterSetIdentifier?: string, nistQuantumSecurityLevel?: number}|undefined}
 *   The description, or undefined when the name is not a known algorithm
 */
export declare function unregisteredAlgorithm(name: string): {
    name: string;
    primitive: string;
    mode?: string;
    parameterSetIdentifier?: string;
    nistQuantumSecurityLevel?: number;
} | undefined;
/**
 * Whether a component is one the source scan made for a known algorithm with no
 * OID: it names a source file or a JWK file as where it was read, and carries
 * the canonical name.
 *
 * @param {Object} component A CycloneDX cryptographic-asset component
 * @returns {boolean} True when the component may stay without an OID
 */
export declare function isUnregisteredSourceAlgorithm(component: Object): boolean;
//# sourceMappingURL=unregisteredAlgorithms.d.ts.map