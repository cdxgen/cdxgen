/**
 * Facts about the parts of a firmware image that become component properties:
 * module build details, microcode targets, capsule versions and signatures.
 */
/** SHA-256 of a node as a CycloneDX hash list. */
export declare function sha256Hash(node: any): {
    alg: string;
    content: any;
}[] | undefined;
/**
 * CPU family, model and stepping in the form of Intel's release notes, from a
 * CPUID signature such as `0x00a40f41`.
 *
 * @param {string|undefined} signature CPUID signature in hexadecimal
 * @returns {string|undefined} For example `19-44-01`
 */
export declare function cpuFamilyModelStepping(signature: string | undefined): string | undefined;
/** Signature state of a part. cdxgen does not verify signatures. */
export declare function addSignature(component: any, signatures: any, digestMatches: any): void;
/** Facts of an update payload, which also describe an image with only one. */
export declare function addCapsuleFacts(component: any, payload: any): void;
/**
 * Record what is specific to a kind of component.
 *
 * @param {Object} component Component under construction, with its `identity`
 * @param {Object} part Answer of `describeFirmwarePart()`
 * @param {Object} node Node of the component
 * @param {Object} index Index of the report
 * @returns {void}
 */
export declare function addKindFacts(component: Object, part: Object, node: Object, index: Object): void;
//# sourceMappingURL=firmwarePartFacts.d.ts.map