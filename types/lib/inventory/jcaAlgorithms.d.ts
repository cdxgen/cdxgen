/**
 * The identity context a JCA or JCE algorithm name resolves to, for
 * canonicalAlgorithm. The digest and scheme rows are generated from the
 * <hash>with<key family> tables above. Returns undefined for a name the
 * table does not know, so the caller decides what an unresolved detection
 * means.
 *
 * @param {string} name a JCA algorithm or transformation name
 * @returns {{name?: string, oid?: string, parameterSet?: string}|undefined} identity context
 */
export declare function jcaAlgorithmContext(name: string): {
    name?: string;
    oid?: string;
    parameterSet?: string;
} | undefined;
//# sourceMappingURL=jcaAlgorithms.d.ts.map