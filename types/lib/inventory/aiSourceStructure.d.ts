/**
 * Create the structure index of a masked source. The brackets are read at
 * once; the blocks and variables are built on first use.
 *
 * @param {{code: string, skeleton: string}} masked Views from maskSource
 * @param {"python"|"javascript"} language Language of the source
 * @returns {Object} Index with the readers used by the model reference resolver
 */
export declare const createSourceStructure: (masked: {
    code: string;
    skeleton: string;
}, language: "python" | "javascript") => Object;
//# sourceMappingURL=aiSourceStructure.d.ts.map