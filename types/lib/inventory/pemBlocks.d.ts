/**
 * Split PEM text into labelled blocks without decoding them. Only the label
 * line and the matching END line matter; the caller decides which labels to
 * parse. Bounded by block count.
 *
 * @param {string} text file contents
 * @returns {{label: string, body: string}[]} blocks in file order
 */
export declare function splitPemBlocks(text: string): {
    label: string;
    body: string;
}[];
//# sourceMappingURL=pemBlocks.d.ts.map