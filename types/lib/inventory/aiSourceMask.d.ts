/**
 * Language of a source file for masking. Notebooks, Vue and Svelte templates,
 * shell wrappers and prompt files are not masked: their text is not plain
 * Python or JavaScript.
 *
 * @param {string} filePath Path of the source file
 * @returns {"python"|"javascript"|undefined} Language, or undefined
 */
export declare const maskLanguageForPath: (filePath: string) => "python" | "javascript" | undefined;
/**
 * Build the views of a source file that the collector scans.
 *
 * `code` has the comments blanked and the contents of multi-line strings
 * (Python docstrings, JavaScript templates) blanked, so an import or a URL
 * that only appears in prose is not read, while the literals of single-line
 * strings stay readable for the model and URL scans. `skeleton` has the
 * contents of every string blanked as well, so a parenthesis or a keyword
 * inside a string is never mistaken for code. A match of `code` starts in
 * code, not in a string, when `skeleton` holds the same character at its
 * offset (see isCodeAt). Blanked characters become spaces and line breaks
 * stay, so offsets and line numbers are those of the original text.
 *
 * @param {string} raw Source text
 * @param {"python"|"javascript"|undefined} language Language; undefined leaves the text unmasked
 * @returns {{code: string, skeleton: string, raw: string}} Views of the text
 */
export declare const maskSource: (raw: string, language: "python" | "javascript" | undefined) => {
    code: string;
    skeleton: string;
    raw: string;
};
/**
 * Whether the character at an offset of the masked views is code, not the
 * content of a string.
 *
 * @param {{code: string, skeleton: string}} masked Views from maskSource
 * @param {number} index Offset
 * @returns {boolean} true when the offset is outside every string and comment
 */
export declare const isCodeAt: (masked: {
    code: string;
    skeleton: string;
}, index: number) => boolean;
//# sourceMappingURL=aiSourceMask.d.ts.map