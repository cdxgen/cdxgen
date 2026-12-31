/**
 * Parse a `rebar.lock` file.
 *
 * @param {string} rebarLockFile Path to `rebar.lock`
 * @returns {{ pkgList: object[] }} Locked packages
 */
export declare function parseRebarLock(rebarLockFile: string): {
    pkgList: object[];
};
/**
 * Parse the period-terminated Erlang terms of a source text into plain values:
 * tuples and lists become arrays, and binaries, strings and atoms become
 * strings. Reading stops at the first term that cannot be parsed.
 *
 * @param {string} text Source text
 * @param {(error: Error) => void} [onError] Called when reading stops early
 * @returns {Array} Parsed terms, in file order
 */
export declare function parseErlangTerms(text: string, onError?: (error: Error) => void): any[];
//# sourceMappingURL=parsers-rebar.d.ts.map