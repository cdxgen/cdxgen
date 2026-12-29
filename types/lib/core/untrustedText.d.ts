/**
 * Names that somebody outside the project chose, such as the key ID of an SSH
 * certificate, made fit for a BOM property and for a finding.
 *
 * Layer 0: this module imports nothing outside `lib/core`.
 */
/** The longest name that is kept whole, in characters. */
export declare const MAX_UNTRUSTED_NAME_CHARS = 256;
/**
 * Bound a name for a BOM or a message. Credentials are redacted as in every
 * other free text of a BOM, characters that cannot be seen or that change how
 * the text is displayed are written as `\u` escapes, and a name longer than
 * MAX_UNTRUSTED_NAME_CHARS ends in `... (truncated)`. Bounding a name that
 * has been bounded changes nothing.
 *
 * @param {unknown} value Name to bound
 * @returns {string} The name, empty when there is none
 */
export declare function boundUntrustedName(value: unknown): string;
/**
 * Read the bytes of a name as UTF-8. Bytes that are not valid UTF-8 make the
 * whole name ASCII, with every other byte written as `\x` and two digits, so
 * that two different names stay different.
 *
 * @param {Uint8Array} bytes Bytes of the name
 * @returns {string} The name as text, not yet bounded
 */
export declare function decodeUntrustedName(bytes: Uint8Array): string;
//# sourceMappingURL=untrustedText.d.ts.map