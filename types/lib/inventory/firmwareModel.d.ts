/**
 * Turn a value that came out of an image into text that is safe to store.
 * Control characters, bidirectional overrides and zero-width characters are
 * replaced with a space, and the length is bounded.
 *
 * @param {*} value Value from a report or an image
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Printable text, possibly empty
 */
export declare function firmwareText(value: any, maxLength?: number): string;
//# sourceMappingURL=firmwareModel.d.ts.map