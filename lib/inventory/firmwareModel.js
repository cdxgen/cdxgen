// Text that comes out of an image of a device or a container. The readers of
// package databases pass every value through here.

const MAX_PROPERTY_LENGTH = 2048;

/**
 * Turn a value that came out of an image into text that is safe to store.
 * Control characters, bidirectional overrides and zero-width characters are
 * replaced with a space, and the length is bounded.
 *
 * @param {*} value Value from a report or an image
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Printable text, possibly empty
 */
export function firmwareText(value, maxLength = MAX_PROPERTY_LENGTH) {
  if (value === undefined || value === null) {
    return "";
  }
  const text = String(value)
    .slice(0, maxLength * 2)
    .replace(
      // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this removes
      /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g,
      " ",
    )
    .toWellFormed()
    .trim();
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}
