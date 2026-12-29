/**
 * Names that somebody outside the project chose, such as the key ID of an SSH
 * certificate, made fit for a BOM property and for a finding.
 *
 * Layer 0: this module imports nothing outside `lib/core`.
 */

import { sanitizeBomText } from "./propertySanitizer.js";

/** The longest name that is kept whole, in characters. */
export const MAX_UNTRUSTED_NAME_CHARS = 256;

const TRUNCATED = "... (truncated)";
// Text past this point cannot change what the first characters are redacted
// to, unless a single token is longer than the difference.
const MAX_SCANNED_CHARS = 4096;

// Characters that move the cursor, reorder the text around them or cannot be
// seen: controls, format characters (bidirectional and zero-width ones
// included), line and paragraph separators, private-use characters, unpaired
// surrogates, blanks other than the space, and the default ignorable ones.
const UNSEEN_CHARACTERS =
  /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cs}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/gu;

const escapeUnseen = (text) =>
  text.replace(UNSEEN_CHARACTERS, (character) =>
    Array.from(
      { length: character.length },
      (_, index) =>
        `\\u${character.charCodeAt(index).toString(16).padStart(4, "0")}`,
    ).join(""),
  );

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
export function boundUntrustedName(value) {
  const text = String(value ?? "");
  const name = escapeUnseen(sanitizeBomText(text.slice(0, MAX_SCANNED_CHARS)));
  const kept = name.endsWith(TRUNCATED)
    ? name.slice(0, -TRUNCATED.length)
    : name;
  if (
    text.length <= MAX_SCANNED_CHARS &&
    (name.length <= MAX_UNTRUSTED_NAME_CHARS ||
      (kept !== name && kept.length <= MAX_UNTRUSTED_NAME_CHARS))
  ) {
    return name;
  }
  // A cut must not leave half of a surrogate pair or of an escape behind.
  const cut = name
    .slice(0, MAX_UNTRUSTED_NAME_CHARS)
    .replace(/[\uD800-\uDBFF]$|\\(?:u[0-9a-f]{0,3}|x[0-9a-f]?)?$/u, "");
  return `${cut}${TRUNCATED}`;
}

/**
 * Read the bytes of a name as UTF-8. Bytes that are not valid UTF-8 make the
 * whole name ASCII, with every other byte written as `\x` and two digits, so
 * that two different names stay different.
 *
 * @param {Uint8Array} bytes Bytes of the name
 * @returns {string} The name as text, not yet bounded
 */
export function decodeUntrustedName(bytes) {
  try {
    // ignoreBOM keeps a leading byte order mark, which is then escaped.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    return Buffer.from(bytes)
      .toString("latin1")
      .replace(
        /[\x80-\xff]/g,
        (character) => `\\x${character.charCodeAt(0).toString(16)}`,
      );
  }
}
