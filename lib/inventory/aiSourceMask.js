// Masking of comments and string contents in Python and JavaScript/TypeScript
// source, so the regular-expression scans of the AI collector read code and
// nothing else. Every view keeps the offsets and the line breaks of the
// original text, so a match in a view is a match at the same line of the file.

const JS_REGEX_PRECEDERS = new Set([
  "(",
  ",",
  "=",
  ":",
  "[",
  "!",
  "&",
  "|",
  "?",
  "{",
  "}",
  ";",
  "+",
  "-",
  "*",
  "%",
  "<",
  ">",
  "~",
  "^",
]);
const JS_REGEX_KEYWORDS = new Set([
  "return",
  "typeof",
  "case",
  "in",
  "of",
  "delete",
  "void",
  "throw",
  "new",
  "else",
  "do",
]);

const PYTHON_EXTENSIONS = new Set([".py", ".pyw"]);
const JS_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".cjs",
  ".mjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
]);

/**
 * Language of a source file for masking. Shell wrappers and prompt files have
 * none. Neither do notebooks, Vue and Svelte components, whose text holds the
 * code of other languages: aiEmbeddedSource.js takes it out and masks it.
 *
 * @param {string} filePath Path of the source file
 * @returns {"python"|"javascript"|undefined} Language, or undefined
 */
export const maskLanguageForPath = (filePath) => {
  const lower = String(filePath || "").toLowerCase();
  const dot = lower.lastIndexOf(".");
  const extension = dot === -1 ? "" : lower.slice(dot);
  if (PYTHON_EXTENSIONS.has(extension)) {
    return "python";
  }
  if (JS_EXTENSIONS.has(extension)) {
    return "javascript";
  }
  return undefined;
};

const maskPython = (raw, comments, strings) => {
  const length = raw.length;
  let index = 0;
  while (index < length) {
    const char = raw[index];
    if (char === "#") {
      const newline = raw.indexOf("\n", index);
      const end = newline === -1 ? length : newline;
      comments.push([index, end]);
      index = end;
    } else if (char === '"' || char === "'") {
      const triple = raw.startsWith(char.repeat(3), index);
      const quote = triple ? char.repeat(3) : char;
      const start = index + quote.length;
      let cursor = start;
      let end = length;
      let next = length;
      while (cursor < length) {
        const current = raw[cursor];
        if (current === "\\") {
          cursor += 2;
          continue;
        }
        if (triple) {
          if (raw.startsWith(quote, cursor)) {
            end = cursor;
            next = cursor + 3;
            break;
          }
        } else if (current === char) {
          end = cursor;
          next = cursor + 1;
          break;
        } else if (current === "\n") {
          end = cursor;
          next = cursor;
          break;
        }
        cursor += 1;
      }
      end = Math.min(end, length);
      strings.push([start, end]);
      index = Math.min(next, length);
    } else {
      index += 1;
    }
  }
};

/**
 * Offset of the backtick that closes a template literal. A template can hold
 * an expression that holds a template, to any depth, so the open ones are kept
 * in a list and not on the call stack.
 *
 * @param {string} raw Source text
 * @param {number} start Offset of the opening backtick
 * @returns {number} Offset of the closing backtick, or the length of the text
 */
const templateEnd = (raw, start) => {
  // For each open template, the number of braces open in its current
  // expression; zero while its text is read.
  const braces = [0];
  let cursor = start + 1;
  while (cursor < raw.length) {
    const char = raw[cursor];
    const last = braces.length - 1;
    if (char === "`") {
      if (braces[last]) {
        braces.push(0);
      } else {
        braces.pop();
        if (!braces.length) {
          return cursor;
        }
      }
    } else if (!braces[last]) {
      if (char === "\\") {
        cursor += 1;
      } else if (char === "$" && raw[cursor + 1] === "{") {
        braces[last] = 1;
        cursor += 1;
      }
    } else if (char === "{") {
      braces[last] += 1;
    } else if (char === "}") {
      braces[last] -= 1;
    }
    cursor += 1;
  }
  return raw.length;
};

const maskJavaScript = (raw, comments, strings) => {
  const length = raw.length;
  // The offsets at which a regular expression was looked for, one bit for
  // outside and one for inside a character class. An offset that is reached
  // again in the same state belongs to an expression its line does not close,
  // so no line is read once for each slash in it.
  let visited;
  const previousSignificant = (position) => {
    let cursor = position - 1;
    while (cursor >= 0 && /[ \t\r\n]/u.test(raw[cursor])) {
      cursor -= 1;
    }
    return cursor;
  };
  let index = 0;
  while (index < length) {
    const char = raw[index];
    const next = raw[index + 1];
    if (char === "/" && next === "/") {
      const newline = raw.indexOf("\n", index);
      const end = newline === -1 ? length : newline;
      comments.push([index, end]);
      index = end;
    } else if (char === "/" && next === "*") {
      const close = raw.indexOf("*/", index + 2);
      const end = close === -1 ? length : close + 2;
      comments.push([index, end]);
      index = end;
    } else if (char === '"' || char === "'") {
      let cursor = index + 1;
      while (cursor < length) {
        const current = raw[cursor];
        if (current === "\\") {
          cursor += 2;
        } else if (current === char || current === "\n") {
          break;
        } else {
          cursor += 1;
        }
      }
      const end = Math.min(cursor, length);
      strings.push([index + 1, end]);
      index = raw[end] === char ? end + 1 : end;
    } else if (char === "`") {
      const end = templateEnd(raw, index);
      strings.push([index + 1, end]);
      index = Math.min(end + 1, length);
    } else if (char === "/") {
      // A slash after an operator, an opening bracket or a keyword starts a
      // regular expression literal, whose quote characters are not strings.
      const before = previousSignificant(index);
      let startsRegex = before < 0 || JS_REGEX_PRECEDERS.has(raw[before]);
      if (!startsRegex && /[A-Za-z]/u.test(raw[before] || "")) {
        let wordStart = before;
        while (wordStart > 0 && /[A-Za-z]/u.test(raw[wordStart - 1])) {
          wordStart -= 1;
        }
        startsRegex = JS_REGEX_KEYWORDS.has(raw.slice(wordStart, before + 1));
      }
      if (startsRegex) {
        let cursor = index + 1;
        let inClass = false;
        let closed = false;
        visited ??= new Uint8Array(length);
        while (cursor < length && raw[cursor] !== "\n") {
          const state = inClass ? 2 : 1;
          if (visited[cursor] & state) {
            break;
          }
          visited[cursor] |= state;
          const current = raw[cursor];
          if (current === "\\") {
            cursor += 2;
            continue;
          }
          if (current === "[") {
            inClass = true;
          } else if (current === "]") {
            inClass = false;
          } else if (current === "/" && !inClass) {
            closed = true;
            break;
          }
          cursor += 1;
        }
        if (closed) {
          strings.push([index + 1, cursor]);
          index = cursor + 1;
          continue;
        }
      }
      index += 1;
    } else {
      index += 1;
    }
  }
};

const blank = (raw, ranges, onlyIfMultiline) => {
  if (!ranges.length) {
    return raw;
  }
  let result = "";
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (end <= start) {
      continue;
    }
    const piece = raw.slice(start, end);
    if (onlyIfMultiline && !piece.includes("\n")) {
      continue;
    }
    result += raw.slice(cursor, start);
    // Without the u flag an emoji becomes two blanks, one for each unit of its
    // length, so the offsets after it stay.
    result += piece.replaceAll(/[^\n]/g, " ");
    cursor = end;
  }
  return result + raw.slice(cursor);
};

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
export const maskSource = (raw, language) => {
  if (!language) {
    return { code: raw, raw, skeleton: raw };
  }
  const comments = [];
  const strings = [];
  if (language === "python") {
    maskPython(raw, comments, strings);
  } else {
    maskJavaScript(raw, comments, strings);
  }
  const ranges = [...comments, ...strings].sort((a, b) => a[0] - b[0]);
  const skeleton = blank(raw, ranges, false);
  const code = blank(
    blank(raw, comments, false),
    strings.slice().sort((a, b) => a[0] - b[0]),
    true,
  );
  return { code, raw, skeleton };
};

/**
 * Whether the character at an offset of the masked views is code, not the
 * content of a string.
 *
 * @param {{code: string, skeleton: string}} masked Views from maskSource
 * @param {number} index Offset
 * @returns {boolean} true when the offset is outside every string and comment
 */
export const isCodeAt = (masked, index) =>
  masked.skeleton[index] === masked.code[index];
