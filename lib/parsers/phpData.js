// Readers of the two ways PHP programs store arrays: the format of serialize(),
// and a PHP file that returns an array literal. Both come from scanned images.
// They are read as text, every value is visited once, and nothing is evaluated.

const MAX_DEPTH = 64;
const MAX_NUMBER_LENGTH = 24;

class Unreadable extends Error {}

/**
 * Read what PHP's serialize() wrote: arrays, strings, numbers, booleans and
 * null. Objects are refused.
 *
 * @param {Buffer} data Serialized value
 * @returns {*} The value, with an array as an object without a prototype, or
 *   undefined when the data cannot be read
 */
export function parseSerializedPhp(data) {
  let position = 0;
  const expect = (text) => {
    for (const character of text) {
      if (data[position++] !== character.charCodeAt(0)) {
        throw new Unreadable();
      }
    }
  };
  const readUntil = (end) => {
    const from = position;
    while (data[position] !== end.charCodeAt(0)) {
      position += 1;
      if (position >= data.length || position - from > MAX_NUMBER_LENGTH) {
        throw new Unreadable();
      }
    }
    position += 1;
    return data.toString("latin1", from, position - 1);
  };
  const readLength = () => {
    const length = readUntil(":");
    if (!/^\d+$/.test(length)) {
      throw new Unreadable();
    }
    return Number(length);
  };
  const readValue = (depth) => {
    const type = String.fromCharCode(data[position++]);
    if (type === "N") {
      expect(";");
      return null;
    }
    expect(":");
    if (type === "s") {
      // The length counts bytes, and the text can hold quotes.
      const length = readLength();
      expect('"');
      const from = position;
      position += length;
      expect('";');
      return data.toString("utf8", from, from + length);
    }
    if (type === "a" && depth < MAX_DEPTH) {
      const count = readLength();
      const value = Object.create(null);
      expect("{");
      for (let i = 0; i < count; i++) {
        const key = readValue(MAX_DEPTH);
        value[key] = readValue(depth + 1);
      }
      expect("}");
      return value;
    }
    if (type === "b") {
      return readUntil(";") === "1";
    }
    if (type === "i" || type === "d") {
      return Number(readUntil(";"));
    }
    throw new Unreadable();
  };
  try {
    return readValue(0);
  } catch (err) {
    if (err instanceof Unreadable) {
      return undefined;
    }
    throw err;
  }
}

const TOKEN =
  /\s+|=>|[[\](),.;]|'[^'\\]*(?:\\.[^'\\]*)*'|[A-Za-z_][A-Za-z0-9_]*|-?\d+(?:\.\d+)?/sy;

/**
 * Read a PHP file that returns an array literal, as Composer writes its
 * `installed.php`. A value that is an expression, such as `__DIR__ . '/..'`, is
 * read as null.
 *
 * @param {string} text Content of the file
 * @returns {Object|undefined} The array as an object without a prototype, or
 *   undefined when the file holds anything else
 */
export function parsePhpArrayFile(text) {
  const start = /^<\?php\s+return\s/.exec(text);
  if (!start) {
    return undefined;
  }
  TOKEN.lastIndex = start[0].length;
  const next = () => {
    for (;;) {
      const match = TOKEN.exec(text);
      if (!match) {
        throw new Unreadable();
      }
      if (match[0].trim()) {
        return match[0];
      }
    }
  };
  let token;
  const advance = () => {
    token = next();
  };
  const readOperand = (depth) => {
    const word = token.toLowerCase();
    if (word === "array" || word === "[") {
      if (word === "array") {
        advance();
        if (token !== "(") {
          throw new Unreadable();
        }
      }
      const end = token === "(" ? ")" : "]";
      if (depth >= MAX_DEPTH) {
        throw new Unreadable();
      }
      const value = Object.create(null);
      let index = 0;
      advance();
      while (token !== end) {
        let item = readValue(depth + 1);
        let key = index;
        if (token === "=>") {
          key = item;
          advance();
          item = readValue(depth + 1);
        } else {
          index += 1;
        }
        value[typeof key === "object" ? "" : key] = item;
        if (token === ",") {
          advance();
        } else if (token !== end) {
          throw new Unreadable();
        }
      }
      return value;
    }
    if (token.startsWith("'")) {
      return token.slice(1, -1).replace(/\\([\\'])/g, "$1");
    }
    if (/^-?\d/.test(token)) {
      return Number(token);
    }
    if (word === "true" || word === "false") {
      return word === "true";
    }
    if (/^\w+$/.test(token)) {
      return null;
    }
    throw new Unreadable();
  };
  const readValue = (depth) => {
    let value = readOperand(depth);
    advance();
    while (token === ".") {
      advance();
      readOperand(depth);
      advance();
      value = null;
    }
    return value;
  };
  try {
    advance();
    const value = readValue(0);
    return token === ";" && value && typeof value === "object"
      ? value
      : undefined;
  } catch (err) {
    if (err instanceof Unreadable) {
      return undefined;
    }
    throw err;
  }
}
