// Reader of XML property lists that keeps what it can of a damaged one.
//
// xbps stores its databases in this format. The text comes from a scanned
// file system: nesting, the number of values and the length of a string are
// bounded, the document type is skipped, and only the five entities of XML and
// numeric character references are decoded, so a document cannot define any.

const MAX_DEPTH = 32;
const MAX_VALUES = 5_000_000;
const MAX_STRING_LENGTH = 16 * 1024;

const ENTITIES = { amp: "&", apos: "'", gt: ">", lt: "<", quot: '"' };
const SCALARS = new Set(["date", "integer", "key", "real", "string"]);

function decodeText(text) {
  return text.replace(
    /&(?:#x([0-9a-f]{1,6})|#([0-9]{1,7})|(amp|apos|gt|lt|quot));/gi,
    (reference, hex, decimal, name) => {
      if (name) {
        return ENTITIES[name.toLowerCase()];
      }
      const code = hex ? Number.parseInt(hex, 16) : Number(decimal);
      return code <= 0x10ffff ? String.fromCodePoint(code) : reference;
    },
  );
}

// The position after a declaration, a comment or a processing instruction.
function skipMarkup(text, start) {
  if (text.startsWith("<!--", start)) {
    const end = text.indexOf("-->", start + 4);
    return end === -1 ? text.length : end + 3;
  }
  let end = text.indexOf(">", start);
  if (end === -1) {
    return text.length;
  }
  // The internal subset of a document type holds declarations of its own.
  const subset = text.slice(start, end).indexOf("[");
  if (subset !== -1) {
    const subsetEnd = text.indexOf("]", start + subset);
    end = subsetEnd === -1 ? -1 : text.indexOf(">", subsetEnd);
  }
  return end === -1 ? text.length : end + 1;
}

/**
 * Parse an XML property list.
 *
 * A dictionary becomes an object without a prototype, an array an array, and
 * a string, a number or a date its text. The bytes of `data` are left out. In
 * a list that is cut off or damaged, every entry of the outermost dictionary
 * that was closed is kept, and the unfinished one is dropped.
 *
 * @param {string} text Text of the property list
 * @param {Object} [limits] Limits of the document
 * @param {number} [limits.maxDepth] Deepest nesting of dictionaries and arrays
 * @param {number} [limits.maxValues] Most values read
 * @returns {{value: Object|Object[]|undefined, isComplete: boolean}} The
 *   outermost dictionary or array, and whether all of it was read
 */
export function parsePropertyList(
  text,
  { maxDepth = MAX_DEPTH, maxValues = MAX_VALUES } = {},
) {
  const stack = [];
  let isComplete = false;
  let root;
  let values = 0;
  let position = 0;
  const add = (value) => {
    const parent = stack.at(-1);
    if (!parent) {
      return;
    }
    if (Array.isArray(parent.value)) {
      parent.value.push(value);
    } else if (parent.key !== undefined) {
      parent.value[parent.key] = value;
      parent.key = undefined;
    }
  };
  while (position < text.length) {
    const start = text.indexOf("<", position);
    if (start === -1) {
      break;
    }
    if (text[start + 1] === "!" || text[start + 1] === "?") {
      position = skipMarkup(text, start);
      continue;
    }
    const end = text.indexOf(">", start);
    if (end === -1) {
      break;
    }
    position = end + 1;
    const tag = text.slice(start + 1, Math.min(end, start + 64)).trim();
    const isClosing = tag[0] === "/";
    const isEmpty = text[end - 1] === "/";
    const name = tag.replace(/^\/|\/$/g, "").split(/\s/, 1)[0];
    if (name === "dict" || name === "array") {
      if (isClosing) {
        if (!stack.some((open) => open.name === name)) {
          continue;
        }
        // An element inside that was never closed is dropped and its parent
        // kept, so a damaged entry does not take the others with it.
        while (stack.at(-1).name !== name) {
          stack.pop();
        }
        const closed = stack.pop();
        if (!stack.length) {
          isComplete = true;
          break;
        }
        add(closed.value);
        continue;
      }
      if (stack.length >= maxDepth || ++values > maxValues) {
        break;
      }
      const value = name === "array" ? [] : Object.create(null);
      if (isEmpty) {
        add(value);
        continue;
      }
      root ??= value;
      stack.push({ name, value, key: undefined });
      continue;
    }
    if (!stack.length || isClosing) {
      continue;
    }
    if (++values > maxValues) {
      break;
    }
    if (name === "true" || name === "false") {
      add(name === "true");
      continue;
    }
    if (isEmpty) {
      add(SCALARS.has(name) ? "" : undefined);
      continue;
    }
    const close = text.indexOf("<", position);
    if (close === -1 || !text.startsWith(`</${name}`, close)) {
      continue;
    }
    if (!SCALARS.has(name)) {
      add(undefined);
    } else {
      const content = decodeText(
        text.slice(position, Math.min(close, position + MAX_STRING_LENGTH)),
      );
      if (name === "key") {
        stack.at(-1).key = content;
      } else {
        add(content);
      }
    }
    position = close;
  }
  return { value: root, isComplete };
}
