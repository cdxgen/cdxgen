/**
 * YAML parsing without warnings on stderr, and without the constructs that
 * take super-linear time.
 *
 * The `yaml` package throws parse errors, but prints warnings itself through
 * `process.emitWarning()`, for example for an unresolved `!tag` or a key with
 * a collection value. Each warning quotes the source line it points at, and
 * sometimes the line before it. Most YAML that cdxgen reads comes from the
 * scanned tree, so every parse goes through these wrappers, which set
 * `logLevel: "error"`: errors still throw, warnings are dropped. Documents
 * returned by `parseAllDocuments()` keep the level, so `toJS()` stays quiet
 * too. Import from here, not from `yaml`.
 *
 * Aliases are bounded here as well. An alias and its anchor become the same
 * JavaScript object, so a parsed document is a graph and can be tiny on disk
 * yet huge as a tree: a list of ten aliases to a list of ten aliases, and so
 * on, grows tenfold with every line. cdxgen joins, stringifies, copies and
 * walks parsed values once per reference and therefore pays for the tree. The
 * `maxAliasCount` guard of the yaml package stops most such documents, but it
 * counts an empty collection, and a collection that only refers to itself, as
 * zero, so a graph built on `[]` or `{}` passes it at any depth. Aliases
 * stay allowed, as CI, compose and Kubernetes files use them, and the parsed
 * value is measured instead.
 *
 * Two features of the package cost far more than linear time on a document of
 * a few kilobytes, so the wrappers restrict them. A collection used as a
 * mapping key is an error (`stringKeys`), because the key is rendered to text
 * once per nesting level. A document with more than `MAX_ALIAS_NODES` alias
 * nodes is an error, because the package recomputes the alias budget over the
 * anchored node for every alias, and that count stays zero for an anchored
 * empty collection, so its own `maxAliasCount` limit never applies.
 *
 * The package also compares every key of a mapping with all the keys before it,
 * to report one that is used twice. The wrappers look for such keys themselves,
 * in one pass over the document.
 */

import {
  isScalar,
  visit,
  YAMLParseError,
  parseAllDocuments as yamlParseAllDocuments,
  parseDocument as yamlParseDocument,
} from "yaml";

export { isAlias, isMap, isPair, isScalar, isSeq } from "yaml";

/**
 * Largest number of alias nodes (`*name`) a document may hold. CI files that
 * merge shared job settings use a few dozen.
 *
 * @type {number}
 */
export const MAX_ALIAS_NODES = 200;

function quietOptions(options) {
  return {
    stringKeys: true,
    ...options,
    logLevel: "error",
    uniqueKeys: false,
  };
}

// The first key of a mapping that an earlier key of it has the value of.
function repeatedKey({ items }) {
  const values = new Set();
  for (const { key } of items) {
    if (isScalar(key)) {
      if (values.has(key.value)) {
        return key;
      }
      values.add(key.value);
    }
  }
  return undefined;
}

// The error that the yaml package gives for a key that is used twice.
function repeatedKeyError(key, text) {
  const [start, end] = key.range;
  const before = text.slice(0, start);
  const lineStart = before.lastIndexOf("\n") + 1;
  const line = before.split("\n").length;
  const col = start - lineStart + 1;
  const error = new YAMLParseError(
    [start, end],
    "DUPLICATE_KEY",
    `Map keys must be unique at line ${line}, column ${col}`,
  );
  error.linePos = [{ col, line }];
  return error;
}

/**
 * Add an error to a document that uses a key of a mapping twice, and count its
 * alias nodes up to the limit.
 *
 * @param {import("yaml").Document} doc Parsed document
 * @param {string} text YAML source
 * @param {Object} [options] yaml options; repeated keys are allowed when
 *   `uniqueKeys` is false
 * @returns {boolean} true when the document holds more than MAX_ALIAS_NODES aliases
 */
function checkDocument(doc, text, options) {
  let aliases = 0;
  let repeated = options?.uniqueKeys === false ? null : undefined;
  visit(doc, {
    Alias: () => (++aliases > MAX_ALIAS_NODES ? visit.BREAK : undefined),
    Map: (_key, node) => {
      if (repeated === undefined) {
        repeated = repeatedKey(node);
      }
    },
  });
  if (repeated) {
    doc.errors.push(repeatedKeyError(repeated, text));
  }
  return aliases > MAX_ALIAS_NODES;
}

// A document without aliases measures about one unit per character, so the
// factor only bounds what aliases add. The floor leaves room for the anchors
// of a small file.
const MAX_EXPANDED_SIZE = 1_000_000;
const MAX_EXPANSION_FACTOR = 4;

/**
 * Measure a parsed value the way `join` or `JSON.stringify` visit it, once per
 * reference: one unit per node plus the length of every string and key. Each
 * shared object is measured only once, so the cost is linear in the size of
 * the document whatever the size of the tree it describes.
 *
 * @param {unknown} value value produced by yaml's parse
 * @param {Map<Object, number>} sizes sizes of the objects measured so far
 * @returns {number} size of the value as a tree, `Infinity` if it is cyclic
 */
function expandedSize(value, sizes) {
  if (typeof value === "string") {
    return 1 + value.length;
  }
  if (!value || typeof value !== "object") {
    return 1;
  }
  if (ArrayBuffer.isView(value)) {
    // !!binary
    return 1 + value.byteLength;
  }
  let size = sizes.get(value);
  if (size === undefined) {
    // Only an alias to an enclosing node gets here before the size is known
    sizes.set(value, Number.POSITIVE_INFINITY);
    size = 1;
    if (Array.isArray(value) || value instanceof Set) {
      for (const entry of value) {
        size += expandedSize(entry, sizes);
      }
    } else {
      const entries = value instanceof Map ? value : Object.entries(value);
      for (const [key, entry] of entries) {
        size += expandedSize(key, sizes) + expandedSize(entry, sizes);
      }
    }
    sizes.set(value, size);
  }
  return size;
}

function assertBoundedExpansion(value, textLength) {
  if (
    expandedSize(value, new Map()) >
    Math.max(MAX_EXPANDED_SIZE, MAX_EXPANSION_FACTOR * textLength)
  ) {
    throw new ReferenceError(
      "Excessive alias expansion indicates a resource exhaustion attack",
    );
  }
  return value;
}

/**
 * Parse a single YAML document.
 *
 * @param {string} text YAML source
 * @param {Object} [options] yaml options; `logLevel` is always `error`
 * @returns {any} The parsed value
 * @throws {Error} On a syntax error, a collection used as a mapping key, a
 *   document with more than MAX_ALIAS_NODES aliases, or aliases that are cyclic
 *   or expand to a tree out of proportion to the text
 */
export function parse(text, options) {
  const opts = quietOptions(options);
  const doc = yamlParseDocument(text, opts);
  const tooManyAliases = checkDocument(doc, text, options);
  if (doc.errors.length) {
    throw doc.errors[0];
  }
  if (tooManyAliases) {
    throw new Error(`YAML document has more than ${MAX_ALIAS_NODES} aliases`);
  }
  return assertBoundedExpansion(doc.toJS(opts), text?.length || 0);
}

/**
 * Parse a stream of YAML documents.
 *
 * A document that uses a collection as a mapping key, or holds more than
 * MAX_ALIAS_NODES aliases, keeps an error and has no contents, so `toJS()` on
 * it is cheap.
 *
 * @param {string} text YAML source
 * @param {Object} [options] yaml options; `logLevel` is always `error`
 * @returns {Array<Object>} The parsed documents. Their `toJS()` throws a
 *   ReferenceError like parse() does for aliases that expand too far
 */
export function parseAllDocuments(text, options) {
  const documents = yamlParseAllDocuments(text, quietOptions(options));
  if (!Array.isArray(documents)) {
    return documents;
  }
  for (const doc of documents) {
    if (checkDocument(doc, text, options)) {
      doc.errors.push(
        new Error(`YAML document has more than ${MAX_ALIAS_NODES} aliases`),
      );
      doc.contents = null;
    } else if (doc.errors.some((error) => error.code === "NON_STRING_KEY")) {
      doc.contents = null;
    } else {
      const toJS = doc.toJS.bind(doc);
      doc.toJS = (toJSOptions) =>
        assertBoundedExpansion(toJS(toJSOptions), text?.length || 0);
    }
  }
  return documents;
}
