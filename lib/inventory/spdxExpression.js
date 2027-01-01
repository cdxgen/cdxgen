import { DataFileError } from "../core/dataFiles.js";
import {
  loadLicenseAliases,
  loadLicenseDb,
  loadLicenseDeprecations,
  loadSpdxLicenseList,
} from "./licenseData.js";

// Memoized lowercase lookup maps to avoid O(n) linear scans on every operand.
let spdxLowerMap = null;
let spdxExcLowerMap = null;
let dbKeyLowerMap = null;

function getSpdxLowerMap() {
  if (!spdxLowerMap) {
    const ids = Object.keys(loadSpdxLicenseList().licenses);
    spdxLowerMap = new Map();
    for (const id of ids) {
      spdxLowerMap.set(id.toLowerCase(), id);
    }
  }
  return spdxLowerMap;
}

function getSpdxExcLowerMap() {
  if (!spdxExcLowerMap) {
    const ids = Object.keys(loadSpdxLicenseList().exceptions);
    spdxExcLowerMap = new Map();
    for (const id of ids) {
      spdxExcLowerMap.set(id.toLowerCase(), id);
    }
  }
  return spdxExcLowerMap;
}

function getDbKeyLowerMap() {
  if (!dbKeyLowerMap) {
    const db = loadLicenseDb();
    dbKeyLowerMap = new Map();
    for (const key of Object.keys(db)) {
      dbKeyLowerMap.set(key.toLowerCase(), db[key].spdx_license_key);
    }
  }
  return dbKeyLowerMap;
}

/**
 * Look up a license identifier on the bundled SPDX License List only, without
 * the aliases and the license database that `correctLicenseId` also consults.
 * The match ignores case, as SPDX license expressions do.
 *
 * @param {string} id License identifier, without a trailing `+`
 * @returns {string|null} The identifier as the list spells it, or null when it is not on the list
 */
export function getSpdxListedLicenseId(id) {
  if (!id || typeof id !== "string") return null;
  return getSpdxLowerMap().get(id.toLowerCase()) || null;
}

/**
 * Look up a license exception identifier on the bundled SPDX License List only.
 * The match ignores case, as SPDX license expressions do.
 *
 * @param {string} id License exception identifier
 * @returns {string|null} The identifier as the list spells it, or null when it is not on the list
 */
export function getSpdxListedExceptionId(id) {
  if (!id || typeof id !== "string") return null;
  return getSpdxExcLowerMap().get(id.toLowerCase()) || null;
}

/**
 * Returns true if the identifier is a LicenseRef-/DocumentRef- style document
 * reference rather than an SPDX short identifier.
 *
 * @param {string} id Identifier
 * @returns {boolean}
 */
export function isLicenseRef(id) {
  if (!id) return false;
  const lower = id.toLowerCase();
  return lower.startsWith("licenseref-") || lower.startsWith("documentref-");
}

/**
 * Normalizes a key by lowercasing and removing non-alphanumeric characters.
 * Matches the key normalization in data generation.
 *
 * @returns {string} Normalized lookup key
 */
export function normalizeKey(name) {
  if (!name) return "";
  return name.toLowerCase().replace(/[^a-z0-9+]/g, "");
}

/**
 * Performs fuzzy correction on a license ID using aliases and direct case-insensitive lookups.
 *
 * @param {string} id License ID to correct
 * @returns {string|null} Corrected ID or null if not found
 */
export function correctLicenseId(id) {
  if (!id) return null;
  // A few current ids are also the name ScanCode has for another licence, such
  // as X11, which it uses for ICU. The id wins.
  const listedId = getSpdxListedLicenseId(id);
  if (listedId && !loadLicenseDeprecations()[listedId]) {
    return listedId;
  }
  const aliases = loadLicenseAliases();
  const normalized = normalizeKey(id);
  if (aliases[normalized]) {
    return aliases[normalized];
  }
  const lower = id.toLowerCase();
  // Try case-insensitive lookup in SPDX licenses & exceptions directly
  const spdxHit = getSpdxLowerMap().get(lower);
  if (spdxHit) {
    return spdxHit;
  }
  const excHit = getSpdxExcLowerMap().get(lower);
  if (excHit) {
    return excHit;
  }
  // Try case-insensitive lookup in license-db directly
  const dbHit = getDbKeyLowerMap().get(lower);
  if (dbHit) {
    return dbHit;
  }
  return null;
}

/**
 * Helper to get canonical ID
 * @private
 */
function getCanonicalId(id) {
  if (!id) return null;
  const lower = id.toLowerCase();
  const spdxHit = getSpdxLowerMap().get(lower);
  if (spdxHit) {
    return spdxHit;
  }
  const dbHit = getDbKeyLowerMap().get(lower);
  if (dbHit) {
    return dbHit;
  }
  return null;
}

/**
 * Tokenize a raw license expression string.
 *
 * @param {string} expr Expression
 * @returns {string[]} Tokens
 */
export function tokenize(expr) {
  if (!expr) return [];
  const regex = /\(|\)|AND\b|OR\b|WITH\b|[a-zA-Z0-9_:.#-]+\+?|\+/gi;
  const matches = expr.match(regex);
  if (!matches) return [];
  const tokens = [];
  for (const m of matches) {
    if (
      m === "(" ||
      m === ")" ||
      m === "+" ||
      m.toUpperCase() === "AND" ||
      m.toUpperCase() === "OR" ||
      m.toUpperCase() === "WITH"
    ) {
      tokens.push(m);
    } else if (m.endsWith("+")) {
      tokens.push(m.slice(0, -1));
      tokens.push("+");
    } else {
      tokens.push(m);
    }
  }
  return tokens;
}

/**
 * AST Node Parser
 */
class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.index = 0;
  }

  peek() {
    return this.tokens[this.index];
  }

  next() {
    return this.tokens[this.index++];
  }

  parse() {
    const node = this.parseOr();
    if (this.index < this.tokens.length) {
      throw new Error(
        `Unexpected token at position ${this.index}: ${this.peek()}`,
      );
    }
    return node;
  }

  parseOr() {
    let node = this.parseAnd();
    while (this.peek() && this.peek().toUpperCase() === "OR") {
      this.next(); // consume OR
      const right = this.parseAnd();
      node = { type: "Or", left: node, right };
    }
    return node;
  }

  parseAnd() {
    let node = this.parseWith();
    while (this.peek() && this.peek().toUpperCase() === "AND") {
      this.next(); // consume AND
      const right = this.parseWith();
      node = { type: "And", left: node, right };
    }
    return node;
  }

  parseWith() {
    let node = this.parsePrimary();
    if (this.peek() && this.peek().toUpperCase() === "WITH") {
      this.next(); // consume WITH
      const exceptionToken = this.next();
      if (!exceptionToken) {
        throw new Error("Expected exception identifier after WITH");
      }
      const upper = exceptionToken.toUpperCase();
      if (
        upper === "AND" ||
        upper === "OR" ||
        upper === "WITH" ||
        exceptionToken === "(" ||
        exceptionToken === ")"
      ) {
        throw new Error(`Invalid exception identifier: ${exceptionToken}`);
      }
      if (node.type !== "License") {
        throw new Error("WITH operator can only apply to a license identifier");
      }
      node = { type: "With", license: node, exception: exceptionToken };
    }
    return node;
  }

  parsePrimary() {
    const token = this.peek();
    if (!token) {
      throw new Error("Unexpected end of expression");
    }
    if (token === "(") {
      this.next(); // consume (
      const node = this.parseOr();
      if (this.peek() !== ")") {
        throw new Error("Expected ')' to close parenthesis");
      }
      this.next(); // consume )
      return node;
    }
    const id = this.next();
    const upper = id.toUpperCase();
    if (upper === "AND" || upper === "OR" || upper === "WITH" || id === ")") {
      throw new Error(`Unexpected token: ${id}`);
    }
    let plus = false;
    if (this.peek() === "+") {
      this.next(); // consume +
      plus = true;
    }
    return { type: "License", id, plus };
  }
}

/**
 * Validates operands in the AST and gathers unknown IDs.
 *
 * @param {object} node AST Node
 * @param {string[]} unknown Gathers unknown IDs
 */
function validateAST(node, unknown) {
  if (node.type === "License") {
    const id = node.id;
    if (isLicenseRef(id)) {
      return;
    }
    const lower = id.toLowerCase();
    const isSpdx = getSpdxLowerMap().has(lower);
    const isInDb = getDbKeyLowerMap().has(lower);
    if (!isSpdx && !isInDb) {
      unknown.push(id);
    }
  } else if (node.type === "With") {
    validateAST(node.license, unknown);
    const exc = node.exception;
    if (isLicenseRef(exc)) {
      return;
    }
    const isSpdxException = getSpdxExcLowerMap().has(exc.toLowerCase());
    if (!isSpdxException) {
      unknown.push(exc);
    }
  } else if (node.type === "And" || node.type === "Or") {
    validateAST(node.left, unknown);
    validateAST(node.right, unknown);
  }
}

/**
 * Parses and validates an SPDX expression.
 *
 * @param {string} expr Raw expression string
 * @returns {object} Results: { valid: boolean, ast: object|null, unknown: string[] }
 */
export function parseSpdxExpression(expr) {
  if (!expr) {
    return { valid: false, ast: null, unknown: [] };
  }
  try {
    const tokens = tokenize(expr);
    const parser = new Parser(tokens);
    const ast = parser.parse();
    const unknown = [];
    validateAST(ast, unknown);
    return {
      valid: unknown.length === 0,
      ast,
      unknown,
    };
  } catch (err) {
    // A missing license table is not a property of the expression.
    if (err instanceof DataFileError) {
      throw err;
    }
    return { valid: false, ast: null, unknown: [expr] };
  }
}

/**
 * Renders an AST node back to a normalized string.
 *
 * @param {object} node AST Node
 * @returns {string} Normalized string
 */
export function renderAST(node) {
  if (!node) return "";
  if (node.type === "License") {
    return node.id + (node.plus ? "+" : "");
  }
  if (node.type === "With") {
    return `${renderAST(node.license)} WITH ${node.exception}`;
  }
  if (node.type === "And") {
    let leftStr = renderAST(node.left);
    if (node.left.type === "Or") {
      leftStr = `(${leftStr})`;
    }
    let rightStr = renderAST(node.right);
    if (node.right.type === "Or") {
      rightStr = `(${rightStr})`;
    }
    return `${leftStr} AND ${rightStr}`;
  }
  if (node.type === "Or") {
    const leftStr = renderAST(node.left);
    const rightStr = renderAST(node.right);
    return `${leftStr} OR ${rightStr}`;
  }
  return "";
}

/**
 * The listed exception that a short name such as `classpath-exception` stands
 * for next to a given license. Some scanners write the deprecated id
 * `GPL-2.0-with-classpath-exception` as `GPL-2.0-only WITH classpath-exception`.
 * The id is put together again, since its replacement names the exception and
 * its version, which differs between the versions of the GPL.
 *
 * @param {string} licenseId License the exception applies to
 * @param {string} exception Name that is not on the exception list
 * @returns {string|undefined} Listed exception id
 */
function expandShortException(licenseId, exception) {
  const family = licenseId.toLowerCase().replace(/-(?:only|or-later)$/, "");
  const deprecatedId = getSpdxLowerMap().get(
    `${family}-with-${exception.toLowerCase()}`,
  );
  return loadLicenseDeprecations()[deprecatedId]?.split(" WITH ")[1];
}

/**
 * Canonicalizes operand casing in the AST based on reference data.
 *
 * @param {object} node AST Node
 * @returns {object} Canonicalized AST Node
 */
export function canonicalizeAST(node) {
  if (!node) return null;
  if (node.type === "License") {
    const id = node.id;
    if (isLicenseRef(id)) {
      return node;
    }
    const canonical = getCanonicalId(id);
    return {
      type: "License",
      id: canonical || id,
      plus: node.plus,
    };
  }
  if (node.type === "With") {
    const canonicalLicense = canonicalizeAST(node.license);
    const exc = node.exception;
    let canonicalException = null;
    if (isLicenseRef(exc)) {
      canonicalException = exc;
    } else {
      canonicalException =
        getSpdxExcLowerMap().get(exc.toLowerCase()) ||
        expandShortException(canonicalLicense.id, exc);
    }
    return {
      type: "With",
      license: canonicalLicense,
      exception: canonicalException || exc,
    };
  }
  if (node.type === "And") {
    return {
      type: "And",
      left: canonicalizeAST(node.left),
      right: canonicalizeAST(node.right),
    };
  }
  if (node.type === "Or") {
    return {
      type: "Or",
      left: canonicalizeAST(node.left),
      right: canonicalizeAST(node.right),
    };
  }
  return node;
}

/**
 * Resolves deprecation replacements inside the AST recursively.
 *
 * @param {object} node AST Node
 * @returns {object} Upgraded AST Node
 */
export function upgradeDeprecatedAST(node) {
  return upgradeDeprecatedNode(node, new Set());
}

function upgradeDeprecatedNode(node, applied) {
  if (!node) return null;
  if (node.type === "License") {
    const deprecations = loadLicenseDeprecations();
    // `GPL-2.0+` has a replacement of its own, which allows later versions.
    const suffix = node.plus ? "+" : "";
    const replacement = [
      node.id,
      node.id.toLowerCase(),
      getCanonicalId(node.id),
    ]
      .map((id) => id && deprecations[`${id}${suffix}`])
      .find(Boolean);
    // A replacement is upgraded in turn. One already applied on the way to this
    // node (libtool-exception -> Libtool-exception, which maps back to the same
    // entry) is kept as it is, so a cycle in the table cannot recurse forever.
    if (replacement && !applied.has(replacement)) {
      const parsed = parseSpdxExpression(replacement);
      if (parsed.valid && parsed.ast) {
        applied.add(replacement);
        const upgraded = upgradeDeprecatedNode(parsed.ast, applied);
        applied.delete(replacement);
        return upgraded;
      }
    }
    return node;
  }
  if (node.type === "With") {
    return {
      type: "With",
      license: upgradeDeprecatedNode(node.license, applied),
      exception: node.exception,
    };
  }
  if (node.type === "And") {
    return {
      type: "And",
      left: upgradeDeprecatedNode(node.left, applied),
      right: upgradeDeprecatedNode(node.right, applied),
    };
  }
  if (node.type === "Or") {
    return {
      type: "Or",
      left: upgradeDeprecatedNode(node.left, applied),
      right: upgradeDeprecatedNode(node.right, applied),
    };
  }
  return node;
}
