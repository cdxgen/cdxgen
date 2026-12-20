import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";

import { sanitizeBomReferenceUrl } from "../../core/propertySanitizer.js";
import {
  getSpdxListedExceptionId,
  getSpdxListedLicenseId,
  parseSpdxExpression,
  renderAST,
} from "../../inventory/spdxExpression.js";

/** SPDX 3.0.1 relationship type for the licenses a component declares. */
export const SPDX_HAS_DECLARED_LICENSE = "hasDeclaredLicense";
/** SPDX 3.0.1 relationship type for the licenses concluded about a component. */
export const SPDX_HAS_CONCLUDED_LICENSE = "hasConcludedLicense";

const LICENSE_EXPRESSION_TYPE = "simplelicensing_LicenseExpression";
const LICENSING_TEXT_TYPE = "simplelicensing_SimpleLicensingText";
const LICENSE_REF_PREFIX = "LicenseRef-";
// The SPDX license expression grammar is case-sensitive for its operators: it
// accepts "AND" and "and", but not "And".
const LICENSE_OPERATORS = new Set(["AND", "and", "OR", "or", "WITH", "with"]);
// license-id and license-id"+" from the grammar; the id must also be on the
// SPDX License List, which is checked after parsing.
const LICENSE_TERM_PATTERN = /^[A-Za-z0-9.-]+\+?$/u;
const LICENSE_REF_PATTERN =
  /^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/u;
const ADDITION_REF_PATTERN =
  /^(?:DocumentRef-[A-Za-z0-9.-]+:)?AdditionRef-[A-Za-z0-9.-]+$/u;
// SPDX 2 field values that are not license expressions. They carry no license
// to map, so they stay only in the CycloneDX extension.
const NO_LICENSE_VALUES = new Set(["NOASSERTION", "NONE"]);
// Longer free-text license names are cut and suffixed with their digest so
// that a license reference stays readable.
const LICENSE_REF_IDSTRING_MAX_LENGTH = 64;

const sha256Hex = (value) =>
  createHash("sha256").update(`${value}`).digest("hex");

const toEntryArray = (value) => (Array.isArray(value) ? value : []);

/**
 * Split a license expression into parentheses and the terms between white
 * space, without dropping any character, so that a value such as "MIT/X11"
 * stays one term and fails the term check.
 *
 * @param {string} expression License expression
 * @returns {string[]} Tokens
 */
const tokenizeLicenseExpression = (expression) => {
  const tokens = [];
  let term = "";
  for (const character of expression) {
    const isParenthesis = character === "(" || character === ")";
    if (isParenthesis || character.trim() === "") {
      if (term) {
        tokens.push(term);
        term = "";
      }
      if (isParenthesis) {
        tokens.push(character);
      }
      continue;
    }
    term += character;
  }
  if (term) {
    tokens.push(term);
  }
  return tokens;
};

const isLicenseExpressionToken = (token) =>
  token === "(" ||
  token === ")" ||
  LICENSE_OPERATORS.has(token) ||
  LICENSE_TERM_PATTERN.test(token) ||
  LICENSE_REF_PATTERN.test(token) ||
  ADDITION_REF_PATTERN.test(token);

const collectLeafTerms = (node, terms) => {
  if (node.type === "License") {
    terms.push(`${node.id}${node.plus ? "+" : ""}`);
    return;
  }
  if (node.type === "With") {
    collectLeafTerms(node.license, terms);
    terms.push(node.exception);
    return;
  }
  collectLeafTerms(node.left, terms);
  collectLeafTerms(node.right, terms);
};

const canonicalizeLicenseNode = (node) => {
  if (node.type === "License") {
    if (LICENSE_REF_PATTERN.test(node.id)) {
      // The grammar has no "+" for a license reference.
      return node.plus ? undefined : node;
    }
    const id = getSpdxListedLicenseId(node.id);
    return id ? { type: "License", id, plus: node.plus } : undefined;
  }
  if (node.type === "With") {
    const license = canonicalizeLicenseNode(node.license);
    const exception = ADDITION_REF_PATTERN.test(node.exception)
      ? node.exception
      : getSpdxListedExceptionId(node.exception);
    return license && exception
      ? { type: "With", license, exception }
      : undefined;
  }
  const left = canonicalizeLicenseNode(node.left);
  const right = canonicalizeLicenseNode(node.right);
  return left && right ? { type: node.type, left, right } : undefined;
};

/**
 * Return the SPDX license expression that a CycloneDX license expression or
 * license id stands for, or undefined when the value is not a valid SPDX
 * license expression.
 *
 * A valid value follows the grammar of the "SPDX license expressions" annex of
 * SPDX 3.0.1, and every license and exception id in it is on the SPDX License
 * List. LicenseRef- and AdditionRef- references are kept as they are. Ids are
 * returned in the case the SPDX License List uses, since the annex matches
 * them without regard to case.
 *
 * @param {string} expression CycloneDX license expression or license id
 * @returns {string|undefined} The SPDX license expression, or undefined
 */
export function toSpdxLicenseExpression(expression) {
  if (typeof expression !== "string") {
    return undefined;
  }
  const tokens = tokenizeLicenseExpression(expression);
  if (!tokens.length || !tokens.every(isLicenseExpressionToken)) {
    return undefined;
  }
  const { ast } = parseSpdxExpression(expression);
  if (!ast) {
    return undefined;
  }
  // The shared parser tolerates more than the grammar, so its operands have to
  // be exactly the terms read above.
  const leafTerms = [];
  collectLeafTerms(ast, leafTerms);
  const terms = tokens.filter(
    (token) => token !== "(" && token !== ")" && !LICENSE_OPERATORS.has(token),
  );
  if (leafTerms.join("\n") !== terms.join("\n")) {
    return undefined;
  }
  const canonical = canonicalizeLicenseNode(ast);
  return canonical ? renderAST(canonical) : undefined;
}

/**
 * Build the SPDX license-ref idstring for a license name that is not an SPDX
 * license expression. The idstring may only hold letters, digits, "-" and ".".
 *
 * @param {string} name License name
 * @returns {string} idstring
 */
const toLicenseRefIdString = (name) => {
  const idString = `${name}`
    .trim()
    .replace(/[^A-Za-z0-9.-]+/gu, "-")
    .replace(/-{2,}/gu, "-")
    .replace(/^-+/u, "")
    .replace(/-+$/u, "");
  if (!idString) {
    return sha256Hex(name).slice(0, 16);
  }
  if (idString.length > LICENSE_REF_IDSTRING_MAX_LENGTH) {
    return `${idString.slice(0, LICENSE_REF_IDSTRING_MAX_LENGTH - 13)}-${sha256Hex(name).slice(0, 12)}`;
  }
  return idString;
};

/**
 * Return the URL of a CycloneDX license as a URI that customIdToUri can point
 * to, without userinfo, query string or a token-like fragment, or undefined
 * when the license has no http(s) URL.
 *
 * @param {object} license CycloneDX license object
 * @returns {string|undefined} License URL
 */
const readLicenseUrl = (license) => {
  if (typeof license?.url !== "string") {
    return undefined;
  }
  const url = sanitizeBomReferenceUrl(license.url.trim());
  try {
    const { protocol } = new URL(url);
    return protocol === "https:" || protocol === "http:" ? url : undefined;
  } catch {
    return undefined;
  }
};

const readLicenseText = (text) => {
  if (!text?.content || typeof text.content !== "string") {
    return undefined;
  }
  const contentType = `${text.contentType || "text/plain"}`.toLowerCase();
  if (!contentType.startsWith("text/")) {
    return undefined;
  }
  if (`${text.encoding || ""}`.toLowerCase() === "base64") {
    return Buffer.from(text.content, "base64").toString("utf-8");
  }
  return text.content;
};

/**
 * Create the mapper that turns CycloneDX component licenses into SPDX 3.0.1
 * SimpleLicensing elements for one SPDX document.
 *
 * Each distinct license expression becomes one LicenseExpression element,
 * shared by every package that uses it. A license name that is not an SPDX
 * license expression becomes a LicenseRef- reference, never an SPDX id, and
 * when the CycloneDX license carries its text, the text becomes a
 * SimpleLicensingText element that customIdToUri points to. Without text,
 * customIdToUri points to the license's http(s) URL when it has one, written
 * without credentials. A license with
 * `acknowledgement: concluded` is related to its component with
 * hasConcludedLicense; every other license with hasDeclaredLicense. Licenses
 * the component's evidence section detected join the declared ones, without
 * repeating a license the component already declares.
 *
 * @param {string} creationInfoId Id of the document's CreationInfo
 * @param {Function} allocateSpdxId Returns a unique spdxId for a prefix and a key
 * @returns {{reserveLicenseRefs: Function, mapLicenses: Function, elements: object[]}} The mapper
 */
export function createSpdxLicenseMapper(creationInfoId, allocateSpdxId) {
  const elements = [];
  const expressionElementIds = new Map();
  const textElementIds = new Map();
  // Lower-cased license reference -> the license name it stands for. The
  // variable part of a LicenseRef- is matched without regard to case.
  const licenseRefNames = new Map();

  // The reference is built from the license name. `identity` tells apart
  // licenses that share a name but point to different URLs, such as the
  // "CUSTOM" name cdxgen gives a license known only by its URL, so that each
  // of them gets its own reference.
  const licenseRefFor = (name, identity = name) => {
    const ref = `${LICENSE_REF_PREFIX}${toLicenseRefIdString(name)}`;
    const owner = licenseRefNames.get(ref.toLowerCase());
    if (owner === undefined || owner === identity) {
      licenseRefNames.set(ref.toLowerCase(), identity);
      return ref;
    }
    const suffixedRef = `${ref}-${sha256Hex(identity).slice(0, 12)}`;
    licenseRefNames.set(suffixedRef.toLowerCase(), identity);
    return suffixedRef;
  };

  const textElementFor = (ref, name, licenseText) => {
    if (textElementIds.has(ref)) {
      return textElementIds.get(ref);
    }
    const spdxId = allocateSpdxId("SimpleLicensingText", ref);
    elements.push({
      type: LICENSING_TEXT_TYPE,
      spdxId,
      creationInfo: creationInfoId,
      name,
      simplelicensing_licenseText: licenseText,
    });
    textElementIds.set(ref, spdxId);
    return spdxId;
  };

  const expressionElementFor = (expression, customIdToUri) => {
    const key = customIdToUri
      ? `${expression}\n${customIdToUri.key}=${customIdToUri.value}`
      : expression;
    if (expressionElementIds.has(key)) {
      return expressionElementIds.get(key);
    }
    const spdxId = allocateSpdxId("LicenseExpression", expression);
    const element = {
      type: LICENSE_EXPRESSION_TYPE,
      spdxId,
      creationInfo: creationInfoId,
      simplelicensing_licenseExpression: expression,
    };
    if (customIdToUri) {
      element.simplelicensing_customIdToUri = [
        { type: "DictionaryEntry", ...customIdToUri },
      ];
    }
    elements.push(element);
    expressionElementIds.set(key, spdxId);
    return spdxId;
  };

  const licenseElementFor = (entry) => {
    const license = entry?.license;
    const isExpression = typeof entry?.expression === "string";
    const value = isExpression
      ? entry.expression
      : license?.id || license?.name;
    if (
      typeof value !== "string" ||
      !value.trim() ||
      NO_LICENSE_VALUES.has(value.trim())
    ) {
      return undefined;
    }
    if (isExpression) {
      return expressionElementFor(
        toSpdxLicenseExpression(value) || licenseRefFor(value),
      );
    }
    if (value === license.id) {
      // A license id is one license, never an expression.
      const expression = toSpdxLicenseExpression(value);
      if (expression && !expression.includes(" ")) {
        return expressionElementFor(expression);
      }
    } else if (LICENSE_REF_PATTERN.test(value)) {
      return expressionElementFor(value);
    }
    const licenseText = readLicenseText(license.text);
    const licenseUrl = licenseText ? undefined : readLicenseUrl(license);
    const ref = licenseUrl
      ? licenseRefFor(value, `${value}\n${licenseUrl}`)
      : licenseRefFor(value);
    if (licenseText) {
      return expressionElementFor(ref, {
        key: ref,
        value: textElementFor(ref, value, licenseText),
      });
    }
    if (licenseUrl) {
      // With no text, the license URL is where a reader finds the license.
      return expressionElementFor(ref, { key: ref, value: licenseUrl });
    }
    return expressionElementFor(ref);
  };

  /**
   * Record the license references that valid input expressions use, so that
   * a reference built from a license name never takes the same identifier.
   *
   * @param {object[]} components CycloneDX components
   */
  const reserveLicenseRefs = (components) => {
    for (const component of components) {
      const entries = [
        ...toEntryArray(component?.licenses),
        ...toEntryArray(component?.evidence?.licenses),
      ];
      for (const entry of entries) {
        const expression = toSpdxLicenseExpression(
          entry?.expression ?? entry?.license?.id ?? entry?.license?.name,
        );
        for (const token of expression
          ? tokenizeLicenseExpression(expression)
          : []) {
          if (LICENSE_REF_PATTERN.test(token)) {
            licenseRefNames.set(token.toLowerCase(), token);
          }
        }
      }
    }
  };

  /**
   * Map the licenses of one component. Licenses from the evidence section
   * join the declared ones; a license the component already declares maps to
   * the same LicenseExpression element, so the relationship holds it once.
   *
   * @param {object} component CycloneDX component
   * @returns {Map<string, string[]>} Relationship type -> license element ids
   */
  const mapLicenses = (component) => {
    const licenseIdsByRelationship = new Map();
    const entries = [
      ...toEntryArray(component?.licenses),
      // Licenses the automated tooling detected were discovered on the
      // component as the ones it contains, which hasDeclaredLicense covers.
      ...toEntryArray(component?.evidence?.licenses),
    ];
    for (const entry of entries) {
      const licenseElementId = licenseElementFor(entry);
      if (!licenseElementId) {
        continue;
      }
      const acknowledgement =
        entry?.acknowledgement ?? entry?.license?.acknowledgement;
      const relationshipType =
        acknowledgement === "concluded"
          ? SPDX_HAS_CONCLUDED_LICENSE
          : SPDX_HAS_DECLARED_LICENSE;
      const licenseIds = licenseIdsByRelationship.get(relationshipType) || [];
      if (!licenseIds.includes(licenseElementId)) {
        licenseIds.push(licenseElementId);
      }
      licenseIdsByRelationship.set(relationshipType, licenseIds);
    }
    return licenseIdsByRelationship;
  };

  return { reserveLicenseRefs, mapLicenses, elements };
}
