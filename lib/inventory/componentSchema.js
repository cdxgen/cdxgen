// Makes the components of a third-party SBOM fit the CycloneDX schema.
//
// Such a document reaches cdxgen without being validated, and what it states
// is merged into the BOM. A name that is a number ends the scan at the first
// string method called on it, and an unknown enum value or a missing required
// member makes the finished BOM fail validation. So every member of a
// component is compared with the bundled CycloneDX 1.7 schema, which also
// accepts what older versions allowed, and what does not fit is left out.
//
// Only the keywords the component definition uses are read. The tests compare
// the result with the validator of lib/validator.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { isValidDateTime, isValidUri } from "../core/formats.js";
import { dirNameStr } from "../core/paths.js";
import { isValidIdnEmail } from "../parsers/email.js";
import { flattenComponents } from "./componentTree.js";

const BOM_SCHEMA = "bom-1.7.schema.json";
// Evidence, pedigree and signatures nest at the document's choice. Anything
// deeper than this is left out.
const MAX_DEPTH = 64;
const FORMATS = {
  "date-time": isValidDateTime,
  "idn-email": isValidIdnEmail,
  uri: isValidUri,
};

const schemaFiles = new Map();
const enumSets = new WeakMap();
const patterns = new Map();

function schemaFile(name) {
  let schema = schemaFiles.get(name);
  if (!schema) {
    schema = JSON.parse(readFileSync(join(dirNameStr, "data", name), "utf-8"));
    schemaFiles.set(name, schema);
  }
  return schema;
}

/** Follow the `$ref` of a schema; `file` is the file its `#` refers to. */
function resolveSchema(schema, file) {
  let current = schema;
  let currentFile = file;
  while (current?.$ref) {
    const [name, pointer = ""] = current.$ref.split("#");
    currentFile = name || currentFile;
    current = schemaFile(currentFile);
    for (const segment of pointer.split("/").filter(Boolean)) {
      current = current[segment];
    }
  }
  return { schema: current, file: currentFile };
}

const isRecord = (value) =>
  !!value && typeof value === "object" && !Array.isArray(value);

const TYPE_CHECKS = {
  array: Array.isArray,
  boolean: (value) => typeof value === "boolean",
  integer: Number.isInteger,
  number: Number.isFinite,
  object: isRecord,
  string: (value) => typeof value === "string",
};

/** The keywords that look at one value and nothing below it. */
function fitsValue(value, schema) {
  if (schema.type !== undefined) {
    const types = [schema.type].flat();
    if (!types.some((type) => TYPE_CHECKS[type]?.(value))) {
      return false;
    }
  }
  if (schema.const !== undefined && value !== schema.const) {
    return false;
  }
  if (schema.enum) {
    let values = enumSets.get(schema.enum);
    if (!values) {
      values = new Set(schema.enum);
      enumSets.set(schema.enum, values);
    }
    if (!values.has(value)) {
      return false;
    }
  }
  if (typeof value === "string") {
    const length =
      schema.minLength !== undefined || schema.maxLength !== undefined
        ? [...value].length
        : 0;
    if (
      length < (schema.minLength ?? 0) ||
      length > (schema.maxLength ?? length)
    ) {
      return false;
    }
    if (schema.pattern) {
      let pattern = patterns.get(schema.pattern);
      if (!pattern) {
        pattern = new RegExp(schema.pattern, "u");
        patterns.set(schema.pattern, pattern);
      }
      if (!pattern.test(value)) {
        return false;
      }
    }
    if (Object.hasOwn(FORMATS, schema.format ?? "")) {
      return FORMATS[schema.format](value);
    }
  }
  if (typeof value === "number") {
    return (
      value >= (schema.minimum ?? value) && value <= (schema.maximum ?? value)
    );
  }
  return true;
}

/**
 * The conditions between the members of an object: `required`, and the
 * `not`, `if` and `const` rules over it. The members themselves were fitted
 * before.
 */
function fitsConditions(value, schema) {
  if (
    schema === true ||
    !isRecord(value) // the conditions of the component definition are on objects
  ) {
    return true;
  }
  if ((schema.required || []).some((name) => !Object.hasOwn(value, name))) {
    return false;
  }
  for (const [name, member] of Object.entries(schema.properties || {})) {
    if (
      member.const !== undefined &&
      Object.hasOwn(value, name) &&
      value[name] !== member.const
    ) {
      return false;
    }
  }
  if (schema.not && fitsConditions(value, schema.not)) {
    return false;
  }
  if (schema.if) {
    const branch = fitsConditions(value, schema.if) ? schema.then : schema.else;
    if (branch !== undefined && !fitsConditions(value, branch)) {
      return false;
    }
  }
  return (schema.allOf || []).every((part) => fitsConditions(value, part));
}

/** A text that is equal for equal values, whatever the order of their members. */
function valueKey(value) {
  return JSON.stringify(value, (_key, member) =>
    isRecord(member)
      ? Object.fromEntries(
          Object.keys(member)
            .sort()
            .map((name) => [name, member[name]]),
        )
      : member,
  );
}

/**
 * A license states an SPDX id or a name, never both. An id SPDX does not list,
 * such as "Apache 2.0", is kept as the name instead of being lost.
 */
function fitLicenseIdentity(license) {
  if (license.id === undefined) {
    return license;
  }
  const { id, ...rest } = license;
  if (fitsValue(id, schemaFile("spdx.schema.json"))) {
    const { name: _name, ...withoutName } = license;
    return withoutName;
  }
  return typeof rest.name === "string" || typeof id !== "string"
    ? rest
    : { name: id, ...rest };
}

/**
 * The part of a value that fits a schema.
 *
 * @param {*} value Value of the document
 * @param {Object} declared Schema of the value
 * @param {string} declaredIn Schema file the schema is in
 * @param {number} depth How deep the value is nested
 * @returns {*} The value without what does not fit, or undefined when nothing
 *   usable is left
 */
function fitValue(value, declared, declaredIn, depth) {
  const { schema, file } = resolveSchema(declared, declaredIn);
  if (depth > MAX_DEPTH || !fitsValue(value, schema)) {
    return undefined;
  }
  // `oneOf` and `anyOf` list whole alternatives, except for the license, whose
  // alternatives only say which of two members is required.
  const alternatives = schema.oneOf || schema.anyOf;
  if (alternatives && !schema.properties) {
    let partial;
    for (const alternative of alternatives) {
      const fitted = fitValue(value, alternative, file, depth);
      if (fitted === value) {
        return value;
      }
      partial ??= fitted;
    }
    return partial;
  }
  if (Array.isArray(value)) {
    if (!schema.items) {
      return value;
    }
    const keys = schema.uniqueItems ? new Set() : undefined;
    let changed = false;
    const entries = [];
    for (const entry of value) {
      const fitted = fitValue(entry, schema.items, file, depth + 1);
      const key = keys && fitted !== undefined ? valueKey(fitted) : undefined;
      if (fitted === undefined || keys?.has(key)) {
        changed = true;
        continue;
      }
      keys?.add(key);
      changed ||= fitted !== entry;
      entries.push(fitted);
    }
    return changed ? entries : value;
  }
  if (!isRecord(value)) {
    return value;
  }
  const source =
    schema.properties?.id?.$ref === "spdx.schema.json"
      ? fitLicenseIdentity(value)
      : value;
  let changed = source !== value;
  const members = [];
  for (const name of Object.keys(source)) {
    const known = schema.properties && Object.hasOwn(schema.properties, name);
    if (!known) {
      if (schema.additionalProperties === false) {
        changed = true;
      } else {
        members.push([name, source[name]]);
      }
      continue;
    }
    const fitted = fitValue(
      source[name],
      schema.properties[name],
      file,
      depth + 1,
    );
    if (fitted === undefined) {
      changed = true;
      continue;
    }
    changed ||= fitted !== source[name];
    members.push([name, fitted]);
  }
  const result = changed ? Object.fromEntries(members) : value;
  if (!fitsConditions(result, schema)) {
    return undefined;
  }
  if (
    schema.oneOf &&
    schema.oneOf.filter((part) => fitsConditions(result, part)).length !== 1
  ) {
    return undefined;
  }
  return result;
}

/**
 * Leave out of each component, nested ones included, every member that does
 * not fit the CycloneDX schema. A component without a usable type is a
 * library. One that states neither a name nor a purl names nothing and is
 * left out, and so are a cryptographic asset without its cryptoProperties and
 * a nested component listed twice.
 *
 * @param {Object[]} components Components, cleaned in place
 * @returns {Object[]} The components to keep
 */
export function fitComponentsToSchema(components) {
  const { properties } = schemaFile(BOM_SCHEMA).definitions.component;
  const isUsable = (component) =>
    isRecord(component) &&
    !!(component.name || component.purl) &&
    (component.type !== "cryptographic-asset" || !!component.cryptoProperties);
  // Children come before the components that hold them, so a nested list is
  // compared through the keys of its entries and each value is read once.
  const keys = new Map();
  for (const component of flattenComponents(components).reverse()) {
    if (Array.isArray(component)) {
      continue;
    }
    for (const name of Object.keys(component)) {
      if (name === "components") {
        continue;
      }
      const fitted = Object.hasOwn(properties, name)
        ? fitValue(component[name], properties[name], BOM_SCHEMA, 0)
        : undefined;
      if (fitted === undefined) {
        delete component[name];
      } else if (fitted !== component[name]) {
        component[name] = fitted;
      }
    }
    component.type ??= "library";
    if (component.version !== undefined || component.isExternal !== true) {
      delete component.versionRange;
    }
    const { components: nested, ...own } = component;
    const seen = new Set();
    if (Array.isArray(nested)) {
      component.components = nested.filter((child) => {
        const key = keys.get(child);
        if (!isUsable(child) || !child.name || seen.has(key)) {
          return false;
        }
        seen.add(key);
        return true;
      });
    } else {
      delete component.components;
    }
    keys.set(
      component,
      createHash("sha256")
        .update(valueKey(own))
        .update(JSON.stringify([...seen]))
        .digest("hex"),
    );
  }
  return components.filter(isUsable);
}
