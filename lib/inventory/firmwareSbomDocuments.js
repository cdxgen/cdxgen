// Reads the CycloneDX and SPDX documents that a vendor put in a firmware
// image. romi does not repeat them in its report, so they are read from the
// files that `romi extract` wrote.
//
// parseSbomDocument() applies the rules that hold for every embedded SBOM:
// what does not fit the schema is left out, properties in the namespaces of
// cdxgen are dropped and URLs lose their credentials. Here only the fields
// that identify a component are copied. Evidence, pedigree, signatures and
// references of the document are never copied, so an image cannot state any
// of them in the name of cdxgen.

import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";

import {
  claimedProse,
  claimedText,
  claimedUrl,
  MAX_NAME_LENGTH,
} from "./firmwareCoswid.js";
import {
  chargeSbomElementBudgets,
  MAX_SBOM_DOCUMENT_BYTES,
  parseSbomDocument,
} from "./sbomDocument.js";
import { parseSpdxExpression } from "./spdxExpression.js";

const MAX_NESTING = 16;
const MAX_LIST = 64;
// SPDX writes these words where a value is not known.
const NO_VALUE = new Set(["NOASSERTION", "NONE"]);
const EXTRACTED_PATH_PATTERN = /^[A-Za-z0-9._ -]+(?:\/[A-Za-z0-9._ -]+)*$/;

/** The extracted file, when it is a regular file inside the directory. */
function extractedFile(extractedDir, extractedTo) {
  if (
    typeof extractedTo !== "string" ||
    !EXTRACTED_PATH_PATTERN.test(extractedTo) ||
    extractedTo.split("/").some((part) => /^\.+$/.test(part))
  ) {
    return undefined;
  }
  const file = join(extractedDir, ...extractedTo.split("/"));
  const inside = relative(realpathSync(extractedDir), realpathSync(file));
  if (inside.split(sep)[0] === ".." || isAbsolute(inside)) {
    return undefined;
  }
  const stats = lstatSync(file);
  return stats.isFile() && stats.size <= MAX_SBOM_DOCUMENT_BYTES
    ? file
    : undefined;
}

/**
 * Read an embedded CycloneDX or SPDX document.
 *
 * @param {Object} entry Entry of `sboms` in a romi report
 * @param {Object} node Node of the report that is the document
 * @param {{extractedDir: (string|undefined), source: string, budget: Object}} context
 *   Directory that `romi extract` wrote, the name of the document in messages,
 *   and a budget from createSbomElementBudget()
 * @returns {{components: Object[], dependencies: Object[]}|{failure: string}}
 *   What the document states, or why it was not read
 */
export function readFirmwareSbomDocument(entry, node, context) {
  let text;
  if (entry.document && typeof entry.document === "object") {
    text = JSON.stringify(entry.document);
  } else {
    if (!context.extractedDir || !node?.extractedTo) {
      return { failure: "the document was not extracted" };
    }
    try {
      const file = extractedFile(context.extractedDir, node.extractedTo);
      if (!file) {
        return { failure: "the extracted document cannot be used" };
      }
      const content = readFileSync(file);
      const sha256 = createHash("sha256").update(content).digest("hex");
      if (sha256 !== entry.sha256) {
        return { failure: "the extracted document has changed" };
      }
      text = content.toString("utf-8");
    } catch {
      return { failure: "the extracted document cannot be read" };
    }
  }
  const parsed = parseSbomDocument(text, { source: context.source });
  if (!parsed) {
    return { failure: "the document holds no usable components" };
  }
  if (!chargeSbomElementBudgets(parsed, [context.budget], context.source)) {
    return { failure: "the image states too many components" };
  }
  return parsed;
}

function claimedParty(party) {
  const name = claimedProse(party?.name, MAX_NAME_LENGTH);
  if (!name) {
    return undefined;
  }
  const url = [party.url]
    .flat()
    .slice(0, MAX_LIST)
    .map(claimedUrl)
    .filter(Boolean);
  return { name, ...(url.length && { url }) };
}

function claimedLicenses(licenses) {
  const kept = [];
  for (const choice of (licenses ?? []).slice(0, MAX_LIST)) {
    if (choice.expression) {
      // A list holds one expression or any number of licences, never both.
      const expression = claimedText(choice.expression, 1024);
      return parseSpdxExpression(expression).valid
        ? [{ expression }]
        : [{ license: { name: expression } }];
    }
    const id = choice.license?.id;
    const name = claimedProse(choice.license?.name, MAX_NAME_LENGTH);
    const url = claimedUrl(choice.license?.url);
    if (id || name) {
      kept.push({
        license: { ...(id ? { id } : { name }), ...(url && { url }) },
      });
    }
  }
  return kept;
}

function claimedReferences(references) {
  const kept = [];
  const seen = new Set();
  for (const { type, url: stated, comment } of (references ?? []).slice(
    0,
    MAX_LIST,
  )) {
    const url = claimedUrl(stated);
    if (url && !seen.has(`${type} ${url}`)) {
      seen.add(`${type} ${url}`);
      const text = claimedProse(comment, MAX_NAME_LENGTH);
      kept.push({ type, url, ...(text && { comment: text }) });
    }
  }
  return kept;
}

function claimedProperties(properties) {
  return (properties ?? [])
    .slice(0, MAX_LIST)
    .map(({ name, value }) => ({
      name: claimedText(name),
      value: claimedText(value, 1024),
    }))
    .filter(
      // Cleaning can turn a name into a reserved one, so it is checked again.
      ({ name, value }) => name && value && !/^(?:cdx|internal):/i.test(name),
    );
}

/** The fields of one component of a document that identify it. */
function claimedFields(component) {
  const supplier = claimedParty(component.supplier);
  const manufacturer = claimedParty(component.manufacturer);
  const authors = (component.authors ?? [])
    .slice(0, MAX_LIST)
    .map((author) => claimedProse(author?.name, MAX_NAME_LENGTH))
    .filter(Boolean)
    .map((name) => ({ name }));
  const licenses = claimedLicenses(component.licenses);
  const externalReferences = claimedReferences(component.externalReferences);
  const properties = claimedProperties(component.properties);
  const swid = component.swid && {
    tagId: claimedText(component.swid.tagId),
    name: claimedText(component.swid.name),
    ...(component.swid.version && {
      version: claimedText(component.swid.version),
    }),
    ...(component.swid.tagVersion !== undefined && {
      tagVersion: component.swid.tagVersion,
    }),
    ...(component.swid.patch !== undefined && { patch: component.swid.patch }),
  };
  const text = {
    version: NO_VALUE.has(component.version)
      ? ""
      : claimedText(component.version),
    group: claimedText(component.group),
    description: claimedProse(component.description),
    publisher: claimedProse(component.publisher, MAX_NAME_LENGTH),
    copyright: claimedProse(component.copyright),
  };
  return {
    type: component.type,
    name: claimedText(component.name),
    ...Object.fromEntries(Object.entries(text).filter(([, value]) => value)),
    ...(supplier && { supplier }),
    ...(manufacturer && { manufacturer }),
    ...(authors.length && { authors }),
    ...(component.scope && { scope: component.scope }),
    ...(component.hashes?.length && {
      hashes: component.hashes.slice(0, MAX_LIST),
    }),
    ...(licenses.length && { licenses }),
    ...(component.cpe && { cpe: component.cpe }),
    ...(component.purl && { purl: component.purl }),
    ...(swid?.tagId && swid.name && { swid }),
    ...(externalReferences.length && { externalReferences }),
    ...(properties.length && { properties }),
  };
}

/**
 * List the components of a document as claims, in document order. A component
 * inside another one follows it and names it by its index.
 *
 * @param {Object[]} components Components from readFirmwareSbomDocument()
 * @returns {{claims: {fields: Object, ref: (string|undefined),
 *   parent: (number|undefined)}[], skipped: number}} The claims, and the
 *   number of components that were left out
 */
export function documentClaims(components) {
  const claims = [];
  let skipped = 0;
  const visit = (list, parent, depth) => {
    for (const component of list) {
      // The facts of a cryptographic asset are references to others, which
      // are not copied, and an asset without them would mislead a reader.
      if (component.type === "cryptographic-asset" || depth > MAX_NESTING) {
        skipped += 1;
        continue;
      }
      const fields = claimedFields(component);
      if (!fields.name) {
        skipped += 1;
        continue;
      }
      claims.push({ fields, ref: component["bom-ref"], parent });
      visit(component.components ?? [], claims.length - 1, depth + 1);
    }
  };
  visit(components, undefined, 0);
  return { claims, skipped };
}
