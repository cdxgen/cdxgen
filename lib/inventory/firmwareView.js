/**
 * Views of a firmware BOM for the `.firmware*` commands of cdxi.
 *
 * Every function returns text or table rows and prints nothing. The names in
 * a firmware BOM were chosen by whoever built the image, so each value goes
 * through boundUntrustedName(), which writes control, bidirectional and
 * invisible characters as `\u` escapes.
 */

import { boundUntrustedName } from "../core/untrustedText.js";
import { walkComponents } from "./componentTree.js";
import { firmwareDiagnostics, isUnreadDiagnostic } from "./firmwareFacts.js";
import { FIRMWARE_PROPERTY_PREFIX, firmwareImageRef } from "./firmwareModel.js";
import { firmwareTestKeyReason } from "./firmwareTestKeys.js";
import { getPropertyValue } from "./inventoryStats.js";

const MAX_CELL = 120;
const MAX_CHILDREN = 250;
const MAX_LINES = 5000;
const MAX_INDENT_LEVELS = 32;
const MAX_LISTED_DIAGNOSTICS = 3;

const UNICODE_BRANCHES = {
  branch: "├── ",
  last: "└── ",
  vertical: "│   ",
  blank: "    ",
};
const ASCII_BRANCHES = {
  branch: "|-- ",
  last: "`-- ",
  vertical: "|   ",
  blank: "    ",
};

function fact(component, name) {
  const value = getPropertyValue(
    component,
    `${FIRMWARE_PROPERTY_PREFIX}${name}`,
  );
  return value === undefined || value === null ? undefined : String(value);
}

/** Text of the BOM in a form that is safe to print, or "" without a value. */
function shown(value, limit = MAX_CELL) {
  const text = boundUntrustedName(value);
  return text.length > limit
    ? `${text.slice(0, limit).replace(/\\(?:u[0-9a-f]{0,3})?$|[\uD800-\uDBFF]$/, "")}...`
    : text;
}

/**
 * Write a number of bytes in KiB, MiB or GiB.
 *
 * @param {string|number|undefined} size Size in bytes
 * @returns {string} For example `2 MiB`, or "" when the size is not a number
 */
export function formatFirmwareSize(size) {
  if (!/^\d{1,15}$/.test(String(size ?? ""))) {
    return "";
  }
  let value = Number(size);
  let unit = "bytes";
  for (const larger of ["KiB", "MiB", "GiB", "TiB"]) {
    if (value < 1024) {
      break;
    }
    value /= 1024;
    unit = larger;
  }
  return `${Number(value.toFixed(1))} ${unit}`;
}

/**
 * Whether a BOM describes firmware images.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {boolean} true when a component is a firmware image or a part of one
 */
export function isFirmwareBom(bom) {
  const top = [bom?.metadata?.component, ...(bom?.components || [])];
  return top.some((component) => fact(component, "kind") !== undefined);
}

/** The reference of a part as cdxgen writes it, whatever its bom-ref is now. */
function originalRef(component) {
  const container = fact(component, "container");
  const path = fact(component, "path");
  if (container && path) {
    return `${container.split("#", 1)[0]}#${path}`;
  }
  const sha256 = [component.hashes || []]
    .flat()
    .find((hash) => hash?.alg === "SHA-256")?.content;
  return fact(component, "kind") === "image" && sha256
    ? firmwareImageRef(sha256)
    : undefined;
}

/**
 * Put the components of a firmware BOM into a tree. A part goes below the
 * component that `cdx:firmware:container` names, so the tree is the same for
 * a BOM whose components were flattened. A component without that property
 * stays below the component that it is nested in.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{component: Object, children: Object[], parent?: Object}[]} The
 *   roots: the images, and parts whose container is not in the BOM
 */
export function firmwareTree(bom) {
  const root = bom?.metadata?.component;
  const nodes = new Map();
  const byRef = new Map();
  const nestedIn = new Map();
  const add = (component) => {
    if (!nodes.has(component)) {
      nodes.set(component, { component, children: [], parent: undefined });
    }
    for (const child of Array.isArray(component.components)
      ? component.components
      : []) {
      nestedIn.set(child, component);
    }
  };
  for (const { component } of [
    ...walkComponents(root ? [root] : []),
    ...walkComponents(bom?.components),
  ]) {
    add(component);
  }
  for (const [component, node] of nodes) {
    for (const ref of [originalRef(component), component["bom-ref"]]) {
      if (ref && !byRef.has(ref)) {
        byRef.set(ref, node);
      }
    }
  }
  for (const [component, node] of nodes) {
    const container = fact(component, "container");
    node.parent =
      (container ? byRef.get(container) : undefined) ||
      nodes.get(nestedIn.get(component));
    if (node.parent === node) {
      node.parent = undefined;
    }
  }
  // A document can name its containers in a circle. The link that closes the
  // circle is dropped, so that every component is below a root.
  const settled = new Set();
  for (const start of nodes.values()) {
    const trail = new Set();
    let node = start;
    while (node && !settled.has(node)) {
      trail.add(node);
      if (trail.has(node.parent)) {
        node.parent = undefined;
      }
      node = node.parent;
    }
    for (const seen of trail) {
      settled.add(seen);
    }
  }
  const roots = [];
  for (const node of nodes.values()) {
    if (node.parent) {
      node.parent.children.push(node);
    } else {
      roots.push(node);
    }
  }
  return roots.filter(
    (node) =>
      node.children.length || fact(node.component, "kind") !== undefined,
  );
}

function describePart(component) {
  const kind = fact(component, "kind");
  const format = fact(component, "format");
  const words = [shown(component.name) || "unnamed"];
  // The version of a certificate is its fingerprint, which .firmwarekeys shows.
  if (component.version && kind !== "certificate") {
    words.push(shown(component.version));
  }
  const labels = [
    kind || component.type,
    format === kind ? undefined : format,
    formatFirmwareSize(fact(component, "size")),
    fact(component, "compression"),
    fact(component, "carved")
      ? `found by search, ${fact(component, "carved")} confidence`
      : undefined,
  ];
  words.push(
    `[${labels
      .filter(Boolean)
      .map((label) => shown(label, 60))
      .join(", ")}]`,
  );
  const identity = component.purl || component.cpe || fact(component, "guid");
  if (identity && identity !== component.name) {
    words.push(shown(identity, 160));
  }
  return words.join(" ");
}

function partNotes(component) {
  const notes = [];
  const diagnostics = firmwareDiagnostics(component);
  for (const diagnostic of diagnostics.slice(0, MAX_LISTED_DIAGNOSTICS)) {
    notes.push(
      `${isUnreadDiagnostic(diagnostic) ? "NOT READ" : "NOTE"} ${shown(diagnostic, 200)}`,
    );
  }
  if (diagnostics.length > MAX_LISTED_DIAGNOSTICS) {
    notes.push(
      `NOTE ${diagnostics.length - MAX_LISTED_DIAGNOSTICS} more diagnostics`,
    );
  }
  if (fact(component, "complete") === "false") {
    notes.push("NOT READ COMPLETELY: parts of this image are missing here");
  }
  return notes;
}

/**
 * Draw what the firmware images of a BOM contain, with the size, compression
 * and identity of each part. A part that was not read is marked `NOT READ`.
 *
 * @param {Object} bom CycloneDX BOM
 * @param {{unicode?: boolean}} [options] `unicode: false` draws in ASCII
 * @returns {string[]} Lines
 */
export function firmwareTreeLines(bom, { unicode = true } = {}) {
  const marks = unicode ? UNICODE_BRANCHES : ASCII_BRANCHES;
  const lines = [];
  const pending = firmwareTree(bom)
    .reverse()
    .map((node) => ({ node, first: "", rest: "", level: 0 }));
  while (pending.length) {
    if (lines.length >= MAX_LINES) {
      lines.push(`... the view ends after ${MAX_LINES} lines`);
      break;
    }
    const { node, text, first, rest, level } = pending.pop();
    if (text) {
      lines.push(`${first}${text}`);
      continue;
    }
    lines.push(`${first}${describePart(node.component)}`);
    const { children } = node;
    const below = children.length ? marks.vertical : marks.blank;
    for (const note of partNotes(node.component)) {
      lines.push(`${rest}${below}! ${note}`);
    }
    // Deeper levels keep the indentation of the last one that is drawn.
    const indent = level < MAX_INDENT_LEVELS ? rest : rest.slice(4);
    const entries = children
      .slice(0, MAX_CHILDREN)
      .map((child) => ({ node: child }));
    if (children.length > MAX_CHILDREN) {
      entries.push({
        text: `... ${children.length - MAX_CHILDREN} more in ${shown(node.component.name)}`,
      });
    }
    for (let at = entries.length - 1; at >= 0; at--) {
      const last = at === entries.length - 1;
      pending.push({
        ...entries[at],
        first: `${indent}${last ? marks.last : marks.branch}`,
        rest: `${indent}${last ? marks.blank : marks.vertical}`,
        level: level + 1,
      });
    }
  }
  return lines;
}

function allComponents(bom) {
  const seen = new Set();
  return [
    ...walkComponents([bom?.metadata?.component]),
    ...walkComponents(bom?.components),
  ]
    .map(({ component }) => component)
    .filter((component) => {
      const ref = component["bom-ref"] ?? component;
      return seen.has(ref) ? false : seen.add(ref);
    });
}

/** The source of the strongest identity, such as `debug-path`. */
function identitySource(component) {
  const methods = [component.evidence?.identity]
    .flat()
    .flatMap((identity) => [identity?.methods].flat())
    .filter(Boolean)
    .sort((a, b) => (b.confidence || 0) - (a.confidence || 0));
  const value = String(methods[0]?.value ?? "");
  const colon = value.indexOf(":");
  return colon > 0 ? value.slice(0, colon) : methods[0]?.technique;
}

/**
 * List the executable modules of the images in a BOM.
 *
 * @param {Object} bom CycloneDX BOM
 * @param {string} [filter] Part of a name or of a GUID, in any case
 * @returns {{rows: string[][], total: number, complete: boolean}} Table rows
 *   with the heading first, the number of modules in the BOM, and whether
 *   every image was read completely
 */
export function firmwareModules(bom, filter) {
  const components = allComponents(bom);
  const modules = components.filter(
    (component) => fact(component, "kind") === "module",
  );
  const wanted = String(filter ?? "")
    .trim()
    .toLowerCase()
    .replace(/^\{|\}$/g, "");
  const rows = modules
    .filter((module) =>
      [module.name, fact(module, "guid")].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(wanted),
      ),
    )
    .map((module) =>
      [
        module.name,
        fact(module, "guid"),
        fact(module, "fileType") || module.type,
        fact(module, "edk2:release") || module.version,
        fact(module, "edk2:package"),
        fact(module, "signature:status"),
        identitySource(module),
      ].map((value) => shown(value)),
    );
  return {
    rows: [
      [
        "Name",
        "GUID",
        "Type",
        "Release",
        "Package",
        "Signature",
        "Identified by",
      ],
      ...rows,
    ],
    total: modules.length,
    complete: !components.some(
      (component) =>
        fact(component, "complete") === "false" ||
        firmwareDiagnostics(component).some(isUnreadDiagnostic),
    ),
  };
}

/**
 * List what the SBOM documents inside the images say, and which part of the
 * image each entry describes.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{rows: string[][], documents: number}} Table rows with the heading
 *   first, and the number of embedded SBOM documents and tags
 */
export function firmwareEmbeddedSboms(bom) {
  const components = allComponents(bom);
  const byRef = new Map();
  for (const component of components) {
    for (const ref of [originalRef(component), component["bom-ref"]]) {
      if (ref && !byRef.has(ref)) {
        byRef.set(ref, component);
      }
    }
  }
  let documents = 0;
  const rows = [
    ["Source", "Component", "Version", "Signed", "Part of the image", "Tag"],
  ];
  for (const component of components) {
    const count = fact(component, "embeddedSbomCount");
    if (/^\d{1,9}$/.test(count ?? "")) {
      documents += Number(count);
    }
    const source = fact(component, "sbomSource");
    if (!source) {
      continue;
    }
    // A tag describes the part it is on. A component that only the SBOM names
    // is shown with the part that carried the SBOM.
    const container = fact(component, "container");
    const part =
      fact(component, "kind") === "sbom-component"
        ? byRef.get(container)
        : component;
    rows.push(
      [
        source,
        component.name,
        component.version,
        fact(component, "sbomSigned") === "true" ? "yes" : "no",
        part ? `${part.name} (${fact(part, "path") || "image"})` : container,
        component.purl || component.swid?.tagId || component["bom-ref"],
      ].map((value) => shown(value)),
    );
  }
  return { rows, documents };
}

const VARIABLE_ORDER = ["PK", "KEK", "db", "dbt", "dbr", "dbx"];

function variableRank(name) {
  const at = VARIABLE_ORDER.indexOf(name.replace(/Default$/, ""));
  return (at < 0 ? VARIABLE_ORDER.length : at) * 2 + /Default$/.test(name);
}

/**
 * List the Secure Boot variables of the images and the certificates in them.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{variables: string[][], certificates: string[][]}} Rows of the two
 *   tables, each with its heading first
 */
export function firmwareKeys(bom) {
  const variables = [];
  const certificates = [];
  const prefix = `${FIRMWARE_PROPERTY_PREFIX}secureboot:`;
  for (const component of allComponents(bom)) {
    const facts = new Map();
    for (const property of Array.isArray(component.properties)
      ? component.properties
      : []) {
      if (!`${property?.name ?? ""}`.startsWith(prefix)) {
        continue;
      }
      const [variable, name] = property.name.slice(prefix.length).split(":");
      const known = facts.get(variable) || {};
      known[name] = property.value;
      facts.set(variable, known);
    }
    for (const [variable, known] of facts) {
      variables.push([
        variable,
        known.certificateCount || "0",
        known.hashCount || "0",
        known.sha256,
        fact(component, "path") || component.name,
      ]);
    }
    const variable = fact(component, "variable");
    if (variable) {
      const certificate = component.cryptoProperties?.certificateProperties;
      certificates.push([
        variable,
        certificate?.subjectName || component.name,
        certificate?.issuerName,
        certificate?.notValidAfter,
        [
          getPropertyValue(component, "cdx:crypto:algorithm"),
          getPropertyValue(component, "cdx:crypto:keyStrength"),
        ]
          .filter(Boolean)
          .join(" "),
        certificate?.fingerprint?.content ||
          getPropertyValue(component, "cdx:crypto:fingerprint"),
        firmwareTestKeyReason(component),
      ]);
    }
  }
  const finish = (heading, rows) => [
    heading,
    ...rows
      .sort((a, b) => variableRank(a[0]) - variableRank(b[0]))
      .map((row) => row.map((value) => shown(value))),
  ];
  return {
    variables: finish(
      ["Variable", "Certificates", "Hashes", "SHA-256 of the content", "Store"],
      variables,
    ),
    certificates: finish(
      [
        "Variable",
        "Subject",
        "Issuer",
        "Valid until",
        "Key",
        "SHA-256 fingerprint",
        "Warning",
      ],
      certificates,
    ),
  };
}
