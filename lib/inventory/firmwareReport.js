/**
 * Maps a `romi/1` report to the components of a firmware BOM. The model is
 * described in docs/FIRMWARE.md.
 */

import { readDebugPath } from "./firmwareEdk2.js";
import {
  addFirmwareProperty,
  firmwareImageRef,
  firmwarePartRef,
  firmwarePropertyValue,
  firmwareText,
} from "./firmwareModel.js";
import {
  addCapsuleFacts,
  addKindFacts,
  addSignature,
  sha256Hash,
} from "./firmwarePartFacts.js";
import { allowsPartsBelow, describeFirmwarePart } from "./firmwareParts.js";
import { indexFirmwareReport, nodesBelow } from "./firmwareReportIndex.js";

const MAX_NAME_LENGTH = 256;
const MAX_METHODS = 10;
const MAX_DIAGNOSTICS_PER_COMPONENT = 20;
const MAX_DIAGNOSTICS = 1000;
const MAX_DIAGNOSTIC_LENGTH = 240;

/** Data of an unknown format is only named from this size on, in bytes. */
const MIN_UNKNOWN_SIZE = 16 * 1024;

/** Diagnostics that say that a part of the image was not read. */
const UNREAD_CATEGORIES = new Set([
  "limit-reached",
  "parse-failed",
  "unsupported",
]);

/**
 * Record on a component that something was not read, or contradicts itself.
 *
 * @param {Object} component CycloneDX component
 * @param {string} code Short code, such as `truncated`
 * @param {string} message What happened
 * @returns {void}
 */
export function addFirmwareDiagnostic(component, code, message) {
  addFirmwareProperty(
    component,
    "diagnostic",
    firmwareText(`${code}: ${message}`, MAX_DIAGNOSTIC_LENGTH),
  );
}

/**
 * Record on an image that a part of it was not read.
 *
 * @param {Object} image Component of the image
 * @returns {void}
 */
export function markFirmwareIncomplete(image) {
  image.properties = (image.properties || []).filter(
    ({ name }) => name !== "cdx:firmware:complete",
  );
  addFirmwareProperty(image, "complete", "false");
}

/** Text of one piece of evidence, without the names of the build machine. */
function evidenceText({ source, value }) {
  if (source === "debug-path") {
    return readDebugPath(value).packagePath || "";
  }
  if (source === "version-string") {
    // A kernel banner names the user and the host of its build.
    return firmwareText(value, 512).replace(/\s?\([^()\s]*@[^()\s]*\)/g, "");
  }
  return value;
}

function identityEvidence(identity, field) {
  return {
    field,
    confidence: identity.confidence,
    methods: identity.evidence.slice(0, MAX_METHODS).map((item) => ({
      technique: item.technique,
      confidence: item.confidence,
      value: firmwareText(
        `${item.source}: ${evidenceText(item)}`,
        MAX_NAME_LENGTH,
      ),
    })),
  };
}

/** Compression of the nearest compressed node from a node up to its container. */
function compressionOf(node, containerId, index) {
  let current = node;
  while (current && current.id !== containerId) {
    if (current.compression) {
      return current.compression;
    }
    current = index.nodes.get(current.parent);
  }
  return undefined;
}

function createPart(node, part, owner, imageSha256, index) {
  const component = {
    type: part.type,
    name: firmwareText(part.name, MAX_NAME_LENGTH) || node.format,
    "bom-ref": firmwarePartRef(imageSha256, node.id),
    hashes: sha256Hash(node),
    identity: part.identity,
  };
  const version = firmwareText(
    part.version ?? part.identity?.version,
    MAX_NAME_LENGTH,
  );
  if (version) {
    component.version = version;
  }
  if (part.supplier) {
    component.supplier = { name: part.supplier };
  }
  if (part.cpe) {
    component.cpe = part.cpe;
  }
  addFirmwareProperty(component, "kind", part.kind);
  addFirmwareProperty(component, "format", node.format);
  addFirmwareProperty(component, "path", node.id);
  addFirmwareProperty(component, "container", owner.component["bom-ref"]);
  addFirmwareProperty(component, "offset", node.offset);
  addFirmwareProperty(component, "size", node.size);
  addFirmwareProperty(
    component,
    "compression",
    compressionOf(node, owner.id, index),
  );
  addFirmwareProperty(component, "carved", node.carved);
  addKindFacts(component, part, node, index);
  component.evidence = {
    ...(part.identity
      ? {
          identity: [
            identityEvidence(part.identity, component.purl ? "purl" : "name"),
          ],
        }
      : {}),
    occurrences: [
      {
        location: node.id,
        ...(node.offset === undefined ? {} : { offset: node.offset }),
      },
    ],
  };
  delete component.identity;
  if (!component.hashes) {
    delete component.hashes;
  }
  return component;
}

/** Libraries that romi names inside a part, such as AMD's AGESA. */
function libraryComponents(node, component, index) {
  const libraries = (index.identities.get(node.id) || []).filter(
    (identity) => identity.subject === "library",
  );
  return libraries.map((identity, at) => {
    // AGESA states its package and its version in one text.
    const stated = firmwareText(identity.version, MAX_NAME_LENGTH);
    const cut = stated.lastIndexOf(" ");
    const library = {
      type: "firmware",
      name: `${firmwareText(identity.name, MAX_NAME_LENGTH)}${cut > 0 ? ` ${stated.slice(0, cut)}` : ""}`,
      "bom-ref": `${component["bom-ref"]}/library-${at}`,
      evidence: { identity: [identityEvidence(identity, "name")] },
    };
    const version = stated.slice(cut + 1);
    if (version) {
      library.version = version;
    }
    if (component.supplier) {
      library.supplier = { ...component.supplier };
    }
    addFirmwareProperty(library, "kind", "platform-blob");
    addFirmwareProperty(library, "format", node.format);
    addFirmwareProperty(library, "path", node.id);
    addFirmwareProperty(library, "container", component["bom-ref"]);
    return library;
  });
}

function selectParts(report, index) {
  const blocked = new Map();
  for (const node of report.nodes) {
    const rule = blocked.get(node.parent);
    if (rule) {
      blocked.set(node.id, rule);
    }
    if (node.format === "linux-kernel" && !rule) {
      blocked.set(node.id, allowsPartsBelow(node));
    }
  }
  const parts = new Map();
  const holdsParts = new Set();
  for (let at = report.nodes.length - 1; at >= 0; at--) {
    const node = report.nodes[at];
    const rule = blocked.get(node.parent);
    const part =
      rule && !rule(node)
        ? undefined
        : describeFirmwarePart(node, index, holdsParts.has(node.id));
    if (part && !(node.id === "0" && part.kind === "region")) {
      parts.set(node.id, part);
    }
    if (part || holdsParts.has(node.id)) {
      holdsParts.add(node.parent);
    }
  }
  return parts;
}

function addDiagnostics(report, byPath) {
  const counts = new Map();
  let total = 0;
  for (const { node, code, message, count } of report.diagnostics) {
    const component = byPath.get(node);
    const known = (counts.get(component) || 0) + 1;
    counts.set(component, known);
    if (known <= MAX_DIAGNOSTICS_PER_COMPONENT && total < MAX_DIAGNOSTICS) {
      total++;
      addFirmwareDiagnostic(
        component,
        code,
        `${firmwareText(message, 200)}${count > 1 ? ` (${count} times)` : ""}`,
      );
    }
  }
  const omitted = report.diagnostics.length - total;
  if (omitted > 0) {
    addFirmwareDiagnostic(
      byPath.get("0"),
      "diagnostics-omitted",
      `${omitted} more diagnostics are not listed`,
    );
  }
}

/**
 * Name the data that romi knows no format for. It can be encrypted or a format
 * of the vendor, so the image is not complete without it. Every image has some
 * small pieces of this kind, which are left out.
 */
function addUnknownParts(report, image, byPath) {
  const sizes = new Map();
  for (const { id, format, size } of report.nodes) {
    if (format === "unknown" && (id === "0" || size >= MIN_UNKNOWN_SIZE)) {
      const component = byPath.get(id) || image;
      // The loader code around a kernel is a part of that kernel.
      if (firmwarePropertyValue(component, "kind") === "kernel") {
        continue;
      }
      sizes.set(component, [...(sizes.get(component) || []), size]);
    }
  }
  for (const [component, found] of sizes) {
    const bytes = found.reduce((total, size) => total + size, 0);
    addFirmwareDiagnostic(
      component,
      "unknown-format",
      `${found.length === 1 ? "one part" : `${found.length} parts`} of ${bytes} bytes ${found.length === 1 ? "has" : "have"} a format that is not known`,
    );
  }
  if (sizes.size) {
    markFirmwareIncomplete(image);
  }
}

/** What single parts of the image say about the image as a whole. */
function describeImage(image, report, index) {
  const payloads = [];
  for (const node of nodesBelow(
    index,
    "0",
    (below) => !["uefi-volume", "cbfs"].includes(below.format),
    2000,
  )) {
    if (node.format === "fmp-payload") {
      payloads.push(node);
    }
    if (node.format === "openwrt-metadata") {
      const identity = index.identities.get(node.id)?.[0];
      if (identity?.version && !image.version) {
        image.version = firmwareText(identity.version, MAX_NAME_LENGTH);
        image.evidence = {
          identity: [identityEvidence(identity, "version")],
        };
      }
    }
  }
  if (report.nodes[0].format === "uefi-capsule") {
    if (payloads.length === 1) {
      const version = firmwareText(payloads[0].attributes?.firmwareVersion);
      if (version) {
        image.version = version;
      }
      addCapsuleFacts(image, payloads[0]);
    } else if (!payloads.length) {
      addSignature(
        image,
        report.nodes[0].attributes?.signed === true ? [{}] : undefined,
      );
    }
  }
}

/**
 * Create the component of an image from what is known without opening it.
 *
 * @param {{name: string, sha256: string, size?: number, format?: string}} facts
 *   Facts of the file
 * @returns {Object} CycloneDX component of type `firmware`
 */
export function createFirmwareImage({ name, sha256, size, format }) {
  const image = {
    type: "firmware",
    name: firmwareText(name, MAX_NAME_LENGTH) || "firmware",
    "bom-ref": firmwareImageRef(sha256),
    hashes: [{ alg: "SHA-256", content: sha256.toLowerCase() }],
  };
  addFirmwareProperty(image, "kind", "image");
  addFirmwareProperty(image, "format", format || "unknown");
  addFirmwareProperty(image, "size", size);
  return image;
}

/**
 * Map a valid `romi/1` report to components. Components are nested in the ones
 * that contain them, and those that lie directly in the image are returned
 * beside it.
 *
 * @param {Object} report Report that passed `romiReportProblem()`
 * @param {{name?: string}} [options] `name` replaces the name of the image
 * @returns {{image: Object, components: Object[], dependencies: Object[],
 *   byPath: Map<string, Object>}} `byPath` gives the component of each node of
 *   the report, or the nearest one around a node that has none
 */
export function firmwareComponentsFromReport(report, options = {}) {
  const index = indexFirmwareReport(report);
  const root = report.nodes[0];
  const { sha256 } = report.input;
  const image = createFirmwareImage({
    name: options.name || report.input.name,
    sha256,
    size: report.input.size,
    format: root.format,
  });
  addFirmwareProperty(image, "compression", root.compression);
  const components = [];
  const byPath = new Map([["0", image]]);
  const imageOwner = { id: undefined, component: image };
  const owners = new Map();
  const parts = selectParts(report, index);
  let moduleCount = 0;
  for (const node of report.nodes) {
    const owner = owners.get(node.parent) || imageOwner;
    const part = parts.get(node.id);
    if (!part) {
      owners.set(node.id, node.id === "0" ? { ...imageOwner, id: "0" } : owner);
      if (node.id !== "0") {
        byPath.set(node.id, owner.component);
      }
      continue;
    }
    const component = createPart(node, part, owner, sha256, index);
    if (part.kind === "module") {
      moduleCount++;
    }
    if (owner.component === image) {
      components.push(component);
    } else {
      owner.component.components ??= [];
      owner.component.components.push(component);
    }
    const libraries = libraryComponents(node, component, index);
    if (libraries.length) {
      component.components = libraries;
    }
    owners.set(node.id, { id: node.id, component });
    if (node.id !== "0") {
      byPath.set(node.id, component);
    }
  }
  describeImage(image, report, index);
  addFirmwareProperty(image, "moduleCount", moduleCount);
  // romi keeps `complete` for a damaged or unsupported part.
  addFirmwareProperty(
    image,
    "complete",
    report.stats.complete &&
      !report.diagnostics.some(({ category }) =>
        UNREAD_CATEGORIES.has(category),
      ),
  );
  addDiagnostics(report, byPath);
  addUnknownParts(report, image, byPath);
  return { image, components, dependencies: [], byPath };
}
