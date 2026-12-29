// Adds what the SBOMs inside a firmware image say to the components that
// describe the image: CoSWID tags, and CycloneDX and SPDX documents.
//
// A tag that describes a module gives the module its identity, because the
// vendor knows best what it is, and what cdxgen found out itself stays in the
// evidence. Anything else a vendor names, such as a library linked into a
// module, becomes a component inside the one that carried the SBOM.
//
// The model is described in docs/FIRMWARE.md. The contents of an image are
// hostile input: references are made here and never taken from the image, and
// counts and lengths are bounded.

import { claimedText, readCoswidTag } from "./firmwareCoswid.js";
import {
  addFirmwareProperty,
  firmwarePartRef,
  firmwarePropertyValue,
} from "./firmwareModel.js";
import {
  documentClaims,
  readFirmwareSbomDocument,
} from "./firmwareSbomDocuments.js";
import { mergeClaim, nestClaim } from "./firmwareSbomMerge.js";
import {
  createSbomElementBudget,
  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
} from "./sbomDocument.js";

const PE_FORMATS = new Set(["pe", "te"]);
const CBFS_FORMATS = new Set(["cbfs", "cbfs-file"]);
const SBOM_FORMATS = new Set(["coswid", "cyclonedx", "spdx", "uswid-payload"]);
// Copies of one module that a single hash can name.
const MAX_COPIES = 64;

function ancestorsOf(nodes, id) {
  const chain = [];
  const seen = new Set();
  let node = nodes.get(id);
  while (node && !seen.has(node.id)) {
    seen.add(node.id);
    chain.push(node);
    node = nodes.get(node.parent);
  }
  return chain;
}

/**
 * Say which of the places that the Firmware Embedded SBOM specification names
 * held a CoSWID tag. A coreboot file keeps its place in the CBFS when its
 * content is recognised as uSWID, so the parent decides.
 *
 * @param {Object[]} chain The node of the tag and the nodes around it
 * @returns {{source: string, pe: Object|undefined}} The value of
 *   `cdx:firmware:sbomSource`, `coswid` for a tag in none of these places, and
 *   the node of the executable that carried the tag
 */
function tagPlace(chain) {
  const at = chain.findIndex(({ format }) => !SBOM_FORMATS.has(format));
  if (PE_FORMATS.has(chain[at]?.format)) {
    return { source: "coswid-pe", pe: chain[at] };
  }
  const uswid = chain[at]?.format === "uswid";
  const holder = uswid ? chain[at + 1] : chain[at];
  if (CBFS_FORMATS.has(holder?.format)) {
    return { source: "coreboot-cbfs" };
  }
  return { source: uswid ? "uswid" : "coswid" };
}

/** Whether a component stands for a node, and not only for its surroundings. */
function describesNode(component, node) {
  const path = firmwarePropertyValue(component, "path") ?? "0";
  return (
    path === node.id ||
    (PE_FORMATS.has(node.format) &&
      firmwarePropertyValue(component, "kind") === "module")
  );
}

/** The components by the SHA-256 of the parts of the image they stand for. */
function componentsByHash(report, byPath) {
  const index = new Map();
  for (const node of report.nodes ?? []) {
    const component = byPath.get(node.id);
    if (node.id === "0" || !component || !describesNode(component, node)) {
      continue;
    }
    for (const sha256 of [node.sha256, node.decodedSha256]) {
      if (sha256) {
        const found = index.get(sha256) ?? new Map();
        if (found.size < MAX_COPIES) {
          found.set(component, node.id);
        }
        index.set(sha256, found);
      }
    }
  }
  return index;
}

/**
 * The tag that describes the executable whose `.sbom` section holds a group of
 * tags. The others describe its compiler and libraries, to which it links.
 *
 * @param {Object[]} claims The tags of one executable
 * @returns {Object|undefined} undefined when it cannot be told
 */
function ownTag(claims) {
  const linked = new Set(
    claims.flatMap((claim) =>
      claim.links
        .map(({ tagId }) => tagId)
        .filter((tagId) => tagId !== claim.tagId.toLowerCase()),
    ),
  );
  const roots = claims.filter(({ tagId }) => !linked.has(tagId.toLowerCase()));
  if (roots.length === 1) {
    return roots[0];
  }
  const name = claims[0].carrier.name?.toLowerCase();
  const named = (roots.length ? roots : claims).filter(
    ({ fields }) => fields.name.toLowerCase() === name,
  );
  return named.length === 1 ? named[0] : undefined;
}

/** The state of one import. */
class SbomImport {
  constructor(report, { imageSha256, byPath, extractedDir }) {
    this.report = report;
    this.imageSha256 = imageSha256;
    this.byPath = byPath;
    this.extractedDir = extractedDir;
    this.nodes = new Map((report.nodes ?? []).map((node) => [node.id, node]));
    this.byHash = componentsByHash(report, byPath);
    this.refs = new Set(
      [...byPath.values()].map((component) => component["bom-ref"]),
    );
    this.named = new Set();
    this.edges = new Map();
    this.budget = createSbomElementBudget(
      MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
      "in one firmware image",
    );
  }

  /** The component around a node, which can be that of the node itself. */
  carrierOf(chain) {
    for (const node of chain) {
      const component = this.byPath.get(node.id);
      if (component) {
        return component;
      }
    }
    return this.byPath.get("0");
  }

  unread(component, message) {
    addFirmwareProperty(component, "diagnostic", `sbom-not-read: ${message}`);
    const image = this.byPath.get("0");
    if (image) {
      image.properties = (image.properties ?? []).filter(
        ({ name }) => name !== "cdx:firmware:complete",
      );
      addFirmwareProperty(image, "complete", "false");
    }
  }

  newRef(path) {
    const base = firmwarePartRef(this.imageSha256, path);
    let ref = base;
    for (let index = 1; this.refs.has(ref); index++) {
      ref = `${base}/${index}`;
    }
    this.refs.add(ref);
    return ref;
  }

  depend(ref, dependsOn) {
    if (ref !== dependsOn) {
      const targets = this.edges.get(ref) ?? new Set();
      this.edges.set(ref, targets.add(dependsOn));
    }
  }

  merge(component, claim) {
    mergeClaim(component, claim, !this.named.has(component));
    this.named.add(component);
    return component;
  }

  /** The components whose content a claim names by its hash. */
  matches(hashes) {
    const known = [...new Set(hashes)].filter((sha256) =>
      this.byHash.has(sha256),
    );
    // Several known files make a package of modules, not one of them.
    return known.length === 1 ? [...this.byHash.get(known[0]).keys()] : [];
  }

  readTags() {
    const claims = [];
    for (const entry of this.report.sboms ?? []) {
      const chain = ancestorsOf(this.nodes, entry.node);
      const carrier = this.carrierOf(chain);
      if (entry.format !== "coswid" || !carrier || !chain.length) {
        continue;
      }
      if (this.budget.used >= this.budget.max) {
        this.unread(carrier, "the image holds too many tags");
        break;
      }
      this.budget.used += 1;
      const tag = readCoswidTag(entry.document);
      if (!tag) {
        this.unread(carrier, `the tag at ${entry.node} has no id or no name`);
        continue;
      }
      const claim = {
        ...tag,
        ...tagPlace(chain),
        format: "coswid",
        nodeId: entry.node,
        carrier,
      };
      claim.occurrences = this.tagOccurrences(claim);
      claims.push(claim);
    }
    return claims;
  }

  /** Where the tag is, and the files it describes. */
  tagOccurrences({ nodeId, tagId, files }) {
    return [
      { location: nodeId, additionalContext: `CoSWID tag ${tagId}` },
      ...files.flatMap(({ name, sha256 }) => {
        const label = `payload file ${name || "without a name"}`;
        const found = [...(this.byHash.get(sha256)?.values() ?? [])];
        if (found.length) {
          return found.map((location) => ({
            location,
            additionalContext: `${label}, matched by SHA-256`,
          }));
        }
        return name || sha256
          ? [
              {
                location: name || nodeId,
                additionalContext: `${label}, not found in the image${sha256 ? `, SHA-256 ${sha256}` : ""}`,
              },
            ]
          : [];
      }),
    ];
  }

  importTags() {
    const claims = this.readTags();
    const byExecutable = new Map();
    for (const claim of claims) {
      const { pe, carrier } = claim;
      claim.targets = this.matches(
        claim.files.map(({ sha256 }) => sha256).filter(Boolean),
      );
      if (pe && !claim.targets.length && describesNode(carrier, pe)) {
        const group = byExecutable.get(pe) ?? [];
        group.push(claim);
        byExecutable.set(pe, group);
      }
    }
    for (const group of byExecutable.values()) {
      const own = ownTag(group);
      if (own) {
        own.targets = [own.carrier];
      }
    }
    // What a module says about itself goes before what another part says.
    claims.sort((a, b) => (a.pe ? 0 : 1) - (b.pe ? 0 : 1));
    const byTag = new Map();
    for (const claim of claims) {
      claim.components = claim.targets.length
        ? claim.targets.map((component) => this.merge(component, claim))
        : [this.nestTag(claim)];
      const [described] = claim.components;
      const id = claim.tagId.toLowerCase();
      const known = byTag.get(id) ?? { first: described, near: new Map() };
      if (!known.near.has(claim.carrier)) {
        known.near.set(claim.carrier, described);
      }
      byTag.set(id, known);
    }
    for (const claim of claims) {
      this.linkTag(claim, byTag);
    }
  }

  nestTag(claim) {
    const { files } = claim;
    const [file] = files;
    const fields = {
      type: "library",
      ...claim.fields,
      // One file is the software itself. Several have no hash in common.
      ...(files.length === 1 &&
        file.sha256 && {
          hashes: [{ alg: "SHA-256", content: file.sha256 }],
        }),
    };
    return nestClaim(
      claim.carrier,
      { ...claim, fields },
      this.newRef(claim.nodeId),
    );
  }

  /** Turn the links between tags into dependencies or references. */
  linkTag(claim, byTag) {
    for (const component of claim.components) {
      const references = component.externalReferences ?? [];
      const seen = new Set(
        references.map(({ url, comment }) => `${url} ${comment}`),
      );
      for (const { relation, tagId, href } of claim.links) {
        const known = byTag.get(tagId);
        // The same tag can be in many modules. The nearest one is meant.
        const target = known?.near.get(claim.carrier) ?? known?.first;
        if (relation === "requires" && target) {
          this.depend(component["bom-ref"], target["bom-ref"]);
        } else if (!seen.has(`${href} ${relation}`)) {
          seen.add(`${href} ${relation}`);
          references.push({ type: "other", url: href, comment: relation });
        }
      }
      if (references.length) {
        component.externalReferences = references;
      }
    }
  }

  importDocuments() {
    for (const entry of this.report.sboms ?? []) {
      const chain = ancestorsOf(this.nodes, entry.node);
      const carrier = this.carrierOf(chain);
      if (!["cyclonedx", "spdx"].includes(entry.format) || !carrier) {
        continue;
      }
      const label = `the ${entry.format} document at ${entry.node}`;
      const parsed = readFirmwareSbomDocument(entry, chain[0], {
        extractedDir: this.extractedDir,
        source: `${claimedText(this.report.input?.name)}#${entry.node}`,
        budget: this.budget,
      });
      if (parsed.failure) {
        this.unread(carrier, `${label}: ${parsed.failure}`);
        continue;
      }
      this.importDocument(entry, carrier, parsed, label);
    }
  }

  importDocument(entry, carrier, { components, dependencies }, label) {
    const { claims, skipped } = documentClaims(components);
    if (skipped) {
      this.unread(carrier, `${label}: ${skipped} components were left out`);
    }
    const placed = [];
    const refsOf = new Map();
    for (const { fields, ref, parent } of claims) {
      const claim = {
        fields,
        format: entry.format,
        source: entry.format,
        nodeId: entry.node,
        occurrences: [{ location: entry.node }],
      };
      const targets = this.matches(
        (fields.hashes ?? [])
          .filter(({ alg }) => alg === "SHA-256")
          .map(({ content }) => content.toLowerCase()),
      );
      const found = targets.length
        ? targets.map((component) => this.merge(component, claim))
        : [
            nestClaim(
              parent === undefined ? carrier : placed[parent],
              claim,
              this.newRef(`${entry.node}/${placed.length}`),
            ),
          ];
      placed.push(found[0]);
      if (ref && !refsOf.has(ref)) {
        refsOf.set(
          ref,
          found.map((component) => component["bom-ref"]),
        );
      }
    }
    for (const { ref, dependsOn } of dependencies) {
      for (const from of refsOf.get(ref) ?? []) {
        for (const target of dependsOn ?? []) {
          if (refsOf.has(target)) {
            this.depend(from, refsOf.get(target)[0]);
          }
        }
      }
    }
  }

  dependencies() {
    return [...this.edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    }));
  }
}

/**
 * Import the SBOMs that a vendor put in a firmware image.
 *
 * The report does not repeat CycloneDX and SPDX documents, so they are only
 * imported when the image was extracted. A document that cannot be read is
 * named by a `cdx:firmware:diagnostic` on the component that carried it.
 *
 * @param {Object} report romi/1 report
 * @param {Object} options Options
 * @param {string} options.imageSha256 SHA-256 of the image in hexadecimal
 * @param {Map<string, Object>} options.byPath Component of each node of the
 *   report; the components are changed in place
 * @param {string} [options.extractedDir] Directory that `romi extract` wrote
 * @returns {{sbomCount: number, dependencies: {ref: string, dependsOn: string[]}[]}}
 *   Number of documents and tags in the image, and the dependencies they state
 */
export function importFirmwareSboms(report, options) {
  const sbomCount = report?.sboms?.length ?? 0;
  if (!sbomCount || !options.byPath?.size) {
    return { sbomCount, dependencies: [] };
  }
  const run = new SbomImport(report, options);
  run.importTags();
  run.importDocuments();
  return { sbomCount, dependencies: run.dependencies() };
}
