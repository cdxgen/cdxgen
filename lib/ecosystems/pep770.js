// PEP 770 — "Improving measurability of Python packages with Software Bill of
// Materials" (Seth Larson; Final, 11-Apr-2025). The canonical, up-to-date spec
// is the PyPA `.dist-info/sboms/` directory specification:
// https://packaging.python.org/en/latest/specifications/binary-distribution-format/#the-dist-info-sboms-directory
//
// Key points the PEP is explicit about, and which this implementation follows:
//   - SBOMs live in a *directory*: `<dist>.dist-info/sboms/`. There is no fixed
//     filename and NO metadata field — the PEP explicitly rejected an
//     `Sbom-File` metadata field; presence in the directory is the sole signal.
//   - Zero-or-more opaque documents; both CycloneDX and SPDX are permitted.
//   - Applies to wheels and installed distributions (installers MUST copy
//     `sboms/` from the wheel).
//   - The embedded data is untrusted third-party input: bound its size, do not
//     follow references out of it, validate before merging, and skip an invalid
//     one with a warning rather than failing the run. `parseSbomDocument` owns
//     that handling, shared with the TEA client.

import "../core/directoryOrder.js";

import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";

import { realPathWithin } from "../core/boundedFile.js";
import {
  followsExternalSymlinks,
  isScanFile,
  readScanFile,
  safeExistsSync,
} from "../core/fs.js";
import { createCitation } from "../inventory/citations.js";
import { readZipEntriesMatching } from "../inventory/deps.js";
import { fallbackBomRef, pypiBomRef } from "../inventory/purl.js";
import {
  chargeSbomElementBudgets,
  createSbomElementBudget,
  MAX_EMBEDDED_ELEMENTS,
  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
  MAX_SBOM_DOCUMENT_BYTES,
  markSbomDocumentComponents,
  parseSbomDocument,
  tagSbomComponents,
} from "../inventory/sbomDocument.js";

const SBOMS_DIR_SEGMENT = ".dist-info/sboms/";
const METADATA_SEGMENT = ".dist-info/METADATA";

// Text of embedded documents parsed in one scan. The element budgets count what
// a document yields only after it was parsed, and a tree can hold many copies
// of one document, so the text itself is bounded too. A real scan reads a few
// small documents.
const MAX_EMBEDDED_DOCUMENT_BYTES = 64 * 1024 * 1024;

/**
 * Record the file a path leads to and report whether an earlier path led to the
 * same one. A file is known by its device and inode, which symbolic and hard
 * links to it share, or by its real path where the platform reports no inode.
 *
 * @param {string} path Path of a document or wheel
 * @param {Set<string>} seenFiles Identities of the files recorded so far
 * @returns {boolean} True when the file was already recorded
 */
function alreadyRead(path, seenFiles) {
  let identity = path;
  try {
    const stats = statSync(path, { bigint: true });
    identity = stats.ino ? `${stats.dev}:${stats.ino}` : realpathSync(path);
  } catch (_err) {
    // A file that cannot be examined is known by the path it was given.
  }
  if (seenFiles.has(identity)) {
    return true;
  }
  seenFiles.add(identity);
  return false;
}

/**
 * The `<name>-<version>` stem of the `.dist-info` directory a path belongs to.
 * It labels the provenance of the components; the authoritative name and
 * version for the purl come from the METADATA headers, not from this stem.
 *
 * The stem is published in the BOM, so callers pass a directory name or a path
 * within an archive, never a path on the scanning host.
 *
 * @param {string} dirOrFile Name of a `.dist-info` directory, or an archive
 *   entry inside one
 * @returns {string|undefined} The stem, or undefined when there is none
 */
function distInfoStem(dirOrFile) {
  // The segment is anchored at a path separator so that it is tried once from
  // its first character. An unanchored `[^/\\]+` is retried from every
  // character of a segment, which is quadratic in the length of a zip member
  // name.
  const match = /(?:^|[/\\])([^/\\]+)\.dist-info/.exec(String(dirOrFile));
  return match ? match[1] : undefined;
}

/**
 * Extract the canonical `Name` and `Version` headers from a distribution
 * METADATA file (RFC 822-style headers, as defined by the PyPA metadata
 * specification). This is the name cdxgen uses when it builds the distribution
 * component's purl, so it is the right basis for rebasing an embedded graph.
 *
 * @param {string} text Raw METADATA content
 * @returns {{name: string, version: string}|null} Headers, or null when missing
 */
function distNameVersionFromMetadata(text) {
  const lines = String(text || "")
    .replace(/\r\n/g, "\n")
    .split("\n");
  let name;
  let version;
  for (const line of lines) {
    if (line.trim() === "") {
      break;
    }
    const firstColon = line.indexOf(":");
    if (firstColon === -1) {
      continue;
    }
    const key = line.substring(0, firstColon).trim().toLowerCase();
    const value = line.substring(firstColon + 1).trim();
    if (key === "name" && name === undefined) {
      name = value;
    } else if (key === "version" && version === undefined) {
      version = value;
    }
    if (name !== undefined && version !== undefined) {
      break;
    }
  }
  if (!name) {
    return null;
  }
  return { name, version };
}

/**
 * Rewrite the root reference of an embedded dependency graph so the bundled
 * components become dependencies *of* the distribution component cdxgen already
 * emits, rather than top-level siblings. The embedded SBOM's own root ref is
 * normalised to the `pkg:pypi/<name>@<version>` ref cdxgen assigns.
 *
 * @param {Object[]} dependencies Dependency entries from the embedded document
 * @param {string} distributionRef bom-ref of the distribution component
 * @param {string} [embeddedRootRef] bom-ref the embedded document uses for itself
 * @returns {Object[]} Rebased dependency entries
 */
function rebaseDependencies(dependencies, distributionRef, embeddedRootRef) {
  if (!distributionRef || !Array.isArray(dependencies)) {
    return dependencies;
  }
  const rebased = [];
  for (const dep of dependencies) {
    if (!dep || typeof dep !== "object") {
      continue;
    }
    const ref =
      embeddedRootRef && dep.ref === embeddedRootRef
        ? distributionRef
        : dep.ref;
    rebased.push({ ...dep, ref });
  }
  return rebased;
}

/**
 * Give a bom-ref to every component the document left without one.
 *
 * The components are nested under their distribution as they are, without
 * passing through the step that assigns refs to the scan's own components, and
 * a component nothing can refer to is out of reach of the dependency graph, a
 * citation or a VEX statement. A stated purl becomes the ref; otherwise the
 * ref is built from the type, group, name and version, never a purl, since
 * the document stated none.
 *
 * @param {Object[]} components Components of one document, changed in place
 */
function assignMissingBomRefs(components) {
  const pending = Array.isArray(components) ? [...components] : [];
  while (pending.length) {
    const component = pending.pop();
    if (!component || typeof component !== "object") {
      continue;
    }
    if (!component["bom-ref"]) {
      let ref;
      if (typeof component.purl === "string" && component.purl) {
        try {
          ref = decodeURIComponent(component.purl);
        } catch {
          ref = component.purl;
        }
      }
      component["bom-ref"] = ref || fallbackBomRef(component);
    }
    if (Array.isArray(component.components)) {
      for (const subComponent of component.components) {
        pending.push(subComponent);
      }
    }
  }
}

/**
 * Parse one embedded document and tag its components with the distribution
 * that carried them.
 *
 * @param {string} text Raw document text
 * @param {string} source Provenance label (path or zip entry name)
 * @param {string} distribution `<name>-<version>` stem of the carrying distribution
 * @param {Object[]} [budgets] Element budgets the document is charged to
 * @returns {Object|null} Parsed and tagged document, or null when unusable
 */
function parseEmbeddedSbom(text, source, distribution, budgets = []) {
  const parsed = parseSbomDocument(text, { source });
  if (!parsed || !chargeSbomElementBudgets(parsed, budgets, source)) {
    return null;
  }
  markSbomDocumentComponents(parsed.components);
  assignMissingBomRefs(parsed.components);
  tagSbomComponents(parsed.components, [
    { name: "cdx:embeddedSbom:source", value: distribution },
    { name: "cdx:embeddedSbom:format", value: parsed.format },
  ]);
  return parsed;
}

/**
 * Build a citation attributing the embedded components to the distribution that
 * supplied them. Attribution requires the distribution's real bom-ref: with no
 * ref there is no object in the BOM to point at, and inventing one would make
 * the citation dangle, so the citation is dropped instead.
 *
 * @param {string} distribution `<name>-<version>` stem used to tag the components
 * @param {string} location Location of the document within the distribution.
 *   It is published in the note, so it is never a path on the scanning host.
 * @param {string} [distributionRef] bom-ref of the distribution component
 * @returns {Object|null} A citation, or null when the distribution has no ref
 */
function buildEmbeddedCitation(distribution, location, distributionRef) {
  if (!distributionRef) {
    return null;
  }
  return createCitation({
    // The descendant search reaches the components whether they were emitted
    // at the top level or nested under the distribution that carried them.
    expressions: [
      `$..components[?(@.properties[?(@.name == 'cdx:embeddedSbom:source' && @.value == '${distribution}')])]`,
    ],
    attributedTo: distributionRef,
    note: `Components declared by ${distribution} in its PEP 770 .dist-info/sboms/ directory (${location}).`,
  });
}

/**
 * List the readable documents in an installed distribution's `sboms/`
 * directory, skipping dot files, anything already over the size bound, and a
 * document that was already listed under another name (a link to it). A
 * directory or a document that links out of the scan is skipped as well, since
 * its components would be copied into the BOM.
 *
 * @param {string} sbomsDir Absolute path of the `sboms/` directory
 * @param {string} scanRoot Directory the documents must resolve inside
 * @returns {string[]} Absolute paths of candidate documents
 */
function embeddedSbomFiles(sbomsDir, scanRoot) {
  if (!followsExternalSymlinks() && !realPathWithin(sbomsDir, scanRoot)) {
    return [];
  }
  let entries;
  try {
    entries = readdirSync(sbomsDir);
  } catch (_err) {
    return [];
  }
  const files = [];
  const seenFiles = new Set();
  for (const entry of entries) {
    if (entry.startsWith(".")) {
      continue;
    }
    const path = join(sbomsDir, entry);
    try {
      if (!isScanFile(path, scanRoot) || alreadyRead(path, seenFiles)) {
        continue;
      }
      const stats = statSync(path);
      // Checked before the read so an oversized document is never loaded.
      if (stats.size > MAX_SBOM_DOCUMENT_BYTES) {
        console.warn(
          `cdxgen: skipping embedded SBOM at ${path} (exceeds ${MAX_SBOM_DOCUMENT_BYTES} bytes).`,
        );
        continue;
      }
    } catch (_err) {
      continue;
    }
    files.push(path);
  }
  return files;
}

/**
 * Discover and parse embedded SBOMs from installed distribution metadata
 * directories and wheel files, per PEP 770. Returns merged components,
 * dependencies, and citations ready for post-processing.
 *
 * Embedded components are returned as dependencies *of* the distribution that
 * supplied them, never as orphan top-level siblings. An embedded SBOM is
 * stronger than cdxgen's inference; the upstream component wins on conflict,
 * which the merge (trimComponents) records by unioning rather than discarding.
 *
 * `components` is the flat list of every embedded component. `groups` pairs
 * each of them with the distribution that carried it, so a caller can attach
 * them to that distribution as nested components instead of emitting them at
 * the top level.
 *
 * @param {Object} input Discovery inputs
 * @param {string[]} [input.metadataFiles] Installed `*.dist-info/METADATA` paths
 * @param {string[]} [input.whlFiles] Wheel file paths
 * @param {string} [input.scanRoot] Directory the documents must resolve inside.
 *   Defaults to the `*.dist-info` directory of each distribution
 * @param {number} [input.maxDocumentBytes] Total text of embedded documents to
 *   parse, however many distributions carry them
 * @returns {Promise<{components: Object[], groups: {distribution: string, distributionRef: (string|undefined), components: Object[]}[], dependencies: Object[], citations: Object[]}>}
 */
export async function collectEmbeddedSboms({
  metadataFiles = [],
  whlFiles = [],
  scanRoot = undefined,
  maxDocumentBytes = MAX_EMBEDDED_DOCUMENT_BYTES,
} = {}) {
  const components = [];
  const groups = new Map();
  const dependencies = [];
  const citations = [];
  const scanBudget = createSbomElementBudget(
    MAX_EMBEDDED_ELEMENTS,
    "from embedded SBOMs in this scan",
  );
  const distributionBudgets = () => [
    scanBudget,
    createSbomElementBudget(
      MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
      "from the embedded SBOMs of one distribution",
    ),
  ];

  let documentBytes = 0;
  let documentBytesWarned = false;
  const budgetSpent = () => documentBytes > maxDocumentBytes;
  const withinDocumentBudget = (text, source) => {
    documentBytes += text.length;
    if (documentBytes <= maxDocumentBytes) {
      return true;
    }
    if (!documentBytesWarned) {
      documentBytesWarned = true;
      console.warn(
        `cdxgen: skipping the embedded SBOM at ${source} and those after it (the documents of this scan exceed ${maxDocumentBytes} bytes).`,
      );
    }
    return false;
  };
  // Several METADATA spellings (METADATA is matched without regard to case)
  // and links lead to one `sboms/` directory, which is read once.
  const seenSbomsDirs = new Set();
  const seenWheels = new Set();

  const collect = (parsed, distribution, location, distributionRef) => {
    // Appended one by one: spreading a long list into push() overflows the
    // call stack.
    let group;
    for (const component of parsed.components) {
      components.push(component);
      // One group per distribution keeps every caller that nests them from
      // walking the flat list again. The ref the distribution's own METADATA
      // names is the match key; the stem alone would also match a
      // same-named, differently versioned distribution.
      group ??= { distribution, distributionRef, components: [] };
      group.components.push(component);
    }
    if (group) {
      const existing = groups.get(group.distributionRef || distribution);
      if (existing) {
        for (const component of group.components) {
          existing.components.push(component);
        }
      } else {
        groups.set(group.distributionRef || distribution, group);
      }
    }
    for (const dependency of rebaseDependencies(
      parsed.dependencies,
      distributionRef,
      parsed.rootRef,
    )) {
      dependencies.push(dependency);
    }
    const citation = buildEmbeddedCitation(
      distribution,
      location,
      distributionRef,
    );
    if (citation) {
      citations.push(citation);
    }
  };

  // Installed distributions: `<dist>.dist-info/sboms/*` lives on disk next to
  // the METADATA file that cdxgen already locates.
  for (const metadataFile of metadataFiles || []) {
    if (budgetSpent()) {
      break;
    }
    // Only the name of the directory that holds METADATA identifies the
    // distribution. The stem and the location below are published in the BOM,
    // so neither is derived from the path on the scanning host.
    const distInfoName = basename(dirname(metadataFile));
    const distribution = distInfoStem(distInfoName);
    if (!distribution) {
      continue;
    }
    const sbomsDir = join(metadataFile, "..", "sboms");
    if (!safeExistsSync(sbomsDir) || alreadyRead(sbomsDir, seenSbomsDirs)) {
      continue;
    }
    const documentRoot = scanRoot || dirname(metadataFile);
    const sbomFiles = embeddedSbomFiles(sbomsDir, documentRoot);
    if (!sbomFiles.length) {
      continue;
    }
    const budgets = distributionBudgets();
    // The METADATA sibling carries the canonical name cdxgen uses for the
    // distribution component's bom-ref; the embedded graph is rebased onto it
    // so bundled components become dependencies *of* the distribution.
    let distributionRef;
    try {
      const headers = distNameVersionFromMetadata(
        readFileSync(metadataFile, "utf-8"),
      );
      distributionRef = headers
        ? pypiBomRef(headers.name, headers.version)
        : undefined;
    } catch (_err) {
      distributionRef = undefined;
    }
    for (const sbomFile of sbomFiles) {
      const text = readScanFile(
        sbomFile,
        MAX_SBOM_DOCUMENT_BYTES,
        documentRoot,
      )?.toString("utf8");
      if (text === undefined) {
        continue;
      }
      if (!withinDocumentBudget(text, sbomFile)) {
        break;
      }
      const parsed = parseEmbeddedSbom(text, sbomFile, distribution, budgets);
      if (parsed) {
        collect(
          parsed,
          distribution,
          `${distInfoName}/sboms/${basename(sbomFile)}`,
          distributionRef,
        );
      }
    }
  }

  // Wheels: enumerate `<dist>.dist-info/sboms/` entries inside the archive.
  for (const whlFile of whlFiles || []) {
    if (budgetSpent()) {
      break;
    }
    if (alreadyRead(whlFile, seenWheels)) {
      continue;
    }
    const metadataEntries = await readZipEntriesMatching(
      whlFile,
      METADATA_SEGMENT,
    );
    const distributionRefByStem = new Map();
    for (const entry of metadataEntries) {
      const stem = distInfoStem(entry.name);
      const headers = distNameVersionFromMetadata(entry.data);
      if (stem && headers) {
        distributionRefByStem.set(
          stem,
          pypiBomRef(headers.name, headers.version),
        );
      }
    }
    const entries = await readZipEntriesMatching(whlFile, SBOMS_DIR_SEGMENT);
    const budgets = distributionBudgets();
    for (const entry of entries) {
      const stem = distInfoStem(entry.name);
      const distribution = stem || distInfoStem(basename(whlFile));
      if (!withinDocumentBudget(entry.data ?? "", whlFile)) {
        break;
      }
      const parsed = parseEmbeddedSbom(
        entry.data,
        entry.name,
        distribution,
        budgets,
      );
      if (parsed) {
        collect(
          parsed,
          distribution,
          entry.name,
          stem ? distributionRefByStem.get(stem) : undefined,
        );
      }
    }
  }

  return {
    components,
    groups: Array.from(groups.values()),
    dependencies,
    citations,
  };
}

/**
 * Give embedded components the bom-refs under which the scan of the image
 * around the distributions listed the same packages already. A document can
 * use any text as a bom-ref, such as the package ids of Cargo, so the packages
 * are matched by their purls.
 *
 * @param {{groups: Object[], dependencies: Object[]}} embedded Result of
 *   collectEmbeddedSboms, changed in place
 * @param {Map<string, string>} [imageRefs] bom-refs of the image by purl
 * @returns {void}
 */
export function adoptImageRefs(embedded, imageRefs) {
  if (!imageRefs?.size) {
    return;
  }
  const renamed = new Map();
  for (const component of embedded.groups.flatMap(
    (group) => group.components,
  )) {
    const ref = imageRefs.get(component.purl);
    if (ref && component["bom-ref"] !== ref) {
      renamed.set(component["bom-ref"], ref);
      component["bom-ref"] = ref;
    }
  }
  if (!renamed.size) {
    return;
  }
  for (const dependency of embedded.dependencies) {
    dependency.ref = renamed.get(dependency.ref) ?? dependency.ref;
    for (const field of ["dependsOn", "provides"]) {
      if (Array.isArray(dependency[field])) {
        dependency[field] = [
          ...new Set(dependency[field].map((ref) => renamed.get(ref) ?? ref)),
        ];
      }
    }
  }
}

/**
 * Attach the components an embedded SBOM declared to the distribution that
 * carried them, as nested components of it.
 *
 * An auditwheel SBOM grafts the system libraries of the build platform into a
 * manylinux wheel. Emitted flat, its rpm purls present themselves as OS
 * packages of the image, and a consumer that checks the OS consistency of a
 * BOM refuses the mix of a Debian and an AlmaLinux package. Nested under the
 * wheel, the wheel stays the only top-level component and the grafted
 * libraries travel with it.
 *
 * A group whose distribution the list does not hold has nowhere to go, and its
 * components are handed back to be emitted at the top level as before.
 *
 * A bom-ref must be unique across the whole document, nested components
 * included. An embedded component is therefore nested once, under the first
 * occurrence of the first distribution that declared it; when two wheels
 * bundle the same library, the later copy is dropped and the dependency
 * entries of both embedded documents point at the one that stays. A
 * component the scan also found on its own, recognised by a bom-ref or purl
 * equal to the one the scan gave it, is handed back with the orphans, so the
 * dedupe of the whole list unions it with the inferred copy. One the document
 * names only by name and version is not matched: the scan's copy is a PyPI
 * package, and a name says nothing about which ecosystem the document meant.
 *
 * @param {{distributionRef: (string|undefined), components: Object[]}[]} groups Groups from collectEmbeddedSboms
 * @param {Object[]} pkgList Components collected for the scan, searched for the distributions
 * @param {Map<string, string>} [imageRefs] bom-refs by purl that the scan of the image around the distributions listed already
 * @returns {{pkgList: Object[], nestedCount: number, orphans: Object[]}} The components to emit at the top level (the list with the nested ones held back), how many were nested, and the components that found no distribution
 */
export function nestEmbeddedComponents(groups, pkgList, imageRefs = new Set()) {
  const heldBack = new Set();
  for (const group of groups || []) {
    for (const component of group?.components || []) {
      heldBack.add(component);
    }
  }
  const refKey = (component) => component?.["bom-ref"] || component?.purl;
  // The refs the scan emits at the top level, and those nested so far.
  const topLevelRefs = new Set(imageRefs.values());
  const nestedRefs = new Set();
  // The collector keys a group by the bare `pkg:pypi/<name>@<version>` ref
  // the distribution's own METADATA names. A component cdxgen emitted for the
  // same distribution may carry qualifiers, such as the wheel's file_name, so
  // everything after the `?` is ignored here.
  const byDistributionRef = new Map();
  for (const component of pkgList) {
    if (heldBack.has(component)) {
      continue;
    }
    const key = refKey(component);
    if (key) {
      topLevelRefs.add(key);
    }
    for (const child of component?.components || []) {
      const childKey = refKey(child);
      if (childKey) {
        nestedRefs.add(childKey);
      }
    }
    const purl = component?.purl;
    if (
      typeof purl === "string" &&
      purl.startsWith("pkg:pypi/") &&
      !byDistributionRef.has(purl.split("?")[0])
    ) {
      byDistributionRef.set(purl.split("?")[0], component);
    }
  }
  const orphans = [];
  let nestedCount = 0;
  for (const group of groups || []) {
    if (!group?.components?.length) {
      continue;
    }
    const target = group.distributionRef
      ? byDistributionRef.get(group.distributionRef)
      : undefined;
    for (const component of group.components) {
      const childKey = refKey(component);
      if (childKey && nestedRefs.has(childKey)) {
        continue;
      }
      // A component the scan also found on its own stays at the top level,
      // where the dedupe of the whole list unions the two copies.
      if (!target || (childKey && topLevelRefs.has(childKey))) {
        if (childKey) {
          topLevelRefs.add(childKey);
        }
        orphans.push(component);
        continue;
      }
      if (childKey) {
        nestedRefs.add(childKey);
      }
      target.components = Array.isArray(target.components)
        ? target.components
        : [];
      target.components.push(component);
      nestedCount += 1;
    }
  }
  return {
    pkgList: pkgList.filter((component) => !heldBack.has(component)),
    nestedCount,
    orphans,
  };
}

/**
 * Test-only export exposing internal helpers and constants for unit testing.
 *
 * Underscore-prefixed to signal that it is not part of the public API.
 *
 * @type {{ MAX_EMBEDDED_SBOM_BYTES: number, MAX_EMBEDDED_ELEMENTS: number, MAX_EMBEDDED_ELEMENTS_PER_DISTRIBUTION: number, buildEmbeddedCitation: Function, distInfoStem: Function, parseEmbeddedSbom: Function, rebaseDependencies: Function, pypiBomRef: Function, distNameVersionFromMetadata: Function }}
 */
export const _internals = {
  MAX_EMBEDDED_SBOM_BYTES: MAX_SBOM_DOCUMENT_BYTES,
  MAX_EMBEDDED_ELEMENTS,
  MAX_EMBEDDED_ELEMENTS_PER_DISTRIBUTION: MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
  buildEmbeddedCitation,
  distInfoStem,
  parseEmbeddedSbom,
  rebaseDependencies,
  pypiBomRef,
  distNameVersionFromMetadata,
};
