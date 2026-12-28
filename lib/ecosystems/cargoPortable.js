// Reader of the native runtime SBOMs cargo-portable writes beside a binary.
//
// `cargo portable build --sbom` records which startup objects and runtime
// libraries (musl, libunwind, compiler-rt, generated glibc stubs) the linker put
// into a Linux executable or shared library, as `<artifact>.cdx.json` in the
// target directory. No Cargo file states them. The report lists no crates, so it
// adds to what Cargo.lock says and replaces nothing.
//
// The report is a file of the scanned tree and is treated as untrusted: it is
// bounded, cleaned like any third-party SBOM, and used only when the digest it
// states is the digest of the artifact beside it. Stripping or packing the
// binary after the build changes that digest. The check ties a report to a
// binary; it does not prove who wrote the report.

import { createHash } from "node:crypto";
import { basename, isAbsolute, relative, sep, win32 } from "node:path";

import { hashRegularFile, readScanFileText } from "../core/boundedFile.js";
import { getAllFiles } from "../core/fs.js";
import { flattenComponents } from "../inventory/componentTree.js";
import {
  chargeSbomElementBudgets,
  createSbomElementBudget,
  MAX_EMBEDDED_ELEMENTS,
  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
  MAX_SBOM_DOCUMENT_BYTES,
  markSbomDocumentComponents,
  parseSbomDocument,
} from "../inventory/sbomDocument.js";

const SIDECAR_SUFFIX = ".cdx.json";
const MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024;
const PROPERTY_PREFIX = "cargo-portable:";
const LINKED_COVERAGE = "linked-runtime-sections";
// Facts about the build copied from the report onto the artifact.
const ARTIFACT_PROPERTIES = new Set([
  "generator",
  "glibc_floor",
  "rust_release",
  "target_spec",
]);
const SIMPLE_VALUE = /^[A-Za-z0-9._+-]{1,128}$/;

function isAnyAbsolute(value) {
  return isAbsolute(value) || win32.isAbsolute(value);
}

/**
 * Compare the checksum that ends a report with the report itself. It covers the
 * compact document without the checksum property.
 *
 * @param {Object} doc Parsed report
 * @returns {boolean} False when the report was edited or states no checksum
 */
function hasValidChecksum(doc) {
  const properties = doc.metadata.properties;
  const recorded = properties.at(-1);
  if (recorded?.name !== `${PROPERTY_PREFIX}report_sha256`) {
    return false;
  }
  const unsigned = {
    ...doc,
    metadata: { ...doc.metadata, properties: properties.slice(0, -1) },
  };
  return (
    createHash("sha256").update(JSON.stringify(unsigned)).digest("hex") ===
    recorded.value
  );
}

/**
 * Parse a file as a cargo-portable report on what an artifact links.
 *
 * @param {string} text Contents of the file
 * @returns {Object|undefined} The document, or undefined for any other file
 */
function parseLinkedRuntimeReport(text) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    return undefined;
  }
  const properties = doc?.metadata?.properties;
  if (
    doc?.bomFormat !== "CycloneDX" ||
    !Array.isArray(properties) ||
    !properties.some(
      (property) =>
        property?.name === `${PROPERTY_PREFIX}coverage` &&
        property.value === LINKED_COVERAGE,
    )
  ) {
    return undefined;
  }
  return doc;
}

function artifactProperties(doc, format, sidecarName) {
  const properties = [
    { name: "cdx:embeddedSbom:source", value: sidecarName },
    { name: "cdx:embeddedSbom:format", value: format },
  ];
  let gaps = 0;
  for (const property of doc.metadata.properties) {
    if (
      typeof property?.name !== "string" ||
      typeof property.value !== "string" ||
      !property.name.startsWith(PROPERTY_PREFIX)
    ) {
      continue;
    }
    const field = property.name.slice(PROPERTY_PREFIX.length);
    if (field === "gap") {
      gaps += 1;
    } else if (
      ARTIFACT_PROPERTIES.has(field) &&
      SIMPLE_VALUE.test(property.value)
    ) {
      properties.push({ name: property.name, value: property.value });
    }
  }
  if (gaps) {
    // The text of a gap can name files of the build host, so only the number
    // of them is kept.
    properties.push({
      name: "cdx:cargo:runtimeInventoryGaps",
      value: String(gaps),
    });
  }
  return properties;
}

/**
 * Make the components of a report ready to nest under their artifact. Two
 * binaries link the same runtime files, so each reference is made unique to the
 * artifact, and paths of the build host are left out.
 *
 * @param {Object[]} components Cleaned components of the report
 * @param {string} artifactRef bom-ref of the artifact
 */
function scopeRuntimeComponents(components, artifactRef) {
  let index = 0;
  for (const component of flattenComponents(components)) {
    component["bom-ref"] =
      `${artifactRef}#${component["bom-ref"] || `runtime-${index}`}`;
    index += 1;
    if (isAnyAbsolute(component.name)) {
      component.name = win32.basename(component.name);
    }
    if (Array.isArray(component.properties)) {
      component.properties = component.properties.filter(
        (property) => !isAnyAbsolute(String(property?.value ?? "")),
      );
    }
  }
}

/**
 * Collect the native runtime files linked into the binaries of a Rust project,
 * from the reports `cargo portable build --sbom` left in its target directory.
 *
 * @param {string} scanPath Directory being scanned
 * @param {Object} options CLI options
 * @returns {Object[]} One `file` component per binary, with the runtime files
 *   nested in it
 */
export function collectCargoPortableRuntime(scanPath, options = {}) {
  const artifacts = [];
  const totalBudget = createSbomElementBudget(
    MAX_EMBEDDED_ELEMENTS,
    "in the cargo-portable reports of this scan",
  );
  // Cargo puts finished binaries in `<profile>/`, below the triple for a
  // cross build, and examples one directory further down.
  const sidecars = getAllFiles(
    scanPath,
    `${options.multiProject ? "**/" : ""}target/{*,*/*,*/*/examples}/*${SIDECAR_SUFFIX}`,
    options,
  );
  for (const sidecar of [...new Set(sidecars)].sort()) {
    const text = readScanFileText(sidecar, MAX_SBOM_DOCUMENT_BYTES, scanPath);
    const doc = text ? parseLinkedRuntimeReport(text) : undefined;
    if (!doc) {
      continue;
    }
    const source = relative(scanPath, sidecar).split(sep).join("/");
    const artifact = sidecar.slice(0, -SIDECAR_SUFFIX.length);
    const stated = doc.metadata.component?.hashes?.[0];
    const digest = hashRegularFile(artifact, MAX_ARTIFACT_BYTES, scanPath);
    if (!digest || stated?.alg !== "SHA-256" || stated.content !== digest) {
      console.warn(
        `cdxgen: skipping the cargo-portable report ${source}, because it does not describe the binary beside it. The binary is missing or was changed after the build, for example by strip or UPX.`,
      );
      continue;
    }
    if (!hasValidChecksum(doc)) {
      console.warn(
        `cdxgen: skipping the cargo-portable report ${source}, because it was changed after the build.`,
      );
      continue;
    }
    const parsed = parseSbomDocument(text, { source });
    if (
      !parsed ||
      !chargeSbomElementBudgets(
        parsed,
        [
          createSbomElementBudget(
            MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
            "in one cargo-portable report",
          ),
          totalBudget,
        ],
        source,
      )
    ) {
      continue;
    }
    const name = basename(artifact);
    const artifactRef = `cargo-portable:${name}@${digest}`;
    scopeRuntimeComponents(parsed.components, artifactRef);
    artifacts.push({
      type: "file",
      name,
      "bom-ref": artifactRef,
      hashes: [{ alg: "SHA-256", content: digest }],
      components: parsed.components,
      properties: [
        { name: "internal:SrcFile", value: artifact },
        ...artifactProperties(doc, parsed.format, source),
      ],
      evidence: {
        identity: {
          field: "hash",
          confidence: 1,
          methods: [
            { technique: "hash-comparison", confidence: 1, value: digest },
          ],
        },
      },
    });
  }
  return markSbomDocumentComponents(artifacts);
}
