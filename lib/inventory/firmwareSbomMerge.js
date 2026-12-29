// Puts the claims of an embedded SBOM into the components of a firmware BOM.
//
// A claim is an object with `fields` (fields of a CycloneDX component),
// `format` and `source` of the SBOM, `nodeId` (its place in the image),
// `occurrences`, and for a CoSWID tag `tagId`, `tagCreator`,
// `versionScheme` and `pe`, the node of the executable that carried it.

import { addFirmwareProperty } from "./firmwareModel.js";
import { markSbomDocumentComponents } from "./sbomDocument.js";

const CLAIM_CONFIDENCE = 0.9;
const EDK2_CPE_PREFIX = "cpe:2.3:a:tianocore:edk2:";
const MAX_OCCURRENCES = 256;
const MAX_METHODS = 64;
// The fields that name a component. The vendor's value replaces the one that
// cdxgen found, which is then kept as a concluded value in the evidence.
const IDENTITY_FIELDS = ["name", "version", "group", "purl", "cpe"];

const identityEntries = (component) =>
  [component.evidence?.identity ?? []].flat();

function addOccurrences(component, occurrences) {
  component.evidence ??= {};
  const list = component.evidence.occurrences ?? [];
  const seen = new Set(
    list.map((entry) => `${entry.location} ${entry.additionalContext ?? ""}`),
  );
  for (const occurrence of occurrences) {
    const key = `${occurrence.location} ${occurrence.additionalContext ?? ""}`;
    if (list.length < MAX_OCCURRENCES && !seen.has(key)) {
      seen.add(key);
      list.push(occurrence);
    }
  }
  component.evidence.occurrences = list;
}

function claimMethod(claim) {
  const creator = claim.tagCreator ? `, tag creator ${claim.tagCreator}` : "";
  return {
    technique: "manifest-analysis",
    confidence: CLAIM_CONFIDENCE,
    value: `${claim.source}: ${claim.tagId ?? claim.nodeId}${creator}`,
  };
}

function claimIdentity(claim, methods) {
  const { purl, swid, name } = claim.fields;
  const field = purl ? "purl" : swid ? "swid" : "name";
  return {
    field,
    confidence: CLAIM_CONFIDENCE,
    concludedValue: purl ?? swid?.tagId ?? name,
    methods,
  };
}

function markSource(component, claim) {
  addFirmwareProperty(component, "sbomSource", claim.source);
  if (claim.pe) {
    const { signatures } = claim.pe.attributes ?? {};
    addFirmwareProperty(
      component,
      "sbomSigned",
      Array.isArray(signatures) && signatures.length > 0,
    );
  }
}

/**
 * Give a component the identity that a vendor states for it.
 *
 * @param {Object} component Component from the analysis, changed in place
 * @param {Object} claim What the vendor states
 * @param {boolean} first Whether no other SBOM has named the component yet
 */
export function mergeClaim(component, claim, first) {
  const entries = identityEntries(component);
  component.evidence ??= {};
  if (first) {
    const { fields } = claim;
    const renamed = fields.name !== component.name;
    const replaced = IDENTITY_FIELDS.filter(
      (field) =>
        component[field] &&
        component[field] !== fields[field] &&
        // A tag without a version or a group says nothing about them.
        (fields[field] ||
          field === "purl" ||
          // Vulnerability tools find a module of EDK II by this CPE.
          (field === "cpe" && !component.cpe.startsWith(EDK2_CPE_PREFIX)) ||
          (field === "group" && renamed)),
    );
    component.evidence.identity = [
      claimIdentity(
        claim,
        [
          claimMethod(claim),
          ...entries.flatMap((entry) => entry.methods ?? []),
        ].slice(0, MAX_METHODS),
      ),
      ...replaced.map((field) => {
        const known = entries.find((entry) => entry.field === field);
        const confidence = (known ?? entries[0])?.confidence;
        return {
          field,
          ...(confidence !== undefined && { confidence }),
          concludedValue: component[field],
        };
      }),
    ];
    for (const field of replaced) {
      delete component[field];
    }
    addFirmwareProperty(component, "sbom:versionScheme", claim.versionScheme);
    const { type, scope, hashes, properties, externalReferences, ...stated } =
      structuredClone(fields);
    Object.assign(component, stated);
    if (properties) {
      component.properties = [...(component.properties ?? []), ...properties];
    }
    if (externalReferences) {
      component.externalReferences = [
        ...(component.externalReferences ?? []),
        ...externalReferences,
      ];
    }
  } else if ((entries[0]?.methods?.length ?? MAX_METHODS) < MAX_METHODS) {
    entries[0].methods.push(claimMethod(claim));
  }
  addOccurrences(component, claim.occurrences);
  markSource(component, claim);
}

/**
 * Add what a vendor names as a component inside another one.
 *
 * @param {Object} parent Component that holds the new one, changed in place
 * @param {Object} claim What the vendor states
 * @param {string} ref bom-ref of the new component
 * @returns {Object} The new component
 */
export function nestClaim(parent, claim, ref) {
  const { properties, ...fields } = claim.fields;
  const component = {
    "bom-ref": ref,
    ...fields,
    evidence: { identity: [claimIdentity(claim, [claimMethod(claim)])] },
    properties: [...(properties ?? [])],
  };
  addOccurrences(component, claim.occurrences);
  addFirmwareProperty(component, "kind", "sbom-component");
  addFirmwareProperty(component, "format", claim.format);
  addFirmwareProperty(component, "path", claim.nodeId);
  addFirmwareProperty(component, "container", parent["bom-ref"]);
  addFirmwareProperty(component, "sbom:versionScheme", claim.versionScheme);
  markSource(component, claim);
  parent.components ??= [];
  parent.components.push(component);
  markSbomDocumentComponents([component]);
  return component;
}
