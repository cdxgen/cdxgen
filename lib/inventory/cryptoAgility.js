/**
 * Crypto-agility facts per algorithm use (cdxgen/cdxgen#4968): how the
 * algorithm is chosen, how many call sites reach it, and whether the
 * runtime's provider can be swapped without code changes.
 *
 * How the algorithm is chosen comes from the name provenance the JavaScript
 * analyser already records on each occurrence (`nameSource=` in the
 * occurrence's additionalContext, issue 4930): a `literal` or a
 * `runtime-rejected` literal is a hard-coded literal, a `constant` the
 * resolver followed is a constant, and a `default` whose detail names an
 * environment chain (such as `process.env.KEM_ALGORITHM`) is a value read
 * from configuration, with the key recorded. A composed value the analyser
 * marks `conditional` is its own kind, and a use the analyser could not
 * settle gains no property at all, so unknown stays unknown instead of
 * being labelled. The atom, golem, kosi, rusi and dosai flows carry no
 * name-provenance fact yet (atom#431 proposes it for Java and Python), so
 * their uses count as unassessed in the summary rather than as a kind.
 *
 * applyCryptoAgilityProperties runs once per BOM from postProcess. On each
 * algorithm component whose analyser-recorded occurrences carry name
 * provenance it writes cdx:crypto:agility:* properties, counting call
 * sites, not the certificate and key-file occurrences beside them, and on
 * the metadata component a summary of the counts by kind, with
 * cdx:crypto:agility:unassessedUses counting the algorithm uses that no
 * producer could classify.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { componentLanguage } from "./pqcMigration.js";

const agilityData = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "crypto-agility-providers.json"),
    "utf-8",
  ),
);

export const AGILITY_KINDS = Object.freeze([
  "literal",
  "constant",
  "configuration",
  "conditional",
]);

// How the analyser's name provenance maps onto the agility kinds. A
// runtime-rejected spelling was written as a literal; a default whose
// detail is the environment chain it would be read from is configuration.
const KIND_BY_NAME_SOURCE = Object.freeze({
  literal: "literal",
  "runtime-rejected": "literal",
  constant: "constant",
  default: "configuration",
  conditional: "conditional",
});

/** The cdx:crypto:agility: algorithmSource kinds of one occurrence. */
function occurrenceKinds(occurrences) {
  const kinds = new Set();
  const configurationKeys = new Set();
  for (const occurrence of Array.isArray(occurrences) ? occurrences : []) {
    const context = occurrence?.additionalContext;
    if (typeof context !== "string") {
      continue;
    }
    for (const part of context.split(";")) {
      const [key, value] = part.trim().split("=");
      if (key !== "nameSource") {
        continue;
      }
      const kind = KIND_BY_NAME_SOURCE[value];
      if (kind) {
        kinds.add(kind);
      }
      if (value === "default") {
        const detail = context.match(/nameSourceDetail=([^;]+)/u)?.[1];
        if (detail) {
          configurationKeys.add(detail);
        }
      }
    }
  }
  return { kinds, configurationKeys };
}

/**
 * The agility facts of one algorithm component, or undefined when it has no
 * classifiable evidence.
 *
 * @param {Object} component A crypto-asset component
 * @returns {{kinds: string[], configurationKeys: string[], callSites: number}|undefined}
 */
function agilityOf(component) {
  const occurrences = component.evidence?.occurrences;
  if (!Array.isArray(occurrences) || !occurrences.length) {
    return undefined;
  }
  // Only occurrences the analyser recorded carry name provenance; a
  // certificate or key-file occurrence is a file fact, not a call site.
  const callSites = occurrences.filter(
    (occurrence) => typeof occurrence?.additionalContext === "string",
  );
  if (!callSites.length) {
    return undefined;
  }
  const { kinds, configurationKeys } = occurrenceKinds(callSites);
  if (!kinds.size) {
    return undefined;
  }
  return {
    kinds: [...kinds].sort(),
    configurationKeys: [...configurationKeys].sort(),
    callSites: callSites.length,
  };
}

function providerPluggable(component) {
  const language = componentLanguage(component);
  if (!language) {
    return undefined;
  }
  const row = agilityData.runtimes[language];
  if (!row) {
    return undefined;
  }
  return row.providerPluggable ? "true" : "false";
}

/**
 * Write the agility facts on every algorithm component that carries
 * evidence, and the summary on the metadata component. A component already
 * carrying cdx:crypto:agility:algorithmSource is left alone.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the agility properties added
 */
export function applyCryptoAgilityProperties(bomJson) {
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const counts = { literal: 0, constant: 0, configuration: 0, conditional: 0 };
  let assessedUses = 0;
  let unassessedUses = 0;
  let totalCallSites = 0;
  for (const component of components) {
    if (component?.cryptoProperties?.assetType !== "algorithm") {
      continue;
    }
    if (
      component.properties?.some(
        (property) => property.name === "cdx:crypto:agility:algorithmSource",
      )
    ) {
      continue;
    }
    const agility = agilityOf(component);
    if (!agility) {
      // A use no producer could classify: counted in the summary so the
      // absence is visible, never reported as a zero.
      if (component["bom-ref"]) {
        unassessedUses += 1;
      }
      continue;
    }
    const properties = [
      {
        name: "cdx:crypto:agility:algorithmSource",
        value: agility.kinds.join(","),
      },
      {
        name: "cdx:crypto:agility:callSites",
        value: `${agility.callSites}`,
      },
    ];
    if (agility.configurationKeys.length) {
      properties.push({
        name: "cdx:crypto:agility:configurationKeys",
        value: agility.configurationKeys.join(","),
      });
    }
    const pluggable = providerPluggable(component);
    if (pluggable !== undefined) {
      properties.push({
        name: "cdx:crypto:agility:providerPluggable",
        value: pluggable,
      });
    }
    component.properties = [...(component.properties || []), ...properties];
    assessedUses += 1;
    totalCallSites += agility.callSites;
    for (const kind of agility.kinds) {
      if (counts[kind] !== undefined) {
        counts[kind] += 1;
      }
    }
  }
  const metadata = bomJson?.metadata;
  if (
    metadata?.component &&
    (assessedUses || unassessedUses) &&
    !metadata.component.properties?.some(
      (property) => property.name === "cdx:crypto:agility:usesTotal",
    )
  ) {
    const summary = [
      { name: "cdx:crypto:agility:usesTotal", value: `${assessedUses}` },
      { name: "cdx:crypto:agility:callSites", value: `${totalCallSites}` },
      { name: "cdx:crypto:agility:unassessedUses", value: `${unassessedUses}` },
    ];
    for (const kind of AGILITY_KINDS) {
      if (counts[kind]) {
        summary.push({
          name: `cdx:crypto:agility:${kind}Count`,
          value: `${counts[kind]}`,
        });
      }
    }
    metadata.component.properties = [
      ...(metadata.component.properties || []),
      ...summary,
    ];
  }
  return bomJson;
}
