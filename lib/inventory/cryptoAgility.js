/**
 * Crypto-agility facts per algorithm use (cdxgen/cdxgen#4968): how the
 * algorithm is chosen, how many call sites reach it, and whether the
 * runtime's provider can be swapped without code changes.
 *
 * How the algorithm is chosen comes from the name provenance on each
 * occurrence (`nameSource=` and `nameSourceDetail=` in the occurrence's
 * additionalContext). The JavaScript analyser writes it itself (issue
 * 4930); the golem, rusi and kosi evidence writes it from the
 * `algorithmArgumentKind` and `algorithmArgumentKey` fields of a report
 * record, through recordAlgorithmArgument. A `literal` or a
 * `runtime-rejected` literal is a hard-coded literal, a `constant` the
 * resolver followed is a constant, a `configuration` read, or a `default`
 * whose detail names an environment chain (such as
 * `process.env.KEM_ALGORITHM`), is a value read from configuration, with
 * the key recorded, and a `parameter` is a name the caller passes in. A
 * composed value the analyser marks `conditional`, or a `computed-member`
 * picked from a constant list at run time, is conditional. A use no
 * producer could settle gains no property at all, so unknown stays unknown
 * instead of being labelled. A helper that does not write the fields, and
 * the atom and dosai flows (atom#431 proposes it for Java and Python),
 * leave their uses unassessed in the summary.
 *
 * applyCryptoAgilityProperties runs from postProcess and may run again over
 * an enriched BOM. On each algorithm component whose analyser-recorded
 * occurrences carry name provenance it writes cdx:crypto:agility:*
 * properties, counting only those occurrences as call sites, and on the
 * metadata component a summary of the uses: the call sites by kind, the
 * unassessed uses (occurrences without name provenance) and their total.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { componentLanguage, flattenComponents } from "./pqcMigration.js";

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
  "parameter",
]);

// How the analyser's name provenance maps onto the agility kinds. A
// runtime-rejected spelling was written as a literal; a default whose
// detail is the environment chain it would be read from is configuration.
const KIND_BY_NAME_SOURCE = Object.freeze({
  literal: "literal",
  "runtime-rejected": "literal",
  constant: "constant",
  configuration: "configuration",
  "computed-member": "conditional",
  default: "configuration",
  conditional: "conditional",
  // A name a caller passes to the enclosing function (#5015/#4968): the
  // analyser labels those sightings `parameter` (or `default` for the
  // written default, which the table above already reads as configuration
  // only when it carries the environment chain; a plain parameter default
  // has no chain and stays a parameter read via the entry below).
  parameter: "parameter",
});

// A key name travels in the `;` separated context and in a comma separated
// property, and it is scanned text, so a name with a delimiter or a control
// or format character is left out.
const UNSAFE_KEY = /[;=,\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const MAX_KEY_LENGTH = 256;

// What the records seen so far state about an occurrence: null once two of
// them disagree on the kind, and a null key once they disagree on the key.
const statedArguments = new WeakMap();

/**
 * Record on an algorithm occurrence how the report record of that use says
 * the algorithm was chosen. A record without a known
 * `algorithmArgumentKind` states nothing. Records that share one occurrence
 * and disagree leave it without a kind, or without a key.
 *
 * @param {Object} component Component that holds the occurrence
 * @param {Object|undefined} occurrence The occurrence of the use
 * @param {Object} record golem, rusi or kosi record of that use
 * @returns {void}
 */
export function recordAlgorithmArgument(component, occurrence, record) {
  const kind = record?.algorithmArgumentKind;
  if (
    !occurrence ||
    component?.cryptoProperties?.assetType !== "algorithm" ||
    !AGILITY_KINDS.includes(kind)
  ) {
    return;
  }
  const name = record.algorithmArgumentKey;
  let key =
    kind === "configuration" &&
    typeof name === "string" &&
    name.trim() === name &&
    name.length <= MAX_KEY_LENGTH &&
    !UNSAFE_KEY.test(name)
      ? name || undefined
      : undefined;
  const previous = statedArguments.get(occurrence);
  let stated = { kind, key };
  if (previous !== undefined) {
    if (previous?.kind !== kind) {
      stated = null;
    } else {
      if (previous.key !== undefined) {
        key = key === undefined || key === previous.key ? previous.key : null;
      }
      stated = { kind, key };
    }
  }
  statedArguments.set(occurrence, stated);
  const parts = String(occurrence.additionalContext ?? "")
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part && !/^nameSource(?:Detail)?=/.test(part));
  if (stated) {
    parts.unshift(
      `nameSource=${stated.kind}`,
      ...(stated.key ? [`nameSourceDetail=${stated.key}`] : []),
    );
  }
  if (parts.length) {
    occurrence.additionalContext = parts.join("; ");
  } else {
    delete occurrence.additionalContext;
  }
}

/**
 * The agility kind and, for a configuration read, the configuration key of
 * one occurrence, from the nameSource and nameSourceDetail fields of its
 * additionalContext. An occurrence without a nameSource the table knows has
 * no kind.
 *
 * @param {Object} occurrence An evidence occurrence
 * @returns {{kind: string, configurationKey: string|undefined}|undefined}
 */
function occurrenceKind(occurrence) {
  const context = occurrence?.additionalContext;
  if (typeof context !== "string") {
    return undefined;
  }
  let nameSource;
  let detail;
  for (const part of context.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) {
      continue;
    }
    const key = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (key === "nameSource" && nameSource === undefined) {
      nameSource = value;
    } else if (key === "nameSourceDetail" && detail === undefined) {
      detail = value;
    }
  }
  const kind = KIND_BY_NAME_SOURCE[nameSource];
  if (!kind) {
    return undefined;
  }
  return {
    kind,
    configurationKey:
      (nameSource === "default" || nameSource === "configuration") && detail
        ? detail
        : undefined,
  };
}

/**
 * The agility facts of one algorithm component. Each occurrence is one use
 * of the algorithm: a use whose occurrence carries name provenance is an
 * assessed call site, and any other occurrence (an atom or dosai flow, a
 * use a helper could not settle, or a certificate or key file that shares
 * the identity) is an unassessed use. A component without occurrences has no use at all.
 *
 * @param {Object} component A crypto-asset component
 * @returns {{kinds: string[], configurationKeys: string[], callSites: number,
 *   kindCounts: Object<string, number>, sites: Object[],
 *   unassessed: number}}
 */
function agilityOf(component) {
  const occurrences = Array.isArray(component.evidence?.occurrences)
    ? component.evidence.occurrences
    : [];
  const kindCounts = {};
  const configurationKeys = new Set();
  const sites = [];
  for (const occurrence of occurrences) {
    const assessed = occurrenceKind(occurrence);
    if (!assessed) {
      continue;
    }
    sites.push(occurrence);
    kindCounts[assessed.kind] = (kindCounts[assessed.kind] ?? 0) + 1;
    if (assessed.configurationKey) {
      configurationKeys.add(assessed.configurationKey);
    }
  }
  return {
    kinds: Object.keys(kindCounts).sort(),
    configurationKeys: [...configurationKeys].sort(),
    callSites: sites.length,
    kindCounts,
    sites,
    unassessed: occurrences.length - sites.length,
  };
}

const COMPONENT_PROPERTY_NAMES = new Set([
  "cdx:crypto:agility:algorithmSource",
  "cdx:crypto:agility:callSites",
  "cdx:crypto:agility:configurationKeys",
  "cdx:crypto:agility:providerPluggable",
]);
const SUMMARY_PROPERTY_NAMES = new Set([
  "cdx:crypto:agility:usesTotal",
  "cdx:crypto:agility:callSites",
  "cdx:crypto:agility:unassessedUses",
  ...AGILITY_KINDS.map((kind) => `cdx:crypto:agility:${kind}Count`),
]);

const withoutProperties = (properties, names) =>
  (properties || []).filter((property) => !names.has(property.name));

// componentLanguage() knows the JavaScript and Go sources; the rusi and
// kosi sources are told apart here.
function runtimeOf(location) {
  const file = String(location ?? "").split(":")[0];
  if (/\.(?:java|kts?)$/.test(file)) {
    return "java";
  }
  if (file.endsWith(".rs")) {
    return "rust";
  }
  return componentLanguage({ evidence: { occurrences: [{ location }] } });
}

// One component can be used from several runtimes, so the answer is written
// only when the rows of all the runtimes of its call sites agree.
function providerPluggable(component, sites) {
  const runtimes = new Set(
    sites.map((site) => runtimeOf(site.location)).filter(Boolean),
  );
  if (!runtimes.size) {
    runtimes.add(componentLanguage(component));
  }
  const answers = new Set(
    [...runtimes].map(
      (runtime) => agilityData.runtimes[runtime]?.providerPluggable,
    ),
  );
  const [answer] = answers;
  return answers.size === 1 && answer !== undefined ? `${answer}` : undefined;
}

/**
 * Write the agility facts on every algorithm component whose occurrences
 * carry name provenance, and the summary on the metadata component. The
 * facts are recomputed from the evidence on every run, replacing what an
 * earlier run wrote, so running the pass again after evinse has added
 * components or occurrences gives the same result as one run over the final
 * BOM.
 *
 * The summary counts uses, one per occurrence of an algorithm component:
 * `callSites` the uses whose occurrence carries name provenance, one
 * `<kind>Count` per agility kind over those call sites, `unassessedUses`
 * the uses whose occurrence carries none, and `usesTotal` all uses, the
 * call sites plus the unassessed uses. An algorithm component without
 * occurrences (a certificate's signature algorithm) has no use.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the agility properties added
 */
export function applyCryptoAgilityProperties(bomJson) {
  const components = flattenComponents(bomJson?.components);
  const counts = Object.fromEntries(AGILITY_KINDS.map((kind) => [kind, 0]));
  let unassessedUses = 0;
  let totalCallSites = 0;
  for (const component of components) {
    if (component?.cryptoProperties?.assetType !== "algorithm") {
      continue;
    }
    if (component.properties?.length) {
      component.properties = withoutProperties(
        component.properties,
        COMPONENT_PROPERTY_NAMES,
      );
    }
    const agility = agilityOf(component);
    // A use no producer could classify is counted in the summary so the
    // absence is visible, and the component gains no kind.
    unassessedUses += agility.unassessed;
    if (!agility.callSites) {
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
    const pluggable = providerPluggable(component, agility.sites);
    if (pluggable !== undefined) {
      properties.push({
        name: "cdx:crypto:agility:providerPluggable",
        value: pluggable,
      });
    }
    component.properties = [...(component.properties || []), ...properties];
    totalCallSites += agility.callSites;
    for (const [kind, count] of Object.entries(agility.kindCounts)) {
      counts[kind] += count;
    }
  }
  const metadataComponent = bomJson?.metadata?.component;
  // A 1.5 BOM read back carries no cryptoProperties, so there is nothing to
  // recompute the summary from and it stays as written.
  if (
    !metadataComponent ||
    !components.some((component) => component?.cryptoProperties)
  ) {
    return bomJson;
  }
  if (metadataComponent.properties?.length) {
    metadataComponent.properties = withoutProperties(
      metadataComponent.properties,
      SUMMARY_PROPERTY_NAMES,
    );
  }
  if (!totalCallSites && !unassessedUses) {
    return bomJson;
  }
  const summary = [
    {
      name: "cdx:crypto:agility:usesTotal",
      value: `${totalCallSites + unassessedUses}`,
    },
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
  metadataComponent.properties = [
    ...(metadataComponent.properties || []),
    ...summary,
  ];
  return bomJson;
}
