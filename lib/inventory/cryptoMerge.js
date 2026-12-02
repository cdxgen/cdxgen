// Merging crypto assets on purpose, then remapping every reference (issue
// 4930 design point 4). The producers meet in one list with one canonical
// bom-ref per identity, but the same algorithm can still arrive twice (the
// certificate pass and the source pass both describing ML-DSA-65, a traced
// handshake and a configured group, two runs of one producer), and a
// component whose bom-ref only differs in case still collapses in
// trimComponents. This module:
//
// 1. merges cryptographic-asset components that share a bom-ref, unions the
//    fields a sighting may add (cryptoFunctions, occurrences, properties),
//    and keeps the canonical value of a field two sightings disagree on,
//    recording the other value in a `cdx:crypto:divergence` property;
// 2. returns the alias map of every bom-ref that stopped existing (the
//    loser of a case-insensitive collapse included), so every reference to
//    a lost ref can be rewritten to the component that survives.

import { compareCodeUnits } from "../core/compare.js";
import { ecPublicKeyFamily } from "./cryptoIdentity.js";

// The fields inside cryptoProperties that name another component's bom-ref,
// by the path to the object that holds them.
const REF_FIELDS_BY_PARENT = {
  relatedCryptoMaterialProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
    "publicKeyRef",
    "privateKeyRef",
  ],
  certificateProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
  ],
  keyExchangeProperties: ["algorithmRef"],
};

// The cryptoFunctions enum order, so a merged list keeps one order whatever
// order the sightings came in.
const CRYPTO_FUNCTIONS_ORDER = [
  "generate",
  "keygen",
  "encrypt",
  "decrypt",
  "digest",
  "tag",
  "keyderive",
  "sign",
  "verify",
  "encapsulate",
  "decapsulate",
];

const isCryptoComponent = (component) =>
  component?.type === "cryptographic-asset" && component["bom-ref"];

function mergeAlgorithmProperties(existing, incoming, component, skipFields) {
  const divergences = [];
  for (const [field, value] of Object.entries(incoming || {})) {
    if (skipFields?.has(field)) {
      existing[field] ??= value;
      continue;
    }
    const current = existing[field];
    if (current === undefined || current === null || current === value) {
      existing[field] = current ?? value;
      continue;
    }
    if (field === "cryptoFunctions") {
      // A list the sightings union, in enum order.
      const merged = [...new Set([...(current || []), ...(value || [])])].sort(
        (left, right) =>
          CRYPTO_FUNCTIONS_ORDER.indexOf(left) -
            CRYPTO_FUNCTIONS_ORDER.indexOf(right) ||
          compareCodeUnits(left, right),
      );
      existing.cryptoFunctions = merged;
      continue;
    }
    if (Array.isArray(current) && Array.isArray(value)) {
      const merged = [...new Set([...current, ...value])];
      merged.sort(compareCodeUnits);
      existing[field] = merged;
      continue;
    }
    // Two sightings state different values for a field the identity decides:
    // the canonical (first) value stays, and the other one is recorded so no
    // sighting is silently lost.
    divergences.push(`${field}=${JSON.stringify(value) ?? value}`);
  }
  if (divergences.length) {
    const properties = component.properties || [];
    for (const divergence of divergences) {
      properties.push({ name: "cdx:crypto:divergence", value: divergence });
    }
    component.properties = properties;
  }
}

function mergeCryptoPair(existing, incoming) {
  // Occurrences are the union, one per call site (location, position and
  // symbol), sorted, so a certificate and a source call that share an
  // algorithm identity both stay.
  const occurrences = [
    ...(existing.evidence?.occurrences || []),
    ...(incoming.evidence?.occurrences || []),
  ];
  const seen = new Set();
  const merged = occurrences
    .filter((occurrence) => {
      if (!occurrence?.location) {
        return false;
      }
      const key = JSON.stringify([
        occurrence.location,
        occurrence.line,
        occurrence.offset,
        occurrence.symbol,
        occurrence.additionalContext,
      ]);
      if (seen.has(key)) {
        return false;
      }
      seen.add(key);
      return true;
    })
    .sort(
      (left, right) =>
        compareCodeUnits(left.location, right.location) ||
        (left.line ?? 0) - (right.line ?? 0) ||
        (left.offset ?? 0) - (right.offset ?? 0),
    );
  if (merged.length) {
    existing.evidence = existing.evidence || {};
    existing.evidence.occurrences = merged;
  } else {
    delete existing.evidence?.occurrences;
  }
  // Properties merge by name and value, except the repeatable source types
  // and divergences, which merge by value.
  const propertyNames = new Set(
    (existing.properties || []).map((property) => property.name),
  );
  const seenValues = new Set(
    (existing.properties || []).map(
      (property) => `${property.name}=${property.value}`,
    ),
  );
  for (const property of incoming.properties || []) {
    const repeatable =
      property.name === "cdx:crypto:sourceType" ||
      property.name === "cdx:crypto:divergence" ||
      property.name.startsWith("cdx:crypto:issuerSpkiSha256") ||
      property.name.startsWith("cdx:crypto:unverifiedIssuerSpkiSha256");
    const key = `${property.name}=${property.value}`;
    const duplicate = repeatable
      ? seenValues.has(key)
      : propertyNames.has(property.name);
    if (!duplicate) {
      (existing.properties ||= []).push(property);
      propertyNames.add(property.name);
      seenValues.add(key);
    }
  }
  const incomingCrypto = incoming.cryptoProperties || {};
  const existingCrypto = (existing.cryptoProperties ||= {});
  if (!existingCrypto.oid && incomingCrypto.oid) {
    existingCrypto.oid = incomingCrypto.oid;
  }
  if (incomingCrypto.algorithmProperties) {
    existingCrypto.algorithmProperties ||= {};
    mergeAlgorithmProperties(
      existingCrypto.algorithmProperties,
      incomingCrypto.algorithmProperties,
      existing,
      // The family of an id-ecPublicKey component follows what the sightings
      // do with the key, decided below, so a certificate's ECDSA and a
      // call's ECDH are not a divergence.
      existingCrypto.oid === "1.2.840.10045.2.1"
        ? new Set(["algorithmFamily", "primitive"])
        : undefined,
    );
    const ecFamily = ecPublicKeyFamily(
      existingCrypto.oid,
      existingCrypto.algorithmProperties.cryptoFunctions,
    );
    if (ecFamily) {
      existingCrypto.algorithmProperties.algorithmFamily = ecFamily;
      if (ecFamily === "ECDH") {
        existingCrypto.algorithmProperties.primitive = "key-agree";
      } else if (existingCrypto.algorithmProperties.primitive === "key-agree") {
        delete existingCrypto.algorithmProperties.primitive;
      }
    }
  }
  // A description the first sighting lacks is carried over.
  if (!existing.description && incoming.description) {
    existing.description = incoming.description;
  }
}

/**
 * Merge the cryptographic-asset components that share a bom-ref.
 *
 * @param {object[]} components Component list, changed in place
 * @returns {{kept: Set, aliases: Map}} the bom-refs that survive and the
 *   aliases that no longer exist (here always empty: same-ref merges keep
 *   the ref)
 */
function mergeSameRefCryptoComponents(components) {
  const byRef = new Map();
  const output = [];
  for (const component of components) {
    if (!isCryptoComponent(component)) {
      output.push(component);
      continue;
    }
    const existing = byRef.get(component["bom-ref"]);
    if (!existing) {
      byRef.set(component["bom-ref"], component);
      output.push(component);
      continue;
    }
    mergeCryptoPair(existing, component);
  }
  // Replace the merged-in components with the kept ones, in place.
  components.length = 0;
  components.push(...output);
  return { kept: new Set(byRef.keys()), aliases: new Map() };
}

/**
 * Collect every bom-ref a component names: the crypto reference fields, the
// relatedCryptographicAssets lists, the protocol cipher suites and the
 * IKEv2 transforms, and the dependency entries.
 *
 * @param {object} component Component
 * @returns {{parent: object, field: string, index: number, ref: string}[]} references
 */
function refsOfComponent(component) {
  const references = [];
  const cryptoProperties = component?.cryptoProperties;
  if (!cryptoProperties || typeof cryptoProperties !== "object") {
    return references;
  }
  for (const [parentName, fields] of Object.entries(REF_FIELDS_BY_PARENT)) {
    const parent = cryptoProperties[parentName];
    if (!parent) {
      continue;
    }
    for (const field of fields) {
      if (typeof parent[field] === "string") {
        references.push({ parent, field, index: -1, ref: parent[field] });
      }
    }
  }
  const related =
    cryptoProperties.relatedCryptoMaterialProperties
      ?.relatedCryptographicAssets ||
    cryptoProperties.certificateProperties?.relatedCryptographicAssets;
  if (Array.isArray(related)) {
    related.forEach((asset, index) => {
      if (typeof asset?.ref === "string") {
        references.push({
          parent: asset,
          field: "ref",
          index,
          ref: asset.ref,
        });
      }
    });
  }
  const cipherSuites = cryptoProperties.protocolProperties?.cipherSuites;
  if (Array.isArray(cipherSuites)) {
    for (const suite of cipherSuites) {
      if (!Array.isArray(suite?.algorithms)) {
        continue;
      }
      suite.algorithms.forEach((ref, index) => {
        if (typeof ref === "string") {
          references.push({
            parent: suite.algorithms,
            field: null,
            index,
            ref,
          });
        }
      });
    }
  }
  const transforms = cryptoProperties.protocolProperties?.ikev2TransformTypes;
  if (transforms && typeof transforms === "object") {
    for (const list of Object.values(transforms)) {
      if (!Array.isArray(list)) {
        continue;
      }
      list.forEach((ref, index) => {
        if (typeof ref === "string") {
          references.push({ parent: list, field: null, index, ref });
        }
      });
    }
  }
  return references;
}

/**
 * Rewrite every reference through the alias map. Exported for
 * trimComponents' alias safety net: a merge that drops a bom-ref (two
 * sightings of one package spelling their refs differently) must not leave
 * references naming the dropped ref.
 *
 * @param {object[]} components Components, changed in place
 * @param {object[]} dependencies Dependency entries, changed in place
 * @param {Map} aliases lost bom-ref to the surviving bom-ref
 * @returns {number} how many references were rewritten
 */
export function rewriteRefs(components, dependencies, aliases) {
  if (!aliases.size) {
    return 0;
  }
  let rewrites = 0;
  for (const component of components) {
    for (const reference of refsOfComponent(component)) {
      const target = aliases.get(reference.ref);
      if (target && target !== reference.ref) {
        if (reference.field === null) {
          reference.parent[reference.index] = target;
        } else {
          reference.parent[reference.field] = target;
        }
        rewrites++;
      }
    }
  }
  for (const dependency of dependencies || []) {
    const target = aliases.get(dependency?.ref);
    if (target) {
      dependency.ref = target;
      rewrites++;
    }
    if (Array.isArray(dependency?.dependsOn)) {
      dependency.dependsOn = [
        ...new Set(dependency.dependsOn.map((ref) => aliases.get(ref) || ref)),
      ];
    }
    if (Array.isArray(dependency?.provides)) {
      dependency.provides = [
        ...new Set(dependency.provides.map((ref) => aliases.get(ref) || ref)),
      ];
    }
  }
  return rewrites;
}

/**
 * One merge-and-remap pass over a component list that contains
 * cryptographic assets. Without crypto assets it is a cheap no-op, so a
 * caller can run it on every BOM.
 *
 * @param {object[]} components Component list, changed in place
 * @param {object[]} [dependencies] Dependency entries, changed in place
 * @returns {{aliases: Map, rewrites: number}} the aliases that no longer
 *   resolve and how many references were rewritten through them
 */
export function mergeCryptoAssets(components, dependencies = []) {
  if (!Array.isArray(components) || !components.some(isCryptoComponent)) {
    return { aliases: new Map(), rewrites: 0 };
  }
  mergeSameRefCryptoComponents(components);
  // A bom-ref that case-insensitively equals another crypto component's is
  // one identity: merge the loser into the keeper, drop it, and record the
  // alias so every reference to it is rewritten.
  const byLower = new Map();
  const aliases = new Map();
  const caseLosers = [];
  for (const component of components) {
    if (!isCryptoComponent(component)) {
      continue;
    }
    const lower = component["bom-ref"].toLowerCase();
    const keeper = byLower.get(lower);
    if (!keeper) {
      byLower.set(lower, component);
      continue;
    }
    if (keeper["bom-ref"] === component["bom-ref"]) {
      continue;
    }
    // Two distinct bom-refs differing in case: the first in list order is
    // the keeper, the other merges into it and its ref becomes an alias.
    mergeCryptoPair(keeper, component);
    aliases.set(component["bom-ref"], keeper["bom-ref"]);
    caseLosers.push(component);
  }
  if (caseLosers.length) {
    const losers = new Set(caseLosers);
    for (let index = components.length - 1; index >= 0; index--) {
      if (losers.has(components[index])) {
        components.splice(index, 1);
      }
    }
  }
  const rewrites = rewriteRefs(components, dependencies, aliases);
  return { aliases, rewrites };
}
