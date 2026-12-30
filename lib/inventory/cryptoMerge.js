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
import { flattenComponents } from "./componentTree.js";
import { applyEcPublicKeyFamily } from "./cryptoIdentity.js";
import { cryptoRefsOfComponent } from "./cryptoRefs.js";

/**
 * The cryptoFunctions enum in CycloneDX schema order, with 2.0's `tagver`
 * after `tag`. Every producer and merge orders a component's functions by
 * it, so a merged list keeps one order whatever order the sightings came in.
 */
export const CRYPTO_FUNCTIONS_ORDER = [
  "generate",
  "keygen",
  "encrypt",
  "decrypt",
  "digest",
  "tag",
  "tagver",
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
    if (skipFields.has(field)) {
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

/**
 * Merge the `key=value` parts of several occurrence additionalContext
 * strings. The first value of a key wins, and parts without a key are
 * dropped.
 *
 * @param {...(string|undefined)} contexts additionalContext strings, in priority order
 * @returns {string|undefined} The merged context, or undefined when no part has a key
 */
export function mergeOccurrenceContexts(...contexts) {
  const parts = new Map();
  for (const context of contexts) {
    for (const part of String(context || "").split(";")) {
      const trimmed = part.trim();
      const eq = trimmed.indexOf("=");
      if (eq > 0 && !parts.has(trimmed.slice(0, eq).trim())) {
        parts.set(trimmed.slice(0, eq).trim(), trimmed);
      }
    }
  }
  return parts.size ? [...parts.values()].join("; ") : undefined;
}

/**
 * The cryptoFunctions a CycloneDX 1.x document can hold. `tagver` (checking
 * a supplied MAC tag) is a 2.0 function that every 1.x enum lacks (#5036),
 * so it becomes `tag`.
 *
 * @param {string[]} cryptoFunctions Functions, possibly with tagver
 * @returns {{cryptoFunctions: string[], downgraded: boolean}} The 1.x list and whether tagver was replaced
 */
export function downgradeTagverFunctions(cryptoFunctions) {
  if (!Array.isArray(cryptoFunctions) || !cryptoFunctions.includes("tagver")) {
    return { cryptoFunctions, downgraded: false };
  }
  return {
    cryptoFunctions: [
      ...new Set(cryptoFunctions.map((fn) => (fn === "tagver" ? "tag" : fn))),
    ],
    downgraded: true,
  };
}

/**
 * Unions occurrence lists by call site (location, line, offset, symbol),
 * merging each site's additionalContext parts (nameSource, primitive,
 * cryptoFunction, ...) instead of keeping duplicate occurrences that
 * differ only by context, or dropping the richer one (review B3).
 *
 * @param {Object[]} occurrences Occurrences from every sighting
 * @returns {Object[]} Merged occurrences, sorted by location/line/offset
 */
export function unionOccurrences(occurrences) {
  const bySite = new Map();
  for (const occurrence of occurrences || []) {
    if (!occurrence?.location) {
      continue;
    }
    const key = JSON.stringify([
      occurrence.location,
      occurrence.line,
      occurrence.offset,
      occurrence.symbol,
    ]);
    const existing = bySite.get(key);
    if (!existing) {
      bySite.set(key, { ...occurrence });
      continue;
    }
    const mergedContext = mergeOccurrenceContexts(
      existing.additionalContext,
      occurrence.additionalContext,
    );
    if (mergedContext) {
      existing.additionalContext = mergedContext;
    }
    for (const field of ["symbol", "line", "offset"]) {
      existing[field] ??= occurrence[field];
    }
  }
  return [...bySite.values()].sort(
    (left, right) =>
      compareCodeUnits(left.location, right.location) ||
      (left.line ?? 0) - (right.line ?? 0) ||
      (left.offset ?? 0) - (right.offset ?? 0),
  );
}

// The properties that carry one entry per value, whichever analyzer or reader
// states it: the places and files of an asset, the ways it is used, the keys
// and names it is tied to. Every other property has one value per asset (a
// trust flag, a count, an effective setting), and a second value next to the
// first would contradict it.
const REPEATABLE_PROPERTIES = new Set([
  // One entry per producer, reader, file and call.
  "cdx:crypto:sourceType",
  "cdx:crypto:tls:configSource",
  "cdx:crypto:sourceLocation",
  "internal:SrcFile",
  "cdx:crypto:divergence",
  // One entry per way the code uses an algorithm.
  "cdx:crypto:primitive",
  "cdx:crypto:padding",
  "cdx:crypto:composite",
  // One entry per possible origin of a key, and per file it is read from.
  "cdx:crypto:keyOrigin",
  "cdx:crypto:keyOriginLocation",
  "cdx:crypto:keyEnvironmentVariable",
  "cdx:crypto:keyPath",
  "cdx:crypto:fileExtension",
  // One entry per issuer key of a certificate.
  "cdx:crypto:issuerSpkiSha256",
  "cdx:crypto:unverifiedIssuerSpkiSha256",
  // One entry per private-key entry of a keystore, and one per trust domain a
  // key installed in several of them is trusted in.
  "cdx:crypto:privateKeyEntry",
  "cdx:crypto:trustDomain",
  // One entry per name an OpenSSH certificate is valid for.
  "cdx:crypto:ssh:principal",
  // A host key may be marked revoked in one file and as an authority in
  // another.
  "cdx:crypto:ssh:knownHostsMarker",
  // One entry per Kubernetes Secret that holds the certificate.
  "cdx:crypto:k8sSecretName",
  // One entry per artifact signed, and per certificate whose key signed one.
  "cdx:crypto:signs",
  "cdx:sigstore:signingCertificate",
]);

// Each finding and call an analyzer states is a property of its own.
const isRepeatableProperty = (name) =>
  REPEATABLE_PROPERTIES.has(name) || /^cdx:(dosai|golem|kosi|rusi):/.test(name);

// One property whose value is a comma-separated list.
const LIST_PROPERTIES = new Set([
  "cdx:crypto:exposedBy",
  "cdx:crypto:protects",
]);

// These hold only when they are true of every use of the asset.
const EVERY_USE_PROPERTIES = ["cdx:crypto:composite", "cdx:crypto:testOnly"];

/**
 * Split a `<file>:<line>:<column>` location. The line and the column are
 * undefined where the location does not state them.
 *
 * @param {string} location a `cdx:crypto:sourceLocation` value
 * @returns {{file: string, line: string|undefined, column: string|undefined}} its parts
 */
export function parseSourceLocation(location) {
  const parts = String(location ?? "").split(":");
  const numbers = [];
  while (parts.length > 1 && numbers.length < 2 && /^\d+$/.test(parts.at(-1))) {
    numbers.unshift(parts.pop());
  }
  return { file: parts.join(":"), line: numbers[0], column: numbers[1] };
}

const lineOfLocation = (location) => {
  const { file, line } = parseSourceLocation(location);
  return line === undefined ? file : `${file}:${line}`;
};

// The files and lines a component was found on.
function linesOf(component) {
  return new Set([
    ...(component.evidence?.occurrences || [])
      .filter(({ location }) => location)
      .map(({ location, line }) => (line ? `${location}:${line}` : location)),
    ...(component.properties || [])
      .filter(({ name }) => name === "cdx:crypto:sourceLocation")
      .map(({ value }) => lineOfLocation(value)),
  ]);
}

// Which of the every-use properties the merge of two sightings loses: one of
// them lacks the property and was found on a line the other was not.
function lostEveryUseProperties(existing, incoming) {
  const lost = new Set();
  for (const name of EVERY_USE_PROPERTIES) {
    const states = (component) =>
      (component.properties || []).some((property) => property.name === name);
    if (states(existing) === states(incoming)) {
      continue;
    }
    const [stating, silent] = states(existing)
      ? [existing, incoming]
      : [incoming, existing];
    const known = linesOf(stating);
    if ([...linesOf(silent)].some((line) => !known.has(line))) {
      lost.add(name);
    }
  }
  return lost;
}

/**
 * Merge the properties of a second sighting of an asset into the first. This
 * is the one definition of which properties repeat, for every merge of crypto
 * components: a repeatable property keeps each distinct value, a list property
 * joins its entries, and any other property keeps the value of the first. A
 * place stated with and without its column is listed once, with the column.
 * It runs while the evidence of the two is still separate.
 *
 * @param {object} existing component that stays, changed in place
 * @param {object} incoming component whose properties are added
 * @returns {void}
 */
export function mergeCryptoProperties(existing, incoming) {
  const lost = lostEveryUseProperties(existing, incoming);
  if (lost.size && existing.properties) {
    existing.properties = existing.properties.filter(
      ({ name }) => !lost.has(name),
    );
  }
  const byName = new Map();
  const seenValues = new Set();
  const linesWithColumn = new Set();
  const note = (property) => {
    byName.set(property.name, byName.get(property.name) ?? property);
    seenValues.add(`${property.name}=${property.value}`);
    if (
      property.name === "cdx:crypto:sourceLocation" &&
      parseSourceLocation(property.value).column !== undefined
    ) {
      linesWithColumn.add(lineOfLocation(property.value));
    }
  };
  (existing.properties || []).forEach(note);
  for (const property of incoming.properties || []) {
    const { name, value } = property;
    // A component holds one call stack, the first one found, and these say
    // what that one is.
    if (
      lost.has(name) ||
      (existing.evidence?.callstack &&
        /:crypto:callstack(?:Engine|Granularity)$/.test(name))
    ) {
      continue;
    }
    const held = byName.get(name);
    if (held && LIST_PROPERTIES.has(name)) {
      held.value = [
        ...new Set([held.value, value].flatMap((v) => String(v).split(", "))),
      ]
        .sort(compareCodeUnits)
        .join(", ");
      continue;
    }
    const duplicate = isRepeatableProperty(name)
      ? seenValues.has(`${name}=${value}`)
      : held;
    if (!duplicate) {
      (existing.properties ||= []).push(property);
      note(property);
    }
  }
  if (linesWithColumn.size) {
    existing.properties = existing.properties.filter(
      ({ name, value }) =>
        name !== "cdx:crypto:sourceLocation" || !linesWithColumn.has(value),
    );
  }
}

// The padding of an algorithm is stated only while every use agrees on it.
// Uses that differ are listed as `cdx:crypto:padding` properties. It runs
// after the properties of the two sightings are merged.
function settlePadding(existing, incoming) {
  const stated = existing.cryptoProperties?.algorithmProperties;
  const paddings = new Set(
    [
      stated?.padding,
      incoming.cryptoProperties?.algorithmProperties?.padding,
      ...(existing.properties || [])
        .filter(({ name }) => name === "cdx:crypto:padding")
        .map(({ value }) => value),
    ].filter(Boolean),
  );
  if (paddings.size < 2) {
    return;
  }
  delete stated?.padding;
  mergeCryptoProperties(existing, {
    properties: [...paddings].map((value) => ({
      name: "cdx:crypto:padding",
      value,
    })),
  });
}

// The union of the identity evidence of two sightings: the methods that found
// one value of a field are listed together, with the best confidence of them.
function mergeIdentities(existing, incoming) {
  const found = [incoming.evidence?.identity].flat().filter(Boolean);
  if (!found.length) {
    return;
  }
  const held = existing.evidence?.identity;
  if (!held) {
    existing.evidence = {
      ...existing.evidence,
      identity: incoming.evidence.identity,
    };
    return;
  }
  const identities = [held].flat();
  const methodKey = ({ technique, value }) =>
    JSON.stringify([technique, value]);
  for (const identity of found) {
    const same = identities.find(
      ({ field, concludedValue }) =>
        field === identity.field && concludedValue === identity.concludedValue,
    );
    if (!same) {
      identities.push(identity);
      continue;
    }
    const known = new Set((same.methods || []).map(methodKey));
    const added = (identity.methods || []).filter(
      (method) => !known.has(methodKey(method)),
    );
    if (added.length) {
      same.methods = [...(same.methods || []), ...added];
    }
    if (identity.confidence > (same.confidence ?? 0)) {
      same.confidence = identity.confidence;
    }
  }
  existing.evidence.identity =
    Array.isArray(held) || identities.length > 1 ? identities : identities[0];
}

function mergeCryptoPair(existing, incoming) {
  mergeCryptoProperties(existing, incoming);
  // Occurrences are the union, one per call site (location, position and
  // symbol), sorted, so a certificate and a source call that share an
  // algorithm identity both stay.
  const merged = unionOccurrences([
    ...(existing.evidence?.occurrences || []),
    ...(incoming.evidence?.occurrences || []),
  ]);
  if (merged.length) {
    existing.evidence = existing.evidence || {};
    existing.evidence.occurrences = merged;
  } else {
    delete existing.evidence?.occurrences;
  }
  // A component holds one call stack; the first one found stays.
  if (incoming.evidence?.callstack && !existing.evidence?.callstack) {
    existing.evidence = {
      ...existing.evidence,
      callstack: incoming.evidence.callstack,
    };
  }
  mergeIdentities(existing, incoming);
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
      // call's ECDH are not a divergence. Neither are two paddings, which
      // are two uses.
      new Set(
        existingCrypto.oid === "1.2.840.10045.2.1"
          ? ["algorithmFamily", "primitive", "padding"]
          : ["padding"],
      ),
    );
    settlePadding(existing, incoming);
    applyEcPublicKeyFamily(existing);
  }
  // A description the first sighting lacks is carried over.
  if (!existing.description && incoming.description) {
    existing.description = incoming.description;
  }
}

/**
 * Add the crypto components one analyzer found to those already known. An
 * asset both name keeps one component, with the lines and the properties of
 * both. What is known about the algorithm, and about a line, stays as it is.
 *
 * @param {object[]} known components, changed in place
 * @param {object[]} found components to add
 * @returns {object[]} known
 */
export function addCryptoComponents(known, found) {
  const byRef = new Map(
    known.map((component) => [component["bom-ref"], component]),
  );
  for (const component of found || []) {
    const existing = byRef.get(component["bom-ref"]);
    if (!existing) {
      byRef.set(component["bom-ref"], component);
      known.push(component);
    } else if (isCryptoComponent(existing) && isCryptoComponent(component)) {
      mergeCryptoProperties(existing, component);
      const lines = existing.evidence?.occurrences || [];
      const added = (component.evidence?.occurrences || []).filter(
        ({ location, line }) =>
          !lines.some(
            (seen) => seen.location === location && seen.line === line,
          ),
      );
      if (added.length) {
        existing.evidence = {
          ...existing.evidence,
          occurrences: unionOccurrences([...lines, ...added]),
        };
      }
      if (component.evidence?.callstack && !existing.evidence?.callstack) {
        existing.evidence = {
          ...existing.evidence,
          callstack: component.evidence.callstack,
        };
      }
      settlePadding(existing, component);
    }
  }
  return known;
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
  for (const component of output) {
    components.push(component);
  }
  return { kept: new Set(byRef.keys()), aliases: new Map() };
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
  for (const component of flattenComponents(components)) {
    for (const { holder, key, ref } of cryptoRefsOfComponent(component)) {
      const target = aliases.get(ref);
      if (target && target !== ref) {
        holder[key] = target;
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
