/**
 * The TLS key-exchange groups a protocol asset states in
 * `protocolProperties.cipherSuites[].tlsGroups` (CycloneDX 1.7 and later).
 * A BOM another tool wrote may name its key exchange only there, with no
 * algorithm component for the group, so the migration rules and views read
 * the list through this module. cdxgen's own BOMs do not state it.
 *
 * The list is untrusted input: anything that is not a string is skipped, a
 * string may hold several groups, and a group no table recognises is kept as
 * "unassessed" rather than guessed to be classical or post-quantum.
 */

import { resolveEllipticCurve } from "./cryptoAlgorithmFamily.js";
import { getPropertyValue } from "./inventoryStats.js";
import {
  isClassicalGroupName,
  PQ_GROUPS,
  tlsGroupName,
} from "./tlsGroupConfig.js";

export const STATED_GROUPS_PROPERTY = "cdx:crypto:tls:statedGroups";
export const STATED_HYBRID_PQ_PROPERTY = "cdx:crypto:tls:statedHybridPq";
export const UNASSESSED_GROUPS_PROPERTY = "cdx:crypto:tls:unassessedGroups";
export const VULNERABLE_GROUPS_PROPERTY = "cdx:crypto:pqc:vulnerableGroups";

const STATED_GROUP_PROPERTIES = new Set([
  STATED_GROUPS_PROPERTY,
  STATED_HYBRID_PQ_PROPERTY,
  UNASSESSED_GROUPS_PROPERTY,
  VULNERABLE_GROUPS_PROPERTY,
]);

const MAX_GROUP_NAME_LENGTH = 128;

// Control, format (bidirectional overrides included) and separator
// characters have no place in a group name, and a name that carried one
// would reach a terminal report through a finding message.
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

// GREASE values (RFC 8701) are 0x0A0A, 0x1A1A and so on to 0xFAFA. A client
// sends them to keep servers tolerant of unknown values; they name no group.
function isGreaseCodePoint(token) {
  const text = token.toLowerCase();
  let value;
  if (/^0x[0-9a-f]{1,4}$/.test(text)) {
    value = Number.parseInt(text.slice(2), 16);
  } else if (/^\d{1,5}$/.test(text)) {
    value = Number.parseInt(text, 10);
  }
  return (
    value !== undefined &&
    (value & 0x0f0f) === 0x0a0a &&
    value >> 8 === value % 256
  );
}

/**
 * The distinct groups a protocol asset states over all its cipher suites, in
 * document order, normalised to their IANA names where a table knows them.
 *
 * @param {Object} component A component
 * @returns {string[]} Group names; empty when the asset states none
 */
export function statedTlsGroups(component) {
  const suites = component?.cryptoProperties?.protocolProperties?.cipherSuites;
  const groups = new Set();
  for (const suite of Array.isArray(suites) ? suites : []) {
    for (const entry of Array.isArray(suite?.tlsGroups)
      ? suite.tlsGroups
      : []) {
      if (typeof entry !== "string") {
        continue;
      }
      for (const part of entry.replaceAll(":", ",").split(",")) {
        const token = part.replace(UNPRINTABLE, "").trim();
        if (!token || isGreaseCodePoint(token)) {
          continue;
        }
        const name = tlsGroupName(token).slice(0, MAX_GROUP_NAME_LENGTH);
        if (name) {
          groups.add(name);
        }
      }
    }
  }
  return [...groups];
}

/**
 * Whether a normalised group name is post-quantum, classical or neither as
 * far as the tables say.
 *
 * @param {string} group A name statedTlsGroups returned
 * @returns {"post-quantum"|"classical"|"unassessed"} The kind
 */
export function classifyTlsGroup(group) {
  if (PQ_GROUPS.has(group)) {
    return "post-quantum";
  }
  if (
    isClassicalGroupName(group) ||
    resolveEllipticCurve(group).ellipticCurve
  ) {
    return "classical";
  }
  return "unassessed";
}

/**
 * The stated groups a table recognises as classical.
 *
 * @param {Object} component A component
 * @returns {string[]} Group names
 */
export function classicalStatedGroups(component) {
  return statedTlsGroups(component).filter(
    (group) => classifyTlsGroup(group) === "classical",
  );
}

/**
 * The form in which a group name and an algorithm component are compared:
 * the normalised name in lower case without separators, with the TLS 1.3
 * code point variants of the brainpool curves read as their curve.
 *
 * @param {string} name Group, curve, parameter set or component name
 * @returns {string} The key, empty for no name
 */
export function tlsGroupKey(name) {
  if (typeof name !== "string" || !name) {
    return "";
  }
  const key = tlsGroupName(name)
    .toLowerCase()
    .replaceAll("-", "")
    .replaceAll("_", "");
  return key.startsWith("brainpool") && key.endsWith("tls13")
    ? key.slice(0, -"tls13".length)
    : key;
}

/**
 * The keys of the groups an algorithm component can stand for: from its
 * name, its curve without the namespace, and its parameter set.
 *
 * @param {Object} component A component
 * @returns {string[]} The keys; empty for anything but an algorithm
 */
export function algorithmGroupKeys(component) {
  if (component?.cryptoProperties?.assetType !== "algorithm") {
    return [];
  }
  const algorithm = component.cryptoProperties.algorithmProperties || {};
  const curve = `${algorithm.ellipticCurve ?? algorithm.curve ?? ""}`;
  return [
    component.name,
    curve.slice(curve.lastIndexOf("/") + 1),
    algorithm.parameterSetIdentifier,
  ]
    .map(tlsGroupKey)
    .filter(Boolean);
}

// Whether the rules already report this component as a quantum-vulnerable
// key establishment.
const reportsKeyEstablishment = (component) =>
  getPropertyValue(component, "cdx:crypto:pqc:class") ===
    "quantum-vulnerable-key-establishment" &&
  !getPropertyValue(component, "cdx:crypto:pqc:hybridConstituent");

/**
 * Write what each protocol asset states in its tlsGroups. Every property is
 * removed first and computed again, on every component, so a BOM cannot
 * hand-write its own result. Runs after the migration classes and the
 * hybrid-constituent marks are on the algorithm components: a classical group
 * an algorithm component already reports is left out of vulnerableGroups, so
 * one use is not reported twice.
 *
 * @param {Object[]} components Every component of a BOM, nested ones included
 * @returns {void}
 */
export function applyStatedGroupProperties(components) {
  const represented = new Set(
    components.filter(reportsKeyEstablishment).flatMap(algorithmGroupKeys),
  );
  for (const component of components) {
    if (Array.isArray(component.properties)) {
      component.properties = component.properties.filter(
        (property) => !STATED_GROUP_PROPERTIES.has(property?.name),
      );
    }
    if (component.cryptoProperties?.assetType !== "protocol") {
      continue;
    }
    const groups = statedTlsGroups(component);
    if (!groups.length) {
      continue;
    }
    const byKind = Object.groupBy(groups, classifyTlsGroup);
    const postQuantum = byKind["post-quantum"] || [];
    const classical = byKind.classical || [];
    const unassessed = byKind.unassessed || [];
    const properties = [
      { name: STATED_GROUPS_PROPERTY, value: groups.join(",") },
    ];
    // "false" says that no group is post-quantum, which a list with an
    // unassessed name does not show.
    if (postQuantum.length || !unassessed.length) {
      properties.push({
        name: STATED_HYBRID_PQ_PROPERTY,
        value: String(postQuantum.length > 0),
      });
    }
    const vulnerable = classical.filter(
      (group) => !represented.has(tlsGroupKey(group)),
    );
    if (vulnerable.length) {
      properties.push({
        name: VULNERABLE_GROUPS_PROPERTY,
        value: vulnerable.join(","),
      });
    }
    if (unassessed.length) {
      properties.push({
        name: UNASSESSED_GROUPS_PROPERTY,
        value: unassessed.join(","),
      });
    }
    component.properties = [...(component.properties || []), ...properties];
  }
}
