// The order size in bits of a curve or finite-field group (#5065), written as
// cdx:crypto:orderBits on algorithm assets. The sizes and their sources are
// data/cryptography-order-bits.json, keyed by the enum value a curve name
// resolves to. Whether an order is a whole
// number of bytes decides whether a hash-to-integer bug such as
// RUSTSEC-2026-0675 can trigger.

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { flattenComponents } from "./componentTree.js";
import {
  resolveAlgorithmFamily,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";

export const ORDER_BITS_PROPERTY = "cdx:crypto:orderBits";

// RFC 8410 algorithm OIDs, each of which runs on one curve.
const CURVE_OF_ALGORITHM_OID = {
  "1.3.101.110": "other/Curve25519",
  "1.3.101.111": "other/Curve448",
  "1.3.101.112": "other/Ed25519",
  "1.3.101.113": "other/Ed448",
};

let tables;

function loadTables() {
  if (tables) {
    return tables;
  }
  const data = JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "cryptography-order-bits.json"),
      "utf-8",
    ),
  );
  const groups = new Map();
  for (const [name, entry] of Object.entries(data.namedGroups)) {
    for (const spelling of [name, ...(entry.aliases || [])]) {
      groups.set(spelling.toLowerCase(), entry.orderBits);
    }
  }
  tables = { curves: data.ellipticCurves, groups };
  return tables;
}

/**
 * The order size of a curve.
 *
 * @param {string} curve registry name, alias, OID or a common spelling
 *   (`nist/P-521`, `secp224k1`, `1.3.132.0.35`, `X25519`)
 * @returns {number|undefined} bit length of the prime subgroup order
 */
export function curveOrderBits(curve) {
  const key = resolveEllipticCurve(curve).ellipticCurve;
  return key ? loadTables().curves[key]?.orderBits : undefined;
}

/**
 * The subgroup order size of a named finite-field Diffie-Hellman group.
 *
 * @param {string} name group name (`ffdhe2048`, `modp14`, `modp_2048`)
 * @returns {number|undefined} bit length of q
 */
export function groupOrderBits(name) {
  return loadTables().groups.get(`${name ?? ""}`.trim().toLowerCase());
}

// "ECDSA-P384" names its curve and "FFDH-ffdhe3072" its group: the whole
// text and each of its trailing segments.
function suffixes(text) {
  if (typeof text !== "string" || !text) {
    return [];
  }
  const segments = text.split("-");
  return segments.map((_, index) => segments.slice(index).join("-"));
}

/**
 * The order size an algorithm asset states, from its curve field, a curve OID,
 * or a curve or group its parameter set or name spells. A curve field that
 * names an unknown curve answers nothing, whatever the name says.
 *
 * @param {Object} component CycloneDX component
 * @returns {number|undefined} order size in bits
 */
export function componentOrderBits(component) {
  const cryptoProperties = component?.cryptoProperties;
  if (cryptoProperties?.assetType !== "algorithm") {
    return undefined;
  }
  const properties = cryptoProperties.algorithmProperties;
  // A composite signature (RFC 10073) has two keys and no single order.
  if (
    properties?.algorithmFamily === "Composite-ML-DSA" ||
    resolveAlgorithmFamily(component.name || "") === "Composite-ML-DSA"
  ) {
    return undefined;
  }
  const stated =
    properties?.ellipticCurve ?? properties?.curve ?? cryptoProperties.curve;
  if (stated) {
    return curveOrderBits(stated);
  }
  const oid = cryptoProperties.oid;
  if (oid) {
    const bits = curveOrderBits(CURVE_OF_ALGORITHM_OID[oid] ?? oid);
    if (bits) {
      return bits;
    }
  }
  for (const text of [properties?.parameterSetIdentifier, component.name]) {
    for (const candidate of suffixes(text)) {
      const bits = curveOrderBits(candidate) ?? groupOrderBits(candidate);
      if (bits) {
        return bits;
      }
    }
  }
  return undefined;
}

/**
 * Write cdx:crypto:orderBits on every algorithm asset whose order is known. A
 * value the BOM arrived with is recomputed, never trusted.
 *
 * @param {Object} bomJson CycloneDX BOM
 * @returns {Object} the same BOM
 */
export function applyOrderBitsProperties(bomJson) {
  for (const component of flattenComponents(bomJson?.components)) {
    if (component.cryptoProperties?.assetType !== "algorithm") {
      continue;
    }
    if (component.properties?.length) {
      component.properties = component.properties.filter(
        (property) => property.name !== ORDER_BITS_PROPERTY,
      );
    }
    const bits = componentOrderBits(component);
    if (bits) {
      component.properties = [
        ...(component.properties || []),
        { name: ORDER_BITS_PROPERTY, value: String(bits) },
      ];
    }
  }
  return bomJson;
}
