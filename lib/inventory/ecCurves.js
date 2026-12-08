// Elliptic curve OIDs and sizes for naming EC public keys. The OIDs come from
// data/cryptography-defs.json (the CycloneDX cryptography registry); the
// first registry entry with an OID names the curve, and its field size is
// the number in that name (the digits after `c2pnb`, `c2tnb` or `c2onb` for
// the X9.62 binary curves, the first run of digits for the others). FRP256v1
// is 256 bits, SM2 is 256 bits, and the WAP WTLS curves carry no size in
// their names and so none here).

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

// The five NIST curves keep the ECDSA-P<bits> names every consumer already
// keys on; any other curve is named from the registry. SM2 is its own
// algorithm (GM/T 0003), not a NIST curve.
const NIST_CURVES = {
  "1.2.840.10045.3.1.1": 192,
  "1.3.132.0.33": 224,
  "1.2.840.10045.3.1.7": 256,
  "1.3.132.0.34": 384,
  "1.3.132.0.35": 521,
};
export const SM2_CURVE_OID = "1.2.156.10197.1.301";

let registry;

function loadRegistry() {
  if (registry) {
    return registry;
  }
  registry = new Map();
  try {
    const defs = JSON.parse(
      readFileSync(join(dirNameStr, "data", "cryptography-defs.json"), "utf-8"),
    );
    for (const family of defs.ellipticCurves || []) {
      for (const curve of family.curves || []) {
        if (curve.oid && curve.name && !registry.has(curve.oid)) {
          registry.set(curve.oid, curve.name);
        }
      }
    }
  } catch {
    // Without the registry only the NIST curves and SM2 are named.
  }
  return registry;
}

// The GOST R 34.10-2001 and R 34.10-2012 parameter sets the registry
// carries. Their names state the OID arc and the standard year, not the
// field size, so the size comes from the defining RFCs: the CryptoPro sets
// of RFC 4357 and the 2012-256 set of RFC 7836 are 256-bit curves, and the
// TC26 512-bit sets of RFC 7836 are 512-bit curves.
const GOST_CURVE_BITS = {
  "id-GostR3410-2001-CryptoPro-A-ParamSet": 256,
  "id-GostR3410-2001-CryptoPro-B-ParamSet": 256,
  "id-GostR3410-2001-CryptoPro-C-ParamSet": 256,
  "id-tc26-gost-3410-12-512-paramSetA": 512,
  "id-tc26-gost-3410-12-512-paramSetB": 512,
  "id-tc26-gost-3410-2012-256-paramSetA": 256,
  "id-tc26-gost-3410-2012-512-paramSetC": 512,
};

function bitsFromName(name) {
  if (name === "FRP256v1") {
    return 256;
  }
  if (name.startsWith("wap-wsg-idm-ecid-wtls")) {
    return undefined;
  }
  if (GOST_CURVE_BITS[name] !== undefined) {
    return GOST_CURVE_BITS[name];
  }
  // c2pnb163v1: the `2` of `c2` is the field's base, not its size.
  const digits = /^c2[pto]nb(\d+)/.exec(name) || /\d+/.exec(name);
  return digits ? Number(digits[digits.length - 1]) : undefined;
}

/**
 * Describe the curve a named-curve OID identifies.
 *
 * @param {string} oid curve OID
 * @returns {{name: string, bits: number|undefined, nist: boolean}|undefined}
 *   key name suffix source, field size and whether it is one of the five
 *   NIST prime curves; undefined for an OID outside the registry
 */
export function curveInfo(oid) {
  if (!oid) {
    return undefined;
  }
  if (NIST_CURVES[oid]) {
    return {
      name: `P-${NIST_CURVES[oid]}`,
      bits: NIST_CURVES[oid],
      nist: true,
    };
  }
  if (oid === SM2_CURVE_OID) {
    return { name: "SM2", bits: 256, nist: false };
  }
  const name = loadRegistry().get(oid);
  return name ? { name, bits: bitsFromName(name), nist: false } : undefined;
}
