// The CBOM invariants of issue 4930 section 6, checked against one BOM. The
// contrib/check-cbom-invariants.mjs command line wraps this module, and the
// CBOM test suites call it in process (a child process cannot be started
// the same way on every runtime).
//
//   1. every crypto reference (the reference fields, the
//      relatedCryptographicAssets lists, the protocol cipher suites and the
//      IKEv2 transforms) and every ref in dependencies resolves to a
//      component of the same BOM;
//   2. at most one algorithm component per canonical identity, and no two
//      algorithm components share an OID and a parameter set;
//   3. every algorithm component whose OID is in the shared table
//      (data/crypto-pq-algorithms.json) carries that table's name, family,
//      primitive, parameter set and NIST level; every classical component
//      carries the category its name states (see expectedClassicalLevel);
//   4. every cryptographic-asset component has a bom-ref, and an algorithm
//      asset has an OID.
//
// The classical expectations are written out here from the NIST PQC call
// for proposals (section 4.A.5) and not read from the code that produces the
// levels, so a wrong rule in one place is caught by the other.

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { HYBRID_GROUP_HALVES } from "../inventory/tracedCrypto.js";

const pqTable = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-pq-algorithms.json"), "utf-8"),
);
const PQ_BY_OID = new Map(
  pqTable.algorithms.map((entry) => [entry.oid, entry]),
);

// The category NIST's evaluation criteria give a classical primitive, or
// "unset" where none is stated: 0 for what a quantum computer or a classical
// attack breaks, 1, 3 and 5 for AES key search by key size, 2 and 4 for the
// SHA-256 and SHA-384 collision categories (and 5 for SHA-512 by the same
// reading of the rule). HMAC, KDFs and XOFs have none.
function expectedClassicalLevel(name) {
  if (
    /^(?:RSA|RSASSA|DSA|FFDH|ECDSA|ECDH|ECIES|EdDSA|Ed25519|Ed448|x25519|x448|SM2|ElGamal)/.test(
      name,
    ) ||
    /-RSA$/.test(name) ||
    /^(?:MD2|MD4|MD5|SHA-1|DES|3DES|RC2|RC4)(?:-|$)/.test(name)
  ) {
    return 0;
  }
  const aes = /^(?:AES|ARIA|CAMELLIA)-(128|192|256)(?:-|$)/.exec(name);
  if (aes) {
    return { 128: 1, 192: 3, 256: 5 }[aes[1]];
  }
  const hash = {
    "SHA-256": 2,
    SHA3: { 256: 2, 384: 4, 512: 5 },
    "SHA-384": 4,
    "SHA-512": 5,
  };
  if (name.startsWith("SHA3-")) {
    const digest = hash.SHA3[name.slice(5)];
    return digest ?? "unset";
  }
  return hash[name] ?? "unset";
}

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

function cryptoRefsOfComponent(comp) {
  const refs = [];
  const cryptoProperties = comp?.cryptoProperties;
  if (!cryptoProperties || typeof cryptoProperties !== "object") {
    return refs;
  }
  for (const [parentName, fields] of Object.entries(REF_FIELDS_BY_PARENT)) {
    const parent = cryptoProperties[parentName];
    if (!parent) {
      continue;
    }
    for (const field of fields) {
      if (typeof parent[field] === "string") {
        refs.push(parent[field]);
      }
    }
  }
  const related =
    cryptoProperties.relatedCryptoMaterialProperties
      ?.relatedCryptographicAssets ||
    cryptoProperties.certificateProperties?.relatedCryptographicAssets;
  for (const asset of Array.isArray(related) ? related : []) {
    if (typeof asset?.ref === "string") {
      refs.push(asset.ref);
    }
  }
  const cipherSuites = cryptoProperties.protocolProperties?.cipherSuites;
  for (const suite of Array.isArray(cipherSuites) ? cipherSuites : []) {
    for (const ref of Array.isArray(suite?.algorithms)
      ? suite.algorithms
      : []) {
      if (typeof ref === "string") {
        refs.push(ref);
      }
    }
  }
  const transforms = cryptoProperties.protocolProperties?.ikev2TransformTypes;
  for (const list of transforms && typeof transforms === "object"
    ? Object.values(transforms)
    : []) {
    for (const ref of Array.isArray(list) ? list : []) {
      if (typeof ref === "string") {
        refs.push(ref);
      }
    }
  }
  return refs;
}

function componentIdentityKey(comp) {
  const cryptoProperties = comp.cryptoProperties;
  const algorithmProperties = cryptoProperties.algorithmProperties || {};
  const oid = cryptoProperties.oid;
  const parameterSet =
    algorithmProperties.parameterSetIdentifier ||
    algorithmProperties.ellipticCurve ||
    "";
  return `${oid}|${parameterSet}`;
}

export function checkCbomInvariants(bom, file) {
  const violations = [];
  const components = bom?.components || [];
  const cryptoComponents = components.filter(
    (comp) => comp?.type === "cryptographic-asset",
  );
  const refs = new Set(
    components.map((comp) => comp?.["bom-ref"]).filter(Boolean),
  );
  if (bom?.metadata?.component?.["bom-ref"]) {
    refs.add(bom.metadata.component["bom-ref"]);
  }

  // Invariant 1: every crypto reference resolves.
  for (const comp of cryptoComponents) {
    if (!comp["bom-ref"]) {
      violations.push(
        `${file}: crypto asset ${comp.name} has no bom-ref (invariant 1)`,
      );
      continue;
    }
    for (const ref of cryptoRefsOfComponent(comp)) {
      if (!refs.has(ref)) {
        violations.push(
          `${file}: ${comp["bom-ref"]} references missing component ${ref} (invariant 1)`,
        );
      }
    }
  }
  for (const dep of bom?.dependencies || []) {
    if (typeof dep?.ref === "string" && !refs.has(dep.ref)) {
      violations.push(
        `${file}: dependencies ref does not resolve: ${dep.ref} (invariant 1)`,
      );
    }
    for (const don of dep?.dependsOn || []) {
      if (typeof don === "string" && !refs.has(don)) {
        violations.push(
          `${file}: dependencies.dependsOn of ${dep.ref} does not resolve: ${don} (invariant 1)`,
        );
      }
    }
    for (const don of dep?.provides || []) {
      if (typeof don === "string" && !refs.has(don)) {
        violations.push(
          `${file}: dependencies.provides of ${dep.ref} does not resolve: ${don} (invariant 1)`,
        );
      }
    }
  }

  // Invariant 2: one algorithm component per canonical identity.
  const identityOwners = new Map();
  const refOwners = new Map();
  for (const comp of cryptoComponents) {
    if (comp.cryptoProperties?.assetType !== "algorithm") {
      continue;
    }
    const ref = comp["bom-ref"];
    if (!ref) {
      // counted under invariant 1
      continue;
    }
    if (refOwners.has(ref)) {
      violations.push(
        `${file}: two algorithm components share the bom-ref ${ref} (invariant 2)`,
      );
    }
    refOwners.set(ref, comp.name);
    const key = componentIdentityKey(comp);
    const owner = identityOwners.get(key);
    if (owner) {
      violations.push(
        `${file}: algorithm identities collide on ${key}: ${owner} and ${comp.name} (invariant 2)`,
      );
    } else {
      identityOwners.set(key, comp.name);
    }
  }

  // Invariant 3: the shared table decides the post-quantum fields, and a
  // classical component carries level 0.
  for (const comp of cryptoComponents) {
    if (comp.cryptoProperties?.assetType !== "algorithm") {
      continue;
    }
    const algorithmProperties = comp.cryptoProperties.algorithmProperties || {};
    const oid = comp.cryptoProperties.oid;
    if (!oid) {
      // The combiner of a hybrid TLS group is a pair of algorithms and no
      // OID names the pair. Only a group of that table is excepted.
      if (
        algorithmProperties.primitive === "combiner" &&
        Object.hasOwn(HYBRID_GROUP_HALVES, comp.name)
      ) {
        continue;
      }
      violations.push(
        `${file}: algorithm ${comp.name} has no OID (invariant 4)`,
      );
      continue;
    }
    const pq = PQ_BY_OID.get(oid);
    if (pq) {
      if (comp.name !== pq.name) {
        violations.push(
          `${file}: PQ algorithm for ${oid} is named ${comp.name}, the table says ${pq.name} (invariant 3)`,
        );
      }
      if (pq.family && algorithmProperties.algorithmFamily !== pq.family) {
        violations.push(
          `${file}: ${comp.name} family is ${algorithmProperties.algorithmFamily}, the table says ${pq.family} (invariant 3)`,
        );
      }
      if (pq.primitive && algorithmProperties.primitive !== pq.primitive) {
        violations.push(
          `${file}: ${comp.name} primitive is ${algorithmProperties.primitive}, the table says ${pq.primitive} (invariant 3)`,
        );
      }
      // The stateful hash-based rows (HSS-LMS, XMSS, XMSSMT) carry no
      // parameter set of their own: their OID names the scheme and the
      // signature names the set, so a parameterSetIdentifier that is a key
      // of the row's parameterSets map is a refined identity, not a
      // mismatch (issue 4949).
      const refinedSetValid =
        pq.parameterSets &&
        algorithmProperties.parameterSetIdentifier !== undefined &&
        algorithmProperties.parameterSetIdentifier in pq.parameterSets;
      if (
        !refinedSetValid &&
        algorithmProperties.parameterSetIdentifier !== pq.parameterSet
      ) {
        violations.push(
          `${file}: ${comp.name} parameter set is ${algorithmProperties.parameterSetIdentifier}, the table says ${pq.parameterSet} (invariant 3)`,
        );
      }
      if (pq.nistQuantumSecurityLevel !== undefined) {
        if (
          algorithmProperties.nistQuantumSecurityLevel !==
          pq.nistQuantumSecurityLevel
        ) {
          violations.push(
            `${file}: ${comp.name} level is ${algorithmProperties.nistQuantumSecurityLevel}, the table says ${pq.nistQuantumSecurityLevel} (invariant 3)`,
          );
        }
      } else if (pq.parameterSets) {
        // A stateful hash-based identity: the row itself carries no level,
        // and the level is the set's, when the identity names one (NIST IR
        // 8547 final, Table 3: a category by hash function). A set the
        // table lists decides; a component that names no set must carry
        // none.
        const set =
          algorithmProperties.parameterSetIdentifier !== undefined
            ? pq.parameterSets[algorithmProperties.parameterSetIdentifier]
            : undefined;
        const expected = set?.nistQuantumSecurityLevel;
        if (algorithmProperties.nistQuantumSecurityLevel !== expected) {
          violations.push(
            `${file}: ${comp.name} level is ${algorithmProperties.nistQuantumSecurityLevel}, the table says ${expected} for ${algorithmProperties.parameterSetIdentifier ?? "the scheme without a set"} (invariant 3)`,
          );
        }
      } else if (algorithmProperties.nistQuantumSecurityLevel !== undefined) {
        violations.push(
          `${file}: ${comp.name} states a NIST category a standard does not assign (composite rows carry none) (invariant 3)`,
        );
      }
    } else {
      const expected = expectedClassicalLevel(comp.name);
      const actual = algorithmProperties.nistQuantumSecurityLevel;
      if (expected === "unset" ? actual !== undefined : actual !== expected) {
        violations.push(
          `${file}: classical algorithm ${comp.name} carries level ${actual}, expected ${expected} (invariant 3)`,
        );
      }
    }
  }

  return violations;
}
