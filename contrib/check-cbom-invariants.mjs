#!/usr/bin/env node
// Checks the CBOM invariants of issue 4930 section 6 against one BOM:
//
//   1. every crypto reference (the reference fields, the
//      relatedCryptographicAssets lists, the protocol cipher suites and the
//      IKEv2 transforms) and every `crypto/` ref in dependencies resolves to
//      a component of the same BOM;
//   2. at most one algorithm component per canonical identity, and no two
//      algorithm components share an OID and a parameter set;
//   3. every algorithm component whose OID is in the shared table
//      (data/crypto-pq-algorithms.json) carries that table's name, family,
//      primitive, parameter set and NIST level; every classical component
//      carries level 0;
//   4. every cryptographic-asset component has a bom-ref, and an algorithm
//      asset has an OID.
//
// Usage: node contrib/check-cbom-invariants.mjs <bom.json> [...]
// Exits non-zero when any invariant is violated; prints one line per
// violation. Pass --quiet to print a summary only.

import { readFileSync } from "node:fs";

import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const pqTable = JSON.parse(
  readFileSync(join(repoRoot, "data", "crypto-pq-algorithms.json"), "utf-8"),
);
const PQ_BY_OID = new Map(pqTable.algorithms.map((entry) => [entry.oid, entry]));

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
    for (const ref of Array.isArray(suite?.algorithms) ? suite.algorithms : []) {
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

function checkBom(bom, file, quiet) {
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
    if (
      typeof dep?.ref === "string" &&
      dep.ref.startsWith("crypto/") &&
      !refs.has(dep.ref)
    ) {
      violations.push(
        `${file}: dependencies ref does not resolve: ${dep.ref} (invariant 1)`,
      );
    }
    for (const don of dep?.dependsOn || []) {
      if (typeof don === "string" && don.startsWith("crypto/") && !refs.has(don)) {
        violations.push(
          `${file}: dependencies.dependsOn of ${dep.ref} does not resolve: ${don} (invariant 1)`,
        );
      }
    }
    for (const don of dep?.provides || []) {
      if (typeof don === "string" && don.startsWith("crypto/") && !refs.has(don)) {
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
      if (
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
      } else if (algorithmProperties.nistQuantumSecurityLevel !== undefined) {
        violations.push(
          `${file}: composite ${comp.name} states a level a standard does not assign (invariant 3)`,
        );
      }
    } else if (algorithmProperties.nistQuantumSecurityLevel !== 0) {
      violations.push(
        `${file}: classical algorithm ${comp.name} carries level ${algorithmProperties.nistQuantumSecurityLevel}, expected 0 (invariant 3)`,
      );
    }
  }

  if (!quiet) {
    for (const violation of violations) {
      console.log(violation);
    }
  }
  return violations;
}

function main() {
  const args = process.argv.slice(2).filter((arg) => arg !== "--quiet");
  const quiet = process.argv.includes("--quiet");
  if (!args.length) {
    console.log("usage: node contrib/check-cbom-invariants.mjs <bom.json> [...]");
    process.exit(2);
  }
  let total = 0;
  let files = 0;
  for (const file of args) {
    let bom;
    try {
      bom = JSON.parse(
        file === "-" ? readFileSync(0, "utf-8") : readFileSync(file, "utf-8"),
      );
    } catch (error) {
      console.log(`${file}: unreadable (${error.message})`);
      total++;
      continue;
    }
    files++;
    total += checkBom(bom, file, quiet).length;
  }
  const summary = `${files} BOM(s) checked, ${total} violation(s)`;
  if (quiet) {
    console.log(summary);
  } else {
    console.log(summary);
  }
  process.exit(total ? 1 : 0);
}

main();
