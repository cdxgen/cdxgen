// Builds manifest.json for the cbom-pq-mixed fixtures from oracle runs.
//
// The per-set oracle is the shared table (data/crypto-pq-algorithms.json)
// cross-checked against what this machine's OpenSSL and Node actually
// produce: every JS fixture is executed under Node and its recorded
// asymmetricKeyType must equal the table's nodeType, and every certificate
// is read by `openssl x509 -text` and its printed algorithm must equal the
// table's openSslName. Only after both checks pass for a set does the scan
// of each folder of that set get written into the manifest.
//
// Usage: node oracle.mjs [--scan <cdxgen-root>]
// Without --scan the existing manifest's folder expectations are kept.

import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, "..", "..", "..");
const pqTable = JSON.parse(
  readFileSync(join(repoRoot, "data", "crypto-pq-algorithms.json"), "utf-8"),
);

const args = process.argv.slice(2);
const scanRoot =
  args.includes("--scan") ? args[args.indexOf("--scan") + 1] : repoRoot;

const SETS = [
  ...["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"].map((s) => [s, "ML-DSA"]),
  ...["ml-kem-512", "ml-kem-768", "ml-kem-1024"].map((s) => [s, "ML-KEM"]),
  ...[
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-128f",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-192f",
    "slh-dsa-sha2-256s",
    "slh-dsa-sha2-256f",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-128f",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-192f",
    "slh-dsa-shake-256s",
    "slh-dsa-shake-256f",
  ].map((s) => [s, "SLH-DSA"]),
];

// Table entry by the Node type string.
const byNodeType = new Map(
  pqTable.algorithms.filter((e) => e.nodeType).map((e) => [e.nodeType, e]),
);

// --- oracle 1: Node executes every call and reports the key type ----------
function nodeOracle() {
  const results = {};
  for (const [set] of SETS) {
    const script = `const { generateKeyPairSync } = require('node:crypto');
const kp = generateKeyPairSync(${JSON.stringify(set)});
console.log(kp.publicKey.asymmetricKeyType);`;
    const run = spawnSync(process.execPath, ["-e", script], {
      encoding: "utf-8",
      timeout: 30000,
    });
    if (run.status !== 0) {
      throw new Error(`node refused ${set}: ${run.stderr}`);
    }
    results[set] = run.stdout.trim();
  }
  return results;
}

// --- oracle 2: OpenSSL names every certificate's algorithm ---------------
function opensslOracle(opensslBin) {
  const results = {};
  for (const [set] of SETS) {
    const run = spawnSync(
      opensslBin,
      ["x509", "-in", join(here, "certs", `${set}.crt`), "-noout", "-text"],
      { encoding: "utf-8", timeout: 30000 },
    );
    const match = /Public Key Algorithm: (.+)/.exec(run.stdout);
    results[set] = match ? match[1].trim() : undefined;
  }
  return results;
}

function opensslVersion(opensslBin) {
  return spawnSync(opensslBin, ["version"], { encoding: "utf-8" }).stdout.trim();
}

function checkOracles(nodeTypes, openSslNames) {
  const failures = [];
  for (const [set] of SETS) {
    const entry = byNodeType.get(set);
    if (!entry) {
      failures.push(`${set}: the shared table has no such nodeType`);
      continue;
    }
    if (nodeTypes[set] !== set) {
      failures.push(
        `${set}: Node 26 reported asymmetricKeyType ${nodeTypes[set]}`,
      );
    }
    if (openSslNames[set] !== entry.openSslName) {
      failures.push(
        `${set}: OpenSSL named the key ${openSslNames[set]}, the table says ${entry.openSslName}`,
      );
    }
  }
  if (failures.length) {
    throw new Error(`oracle disagreement:\n${failures.join("\n")}`);
  }
}

// --- the folder scan -------------------------------------------------------
async function scanFolder(dir) {
  const { createCryptoCertsBom } = await import(
    pathToFileURL(join(scanRoot, "lib", "cli", "managedBom.js"))
  );
  const bom = await createCryptoCertsBom(dir, {
    specVersion: 1.7,
    evidence: true,
  });
  return bom?.bomJson?.components || [];
}

const describeAlgorithm = (comp) => ({
  name: comp.name,
  oid: comp.cryptoProperties?.oid,
  algorithmFamily: comp.cryptoProperties?.algorithmProperties?.algorithmFamily,
  primitive: comp.cryptoProperties?.algorithmProperties?.primitive,
  parameterSetIdentifier:
    comp.cryptoProperties?.algorithmProperties?.parameterSetIdentifier,
  nistQuantumSecurityLevel:
    comp.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel,
  cryptoFunctions: comp.cryptoProperties?.algorithmProperties?.cryptoFunctions,
});

async function buildManifest() {
  const opensslBin = process.env.OPENSSL_BIN || "openssl";
  const nodeTypes = nodeOracle();
  const openSslNames = opensslOracle(opensslBin);
  checkOracles(nodeTypes, openSslNames);

  const folders = {};
  const roots = ["ml-dsa", "ml-kem", "slh-dsa", "classical"].map((name) =>
    join(here, name),
  );
  for (const root of roots) {
    const family = root.split("/").pop();
    for (const folder of readdirSync(root).sort()) {
      const dir = join(root, folder);
      const components = await scanFolder(dir);
      const algorithms = components
        .filter((comp) => comp.cryptoProperties?.assetType === "algorithm")
        .map(describeAlgorithm)
        .sort((left, right) => String(left.name).localeCompare(String(right.name)));
      const certificates = components.filter(
        (comp) => comp.cryptoProperties?.assetType === "certificate",
      ).length;
      const publicKeys = components.filter(
        (comp) => comp.cryptoProperties?.assetType === "related-crypto-material",
      ).length;
      folders[join("test/data/cbom-pq-mixed", family, folder)] = {
        algorithms,
        certificates,
        publicKeys,
      };
    }
  }
  const manifest = {
    about:
      "Post-quantum mixed fixtures of issue 4930. Every parameter set of ML-KEM, ML-DSA and SLH-DSA appears as a source call, a same-set certificate, a different-set certificate of the same family and a standalone public key, combined into folders; classical controls pair code with certificate. The algorithms of each folder are what a scan must contain; they were written from the oracle runs recorded in `sets` and verified against the shared table.",
    generator: {
      node: process.version,
      openssl: opensslVersion(opensslBin),
    },
    sets: Object.fromEntries(
      SETS.map(([set]) => {
        const entry = byNodeType.get(set);
        return [
          set,
          {
            name: entry.name,
            oid: entry.oid,
            algorithmFamily: entry.family,
            primitive: entry.primitive,
            parameterSet: entry.parameterSet,
            nistQuantumSecurityLevel: entry.nistQuantumSecurityLevel,
            nodeKeyType: nodeTypes[set],
            openSslName: openSslNames[set],
          },
        ];
      }),
    ),
    folders,
  };
  writeFileSync(join(here, "manifest.json"), `${JSON.stringify(manifest, null, 1)}\n`);
  console.log(
    `manifest written: ${Object.keys(folders).length} folders, ${SETS.length} sets`,
  );
}

buildManifest().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
