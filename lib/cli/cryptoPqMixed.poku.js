import { execFileSync, spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "./managedBom.js";

const FIXTURE_DIR = join("test", "data", "cbom-pq-mixed");
const manifest = JSON.parse(
  readFileSync(join(FIXTURE_DIR, "manifest.json"), "utf-8"),
);

const collect = async (dir) => {
  const bom = await createCryptoCertsBom(dir, {
    specVersion: 1.7,
    evidence: true,
  });
  return bom?.bomJson?.components || [];
};

// The manifest is JSON, so undefined fields drop out of it; describe the
// component the same way before comparing.
const describeAlgorithm = (comp) =>
  JSON.parse(
    JSON.stringify({
      name: comp.name,
      oid: comp.cryptoProperties?.oid,
      algorithmFamily:
        comp.cryptoProperties?.algorithmProperties?.algorithmFamily,
      primitive: comp.cryptoProperties?.algorithmProperties?.primitive,
      parameterSetIdentifier:
        comp.cryptoProperties?.algorithmProperties?.parameterSetIdentifier,
      nistQuantumSecurityLevel:
        comp.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel,
      cryptoFunctions:
        comp.cryptoProperties?.algorithmProperties?.cryptoFunctions,
    }),
  );

const folderPath = (key) =>
  join(
    FIXTURE_DIR,
    key.slice(key.indexOf("cbom-pq-mixed/") + "cbom-pq-mixed/".length),
  );

describe("cbom-pq-mixed: every folder matches its manifest entry", () => {
  const keys = Object.keys(manifest.folders).sort();
  it("the manifest covers every folder of the fixture", () => {
    for (const family of ["ml-dsa", "ml-kem", "slh-dsa", "classical"]) {
      const onDisk = readdirSync(join(FIXTURE_DIR, family)).sort();
      const inManifest = keys
        .filter((key) => key.includes(`/${family}/`))
        .map((key) => key.split("/").pop());
      assert.deepStrictEqual(onDisk, inManifest);
    }
  });

  for (const key of keys) {
    it(key, async () => {
      const components = await collect(folderPath(key));
      const algorithms = components
        .filter((comp) => comp.cryptoProperties?.assetType === "algorithm")
        .map(describeAlgorithm)
        .sort((left, right) =>
          String(left.name).localeCompare(String(right.name)),
        );
      const expected = manifest.folders[key];
      assert.deepStrictEqual(algorithms, expected.algorithms);
      const certificates = components.filter(
        (comp) => comp.cryptoProperties?.assetType === "certificate",
      ).length;
      assert.strictEqual(certificates, expected.certificates, "certificates");
    });
  }
});

describe("cbom-pq-mixed: the invariants hold", () => {
  it("every folder's BOM passes the invariant checker", async () => {
    for (const key of Object.keys(manifest.folders).sort()) {
      const components = await collect(folderPath(key));
      const checker = spawnSync(
        process.execPath,
        [join("contrib", "check-cbom-invariants.mjs"), "--quiet", "-"],
        {
          encoding: "utf-8",
          input: JSON.stringify({ components }),
          timeout: 60000,
        },
      );
      assert.strictEqual(
        checker.status,
        0,
        `${key}: ${checker.stdout || checker.stderr}`,
      );
    }
  });

  it("two runs of one folder give byte-identical crypto components", async () => {
    const key = "test/data/cbom-pq-mixed/ml-dsa-65-everything";
    const first = await collect(folderPath(key));
    const second = await collect(folderPath(key));
    assert.deepStrictEqual(
      JSON.stringify(first),
      JSON.stringify(second),
      "deterministic",
    );
  });

  it("the Node oracle still accepts every set the fixtures call", () => {
    // The oracle is Node by name: under an alternative runtime (poku's
    // POKU_RUNTIME=bun) process.execPath is that runtime, whose own PQ
    // acceptance is a different fact.
    const nodeBin = process.env.NODE_BIN || "node";
    for (const [set, oracle] of Object.entries(manifest.sets)) {
      assert.strictEqual(oracle.nodeKeyType, set);
      const run = spawnSync(
        nodeBin,
        [
          "-e",
          `const { generateKeyPairSync } = require('node:crypto');
generateKeyPairSync(${JSON.stringify(set)});`,
        ],
        { encoding: "utf-8", timeout: 30000 },
      );
      assert.strictEqual(run.status, 0, `${set}: the runtime refused the call`);
    }
  });
});
