import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "./managedBom.js";

const FIXTURE_DIR = join("test", "data", "cbom-pq-grid");
const CERTS_DIR = join("test", "data", "cbom-pq-mixed", "certs");
const manifest = JSON.parse(
  readFileSync(join(FIXTURE_DIR, "manifest.json"), "utf-8"),
);

const collect = async (dir) => {
  const bom = await createCryptoCertsBom(dir, { specVersion: 1.7 });
  return bom?.bomJson?.components || [];
};

const algorithmsOf = (components) =>
  components.filter((comp) => comp.cryptoProperties?.assetType === "algorithm");

describe("cbom-pq-grid: the reporter's totals, in fields a policy can read", () => {
  const files = readdirSync(FIXTURE_DIR)
    .filter((name) => !name.startsWith(".") && name !== "manifest.json")
    .sort();

  it("the manifest covers every committed file", () => {
    for (const file of files) {
      assert.ok(manifest.files[file], `${file} is in the manifest`);
    }
  });

  it("scanned alone, every running file carries the level in a field", async () => {
    let withLevel = 0;
    let running = 0;
    for (const file of files) {
      const entry = manifest.files[file];
      const components = await collect(join(FIXTURE_DIR, file));
      const algorithms = algorithmsOf(components);
      if (entry.nodeRuns) {
        running++;
        assert.strictEqual(algorithms.length, 1, `${file}: one algorithm`);
        const algorithm = algorithms[0];
        assert.strictEqual(algorithm.name, entry.expected.name, file);
        assert.strictEqual(
          algorithm.cryptoProperties.oid,
          entry.expected.oid,
          file,
        );
        const algorithmProperties =
          algorithm.cryptoProperties.algorithmProperties;
        assert.strictEqual(
          algorithmProperties.nistQuantumSecurityLevel,
          entry.expected.nistQuantumSecurityLevel,
          `${file}: the level is in a field`,
        );
        assert.strictEqual(
          algorithmProperties.parameterSetIdentifier,
          entry.expected.parameterSetIdentifier,
          file,
        );
        withLevel++;
      } else {
        // A file the runtime refused is still recorded. A refusal caused by
        // the spelling (an upper-case Node type string) carries the
        // runtime-rejected provenance; one caused by the key data (a
        // raw-seed import of a set the format does not take) carries the
        // spelling's own provenance, and the canonical identity either way.
        assert.strictEqual(algorithms.length, 1, `${file}: one algorithm`);
        assert.strictEqual(algorithms[0].name, entry.expected.name, file);
        const nameSource = (algorithms[0].properties || []).find(
          (property) => property.name === "cdx:crypto:nameSource",
        );
        if (entry.spelling === "upperCase") {
          assert.strictEqual(
            nameSource?.value,
            "runtime-rejected",
            `${file}: ${JSON.stringify(algorithms[0].properties)}`,
          );
        }
      }
    }
    // The reporter's terms: of the files the runtime accepts, how many have
    // the right level in a field. The fixture's answer is all of them.
    assert.strictEqual(
      withLevel,
      running,
      "every running file states the level",
    );
    assert.ok(running > 30, `enough running files: ${running}`);
  });

  it("scanned with the certificates, the entries merge and stay right", async () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-pq-grid-"));
    try {
      // All grid files plus the same-set certificates of every set, the
      // reporter's "scanned with the certificates" scenario.
      for (const file of files) {
        cpSync(join(FIXTURE_DIR, file), join(work, file), { recursive: true });
      }
      for (const cert of readdirSync(CERTS_DIR)) {
        if (cert.endsWith(".crt") || cert.endsWith(".pem")) {
          cpSync(join(CERTS_DIR, cert), join(work, cert));
        }
      }
      const components = await collect(work);
      const algorithms = algorithmsOf(components);
      const byRef = new Map(algorithms.map((a) => [a["bom-ref"], a]));
      // One component per canonical identity: no two share a bom-ref.
      assert.strictEqual(byRef.size, algorithms.length);
      // The identity the lab files name survives the merge with the
      // certificates: family, parameter set and level together.
      for (const file of files) {
        const entry = manifest.files[file];
        const algorithm = byRef.get(
          `crypto/algorithm/${entry.expected.name}@${entry.expected.oid}`,
        );
        assert.ok(algorithm, `${file}: the merged entry exists`);
        const algorithmProperties =
          algorithm.cryptoProperties.algorithmProperties;
        assert.strictEqual(
          algorithmProperties.nistQuantumSecurityLevel,
          entry.expected.nistQuantumSecurityLevel,
          file,
        );
        assert.strictEqual(
          algorithmProperties.algorithmFamily,
          entry.expected.algorithmFamily,
          file,
        );
      }
      // No key entry points at a component that is not there.
      const checker = spawnSync(
        process.execPath,
        [join("contrib", "check-cbom-invariants.mjs"), "--quiet", "-"],
        {
          encoding: "utf-8",
          input: JSON.stringify({ components }),
          timeout: 120000,
        },
      );
      assert.strictEqual(checker.status, 0, checker.stdout || checker.stderr);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
