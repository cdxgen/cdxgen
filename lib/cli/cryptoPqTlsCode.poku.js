import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "./managedBom.js";

const FIXTURE_DIR = join("test", "data", "cbom-pq-tls-code", "tls-cases");

const collect = async (dir) => {
  const bom = await createCryptoCertsBom(dir, { specVersion: 1.7 });
  return bom?.bomJson?.components || [];
};

const PQ_TLS_GROUPS = [
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "MLKEM512",
  "MLKEM768",
  "MLKEM1024",
];

describe("cbom-pq-tls-code: every case yields its group setting", () => {
  const cases = readdirSync(FIXTURE_DIR).sort();
  it("the fixture holds the six groups times nine shapes plus controls", () => {
    assert.strictEqual(cases.length, 57);
  });

  for (const caseName of cases) {
    it(caseName, async () => {
      const components = await collect(join(FIXTURE_DIR, caseName));
      const protocols = components.filter(
        (comp) => comp.cryptoProperties?.assetType === "protocol",
      );
      const [group, shape] = caseName.split("-");
      const isControl = caseName.startsWith("control-");
      if (isControl) {
        // The library default records nothing; the classical list and the
        // env-driven value still produce one protocol component each.
        if (shape === "auto") {
          assert.strictEqual(protocols.length, 0, "auto records nothing");
          return;
        }
      }
      assert.strictEqual(
        protocols.length,
        1,
        `one protocol component: ${JSON.stringify(protocols.map((p) => p["bom-ref"]))}`,
      );
      const protocol = protocols[0];
      const configuredGroups = protocol.properties.find(
        (property) => property.name === "cdx:crypto:tls:configuredGroups",
      )?.value;
      assert.ok(configuredGroups, "the case names its groups");
      if (isControl) {
        // The names keep the normalization the config-file reader uses.
        assert.strictEqual(
          configuredGroups,
          shape === "env" ? "MLKEM768" : "x25519,secp256r1",
        );
        return;
      }
      assert.strictEqual(configuredGroups.includes(group), true);
      const hybridPq = protocol.properties.find(
        (property) => property.name === "cdx:crypto:tls:configuredHybridPq",
      )?.value;
      assert.strictEqual(
        hybridPq,
        PQ_TLS_GROUPS.includes(group) ? "true" : "false",
      );
    });
  }
});

describe("cbom-pq-tls-code: the invariants hold", () => {
  it("every scanned case passes the invariant checker", async () => {
    for (const caseName of readdirSync(FIXTURE_DIR).sort()) {
      const components = await collect(join(FIXTURE_DIR, caseName));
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
        `${caseName}: ${checker.stdout || checker.stderr}`,
      );
    }
  });
});
