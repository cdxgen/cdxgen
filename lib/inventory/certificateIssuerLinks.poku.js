// Issuer links are checked over the raw TBS bytes, so they do not depend on
// which signature algorithms the runtime's X509Certificate can verify. Over
// the nonconformant lab, with no plugin, every certificate must link to the
// same issuers the plugin's recorded report lists.

import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import { certRecordFromDer, linkFallbackIssuers } from "./certificates.js";

const LAB = resolve("test", "data", "cbom-nonconformant");
const SINGLE = join(LAB, "single");
const REPORT = JSON.parse(
  readFileSync(join(LAB, "plugin-reports", "trustinspector-fix.json"), "utf-8"),
);

describe("linkFallbackIssuers() over the lab", () => {
  const records = readdirSync(SINGLE)
    .filter((name) => name.endsWith(".der"))
    .sort()
    .map((name) =>
      certRecordFromDer(readFileSync(join(SINGLE, name)), {
        location: `/single/${name}`,
      }),
    );
  linkFallbackIssuers(records);
  const mine = new Map();
  for (const record of records) {
    if (record?.certSha256) {
      mine.set(record.certSha256, record);
    }
  }
  const plugin = new Map();
  for (const material of REPORT.materials) {
    if (material.kind === "certificate" && Array.isArray(material.issuers)) {
      plugin.set(material.certSha256, [...material.issuers].sort());
    }
  }

  it("links the same certificates to the same issuers as the plugin", () => {
    let linked = 0;
    for (const [sha, issuers] of plugin) {
      const record = mine.get(sha);
      if (!record) {
        continue;
      }
      assert.deepStrictEqual(
        [...(record.issuers || [])].sort(),
        issuers,
        `issuers of ${record.name}`,
      );
      if (issuers.length) {
        linked++;
      }
    }
    // Every lab certificate except the self-signed ones is signed by lab-ca.
    assert.ok(linked >= 80, `${linked} certificates linked to an issuer`);
  });

  it("links nothing the plugin does not link", () => {
    for (const [sha, record] of mine) {
      if (!plugin.has(sha)) {
        continue;
      }
      assert.strictEqual(
        (record.issuers || []).length > 0,
        plugin.get(sha).length > 0,
        record.name,
      );
    }
  });
});
