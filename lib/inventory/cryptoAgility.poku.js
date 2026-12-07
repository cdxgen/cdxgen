import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applyCryptoAgilityProperties } from "./cryptoAgility.js";

const agilityData = JSON.parse(
  readFileSync(join("data", "crypto-agility-providers.json"), "utf-8"),
);

const algorithm = (name, occurrences, extra = {}) => ({
  "bom-ref": extra["bom-ref"] ?? `crypto/algorithm/${name}@oid`,
  type: "cryptographic-asset",
  name,
  cryptoProperties: { assetType: "algorithm" },
  ...(occurrences
    ? {
        evidence: {
          occurrences: occurrences.map((context) => ({
            additionalContext: context,
          })),
        },
      }
    : {}),
  ...extra,
});

const property = (component, name) =>
  component.properties?.find((p) => p.name === name)?.value;

describe("data/crypto-agility-providers.json", () => {
  it("carries lastUpdated, a source and a cited row for every runtime", () => {
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(agilityData.lastUpdated));
    assert.ok(agilityData.source?.url);
    for (const [runtime, row] of Object.entries(agilityData.runtimes)) {
      assert.ok(
        typeof row.source === "string" && row.source.length > 10,
        `${runtime} cites its source`,
      );
      assert.ok(
        row.providerPluggable === true || row.providerPluggable === false,
        `${runtime} states pluggability`,
      );
      assert.ok(row.mechanism, `${runtime} names its mechanism`);
    }
  });
});

describe("applyCryptoAgilityProperties()", () => {
  it("aggregates the occurrence name provenance into the agility kind", () => {
    const component = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
      "nameSource=literal; symbol=crypto.createCipheriv",
    ]);
    const bom = applyCryptoAgilityProperties({
      components: [component],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      "literal",
    );
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:callSites"),
      "2",
    );
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:providerPluggable"),
      undefined,
    );
    const summary = bom.metadata.component.properties;
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:usesTotal").value,
      "1",
    );
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:literalCount").value,
      "1",
    );
  });

  it("records the configuration key a default name reads", () => {
    const component = algorithm("ml-kem-768", [
      "nameSource=default; nameSourceDetail=process.env.KEM_ALGORITHM; symbol=crypto.generateKeyPairSync",
    ]);
    const bom = applyCryptoAgilityProperties({
      components: [component],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      "configuration",
    );
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:configurationKeys"),
      "process.env.KEM_ALGORITHM",
    );
    assert.strictEqual(
      bom.metadata.component.properties.find(
        (p) => p.name === "cdx:crypto:agility:configurationCount",
      ).value,
      "1",
    );
  });

  it("gives a node component the runtime's pluggability from the data file", () => {
    const component = algorithm(
      "aes-256-gcm",
      ["nameSource=constant; symbol=crypto.createCipheriv"],
      {
        properties: [
          { name: "cdx:crypto:sourceLocation", value: "src/cipher.js:4:9" },
          {
            name: "cdx:crypto:sourceType",
            value: "js-ast:node:crypto.createCipheriv",
          },
        ],
      },
    );
    const bom = applyCryptoAgilityProperties({
      components: [component],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:providerPluggable"),
      "false",
    );
  });

  it("keeps multiple kinds in one sorted list", () => {
    const component = algorithm("sha-256", [
      "nameSource=conditional; symbol=crypto.createHash",
      "nameSource=constant; symbol=crypto.createHash",
    ]);
    const bom = applyCryptoAgilityProperties({
      components: [component],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      "conditional,constant",
    );
  });

  it("counts uses no producer could classify, and gives them no kind", () => {
    const atomFlow = algorithm("RSA", undefined, {
      "bom-ref": "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
    });
    const classified = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
    ]);
    const noEvidence = algorithm("mystery", undefined, {
      "bom-ref": "crypto/algorithm/mystery@oid",
    });
    const bom = applyCryptoAgilityProperties({
      components: [atomFlow, classified, noEvidence],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      undefined,
    );
    const summary = bom.metadata.component.properties;
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:unassessedUses").value,
      "2",
    );
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:usesTotal").value,
      "1",
    );
  });

  it("writes no summary when no algorithm use exists", () => {
    const bom = applyCryptoAgilityProperties({
      components: [{ type: "library", name: "left-pad", version: "1.3.0" }],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(bom.metadata.component.properties, undefined);
  });

  it("is idempotent", () => {
    const component = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
    ]);
    const bom = applyCryptoAgilityProperties(
      applyCryptoAgilityProperties({
        components: [component],
        metadata: { component: { name: "app" } },
      }),
    );
    assert.strictEqual(
      bom.components[0].properties.filter((p) =>
        p.name.startsWith("cdx:crypto:agility:"),
      ).length,
      2,
    );
    // usesTotal, callSites, unassessedUses and the literalCount the one
    // literal use earned.
    assert.strictEqual(
      bom.metadata.component.properties.filter((p) =>
        p.name.startsWith("cdx:crypto:agility:"),
      ).length,
      4,
    );
  });
});
