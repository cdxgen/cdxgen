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
    // Each call site is one use, so two literal calls are two uses.
    const summary = bom.metadata.component.properties;
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:usesTotal").value,
      "2",
    );
    assert.strictEqual(
      summary.find((p) => p.name === "cdx:crypto:agility:literalCount").value,
      "2",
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
      // Node.js loads OpenSSL providers through its OpenSSL configuration.
      "true",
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
    // An atom flow records where the algorithm is used but not how its name
    // was written; a certificate's signature algorithm has no occurrence
    // and is not a use at all.
    const atomFlow = algorithm("RSA", [undefined, undefined], {
      "bom-ref": "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
    });
    const classified = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
    ]);
    const certificateAlgorithm = algorithm("SHA256-RSA", undefined, {
      "bom-ref": "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
    });
    const bom = applyCryptoAgilityProperties({
      components: [atomFlow, classified, certificateAlgorithm],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      undefined,
    );
    assert.strictEqual(
      property(bom.components[2], "cdx:crypto:agility:algorithmSource"),
      undefined,
    );
    const summary = bom.metadata.component.properties;
    const value = (name) => summary.find((p) => p.name === name)?.value;
    assert.strictEqual(value("cdx:crypto:agility:unassessedUses"), "2");
    assert.strictEqual(value("cdx:crypto:agility:callSites"), "1");
    assert.strictEqual(value("cdx:crypto:agility:usesTotal"), "3");
  });

  it("counts only occurrences with name provenance as call sites", () => {
    const component = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
      "primitive=ae",
      undefined,
      "nameSource=unsettled",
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
      "1",
    );
    const summary = bom.metadata.component.properties;
    const value = (name) => summary.find((p) => p.name === name)?.value;
    assert.strictEqual(value("cdx:crypto:agility:literalCount"), "1");
    assert.strictEqual(value("cdx:crypto:agility:unassessedUses"), "3");
    assert.strictEqual(value("cdx:crypto:agility:usesTotal"), "4");
    assert.ok(
      Number(value("cdx:crypto:agility:usesTotal")) >=
        Number(value("cdx:crypto:agility:unassessedUses")),
    );
  });

  it("reads algorithm components nested under other components", () => {
    const nested = algorithm("sha-256", [
      "nameSource=constant; symbol=crypto.createHash",
    ]);
    const bom = applyCryptoAgilityProperties({
      components: [
        {
          type: "library",
          name: "lib",
          version: "1.0.0",
          components: [nested],
        },
      ],
      metadata: { component: { name: "app" } },
    });
    assert.strictEqual(
      property(nested, "cdx:crypto:agility:algorithmSource"),
      "constant",
    );
    assert.strictEqual(
      bom.metadata.component.properties.find(
        (p) => p.name === "cdx:crypto:agility:constantCount",
      )?.value,
      "1",
    );
  });

  it("recomputes the summary when it runs again over added components", () => {
    const first = algorithm("aes-256-gcm", [
      "nameSource=literal; symbol=crypto.createCipheriv",
    ]);
    const bom = applyCryptoAgilityProperties({
      components: [first],
      metadata: { component: { name: "app" } },
    });
    bom.components.push(
      algorithm("RSA", [undefined], {
        "bom-ref": "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
      }),
      algorithm("sha-256", ["nameSource=constant; symbol=crypto.createHash"]),
    );
    applyCryptoAgilityProperties(bom);
    const summary = bom.metadata.component.properties;
    const values = (name) =>
      summary.filter((p) => p.name === name).map((p) => p.value);
    assert.deepStrictEqual(values("cdx:crypto:agility:usesTotal"), ["3"]);
    assert.deepStrictEqual(values("cdx:crypto:agility:callSites"), ["2"]);
    assert.deepStrictEqual(values("cdx:crypto:agility:unassessedUses"), ["1"]);
    assert.deepStrictEqual(values("cdx:crypto:agility:literalCount"), ["1"]);
    assert.deepStrictEqual(values("cdx:crypto:agility:constantCount"), ["1"]);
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
