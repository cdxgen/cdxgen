import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import {
  applyCryptoAgilityProperties,
  recordAlgorithmArgument,
} from "./cryptoAgility.js";
import { mergeCryptoAssets } from "./cryptoMerge.js";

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

const summaryOf = (bom, name) =>
  bom.metadata.component.properties?.find(
    (p) => p.name === `cdx:crypto:agility:${name}`,
  )?.value;

const contextOf = (...records) => {
  const component = algorithm("sha-256");
  const occurrence = { location: "main.go", line: 3 };
  for (const record of records) {
    recordAlgorithmArgument(component, occurrence, record);
  }
  return occurrence.additionalContext;
};

const stated = (kind, key) => ({
  algorithmArgumentKind: kind,
  ...(key === undefined ? {} : { algorithmArgumentKey: key }),
});

describe("written parameter defaults", () => {
  it("counts a default without an environment chain as a parameter", () => {
    const component = {
      type: "cryptographic-asset",
      name: "SHA-256",
      "bom-ref": "crypto/algorithm/sha-256",
      cryptoProperties: { assetType: "algorithm" },
      evidence: {
        occurrences: [
          {
            location: "a.js",
            line: 1,
            additionalContext: "nameSource=default",
          },
        ],
      },
    };
    applyCryptoAgilityProperties({
      metadata: { component: { name: "app" } },
      components: [component],
    });
    assert.ok(
      component.properties.some(({ value }) => value === "parameter"),
      JSON.stringify(component.properties),
    );
    assert.ok(
      !component.properties.some(({ value }) => value === "configuration"),
    );
  });
});

describe("recordAlgorithmArgument()", () => {
  it("writes the known kinds, and the key with configuration only", () => {
    for (const kind of ["literal", "constant", "parameter", "conditional"]) {
      assert.strictEqual(
        contextOf(stated(kind, "IGNORED")),
        `nameSource=${kind}`,
      );
    }
    assert.strictEqual(
      contextOf(stated("configuration", "app.digest")),
      "nameSource=configuration; nameSourceDetail=app.digest",
    );
  });

  it("ignores a record without a known kind", () => {
    for (const record of [{}, stated("unknown"), stated(["literal"]), null]) {
      assert.strictEqual(contextOf(record), undefined);
    }
    const protocol = { cryptoProperties: { assetType: "protocol" } };
    const occurrence = { location: "main.go" };
    recordAlgorithmArgument(protocol, occurrence, stated("literal"));
    assert.strictEqual(occurrence.additionalContext, undefined);
  });

  it("leaves out a key that could not travel in the context", () => {
    for (const key of [
      "A;nameSource=literal",
      "A=B",
      "A,B",
      "A\nB",
      "A\u0000",
      "A\u202eB",
      " A",
      "",
      "A".repeat(257),
      7,
    ]) {
      assert.strictEqual(
        contextOf(stated("configuration", key)),
        "nameSource=configuration",
        JSON.stringify(key),
      );
    }
  });

  it("states nothing two records of one occurrence disagree on", () => {
    const literal = stated("literal");
    const constant = stated("constant");
    assert.strictEqual(contextOf(literal, constant), undefined);
    assert.strictEqual(contextOf(constant, literal, literal), undefined);
    const first = stated("configuration", "A");
    const second = stated("configuration", "B");
    const keyless = stated("configuration");
    assert.strictEqual(
      contextOf(first, second, first),
      "nameSource=configuration",
    );
    assert.strictEqual(
      contextOf(keyless, first, {}),
      "nameSource=configuration; nameSourceDetail=A",
    );
  });
});

describe("agility kinds of the helper reports", () => {
  const facts = () =>
    applyCryptoAgilityProperties({
      components: [
        algorithm("sha-256", [
          "nameSource=configuration; nameSourceDetail=DIGEST",
          "nameSource=computed-member",
          "nameSource=parameter",
        ]),
      ],
      metadata: { component: { name: "app" } },
    });

  it("maps configuration, computed-member and parameter", () => {
    const bom = facts();
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:algorithmSource"),
      "conditional,configuration,parameter",
    );
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:agility:configurationKeys"),
      "DIGEST",
    );
    assert.strictEqual(summaryOf(bom, "conditionalCount"), "1");
    assert.strictEqual(summaryOf(bom, "configurationCount"), "1");
    assert.strictEqual(summaryOf(bom, "parameterCount"), "1");
  });

  const pluggable = (...locations) => {
    const component = algorithm("sha-256", ["nameSource=literal"]);
    component.evidence.occurrences = locations.map((location) => ({
      location,
      additionalContext: "nameSource=literal",
    }));
    applyCryptoAgilityProperties({ components: [component] });
    return property(component, "cdx:crypto:agility:providerPluggable");
  };

  it("answers pluggability for the runtimes of the call sites", () => {
    assert.strictEqual(pluggable("src/App.kt"), "true");
    assert.strictEqual(pluggable("src/App.java"), "true");
    assert.strictEqual(pluggable("main.go"), "false");
    // Rust has no row, and runtimes that differ give no one answer.
    assert.strictEqual(pluggable("src/main.rs"), undefined);
    assert.strictEqual(pluggable("main.go", "src/App.kt"), undefined);
    assert.strictEqual(pluggable("src/main.rs", "src/App.kt"), undefined);
  });

  it("keeps the facts through each spec version and a second run", () => {
    for (const specVersion of [1.5, 1.6, 1.7]) {
      const bom = facts();
      const written = () =>
        JSON.stringify([
          bom.components[0]?.properties,
          bom.metadata.component.properties,
        ]);
      applySpecVersionCompatibility(bom, { specVersion });
      // 1.5 has no cryptographic-asset component, so only the summary stays.
      assert.strictEqual(bom.components.length, specVersion < 1.6 ? 0 : 1);
      const first = written();
      applyCryptoAgilityProperties(bom);
      assert.strictEqual(written(), first, `spec ${specVersion}`);
      assert.strictEqual(summaryOf(bom, "callSites"), "3");
    }
  });

  it("keeps each call site's kind when duplicate components merge", () => {
    const component = (line, context) => ({
      ...algorithm("sha-256"),
      evidence: {
        occurrences: [
          { location: "main.go", line, additionalContext: context },
        ],
      },
    });
    const components = [
      component(3, "nameSource=literal"),
      component(9, "nameSource=configuration; nameSourceDetail=DIGEST"),
    ];
    mergeCryptoAssets(components);
    assert.strictEqual(components.length, 1);
    applyCryptoAgilityProperties({ components });
    assert.strictEqual(
      property(components[0], "cdx:crypto:agility:algorithmSource"),
      "configuration,literal",
    );
    assert.strictEqual(
      property(components[0], "cdx:crypto:agility:callSites"),
      "2",
    );
  });
});
