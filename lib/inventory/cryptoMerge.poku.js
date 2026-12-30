import { assert, describe, it } from "poku";

import { mergeCryptoComponentInto } from "./certificates.js";
import {
  addCryptoComponents,
  CRYPTO_FUNCTIONS_ORDER,
  downgradeTagverFunctions,
  mergeCryptoAssets,
  mergeOccurrenceContexts,
  parseSourceLocation,
  rewriteRefs,
  unionOccurrences,
} from "./cryptoMerge.js";

describe("the shared crypto merge helpers", () => {
  it("orders tagver right after tag", () => {
    assert.strictEqual(
      CRYPTO_FUNCTIONS_ORDER.indexOf("tagver"),
      CRYPTO_FUNCTIONS_ORDER.indexOf("tag") + 1,
    );
  });

  it("merges occurrence contexts by key, the first value winning", () => {
    assert.strictEqual(
      mergeOccurrenceContexts(
        "nameSource=literal; cryptoFunction=sign",
        "cryptoFunction=verify; primitive=signature; stray",
      ),
      "nameSource=literal; cryptoFunction=sign; primitive=signature",
    );
    assert.strictEqual(mergeOccurrenceContexts(undefined, ""), undefined);
    assert.deepStrictEqual(
      unionOccurrences([
        { location: "a.js", line: 1, additionalContext: "primitive=mac" },
        { location: "a.js", line: 1, additionalContext: "cryptoFunction=tag" },
      ]).map((occurrence) => occurrence.additionalContext),
      ["primitive=mac; cryptoFunction=tag"],
    );
  });

  it("keeps what each analyzer found about one asset", () => {
    const sighting = (line, properties = []) => ({
      type: "cryptographic-asset",
      name: "RSA-1024",
      "bom-ref": "crypto/algorithm/rsa-1024",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { cryptoFunctions: [`line-${line}`] },
      },
      evidence: { occurrences: [{ location: "App.kt", line }] },
      properties,
    });
    const finding = (value) => ({ name: "cdx:kosi:crypto:finding", value });
    const library = { type: "library", "bom-ref": "pkg:npm/a@1" };
    const known = [library, sighting(3, [finding("weak-cipher")])];
    addCryptoComponents(known, [
      sighting(9, [finding("weak-key"), finding("weak-cipher")]),
      { ...library },
      { ...sighting(4), "bom-ref": "crypto/algorithm/other" },
    ]);
    assert.strictEqual(known.length, 3);
    assert.deepStrictEqual(
      known[1].evidence.occurrences.map(({ line }) => line),
      [3, 9],
    );
    assert.deepStrictEqual(
      known[1].properties.map(({ value }) => value),
      ["weak-cipher", "weak-key"],
    );
    assert.deepStrictEqual(
      known[1].cryptoProperties.algorithmProperties.cryptoFunctions,
      ["line-3"],
    );
    assert.strictEqual(addCryptoComponents(known, undefined), known);
  });

  it("downgrades tagver to tag for a 1.x document", () => {
    assert.deepStrictEqual(downgradeTagverFunctions(["tag", "tagver"]), {
      cryptoFunctions: ["tag"],
      downgraded: true,
    });
    assert.deepStrictEqual(downgradeTagverFunctions(["sign"]), {
      cryptoFunctions: ["sign"],
      downgraded: false,
    });
  });

  // A bom-ref that differs from another only in case merges into it.
  const mergeReferrer = (cryptoProperties) => {
    const algorithm = (ref) => ({
      type: "cryptographic-asset",
      name: "x25519",
      "bom-ref": ref,
      cryptoProperties: { assetType: "algorithm" },
    });
    const referrer = {
      type: "cryptographic-asset",
      name: "referrer",
      "bom-ref": "crypto/referrer",
      cryptoProperties,
    };
    const components = [
      algorithm("crypto/algorithm/x25519@1.3.101.110"),
      algorithm("crypto/algorithm/X25519@1.3.101.110"),
      referrer,
    ];
    const { rewrites } = mergeCryptoAssets(components);
    assert.strictEqual(components.length, 2);
    return { rewrites, cryptoProperties: referrer.cryptoProperties };
  };
  const kept = "crypto/algorithm/x25519@1.3.101.110";
  const lost = "crypto/algorithm/X25519@1.3.101.110";

  it("rewrites a lost bom-ref in both forms of an IKEv2 transform", () => {
    const { rewrites, cryptoProperties } = mergeReferrer({
      assetType: "protocol",
      protocolProperties: {
        type: "ike",
        ikev2TransformTypes: {
          encr: [lost],
          ke: [{ group: 31, algorithm: lost }, { group: 14 }, null],
          esn: true,
        },
      },
    });
    assert.deepStrictEqual(
      cryptoProperties.protocolProperties.ikev2TransformTypes,
      {
        encr: [kept],
        ke: [{ group: 31, algorithm: kept }, { group: 14 }, null],
        esn: true,
      },
    );
    assert.strictEqual(rewrites, 2);
  });

  it("rewrites a lost bom-ref in every relatedCryptographicAssets list", () => {
    for (const [assetType, holder] of [
      ["protocol", "protocolProperties"],
      ["certificate", "certificateProperties"],
      ["related-crypto-material", "relatedCryptoMaterialProperties"],
    ]) {
      const { cryptoProperties } = mergeReferrer({
        assetType,
        [holder]: {
          relatedCryptographicAssets: [{ type: "algorithm", ref: lost }],
        },
      });
      assert.deepStrictEqual(
        cryptoProperties[holder].relatedCryptographicAssets,
        [{ type: "algorithm", ref: kept }],
        holder,
      );
    }
  });

  it("rewrites a lost bom-ref in cryptoRefArray and securedBy", () => {
    assert.deepStrictEqual(
      mergeReferrer({
        assetType: "protocol",
        protocolProperties: { type: "tls", cryptoRefArray: [lost] },
      }).cryptoProperties.protocolProperties.cryptoRefArray,
      [kept],
    );
    assert.deepStrictEqual(
      mergeReferrer({
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "private-key",
          securedBy: { mechanism: "HSM", algorithmRef: lost },
        },
      }).cryptoProperties.relatedCryptoMaterialProperties.securedBy,
      { mechanism: "HSM", algorithmRef: kept },
    );
  });

  it("rewrites a lost bom-ref in a nested component", () => {
    const nested = {
      type: "cryptographic-asset",
      name: "nested",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: { type: "tls", cryptoRefArray: [lost] },
      },
    };
    const holder = { type: "library", name: "holder", components: [nested] };
    assert.strictEqual(rewriteRefs([holder], [], new Map([[lost, kept]])), 1);
    assert.deepStrictEqual(
      nested.cryptoProperties.protocolProperties.cryptoRefArray,
      [kept],
    );
  });
});

describe("the properties of merged sightings", () => {
  const props = (pairs) => pairs.map(([name, value]) => ({ name, value }));
  const sighting = (properties, { places = [], evidence, algorithm } = {}) => ({
    type: "cryptographic-asset",
    name: "RSA",
    "bom-ref": "crypto/algorithm/rsa",
    cryptoProperties: {
      assetType: "algorithm",
      algorithmProperties: { ...algorithm },
    },
    evidence: {
      occurrences: places.map(([location, line]) => ({ location, line })),
      ...evidence,
    },
    properties: props(properties),
  });
  const mergers = {
    mergeCryptoAssets: (first, second) => {
      const components = [first, second];
      mergeCryptoAssets(components);
      return components[0];
    },
    addCryptoComponents: (first, second) =>
      addCryptoComponents([first], [second])[0],
    mergeCryptoComponentInto,
  };
  // The merge of two sightings through every merger and in both orders.
  const eachMerge = (first, second, check, names = Object.keys(mergers)) => {
    for (const name of names) {
      for (const pair of [
        [first, second],
        [second, first],
      ]) {
        const [a, b] = structuredClone(pair);
        check(mergers[name](a, b), name);
      }
    }
  };
  const valuesOf = (component, name) =>
    component.properties
      .filter((property) => property.name === name)
      .map(({ value }) => value)
      .sort();

  it("keeps every value of a property that repeats", () => {
    const names = [
      "cdx:crypto:sourceType",
      "cdx:crypto:tls:configSource",
      "cdx:crypto:sourceLocation",
      "cdx:crypto:divergence",
      "cdx:crypto:primitive",
      "cdx:crypto:padding",
      "cdx:crypto:keyOrigin",
      "cdx:crypto:keyOriginLocation",
      "cdx:crypto:keyEnvironmentVariable",
      "cdx:crypto:keyPath",
      "cdx:crypto:privateKeyEntry",
      "cdx:crypto:trustDomain",
      "cdx:crypto:ssh:principal",
      "cdx:crypto:signs",
      "cdx:sigstore:signingCertificate",
      "cdx:golem:crypto:sourceLocation",
    ];
    eachMerge(
      sighting(names.flatMap((name) => [[name, "a"]])),
      sighting(
        names.flatMap((name) => [
          [name, "a"],
          [name, "b"],
          [name, "c"],
        ]),
      ),
      (merged, merger) => {
        for (const name of names) {
          assert.deepStrictEqual(
            valuesOf(merged, name),
            ["a", "b", "c"],
            `${merger} ${name}`,
          );
        }
      },
    );
  });

  it("keeps one value of a property that states a single fact", () => {
    for (const name of [
      "cdx:crypto:certRole",
      "cdx:crypto:keyScope",
      "cdx:crypto:privateKeyEntries",
      "cdx:crypto:tls:effectiveKeyExchange",
    ]) {
      eachMerge(
        sighting([[name, "a"]]),
        sighting([[name, "b"]]),
        (merged, merger) =>
          assert.strictEqual(valuesOf(merged, name).length, 1, merger + name),
      );
    }
  });

  it("lists the source file of every sighting of an algorithm", () => {
    eachMerge(
      sighting([["internal:SrcFile", "a.js"]]),
      sighting([["internal:SrcFile", "b.js"]]),
      (merged) =>
        assert.deepStrictEqual(valuesOf(merged, "internal:SrcFile"), [
          "a.js",
          "b.js",
        ]),
      ["mergeCryptoAssets", "addCryptoComponents"],
    );
  });

  it("lists a place once when only one sighting states its column", () => {
    const name = "cdx:crypto:sourceLocation";
    eachMerge(
      sighting([
        [name, "a.js:2"],
        [name, "b.js:1"],
      ]),
      sighting([
        [name, "a.js:2:32"],
        [name, "a.js:2:60"],
        [name, "a.js:21:4"],
      ]),
      (merged, merger) =>
        assert.deepStrictEqual(
          valuesOf(merged, name),
          ["a.js:21:4", "a.js:2:32", "a.js:2:60", "b.js:1"],
          merger,
        ),
    );
  });

  it("reads a location from its end, so a path may hold a colon", () => {
    assert.deepStrictEqual(parseSourceLocation("C:\\src\\a.js:2:32"), {
      file: "C:\\src\\a.js",
      line: "2",
      column: "32",
    });
    assert.deepStrictEqual(parseSourceLocation("etc/nginx.conf:7"), {
      file: "etc/nginx.conf",
      line: "7",
      column: undefined,
    });
    assert.deepStrictEqual(parseSourceLocation("bundle.sigstore.json"), {
      file: "bundle.sigstore.json",
      line: undefined,
      column: undefined,
    });
  });

  it("drops a fact about every use when another use lacks it", () => {
    for (const name of ["cdx:crypto:testOnly", "cdx:crypto:composite"]) {
      const stated = sighting([[name, "true"]], { places: [["a.js", 2]] });
      const check = (expected) => (merged, merger) =>
        assert.deepStrictEqual(
          valuesOf(merged, name),
          expected,
          `${merger} ${name}`,
        );
      // Another use, found by a certificate or named by a configuration file.
      eachMerge(stated, sighting([], { places: [["z.crt"]] }), check([]));
      eachMerge(
        stated,
        sighting([["cdx:crypto:sourceLocation", "sshd_config:1"]]),
        check([]),
      );
      // The same use, seen by a second analyzer.
      eachMerge(
        stated,
        sighting([["cdx:crypto:sourceLocation", "a.js:2:9"]], {
          places: [["a.js", 2]],
        }),
        check(["true"]),
      );
    }
  });

  it("joins the routes and the protected data of two analyzers", () => {
    const name = "cdx:crypto:exposedBy";
    eachMerge(
      sighting([[name, "GET /b, POST /a"]]),
      sighting([[name, "GET /b, GET /c"]]),
      (merged, merger) =>
        assert.deepStrictEqual(
          valuesOf(merged, name),
          ["GET /b, GET /c, POST /a"],
          merger,
        ),
    );
  });

  it("names the engine of the call stack that stays, and no other", () => {
    const withStack = (tool) =>
      sighting([[`cdx:${tool}:crypto:callstackEngine`, tool]], {
        evidence: { callstack: { frames: [{ module: tool }] } },
      });
    eachMerge(
      withStack("golem"),
      withStack("atom"),
      (merged) =>
        assert.deepStrictEqual(
          merged.properties.map(({ value }) => value),
          merged.evidence.callstack.frames.map(({ module }) => module),
        ),
      ["mergeCryptoAssets", "addCryptoComponents"],
    );
  });

  it("states a padding only while every use agrees on it", () => {
    const name = "cdx:crypto:padding";
    const check = (structured, listed) => (merged, merger) => {
      const { padding } = merged.cryptoProperties.algorithmProperties;
      assert.strictEqual(padding, structured, merger);
      assert.deepStrictEqual(valuesOf(merged, name), listed, merger);
      assert.deepStrictEqual(valuesOf(merged, "cdx:crypto:divergence"), []);
    };
    const both = ["mergeCryptoAssets", "addCryptoComponents"];
    const oaep = sighting([], { algorithm: { padding: "oaep" } });
    eachMerge(
      sighting([[name, "raw"]], { algorithm: { padding: "raw" } }),
      oaep,
      check(undefined, ["oaep", "raw"]),
      both,
    );
    // The uses of one sighting already differ.
    eachMerge(
      sighting([
        [name, "oaep"],
        [name, "raw"],
      ]),
      oaep,
      check(undefined, ["oaep", "raw"]),
      both,
    );
    eachMerge(
      sighting([[name, "oaep"]], { algorithm: { padding: "oaep" } }),
      oaep,
      check("oaep", ["oaep"]),
      both,
    );
  });

  it("keeps the identity evidence of both sightings", () => {
    const method = (value) => ({
      technique: "source-code-analysis",
      confidence: 1,
      value,
    });
    const identified = (confidence, ...values) =>
      sighting([], {
        evidence: {
          identity: [
            {
              field: "name",
              confidence,
              concludedValue: "RSA",
              methods: values.map(method),
            },
          ],
        },
      });
    const check = (confidence, values) => (merged) => {
      assert.strictEqual(merged.evidence.identity.length, 1);
      const [identity] = merged.evidence.identity;
      assert.strictEqual(identity.confidence, confidence);
      assert.deepStrictEqual(
        identity.methods.map(({ value }) => value).sort(),
        values,
      );
    };
    const names = ["mergeCryptoAssets"];
    const code = identified(0.5, "a.js#2", "b.js#2");
    eachMerge(
      code,
      sighting([], { places: [["z.crt"]] }),
      check(0.5, ["a.js#2", "b.js#2"]),
      names,
    );
    eachMerge(
      code,
      identified(1, "a.js#2", "c.js#2"),
      check(1, ["a.js#2", "b.js#2", "c.js#2"]),
      names,
    );
  });
});
