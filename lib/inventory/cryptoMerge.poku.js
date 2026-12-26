import { assert, describe, it } from "poku";

import {
  addCryptoComponents,
  CRYPTO_FUNCTIONS_ORDER,
  downgradeTagverFunctions,
  mergeCryptoAssets,
  mergeOccurrenceContexts,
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
