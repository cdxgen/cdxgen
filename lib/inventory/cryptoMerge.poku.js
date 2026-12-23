import { assert, describe, it } from "poku";

import {
  addCryptoComponents,
  CRYPTO_FUNCTIONS_ORDER,
  downgradeTagverFunctions,
  mergeOccurrenceContexts,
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
});
