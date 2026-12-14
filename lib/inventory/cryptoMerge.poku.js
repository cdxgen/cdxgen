import { assert, describe, it } from "poku";

import {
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
