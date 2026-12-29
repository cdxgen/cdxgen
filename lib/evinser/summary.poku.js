import { assert, describe, it } from "poku";

import { countEvidence, evidenceFacts } from "./summary.js";

const library = { type: "library" };
const used = { type: "library", evidence: { occurrences: [{}] } };
const run = {
  tool: "atom",
  toolMs: 1500,
  elapsedMs: 2000,
  output: "bom.evinse.json",
};

await describe("countEvidence()", async () => {
  await it("leaves cryptographic assets out", () => {
    assert.deepStrictEqual(
      countEvidence({
        components: [used, library, { type: "cryptographic-asset" }],
      }),
      { total: 2, withEvidence: 1 },
    );
  });
});

await describe("evidenceFacts()", async () => {
  await it("gives the share of components with evidence", () => {
    const facts = evidenceFacts({
      ...run,
      bomJson: { components: [used, library] },
      sliceArtefacts: {},
    });
    assert.strictEqual(facts.outcome, "ok");
    assert.strictEqual(
      facts.headline,
      "Evidence of use for 1 of 2 components (50%), atom ran for 1.5s",
    );
    assert.strictEqual(facts.figures.length, 2);
  });

  await it("names why there is no evidence", () => {
    const facts = evidenceFacts({
      ...run,
      bomJson: { components: [library] },
      sliceArtefacts: {},
    });
    assert.strictEqual(facts.outcome, "empty");
    assert.match(facts.headline, /nothing atom reported matches/);
  });

  await it("reports a failed atom as a failure", () => {
    const facts = evidenceFacts({
      ...run,
      bomJson: { components: [library] },
      sliceArtefacts: { atomFailures: { js: "no-evidence" } },
    });
    assert.strictEqual(facts.outcome, "failed");
    assert.strictEqual(
      facts.headline,
      "No evidence of use: atom failed to analyse the sources for js",
    );
  });
});
