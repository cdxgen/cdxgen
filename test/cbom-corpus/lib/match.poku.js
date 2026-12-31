import { assert, describe, it } from "poku";

import { differences, factsOf, matchFindings, violates } from "./match.js";
import { canonicalCurve } from "./names.js";

const label = (id, fields) => ({
  id,
  kind: "algorithm",
  name: "RSA-2048",
  file: "a.js",
  line: 3,
  ...fields,
});

const finding = (fields) => ({
  kind: "algorithm",
  name: "RSA-2048",
  canonical: "RSA2048",
  file: "a.js",
  line: 3,
  functions: [],
  producers: ["js"],
  ...fields,
});

await describe("matchFindings", () => {
  it("matches an exact finding", () => {
    const { matches, missed, extra } = matchFindings([label("a")], [finding()]);
    assert.strictEqual(matches[0].differences.length, 0);
    assert.deepStrictEqual([missed, extra], [[], []]);
  });

  it("reports a wrong size apart from a miss", () => {
    const { matches, missed } = matchFindings(
      [label("a", { parameterSet: "2048" })],
      [
        finding({
          name: "RSA-3072",
          canonical: "RSA3072",
          parameterSet: "3072",
        }),
      ],
    );
    assert.strictEqual(missed.length, 0);
    assert.deepStrictEqual(matches[0].differences, [
      "name: expected RSA2048, found RSA3072",
      "parameterSet: expected 2048, found 3072",
    ]);
  });

  it("reports a wrong line and a missing location", () => {
    assert.deepStrictEqual(differences(label("a"), finding({ line: 4 })), [
      "line: expected 3, found 4",
    ]);
    assert.deepStrictEqual(
      differences(label("a"), finding({ file: undefined, line: undefined })),
      ["file: expected a.js, found none", "line: expected 3, found none"],
    );
  });

  it("never lets one finding satisfy two labels", () => {
    const { matches, missed } = matchFindings(
      [label("a"), label("b")],
      [finding()],
    );
    assert.strictEqual(matches.length, 1);
    assert.strictEqual(missed.length, 1);
  });

  it("leaves a second copy of a finding over", () => {
    const { extra } = matchFindings([label("a")], [finding(), finding()]);
    assert.strictEqual(extra.length, 1);
  });

  it("keeps the exact finding for the label it fits", () => {
    const { matches } = matchFindings(
      [label("a", { line: undefined }), label("b", { line: 3 })],
      [finding({ line: 3 }), finding({ line: 7 })],
    );
    assert.deepStrictEqual(
      matches.map((match) => [match.label.id, match.differences.length]),
      [
        ["a", 0],
        ["b", 0],
      ],
    );
  });

  it("does not take a signature algorithm for the key algorithm", () => {
    const { missed, extra } = matchFindings(
      [label("a")],
      [finding({ name: "SHA256-RSA", canonical: "RSASHA256" })],
    );
    assert.deepStrictEqual([missed.length, extra.length], [1, 1]);
  });

  it("accepts ECDSA for a key whose file does not say what it is for", () => {
    assert.deepStrictEqual(
      differences(
        label("a", { name: "EC-P256" }),
        finding({ name: "ECDSA-P256", canonical: "ECDSAP256" }),
      ),
      [],
    );
  });

  it("reports a size that the source does not state", () => {
    assert.deepStrictEqual(
      differences(
        {
          ...label("a"),
          kind: "key",
          keyType: "private",
          name: "RSA",
          size: null,
        },
        {
          ...finding(),
          kind: "key",
          keyType: "private",
          name: "RSA",
          canonical: "RSA",
          size: 2048,
        },
      ),
      ["size: expected null, found 2048"],
    );
  });

  it("gives an optional label nothing a required one wants", () => {
    const { matches, missed } = matchFindings(
      [label("optional", { optional: true }), label("required")],
      [finding()],
    );
    assert.strictEqual(matches[0].label.id, "required");
    assert.strictEqual(missed.length, 0);
  });

  it("compares a binary curve under its NIST and its SECG name", () => {
    const curve = label("a", { name: "EC-K409", curve: "K-409" });
    const named = (name) =>
      differences(curve, finding({ name, curve: canonicalCurve("sect409k1") }));
    assert.deepStrictEqual(named("ECDSA-sect409k1"), []);
    assert.deepStrictEqual(named("EC-K-409"), []);
    assert.strictEqual(named("ECDSA-sect571k1").length, 1);
  });

  it("recognises a finding a case forbids", () => {
    assert.strictEqual(
      violates({ name: "rsa-2048", file: "a.js" }, finding()),
      true,
    );
    assert.strictEqual(violates({ name: "MD5" }, finding()), false);
  });
});

await describe("factsOf", () => {
  const source = label("a", { source: "conditional" });
  const stack = label("a", {
    callstack: { function: "digestUpload", file: "src/App.java" },
  });
  const frames = [
    { function: "fingerprint", file: "tmp/src/App.java" },
    { function: "demo.App.digestUpload(HttpExchange)", file: "tmp/src/App.java" },
  ];
  const judged = (target, found) => factsOf(target, found)[0];

  it("judges how the algorithm was chosen", () => {
    assert.strictEqual(
      judged(source, finding({ sources: ["conditional"] })).correct,
      true,
    );
    for (const sources of [["constant"], ["conditional", "literal"], []]) {
      assert.strictEqual(judged(source, finding({ sources })).correct, false);
    }
    assert.strictEqual(judged(source, undefined).found, undefined);
  });

  it("wants one frame to name the entry function and its file", () => {
    assert.strictEqual(
      judged(stack, finding({ callstack: frames })).correct,
      true,
    );
    assert.strictEqual(
      judged(stack, finding({ callstack: [frames[0]] })).correct,
      false,
    );
    // The function in another file is not the entry.
    assert.strictEqual(
      judged(
        stack,
        finding({
          callstack: [{ function: "digestUpload", file: "other/App.java" }],
        }),
      ).correct,
      false,
    );
    assert.strictEqual(
      judged(stack, finding({ callstack: [] })).found,
      undefined,
    );
  });

  it("judges the status and both years of a transition", () => {
    const target = label("a", {
      transition: { status: "deprecated", disallowedAfter: "2027" },
    });
    const stated = (transition) => judged(target, finding({ transition }));
    assert.strictEqual(
      stated({ status: "deprecated", disallowedAfter: "2027" }).correct,
      true,
    );
    for (const transition of [
      { status: "acceptable", disallowedAfter: "2027" },
      { status: "deprecated", disallowedAfter: "2032" },
      // A year the label leaves out must not be stated.
      {
        status: "deprecated",
        deprecatedAfter: "2028",
        disallowedAfter: "2027",
      },
      { disallowedAfter: "2027" },
      { status: "deprecated" },
    ]) {
      assert.strictEqual(stated(transition).correct, false);
    }
    assert.strictEqual(stated(undefined).found, undefined);
    assert.strictEqual(judged(target, undefined).found, undefined);
  });

  it("scores nothing for a label that states no fact", () => {
    assert.deepStrictEqual(
      factsOf(label("a"), finding({ sources: ["literal"] })),
      [],
    );
  });

  it("leaves the match of the asset alone", () => {
    const { matches } = matchFindings([source], [finding({ sources: [] })]);
    assert.deepStrictEqual(matches[0].differences, []);
  });
});
