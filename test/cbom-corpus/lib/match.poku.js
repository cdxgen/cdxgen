import { assert, describe, it } from "poku";

import { differences, matchFindings, violates } from "./match.js";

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

  it("recognises a finding a case forbids", () => {
    assert.strictEqual(
      violates({ name: "rsa-2048", file: "a.js" }, finding()),
      true,
    );
    assert.strictEqual(violates({ name: "MD5" }, finding()), false);
  });
});
