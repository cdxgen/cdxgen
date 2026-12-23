import { assert, describe, it } from "poku";

import { foldCurvelessFlowAlgorithms } from "./cbomutils.js";

const entry = (name, lines, algorithmProperties = {}) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": name,
  cryptoProperties: { assetType: "algorithm", algorithmProperties },
  evidence: { occurrences: lines.map((line) => ({ location: "a.js", line })) },
});

describe("flow entries beside source entries", () => {
  const source = [
    entry("ECDSA-P256", [2], { ellipticCurve: "nist/P-256" }),
    entry("ECDH-P384", [5], { ellipticCurve: "nist/P-384" }),
  ];

  it("drops a curve-less repeat of a named curve", () => {
    const flow = [
      entry("ECDSA", [2], { cryptoFunctions: ["keygen"] }),
      // A flow reads ECDSA from the curve name of an ECDH key.
      entry("ECDH", [5], { cryptoFunctions: ["sign"] }),
    ];
    const folded = foldCurvelessFlowAlgorithms(source, flow);
    assert.deepEqual(folded.components, []);
    assert.deepEqual(folded.replaced.get("ECDSA"), ["ECDSA-P256"]);
    assert.deepEqual(folded.replaced.get("ECDH"), ["ECDH-P384"]);
  });

  it("keeps what no curve covers", () => {
    const flow = [
      entry("ECDSA", [2, 9], { cryptoFunctions: ["keygen"] }),
      // Another use on the line of an ECDH key is its own finding.
      entry("ECDSA-other", [5], { cryptoFunctions: ["sign"] }),
      entry("ECDSA", [5], { cryptoFunctions: ["sign"] }),
      entry("RSA", [2]),
    ];
    const { components, replaced } = foldCurvelessFlowAlgorithms(source, flow);
    assert.deepEqual(
      components.map((c) => [
        c.name,
        c.evidence.occurrences.map((o) => o.line),
      ]),
      [
        ["ECDSA", [9]],
        ["ECDSA-other", [5]],
        ["ECDSA", [5]],
        ["RSA", [2]],
      ],
    );
    assert.equal(replaced.size, 0);
  });
});
