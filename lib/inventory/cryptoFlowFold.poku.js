import { assert, describe, it } from "poku";

import { foldUnsizedFlowAlgorithms } from "./cbomutils.js";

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
    const folded = foldUnsizedFlowAlgorithms(source, flow);
    assert.deepEqual(folded.components, []);
    assert.deepEqual(folded.replaced.get("ECDSA"), ["ECDSA-P256"]);
    assert.deepEqual(folded.replaced.get("ECDH"), ["ECDH-P384"]);
  });

  it("drops an RSA use without the size the source states", () => {
    const sized = [entry("RSA-2048", [3])];
    const { components, replaced } = foldUnsizedFlowAlgorithms(sized, [
      entry("RSA", [3, 7]),
      entry("ECDSA", [3], { cryptoFunctions: ["keygen"] }),
    ]);
    // The RSA key does not stand for an elliptic-curve use of its line.
    assert.deepEqual(
      components.map((c) => [c.name, c.evidence.occurrences[0].line]),
      [
        ["RSA", 7],
        ["ECDSA", 3],
      ],
    );
    assert.equal(replaced.size, 0);
  });

  it("drops a Diffie-Hellman use without the group the source states", () => {
    const { components } = foldUnsizedFlowAlgorithms(
      [entry("FFDH-modp15", [3])],
      [entry("FFDH", [3, 8]), entry("RSA", [3])],
    );
    assert.deepEqual(
      components.map((c) => [c.name, c.evidence.occurrences[0].line]),
      [
        ["FFDH", 8],
        ["RSA", 3],
      ],
    );
  });

  it("keeps what no curve covers", () => {
    const flow = [
      entry("ECDSA", [2, 9], { cryptoFunctions: ["keygen"] }),
      // Another use on the line of an ECDH key is its own finding.
      entry("ECDSA-other", [5], { cryptoFunctions: ["sign"] }),
      entry("ECDSA", [5], { cryptoFunctions: ["sign"] }),
      entry("RSA", [2]),
    ];
    const { components, replaced } = foldUnsizedFlowAlgorithms(source, flow);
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
