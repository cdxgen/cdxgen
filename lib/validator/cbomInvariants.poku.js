// The invariant checker has to accept cdxgen's own stateful hash-based
// output (issue 4949): an HSS-LMS, XMSS or XMSSMT detection refines the
// scheme row with the parameter set the signature names, and the level the
// component carries is the set's, from NIST IR 8547 Table 3 (issue 5043).
// SP 800-208 itself assigns no category, so the scheme row without a set
// carries no level to compare.

import { assert, describe, it } from "poku";

import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import { checkCbomInvariants } from "./cbomInvariants.js";

const statefulComponent = (oid, name) => {
  const identity = canonicalAlgorithm({ oid, name });
  assert.ok(identity, "the identity resolves");
  return {
    type: "cryptographic-asset",
    name: identity.name,
    "bom-ref": identity.bomRef,
    cryptoProperties: {
      assetType: "algorithm",
      oid: identity.oid,
      algorithmProperties: {
        ...(identity.algorithmFamily
          ? { algorithmFamily: identity.algorithmFamily }
          : {}),
        ...(identity.parameterSetIdentifier
          ? { parameterSetIdentifier: identity.parameterSetIdentifier }
          : {}),
        ...(identity.primitive ? { primitive: identity.primitive } : {}),
        ...(identity.nistQuantumSecurityLevel !== undefined
          ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
          : {}),
      },
    },
    properties: [],
  };
};

describe("cbom invariants for the stateful hash-based schemes (#4949)", () => {
  it("accepts a refined HSS-LMS identity with the set's level", () => {
    const components = [
      statefulComponent("1.2.840.113549.1.9.16.3.17", "LMS_SHA256_M32_H10"),
    ];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.deepStrictEqual(violations, []);
  });

  it("accepts a bare scheme row and an LM-OTS set name", () => {
    for (const [oid, name] of [
      ["1.2.840.113549.1.9.16.3.17", undefined],
      ["1.2.840.113549.1.9.16.3.17", "LMOTS_SHA256_N32_W8"],
      ["1.3.6.1.5.5.7.6.34", "XMSS-SHA2_10_256"],
      ["1.3.6.1.5.5.7.6.35", "XMSSMT-SHAKE256_20/2_192"],
    ]) {
      const components = [statefulComponent(oid, name)];
      const violations = checkCbomInvariants({ components }, "stateful");
      assert.deepStrictEqual(violations, [], `${name ?? oid}`);
    }
  });

  it("still rejects a set name the scheme row does not list", () => {
    // The RFC 8391 sets SP 800-208 does not approve stay invalid: a
    // producer that states such a set on an XMSS component is flagged.
    const components = [
      {
        type: "cryptographic-asset",
        name: "XMSS",
        "bom-ref":
          "crypto/algorithm/XMSS@1.3.6.1.5.5.7.6.34-XMSS-SHA512_10_512",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.3.6.1.5.5.7.6.34",
          algorithmProperties: {
            algorithmFamily: "XMSS",
            parameterSetIdentifier: "XMSS-SHA512_10_512",
            primitive: "signature",
          },
        },
        properties: [],
      },
    ];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.strictEqual(violations.length, 1);
    assert.match(violations[0], /parameter set/);
  });

  it("rejects a level that is not the set's", () => {
    const identity = canonicalAlgorithm({
      oid: "1.2.840.113549.1.9.16.3.17",
      name: "LMS_SHA256_M32_H10",
    });
    const components = [
      {
        type: "cryptographic-asset",
        name: identity.name,
        "bom-ref": identity.bomRef,
        cryptoProperties: {
          assetType: "algorithm",
          oid: identity.oid,
          algorithmProperties: {
            algorithmFamily: identity.algorithmFamily,
            parameterSetIdentifier: identity.parameterSetIdentifier,
            primitive: identity.primitive,
            nistQuantumSecurityLevel: 3,
          },
        },
        properties: [],
      },
    ];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.strictEqual(violations.length, 1);
    assert.match(violations[0], /invariant 3/);
  });

  it("rejects a level on the scheme row, which names no set", () => {
    const components = [
      {
        type: "cryptographic-asset",
        name: "HSS-LMS",
        "bom-ref": "crypto/algorithm/HSS-LMS@1.2.840.113549.1.9.16.3.17",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.9.16.3.17",
          algorithmProperties: {
            algorithmFamily: "LMS",
            primitive: "signature",
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [],
      },
    ];
    const violations = checkCbomInvariants({ components }, "stateful");
    assert.strictEqual(violations.length, 1);
    assert.match(violations[0], /invariant 3/);
  });
});

describe("checkCbomInvariants() references (invariant 1)", () => {
  const missing = "crypto/algorithm/missing";
  const check = (cryptoProperties) =>
    checkCbomInvariants(
      {
        components: [
          {
            type: "cryptographic-asset",
            name: "referrer",
            "bom-ref": "crypto/referrer",
            cryptoProperties,
          },
        ],
      },
      "refs",
    );

  it("reports a missing component in every place a reference can stand", () => {
    for (const [holder, value] of [
      [
        "protocolProperties",
        { ikev2TransformTypes: { ke: [{ group: 31, algorithm: missing }] } },
      ],
      ["protocolProperties", { ikev2TransformTypes: { ke: [missing] } }],
      [
        "protocolProperties",
        { relatedCryptographicAssets: [{ type: "algorithm", ref: missing }] },
      ],
      ["protocolProperties", { cryptoRefArray: [missing] }],
      ["protocolProperties", { cipherSuites: [{ algorithms: [missing] }] }],
      [
        "relatedCryptoMaterialProperties",
        { securedBy: { algorithmRef: missing } },
      ],
      ["relatedCryptoMaterialProperties", { algorithmRef: missing }],
    ]) {
      assert.deepStrictEqual(
        check({ [holder]: value }),
        [
          `refs: crypto/referrer references missing component ${missing} (invariant 1)`,
        ],
        JSON.stringify(value),
      );
    }
  });

  it("reads nested components, as referrers and as targets", () => {
    const violations = (ref) =>
      checkCbomInvariants(
        {
          components: [
            {
              type: "library",
              name: "holder",
              components: [
                { type: "data", name: "target", "bom-ref": "target" },
                {
                  type: "cryptographic-asset",
                  name: "referrer",
                  "bom-ref": "crypto/referrer",
                  cryptoProperties: {
                    protocolProperties: { cryptoRefArray: [ref] },
                  },
                },
              ],
            },
          ],
        },
        "refs",
      );
    assert.deepStrictEqual(violations("target"), []);
    assert.strictEqual(violations(missing).length, 1);
  });

  it("accepts IKEv2 transforms that name no algorithm", () => {
    assert.deepStrictEqual(
      check({
        assetType: "protocol",
        protocolProperties: {
          ikev2TransformTypes: { ke: [{ group: 14 }, null], esn: true },
        },
      }),
      [],
    );
  });
});

describe("checkCbomInvariants() algorithms without an OID (invariant 4)", () => {
  const unsized = (name, sourceType) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/algorithm/${name}@${name}`,
    cryptoProperties: { assetType: "algorithm", algorithmProperties: {} },
    properties: [{ name: "cdx:crypto:sourceType", value: sourceType }],
  });

  it("accepts a known algorithm of the JavaScript source scan", () => {
    const components = [unsized("AES-GCM", "js-ast:webcrypto.encrypt")];
    assert.deepStrictEqual(checkCbomInvariants({ components }, "js"), []);
  });

  it("rejects an unknown name, another spelling and another producer", () => {
    for (const component of [
      unsized("nosuchalg", "js-ast:node:crypto.createHash"),
      unsized("aes-gcm", "js-ast:webcrypto.encrypt"),
      unsized("AES-GCM", "config:nginx"),
    ]) {
      const violations = checkCbomInvariants({ components: [component] }, "js");
      assert.strictEqual(violations.length, 1, component.name);
      assert.ok(violations[0].includes("has no OID"));
    }
  });
});
