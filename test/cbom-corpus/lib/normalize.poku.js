import { assert, describe, it } from "poku";

import { normalizeBom } from "./normalize.js";

const asset = (name, ref, cryptoProperties, extra = {}) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": ref,
  cryptoProperties,
  ...extra,
});

const BOM = {
  components: [
    asset(
      "RSA-2048",
      "alg-rsa",
      {
        assetType: "algorithm",
        oid: "1.2.840.113549.1.1.1",
        algorithmProperties: {
          parameterSetIdentifier: "2048",
          nistQuantumSecurityLevel: 0,
          primitive: "pke",
        },
      },
      {
        properties: [
          { name: "cdx:crypto:sourceType", value: "js-ast:node:crypto.x" },
          { name: "cdx:crypto:sourceLocation", value: "a.js:3:4" },
        ],
        evidence: { occurrences: [{ location: "a.js" }] },
      },
    ),
    asset(
      "key.pem",
      "key",
      {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "private-key",
          size: 2048,
          algorithmRef: "alg-rsa",
        },
      },
      { evidence: { occurrences: [{ location: "./k/key.pem" }] } },
    ),
    asset("MD5", "alg-md5", {
      assetType: "algorithm",
      algorithmProperties: { nistQuantumSecurityLevel: 0, primitive: "hash" },
    }),
    asset(
      "nginx.conf",
      "tls",
      {
        assetType: "protocol",
        protocolProperties: {
          type: "tls",
          version: "1.3",
          cipherSuites: [{ name: "SUITE-A", algorithms: ["alg-aes"] }],
        },
      },
      {
        evidence: {
          occurrences: [
            { location: "nginx.conf", line: 2 },
            { location: "nginx.conf", line: 9 },
          ],
        },
        properties: [
          {
            name: "cdx:crypto:tls:configuredGroups",
            value: "x25519,secp256r1",
          },
          { name: "cdx:crypto:tls:configSource", value: "nginx" },
        ],
      },
    ),
    asset("AES-256-GCM", "alg-aes", {
      assetType: "algorithm",
      algorithmProperties: {},
    }),
    { type: "library", name: "left-pad" },
  ],
};

await describe("normalizeBom", () => {
  const findings = normalizeBom(BOM, { certificateProducer: "trustinspector" });
  const of = (ref) => findings.filter((finding) => finding.ref === ref);

  it("reads only cryptographic assets", () => {
    assert.strictEqual(
      findings.some((finding) => finding.component === "left-pad"),
      false,
    );
  });

  it("takes the line from the source location when an occurrence has none", () => {
    const [rsa] = of("alg-rsa");
    assert.strictEqual(rsa.file, "a.js");
    assert.strictEqual(rsa.line, 3);
    assert.deepStrictEqual(rsa.producers, ["js"]);
  });

  it("keeps a location outside the scanned directory as it is", () => {
    const [finding] = normalizeBom({
      components: [
        {
          type: "cryptographic-asset",
          name: "RSA-2048",
          cryptoProperties: { assetType: "algorithm" },
          evidence: { occurrences: [{ location: "../k/key.pem" }] },
        },
      ],
    });
    assert.strictEqual(finding.file, "../k/key.pem");
  });

  it("names a key by the algorithm it refers to", () => {
    const [key] = of("key");
    assert.strictEqual(key.keyType, "private");
    assert.strictEqual(key.name, "RSA-2048");
    assert.strictEqual(key.size, 2048);
    assert.strictEqual(key.file, "k/key.pem");
  });

  it("does not read a level of 0 as quantum vulnerability of a hash", () => {
    assert.strictEqual(of("alg-md5")[0].quantumVulnerable, undefined);
    assert.strictEqual(of("alg-rsa")[0].quantumVulnerable, true);
  });

  it("lists each configured setting once for a file", () => {
    assert.deepStrictEqual(
      of("tls")
        .map(
          (finding) =>
            `${finding.setting}:${finding.canonical}@${finding.line}`,
        )
        .sort(),
      [
        "cipher-suite:suite-a@2",
        "group:CURVE25519@2",
        "group:P256@2",
        "version:1.3@2",
      ],
    );
  });

  it("places an algorithm a protocol names in the file of the protocol", () => {
    const [aes] = of("alg-aes");
    assert.strictEqual(aes.file, "nginx.conf");
    assert.deepStrictEqual(aes.producers, ["config"]);
  });

  it("places the halves of a hybrid pair in the file of the protocol", () => {
    const algorithm = (ref, primitive) =>
      asset(ref, ref, {
        assetType: "algorithm",
        algorithmProperties: { primitive },
      });
    const findings = normalizeBom({
      components: [
        asset(
          "ipsec",
          "ipsec",
          {
            assetType: "protocol",
            protocolProperties: {
              type: "ipsec",
              relatedCryptographicAssets: [{ type: "algorithm", ref: "pair" }],
            },
          },
          { evidence: { occurrences: [{ location: "swanctl.conf" }] } },
        ),
        algorithm("pair", "combiner"),
        algorithm("x25519", "key-agree"),
        algorithm("other", "key-agree"),
      ],
      dependencies: [{ ref: "pair", dependsOn: ["x25519"] }],
    });
    const fileOf = (ref) => findings.find((entry) => entry.ref === ref)?.file;
    assert.strictEqual(fileOf("x25519"), "swanctl.conf");
    assert.strictEqual(fileOf("other"), undefined);
  });
});

await describe("what an occurrence says about one use", () => {
  const use = (ref, sourceType, contexts, callstack) =>
    asset(
      ref,
      ref,
      { assetType: "algorithm" },
      {
        properties: [{ name: "cdx:crypto:sourceType", value: sourceType }],
        evidence: {
          occurrences: contexts.map((additionalContext) => ({
            location: "a.js",
            line: 1,
            additionalContext,
          })),
          callstack,
        },
      },
    );
  const sourcesOf = (context) =>
    normalizeBom({
      components: [use("MD5", "js-ast:node:crypto.createHash", [context])],
    })[0].sources;

  it("reads how the algorithm was chosen", () => {
    const expected = [
      ["nameSource=runtime-rejected", ["literal"]],
      ["nameSource=constant; primitive=hash", ["constant"]],
      ["nameSource=computed-member", ["conditional"]],
      ["nameSource=default; nameSourceDetail=process.env.A", ["configuration"]],
      ["nameSource=configuration; nameSourceDetail=app.a", ["configuration"]],
      // A default with no named chain is not read from configuration.
      ["nameSource=default", []],
      ["primitive=hash", []],
    ];
    for (const [context, sources] of expected) {
      assert.deepStrictEqual(sourcesOf(context), sources, context);
    }
  });

  it("keeps every source of one line, and the frames", () => {
    const [found] = normalizeBom({
      components: [
        use(
          "MD5",
          "js-ast:node:crypto.createHash",
          ["nameSource=parameter", "nameSource=literal"],
          { frames: [{ function: "handle", fullFilename: "./a.js" }] },
        ),
      ],
    });
    assert.deepStrictEqual(found.sources, ["literal", "parameter"]);
    assert.deepStrictEqual(found.callstack, [
      { function: "handle", file: "a.js" },
    ]);
  });

  it("reads the transition an algorithm states", () => {
    const transitionOf = (properties) => {
      const component = use("SHA-224", "js-ast:node:crypto.createHash", [""]);
      component.properties.push(
        ...Object.entries(properties).map(([name, value]) => ({
          name: `cdx:crypto:pqc:${name}`,
          value,
        })),
      );
      return normalizeBom({ components: [component] })[0].transition;
    };
    assert.deepStrictEqual(
      transitionOf({
        class: "symmetric-112-bit",
        status: "deprecated",
        disallowedAfter: "2030",
      }),
      { status: "deprecated", disallowedAfter: "2030" },
    );
    assert.strictEqual(transitionOf({ class: "x" }), undefined);
  });

  it("credits dosai and the Swift reader with their assets", () => {
    const producers = normalizeBom({
      components: [
        use("SHA-256", "dosai:operation", [""]),
        use("SHA-384", "swift-semantics", [""]),
      ],
    }).map((found) => found.producers);
    assert.deepStrictEqual(producers, [["dosai"], ["swift"]]);
  });
});
