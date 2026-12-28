import { assert, describe, it } from "poku";

import { loadBomForAnalysis } from "../../inventory/cyclonedx20.js";
import { validateBom } from "../../validator/bomValidator.js";
import {
  applySpecVersionCompatibility,
  collectFieldPaths,
  collectLeafValues,
  diffMissingLeafPaths,
  diffMissingLeafValues,
  diffRemovedFieldPaths,
} from "./specVersionCompat.js";

const buildBom = () => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  version: 1,
  citations: [{ timestamp: "2026-01-01T00:00:00Z", note: "generated" }],
  metadata: {
    component: { "bom-ref": "root", type: "application", name: "app" },
    distributionConstraints: [{ description: "internal only" }],
  },
  components: [
    {
      "bom-ref": "a@1",
      type: "library",
      name: "a",
      version: "1",
      isExternal: true,
      tags: ["runtime"],
      evidence: {
        identity: [
          { field: "purl", confidence: 1, concludedValue: "pkg:npm/a@1" },
          { field: "name", confidence: 0.5 },
        ],
      },
    },
    { "bom-ref": "b@1", type: "library", name: "b", version: "1" },
  ],
  dependencies: [
    { ref: "root", dependsOn: ["a@1"] },
    { ref: "a@1", provides: ["b@1"] },
  ],
});

describe("specVersionCompat", () => {
  it("collapses evidence identity to a single object below 1.6", () => {
    const bomJson = applySpecVersionCompatibility(buildBom(), {
      specVersion: "1.5",
    });
    const identity = bomJson.components[0].evidence.identity;
    assert.strictEqual(Array.isArray(identity), false);
    assert.strictEqual(identity.field, "purl");
    // concludedValue arrived in 1.6 alongside the array form.
    assert.strictEqual(identity.concludedValue, undefined);
  });

  it("keeps evidence identity as an array at 1.6 and above", () => {
    const bomJson = applySpecVersionCompatibility(buildBom(), {
      specVersion: "1.6",
    });
    assert.strictEqual(
      Array.isArray(bomJson.components[0].evidence.identity),
      true,
    );
  });

  it("strips version-only fields and rewrites the spec version", () => {
    const bomJson = applySpecVersionCompatibility(buildBom(), {
      specVersion: "1.6",
    });
    assert.strictEqual(bomJson.specVersion, "1.6");
    assert.strictEqual(bomJson.citations, undefined);
    assert.strictEqual(bomJson.metadata.distributionConstraints, undefined);
    assert.strictEqual(bomJson.components[0].isExternal, undefined);
    // tags and provides are 1.6 additions, so they survive a 1.6 target.
    assert.deepStrictEqual(bomJson.components[0].tags, ["runtime"]);
    assert.deepStrictEqual(bomJson.dependencies[1].provides, ["b@1"]);
  });

  it("strips 1.6 additions when targeting 1.5", () => {
    const bomJson = applySpecVersionCompatibility(buildBom(), {
      specVersion: "1.5",
    });
    assert.strictEqual(bomJson.components[0].tags, undefined);
    assert.strictEqual(bomJson.dependencies[1].provides, undefined);
  });

  it("keeps 1.7 crypto facts in the shapes 1.6 can carry", () => {
    const bomJson = applySpecVersionCompatibility(
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: [
          {
            type: "cryptographic-asset",
            name: "EC",
            cryptoProperties: {
              assetType: "algorithm",
              algorithmProperties: {
                primitive: "key-wrap",
                algorithmFamily: "EC",
                ellipticCurve: "secg/secp256r1",
              },
            },
          },
          {
            type: "cryptographic-asset",
            name: "DTLSv1.2",
            cryptoProperties: {
              assetType: "protocol",
              protocolProperties: { type: "dtls", version: "1.2" },
            },
          },
        ],
      },
      { specVersion: "1.6" },
    );
    const [ec, dtls] = bomJson.components;
    assert.deepStrictEqual(ec.cryptoProperties.algorithmProperties, {
      primitive: "other",
      curve: "secp256r1",
    });
    assert.deepStrictEqual(dtls.cryptoProperties.protocolProperties, {
      type: "other",
      version: "1.2",
    });
  });

  it("leaves out the 1.7 members of a cipher suite and an IKEv2 transform", async () => {
    const protocol = (name, protocolProperties) => ({
      type: "cryptographic-asset",
      name,
      cryptoProperties: { assetType: "protocol", protocolProperties },
    });
    const build = () => ({
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        protocol("TLS", {
          type: "tls",
          cipherSuites: [
            {
              name: "TLS_AES_128_GCM_SHA256",
              algorithms: ["crypto/aes"],
              tlsGroups: ["x25519"],
              tlsSignatureSchemes: ["ed25519"],
            },
          ],
        }),
        {
          type: "library",
          name: "holder",
          components: [
            protocol("IKE", {
              type: "ike",
              ikev2TransformTypes: {
                encr: [{ name: "e", algorithm: "crypto/aes" }],
                ke: [{ group: 14 }],
                prf: ["crypto/prf"],
                esn: true,
              },
            }),
          ],
        },
        {
          type: "cryptographic-asset",
          name: "AES",
          "bom-ref": "crypto/aes",
          cryptoProperties: { assetType: "algorithm" },
        },
        {
          type: "cryptographic-asset",
          name: "PRF",
          "bom-ref": "crypto/prf",
          cryptoProperties: { assetType: "algorithm" },
        },
      ],
    });
    assert.strictEqual(await validateBom(build(), { deep: false }), true);
    const at16 = applySpecVersionCompatibility(build(), { specVersion: "1.6" });
    assert.strictEqual(await validateBom(at16, { deep: false }), true);
    const [tls, holder] = at16.components;
    assert.deepStrictEqual(
      tls.cryptoProperties.protocolProperties.cipherSuites,
      [{ name: "TLS_AES_128_GCM_SHA256", algorithms: ["crypto/aes"] }],
    );
    assert.deepStrictEqual(
      holder.components[0].cryptoProperties.protocolProperties
        .ikev2TransformTypes,
      { encr: ["crypto/aes"], prf: ["crypto/prf"], esn: true },
    );
    const at17 = applySpecVersionCompatibility(build(), { specVersion: "1.7" });
    assert.deepStrictEqual(at17.components, build().components);
  });

  it("leaves no empty list behind for reference hashes it removes", () => {
    const at16 = applySpecVersionCompatibility(
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        components: [
          {
            type: "library",
            name: "a",
            externalReferences: [
              {
                type: "distribution",
                url: "https://example.com/a.whl",
                hashes: [{ alg: "Streebog-256", content: "a".repeat(64) }],
              },
            ],
          },
        ],
      },
      { specVersion: "1.6" },
    );
    assert.ok(!("hashes" in at16.components[0].externalReferences[0]));
  });

  it("leaves out what 1.7 added to licenses, references, hashes and certificates", async () => {
    const hash = (alg) => ({ alg, content: "a".repeat(64) });
    const at16 = applySpecVersionCompatibility(
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: [
          {
            type: "library",
            name: "mixed",
            hashes: [hash("Streebog-256"), hash("SHA-256")],
            licenses: [
              { license: { id: "MIT" } },
              { expression: "MIT OR Apache-2.0" },
            ],
            externalReferences: [
              {
                type: "patent",
                url: "https://example.com/p",
                properties: [{ name: "a", value: "b" }],
              },
            ],
          },
          {
            type: "library",
            name: "single",
            licenses: [
              {
                expression: "MIT",
                expressionDetails: [{ licenseIdentifier: "MIT" }],
              },
            ],
          },
          {
            type: "cryptographic-asset",
            name: "leaf",
            cryptoProperties: {
              assetType: "certificate",
              certificateProperties: {
                subjectName: "CN=leaf",
                certificateState: [{ state: "active" }],
                creationDate: "2026-01-01T00:00:00Z",
              },
            },
          },
        ],
      },
      { specVersion: "1.6" },
    );
    assert.strictEqual(await validateBom(at16, { deep: false }), true);
    const [mixed, single, leaf] = at16.components;
    assert.deepStrictEqual(mixed, {
      type: "library",
      name: "mixed",
      hashes: [hash("SHA-256")],
      licenses: [
        { license: { id: "MIT" } },
        { license: { name: "MIT OR Apache-2.0" } },
      ],
      externalReferences: [{ type: "other", url: "https://example.com/p" }],
    });
    assert.deepStrictEqual(single.licenses, [{ expression: "MIT" }]);
    assert.deepStrictEqual(leaf.cryptoProperties.certificateProperties, {
      subjectName: "CN=leaf",
    });
  });

  it("downgrades tagver to tag at 1.x with a loss-note property, keeps it at 2.0 (#5036)", () => {
    const build = () => ({
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        {
          type: "cryptographic-asset",
          name: "HMAC-SHA-256",
          "bom-ref": "crypto/algorithm/HMAC-SHA-256@1.2.840.113549.2.9",
          cryptoProperties: {
            assetType: "algorithm",
            oid: "1.2.840.113549.2.9",
            algorithmProperties: {
              primitive: "mac",
              cryptoFunctions: ["tag", "tagver"],
            },
          },
          properties: [],
        },
      ],
    });
    const at17 = applySpecVersionCompatibility(build(), {
      specVersion: "1.7",
    });
    assert.deepEqual(
      at17.components[0].cryptoProperties.algorithmProperties.cryptoFunctions,
      ["tag"],
    );
    assert.ok(
      at17.components[0].properties.some(
        (p) =>
          p.name === "cdx:crypto:tagverDowngradedToTag" && p.value === "true",
      ),
    );
    const at20 = applySpecVersionCompatibility(build(), {
      specVersion: "2.0",
    });
    assert.deepEqual(
      at20.components[0].cryptoProperties.algorithmProperties.cryptoFunctions,
      ["tag", "tagver"],
    );
    assert.ok(
      !at20.components[0].properties.some(
        (p) => p.name === "cdx:crypto:tagverDowngradedToTag",
      ),
    );
  });

  it("moves protocol relatedCryptographicAssets to cryptoRefArray at 1.6 (review B1)", () => {
    const bomJson = applySpecVersionCompatibility(
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: [
          {
            type: "cryptographic-asset",
            name: "nginx.conf",
            "bom-ref": "crypto/protocol/tls-config/%2Fetc%2Fnginx%2Fnginx.conf",
            cryptoProperties: {
              assetType: "protocol",
              protocolProperties: {
                type: "tls",
                version: "1.0",
                cipherSuites: [
                  {
                    name: "DES-CBC3-SHA",
                    algorithms: [
                      "crypto/algorithm/3DES-CBC@1.2.840.113549.3.7",
                    ],
                  },
                ],
                relatedCryptographicAssets: [
                  {
                    type: "algorithm",
                    ref: "crypto/algorithm/3DES-CBC@1.2.840.113549.3.7",
                  },
                ],
              },
            },
          },
        ],
      },
      { specVersion: "1.6" },
    );
    const pp = bomJson.components[0].cryptoProperties.protocolProperties;
    assert.strictEqual(pp.relatedCryptographicAssets, undefined);
    assert.deepStrictEqual(pp.cryptoRefArray, [
      "crypto/algorithm/3DES-CBC@1.2.840.113549.3.7",
    ]);
  });

  it("leaves a BOM alone when the spec version is malformed", () => {
    const bomJson = applySpecVersionCompatibility(buildBom(), {
      specVersion: "not-a-version",
    });
    assert.strictEqual(bomJson.specVersion, "1.7");
    assert.ok(bomJson.citations);
  });

  it("collects field paths without array positions", () => {
    const paths = collectFieldPaths({
      components: [{ name: "a" }, { name: "b", purl: "pkg:npm/b" }],
    });
    assert.strictEqual(paths.has("components.name"), true);
    assert.strictEqual(paths.has("components.purl"), true);
    assert.strictEqual(paths.has("components[0].name"), false);
  });

  it("reports the field paths a downgrade removed", () => {
    const sourceBomJson = buildBom();
    const removed = diffRemovedFieldPaths(
      sourceBomJson,
      applySpecVersionCompatibility(buildBom(), { specVersion: "1.6" }),
    );
    assert.strictEqual(removed.includes("citations"), true);
    assert.strictEqual(removed.includes("components.isExternal"), true);
    // A field both versions define is never reported.
    assert.strictEqual(removed.includes("components.purl"), false);
    assert.strictEqual(removed.includes("components.name"), false);
  });

  it("reports nothing when the target keeps every field", () => {
    assert.deepStrictEqual(
      diffRemovedFieldPaths(
        buildBom(),
        applySpecVersionCompatibility(buildBom(), { specVersion: "1.7" }),
      ),
      [],
    );
  });

  it("bounds the length of a field path and still tells long paths apart", () => {
    // V8 hashes a string of more than 16383 characters by its length alone.
    const longName = "n".repeat(17000);
    const withMembers = (...members) => ({
      components: [
        { [longName]: Object.fromEntries(members.map((name) => [name, 0])) },
      ],
    });
    const paths = collectFieldPaths(withMembers("m1", "m2"));
    assert.strictEqual(paths.size, 4);
    for (const path of paths) {
      assert.ok(path.length <= 1024);
      assert.ok(path.startsWith("components"));
    }
    const removed = diffRemovedFieldPaths(
      withMembers("m1", "m2"),
      withMembers("m1"),
    );
    assert.strictEqual(removed.length, 1);
    assert.ok(removed[0].endsWith(".m2"));
    // A name one character longer is a different path, as are its members.
    assert.strictEqual(
      diffRemovedFieldPaths(withMembers("m1"), {
        components: [{ [`${longName}n`]: { m1: 0 } }],
      }).length,
      2,
    );
  });
});

describe("specVersionCompat crypto certificates", () => {
  const certificateBom = () => ({
    specVersion: "1.7",
    bomFormat: "CycloneDX",
    components: [
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto/certificate/root@sha256:aa",
        name: "root",
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            serialNumber: "abcd",
            certificateFileExtension: "crt",
            fingerprint: { alg: "SHA-256", content: "aa" },
            relatedCryptographicAssets: [
              { type: "publicKey", ref: "crypto/public-key/k@spki-sha256:ff" },
              { type: "algorithm", ref: "crypto/algorithm/A@1.2.3" },
            ],
            certificateExtensions: [
              {
                commonExtensionName: "basicConstraints",
                commonExtensionValue: "CA:TRUE",
              },
            ],
          },
        },
        properties: [{ name: "cdx:crypto:spkiSha256", value: "ff" }],
      },
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto/public-key/k@spki-sha256:ff",
        name: "RSA-2048",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "public-key",
            format: "SPKI",
            fingerprint: { alg: "SHA-256", content: "ff" },
            algorithmRef: "crypto/algorithm/A@1.2.3",
          },
        },
        properties: [{ name: "cdx:crypto:spkiSha256", value: "ff" }],
      },
    ],
  });

  it("maps relatedCryptographicAssets to the 1.6 deprecated refs", () => {
    const downgraded = applySpecVersionCompatibility(certificateBom(), {
      specVersion: "1.6",
    });
    const cert = downgraded.components.find((c) =>
      c["bom-ref"].startsWith("crypto/certificate/"),
    );
    const certificateProperties = cert.cryptoProperties.certificateProperties;
    assert.strictEqual(
      certificateProperties.subjectPublicKeyRef,
      "crypto/public-key/k@spki-sha256:ff",
    );
    assert.strictEqual(
      certificateProperties.signatureAlgorithmRef,
      "crypto/algorithm/A@1.2.3",
    );
    assert.strictEqual(
      certificateProperties.relatedCryptographicAssets,
      undefined,
    );
    assert.strictEqual(certificateProperties.certificateExtensions, undefined);
    assert.strictEqual(certificateProperties.serialNumber, undefined);
    assert.strictEqual(certificateProperties.fingerprint, undefined);
    assert.strictEqual(certificateProperties.certificateExtension, "crt");
    // The matching facts survive as properties.
    assert.ok(cert.properties.some((p) => p.name === "cdx:crypto:spkiSha256"));
    const key = downgraded.components.find((c) =>
      c["bom-ref"].startsWith("crypto/public-key/"),
    );
    assert.strictEqual(
      key.cryptoProperties.relatedCryptoMaterialProperties.fingerprint,
      undefined,
      "the public-key fingerprint object is 1.7-only",
    );
    assert.strictEqual(
      key.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef,
      "crypto/algorithm/A@1.2.3",
    );
    assert.ok(key.properties.some((p) => p.name === "cdx:crypto:spkiSha256"));
  });

  it("keeps the 1.7 shape intact at 1.7", () => {
    const kept = applySpecVersionCompatibility(certificateBom(), {
      specVersion: "1.7",
    });
    const cert = kept.components.find((c) =>
      c["bom-ref"].startsWith("crypto/certificate/"),
    );
    assert.strictEqual(
      cert.cryptoProperties.certificateProperties.relatedCryptographicAssets
        .length,
      2,
    );
    assert.ok(
      cert.cryptoProperties.certificateProperties.certificateExtensions,
    );
  });
});

describe("diffMissingLeafValues()", () => {
  const component = () => ({ type: "library", refId: "a", name: "a" });
  const withComponents = (count) => ({
    specFormat: "CycloneDX",
    specVersion: "2.0",
    definitions: {
      components: Array.from({ length: count }, component),
    },
  });

  it("counts a repeated leaf once per occurrence", () => {
    const leaves = collectLeafValues(withComponents(2));
    assert.strictEqual(leaves.get('definitions.components.name="a"'), 2);
    assert.strictEqual(leaves.get('specVersion="2.0"'), 1);
  });

  it("reports one entry per dropped duplicate", () => {
    assert.deepStrictEqual(
      diffMissingLeafValues(withComponents(2), withComponents(1)),
      [
        'definitions.components.name="a"',
        'definitions.components.refId="a"',
        'definitions.components.type="library"',
      ],
    );
    assert.deepStrictEqual(
      diffMissingLeafValues(withComponents(3), withComponents(1)).length,
      6,
    );
  });

  it("still ignores member order and reports nothing for an identical copy", () => {
    const source = withComponents(2);
    source.definitions.components[1].name = "b";
    const reordered = structuredClone(source);
    reordered.definitions.components.reverse();
    assert.deepStrictEqual(diffMissingLeafValues(source, reordered), []);
    assert.deepStrictEqual(
      diffMissingLeafValues(withComponents(1), withComponents(2)),
      [],
    );
  });

  it("bounds the length of a leaf and still tells long leaves apart", () => {
    const longName = "n".repeat(17000);
    const longValue = "v".repeat(17000);
    const source = { [longName]: { m1: 0, m2: `${longValue}a` } };
    for (const leaf of collectLeafValues(source).keys()) {
      assert.ok(leaf.length <= 1024);
    }
    assert.deepStrictEqual(
      diffMissingLeafValues(source, structuredClone(source)),
      [],
    );
    const missing = diffMissingLeafValues(source, {
      [longName]: { m1: 1, m2: `${longValue}b` },
    });
    assert.strictEqual(missing.length, 2);
    assert.ok(missing.some((leaf) => leaf.endsWith(".m1=0")));
  });
});

describe("diffMissingLeafPaths()", () => {
  const secretUrl = "https://ci:s3cr3t@example.com/lib-1.0.tgz?sig=abc";
  const withReferences = (...urls) => ({
    specFormat: "CycloneDX",
    specVersion: "2.0",
    definitions: {
      components: [
        {
          type: "library",
          refId: "a",
          name: "a",
          externalReferences: urls.map((url) => ({
            type: "distribution",
            url,
          })),
        },
      ],
    },
  });

  it("counts the missing values by path and leaves the values out", () => {
    const missing = diffMissingLeafPaths(
      withReferences(secretUrl, secretUrl, "https://example.com/kept"),
      withReferences("https://example.com/kept"),
    );
    assert.deepStrictEqual(
      [...missing],
      [
        ["definitions.components.externalReferences.type", 2],
        ["definitions.components.externalReferences.url", 2],
      ],
    );
    assert.ok(!JSON.stringify([...missing]).includes("s3cr3t"));
  });

  it("agrees with diffMissingLeafValues on the number of missing values", () => {
    const source = withReferences(secretUrl, "https://example.com/kept");
    source["a=b"] = { "c=d": "e=f" };
    const converted = withReferences("https://example.com/kept");
    const missing = diffMissingLeafPaths(source, converted);
    assert.strictEqual(
      [...missing.values()].reduce((sum, count) => sum + count, 0),
      diffMissingLeafValues(source, converted).length,
    );
    // A member name is kept whole, whatever it contains.
    assert.strictEqual(missing.get("a=b.c=d"), 1);
    assert.strictEqual(diffMissingLeafPaths(source, source).size, 0);
  });
});

describe("the 2.0 compatibility pass and loadBomForAnalysis", () => {
  it("marks its result as the internal model", () => {
    const model = applySpecVersionCompatibility(buildBom(), {
      specVersion: "2.0",
    });
    const { internalBom, losses } = loadBomForAnalysis(model);
    assert.strictEqual(internalBom, model);
    assert.deepStrictEqual(losses, []);
  });

  it("leaves a 1.x result unmarked", () => {
    const model = applySpecVersionCompatibility(buildBom(), {
      specVersion: "1.6",
    });
    assert.deepStrictEqual(Object.getOwnPropertySymbols(model), []);
  });
});

describe("specVersionCompat key material", () => {
  const keyBom = () => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    version: 1,
    components: [
      {
        type: "cryptographic-asset",
        "bom-ref": "crypto/related-crypto-material/private-key/js:sign.js:5:16",
        name: "private-key@sign.js:5:16",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
            size: 2048,
            fingerprint: { alg: "SHA-256", content: "ff" },
            relatedCryptographicAssets: [
              {
                type: "algorithm",
                ref: "crypto/algorithm/rsaEncryption@1.2.840.113549.1.1.1-2048",
              },
              {
                type: "algorithm",
                ref: "crypto/algorithm/sha256WithRSAEncryption@1.2.840.113549.1.1.11",
              },
              {
                type: "publicKey",
                ref: "crypto/related-crypto-material/public-key/js:sign.js:5:16",
              },
            ],
          },
        },
      },
    ],
  });

  it("carries the first algorithm link in algorithmRef at 1.6", () => {
    const bomJson = applySpecVersionCompatibility(keyBom(), {
      specVersion: "1.6",
    });
    const material =
      bomJson.components[0].cryptoProperties.relatedCryptoMaterialProperties;
    assert.strictEqual(
      material.algorithmRef,
      "crypto/algorithm/rsaEncryption@1.2.840.113549.1.1.1-2048",
    );
    assert.strictEqual(material.relatedCryptographicAssets, undefined);
    assert.strictEqual(material.fingerprint, undefined);
    assert.strictEqual(material.type, "private-key");
    assert.strictEqual(material.size, 2048);
  });

  it("keeps no key material below 1.6", () => {
    // 1.5 defines no cryptographic-asset component at all, so the filter
    // drops it; the algorithmRef replacement exists for 1.6 only.
    const bomJson = applySpecVersionCompatibility(keyBom(), {
      specVersion: "1.5",
    });
    assert.deepStrictEqual(bomJson.components, []);
  });

  it("keeps the list at 1.7", () => {
    const bomJson = applySpecVersionCompatibility(keyBom(), {
      specVersion: "1.7",
    });
    const material =
      bomJson.components[0].cryptoProperties.relatedCryptoMaterialProperties;
    assert.strictEqual(material.relatedCryptographicAssets.length, 3);
    assert.strictEqual(material.algorithmRef, undefined);
  });
});
