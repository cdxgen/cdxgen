import { strict as assert, describe, it } from "poku";

import {
  findUnresolvedCryptoRefs,
  validateBom,
  validateCryptoRefIntegrity,
} from "./bomValidator.js";

const bomWith = (components, dependencies = []) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  version: 1,
  components,
  dependencies,
});

const algorithm = (name, oid) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": `crypto/algorithm/${name}@${oid}`,
  cryptoProperties: {
    assetType: "algorithm",
    oid,
    algorithmProperties: {
      algorithmFamily: "ML-DSA",
      primitive: "signature",
      parameterSetIdentifier: "65",
      nistQuantumSecurityLevel: 3,
    },
  },
});

const key = (name, ref, algorithmRef) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": ref,
  cryptoProperties: {
    assetType: "related-crypto-material",
    relatedCryptoMaterialProperties: {
      type: "private-key",
      ...(algorithmRef ? { algorithmRef } : {}),
    },
  },
});

describe("validateCryptoRefIntegrity()", () => {
  it("accepts a BOM whose crypto references resolve", () => {
    const bom = bomWith(
      [
        algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
        key(
          "private-key@js:1",
          "crypto/related-crypto-material/private-key/js:1",
          "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
        ),
      ],
      [
        {
          ref: "crypto/related-crypto-material/private-key/js:1",
          dependsOn: ["crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18"],
        },
      ],
    );
    assert.strictEqual(validateCryptoRefIntegrity(bom), true);
  });

  it("rejects a key whose algorithmRef points at nothing", async () => {
    const bom = bomWith([
      key(
        "private-key@js:1",
        "crypto/related-crypto-material/private-key/js:1",
        "crypto/algorithm/ml-dsa-65@2.16.840.1.101.3.4.3.18",
      ),
    ]);
    assert.strictEqual(validateCryptoRefIntegrity(bom), false);
    // Deep validation runs the same check, so the CLI reports it as invalid.
    assert.strictEqual(await validateBom(bom, { deep: true }), false);
  });

  it("rejects a dependency edge into a crypto ref that does not resolve", async () => {
    const bom = bomWith(
      [algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18")],
      [
        {
          ref: "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
          dependsOn: ["crypto/algorithm/Ghost@1.2.3.4"],
        },
      ],
    );
    assert.strictEqual(validateCryptoRefIntegrity(bom), false);
  });

  it("rejects a relatedCryptographicAssets entry that does not resolve", async () => {
    const bom = bomWith([
      algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
      {
        type: "cryptographic-asset",
        name: "cert",
        "bom-ref": "crypto/certificate/cert@sha256:abc",
        cryptoProperties: {
          assetType: "certificate",
          algorithmProperties: { nistQuantumSecurityLevel: 3 },
          certificateProperties: {
            relatedCryptographicAssets: [
              { type: "algorithm", ref: "crypto/algorithm/Missing@1.2.3" },
            ],
          },
        },
      },
    ]);
    assert.strictEqual(validateCryptoRefIntegrity(bom), false);
  });

  it("resolves the crypto refs a rendered 2.0 document provides", () => {
    // A rendered 2.0 document declares its identities as refIds inside an
    // inventory, and the dependency row names the subject's refId while its
    // provides name the members'. The ref map must read that vocabulary, or
    // every reference of a cbom with a subject looks unresolved.
    const bom20 = {
      bomFormat: "CycloneDX",
      specVersion: "2.0",
      serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      version: 1,
      inventories: [
        {
          refId: "inventory-pkg:npm/demo@1.0.0",
          subject: {
            refId: "pkg:npm/demo@1.0.0",
            type: "application",
            name: "demo",
            version: "1.0.0",
          },
          components: [
            {
              refId: "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
              type: "cryptographic-asset",
              name: "ML-DSA-65",
              cryptoProperties: {
                assetType: "algorithm",
                oid: "2.16.840.1.101.3.4.3.18",
                algorithmProperties: { primitive: "signature" },
              },
            },
          ],
        },
      ],
      dependencies: [
        {
          ref: "pkg:npm/demo@1.0.0",
          provides: ["crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18"],
        },
      ],
    };
    assert.strictEqual(validateCryptoRefIntegrity(bom20), true);
    // A provides entry that names no declared refId is still rejected, so
    // the 2.0 walk did not simply resolve everything.
    bom20.dependencies[0].provides.push("crypto/algorithm/Ghost@1.2.3.4");
    assert.strictEqual(validateCryptoRefIntegrity(bom20), false);
  });

  it("resolves the crypto refs of a subjectless 2.0 definitions registry", () => {
    const bom20 = {
      bomFormat: "CycloneDX",
      specVersion: "2.0",
      serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      version: 1,
      definitions: {
        components: [
          {
            refId: "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
            type: "cryptographic-asset",
            name: "ML-DSA-65",
            cryptoProperties: {
              assetType: "algorithm",
              oid: "2.16.840.1.101.3.4.3.18",
              algorithmProperties: { primitive: "signature" },
            },
          },
        ],
      },
      dependencies: [
        {
          ref: "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
          dependsOn: [],
        },
      ],
    };
    assert.strictEqual(validateCryptoRefIntegrity(bom20), true);
  });
});

describe("findUnresolvedCryptoRefs()", () => {
  const missing = "crypto/algorithm/missing";
  const referrer = (cryptoProperties) => ({
    type: "cryptographic-asset",
    name: "referrer",
    "bom-ref": "crypto/referrer",
    cryptoProperties,
  });

  it("names the place of every reference that does not resolve", () => {
    for (const [holder, value, place] of [
      [
        "protocolProperties",
        { ikev2TransformTypes: { ke: [{ group: 31, algorithm: missing }] } },
        "ikev2TransformTypes.ke[0].algorithm",
      ],
      [
        "protocolProperties",
        { ikev2TransformTypes: { ke: [missing] } },
        "ikev2TransformTypes.ke[0]",
      ],
      [
        "protocolProperties",
        { relatedCryptographicAssets: [{ type: "algorithm", ref: missing }] },
        "relatedCryptographicAssets[0].ref",
      ],
      [
        "protocolProperties",
        { cryptoRefArray: [missing] },
        "cryptoRefArray[0]",
      ],
      [
        "protocolProperties",
        { cipherSuites: [{}, { algorithms: [missing] }] },
        "cipherSuites[1].algorithms[0]",
      ],
      [
        "relatedCryptoMaterialProperties",
        { securedBy: { algorithmRef: missing } },
        "securedBy.algorithmRef",
      ],
    ]) {
      assert.deepStrictEqual(
        findUnresolvedCryptoRefs(bomWith([referrer({ [holder]: value })])),
        [
          {
            path: `components[0].cryptoProperties.${holder}.${place}`,
            ref: missing,
          },
        ],
        place,
      );
    }
  });

  it("reads nested components, as referrers and as targets", () => {
    const nested = (ref) => ({
      type: "library",
      name: "holder",
      components: [
        algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18"),
        referrer({ relatedCryptoMaterialProperties: { algorithmRef: ref } }),
      ],
    });
    assert.deepStrictEqual(
      findUnresolvedCryptoRefs(
        bomWith([nested("crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18")]),
      ),
      [],
    );
    assert.deepStrictEqual(
      findUnresolvedCryptoRefs(bomWith([nested(missing)])),
      [
        {
          path: "components[0].components[1].cryptoProperties.relatedCryptoMaterialProperties.algorithmRef",
          ref: missing,
        },
      ],
    );
  });
});
