import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "../cli/managedBom.js";
import { filterInvalidCryptoComponents } from "./depsUtils.js";
import {
  applyProvenanceSignatureFacts,
  sigstoreBundleComponents,
} from "./sigstore.js";

const fixtureText = (name) =>
  readFileSync(
    join(
      fileURLToPath(new URL(".", import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "cbom-sigstore",
      name,
    ),
    "utf-8",
  );

const bundleText = fixtureText("bundle.sigstore.json");

const signsOf = (component) =>
  (component?.properties || [])
    .filter((p) => p.name === "cdx:crypto:signs")
    .map((p) => p.value);

describe("sigstoreBundleComponents() (#4965)", () => {
  const components = sigstoreBundleComponents(
    bundleText,
    "bundle.sigstore.json",
  );

  it("reads the signing certificate and its signature algorithm", () => {
    const cert = components.find(
      (c) => c.cryptoProperties.assetType === "certificate",
    );
    assert.ok(cert, components.map((c) => c.name).join(","));
    assert.ok(
      cert.cryptoProperties.certificateProperties.subjectName.includes(
        "ci@example.com",
      ),
    );
    assert.ok(
      cert.properties.some(
        (p) => p.name === "cdx:sigstore:tlog:logIndex" && p.value === "12345",
      ),
    );
    const signature = components.find(
      (c) => c.cryptoProperties.assetType === "algorithm" && signsOf(c).length,
    );
    assert.ok(signature);
    assert.strictEqual(signature.name, "ECDSA-SHA256");
    assert.strictEqual(signature.cryptoProperties.oid, "1.2.840.10045.4.3.2");
    assert.ok(signature.properties.some((p) => p.name === "cdx:crypto:signs"));
    assert.ok(
      cert.cryptoProperties.certificateProperties.relatedCryptographicAssets.some(
        (asset) =>
          asset.type === "algorithm" && asset.ref === signature["bom-ref"],
      ),
    );
    assert.ok(
      cert.cryptoProperties.certificateProperties.relatedCryptographicAssets.some(
        (asset) => asset.type === "publicKey",
      ),
    );
  });

  it("builds a certificate the BOM validity filter keeps", () => {
    const kept = filterInvalidCryptoComponents(components);
    assert.strictEqual(kept.length, components.length);
    const cert = kept.find(
      (c) => c.cryptoProperties.assetType === "certificate",
    );
    assert.ok(cert, "certificate removed by filterInvalidCryptoComponents");
    assert.ok(cert.cryptoProperties.algorithmProperties);
    assert.ok(
      kept.some(
        (c) => c.cryptoProperties.assetType === "related-crypto-material",
      ),
    );
  });

  it("survives an ISO-string integratedTime instead of throwing (review H8)", () => {
    const bundle = JSON.parse(bundleText);
    bundle.verificationMaterial.tlogEntries[0].integratedTime =
      "2026-01-01T00:00:00Z";
    const comps = sigstoreBundleComponents(
      JSON.stringify(bundle),
      "bundle.sigstore.json",
    );
    assert.ok(comps.length >= 1);
    const cert = comps.find(
      (c) => c.cryptoProperties.assetType === "certificate",
    );
    assert.ok(
      cert.properties.some(
        (p) =>
          p.name === "cdx:sigstore:tlog:integratedTime" &&
          p.value === "2026-01-01T00:00:00Z",
      ),
    );
  });

  it("yields nothing for malformed or certificate-less bundles", () => {
    assert.deepStrictEqual(sigstoreBundleComponents("{nope", "x.json"), []);
    assert.deepStrictEqual(
      sigstoreBundleComponents(
        JSON.stringify({ messageSignature: { signature: "AA==" } }),
        "x.json",
      ),
      [],
    );
  });
});

describe("sigstoreBundleComponents() artifact signature algorithm", () => {
  const components = sigstoreBundleComponents(
    fixtureText("p256-leaf-p384-ca.sigstore.json"),
    "p256-leaf-p384-ca.sigstore.json",
  );
  const byRef = (ref) => components.find((c) => c["bom-ref"] === ref);

  it("takes the scheme from the leaf key and the hash from the message digest", () => {
    const artifactSignature = components.find((c) => signsOf(c).length);
    assert.ok(artifactSignature);
    assert.strictEqual(artifactSignature.name, "ECDSA-SHA256");
    assert.strictEqual(
      artifactSignature.cryptoProperties.oid,
      "1.2.840.10045.4.3.2",
    );
    assert.deepStrictEqual(signsOf(artifactSignature), [
      "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=",
    ]);
  });

  it("keeps the CA's P-384 signature on the certificate, not on the artifact", () => {
    const cert = components.find(
      (c) => c.cryptoProperties.assetType === "certificate",
    );
    const caSignature =
      cert.cryptoProperties.certificateProperties.relatedCryptographicAssets.find(
        (asset) => asset.type === "algorithm",
      );
    assert.strictEqual(
      byRef(caSignature.ref).cryptoProperties.oid,
      "1.2.840.10045.4.3.3",
    );
    assert.deepStrictEqual(signsOf(byRef(caSignature.ref)), []);
  });

  it("uses the digest the registry binds to the curve when the bundle names none", () => {
    const bundle = JSON.parse(fixtureText("p256-leaf-p384-ca.sigstore.json"));
    delete bundle.messageSignature;
    const comps = sigstoreBundleComponents(JSON.stringify(bundle), "x.json");
    const artifactSignature = comps.find((c) => signsOf(c).length);
    assert.strictEqual(
      artifactSignature.cryptoProperties.oid,
      "1.2.840.10045.4.3.2",
    );
  });

  it("follows a stated SHA-384 message digest", () => {
    const bundle = JSON.parse(fixtureText("p256-leaf-p384-ca.sigstore.json"));
    bundle.messageSignature.messageDigest.algorithm = "SHA2_384";
    const comps = sigstoreBundleComponents(JSON.stringify(bundle), "x.json");
    const artifactSignature = comps.find((c) => signsOf(c).length);
    assert.strictEqual(
      artifactSignature.cryptoProperties.oid,
      "1.2.840.10045.4.3.3",
    );
  });
});

describe("sigstoreBundleComponents() v0.2 bundles", () => {
  it("reads the certificate from x509CertificateChain (npm provenance)", () => {
    const text = fixtureText("npm-provenance-v0.2.sigstore.json");
    const components = sigstoreBundleComponents(
      text,
      "npm-provenance-v0.2.sigstore.json",
    );
    const cert = components.find(
      (c) => c.cryptoProperties.assetType === "certificate",
    );
    assert.ok(cert);
    assert.ok(
      cert.cryptoProperties.certificateProperties.subjectName.includes(
        "release@example.com",
      ),
    );
    const artifactSignature = components.find((c) => signsOf(c).length);
    assert.strictEqual(artifactSignature?.name, "ECDSA-SHA256");
    // Signature bytes and the DSSE payload are never copied.
    const serialized = JSON.stringify(components);
    const bundle = JSON.parse(text);
    assert.ok(!serialized.includes(bundle.dsseEnvelope.signatures[0].sig));
    assert.ok(
      !serialized.includes(
        bundle.verificationMaterial.x509CertificateChain.certificates[0]
          .rawBytes,
      ),
    );
    assert.strictEqual(
      filterInvalidCryptoComponents(components).length,
      components.length,
    );
  });
});

describe("applyProvenanceSignatureFacts() (#4965)", () => {
  it("links provenance-carrying packages to the ECDSA-SHA256 signature", () => {
    const bom = {
      components: [
        {
          type: "library",
          name: "express",
          purl: "pkg:npm/express@4.21.2",
          "bom-ref": "pkg:npm/express@4.21.2",
          properties: [
            {
              name: "cdx:npm:provenanceUrl",
              value:
                "https://github.com/actions/attest-build-provenance/v1/123",
            },
          ],
        },
        { type: "library", name: "lodash", properties: [] },
      ],
    };
    applyProvenanceSignatureFacts(bom);
    const signature = bom.components.find(
      (c) => c.cryptoProperties?.assetType === "algorithm",
    );
    assert.ok(signature);
    assert.strictEqual(signature.name, "ECDSA-SHA256");
    assert.deepStrictEqual(
      signature.properties.filter((p) => p.name === "cdx:crypto:signs"),
      [{ name: "cdx:crypto:signs", value: "pkg:npm/express@4.21.2" }],
    );
    assert.strictEqual(
      bom.components.filter(
        (c) => c.cryptoProperties?.assetType === "algorithm",
      ).length,
      1,
    );
  });
});

describe("Sigstore bundles through the cbom pipeline", () => {
  it("keeps every certificate and merges the shared signature algorithm", async () => {
    const fixtureDir = join(
      fileURLToPath(new URL(".", import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "cbom-sigstore",
    );
    const bom = await createCryptoCertsBom(fixtureDir, {
      multiProject: true,
      specVersion: 1.7,
    });
    const components = filterInvalidCryptoComponents(bom.bomJson.components);
    const certificates = components.filter(
      (component) => component.cryptoProperties?.assetType === "certificate",
    );
    // bundle.sigstore.json, plus one leaf shared by the v0.2 and the
    // P-384 CA fixtures.
    assert.equal(certificates.length, 2);
    const signatures = components.filter(
      (component) => component.name === "ECDSA-SHA256",
    );
    // Three bundles sign with ECDSA-SHA256: one component holds the
    // subject of each, and the bundle files as occurrences.
    assert.equal(signatures.length, 1);
    assert.equal(signsOf(signatures[0]).length, 3);
    assert.equal(signatures[0].evidence.occurrences.length, 3);
    const locations = signatures[0].properties
      .filter((property) => property.name === "cdx:crypto:sourceLocation")
      .map((property) => property.value)
      .sort();
    assert.deepEqual(locations, [
      "bundle.sigstore.json",
      "npm-provenance-v0.2.sigstore.json",
      "p256-leaf-p384-ca.sigstore.json",
    ]);
    const text = JSON.stringify(bom.bomJson);
    assert.ok(!text.includes("PRIVATE KEY"));
  });
});
