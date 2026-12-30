import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  readCertificateFields,
  strictIssues,
  walkCertificate,
} from "./certificateParse.js";
import {
  androidNetworkSecurityConfigPins,
  CertificateCollector,
  certificateRefsByLocation,
  certRecordFromDer,
  certRecordFromObservedChainEntry,
  certRecordFromTrustInspector,
  classifyCryptoFile,
  commonNameFromDn,
  isKubernetesManifestFile,
  kubernetesTlsSecretRecords,
  kubernetesTlsSecretRecordsFromBytes,
  linkFallbackIssuers,
  mergeDuplicateCryptoComponents,
  parseCertificateDer,
  pemCertificateDerBlocks,
  privateKeyFileIdentity,
  recordsFromEntries,
  srcFileOfLocation,
} from "./certificates.js";
import { keyAlgorithmName, signatureAlgorithmName } from "./cryptoIdentity.js";

const FIXTURES = join("test", "data", "cbom-certs");
const GENERATED = join(FIXTURES, "generated");

function readFixture(name) {
  return readFileSync(join(GENERATED, name));
}

function pemBlocks(name) {
  return pemCertificateDerBlocks(readFileSync(join(GENERATED, name), "utf-8"));
}

function prop(component, name) {
  return component.properties?.find((property) => property.name === name)
    ?.value;
}

describe("parseCertificateDer()", () => {
  it("walks a real certificate", () => {
    const der = pemBlocks("rootA.crt")[0];
    const parsed = parseCertificateDer(der);
    assert.ok(parsed);
    assert.strictEqual(parsed.version, 3);
    assert.strictEqual(parsed.keyAlgorithmOid, "1.2.840.113549.1.1.1");
    assert.strictEqual(parsed.signatureAlgorithmOid, "1.2.840.113549.1.1.11");
    assert.ok(parsed.rsaKeyBits >= 2047 && parsed.rsaKeyBits <= 2048);
    assert.ok(parsed.subjectKeyId);
    assert.ok(parsed.spkiDer.length > 200);
  });

  it("reads SKI and AKI from extensions", () => {
    const der = pemBlocks("intA.crt")[0];
    const parsed = parseCertificateDer(der);
    assert.ok(parsed.subjectKeyId);
    assert.strictEqual(
      parsed.authorityKeyId,
      parseCertificateDer(pemBlocks("rootA.crt")[0]).subjectKeyId,
    );
  });

  it("returns undefined for malformed input instead of throwing", () => {
    const der = pemBlocks("leaf.crt")[0];
    const truncated = der.subarray(0, Math.floor(der.length / 2));
    assert.strictEqual(parseCertificateDer(truncated), undefined);
    assert.strictEqual(
      parseCertificateDer(Buffer.from([0x30, 0x82, 0xff, 0xff, 0x00])),
      undefined,
    );
    assert.strictEqual(parseCertificateDer(Buffer.alloc(0)), undefined);
    assert.strictEqual(
      parseCertificateDer(Buffer.from("not der at all")),
      undefined,
    );
    // A huge declared length must not be followed.
    const bomb = Buffer.concat([
      Buffer.from([0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]),
      Buffer.alloc(16),
    ]);
    assert.strictEqual(parseCertificateDer(bomb), undefined);
  });

  it("rejects input over the size cap", () => {
    assert.strictEqual(
      parseCertificateDer(Buffer.alloc(2 * 1024 * 1024, 0x30)),
      undefined,
    );
  });
});

describe("keyAlgorithmName() / signatureAlgorithmName()", () => {
  it("names post-quantum algorithms from the table", () => {
    assert.strictEqual(
      keyAlgorithmName({ oid: "2.16.840.1.101.3.4.3.18" }),
      "ML-DSA-65",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "2.16.840.1.101.3.4.3.20" }),
      "SLH-DSA-SHA2-128s",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "2.16.840.1.101.3.4.4.2" }),
      "ML-KEM-768",
    );
    assert.strictEqual(
      signatureAlgorithmName({ oid: "2.16.840.1.101.3.4.3.17" }),
      "ML-DSA-44",
    );
  });

  it("names classical algorithms with sizes", () => {
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.2.840.113549.1.1.1", bits: 2048 }),
      "RSA-2048",
    );
    assert.strictEqual(
      keyAlgorithmName({
        oid: "1.2.840.10045.2.1",
        curveOid: "1.2.840.10045.3.1.7",
      }),
      "ECDSA-P256",
    );
    assert.strictEqual(keyAlgorithmName({ oid: "1.3.101.112" }), "Ed25519");
    assert.strictEqual(
      signatureAlgorithmName({ oid: "1.2.840.113549.1.1.11" }),
      "SHA256-RSA",
    );
  });

  it("names unknown algorithms by their dotted OID, never '0'", () => {
    assert.strictEqual(
      keyAlgorithmName({ oid: "2.16.840.1.114027.80.6.2" }),
      "2.16.840.1.114027.80.6.2",
    );
    assert.strictEqual(
      signatureAlgorithmName({ oid: "2.16.840.1.114027.80.6.2" }),
      "2.16.840.1.114027.80.6.2",
    );
  });
});

describe("certRecordFromDer() on generated fixtures", () => {
  it("builds records with roles, keys and subject names", () => {
    const records = [
      certRecordFromDer(pemBlocks("rootA.crt")[0], {
        location: "/rootA",
        sourceType: "ca-store",
      }),
      certRecordFromDer(pemBlocks("intA.crt")[0], {
        location: "/intA",
        sourceType: "ca-store",
      }),
      certRecordFromDer(pemBlocks("leaf.crt")[0], {
        location: "/leaf",
        sourceType: "server-config",
      }),
    ];
    assert.strictEqual(records[0].role, "root");
    assert.strictEqual(records[0].selfSigned, true);
    assert.strictEqual(records[1].role, "intermediate");
    assert.strictEqual(records[2].role, "leaf");
    assert.strictEqual(records[2].subject, "CN=api.example.test");
    assert.strictEqual(records[2].issuer, "CN=Shady Issuing CA 1,O=Shady CA");
    assert.strictEqual(records[2].keyName, "RSA-2048");
    assert.strictEqual(records[2].signatureAlgorithm, "SHA256-RSA");
    assert.ok(records[2].serialHex);
    assert.ok(!records[2].serialHex.includes(":"));
    linkFallbackIssuers(records);
    assert.deepStrictEqual(records[2].issuers, [records[1].certSha256]);
    assert.deepStrictEqual(records[1].issuers, [records[0].certSha256]);
  });

  it("links a certificate seen twice once, not to itself", () => {
    const records = ["rootA.crt", "intA.crt", "rootA.crt", "intA.crt"].map(
      (name, index) =>
        certRecordFromDer(pemBlocks(name)[0], { location: `/${index}` }),
    );
    linkFallbackIssuers(records);
    assert.deepStrictEqual(records[0].issuers, []);
    assert.deepStrictEqual(records[2].issuers, []);
    assert.deepStrictEqual(records[1].issuers, [records[0].certSha256]);
    assert.deepStrictEqual(records[3].issuers, [records[0].certSha256]);
    assert.deepStrictEqual(records[3].fallbackUnverifiedIssuerSpkis, []);
  });

  it("caps the signature checks when many certificates share one name", () => {
    // Distinct certificates with one subject and issuer name: every record is
    // a candidate issuer of every other, so the pairs outnumber the budget.
    const template = certRecordFromDer(pemBlocks("rootA.crt")[0], {
      location: "/0",
    });
    // A corrupted signature, so no pair verifies and none is linked.
    const signature = Buffer.from(template.walked.signed.signature);
    signature[signature.length - 1] ^= 0xff;
    const walked = {
      ...template.walked,
      signed: { ...template.walked.signed, signature },
    };
    const records = Array.from({ length: 120 }, (_, index) => ({
      ...template,
      certSha256: index.toString(16).padStart(64, "0"),
      selfIssued: false,
      walked,
    }));
    linkFallbackIssuers(records);
    assert.ok(records.some((record) => record.issuers === undefined));
    assert.deepStrictEqual(records[0].issuers, []);
  });

  it("gives cross-signed twins one SPKI", () => {
    const intA = certRecordFromDer(pemBlocks("intA.crt")[0], {
      location: "/a",
    });
    const intB = certRecordFromDer(pemBlocks("intB.crt")[0], {
      location: "/b",
    });
    assert.strictEqual(intA.spkiSha256, intB.spkiSha256);
    assert.notStrictEqual(intA.certSha256, intB.certSha256);
  });

  it("classifies the SHA-1 root as a root, not an intermediate", () => {
    const sha1Root = certRecordFromDer(pemBlocks("sha1-root.pem")[0], {
      location: "/sha1",
    });
    assert.strictEqual(sha1Root.role, "root");
    assert.strictEqual(sha1Root.signatureAlgorithm, "SHA1-RSA");
  });

  it("names post-quantum certificates from their OIDs", () => {
    const root = certRecordFromDer(pemBlocks("mldsa65-root.pem")[0], {
      location: "/pq",
    });
    const intermediate = certRecordFromDer(pemBlocks("mldsa44-int.pem")[0], {
      location: "/pq",
    });
    const ecdsaLeaf = certRecordFromDer(pemBlocks("ecdsa-leaf.pem")[0], {
      location: "/pq",
    });
    const kemLeaf = certRecordFromDer(pemBlocks("mlkem768-leaf.pem")[0], {
      location: "/pq",
    });
    const slhRoot = certRecordFromDer(pemBlocks("slhdsa-root.pem")[0], {
      location: "/pq",
    });
    assert.strictEqual(root.keyName, "ML-DSA-65");
    assert.strictEqual(root.signatureAlgorithm, "ML-DSA-65");
    assert.strictEqual(intermediate.keyName, "ML-DSA-44");
    assert.strictEqual(ecdsaLeaf.keyName, "ECDSA-P256");
    assert.strictEqual(kemLeaf.keyName, "ML-KEM-768");
    assert.strictEqual(kemLeaf.signatureAlgorithm, "ML-DSA-44");
    assert.strictEqual(slhRoot.keyName, "SLH-DSA-SHA2-128s");
    // SLH-DSA cannot be verified by every runtime; the self-issued fallback
    // still makes it a root.
    assert.strictEqual(slhRoot.role, "root");
    assert.strictEqual(slhRoot.selfSigned, true);
  });

  it("falls back to self-issued when the signature cannot be checked", () => {
    // The outer signature algorithm becomes an unassigned arc of the same
    // encoded length, so the signature cannot be checked and the key
    // identifiers decide.
    const der = Buffer.from(pemBlocks("rootA.crt")[0]);
    const oidPattern = Buffer.from([
      0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ]);
    let last = -1;
    for (
      let at = der.indexOf(oidPattern);
      at !== -1;
      at = der.indexOf(oidPattern, at + 1)
    ) {
      last = at;
    }
    assert.ok(last > 0, "signature OID found in the certificate");
    der[last + oidPattern.length - 1] = 0x63;
    const root = certRecordFromDer(der, { location: "/r" });
    assert.strictEqual(root.selfSigned, true);
    assert.strictEqual(root.selfSignedUnverified, true);
    assert.strictEqual(root.role, "root");
  });

  it("does not call a self-issued certificate with a bad signature self-signed", () => {
    const der = Buffer.from(pemBlocks("rootA.crt")[0]);
    der[der.length - 1] ^= 0xff;
    const root = certRecordFromDer(der, { location: "/r" });
    assert.strictEqual(root.selfSigned, false);
    assert.strictEqual(root.selfSignedUnverified, undefined);
  });

  it("names a hand-mutated unknown OID by the OID itself", () => {
    // Not from a real issuer: the test flips the signature algorithm's last
    // OID arc (sha256WithRSA's .11) to an unassigned arc of the same encoded
    // length, so the DER stays well formed while the OID becomes unknown.
    const der = pemBlocks("leaf.crt")[0];
    const oidPattern = Buffer.from([
      0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ]);
    let last = -1;
    for (
      let at = der.indexOf(oidPattern);
      at !== -1;
      at = der.indexOf(oidPattern, at + 1)
    ) {
      last = at;
    }
    assert.ok(last > 0, "signature OID found in the certificate");
    const mutated = Buffer.from(der);
    mutated[last + oidPattern.length - 1] = 0x63;
    const record = certRecordFromDer(mutated, { location: "/mutated" });
    assert.strictEqual(record.signatureAlgorithmOid, "1.2.840.113549.1.1.99");
    assert.strictEqual(record.signatureAlgorithm, "1.2.840.113549.1.1.99");
  });
});

describe("CertificateCollector", () => {
  it("builds the contract model from report-2 materials", () => {
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    assert.strictEqual(report.schema, "trustinspector/report-2");
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials(report.materials);
    const { components, dependencies } = collector.build();
    const certificates = components.filter(
      (component) => component.cryptoProperties.assetType === "certificate",
    );
    assert.strictEqual(certificates.length, 5);
    const twins = certificates.filter(
      (component) => component.name === "Shady Issuing CA 1",
    );
    assert.strictEqual(twins.length, 2, "both twins survive (G2)");
    const keys = components.filter(
      (component) =>
        component.cryptoProperties.assetType === "related-crypto-material",
    );
    // Four distinct SPKIs: rootA, rootB, the shared intermediate key, leaf.
    assert.strictEqual(keys.length, 4);
    const sharedKey = keys.find(
      (component) =>
        component["bom-ref"].startsWith("crypto/public-key/") &&
        component.version ===
          twins[0].properties.find(
            (property) => property.name === "cdx:crypto:spkiSha256",
          ).value,
    );
    assert.ok(sharedKey, "twins share one public-key component");
    assert.ok(
      sharedKey.cryptoProperties.relatedCryptoMaterialProperties.fingerprint
        .content,
    );
    // Leaf depends on both twins; each twin depends on its own root.
    const leaf = certificates.find(
      (component) => component.name === "api.example.test",
    );
    const leafEdge = dependencies.find(
      (dependency) => dependency.ref === leaf["bom-ref"],
    );
    assert.strictEqual(leafEdge.dependsOn.length, 2);
    const issuerSpkis = leaf.properties.filter(
      (property) => property.name === "cdx:crypto:issuerSpkiSha256",
    );
    assert.strictEqual(issuerSpkis.length, 1, "one key, one property");
    const extensions =
      leaf.cryptoProperties.certificateProperties.certificateExtensions;
    assert.deepStrictEqual(
      extensions
        .map((extension) => extension.commonExtensionName)
        .filter(Boolean),
      [
        // No fabricated basicConstraints: the fallback knows the leaf is not
        // a CA, but not that the certificate carries the extension.
        "keyUsage",
        "extendedKeyUsage",
        "subjectKeyIdentifier",
        "authorityKeyIdentifier",
        "subjectAlternativeName",
      ],
    );
    // Determinism: a second build is byte-identical.
    const again = new CertificateCollector();
    again.addTrustInspectorMaterials(report.materials);
    assert.deepStrictEqual(
      JSON.stringify(again.build()),
      JSON.stringify({ components, dependencies }),
    );
  });

  it("keeps report-1 input working with cert-hash bom-refs", () => {
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-1-rootfs.json"), "utf-8"),
    );
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials(report.materials);
    const { components } = collector.build();
    const certificates = components.filter(
      (component) => component.cryptoProperties.assetType === "certificate",
    );
    assert.ok(certificates.length >= 3);
    for (const certificate of certificates) {
      assert.match(
        certificate["bom-ref"],
        /^crypto\/certificate\/.+@sha256:[0-9a-f]{64}$/,
      );
      assert.ok(!certificate["bom-ref"].includes("undefined"));
    }
    assert.strictEqual(
      components.filter(
        (component) =>
          component.cryptoProperties.assetType === "related-crypto-material",
      ).length,
      0,
      "report-1 has no SPKI, so no public-key components",
    );
  });

  it("deduplicates certificates across producers with merged occurrences", () => {
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    const collector = new CertificateCollector();
    const fallback = certRecordFromDer(pemBlocks("rootA.crt")[0], {
      location: "/extra/location.crt",
      sourceType: "generic",
    });
    collector.addRecords([fallback]);
    collector.addTrustInspectorMaterials(report.materials);
    const { components } = collector.build();
    const rootA = components.find(
      (component) => component.name === "Demo Root A",
    );
    const locations = rootA.evidence.occurrences.map((o) => o.location);
    assert.ok(locations.includes("/extra/location.crt"));
    assert.ok(locations.includes("/etc/ssl/certs/ca-certificates.crt"));
    assert.strictEqual(
      locations.length,
      new Set(locations).size,
      "occurrences are deduplicated and sorted",
    );
  });

  it("records Android pins as public-key components", () => {
    const pins = androidNetworkSecurityConfigPins(
      readFileSync(join(GENERATED, "network_security_config.xml"), "utf-8"),
      { file: "/res/xml/network_security_config.xml" },
    );
    assert.strictEqual(pins.length, 1);
    const collector = new CertificateCollector();
    collector.addPin(pins[0]);
    const { components } = collector.build();
    const pinKey = components.find(
      (component) =>
        component.cryptoProperties.assetType === "related-crypto-material",
    );
    assert.strictEqual(prop(pinKey, "cdx:crypto:sourceType"), "pin");
    assert.strictEqual(
      pinKey.cryptoProperties.relatedCryptoMaterialProperties.size,
      undefined,
    );
    assert.deepStrictEqual(pinKey.evidence.occurrences, [
      { location: "/res/xml/network_security_config.xml" },
    ]);
  });

  it("deduplicates a shared certificate's occurrences", () => {
    // The same certificate in thousands of files (one TLS secret copied into
    // every manifest, one pin in every config): each sighting is a separate
    // record, and the collector must not rescan the locations collected so
    // far for each merge. A repeated location is still recorded once.
    const files = 12000;
    const template = certRecordFromDer(pemBlocks("rootA.crt")[0], {});
    const collector = new CertificateCollector();
    for (let index = 0; index < files; index++) {
      for (const key of ["tls.crt", "ca.crt", "tls.crt"]) {
        collector.addRecord({
          ...template,
          occurrences: [
            {
              location: `/deploy/secret-${index}.yaml#data.${key}`,
              sourceType: "k8s-secret",
            },
          ],
          sourceTypes: ["k8s-secret"],
        });
      }
      collector.addPin({
        spkiSha256: "cd".repeat(32),
        location: `/res/xml/config-${index}.xml`,
      });
    }
    const { components } = collector.build();
    const certificates = components.filter(
      (component) => component.cryptoProperties.assetType === "certificate",
    );
    assert.strictEqual(certificates.length, 1);
    assert.strictEqual(certificates[0].evidence.occurrences.length, 2 * files);
    const pinKey = components.find(
      (component) =>
        component.cryptoProperties.assetType === "related-crypto-material" &&
        prop(component, "cdx:crypto:sourceType") === "pin",
    );
    assert.strictEqual(pinKey.evidence.occurrences.length, files);
  });

  it("parses kubernetes TLS secrets without touching tls.key", () => {
    const records = kubernetesTlsSecretRecords(
      readFileSync(join(GENERATED, "tls-secret.yaml"), "utf-8"),
      { file: "/deploy/tls-secret.yaml" },
    );
    assert.strictEqual(records.length, 2);
    assert.deepStrictEqual(
      records.map((record) => record.occurrences[0].location),
      [
        "/deploy/tls-secret.yaml#data.tls.crt",
        "/deploy/tls-secret.yaml#data.tls.crt",
      ],
    );
    assert.ok(records.every((record) => record.k8sSecretName === "api-tls"));
    const yamlText = readFileSync(join(GENERATED, "tls-secret.yaml"), "utf-8");
    assert.ok(!yamlText.includes("tls.key"), "fixture never carries tls.key");
  });
});

describe("classifyCryptoFile()", () => {
  it("classifies bundles, keys, keystores and unknown content", () => {
    assert.strictEqual(
      classifyCryptoFile(readFixture("ca-certificates.crt")).kind,
      "certificates",
    );
    assert.strictEqual(
      classifyCryptoFile(readFixture("twins-bundle.crt")).ders.length,
      3,
    );
    assert.deepStrictEqual(
      classifyCryptoFile(readFixture("fullchain.pem")).ders.length,
      2,
    );
    const privkey = Buffer.concat([
      Buffer.from("-----BEGIN PRIVATE KEY-----\n"),
      Buffer.from("A".repeat(64), "utf-8"),
      Buffer.from("\n-----END PRIVATE KEY-----\n"),
    ]);
    assert.deepStrictEqual(classifyCryptoFile(privkey), {
      kind: "private-key",
      format: "PKCS8",
      privateKeys: [{ format: "PKCS8" }],
    });
    assert.strictEqual(
      classifyCryptoFile(readFixture("cacerts.p12")).kind,
      "keystore",
    );
    assert.strictEqual(
      classifyCryptoFile(readFixture("cacerts.p12")).format,
      "PKCS12",
    );
    assert.strictEqual(
      classifyCryptoFile(Buffer.from([0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 1]))
        .format,
      "JKS",
    );
    assert.strictEqual(
      classifyCryptoFile(Buffer.from([0xce, 0xce, 0xce, 0xce, 0, 0, 0, 1]))
        .format,
      "JCEKS",
    );
    assert.strictEqual(
      classifyCryptoFile(Buffer.from("plain text")).kind,
      "unknown",
    );
  });

  it("never throws on hostile input", () => {
    assert.doesNotThrow(() => classifyCryptoFile(Buffer.alloc(0)));
    assert.doesNotThrow(() =>
      classifyCryptoFile(Buffer.from([0x30, 0x82, 0xff, 0xff])),
    );
    assert.doesNotThrow(() =>
      classifyCryptoFile(
        Buffer.from(
          "-----BEGIN CERTIFICATE-----\nzzzz\n-----END CERTIFICATE-----\n",
        ),
      ),
    );
  });

  it("bounds OID decoding on an unterminated subidentifier", () => {
    // SEQUENCE { SEQUENCE { OBJECT IDENTIFIER } }, the PKCS #7 shape, with a
    // 400,000-byte OID whose every byte but the last carries the
    // continuation bit: one subidentifier that never closes.
    const oidLength = 400_000;
    const oid = Buffer.alloc(oidLength, 0xff);
    oid[oidLength - 1] = 0x7f;
    const lengthOf = (n) =>
      Buffer.from([0x83, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
    const inner = Buffer.concat([
      Buffer.from([0x06]),
      lengthOf(oidLength),
      oid,
    ]);
    const middle = Buffer.concat([
      Buffer.from([0x30]),
      lengthOf(inner.length),
      inner,
    ]);
    const der = Buffer.concat([
      Buffer.from([0x30]),
      lengthOf(middle.length),
      middle,
    ]);
    const classification = classifyCryptoFile(der);
    assert.strictEqual(classification.kind, "unknown");
  });
});

describe("mergeDuplicateCryptoComponents()", () => {
  it("merges same-ref crypto components, unioning occurrences", () => {
    const left = {
      "bom-ref": "crypto/certificate/a@sha256:x",
      type: "cryptographic-asset",
      cryptoProperties: { assetType: "certificate" },
      evidence: { occurrences: [{ location: "/one" }] },
      properties: [{ name: "cdx:crypto:certRole", value: "root" }],
    };
    const right = {
      "bom-ref": "crypto/certificate/a@sha256:x",
      type: "cryptographic-asset",
      cryptoProperties: { assetType: "certificate" },
      evidence: { occurrences: [{ location: "/two" }, { location: "/one" }] },
      properties: [{ name: "cdx:crypto:isCA", value: "true" }],
    };
    const merged = mergeDuplicateCryptoComponents([left, right]);
    assert.strictEqual(merged.length, 1);
    assert.deepStrictEqual(
      merged[0].evidence.occurrences.map((o) => o.location),
      ["/one", "/two"],
    );
    assert.strictEqual(merged[0].properties.length, 2);
  });
});

describe("secrets never reach the output", () => {
  it("emits no private-key material from any producer", () => {
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials(report.materials);
    const output = JSON.stringify(collector.build());
    assert.ok(!output.includes("PRIVATE KEY"));
    assert.ok(!output.includes("BEGIN RSA"));
    assert.ok(!output.includes("changeit"));
    // The private-key material contributes only its path and header format.
    const privateKey = report.materials.find((m) => m.kind === "private-key");
    assert.ok(privateKey);
    assert.ok(Object.keys(privateKey).includes("format"));
    assert.strictEqual(privateKey.path, "/etc/nginx/ssl/privkey.pem");
  });

  it("strips credentials from AIA and CRL distribution point URLs", () => {
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    const material = report.materials[0];
    material.ocspServers = ["http://pki:ocsp-pass@ocsp.example.invalid/status"];
    material.issuingCertificateUrls = [
      "https://bucket.example.invalid/ca.crt?X-Amz-Signature=issuer-sig",
    ];
    material.crlDistributionPoints = [
      "https://pki:crl-pass@crl.example.invalid/ca.crl#frag",
      "http://crl.example.invalid/ca.crl",
      "ldap://pki:ldap;pass@ldap.example.invalid/cn=CA,dc=example?certificateRevocationList",
    ];
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials([material]);
    const output = collector.build();
    const text = JSON.stringify(output);
    assert.ok(!text.includes("ocsp-pass"));
    assert.ok(!text.includes("issuer-sig"));
    assert.ok(!text.includes("crl-pass"));
    assert.ok(!text.includes("ldap;pass"));
    const certificate = output.components.find((component) =>
      component["bom-ref"]?.endsWith(`@sha256:${material.certSha256}`),
    );
    const extensions =
      certificate.cryptoProperties.certificateProperties.certificateExtensions;
    const extensionValue = (name) =>
      extensions.find((extension) => extension.commonExtensionName === name)
        .commonExtensionValue;
    assert.strictEqual(
      extensionValue("authorityInformationAccess"),
      "caIssuers=https://bucket.example.invalid/ca.crt; ocsp=http://ocsp.example.invalid/status",
    );
    assert.strictEqual(
      extensionValue("crlDistributionPoints"),
      "https://crl.example.invalid/ca.crl http://crl.example.invalid/ca.crl ldap://ldap.example.invalid/cn=CA,dc=example",
    );
  });
});

describe("review regressions", () => {
  it("a corrupted self-signed root is not reported as self-signed", () => {
    const der = Buffer.from(pemBlocks("rootA.crt")[0]);
    // Corrupt two signature bytes without breaking the DER structure.
    const corrupted = Buffer.from(der);
    corrupted[corrupted.length - 3] ^= 0xff;
    corrupted[corrupted.length - 5] ^= 0xff;
    const record = certRecordFromDer(corrupted, { location: "/corrupted" });
    assert.strictEqual(record.selfSigned, false);
    assert.strictEqual(record.selfSignedUnverified, undefined);
    assert.strictEqual(record.role, "intermediate");
  });

  it("one algorithm component per OID across mixed key sizes", async () => {
    const { execFileSync } = await import("node:child_process");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const work = mkdtempSync(join(tmpdir(), "cdxgen-mixed-"));
    try {
      const opensslBin = process.env.OPENSSL_BIN || "openssl";
      const keyPath = join(work, "k.key");
      execFileSync(
        opensslBin,
        [
          "genpkey",
          "-algorithm",
          "RSA",
          "-pkeyopt",
          "rsa_keygen_bits:1024",
          "-out",
          keyPath,
        ],
        { stdio: "ignore" },
      );
      execFileSync(
        opensslBin,
        [
          "req",
          "-x509",
          "-new",
          "-key",
          keyPath,
          "-subj",
          "/CN=Tiny Root",
          "-days",
          "30",
          "-out",
          join(work, "tiny.pem"),
        ],
        { stdio: "ignore" },
      );
      const tinyDer = pemCertificateDerBlocks(
        readFileSync(join(work, "tiny.pem"), "utf-8"),
      )[0];
      const collector = new CertificateCollector();
      collector.addRecords([
        certRecordFromDer(pemBlocks("rootA.crt")[0], { location: "/a" }),
        certRecordFromDer(tinyDer, { location: "/b" }),
      ]);
      const { components } = collector.build();
      const rsaAlgorithms = components.filter(
        (component) =>
          component.cryptoProperties.assetType === "algorithm" &&
          component.cryptoProperties.oid === "1.2.840.113549.1.1.1",
      );
      // The identity is (OID, parameter set) since issue 4930: RSA-2048 and
      // RSA-1024 are two components, one per key size, whatever key sizes
      // share the OID.
      assert.strictEqual(
        rsaAlgorithms.length,
        2,
        "one RSA algorithm component per key size",
      );
      for (const rsaAlgorithm of rsaAlgorithms) {
        assert.strictEqual(
          rsaAlgorithm.name,
          rsaAlgorithm.cryptoProperties.algorithmProperties
            .parameterSetIdentifier === "2048"
            ? "RSA-2048"
            : "RSA-1024",
        );
        assert.strictEqual(
          rsaAlgorithm.cryptoProperties.algorithmProperties
            .nistQuantumSecurityLevel,
          0,
        );
      }
      const refs = new Set(components.map((component) => component["bom-ref"]));
      for (const component of components) {
        const algorithmRef =
          component.cryptoProperties?.relatedCryptoMaterialProperties
            ?.algorithmRef;
        if (algorithmRef) {
          assert.ok(
            refs.has(algorithmRef),
            `algorithmRef ${algorithmRef} resolves`,
          );
        }
        for (const asset of component.cryptoProperties?.certificateProperties
          ?.relatedCryptographicAssets || []) {
          assert.ok(refs.has(asset.ref), `related asset ${asset.ref} resolves`);
        }
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("sizes EC keys the point walk cannot name", async () => {
    const { execFileSync } = await import("node:child_process");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const work = mkdtempSync(join(tmpdir(), "cdxgen-p384-"));
    try {
      const opensslBin = process.env.OPENSSL_BIN || "openssl";
      execFileSync(
        opensslBin,
        [
          "req",
          "-x509",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:P-384",
          "-nodes",
          "-keyout",
          join(work, "k.key"),
          "-subj",
          "/CN=P384 Root",
          "-days",
          "30",
          "-out",
          join(work, "p384.pem"),
        ],
        { stdio: "ignore" },
      );
      const der = pemCertificateDerBlocks(
        readFileSync(join(work, "p384.pem"), "utf-8"),
      )[0];
      const record = certRecordFromDer(der, { location: "/p384" });
      assert.strictEqual(record.keyName, "ECDSA-P384");
      assert.strictEqual(record.keyBits, 384);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("names ECDSA curves only from the real curve table", () => {
    assert.strictEqual(
      keyAlgorithmName({
        oid: "1.2.840.10045.2.1",
        curveOid: "1.2.840.10045.3.1.5",
      }),
      "ECDSA-prime239v2",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.2.840.10045.2.1", curveOid: "1.3.132.0.34" }),
      "ECDSA-P384",
    );
  });

  it("classifies a DER certificate with an unknown key OID", () => {
    const der = Buffer.from(pemBlocks("rootA.crt")[0]);
    const mutated = Buffer.from(der);
    const oidPattern = Buffer.from([
      0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ]);
    mutated[der.indexOf(oidPattern) + oidPattern.length - 1] = 0x3d;
    const classification = classifyCryptoFile(mutated);
    assert.strictEqual(classification.kind, "certificates");
    const record = certRecordFromDer(mutated, { location: "/x" });
    assert.strictEqual(record.keyName, "1.2.840.113549.1.1.61");
  });

  it("keeps repeatable issuer properties through component merges", () => {
    const left = {
      "bom-ref": "crypto/certificate/leaf@sha256:x",
      type: "cryptographic-asset",
      cryptoProperties: { assetType: "certificate" },
      evidence: { occurrences: [{ location: "/one" }] },
      properties: [
        { name: "cdx:crypto:issuerSpkiSha256", value: "11" },
        { name: "cdx:crypto:spkiSha256", value: "aa" },
      ],
    };
    const right = {
      "bom-ref": "crypto/certificate/leaf@sha256:x",
      type: "cryptographic-asset",
      cryptoProperties: { assetType: "certificate" },
      evidence: { occurrences: [{ location: "/two" }] },
      properties: [
        { name: "cdx:crypto:issuerSpkiSha256", value: "22" },
        { name: "cdx:crypto:issuerSpkiSha256", value: "11" },
      ],
    };
    const merged = mergeDuplicateCryptoComponents([left, right]);
    const issuers = merged[0].properties
      .filter((property) => property.name === "cdx:crypto:issuerSpkiSha256")
      .map((property) => property.value);
    assert.deepStrictEqual(issuers, ["11", "22"]);
  });

  it("deduplicates pin occurrences and rejects non-32-byte pins", () => {
    const collector = new CertificateCollector();
    collector.addPin({ spkiSha256: "aa", location: "/pin.xml" });
    collector.addPin({ spkiSha256: "aa", location: "/pin.xml" });
    collector.addPin({ spkiSha256: "bb", location: "/other.xml" });
    const { components } = collector.build();
    const pinned = components.filter(
      (component) =>
        component.cryptoProperties.assetType === "related-crypto-material",
    );
    const aa = pinned.find((component) => component.version === "aa");
    assert.strictEqual(aa.evidence.occurrences.length, 1);
    assert.strictEqual(pinned.length, 2);
    // A pin block with a digest that is not 32 bytes is ignored.
    const pins = androidNetworkSecurityConfigPins(
      `<?xml version="1.0"?>
       <network-security-config><pin-set>
         <pin digest="SHA-256">${Buffer.alloc(64).fill(1).toString("base64")}</pin>
         <pin digest="SHA-1">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
       </pin-set></network-security-config>`,
      { file: "/x.xml" },
    );
    assert.strictEqual(pins.length, 0);
  });

  it("drops file hashes once a certificate merges across locations", () => {
    const collector = new CertificateCollector();
    const fromReport = certRecordFromDer(pemBlocks("rootA.crt")[0], {
      location: "/one",
      sourceType: "ca-store",
    });
    collector.addRecords([fromReport]);
    const second = certRecordFromDer(pemBlocks("rootA.crt")[0], {
      location: "/two",
      sourceType: "server-config",
    });
    second.hashes = [{ alg: "SHA-256", content: "ab" }];
    collector.addRecords([second]);
    const { components } = collector.build();
    const rootA = components.find(
      (component) => component.name === "Demo Root A",
    );
    assert.strictEqual(rootA.evidence.occurrences.length, 2);
    assert.strictEqual(
      rootA.hashes,
      undefined,
      "hashes describe one file only",
    );
  });

  it("rejects materials whose digests are not SHA-256 length", () => {
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials([
      { kind: "certificate", certSha256: "deadbeef", path: "/short.pem" },
      { kind: "certificate", certSha256: "z".repeat(64), path: "/nonhex.pem" },
    ]);
    const { components } = collector.build();
    assert.strictEqual(
      components.filter(
        (component) => component.cryptoProperties?.assetType === "certificate",
      ).length,
      0,
    );
  });

  it("ignores non-string and non-boolean material fields", () => {
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials([
      {
        kind: "certificate",
        certSha256: "a".repeat(64),
        subject: 12345,
        issuer: null,
        name: "",
        isCA: "yes",
        path: "/hostile.pem",
      },
    ]);
    const { components } = collector.build();
    const certificate = components.find(
      (component) => component.cryptoProperties.assetType === "certificate",
    );
    assert.strictEqual(
      certificate.cryptoProperties.certificateProperties.subjectName,
      undefined,
    );
    assert.strictEqual(
      certificate.cryptoProperties.certificateProperties.issuerName,
      undefined,
    );
    assert.ok(certificate.name);
  });
});

describe("second review regressions", () => {
  it("keeps an RFC 4514 escaped comma inside the common name", () => {
    assert.strictEqual(commonNameFromDn("CN=Foo\\, Inc,O=Acme"), "Foo, Inc");
    assert.strictEqual(commonNameFromDn("O=Acme\nCN=Foo\\, Inc"), "Foo, Inc");
  });
  it("names a plugin certificate without a CN as the Node reader does, not after its country", () => {
    // The material trustinspector 4.2.0 reports for the Mozilla root
    // AC RAIZ FNMT-RCM in an Alpine CA bundle.
    const material = {
      kind: "certificate",
      name: "ES",
      subject: "OU=AC RAIZ FNMT-RCM,O=FNMT-RCM,C=ES",
      issuer: "OU=AC RAIZ FNMT-RCM,O=FNMT-RCM,C=ES",
      sha256:
        "ebc5570c29018c4d67b1aa127baf12f703b4611ebc17b7dab5573894179b93fa",
      path: "/etc/ssl/certs/ca-certificates.crt",
    };
    assert.strictEqual(
      certRecordFromTrustInspector(material).name,
      "AC RAIZ FNMT-RCM",
    );
    assert.strictEqual(
      certRecordFromTrustInspector({
        ...material,
        name: "Leaf",
        subject: "CN=Leaf,O=Acme",
      }).name,
      "Leaf",
    );
    // With no subject to name it, the plugin's name stands.
    assert.strictEqual(
      certRecordFromTrustInspector({ ...material, subject: undefined }).name,
      "ES",
    );
  });
  it("merges duplicate components without keeping one file's digests", () => {
    const a = {
      type: "cryptographic-asset",
      "bom-ref": "crypto/certificate/x@sha256:00",
      hashes: [{ alg: "SHA-256", content: "11" }],
      evidence: { occurrences: [{ location: "/a" }, { line: 3 }] },
    };
    const b = {
      type: "cryptographic-asset",
      "bom-ref": "crypto/certificate/x@sha256:00",
      hashes: [{ alg: "SHA-256", content: "22" }],
      evidence: { occurrences: [{ location: "/b" }] },
    };
    const [merged] = mergeDuplicateCryptoComponents([a, b]);
    assert.deepStrictEqual(
      merged.evidence.occurrences.map((o) => o.location),
      ["/a", "/b"],
    );
    assert.strictEqual(merged.hashes, undefined);
  });
  it("re-points internal:SrcFile at the first sorted occurrence after a merge", () => {
    // An observed-tls certificate merged with its on-disk twin: occurrences
    // sort the file path first, and SrcFile must agree with them.
    const observed = {
      type: "cryptographic-asset",
      "bom-ref": "crypto/certificate/x@sha256:00",
      properties: [{ name: "internal:SrcFile", value: "tls://a.test:443" }],
      evidence: { occurrences: [{ location: "tls://a.test:443" }] },
    };
    const onDisk = {
      type: "cryptographic-asset",
      "bom-ref": "crypto/certificate/x@sha256:00",
      properties: [
        { name: "internal:SrcFile", value: "/etc/ssl/certs/ca.crt" },
        { name: "cdx:crypto:issuerSpkiSha256", value: "ff".repeat(32) },
      ],
      evidence: { occurrences: [{ location: "/etc/ssl/certs/ca.crt" }] },
    };
    const [merged] = mergeDuplicateCryptoComponents([observed, onDisk]);
    assert.strictEqual(
      merged.properties.find((p) => p.name === "internal:SrcFile").value,
      "/etc/ssl/certs/ca.crt",
    );
    // The disk producer's issuer property still merges in.
    assert.strictEqual(
      merged.properties.find((p) => p.name === "cdx:crypto:issuerSpkiSha256")
        .value,
      "ff".repeat(32),
    );
  });
});

// The observed-chain fixtures safer-exec 1.2.0 really produced against the
// generated servers (test/data/tracebom-chain/README.md). The chain entries
// are the server's own claim about itself, so these tests also pin the
// untrusted-input handling.
const TRACEBOM_CHAIN = join("test", "data", "tracebom-chain");

function readTracebomCryptoResult() {
  return JSON.parse(
    readFileSync(join(TRACEBOM_CHAIN, "crypto-result.json"), "utf-8"),
  );
}

// The cipher entry whose chain contains a certificate with the given name.
function tracebomChainEntryByCertName(name) {
  for (const cipher of readTracebomCryptoResult().ciphers) {
    const entry = (cipher.chain || []).find(
      (chainEntry) => chainEntry.name === name,
    );
    if (entry) {
      return { cipher, entry };
    }
  }
  return assert.fail(`no chain entry named ${name} in the fixture`);
}

describe("certRecordFromObservedChainEntry()", () => {
  it("maps every field of a real observed leaf", () => {
    const { cipher, entry } = tracebomChainEntryByCertName("localhost");
    // The TLS 1.3 server presents no chain at all, so this entry is TLS 1.2.
    assert.strictEqual(cipher.protocol, "TLSv1.2");
    const record = certRecordFromObservedChainEntry(entry, {
      host: cipher.host,
    });
    assert.ok(record);
    assert.match(record.certSha256, /^[0-9a-f]{64}$/);
    assert.match(record.spkiSha256, /^[0-9a-f]{64}$/);
    assert.strictEqual(record.subject, entry.subject);
    assert.strictEqual(record.issuer, entry.issuer);
    assert.strictEqual(record.name, "localhost");
    assert.strictEqual(record.serialHex, entry.serialNumber);
    assert.strictEqual(record.notValidBefore, entry.notValidBefore);
    assert.strictEqual(record.notValidAfter, entry.notValidAfter);
    assert.strictEqual(record.version, 3);
    assert.strictEqual(record.signatureAlgorithm, entry.signatureAlgorithm);
    assert.strictEqual(
      record.signatureAlgorithmOid,
      entry.signatureAlgorithmOid,
    );
    assert.strictEqual(record.keyName, entry.keyName);
    assert.strictEqual(record.keyBits, entry.keyBits);
    assert.strictEqual(record.role, "leaf");
    assert.deepStrictEqual(record.occurrences, [
      { location: `tls://${cipher.host}`, sourceType: "observed-tls" },
    ]);
    assert.deepStrictEqual(record.sourceTypes, ["observed-tls"]);
  });

  it("agrees with the on-disk parse of the same certificate", () => {
    // Both chains have a leaf named localhost, so the fixture entries are
    // matched by the certificate hash of the committed PEM.
    const cryptoResult = readTracebomCryptoResult();
    const chainEntries = cryptoResult.ciphers.flatMap(
      (cipher) => cipher.chain || [],
    );
    for (const pem of [
      "c-leaf.pem",
      "c-int.pem",
      "c-root.pem",
      "h-leaf.pem",
      "h-int.pem",
      "h-root.pem",
    ]) {
      const onDisk = certRecordFromDer(
        pemCertificateDerBlocks(
          readFileSync(join(TRACEBOM_CHAIN, pem), "utf-8"),
        )[0],
        { location: "/etc/ssl/certs/ca.crt", sourceType: "ca-store" },
      );
      assert.ok(onDisk, pem);
      const entry = chainEntries.find(
        (chainEntry) => chainEntry.certSha256 === onDisk.certSha256,
      );
      assert.ok(entry, `${pem} missing from the observed chains`);
      const observed = certRecordFromObservedChainEntry(entry, {
        host: "localhost:9440",
      });
      // Same identity, so the same bom-ref and one merged component.
      assert.strictEqual(observed.certSha256, onDisk.certSha256, pem);
      assert.strictEqual(observed.spkiSha256, onDisk.spkiSha256, pem);
      assert.strictEqual(observed.serialHex, onDisk.serialHex, pem);
      assert.strictEqual(observed.subject, onDisk.subject, pem);
      assert.strictEqual(observed.keyName, onDisk.keyName, pem);
      assert.strictEqual(observed.role, onDisk.role, pem);
      assert.strictEqual(observed.name, onDisk.name, pem);
    }
  });

  it("classifies root, intermediate and leaf from the server's claim", () => {
    const leaf = certRecordFromObservedChainEntry(
      tracebomChainEntryByCertName("localhost").entry,
      {},
    );
    const intermediate = certRecordFromObservedChainEntry(
      tracebomChainEntryByCertName("Tracebom Test Intermediate").entry,
      {},
    );
    const root = certRecordFromObservedChainEntry(
      tracebomChainEntryByCertName("Tracebom Test Root").entry,
      {},
    );
    assert.strictEqual(leaf.role, "leaf");
    // safer-exec omits a false selfSigned (Go omitempty), so a non-self-
    // signed claim stays unset rather than asserted as false.
    assert.strictEqual(leaf.selfSigned, undefined);
    assert.strictEqual(intermediate.role, "intermediate");
    assert.strictEqual(root.role, "root");
    assert.strictEqual(root.selfSigned, true);
    assert.strictEqual(root.selfSignedUnverified, undefined);
  });

  it("marks a self-signed claim the observer could not verify", () => {
    const record = certRecordFromObservedChainEntry(
      {
        certSha256: "ab".repeat(32),
        selfSigned: true,
        selfSignedUnverified: true,
        isCA: true,
      },
      {},
    );
    assert.strictEqual(record.role, "root");
    assert.strictEqual(record.selfSignedUnverified, true);
  });

  it("keeps a version 1 self-signed claim a root", () => {
    const record = certRecordFromObservedChainEntry(
      { certSha256: "cd".repeat(32), selfSigned: true, version: 1 },
      {},
    );
    assert.strictEqual(record.role, "root");
  });

  it("rejects entries without a usable certificate hash", () => {
    assert.strictEqual(
      certRecordFromObservedChainEntry({ subject: "CN=x" }, {}),
      undefined,
    );
    assert.strictEqual(certRecordFromObservedChainEntry(null, {}), undefined);
    assert.strictEqual(
      certRecordFromObservedChainEntry({ certSha256: "nothex" }, {}),
      undefined,
    );
    assert.strictEqual(
      certRecordFromObservedChainEntry({ certSha256: "ab" }, {}),
      undefined,
    );
  });

  it("ignores junk fields instead of throwing", () => {
    const record = certRecordFromObservedChainEntry(
      {
        certSha256: "AB".repeat(32),
        spkiSha256: 42,
        subject: ["not", "a", "string"],
        issuer: { evil: true },
        serialNumber: "zz",
        version: "3",
        notValidBefore: "not a date",
        notValidAfter: Number.NaN,
        keyBits: "2048",
        isCA: "yes",
        selfSigned: 1,
        keyName: 65,
        signatureAlgorithm: null,
        spkiSha256Base64: false,
      },
      { host: "  example.test:443  " },
    );
    assert.strictEqual(record.certSha256, "ab".repeat(32));
    assert.strictEqual(record.spkiSha256, undefined);
    assert.strictEqual(record.subject, undefined);
    assert.strictEqual(record.serialHex, undefined);
    assert.strictEqual(record.version, undefined);
    assert.strictEqual(record.notValidBefore, undefined);
    assert.strictEqual(record.notValidAfter, undefined);
    assert.strictEqual(record.keyBits, undefined);
    assert.strictEqual(record.isCA, undefined);
    assert.strictEqual(record.selfSigned, undefined);
    assert.strictEqual(record.keyName, undefined);
    assert.strictEqual(record.signatureAlgorithm, undefined);
    assert.strictEqual(record.spkiSha256Base64, undefined);
    assert.strictEqual(record.role, "leaf");
    assert.deepStrictEqual(record.occurrences, [
      { location: "tls://example.test:443", sourceType: "observed-tls" },
    ]);
  });

  it("omits the occurrence when the connection has no host", () => {
    const record = certRecordFromObservedChainEntry(
      { certSha256: "ef".repeat(32) },
      {},
    );
    assert.deepStrictEqual(record.occurrences, []);
    assert.strictEqual(record.sourceTypes, undefined);
  });
});

describe("multi-valued cdx:crypto:sourceType", () => {
  const sourceTypes = (component) =>
    component.properties
      .filter((p) => p.name === "cdx:crypto:sourceType")
      .map((p) => p.value);
  const certComponent = (sourceType, location) => {
    const collector = new CertificateCollector();
    collector.addRecord(
      certRecordFromDer(pemBlocks("rootA.crt")[0], { location, sourceType }),
    );
    return collector
      .build()
      .components.find((c) => c.cryptoProperties.assetType === "certificate");
  };

  it("keeps every producer's sourceType, sorted, whatever the merge order", () => {
    const disk = () => certComponent("ca-store", "/etc/ssl/certs/a.crt");
    const observed = () =>
      certComponent("observed-tls", "tls://example.test:443");
    const container = () => certComponent("java-truststore", "/opt/cacerts");
    const forward = mergeDuplicateCryptoComponents([
      disk(),
      observed(),
      container(),
    ]);
    const backward = mergeDuplicateCryptoComponents([
      container(),
      observed(),
      disk(),
    ]);
    assert.strictEqual(forward.length, 1);
    assert.deepStrictEqual(sourceTypes(forward[0]), [
      "ca-store",
      "java-truststore",
      "observed-tls",
    ]);
    assert.deepStrictEqual(sourceTypes(backward[0]), sourceTypes(forward[0]));
  });

  it("does not duplicate values when merging twice", () => {
    const once = mergeDuplicateCryptoComponents([
      certComponent("ca-store", "/a.crt"),
      certComponent("observed-tls", "tls://h:443"),
    ]);
    const twice = mergeDuplicateCryptoComponents([
      ...once,
      certComponent("observed-tls", "tls://h:443"),
      certComponent("ca-store", "/a.crt"),
    ]);
    assert.deepStrictEqual(sourceTypes(twice[0]), ["ca-store", "observed-tls"]);
  });

  it("a collector that sees one certificate from two producers records both", () => {
    const collector = new CertificateCollector();
    const der = pemBlocks("rootA.crt")[0];
    collector.addRecord(
      certRecordFromDer(der, { location: "/x", sourceType: "ca-store" }),
    );
    collector.addRecord(
      certRecordFromDer(der, {
        location: "tls://h:1",
        sourceType: "observed-tls",
      }),
    );
    const cert = collector
      .build()
      .components.find((c) => c.cryptoProperties.assetType === "certificate");
    assert.deepStrictEqual(sourceTypes(cert), ["ca-store", "observed-tls"]);
  });

  it("a public key that is both certified and pinned records both", () => {
    const collector = new CertificateCollector();
    const der = pemBlocks("intA.crt")[0];
    const record = certRecordFromDer(der, {
      location: "/x",
      sourceType: "ca-store",
    });
    collector.addRecord(record);
    collector.addPin({
      spkiSha256: record.spkiSha256,
      location: "/res/xml/n.xml",
    });
    const key = collector
      .build()
      .components.find(
        (c) => c.cryptoProperties.assetType === "related-crypto-material",
      );
    assert.deepStrictEqual(sourceTypes(key), ["certificate", "pin"]);
  });

  it("a rule matching on any sourceType value still matches", async () => {
    const { evaluateRule, loadRules } = await import(
      "../stages/postgen/ruleEngine.js"
    );
    const component = mergeDuplicateCryptoComponents([
      certComponent("ca-store", "/a.crt"),
      certComponent("observed-tls", "tls://h:443"),
    ])[0];
    const rule = {
      id: "TEST-SRC",
      name: "any sourceType",
      description: "d",
      severity: "low",
      category: "cbom-security",
      condition:
        "components[$hasProp($, 'cdx:crypto:sourceType', 'observed-tls') and 'ca-store' in $propValues($, 'cdx:crypto:sourceType')]",
      location: '{"bomRef": $."bom-ref"}',
      message: "m",
    };
    assert.ok(loadRules);
    const findings = await evaluateRule(rule, { components: [component] });
    assert.strictEqual(findings.length, 1);
  });
});

describe("kubernetes TLS secrets: stringData, locations, hostile input", () => {
  const pemText = (name) => readFileSync(join(GENERATED, name), "utf-8");
  const b64 = (text) => Buffer.from(text).toString("base64");
  const indent = (text) =>
    text
      .trimEnd()
      .split("\n")
      .map((line) => `    ${line}`)
      .join("\n");
  // Private key bodies are generated at test time and never committed.
  const fakeKeyBody = randomBytes(24).toString("base64");
  const fakeKey = `-----BEGIN PRIVATE KEY-----\n${fakeKeyBody}\n-----END PRIVATE KEY-----\n`;

  it("reads stringData as plain PEM and lets it win over data", () => {
    const yaml = `apiVersion: v1
kind: Secret
type: kubernetes.io/tls
metadata:
  name: both
data:
  tls.crt: ${b64(pemText("rootB.crt"))}
stringData:
  tls.crt: |
${indent(pemText("rootA.crt"))}
`;
    const records = kubernetesTlsSecretRecords(yaml, { file: "/s.yaml" });
    assert.strictEqual(records.length, 1);
    assert.strictEqual(records[0].subject.includes("Demo Root A"), true);
    assert.strictEqual(
      records[0].occurrences[0].location,
      "/s.yaml#stringData.tls.crt",
    );
  });

  it("gives tls.crt and ca.crt their own locations and keeps the file path", () => {
    const yaml = `kind: Secret
type: kubernetes.io/tls
metadata: {name: pair}
data:
  tls.crt: ${b64(pemText("leaf.crt"))}
  ca.crt: ${b64(pemText("rootA.crt"))}
`;
    const collector = new CertificateCollector();
    collector.addRecords(
      kubernetesTlsSecretRecords(yaml, { file: "/deploy/s.yaml" }),
    );
    const certs = collector
      .build()
      .components.filter((c) => c.cryptoProperties.assetType === "certificate");
    const locations = certs.flatMap((c) =>
      c.evidence.occurrences.map((o) => o.location),
    );
    assert.deepStrictEqual(locations.sort(), [
      "/deploy/s.yaml#data.ca.crt",
      "/deploy/s.yaml#data.tls.crt",
    ]);
    for (const cert of certs) {
      assert.strictEqual(prop(cert, "internal:SrcFile"), "/deploy/s.yaml");
      assert.strictEqual(prop(cert, "cdx:crypto:k8sSecretName"), "pair");
    }
  });

  it("never writes tls.key, its body or its name into the output", () => {
    const yaml = `kind: Secret
type: kubernetes.io/tls
metadata: {name: keyed}
data:
  tls.crt: ${b64(pemText("leaf.crt"))}
  tls.key: ${b64(fakeKey)}
stringData:
  tls.key: |
${indent(fakeKey)}
`;
    const collector = new CertificateCollector();
    collector.addRecords(kubernetesTlsSecretRecords(yaml, { file: "/s.yaml" }));
    const built = JSON.stringify(collector.build());
    assert.ok(built.includes("api.example.test"));
    assert.ok(!built.includes("tls.key"));
    assert.ok(!built.includes(fakeKeyBody));
    assert.ok(!built.includes(b64(fakeKey)));
    assert.ok(!built.includes("PRIVATE KEY"));
  });

  it("reads the documents around a malformed one", () => {
    const yaml = `kind: Secret
type: kubernetes.io/tls
metadata: {name: first}
data:
  tls.crt: ${b64(pemText("rootA.crt"))}
---
kind: [unclosed
type: {{ broken
---
kind: Secret
type: kubernetes.io/tls
metadata: {name: last}
stringData:
  ca.crt: |
${indent(pemText("rootB.crt"))}
`;
    const records = kubernetesTlsSecretRecords(yaml, { file: "/m.yaml" });
    assert.deepStrictEqual(
      records.map((r) => r.occurrences[0].location).sort(),
      ["/m.yaml#data.tls.crt", "/m.yaml#stringData.ca.crt"],
    );
  });

  it("ignores other secret types, bad base64 and non-string values", () => {
    const yaml = `kind: Secret
type: Opaque
data:
  tls.crt: ${b64(pemText("rootA.crt"))}
---
kind: Secret
type: kubernetes.io/tls
data:
  tls.crt: "!!!not base64!!!"
  ca.crt: 12
stringData:
  tls.crt: [a, b]
`;
    assert.deepStrictEqual(
      kubernetesTlsSecretRecords(yaml, { file: "/x.yaml" }),
      [],
    );
  });
});

describe("srcFileOfLocation()", () => {
  it("strips a secret key only after a YAML file name", () => {
    assert.strictEqual(
      srcFileOfLocation("/k8s/tls.yaml#data.tls.crt"),
      "/k8s/tls.yaml",
    );
    assert.strictEqual(
      srcFileOfLocation("/k8s/tls.yml#stringData.ca.crt"),
      "/k8s/tls.yml",
    );
    assert.strictEqual(
      srcFileOfLocation("/r/certs/ca#data.crt"),
      "/r/certs/ca#data.crt",
    );
  });
});

describe("certificateRefsByLocation()", () => {
  it("indexes certificates by normalised occurrence location", () => {
    const certificate = (ref, locations) => ({
      "bom-ref": ref,
      cryptoProperties: { assetType: "certificate" },
      evidence: { occurrences: locations.map((location) => ({ location })) },
    });
    const index = certificateRefsByLocation(
      [
        certificate("crypto/certificate/b", ["/etc/ssl/certs/ca.pem"]),
        certificate("crypto/certificate/a", [
          "etc/ssl/certs/ca.pem",
          "/etc/ssl/certs/ca.pem",
          "/usr/share/other.pem",
        ]),
        {
          "bom-ref": "crypto/related-crypto-material/keystore/x",
          cryptoProperties: { assetType: "related-crypto-material" },
          evidence: { occurrences: [{ location: "/etc/ssl/certs/ca.pem" }] },
        },
        { "bom-ref": "pkg:npm/no-crypto@1.0.0" },
      ],
      (location) => location.replace(/^\/+/, ""),
    );
    // Sorted, one entry per certificate, only certificates.
    assert.deepStrictEqual(index.get("etc/ssl/certs/ca.pem"), [
      "crypto/certificate/a",
      "crypto/certificate/b",
    ]);
    assert.deepStrictEqual(index.get("usr/share/other.pem"), [
      "crypto/certificate/a",
    ]);
    assert.strictEqual(index.size, 2);
    assert.strictEqual(certificateRefsByLocation(undefined).size, 0);
  });
});

describe("file digests of trustinspector materials", () => {
  const report = JSON.parse(
    readFileSync(
      join(
        "test",
        "data",
        "cbom-nonconformant",
        "plugin-reports",
        "trustinspector-fix.json",
      ),
      "utf-8",
    ),
  );
  const material = (name, path, sha1, sha256) => ({
    ...report.materials.find(
      (candidate) =>
        candidate.kind === "certificate" && candidate.name === name,
    ),
    path,
    paths: [path],
    sha1,
    sha256,
  });
  const CHAIN_SHA1 = "1".repeat(40);
  const CHAIN_SHA256 = "a".repeat(64);
  const ONE_SHA1 = "2".repeat(40);
  const ONE_SHA256 = "b".repeat(64);
  const build = (materials) => {
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials(materials);
    return collector
      .build()
      .components.filter(
        (component) => component.cryptoProperties?.assetType === "certificate",
      );
  };
  const byName = (components, name) =>
    components.find((component) => component.name === name);

  it("are not attached to the certificates of a bundle", () => {
    // Two certificates, each listed with the digests of chain.pem.
    const components = build([
      material("rsa-exp-2p64plus1", "/chain.pem", CHAIN_SHA1, CHAIN_SHA256),
      material("good-rsa", "/chain.pem", CHAIN_SHA1, CHAIN_SHA256),
    ]);
    assert.strictEqual(components.length, 2);
    for (const component of components) {
      assert.strictEqual(
        component.hashes,
        undefined,
        `${component.name} carries the digest of the bundle`,
      );
    }
  });

  it("are attached to the only certificate in a file", () => {
    const components = build([
      material("lab-ca", "/one.crt", ONE_SHA1, ONE_SHA256),
      material("rsa-exp-2p64plus1", "/chain.pem", CHAIN_SHA1, CHAIN_SHA256),
      material("good-rsa", "/chain.pem", CHAIN_SHA1, CHAIN_SHA256),
    ]);
    assert.deepStrictEqual(byName(components, "lab-ca").hashes, [
      { alg: "SHA-1", content: ONE_SHA1 },
      { alg: "SHA-256", content: ONE_SHA256 },
    ]);
    assert.strictEqual(byName(components, "good-rsa").hashes, undefined);
  });

  it("count an unreadable entry as a certificate of its file", () => {
    const unreadable = {
      ...report.materials.find((candidate) => candidate.readable === false),
    };
    const path = unreadable.paths[0];
    const components = build([
      material("good-rsa", path, CHAIN_SHA1, CHAIN_SHA256),
      unreadable,
    ]);
    assert.strictEqual(byName(components, "good-rsa").hashes, undefined);
    // The unreadable entry keeps the digest of its own bytes.
    const entry = components.find(
      (component) => component.name === unreadable.name,
    );
    assert.deepStrictEqual(entry.hashes, [
      { alg: "SHA-256", content: unreadable.certSha256 },
    ]);
  });

  it("keep the old behaviour for one material on its own", () => {
    assert.strictEqual(
      certRecordFromTrustInspector(
        material("lab-ca", "/one.crt", ONE_SHA1, ONE_SHA256),
      ).hashes.length,
      2,
    );
  });
});

describe("private-key files name their algorithm (#5015)", () => {
  const pem = (key, type) => key.export({ type, format: "pem" }).toString();

  it("reads the algorithm, curve and modulus from a PEM private key", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const classification = classifyCryptoFile(Buffer.from(pem(ec, "sec1")));
    assert.strictEqual(classification.kind, "private-key");
    assert.strictEqual(classification.format, "SEC1");
    assert.strictEqual(classification.keyAlgorithmOid, "1.2.840.10045.2.1");
    assert.strictEqual(classification.keyCurveOid, "1.2.840.10045.3.1.7");
    const identity = privateKeyFileIdentity(classification);
    assert.strictEqual(
      identity?.bomRef,
      "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256",
    );
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    const rsaClassification = classifyCryptoFile(
      Buffer.from(pem(rsa, "pkcs8")),
    );
    assert.strictEqual(
      rsaClassification.keyAlgorithmOid,
      "1.2.840.113549.1.1.1",
    );
    assert.strictEqual(rsaClassification.keyBits, 2048);
    const ed = generateKeyPairSync("ed25519").privateKey;
    const edClassification = classifyCryptoFile(Buffer.from(pem(ed, "pkcs8")));
    assert.strictEqual(edClassification.keyAlgorithmOid, "1.3.101.112");
  });

  it("records every private key of a PEM bundle, without key bytes", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey;
    const ed = generateKeyPairSync("ed25519").privateKey;
    const bundle = Buffer.from(pem(ec, "sec1") + pem(ed, "pkcs8"));
    const classification = classifyCryptoFile(bundle);
    assert.strictEqual(classification.kind, "private-key");
    // The first key stays the file's top-level facts.
    assert.strictEqual(classification.format, "SEC1");
    assert.strictEqual(classification.keyCurveOid, "1.3.132.0.34");
    assert.deepStrictEqual(classification.privateKeys, [
      {
        format: "SEC1",
        keyAlgorithmOid: "1.2.840.10045.2.1",
        keyCurveOid: "1.3.132.0.34",
        spkiSha256: createHash("sha256")
          .update(createPublicKey(ec).export({ type: "spki", format: "der" }))
          .digest("hex"),
      },
      { format: "PKCS8", keyAlgorithmOid: "1.3.101.112" },
    ]);
    const serialized = JSON.stringify(classification);
    for (const key of [ec, ed]) {
      const body = pem(
        key,
        key.asymmetricKeyType === "ec" ? "sec1" : "pkcs8",
      ).split("\n")[1];
      assert.ok(!serialized.includes(body), "no key bytes in the result");
    }
  });

  it("joins the identity into the shared algorithm components", () => {
    const collector = new CertificateCollector();
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const identity = privateKeyFileIdentity(
      classifyCryptoFile(Buffer.from(pem(ec, "sec1"))),
    );
    collector.addPrivateKeyIdentity(identity, "/app/ec-private.pem");
    const { components } = collector.build();
    const algorithm = components.find(
      (component) => component["bom-ref"] === identity.bomRef,
    );
    assert.ok(algorithm);
    assert.strictEqual(
      algorithm.cryptoProperties.algorithmProperties.ellipticCurve,
      "nist/P-256",
    );
    assert.deepStrictEqual(algorithm.evidence.occurrences, [
      { location: "/app/ec-private.pem" },
    ]);
  });

  it("leaves an encrypted container and an OpenSSH key unnamed", () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    const encrypted = rsa.export({
      type: "pkcs8",
      format: "pem",
      cipher: "aes-256-cbc",
      passphrase: "x",
    });
    const encryptedClassification = classifyCryptoFile(Buffer.from(encrypted));
    assert.strictEqual(encryptedClassification.format, "ENCRYPTED-PKCS8");
    assert.strictEqual(encryptedClassification.keyAlgorithmOid, undefined);
    // The OpenSSH container is an SSH-side format (issue 4964): the label
    // classifies the file, and no key algorithm is read from it here.
    const openssh = Buffer.from(
      [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "b3BlbnNzaC1rZXktdjEAAAAA",
        "-----END OPENSSH PRIVATE KEY-----",
        "",
      ].join("\n"),
    );
    const opensshClassification = classifyCryptoFile(openssh);
    assert.strictEqual(opensshClassification.format, "OpenSSH");
    assert.strictEqual(opensshClassification.keyAlgorithmOid, undefined);
  });
});

// The minimal DER certificate the malformed-extension probes build: a v3
// self-signed EC certificate whose extensions are the ones under test, the
// shape the lenient Go reader probes with too.
const derElement = (tag, content) => {
  const length = content.length;
  if (length < 0x80) {
    return Buffer.concat([Buffer.from([tag, length]), content]);
  }
  const lengthBytes = [];
  let rest = length;
  while (rest > 0) {
    lengthBytes.unshift(rest & 0xff);
    rest >>= 8;
  }
  return Buffer.concat([
    Buffer.from([tag, 0x80 | lengthBytes.length, ...lengthBytes]),
    content,
  ]);
};
const derOidOf = (dotted) => {
  const arcs = dotted.split(".").map(Number);
  const bytes = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    if (arc < 0x80) {
      bytes.push(arc);
      continue;
    }
    const stack = [arc & 0x7f];
    let value = arc >> 7;
    while (value > 0) {
      stack.unshift((value & 0x7f) | 0x80);
      value >>= 7;
    }
    bytes.push(...stack);
  }
  return derElement(0x06, Buffer.from(bytes));
};
const derSequenceOf = (...parts) => derElement(0x30, Buffer.concat(parts));
const PROBE_ALGORITHM = derSequenceOf(
  derOidOf("1.2.840.10045.2.1"),
  derOidOf("1.2.840.10045.3.1.7"),
);
// The uncompressed secp256r1 base point (SEC 2, v2, section 2.4.2), so the
// probe certificates carry a public key the strict reader accepts as a
// point of the curve.
const PROBE_KEY_BITS = derElement(
  0x03,
  Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from(
      "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
      "hex",
    ),
  ]),
);
const PROBE_SPKI = derSequenceOf(PROBE_ALGORITHM, PROBE_KEY_BITS);
const PROBE_NAME = derSequenceOf();
const probeExtension = (oid, critical, content) =>
  derSequenceOf(
    derOidOf(oid),
    ...(critical ? [Buffer.from([0x01, 0x01, 0xff])] : []),
    derElement(0x04, content),
  );
const probeKeyUsage = (unused, ...bytes) =>
  probeExtension(
    "2.5.29.15",
    true,
    derElement(0x03, Buffer.from([unused, ...bytes])),
  );
const probeCertificate = (
  extensions,
  algorithm = PROBE_ALGORITHM,
  spki = PROBE_SPKI,
) =>
  derSequenceOf(
    derSequenceOf(
      Buffer.from([0xa0, 0x03, 0x02, 0x01, 0x02]),
      Buffer.from([0x02, 0x01, 0x01]),
      algorithm,
      PROBE_NAME,
      derSequenceOf(
        Buffer.from([0x17, 0x0d, ...Buffer.from("260101000000Z")]),
        Buffer.from([0x17, 0x0d, ...Buffer.from("360101000000Z")]),
      ),
      PROBE_NAME,
      spki,
      derElement(0xa3, derSequenceOf(...extensions)),
    ),
    algorithm,
    derElement(0x03, Buffer.from([0x00, 0x01, 0x02])),
  );

describe("malformed extensions (#5016)", () => {
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));

  it("reads no keyUsage from a damaged BIT STRING", () => {
    for (const [name, keyUsage] of Object.entries({
      "unused bits above seven": probeKeyUsage(0x08, 0x80),
      "an empty BIT STRING": probeExtension(
        "2.5.29.15",
        true,
        derElement(0x03, Buffer.alloc(0)),
      ),
      "no bits after the count": probeKeyUsage(0x00),
    })) {
      const fields = fieldsOf(probeCertificate([keyUsage]));
      assert.strictEqual(fields.keyUsage, undefined, `${name} names no use`);
    }
  });

  it("caps the named bits at the nine RFC 5280 names", () => {
    const fields = fieldsOf(
      probeCertificate([probeKeyUsage(0x00, 0xff, 0xff)]),
    );
    // Two bytes carry more bits than the RFC names; the extra bits are
    // padding, not uses.
    assert.strictEqual(fields.keyUsage.length, 9);
  });

  it("keeps the first occurrence of a duplicated extension", () => {
    // The strict parsers refuse a duplicated OID; the lenient readers keep
    // the certificate readable and report the first occurrence, and the two
    // values are never merged.
    const fields = fieldsOf(
      probeCertificate([
        probeKeyUsage(0x07, 0x80), // digitalSignature
        probeKeyUsage(0x02, 0x04), // keyCertSign
      ]),
    );
    assert.deepEqual(fields.keyUsage, ["digitalSignature"]);
  });

  it("keeps the purposes a damaged EKU child does not hide", () => {
    const purposes = derSequenceOf(
      derOidOf("1.3.6.1.5.5.7.3.1"), // id-kp-serverAuth
      derElement(0x0c, Buffer.from("not an oid")), // a damaged child
    );
    const fields = fieldsOf(
      probeCertificate([probeExtension("2.5.29.37", false, purposes)]),
    );
    assert.deepEqual(fields.extKeyUsage, ["serverAuth"]);
  });
});

// One P-256 self-signed certificate carrying keyUsage=critical,
// digitalSignature and extendedKeyUsage=serverAuth, generated once in a
// temporary directory; the probes below are DER edits of it. No private
// key is committed.
let usageProbeCertificate;
const usageProbeCertificateOnce = async () => {
  if (usageProbeCertificate) {
    return usageProbeCertificate;
  }
  const { execFileSync } = await import("node:child_process");
  const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const processModule = await import("node:process");
  const work = mkdtempSync(join(tmpdir(), "cdxgen-usage-probe-"));
  processModule.default.once("exit", () => {
    rmSync(work, { recursive: true, force: true });
  });
  execFileSync(
    process.env.OPENSSL_BIN || "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-keyout",
      join(work, "probe.key"),
      "-subj",
      "/CN=Usage Probe",
      "-days",
      "30",
      "-out",
      join(work, "probe.pem"),
      "-addext",
      "keyUsage=critical,digitalSignature",
      "-addext",
      "extendedKeyUsage=serverAuth",
    ],
    { stdio: "ignore" },
  );
  usageProbeCertificate = pemCertificateDerBlocks(
    readFileSync(join(work, "probe.pem"), "utf-8"),
  )[0];
  return usageProbeCertificate;
};

// The DER tree the probe edits walk: tag, content span and, for constructed
// tags, the children.
const probeNode = (der, start) => {
  const tag = der[start];
  const firstLength = der[start + 1];
  let headerLength = 2;
  let length = firstLength;
  if (firstLength & 0x80) {
    const count = firstLength & 0x7f;
    length = 0;
    for (let i = 0; i < count; i++) {
      length = length * 0x100 + der[start + 2 + i];
    }
    headerLength = 2 + count;
  }
  const contentStart = start + headerLength;
  const contentEnd = contentStart + length;
  const node = { tag, start, contentStart, contentEnd };
  if (tag & 0x20) {
    node.children = [];
    let position = contentStart;
    while (position < contentEnd) {
      const child = probeNode(der, position);
      node.children.push(child);
      position = child.contentEnd;
    }
  }
  return node;
};

const probeHeader = (tag, length) => {
  if (length < 0x80) {
    return Buffer.from([tag, length]);
  }
  const bytes = [];
  let rest = length;
  while (rest > 0) {
    bytes.unshift(rest & 0xff);
    rest >>= 8;
  }
  return Buffer.concat([
    Buffer.from([tag, 0x80 | bytes.length]),
    Buffer.from(bytes),
  ]);
};

// Rebuild the certificate with one element's content replaced, growing the
// length of every element that encloses it.
const probeRebuild = (node, der, replacement) => {
  let content;
  if (
    replacement &&
    node.contentStart === replacement.contentStart &&
    node.contentEnd === replacement.contentEnd
  ) {
    content = replacement.content;
  } else if (node.children) {
    content = Buffer.concat(
      node.children.map((child) => probeRebuild(child, der, replacement)),
    );
  } else {
    content = der.subarray(node.contentStart, node.contentEnd);
  }
  return Buffer.concat([probeHeader(node.tag, content.length), content]);
};

// The extnValue (the OCTET STRING content) of the first extension with this
// OID, as the node that holds it.
const probeExtnValueOf = (der, oidDotted) => {
  const arcs = oidDotted.split(".").map(Number);
  const bytes = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const stack = [arc & 0x7f];
    let value = arc >> 7;
    while (value > 0) {
      stack.unshift((value & 0x7f) | 0x80);
      value >>= 7;
    }
    bytes.push(...stack);
  }
  const pattern = Buffer.concat([
    Buffer.from([0x06, bytes.length]),
    Buffer.from(bytes),
  ]);
  const visit = (node) => {
    for (const child of node.children || []) {
      if (
        child.tag === 0x30 &&
        der
          .subarray(child.contentStart, child.contentStart + pattern.length)
          .equals(pattern)
      ) {
        const value = child.children.find((member) => member.tag === 0x04);
        if (value) {
          return value;
        }
      }
      const found = visit(child);
      if (found) {
        return found;
      }
    }
    return undefined;
  };
  return visit(probeNode(der, 0));
};

describe("usage probes against crypto/x509 (#5016)", () => {
  // The reference is Go's crypto/x509, the parser the strict report is
  // built on. crypto/x509.ParseCertificate (go1.27.4) on the same DER
  // edits of one certificate:
  //
  //   base                no error; KeyUsage=digitalSignature;
  //                       ExtKeyUsage=[serverAuth]
  //   keyUsage BIT STRING carrying the constructed bit
  //                       error: x509: invalid key usage
  //   extendedKeyUsage child carrying the constructed bit
  //                       error: x509: invalid extended key usages
  //   keyUsage extnValue with one trailing byte
  //                       no error; KeyUsage=digitalSignature;
  //                       ExtKeyUsage=[serverAuth]
  //   extendedKeyUsage extnValue with one trailing byte
  //                       no error; KeyUsage=digitalSignature;
  //                       ExtKeyUsage=[serverAuth]
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));
  const issuesOf = (der) => strictIssues(walkCertificate(der));

  it("keeps a well-formed certificate's usages", async () => {
    const der = await usageProbeCertificateOnce();
    const fields = fieldsOf(der);
    assert.deepEqual(fields.keyUsage, ["digitalSignature"]);
    assert.deepEqual(fields.extKeyUsage, ["serverAuth"]);
    assert.deepEqual(issuesOf(der), []);
  });

  it("refuses the constructed keyUsage BIT STRING", async () => {
    // crypto/x509 rejects the certificate ("invalid key usage"); the strict
    // report flags the extension and no use is named.
    const der = Buffer.from(await usageProbeCertificateOnce());
    const value = probeExtnValueOf(der, "2.5.29.15");
    der[value.contentStart] |= 0x20;
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.15"]);
  });

  it("refuses an extendedKeyUsage child that is not a primitive OID", async () => {
    // crypto/x509 rejects the certificate ("invalid extended key usages"),
    // for a constructed purpose OID and for a child of any other kind. The
    // strict report flags the extension; the lenient fields reader still
    // keeps the purposes it can decode around the damage.
    const base = await usageProbeCertificateOnce();
    const value = probeExtnValueOf(base, "2.5.29.37");
    const sequence = probeNode(base, value.contentStart);
    const withConstructedChild = Buffer.from(base);
    withConstructedChild[sequence.children[0].start] |= 0x20;
    assert.strictEqual(fieldsOf(withConstructedChild).extKeyUsage, undefined);
    assert.deepEqual(issuesOf(withConstructedChild), [
      "invalid-extension:2.5.29.37",
    ]);

    // One decodable purpose beside a UTF8String child: the fields reader
    // keeps the purposes a damaged child does not hide, while the strict
    // report flags the extension the way crypto/x509 refuses the
    // certificate.
    const damagedContent = Buffer.concat([
      base.subarray(sequence.contentStart, sequence.contentEnd),
      Buffer.from([0x0c, 0x01, 0x78]),
    ]);
    const withDamagedChild = probeRebuild(probeNode(base, 0), base, {
      contentStart: value.contentStart,
      contentEnd: value.contentEnd,
      content: Buffer.concat([
        probeHeader(0x30, damagedContent.length),
        damagedContent,
      ]),
    });
    assert.deepEqual(fieldsOf(withDamagedChild).extKeyUsage, ["serverAuth"]);
    assert.deepEqual(issuesOf(withDamagedChild), [
      "invalid-extension:2.5.29.37",
    ]);
  });

  it("reads keyUsage past trailing bytes in extnValue", async () => {
    // crypto/x509 accepts the certificate and reads digitalSignature; the
    // BIT STRING is followed by one byte inside the extnValue OCTET STRING,
    // and every enclosing length grows by one.
    const der = await usageProbeCertificateOnce();
    const value = probeExtnValueOf(der, "2.5.29.15");
    const padded = probeRebuild(probeNode(der, 0), der, {
      contentStart: value.contentStart,
      contentEnd: value.contentEnd,
      content: Buffer.concat([
        der.subarray(value.contentStart, value.contentEnd),
        Buffer.from([0x00]),
      ]),
    });
    const fields = fieldsOf(padded);
    assert.deepEqual(fields.keyUsage, ["digitalSignature"]);
    assert.deepEqual(fields.extKeyUsage, ["serverAuth"]);
    assert.deepEqual(issuesOf(padded), []);
  });

  it("reads the purposes past trailing bytes in extnValue", async () => {
    const der = await usageProbeCertificateOnce();
    const value = probeExtnValueOf(der, "2.5.29.37");
    const padded = probeRebuild(probeNode(der, 0), der, {
      contentStart: value.contentStart,
      contentEnd: value.contentEnd,
      content: Buffer.concat([
        der.subarray(value.contentStart, value.contentEnd),
        Buffer.from([0x00]),
      ]),
    });
    const fields = fieldsOf(padded);
    assert.deepEqual(fields.keyUsage, ["digitalSignature"]);
    assert.deepEqual(fields.extKeyUsage, ["serverAuth"]);
    assert.deepEqual(issuesOf(padded), []);
  });

  it("keeps the trailing-data behaviour of a PEM block with bytes after the certificate", async () => {
    // Bytes after the certificate inside one PEM block are a different
    // defect from bytes inside one extnValue: the trailing flag describes
    // them, and the record carries the trailing-data issue.
    const der = await usageProbeCertificateOnce();
    const body = Buffer.concat([der, Buffer.from([0x00])])
      .toString("base64")
      .replace(/(.{64})/g, "$1\n");
    const pem = `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
    const entries = recordsFromEntries(
      classifyCryptoFile(Buffer.from(pem)).entries,
      {
        location: "/trailing.pem",
        fileBase: "trailing.pem",
      },
    );
    assert.strictEqual(entries.length, 1);
    assert.strictEqual(entries[0].parseIssues?.includes("trailing-data"), true);
    assert.deepEqual(entries[0].keyUsage, ["digitalSignature"]);
  });
});

describe("every extension reads the first element of extnValue (#5016)", () => {
  // The reference is Go's processExtensions (crypto/x509 parser.go), which
  // reads the first element of each extnValue and, except for name
  // constraints, never checks what follows it. The probes are DER edits of
  // one certificate built by the minimal builder: one trailing byte inside
  // the extnValue after the element, every enclosing length grown by one.
  // x509.ParseCertificate (go1.27.4) on the same edits:
  //
  //   padded 2.5.29.15: no error; KeyUsage=[digitalSignature]
  //   padded 2.5.29.17: no error; DNSNames=[padded.example]
  //   padded 2.5.29.19: no error; IsCA=true MaxPathLen=2
  //   padded 2.5.29.30: error: x509: invalid NameConstraints extension
  //   padded 2.5.29.31: no error;
  //                     CRLDistributionPoints=[http://crl.example/revoke.crl]
  //   padded 2.5.29.32: no error; PolicyIdentifiers=[2.23.140.1.2.1]
  //   padded 2.5.29.35: no error; AuthorityKeyId 20 bytes
  //   padded 2.5.29.37: no error; ExtKeyUsage=[serverAuth]
  //   padded 2.5.29.14: no error; SubjectKeyId 20 bytes
  //   padded 1.3.6.1.5.5.7.1.1: no error; OCSPServer=[http://ocsp.example]
  //                     IssuingCertificateURL=[http://ca.example/issuer.crt]
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));
  const issuesOf = (der) => strictIssues(walkCertificate(der));
  const paddedWith = (oid, content, critical = false) => {
    const der = probeCertificate([probeExtension(oid, critical, content)]);
    const value = probeExtnValueOf(der, oid);
    return probeRebuild(probeNode(der, 0), der, {
      contentStart: value.contentStart,
      contentEnd: value.contentEnd,
      content: Buffer.concat([
        der.subarray(value.contentStart, value.contentEnd),
        Buffer.from([0x00]),
      ]),
    });
  };

  it("reads the subject key identifier past trailing bytes in extnValue", () => {
    // crypto/x509: no error, SubjectKeyId 20 bytes. The reader reads
    // the first TLV of the extnValue and ignores what follows it.
    const der = paddedWith(
      "2.5.29.14",
      derElement(0x04, Buffer.alloc(20, 0xab)),
    );
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(fieldsOf(der).subjectKeyId, "ab".repeat(20));
  });

  it("reads the authority key identifier past trailing bytes in extnValue", () => {
    // crypto/x509: no error, AuthorityKeyId 20 bytes.
    const der = paddedWith(
      "2.5.29.35",
      derSequenceOf(derElement(0x80, Buffer.alloc(20, 0xcd))),
    );
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(fieldsOf(der).authorityKeyId, "cd".repeat(20));
  });

  it("reads basic constraints past trailing bytes in extnValue", () => {
    // crypto/x509: no error, IsCA=true MaxPathLen=2.
    const der = paddedWith(
      "2.5.29.19",
      derSequenceOf(
        Buffer.from([0x01, 0x01, 0xff]),
        derElement(0x02, Buffer.from([0x02])),
      ),
      true,
    );
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(fieldsOf(der).isCA, true);
    assert.strictEqual(fieldsOf(der).pathLen, 2);
  });

  it("reads the DNS names past trailing bytes in extnValue", () => {
    // crypto/x509: no error, DNSNames=[padded.example].
    const der = paddedWith(
      "2.5.29.17",
      derSequenceOf(derElement(0x82, Buffer.from("padded.example"))),
    );
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).dnsNames, ["padded.example"]);
  });

  it("accepts the CRL distribution points past trailing bytes in extnValue", () => {
    // crypto/x509: no error, CRLDistributionPoints=[http://crl.example/
    // revoke.crl].
    const der = paddedWith(
      "2.5.29.31",
      derSequenceOf(
        derSequenceOf(
          derElement(
            0xa0,
            derElement(
              0xa0,
              derElement(0x86, Buffer.from("http://crl.example/revoke.crl")),
            ),
          ),
        ),
      ),
    );
    assert.deepEqual(issuesOf(der), []);
  });

  it("accepts the certificate policies past trailing bytes in extnValue", () => {
    // crypto/x509: no error, PolicyIdentifiers=[2.23.140.1.2.1].
    const der = paddedWith(
      "2.5.29.32",
      derSequenceOf(derSequenceOf(derOidOf("2.23.140.1.2.1"))),
    );
    assert.deepEqual(issuesOf(der), []);
  });

  it("accepts the authority information access past trailing bytes in extnValue", () => {
    // crypto/x509: no error, OCSPServer=[http://ocsp.example]
    // IssuingCertificateURL=[http://ca.example/issuer.crt].
    const der = paddedWith(
      "1.3.6.1.5.5.7.1.1",
      derSequenceOf(
        derSequenceOf(
          derOidOf("1.3.6.1.5.5.7.48.1"),
          derElement(0x86, Buffer.from("http://ocsp.example")),
        ),
      ),
    );
    assert.deepEqual(issuesOf(der), []);
  });

  it("keeps refusing trailing bytes in the name constraints extnValue", () => {
    // The one exception: crypto/x509's parseNameConstraintsExtension
    // requires the extnValue to be empty after the toplevel SEQUENCE
    // (!outer.Empty()) and refuses the padded certificate with "x509:
    // invalid NameConstraints extension". That check stays here for this
    // extension alone.
    const der = paddedWith(
      "2.5.29.30",
      derSequenceOf(
        derElement(
          0xa0,
          derSequenceOf(
            derSequenceOf(derElement(0x82, Buffer.from("example1"))),
          ),
        ),
      ),
    );
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.30"]);
  });

  it("reads keyUsage past trailing bytes in extnValue", () => {
    // crypto/x509: no error, KeyUsage=[digitalSignature]. The reader
    // reads the first element of the extnValue and ignores what follows.
    const der = paddedWith(
      "2.5.29.15",
      derElement(0x03, Buffer.from([0x07, 0x80])),
      true,
    );
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).keyUsage, ["digitalSignature"]);
  });

  it("reads the purposes past trailing bytes in extnValue", () => {
    // crypto/x509: no error, ExtKeyUsage=[serverAuth]. The reader reads
    // past trailing bytes inside extnValue.
    const der = paddedWith(
      "2.5.29.37",
      derSequenceOf(derOidOf("1.3.6.1.5.5.7.3.1")),
    );
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).extKeyUsage, ["serverAuth"]);
  });

  it("keeps refusing a shape inside the subjectKeyIdentifier element", () => {
    // crypto/x509 refuses the certificate with "x509: invalid subject key
    // identifier" when the extnValue holds a BOOLEAN TRUE instead of the
    // OCTET STRING, with and without one trailing byte after it (go1.27.4
    // probe). The rule that reads past trailing bytes does not relax this
    // check.
    const inside = probeCertificate([
      probeExtension("2.5.29.14", false, Buffer.from([0x01, 0x01, 0xff])),
    ]);
    assert.deepEqual(issuesOf(inside), ["invalid-extension:2.5.29.14"]);
    assert.strictEqual(fieldsOf(inside).subjectKeyId, undefined);
    assert.deepEqual(
      issuesOf(paddedWith("2.5.29.14", Buffer.from([0x01, 0x01, 0xff]))),
      ["invalid-extension:2.5.29.14"],
    );
  });

  it("keeps refusing a shape inside the CRL distribution points element", () => {
    // crypto/x509 refuses the certificate with "x509: invalid CRL
    // distribution point" when a child of the outer SEQUENCE is not a
    // DistributionPoint, with and without one trailing byte after the
    // element (go1.27.4 probe). The child check does not depend on the
    // trailing byte.
    const inside = probeCertificate([
      probeExtension(
        "2.5.29.31",
        false,
        derSequenceOf(
          derSequenceOf(
            derElement(
              0xa0,
              derElement(
                0xa0,
                derElement(0x86, Buffer.from("http://crl.example/revoke.crl")),
              ),
            ),
          ),
          Buffer.from([0x05, 0x00]),
        ),
      ),
    ]);
    assert.deepEqual(issuesOf(inside), ["invalid-extension:2.5.29.31"]);
    assert.deepEqual(
      issuesOf(
        paddedWith(
          "2.5.29.31",
          derSequenceOf(
            derSequenceOf(
              derElement(
                0xa0,
                derElement(
                  0xa0,
                  derElement(
                    0x86,
                    Buffer.from("http://crl.example/revoke.crl"),
                  ),
                ),
              ),
            ),
            Buffer.from([0x05, 0x00]),
          ),
        ),
      ),
      ["invalid-extension:2.5.29.31"],
    );
  });
});

describe("the extended key usage names of both readers (#5016)", () => {
  // The reference is the oidExtKeyUsage* block of Go's crypto/x509/x509.go
  // (go1.27.4, near lines 680 to 697). crypto/x509 assigns the three ipsec
  // purposes to 1.3.6.1.5.5.7.3.5, .6 and .7, msSGC to
  // 1.3.6.1.4.1.311.10.3.3, nsSGC to 2.16.840.1.113730.4.1,
  // microsoftCommercialCodeSigning to 1.3.6.1.4.1.311.2.1.22 and
  // microsoftKernelCodeSigning to 1.3.6.1.4.1.311.61.1.1.
  const purposesOf = (der) =>
    recordsFromEntries(classifyCryptoFile(der).entries, {
      location: "/eku.pem",
      fileBase: "eku.pem",
    })[0].extKeyUsage;
  const ekuCertificate = (...oids) =>
    probeCertificate([
      probeExtension("2.5.29.37", false, derSequenceOf(...oids)),
    ]);

  it("names the purposes crypto/x509 knows from the Node fallback", () => {
    const der = ekuCertificate(
      ...[
        "2.5.29.37.0",
        "1.3.6.1.5.5.7.3.1",
        "1.3.6.1.5.5.7.3.2",
        "1.3.6.1.5.5.7.3.3",
        "1.3.6.1.5.5.7.3.4",
        "1.3.6.1.5.5.7.3.5",
        "1.3.6.1.5.5.7.3.6",
        "1.3.6.1.5.5.7.3.7",
        "1.3.6.1.5.5.7.3.8",
        "1.3.6.1.5.5.7.3.9",
        "1.3.6.1.4.1.311.10.3.3",
        "2.16.840.1.113730.4.1",
        "1.3.6.1.4.1.311.2.1.22",
        "1.3.6.1.4.1.311.61.1.1",
      ].map(derOidOf),
    );
    // The names sorted, every row of the one table.
    assert.deepEqual(purposesOf(der), [
      "any",
      "clientAuth",
      "codeSigning",
      "emailProtection",
      "ipsecEndSystem",
      "ipsecTunnel",
      "ipsecUser",
      "microsoftCommercialCodeSigning",
      "microsoftKernelCodeSigning",
      "msSGC",
      "nsSGC",
      "ocspSigning",
      "serverAuth",
      "timeStamping",
    ]);
  });

  it("names msSGC and nsSGC", () => {
    const der = ekuCertificate(
      derOidOf("1.3.6.1.4.1.311.10.3.3"),
      derOidOf("2.16.840.1.113730.4.1"),
    );
    assert.deepEqual(purposesOf(der), ["msSGC", "nsSGC"]);
  });

  it("names 1.3.6.1.4.1.311.10.3.1 with its dotted OID", () => {
    // The OID carries no row in the Go table, so the dotted OID is the
    // name.
    const der = ekuCertificate(derOidOf("1.3.6.1.4.1.311.10.3.1"));
    assert.deepEqual(purposesOf(der), ["1.3.6.1.4.1.311.10.3.1"]);
  });

  it("names the purposes of a TRUSTED CERTIFICATE block through the same table", () => {
    // OpenSSL writes the trusted and rejected purpose OIDs after the
    // certificate in an X509_CERT_AUX; the same table names them.
    const certificate = probeCertificate([probeKeyUsage(0x07, 0x80)]);
    const aux = derSequenceOf(
      derSequenceOf(derOidOf("1.3.6.1.4.1.311.10.3.3")),
      // reject [0] is implicit, so the OID TLVs follow the [0] directly.
      derElement(0xa0, derOidOf("2.16.840.1.113730.4.1")),
    );
    const body = Buffer.concat([certificate, aux])
      .toString("base64")
      .replace(/(.{64})/g, "$1\n");
    const pem = `-----BEGIN TRUSTED CERTIFICATE-----\n${body}\n-----END TRUSTED CERTIFICATE-----\n`;
    const record = recordsFromEntries(
      classifyCryptoFile(Buffer.from(pem)).entries,
      {
        location: "/trusted.pem",
        fileBase: "trusted.pem",
      },
    )[0];
    assert.deepEqual(record.trustAcceptedPurposes, ["msSGC"]);
    assert.deepEqual(record.trustRejectedPurposes, ["nsSGC"]);
  });

  it("gives the stubbed trustinspector report and the Node fallback the same purpose names", () => {
    // The plugin road reads the purpose names from the report materials,
    // whose table cdxgen-plugins-bin corrected the same way; the fallback
    // road reads them from the DER. Both name one certificate's purposes
    // identically.
    const record = recordsFromEntries(
      classifyCryptoFile(
        ekuCertificate(
          derOidOf("1.3.6.1.4.1.311.10.3.3"),
          derOidOf("2.16.840.1.113730.4.1"),
        ),
      ).entries,
      {
        location: "/eku.pem",
        fileBase: "eku.pem",
      },
    )[0];
    const extensionValue = (component) =>
      component.cryptoProperties.certificateProperties.certificateExtensions?.find(
        (extension) => extension.commonExtensionName === "extendedKeyUsage",
      )?.commonExtensionValue;
    const fallbackCollector = new CertificateCollector();
    fallbackCollector.addRecord(record);
    const fallbackComponent = fallbackCollector
      .build()
      .components.find(
        (component) => component.cryptoProperties?.assetType === "certificate",
      );
    const pluginCollector = new CertificateCollector();
    pluginCollector.addTrustInspectorMaterials([
      {
        kind: "certificate",
        path: "/eku-report.crt",
        name: "eku-report",
        trustDomain: "generic",
        sourceType: "generic",
        certSha256: record.certSha256,
        spkiSha256: record.spkiSha256,
        version: 3,
        selfSigned: true,
        keyName: "ECDSA-P256",
        keyBits: 256,
        keyAlgorithmOid: "1.2.840.10045.2.1",
        extKeyUsage: ["msSGC", "nsSGC"],
      },
    ]);
    const pluginComponent = pluginCollector
      .build()
      .components.find(
        (component) => component.cryptoProperties?.assetType === "certificate",
      );
    assert.strictEqual(extensionValue(pluginComponent), "msSGC,nsSGC");
    assert.strictEqual(
      extensionValue(pluginComponent),
      extensionValue(fallbackComponent),
    );
  });
});

describe("the keyUsage BIT STRING padding (#5016)", () => {
  // ReadASN1BitString (cryptobyte asn1.go, go1.27.4) refuses a padding
  // count above seven, a bit string whose only octet is a non-zero
  // padding count, and a padding bit set in the last octet. The
  // crypto/x509 answers, for the keyUsage BIT STRING contents:
  //
  //   padding 07 81:        error: x509: invalid key usage
  //   padding 07 80:        no error; KeyUsage=[digitalSignature]
  //   padding 08, no octet: error: x509: invalid key usage
  //   padding 07, no octet: error: x509: invalid key usage
  //   padding 00, no octet: no error; KeyUsage=[]
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));
  const issuesOf = (der) => strictIssues(walkCertificate(der));

  it("refuses a padding bit set in the last octet", () => {
    // crypto/x509 refuses the certificate ("x509: invalid key usage")
    // for the content 07 81: the seventh bit names digitalSignature
    // and the eighth is padding, and a padding bit must be clear.
    const der = probeCertificate([probeKeyUsage(0x07, 0x81)]);
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.15"]);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });

  it("keeps a padding bit that is clear", () => {
    // crypto/x509 reads digitalSignature from the content 07 80; it pins
    // the acceptance the refusal rules must keep.
    const der = probeCertificate([probeKeyUsage(0x07, 0x80)]);
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).keyUsage, ["digitalSignature"]);
  });

  it("keeps refusing a padding count above seven", () => {
    // crypto/x509 refuses the certificate for the content 08 with no
    // octet after the count.
    const der = probeCertificate([probeKeyUsage(0x08)]);
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.15"]);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });

  it("refuses an empty bit string with a non-zero padding count", () => {
    // crypto/x509 refuses the certificate for the content 07 with no
    // octet after the count.
    const der = probeCertificate([probeKeyUsage(0x07)]);
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.15"]);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });

  it("keeps an empty bit string with a zero padding count", () => {
    // crypto/x509 parses the certificate and names no use for the
    // content 00 with no octet after the count; it pins the acceptance
    // the refusal rules must keep.
    const der = probeCertificate([probeKeyUsage(0x00)]);
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });
});

describe("certificate usages survive a refused curve (#5016)", () => {
  const fixture = (name) => readFileSync(join(GENERATED, name));

  it("reads the usage bits of a secp256k1 certificate from the walk", () => {
    const classification = classifyCryptoFile(fixture("secp256k1.crt"));
    const record = recordsFromEntries(classification.entries, {
      location: "/secp256k1.crt",
      fileBase: "secp256k1.crt",
    })[0];
    assert.deepStrictEqual(record.keyUsage, ["digitalSignature"]);
    assert.deepStrictEqual(record.extKeyUsage, ["codeSigning"]);
    // The P-256 twin reads the same way.
    const twin = recordsFromEntries(
      classifyCryptoFile(fixture("prime256v1.crt")).entries,
      {
        location: "/prime256v1.crt",
        fileBase: "prime256v1.crt",
      },
    )[0];
    assert.deepStrictEqual(twin.keyUsage, ["digitalSignature"]);
    assert.deepStrictEqual(twin.extKeyUsage, ["codeSigning"]);
    // Both certificates carry the extensions in the component.
    for (const entry of [record, twin]) {
      const collector = new CertificateCollector();
      collector.addRecord(entry);
      const certificate = collector
        .build()
        .components.find(
          (component) =>
            component.cryptoProperties?.assetType === "certificate",
        );
      const extensions =
        certificate.cryptoProperties.certificateProperties.certificateExtensions.map(
          (extension) => extension.commonExtensionName,
        );
      assert.ok(extensions.includes("keyUsage"), `${entry.name} has keyUsage`);
      assert.ok(
        extensions.includes("extendedKeyUsage"),
        `${entry.name} has extendedKeyUsage`,
      );
    }
  });

  it("names an agreement-only key ECDH, and a signing key ECDSA", () => {
    const collector = new CertificateCollector();
    const material = {
      kind: "certificate",
      path: "/prime256v1-ka.crt",
      name: "ka",
      trustDomain: "generic",
      sourceType: "generic",
      certSha256: "a".repeat(64),
      spkiSha256: "b".repeat(64),
      version: 3,
      isCA: true,
      selfSigned: true,
      role: "root",
      keyName: "ECDSA-P256",
      keyBits: 256,
      keyAlgorithmOid: "1.2.840.10045.2.1",
      keyUsage: ["keyAgreement"],
      extKeyUsage: ["serverAuth"],
    };
    collector.addRecord(certRecordFromTrustInspector(material));
    const { components } = collector.build();
    const algorithm = components.find(
      (component) => component.cryptoProperties?.assetType === "algorithm",
    );
    assert.strictEqual(algorithm.name, "ECDH-P256");
    assert.strictEqual(
      algorithm.cryptoProperties.algorithmProperties.algorithmFamily,
      "ECDH",
    );
    assert.strictEqual(
      algorithm.cryptoProperties.algorithmProperties.primitive,
      "key-agree",
    );
    // The ref names the key, not the use.
    assert.strictEqual(
      algorithm["bom-ref"],
      "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256",
    );
    const publicKey = components.find(
      (component) =>
        component.cryptoProperties?.assetType === "related-crypto-material",
    );
    assert.strictEqual(publicKey.name, "ECDH-P256");

    // A signing sighting, or a mixed curve, keeps ECDSA.
    const signing = new CertificateCollector();
    signing.addRecord(
      certRecordFromTrustInspector({
        ...material,
        keyUsage: ["digitalSignature"],
        spkiSha256: "c".repeat(64),
        certSha256: "d".repeat(64),
        name: "lab2",
      }),
    );
    const signingComponents = signing.build().components;
    assert.strictEqual(
      signingComponents.find(
        (component) => component.cryptoProperties?.assetType === "algorithm",
      ).name,
      "ECDSA-P256",
    );
    const mixed = new CertificateCollector();
    mixed.addRecord(certRecordFromTrustInspector(material));
    mixed.addRecord(
      certRecordFromTrustInspector({
        ...material,
        keyUsage: ["digitalSignature"],
        spkiSha256: "c".repeat(64),
        certSha256: "d".repeat(64),
        name: "lab2",
      }),
    );
    const mixedComponents = mixed.build().components;
    assert.strictEqual(
      mixedComponents.find(
        (component) => component.cryptoProperties?.assetType === "algorithm",
      ).name,
      "ECDSA-P256",
    );
  });
});

describe("a CA key and a sighting that states no keyUsage (#5016)", () => {
  const record = (overrides) =>
    certRecordFromTrustInspector({
      kind: "certificate",
      path: "/pki/lab.crt",
      name: "lab",
      trustDomain: "generic",
      sourceType: "generic",
      certSha256: "a".repeat(64),
      spkiSha256: "b".repeat(64),
      version: 3,
      isCA: true,
      selfSigned: true,
      role: "root",
      keyName: "ECDSA-P256",
      keyBits: 256,
      keyAlgorithmOid: "1.2.840.10045.2.1",
      extKeyUsage: ["serverAuth"],
      ...overrides,
    });

  it("keeps a CA certified for certificate and CRL signing a signing key", () => {
    // A CA states keyCertSign and cRLSign, often without
    // digitalSignature; those bits sign things, so the key stays in its
    // signing family even when keyAgreement is also set.
    const collector = new CertificateCollector();
    collector.addRecord(
      record({
        keyUsage: ["keyAgreement", "keyCertSign", "cRLSign"],
      }),
    );
    const algorithm = collector
      .build()
      .components.find(
        (component) => component.cryptoProperties?.assetType === "algorithm",
      );
    assert.strictEqual(algorithm.name, "ECDSA-P256");
    assert.strictEqual(
      algorithm.cryptoProperties.algorithmProperties.algorithmFamily,
      "ECDSA",
    );
  });

  it("keeps the shared curve ECDSA when one sighting states no keyUsage", () => {
    // The two certificates share the id-ecPublicKey identity, but only
    // one states keyAgreement. The other states no keyUsage at all, which
    // leaves signing open, so the shared algorithm component stays in the
    // signing family instead of becoming ECDH on the stated sighting
    // alone.
    const collector = new CertificateCollector();
    collector.addRecord(record({ keyUsage: ["keyAgreement"] }));
    collector.addRecord(
      record({
        name: "ca",
        keyUsage: undefined,
        spkiSha256: "c".repeat(64),
        certSha256: "d".repeat(64),
      }),
    );
    const components = collector.build().components;
    assert.strictEqual(
      components.find(
        (component) => component.cryptoProperties?.assetType === "algorithm",
      ).name,
      "ECDSA-P256",
    );
    // The key with the stated agreement still names itself ECDH; the key
    // with no statement keeps the table name.
    const publicKeys = components.filter(
      (component) =>
        component.cryptoProperties?.assetType === "related-crypto-material",
    );
    const byRef = new Map(publicKeys.map((key) => [key["bom-ref"], key.name]));
    assert.strictEqual(
      byRef.get(`crypto/public-key/ECDH-P256@spki-sha256:${"b".repeat(64)}`),
      "ECDH-P256",
    );
    assert.strictEqual(
      byRef.get(`crypto/public-key/ECDSA-P256@spki-sha256:${"c".repeat(64)}`),
      "ECDSA-P256",
    );
  });
});

// One P-256 key with self-signed certificates over it, generated once for
// the shared-key tests: `agreement` and `agreementTwo` are distinct
// certificates that state keyUsage=critical,keyAgreement, `noUsage` states
// no keyUsage extension at all, and `agreementCa` adds the signing bits a
// CA carries. No private key is committed; the certificates live in a
// temporary directory for the run.
let sharedKeyCertificates;
const sharedKeyCertificatesOnce = async () => {
  if (sharedKeyCertificates) {
    return sharedKeyCertificates;
  }
  const { execFileSync } = await import("node:child_process");
  const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const processModule = await import("node:process");
  const work = mkdtempSync(join(tmpdir(), "cdxgen-shared-key-"));
  processModule.default.once("exit", () => {
    rmSync(work, { recursive: true, force: true });
  });
  const opensslBin = process.env.OPENSSL_BIN || "openssl";
  // The four certificates are made with one shared P-256 key, so the
  // collector sees one public key under four sightings.
  execFileSync(
    opensslBin,
    [
      "ecparam",
      "-name",
      "prime256v1",
      "-genkey",
      "-noout",
      "-out",
      join(work, "shared.key"),
    ],
    { stdio: "ignore" },
  );
  const generate = (name, subject, keyUsage) => {
    execFileSync(
      opensslBin,
      [
        "req",
        "-x509",
        "-new",
        "-key",
        join(work, "shared.key"),
        "-subj",
        subject,
        "-days",
        "30",
        "-out",
        join(work, `${name}.pem`),
        ...(keyUsage ? ["-addext", `keyUsage=${keyUsage}`] : []),
      ],
      { stdio: "ignore" },
    );
    const pem = readFileSync(join(work, `${name}.pem`), "utf-8");
    return {
      file: `${name}.pem`,
      der: pemCertificateDerBlocks(pem)[0],
    };
  };
  sharedKeyCertificates = {
    agreement: generate("a-ka", "/CN=Agreement Only", "critical,keyAgreement"),
    agreementTwo: generate(
      "b-ka",
      "/CN=Agreement Only Two",
      "critical,keyAgreement",
    ),
    noUsage: generate("c-noku", "/CN=No Usage Stated"),
    agreementCa: generate(
      "d-kacs",
      "/CN=Agreement CA",
      "critical,keyAgreement,keyCertSign,cRLSign",
    ),
  };
  return sharedKeyCertificates;
};

describe("the family of a key two certificates share (#5016)", () => {
  const algorithmOf = (components) =>
    components.find(
      (component) =>
        component.cryptoProperties?.assetType === "algorithm" &&
        component.cryptoProperties?.oid === "1.2.840.10045.2.1",
    );
  const publicKeyOf = (components) =>
    components.find(
      (component) =>
        component.cryptoProperties?.assetType === "related-crypto-material",
    );
  const assertFamily = (components, family) => {
    const algorithm = algorithmOf(components);
    assert.strictEqual(algorithm.name, `${family}-P256`);
    assert.strictEqual(
      algorithm.cryptoProperties.algorithmProperties.algorithmFamily,
      family,
    );
    // The merged public-key component follows the same per-sighting count
    // as the shared algorithm component.
    assert.strictEqual(publicKeyOf(components).name, `${family}-P256`);
  };
  const nodeRecord = (cert, index) =>
    recordsFromEntries(classifyCryptoFile(cert.der).entries, {
      location: `/${index}-${cert.file}`,
      fileBase: cert.file,
    })[0];
  const materialOf = (record, index) => ({
    kind: "certificate",
    path: `/${index}-${record.name}.pem`,
    name: record.name,
    trustDomain: "generic",
    sourceType: "generic",
    certSha256: record.certSha256,
    spkiSha256: record.spkiSha256,
    version: 3,
    isCA: true,
    selfSigned: true,
    role: "root",
    keyName: record.keyName,
    keyBits: record.keyBits,
    keyAlgorithmOid: record.keyAlgorithmOid,
    keyUsage: record.keyUsage,
  });
  const derRecordsOf = (order) =>
    order.map((cert) =>
      certRecordFromDer(cert.der, {
        location: `/${cert.file}`,
        sourceType: "generic",
      }),
    );

  it("gives the same family in both file orders when a sighting states no keyUsage", async () => {
    // One key, two certificates: one states keyAgreement, the other states
    // no keyUsage at all. A sighting without a keyUsage fact counts as
    // signing-capable, so the shared family is ECDSA whichever file the
    // reader sees first.
    const certs = await sharedKeyCertificatesOnce();
    for (const order of [
      [certs.agreement, certs.noUsage],
      [certs.noUsage, certs.agreement],
    ]) {
      const collector = new CertificateCollector();
      collector.addRecords(order.map(nodeRecord));
      assertFamily(collector.build().components, "ECDSA");
    }
  });

  it("keeps ECDSA when the agreement sighting stands beside signing bits", async () => {
    const certs = await sharedKeyCertificatesOnce();
    for (const order of [
      [certs.agreement, certs.agreementCa],
      [certs.agreementCa, certs.agreement],
    ]) {
      const collector = new CertificateCollector();
      collector.addRecords(order.map(nodeRecord));
      assertFamily(collector.build().components, "ECDSA");
    }
  });

  it("names a key whose every sighting is agreement-only ECDH", async () => {
    const certs = await sharedKeyCertificatesOnce();
    for (const order of [
      [certs.agreement, certs.agreementTwo],
      [certs.agreementTwo, certs.agreement],
    ]) {
      const collector = new CertificateCollector();
      collector.addRecords(order.map(nodeRecord));
      assertFamily(collector.build().components, "ECDH");
    }
  });

  it("keeps the family in both plugin report orders (stubbed trustinspector)", async () => {
    // The plugin road feeds the same collector through the report
    // materials; the report order, not the file order, decides which
    // sighting merges first, so both report orders must give the same
    // families.
    const certs = await sharedKeyCertificatesOnce();
    for (const order of [
      [certs.agreement, certs.noUsage],
      [certs.noUsage, certs.agreement],
      [certs.agreement, certs.agreementCa],
      [certs.agreementCa, certs.agreement],
    ]) {
      const collector = new CertificateCollector();
      collector.addTrustInspectorMaterials(derRecordsOf(order).map(materialOf));
      assertFamily(collector.build().components, "ECDSA");
    }
  });

  it("names a key whose every plugin sighting is agreement-only ECDH", async () => {
    const certs = await sharedKeyCertificatesOnce();
    for (const order of [
      [certs.agreement, certs.agreementTwo],
      [certs.agreementTwo, certs.agreement],
    ]) {
      const collector = new CertificateCollector();
      collector.addTrustInspectorMaterials(derRecordsOf(order).map(materialOf));
      assertFamily(collector.build().components, "ECDH");
    }
  });
});

describe("a self-signed composite root (#4983)", () => {
  it("keeps its root role and its unverified self-signature", () => {
    // The key and signature OIDs carry the RFC 10073 composite identifier,
    // which no runtime verifies: the certificate is self-issued, so it
    // counts as self-signed with the fact marked, and stays a root.
    const classification = classifyCryptoFile(
      readFileSync(join(GENERATED, "composite-root.crt")),
    );
    const collector = new CertificateCollector();
    collector.addRecords(
      recordsFromEntries(classification.entries, {
        location: "/composite-root.crt",
        fileBase: "composite-root.crt",
      }),
    );
    const { components } = collector.build();
    const cert = components.find(
      (component) => component.cryptoProperties?.assetType === "certificate",
    );
    const value = (name) =>
      cert.properties?.find((property) => property.name === name)?.value;
    assert.strictEqual(value("cdx:crypto:certRole"), "root");
    assert.strictEqual(value("cdx:crypto:selfSigned"), "true");
    assert.strictEqual(value("cdx:crypto:selfSignedUnverified"), "true");
    assert.strictEqual(
      value("cdx:crypto:publicKeyAlgorithmOid"),
      "1.3.6.1.5.5.7.6.46",
    );
  });
});

describe("the extension shapes crypto/x509 refuses (#5016)", () => {
  // Every verdict cited here is x509.ParseCertificate (go1.27.4) on the
  // same DER shape. What the reference refuses, the strict reader flags and
  // the fields reader names nothing of; what it accepts, the strict reader
  // clears and the fields reader reads the same values.
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));
  const issuesOf = (der) => strictIssues(walkCertificate(der));
  const withExtnValue = (oid, content, critical = false) =>
    probeCertificate([probeExtension(oid, critical, content)]);
  // The element a decoder reads, carrying the long-form length 81 for
  // fewer than 128 content octets: the non-minimal form cryptobyte
  // refuses.
  const berElement = (tag, content) =>
    Buffer.concat([Buffer.from([tag, 0x81, content.length]), content]);

  it("refuses a basicConstraints BOOLEAN that is not one octet of 0x00 or 0xff", () => {
    // crypto/x509: error "x509: invalid basic constraints" for the BOOLEAN
    // with two content octets 01 02 01 ff and for the value 01; the
    // one-octet FALSE 01 01 00 reads isCA=false.
    const twoOctets = withExtnValue(
      "2.5.29.19",
      derSequenceOf(derElement(0x01, Buffer.from([0x01, 0xff]))),
    );
    assert.deepEqual(issuesOf(twoOctets), ["invalid-extension:2.5.29.19"]);
    assert.strictEqual(fieldsOf(twoOctets).isCA, undefined);
    assert.strictEqual(fieldsOf(twoOctets).pathLen, undefined);
    const value01 = withExtnValue(
      "2.5.29.19",
      derSequenceOf(derElement(0x01, Buffer.from([0x01]))),
    );
    assert.deepEqual(issuesOf(value01), ["invalid-extension:2.5.29.19"]);
    assert.strictEqual(fieldsOf(value01).isCA, undefined);
    const falseOneOctet = withExtnValue(
      "2.5.29.19",
      derSequenceOf(derElement(0x01, Buffer.from([0x00]))),
    );
    assert.deepEqual(issuesOf(falseOneOctet), []);
    assert.strictEqual(fieldsOf(falseOneOctet).isCA, false);
  });

  it("refuses a basicConstraints INTEGER that is not a minimal non-negative int", () => {
    // crypto/x509: error "x509: invalid basic constraints" for each of
    // these: the content is not minimally encoded, is empty, is negative,
    // or the value does not fit the int the reference reads.
    const integers = [
      Buffer.from([0x02, 0x02, 0x00, 0x05]), // 5, not minimal
      Buffer.from([0x02, 0x00]), // empty
      Buffer.from([0x02, 0x01, 0x80]), // -128
      Buffer.from([0x02, 0x05, 0x00, 0x7f, 0xff, 0xff, 0xff]), // not minimal
      Buffer.from([
        0x02, 0x09, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      ]), // not minimal
      Buffer.from([
        0x02, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      ]), // past the int
    ];
    for (const integer of integers) {
      const der = withExtnValue(
        "2.5.29.19",
        derSequenceOf(Buffer.from([0x01, 0x01, 0xff]), integer),
      );
      assert.deepEqual(
        issuesOf(der),
        ["invalid-extension:2.5.29.19"],
        `${integer.toString("hex")} refuses`,
      );
      assert.strictEqual(fieldsOf(der).pathLen, undefined);
    }
  });

  it("reads the pathLen values the int the reference reads can hold", () => {
    // crypto/x509: no error, MaxPathLen 2147483647, 2147483648, 4294967296
    // and 9223372036854775807 for the four minimal INTEGERs. An untouched
    // basicConstraints reads IsCA=true MaxPathLen=2 the same way.
    const withPathLen = (content) =>
      withExtnValue(
        "2.5.29.19",
        derSequenceOf(Buffer.from([0x01, 0x01, 0xff]), content),
      );
    assert.deepEqual(
      issuesOf(
        withPathLen(derElement(0x02, Buffer.from([0x7f, 0xff, 0xff, 0xff]))),
      ),
      [],
    );
    assert.strictEqual(
      fieldsOf(
        withPathLen(derElement(0x02, Buffer.from([0x7f, 0xff, 0xff, 0xff]))),
      ).pathLen,
      2147483647,
    );
    assert.strictEqual(
      fieldsOf(
        withPathLen(
          derElement(0x02, Buffer.from([0x00, 0x80, 0x00, 0x00, 0x00])),
        ),
      ).pathLen,
      2147483648,
    );
    assert.strictEqual(
      fieldsOf(
        withPathLen(
          derElement(0x02, Buffer.from([0x01, 0x00, 0x00, 0x00, 0x00])),
        ),
      ).pathLen,
      4294967296,
    );
    const pastNumber = withPathLen(
      derElement(
        0x02,
        Buffer.from([0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      ),
    );
    assert.deepEqual(issuesOf(pastNumber), []);
    // The int holds 2^63-1 exactly; a Number does not, and the fields
    // reader leaves the value out rather than rounding it.
    assert.strictEqual(fieldsOf(pastNumber).pathLen, undefined);
    const untouched = fieldsOf(
      withPathLen(derElement(0x02, Buffer.from([0x02]))),
    );
    assert.strictEqual(untouched.isCA, true);
    assert.strictEqual(untouched.pathLen, 2);
  });

  it("accepts a basicConstraints element after the INTEGER", () => {
    // crypto/x509: no error, IsCA=true MaxPathLen=2, for the SEQUENCE with
    // a NULL after the INTEGER: the decoder examines only the elements it
    // reads.
    const der = withExtnValue(
      "2.5.29.19",
      derSequenceOf(
        Buffer.from([0x01, 0x01, 0xff]),
        derElement(0x02, Buffer.from([0x02])),
        Buffer.from([0x05, 0x00]),
      ),
    );
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(fieldsOf(der).isCA, true);
    assert.strictEqual(fieldsOf(der).pathLen, 2);
  });

  it("marks a certificate non-der for a BER length on the keyUsage element", () => {
    // crypto/x509: error "x509: invalid key usage" for the BIT STRING with
    // the long-form length 81 carrying two content octets. The walk reads
    // inside the extension value, so the certificate is non-der-encoding
    // and the fields reader names no use.
    const der = withExtnValue(
      "2.5.29.15",
      berElement(0x03, Buffer.from([0x07, 0x80])),
    );
    assert.deepEqual(issuesOf(der), ["non-der-encoding"]);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });

  it("keeps a minimal long-form keyUsage BIT STRING readable", () => {
    // crypto/x509: no error, KeyUsage=digitalSignature, for the minimal
    // long form 81 carrying 130 content octets.
    const long = Buffer.concat([
      Buffer.from([0x03, 0x81, 0x82, 0x07, 0x80]),
      Buffer.alloc(128, 0),
    ]);
    const der = withExtnValue("2.5.29.15", long);
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).keyUsage, ["digitalSignature"]);
  });

  it("refuses a BER length on the modelled element past the certificate scan budget", () => {
    // The certificate-level scan keeps the element budget the walk keeps;
    // a subject alternative name of the full 20000 GeneralNames exhausts
    // it, and the keyUsage element behind it is still refused by the
    // extension read, the way cryptobyte refuses any element it touches
    // (crypto/x509: error "x509: invalid key usage" for the same DER).
    const dnsName = derElement(0x82, Buffer.from("padded.example"));
    const der = probeCertificate([
      probeExtension(
        "2.5.29.17",
        false,
        derSequenceOf(...Array.from({ length: 20000 }, () => dnsName)),
      ),
      probeExtension(
        "2.5.29.15",
        true,
        berElement(0x03, Buffer.from([0x07, 0x80])),
      ),
    ]);
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.15"]);
    assert.strictEqual(fieldsOf(der).keyUsage, undefined);
  });

  it("refuses a critical subject key identifier", () => {
    // crypto/x509: error "x509: subject key identifier incorrectly marked
    // critical".
    const der = withExtnValue(
      "2.5.29.14",
      derElement(0x04, Buffer.alloc(20, 0xab)),
      true,
    );
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.14"]);
    assert.strictEqual(fieldsOf(der).subjectKeyId, undefined);
  });

  it("refuses a critical authority key identifier", () => {
    // crypto/x509: error "x509: authority key identifier incorrectly marked
    // critical".
    const der = withExtnValue(
      "2.5.29.35",
      derSequenceOf(derElement(0x80, Buffer.alloc(20, 0xcd))),
      true,
    );
    assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.35"]);
    assert.strictEqual(fieldsOf(der).authorityKeyId, undefined);
  });

  it("refuses a critical authority information access", () => {
    // crypto/x509: error "x509: authority info access incorrectly marked
    // critical".
    const der = withExtnValue(
      "1.3.6.1.5.5.7.1.1",
      derSequenceOf(
        derSequenceOf(
          derOidOf("1.3.6.1.5.5.7.48.1"),
          derElement(0x86, Buffer.from("http://ocsp.example")),
        ),
      ),
      true,
    );
    assert.deepEqual(issuesOf(der), ["invalid-extension:1.3.6.1.5.5.7.1.1"]);
  });

  it("keeps the critical markings the reference accepts", () => {
    // crypto/x509: no error for the critical markings of the subject
    // alternative name (DNSNames=[padded.example]), the CRL distribution
    // points, the certificate policies, the extended key usage and the name
    // constraints; keyUsage and basicConstraints are critical in the base
    // certificate itself.
    const markings = [
      [
        "2.5.29.17",
        derSequenceOf(derElement(0x82, Buffer.from("padded.example"))),
      ],
      [
        "2.5.29.31",
        derSequenceOf(
          derSequenceOf(
            derElement(
              0xa0,
              derElement(
                0xa0,
                derElement(0x86, Buffer.from("http://crl.example/revoke.crl")),
              ),
            ),
          ),
        ),
      ],
      ["2.5.29.32", derSequenceOf(derSequenceOf(derOidOf("2.23.140.1.2.1")))],
      ["2.5.29.37", derSequenceOf(derOidOf("1.3.6.1.5.5.7.3.1"))],
      [
        "2.5.29.30",
        derSequenceOf(
          derElement(
            0xa0,
            derSequenceOf(
              derSequenceOf(derElement(0x82, Buffer.from("example1"))),
            ),
          ),
        ),
      ],
    ];
    for (const [oid, content] of markings) {
      assert.deepEqual(
        issuesOf(withExtnValue(oid, content, true)),
        [],
        `${oid} marked critical is accepted`,
      );
    }
    assert.deepEqual(
      fieldsOf(
        withExtnValue(
          "2.5.29.17",
          derSequenceOf(derElement(0x82, Buffer.from("padded.example"))),
          true,
        ),
      ).dnsNames,
      ["padded.example"],
    );
  });

  it("refuses name constraints with no populated subtree list", () => {
    // crypto/x509: error "x509: empty name constraints extension" for the
    // empty toplevel SEQUENCE 30 00 and for a permitted list with no
    // subtree: RFC 5280 section 4.2.1.10 wants one subtree at least.
    const emptyToplevel = withExtnValue("2.5.29.30", derSequenceOf());
    assert.deepEqual(issuesOf(emptyToplevel), ["invalid-extension:2.5.29.30"]);
    const emptyList = withExtnValue(
      "2.5.29.30",
      derSequenceOf(derElement(0xa0, Buffer.alloc(0))),
    );
    assert.deepEqual(issuesOf(emptyList), ["invalid-extension:2.5.29.30"]);
  });

  it("keeps a name constraints subtree list with a base readable", () => {
    // crypto/x509: no error for one permitted subtree carrying a DNS base,
    // the shape the base certificate itself carries.
    const der = withExtnValue(
      "2.5.29.30",
      derSequenceOf(
        derElement(
          0xa0,
          derSequenceOf(
            derSequenceOf(derElement(0x82, Buffer.from("example1"))),
          ),
        ),
      ),
    );
    assert.deepEqual(issuesOf(der), []);
  });

  it("refuses certificate policies that repeat an OID or carry one that cannot be decoded", () => {
    // crypto/x509: error "x509: invalid certificate policies" for the same
    // policy OID twice and for an empty OID 06 00; one entry with a
    // decodable OID is read (no error, PolicyIdentifiers=[1.2.3]).
    const entry = derSequenceOf(derOidOf("1.2.3"));
    const duplicate = withExtnValue("2.5.29.32", derSequenceOf(entry, entry));
    assert.deepEqual(issuesOf(duplicate), ["invalid-extension:2.5.29.32"]);
    const emptyOid = withExtnValue(
      "2.5.29.32",
      derSequenceOf(derSequenceOf(Buffer.from([0x06, 0x00]))),
    );
    assert.deepEqual(issuesOf(emptyOid), ["invalid-extension:2.5.29.32"]);
    const single = withExtnValue("2.5.29.32", derSequenceOf(entry));
    assert.deepEqual(issuesOf(single), []);
  });

  it("reads an authority information access entry past its location", () => {
    // crypto/x509 reads each entry's method OID and, when the next element
    // is a URI location, that location; the rest of the entry is not read
    // (no error, OCSP=[http://a.example]) and an entry with no location at
    // all is skipped (no error, OCSP=[]). A location that is not a URI is
    // not read either, whatever it holds: a DNS name, a URI with a control
    // character, a two-octet IP (no error).
    const entry = (location) =>
      derSequenceOf(derOidOf("1.3.6.1.5.5.7.48.1"), location);
    const aiaOf = (location) =>
      withExtnValue("1.3.6.1.5.5.7.1.1", derSequenceOf(entry(location)));
    const twoUris = withExtnValue(
      "1.3.6.1.5.5.7.1.1",
      derSequenceOf(
        derSequenceOf(
          derOidOf("1.3.6.1.5.5.7.48.1"),
          derElement(0x86, Buffer.from("http://a.example")),
          derElement(0x86, Buffer.from("http://b.example")),
        ),
      ),
    );
    assert.deepEqual(issuesOf(twoUris), []);
    assert.deepEqual(issuesOf(aiaOf(Buffer.alloc(0))), []);
    assert.deepEqual(
      issuesOf(aiaOf(derElement(0x82, Buffer.from("a.example")))),
      [],
    );
    assert.deepEqual(
      issuesOf(aiaOf(derElement(0x86, Buffer.from("http://a.example\x01")))),
      [],
    );
    assert.deepEqual(
      issuesOf(aiaOf(derElement(0x87, Buffer.from([0xab, 0xcd])))),
      [],
    );
    // The usual shape stays walked.
    const usual = fieldsOf(
      aiaOf(derElement(0x86, Buffer.from("http://ocsp.example"))),
    );
    assert.deepEqual(usual.keyUsage ?? [], []);
    assert.strictEqual(usual.subjectKeyId, undefined);
  });

  it("refuses a BER length on the authority information access entry or its URI location", () => {
    // crypto/x509: error "x509: invalid authority info access" for a BER
    // length on the entry SEQUENCE and on the URI location element.
    const berEntry = berElement(
      0x30,
      Buffer.concat([
        derOidOf("1.3.6.1.5.5.7.48.1"),
        derElement(0x86, Buffer.from("http://a.example")),
      ]),
    );
    assert.deepEqual(
      issuesOf(withExtnValue("1.3.6.1.5.5.7.1.1", derSequenceOf(berEntry))),
      ["non-der-encoding"],
    );
    const berLocation = derSequenceOf(
      derOidOf("1.3.6.1.5.5.7.48.1"),
      berElement(0x86, Buffer.from("http://a.example")),
    );
    assert.deepEqual(
      issuesOf(withExtnValue("1.3.6.1.5.5.7.1.1", derSequenceOf(berLocation))),
      ["non-der-encoding"],
    );
  });

  it("refuses a BER length on the key identifier element of the authority key identifier", () => {
    // crypto/x509: error "x509: invalid authority key identifier" for the
    // [0] element with the long-form length 81, and the fields reader names
    // no identifier. A child the decoder does not read keeps the
    // certificate accepted (no error, AuthorityKeyId 0 bytes).
    const berChild = withExtnValue(
      "2.5.29.35",
      derSequenceOf(berElement(0x80, Buffer.from([0xab]))),
    );
    assert.deepEqual(issuesOf(berChild), ["non-der-encoding"]);
    assert.strictEqual(fieldsOf(berChild).authorityKeyId, undefined);
    const boolChild = withExtnValue(
      "2.5.29.35",
      derSequenceOf(derElement(0x01, Buffer.from([0xff]))),
    );
    assert.deepEqual(issuesOf(boolChild), []);
    assert.strictEqual(fieldsOf(boolChild).authorityKeyId, undefined);
  });

  it("marks a certificate non-der for a BER length on an element of every modelled extension", () => {
    // crypto/x509 refuses the certificate for a BER length form on every
    // element it reads inside an extnValue: "x509: invalid basic
    // constraints" for the BOOLEAN 01 81 01 ff and the INTEGER 02 81 01 05,
    // "x509: invalid subject alternative name" for a DNS name, "x509:
    // invalid CRL distribution point" for a DistributionPoint, "x509:
    // invalid certificate policies" for a policy entry and its OID, and the
    // toplevel element of every modelled extension. An unknown extension's
    // value is never decoded, so a BER length inside one is unread (no
    // error).
    const uri = () =>
      derElement(0x86, Buffer.from("http://crl.example/revoke.crl"));
    const shapes = [
      ["2.5.29.15", berElement(0x03, Buffer.from([0x07, 0x80]))],
      [
        "2.5.29.19",
        berElement(
          0x30,
          Buffer.concat([
            Buffer.from([0x01, 0x01, 0xff]),
            derElement(0x02, Buffer.from([0x02])),
          ]),
        ),
      ],
      [
        "2.5.29.17",
        berElement(0x30, derElement(0x82, Buffer.from("padded.example"))),
      ],
      ["2.5.29.14", berElement(0x04, Buffer.alloc(20, 0xab))],
      ["2.5.29.35", berElement(0x30, derElement(0x80, Buffer.alloc(20, 0xcd)))],
      [
        "2.5.29.31",
        berElement(
          0x30,
          derSequenceOf(derSequenceOf(derElement(0xa0, derSequenceOf(uri())))),
        ),
      ],
      ["2.5.29.32", berElement(0x30, derSequenceOf(derOidOf("1.2.3")))],
      [
        "1.3.6.1.5.5.7.1.1",
        berElement(
          0x30,
          derSequenceOf(
            derOidOf("1.3.6.1.5.5.7.48.1"),
            derElement(0x86, Buffer.from("http://a.example")),
          ),
        ),
      ],
      ["2.5.29.37", berElement(0x30, derOidOf("1.3.6.1.5.5.7.3.1"))],
      [
        "2.5.29.30",
        berElement(
          0x30,
          derElement(
            0xa0,
            derSequenceOf(
              derSequenceOf(derElement(0x82, Buffer.from("example1"))),
            ),
          ),
        ),
      ],
      // an element the decoder reads inside the value
      [
        "2.5.29.19",
        derSequenceOf(
          berElement(0x01, Buffer.from([0xff])),
          derElement(0x02, Buffer.from([0x02])),
        ),
      ],
      [
        "2.5.29.19",
        derSequenceOf(
          Buffer.from([0x01, 0x01, 0xff]),
          berElement(0x02, Buffer.from([0x05])),
        ),
      ],
      [
        "2.5.29.17",
        derSequenceOf(berElement(0x82, Buffer.from("padded.example"))),
      ],
      [
        "2.5.29.31",
        derSequenceOf(berElement(0x30, derElement(0xa0, derSequenceOf(uri())))),
      ],
      ["2.5.29.32", derSequenceOf(berElement(0x30, derOidOf("1.2.3")))],
      [
        "2.5.29.32",
        derSequenceOf(
          derSequenceOf(berElement(0x06, Buffer.from([0x2a, 0x03]))),
        ),
      ],
    ];
    for (const [oid, content] of shapes) {
      assert.deepEqual(
        issuesOf(withExtnValue(oid, content)),
        ["non-der-encoding"],
        `${oid} with ${content.toString("hex")} is non-der`,
      );
    }
    const unknown = probeCertificate([
      probeExtension(
        "2.5.29.15",
        true,
        derElement(0x03, Buffer.from([0x07, 0x80])),
      ),
      probeExtension("1.2.5", false, berElement(0x03, Buffer.alloc(0))),
    ]);
    assert.deepEqual(issuesOf(unknown), []);
  });

  it("refuses a criticality BOOLEAN that is not one octet of 0x00 or 0xff", () => {
    // parseExtension (crypto/x509 parser.go, go1.27.4) reads the optional
    // criticality of each Extension entry with cryptobyte's
    // ReadASN1Boolean, which accepts one content octet of 0x00 or 0xff and
    // refuses everything else: "x509: malformed extension critical field"
    // for the value 01, for two content octets 01 ff and for an empty
    // BOOLEAN 01 00. The entry reads before any extension value is parsed,
    // so the report names the entry, not the extension.
    const withCriticality = (criticality, content) =>
      probeCertificate([
        derSequenceOf(
          derOidOf("2.5.29.15"),
          criticality,
          derElement(0x04, content),
        ),
      ]);
    const keyUsageBits = derElement(0x03, Buffer.from([0x07, 0x80]));
    assert.deepEqual(
      issuesOf(
        withCriticality(derElement(0x01, Buffer.from([0x01])), keyUsageBits),
      ),
      ["malformed-extension-critical"],
    );
    assert.deepEqual(
      issuesOf(
        withCriticality(
          derElement(0x01, Buffer.from([0x01, 0xff])),
          keyUsageBits,
        ),
      ),
      ["malformed-extension-critical"],
    );
    assert.deepEqual(
      issuesOf(
        withCriticality(derElement(0x01, Buffer.alloc(0)), keyUsageBits),
      ),
      ["malformed-extension-critical"],
    );
    // The lenient fields reader still reads the value the entry carries;
    // a critical marking of an odd value drops a subject key identifier
    // the way a real critical marking does.
    assert.deepEqual(
      fieldsOf(
        withCriticality(derElement(0x01, Buffer.from([0x01])), keyUsageBits),
      ).keyUsage,
      ["digitalSignature"],
    );
    const ski = withCriticality(
      derElement(0x01, Buffer.from([0x01])),
      derElement(0x04, Buffer.alloc(20, 0xab)),
    );
    assert.strictEqual(fieldsOf(ski).subjectKeyId, undefined);
    // One octet of 0xff or of 0x00 keeps parsing.
    assert.deepEqual(
      issuesOf(
        withCriticality(derElement(0x01, Buffer.from([0xff])), keyUsageBits),
      ),
      [],
    );
    assert.deepEqual(
      issuesOf(
        withCriticality(derElement(0x01, Buffer.from([0x00])), keyUsageBits),
      ),
      [],
    );
  });

  it("refuses an extendedKeyUsage purpose OID that cannot be decoded", () => {
    // crypto/x509 reads every purpose with ReadASN1ObjectIdentifier, which
    // refuses an empty OID 06 00 and one whose final subidentifier is left
    // open, 06 01 8b, both with "x509: invalid extended key usages". The
    // lenient fields reader keeps the decodable purposes around the damage,
    // as it does for a child that is not an OID.
    const withPurposes = (...children) =>
      withExtnValue("2.5.29.37", derSequenceOf(...children));
    assert.deepEqual(issuesOf(withPurposes(Buffer.from([0x06, 0x00]))), [
      "invalid-extension:2.5.29.37",
    ]);
    assert.deepEqual(issuesOf(withPurposes(Buffer.from([0x06, 0x01, 0x8b]))), [
      "invalid-extension:2.5.29.37",
    ]);
    const mixed = fieldsOf(
      withPurposes(derOidOf("1.3.6.1.5.5.7.3.1"), Buffer.from([0x06, 0x00])),
    );
    assert.deepEqual(mixed.extKeyUsage, ["serverAuth"]);
  });

  it("refuses a name constraints toplevel that is not one [0] then one [1]", () => {
    // parseNameConstraintsExtension (crypto/x509 parser.go, go1.27.4) reads
    // the two subtree lists with ReadOptionalASN1, permitted [0] first and
    // excluded [1] second, and requires the toplevel SEQUENCE empty after
    // them: "x509: invalid NameConstraints extension" for two permitted
    // lists, for a second excluded list, for an excluded list before the
    // permitted one and for a third element after the lists. Both lists in
    // order are accepted (no error).
    const list = (tag) =>
      derElement(tag, derSequenceOf(derElement(0x82, Buffer.from("example1"))));
    assert.deepEqual(
      issuesOf(
        withExtnValue("2.5.29.30", derSequenceOf(list(0xa0), list(0xa0))),
      ),
      ["invalid-extension:2.5.29.30"],
    );
    assert.deepEqual(
      issuesOf(
        withExtnValue(
          "2.5.29.30",
          derSequenceOf(list(0xa0), list(0xa1), list(0xa1)),
        ),
      ),
      ["invalid-extension:2.5.29.30"],
    );
    assert.deepEqual(
      issuesOf(
        withExtnValue("2.5.29.30", derSequenceOf(list(0xa1), list(0xa0))),
      ),
      ["invalid-extension:2.5.29.30"],
    );
    assert.deepEqual(
      issuesOf(
        withExtnValue(
          "2.5.29.30",
          derSequenceOf(list(0xa0), Buffer.from([0x05, 0x00])),
        ),
      ),
      ["invalid-extension:2.5.29.30"],
    );
    assert.deepEqual(
      issuesOf(
        withExtnValue("2.5.29.30", derSequenceOf(list(0xa0), list(0xa1))),
      ),
      [],
    );
  });
});

describe("the OID decodes the reference makes (#5016)", () => {
  // The reference decodes the OID of a parsed certificate at five places,
  // and the bound is not the same at every place. Four places decode with
  // cryptobyte's ReadASN1ObjectIdentifier (vendor asn1.go of go1.27.4): the
  // id of every Extension entry (parseExtension, parser.go:293), the
  // algorithm identifier of the inner signature and of the
  // SubjectPublicKeyInfo (parseAI, parser.go:243-247, on the signature
  // identifier at parser.go:1034 after the outer one compared byte-equal,
  // on the key's at parser.go:1093), the extendedKeyUsage purposes
  // (parser.go:545) and the authority information access methods
  // (parser.go:933). That decoder reads at most five base-128 digits per
  // subidentifier (asn1.go:424), refuses a value at or past 1<<24 before
  // the last shift, so 2^31-1 is the largest value it returns
  // (asn1.go:429), refuses a first octet of 0x80 (asn1.go:438) and a
  // truncated final subidentifier (asn1.go:449). The certificate policies
  // place instead keeps the content octets and applies only newOIDFromDER
  // (parser.go:573, oid.go:33-49): no digit or magnitude bound, a complete
  // last subidentifier and no subidentifier starting with 0x80. Every
  // verdict cited below is x509.ParseCertificate (go1.27.4) on the same
  // shape.
  const fieldsOf = (der) => readCertificateFields(walkCertificate(der));
  const issuesOf = (der) => strictIssues(walkCertificate(der));
  const withExtnValue = (oid, content) =>
    probeCertificate([probeExtension(oid, false, content)]);
  const rawOidElement = (content) => derElement(0x06, Buffer.from(content));
  // The content octets of one OID over the arcs 1.3.
  const shapes = {
    "five-digit-max": Buffer.from([0x2b, 0x87, 0xff, 0xff, 0xff, 0x7f]),
    "five-digit-past": Buffer.from([0x2b, 0x88, 0x80, 0x80, 0x80, 0x00]),
    "six-digit": Buffer.from([0x2b, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]),
    "huge-arc": Buffer.from([
      0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    ]),
    truncated: Buffer.from([0x2b, 0x8b]),
    "leading-0x80": Buffer.from([0x2b, 0x80, 0x01]),
  };
  const ekuPurposes = (content) =>
    withExtnValue("2.5.29.37", derSequenceOf(rawOidElement(content)));
  const aiaMethod = (content) =>
    withExtnValue(
      "1.3.6.1.5.5.7.1.1",
      derSequenceOf(derSequenceOf(rawOidElement(content))),
    );
  const policyOid = (content) =>
    withExtnValue(
      "2.5.29.32",
      derSequenceOf(derSequenceOf(rawOidElement(content))),
    );
  // The arcs 1.3 packed in the first octet, then one subidentifier of
  // total-1 base-128 digits spelled 1, the last octet closing it.
  const longSubidentifier = (total) => {
    const content = Buffer.alloc(total, 0x81);
    content[0] = 0x2b;
    content[total - 1] = 0x01;
    return content;
  };
  const policyOidOf = (...contents) =>
    withExtnValue(
      "2.5.29.32",
      derSequenceOf(
        ...contents.map((content) => derSequenceOf(rawOidElement(content))),
      ),
    );
  const unknownId = (content) =>
    probeCertificate([
      probeKeyUsage(0x07, 0x80),
      derSequenceOf(
        rawOidElement(content),
        derElement(0x04, derElement(0x03, Buffer.from([0x07, 0x80]))),
      ),
    ]);

  it("keeps an extendedKeyUsage purpose at the largest value the reference reads", () => {
    // crypto/x509: no error, UnknownEKU=1.3.2147483647. Five base-128
    // digits spelling 2^31-1 are the last value the reference's
    // subidentifier read returns.
    const der = ekuPurposes(shapes["five-digit-max"]);
    assert.deepEqual(issuesOf(der), []);
    assert.deepEqual(fieldsOf(der).extKeyUsage, ["1.3.2147483647"]);
  });

  it("refuses an extendedKeyUsage purpose the reference cannot decode", () => {
    // crypto/x509 refuses the certificate with "x509: invalid extended key
    // usages" for the purpose of the value 2^31, one past the five-digit
    // bound, of six digits, of nine digits, with the final subidentifier
    // left open and with a subidentifier starting with 0x80. The fields
    // reader drops a purpose the reference cannot decode the way it drops a
    // child that is not an OID.
    for (const [name, content] of Object.entries(shapes)) {
      if (name === "five-digit-max") {
        continue;
      }
      const der = ekuPurposes(content);
      assert.deepEqual(issuesOf(der), ["invalid-extension:2.5.29.37"], name);
      assert.strictEqual(fieldsOf(der).extKeyUsage, undefined, name);
    }
  });

  it("keeps an authority information access method at the largest value the reference reads", () => {
    // crypto/x509: no error. The method decodes and, with no location after
    // it, the entry is skipped.
    assert.deepEqual(issuesOf(aiaMethod(shapes["five-digit-max"])), []);
  });

  it("refuses an authority information access method the reference cannot decode", () => {
    // crypto/x509 refuses the certificate with "x509: invalid authority
    // info access" for the method OID of the value 2^31, of six digits, of
    // nine digits, with the final subidentifier left open and with a
    // subidentifier starting with 0x80.
    for (const [name, content] of Object.entries(shapes)) {
      if (name === "five-digit-max") {
        continue;
      }
      assert.deepEqual(
        issuesOf(aiaMethod(content)),
        ["invalid-extension:1.3.6.1.5.5.7.1.1"],
        name,
      );
    }
  });

  it("keeps the policy OIDs past the values the reference's OID reader bounds", () => {
    // The certificate policies place keeps the OID octets and applies only
    // newOIDFromDER, which has no digit or magnitude bound: crypto/x509
    // accepts the policy OID of the value 2^31-1, of 2^31, of six digits
    // and of nine digits, all with no error.
    for (const name of [
      "five-digit-max",
      "five-digit-past",
      "six-digit",
      "huge-arc",
    ]) {
      assert.deepEqual(issuesOf(policyOid(shapes[name])), [], name);
    }
  });

  it("refuses a policy OID the reference's policy decoder refuses", () => {
    // newOIDFromDER refuses an OID whose final subidentifier is left open
    // and one whose subidentifier starts with 0x80: crypto/x509 refuses the
    // certificate with "x509: invalid certificate policies".
    assert.deepEqual(issuesOf(policyOid(shapes.truncated)), [
      "invalid-extension:2.5.29.32",
    ]);
    assert.deepEqual(issuesOf(policyOid(shapes["leading-0x80"])), [
      "invalid-extension:2.5.29.32",
    ]);
  });

  it("keeps policy OIDs of the lengths the certificate can carry", () => {
    // The reference's policy decoder caps neither the total length nor the
    // number of arcs: crypto/x509 (go1.27.4) accepts the policy OID of 65
    // single-digit arcs, of one 65-digit subidentifier, of one 16 KiB
    // subidentifier and of one 64 KiB subidentifier, with no error, and
    // renders the OID content it kept (measured on the same shapes: 17 ms,
    // 3.4 ms, 44 ms on the parse and the field rendering).
    for (const [name, content] of Object.entries({
      "65 single-digit arcs": Buffer.alloc(65, 0x2a),
      "one 65-digit subidentifier": Buffer.from([
        0x2b,
        ...Array.from({ length: 64 }, () => 0x81),
        0x01,
      ]),
      "one 16 KiB subidentifier": longSubidentifier(16384),
      "one 64 KiB subidentifier": longSubidentifier(65536),
    })) {
      const der = policyOid(content);
      assert.notStrictEqual(walkCertificate(der), undefined, name);
      assert.deepEqual(issuesOf(der), [], name);
    }
  });

  it("compares the policy OID content octets for the duplicate check", () => {
    // The reference keeps the OID content octets and refuses the
    // certificate with "x509: invalid certificate policies" when the same
    // octets appear twice, and accepts two differing OIDs of the same
    // size: crypto/x509 (go1.27.4) answers ERR for the twice-carried 64 KiB
    // subidentifier and no error for the pair of differing ones (94 ms on
    // the parse and field rendering of the latter).
    const twice = longSubidentifier(65536);
    const other = Buffer.from(twice);
    other[other.length - 1] = 0x02;
    assert.deepEqual(issuesOf(policyOidOf(twice, twice)), [
      "invalid-extension:2.5.29.32",
    ]);
    assert.deepEqual(issuesOf(policyOidOf(twice, other)), []);
  });

  it("reads a policy OID as long as the certificate bound allows in bounded time", () => {
    // The reference never decodes an arc for a policy: it compares the OID
    // content octets for the duplicate check and checks the shape with
    // newOIDFromDER, so the longest OID a certificate within the byte bound
    // can carry costs it a linear scan (crypto/x509, go1.27.4, accepts this
    // certificate with no error). The strict reader does the same and
    // renders no arc for a policy; the bound of two seconds is more than a
    // hundred times what the read takes, and the certificate stays within
    // the limit the walk enforces.
    const certificateOf = (digits) => policyOid(longSubidentifier(digits));
    let digits = 1048576;
    let der = certificateOf(digits);
    while (der.length > 1024 * 1024) {
      digits -= 1024;
      der = certificateOf(digits);
    }
    assert.ok(
      der.length <= 1024 * 1024,
      "the certificate stays within the byte limit",
    );
    assert.notStrictEqual(walkCertificate(der), undefined);
    assert.deepEqual(issuesOf(der), []);
  });

  it("keeps an extension entry id at the largest value the reference reads", () => {
    // crypto/x509: no error. The entry id decodes, the extension is one the
    // reference does not know and its value is never read.
    assert.deepEqual(issuesOf(unknownId(shapes["five-digit-max"])), []);
    assert.deepEqual(fieldsOf(unknownId(shapes["five-digit-max"])).keyUsage, [
      "digitalSignature",
    ]);
  });

  it("refuses a certificate whose extension entry id cannot be decoded", () => {
    // parseExtension reads every entry id with ReadASN1ObjectIdentifier and
    // refuses the certificate with "x509: malformed extension OID field"
    // for the entry id of the value 2^31, of six digits, of nine digits,
    // with the final subidentifier left open and with a subidentifier
    // starting with 0x80. An entry the reader cannot model is refused with
    // the certificate-level code the report uses.
    for (const [name, content] of Object.entries(shapes)) {
      if (name === "five-digit-max") {
        continue;
      }
      assert.deepEqual(issuesOf(unknownId(content)), ["rejected"], name);
    }
  });

  it("refuses a signature algorithm identifier whose OID cannot be decoded", () => {
    // parseAI decodes the algorithm of the inner signature identifier with
    // ReadASN1ObjectIdentifier after the outer one compared byte-equal, and
    // refuses the certificate with "x509: malformed OID" for the nine-digit
    // arc. The lenient fields reader keeps the identifier readable as its
    // dotted OID. For the truncated content the walk reads no certificate
    // at all.
    const der = probeCertificate(
      [],
      derSequenceOf(rawOidElement(shapes["huge-arc"])),
    );
    assert.deepEqual(issuesOf(der), ["rejected"]);
    assert.strictEqual(
      fieldsOf(der).signatureAlgorithmOid,
      "1.3.9223372036854775680",
    );
    const truncated = probeCertificate(
      [],
      derSequenceOf(rawOidElement(shapes.truncated)),
    );
    assert.strictEqual(walkCertificate(truncated), undefined);
  });

  it("refuses a SubjectPublicKeyInfo algorithm whose OID cannot be decoded", () => {
    // parseAI decodes the key's algorithm identifier the same way and
    // refuses the certificate with "x509: malformed OID" for the nine-digit
    // arc and for the truncated content. The fields reader keeps the
    // algorithm readable as its dotted OID in the first shape and names no
    // algorithm in the second.
    const damaged = (content) =>
      derSequenceOf(derSequenceOf(rawOidElement(content)), PROBE_KEY_BITS);
    const der = probeCertificate(
      [],
      PROBE_ALGORITHM,
      damaged(shapes["huge-arc"]),
    );
    assert.deepEqual(issuesOf(der), ["rejected"]);
    assert.strictEqual(
      fieldsOf(der).key.algorithmOid,
      "1.3.9223372036854775680",
    );
    const truncatedDer = probeCertificate(
      [],
      PROBE_ALGORITHM,
      damaged(shapes.truncated),
    );
    assert.deepEqual(issuesOf(truncatedDer), ["rejected"]);
    assert.strictEqual(fieldsOf(truncatedDer).key.algorithmOid, undefined);
  });

  it("refuses a SubjectPublicKeyInfo without an algorithm identifier", () => {
    // crypto/x509 refuses the certificate with "x509: malformed public key
    // algorithm identifier" when the SubjectPublicKeyInfo holds only the
    // key bit string.
    const der = probeCertificate(
      [],
      PROBE_ALGORITHM,
      derSequenceOf(PROBE_KEY_BITS),
    );
    assert.deepEqual(issuesOf(der), ["rejected"]);
    assert.strictEqual(fieldsOf(der).key.algorithmOid, undefined);
  });

  it("walks a certificate whose signature algorithm OID is over 64 bytes", () => {
    // crypto/x509 (go1.27.4) accepts the certificate with an unknown
    // signature algorithm: ReadASN1ObjectIdentifier caps neither the total
    // length nor the number of arcs, so it reads the OID of 65 single-digit
    // arcs (1.2.42 repeated) the inner and the outer identifier carry
    // byte-equal. The gates of the walk read an OID of any length the
    // lenient decoder accepts, so the record carries its subject, issuer,
    // key and usages; the fields reader names the OID, and the strict
    // answer agrees with the reference's.
    const arcs = Buffer.alloc(65, 0x2a);
    const der = probeCertificate([], derSequenceOf(rawOidElement(arcs)));
    assert.notStrictEqual(walkCertificate(der), undefined);
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(
      fieldsOf(der).signatureAlgorithmOid,
      `1.2${".42".repeat(64)}`,
    );
  });

  it("walks a SubjectPublicKeyInfo whose algorithm OID is over 64 bytes", () => {
    // crypto/x509 (go1.27.4) accepts the certificate with an unknown public
    // key algorithm and reads the key's OID of 65 single-digit arcs, which
    // the fields reader names.
    const arcs = Buffer.alloc(65, 0x2a);
    const damaged = derSequenceOf(
      derSequenceOf(rawOidElement(arcs)),
      PROBE_KEY_BITS,
    );
    const der = probeCertificate([], PROBE_ALGORITHM, damaged);
    assert.notStrictEqual(walkCertificate(der), undefined);
    assert.deepEqual(issuesOf(der), []);
    assert.strictEqual(
      fieldsOf(der).key.algorithmOid,
      `1.2${".42".repeat(64)}`,
    );
  });

  it("names the signature algorithm OID the reference refuses and the walk decodes", () => {
    // crypto/x509 (go1.27.4) refuses the certificate with "x509: malformed
    // OID": ReadASN1ObjectIdentifier reads at most five base-128 digits
    // per subidentifier, and this OID packs one subidentifier of 65. The
    // lenient readers keep the certificate readable: the walk decodes the
    // OID, the strict answer is the certificate-level code the report uses
    // for a refusal at the identifier, and the fields reader keeps the
    // dotted name and the other fields.
    const digits = Buffer.from([
      0x2b,
      ...Array.from({ length: 64 }, () => 0x81),
      0x01,
    ]);
    let value = 0n;
    for (let index = 0; index < 65; index++) {
      value = value * 128n + 1n;
    }
    const der = probeCertificate([], derSequenceOf(rawOidElement(digits)));
    assert.notStrictEqual(walkCertificate(der), undefined);
    assert.deepEqual(issuesOf(der), ["rejected"]);
    const fields = fieldsOf(der);
    assert.strictEqual(fields.signatureAlgorithmOid, `1.3.${value}`);
    assert.ok(fields.notValidBefore, "the other fields survive");
  });

  it("keeps the lenient reading of an algorithm OID the reference refuses", () => {
    // crypto/x509 (go1.27.4) refuses the certificate with "x509: malformed
    // OID" for an algorithm OID whose second subidentifier starts with
    // 0x80. A certificate the reference refuses keeps its lenient reading:
    // the walk decodes the OID, the strict answer refuses, and the dotted
    // name is kept.
    const der = probeCertificate(
      [],
      derSequenceOf(rawOidElement(Buffer.from([0x2b, 0x80, 0x01]))),
    );
    assert.notStrictEqual(walkCertificate(der), undefined);
    assert.deepEqual(issuesOf(der), ["rejected"]);
    assert.strictEqual(fieldsOf(der).signatureAlgorithmOid, "1.3.1");
  });

  it("keeps a name constraints subtree with a minimal long-form length", () => {
    // crypto/x509: no error. The subtree SEQUENCE of 129 content octets in
    // the long form 81 81 is valid DER, and the subtree read accepts it.
    const name = `${"a".repeat(63)}.${"a".repeat(63)}`;
    const der = withExtnValue(
      "2.5.29.30",
      derSequenceOf(
        derElement(
          0xa0,
          derSequenceOf(derSequenceOf(derElement(0x82, Buffer.from(name)))),
        ),
      ),
    );
    assert.deepEqual(issuesOf(der), []);
  });

  it("refuses a name constraints subtree with a non-minimal long-form length", () => {
    // crypto/x509 refuses the certificate with "x509: invalid
    // NameConstraints extension": the subtree read reads each subtree
    // SEQUENCE and refuses the long-form length 81 for fewer than 128
    // content octets. The walk's BER descent states the non-der-encoding
    // code, and the case refuses the subtree itself, so its answer does not
    // depend on the descent.
    const subtree = Buffer.concat([
      Buffer.from([0x30, 0x81, 0x0a]),
      derElement(0x82, Buffer.from("example1")),
    ]);
    const der = withExtnValue(
      "2.5.29.30",
      derSequenceOf(derElement(0xa0, subtree)),
    );
    assert.deepEqual(issuesOf(der), ["non-der-encoding"]);
  });
});

describe("cdx:crypto:algorithm on a certificate", () => {
  it("names the key from its OID whichever producer read it", () => {
    const algorithmOf = (material) => {
      const collector = new CertificateCollector();
      collector.addRecord(certRecordFromTrustInspector(material));
      const certificate = collector
        .build()
        .components.find(
          (component) =>
            component.cryptoProperties?.assetType === "certificate",
        );
      return certificate.properties.find(
        (property) => property.name === "cdx:crypto:algorithm",
      )?.value;
    };
    const base = {
      kind: "certificate",
      name: "pq-root",
      sourceType: "generic",
      certSha256: "e".repeat(64),
      spkiSha256: "f".repeat(64),
      version: 3,
      isCA: true,
      selfSigned: true,
      role: "root",
    };
    // trustinspector 4.5.0 writes the family for an ML-DSA key; the property
    // carries the parameter set the key OID names.
    assert.strictEqual(
      algorithmOf({
        ...base,
        algorithm: "ML-DSA",
        keyName: "ML-DSA-65",
        keyAlgorithmOid: "2.16.840.1.101.3.4.3.18",
      }),
      "ML-DSA-65",
    );
    // An EC key whose curve was not stated keeps the plugin's name.
    assert.strictEqual(
      algorithmOf({
        ...base,
        algorithm: "SM2",
        keyName: "SM2",
        keyAlgorithmOid: "1.2.840.10045.2.1",
      }),
      "SM2",
    );
  });
});

describe("kubernetes TLS secrets in lists", () => {
  const pem = (name) => readFileSync(join(GENERATED, name), "utf-8");
  const b64 = (text) => Buffer.from(text).toString("base64");
  const wrapped = (text) => b64(text).match(/.{1,64}/g);
  const secret = (name, extra = {}) => ({
    apiVersion: "v1",
    kind: "Secret",
    type: "kubernetes.io/tls",
    metadata: { name },
    data: { "tls.crt": b64(pem("leaf.crt")) },
    ...extra,
  });
  // JSON is YAML, so a document is written as JSON.
  const read = (document) =>
    kubernetesTlsSecretRecords(JSON.stringify(document), { file: "/l.yaml" });
  const facts = (records) =>
    records.map((record) => [
      record.k8sSecretName,
      record.occurrences[0].location,
    ]);

  it("reads the items of a List and of a List inside it", () => {
    const records = read({
      apiVersion: "v1",
      kind: "List",
      items: [
        null,
        "text",
        [secret("in-array")],
        secret("opaque", { type: "Opaque" }),
        secret("no-kind", { kind: undefined }),
        secret("outer"),
        { kind: "List", items: [secret("inner")] },
      ],
    });
    assert.deepStrictEqual(facts(records), [
      ["outer", "/l.yaml#data.tls.crt"],
      ["inner", "/l.yaml#data.tls.crt"],
    ]);
  });

  it("takes the items of a SecretList without a kind for Secrets", () => {
    const records = read({
      kind: "SecretList",
      items: [
        secret("bare", { kind: undefined, apiVersion: undefined }),
        secret("configmap", { kind: "ConfigMap" }),
        secret("untyped", { kind: undefined, type: undefined }),
      ],
    });
    assert.deepStrictEqual(facts(records), [["bare", "/l.yaml#data.tls.crt"]]);
  });

  it("reads wrapped base64 and a ca.crt bundle in a List", () => {
    const lines = (name) =>
      wrapped(name)
        .map((line) => `      ${line}`)
        .join("\n");
    const yaml = `apiVersion: v1
kind: List
items:
- kind: Secret
  type: kubernetes.io/tls
  metadata: {name: bundle}
  data:
    tls.crt: |
${lines(pem("leaf.crt"))}
    ca.crt: |
${lines(pem("rootA.crt") + pem("rootB.crt"))}
`;
    const records = kubernetesTlsSecretRecords(yaml, { file: "/l.yaml" });
    assert.deepStrictEqual(facts(records), [
      ["bundle", "/l.yaml#data.tls.crt"],
      ["bundle", "/l.yaml#data.ca.crt"],
      ["bundle", "/l.yaml#data.ca.crt"],
    ]);
  });

  it("bounds the depth and reads a Secret after any number of items", () => {
    let nested = secret("deep");
    for (let level = 0; level < 100; level++) {
      nested = { kind: "List", items: [nested] };
    }
    assert.deepStrictEqual(read(nested), []);
    const items = Array(10000).fill(null);
    items.push(secret("late"));
    assert.deepStrictEqual(facts(read({ kind: "List", items })), [
      ["late", "/l.yaml#data.tls.crt"],
    ]);
  });

  it("reads JSON by the extension of the file, in any case", () => {
    const document = {
      apiVersion: "v1",
      kind: "List",
      items: [
        secret("json", {
          data: {
            "tls.crt": b64(pem("leaf.crt")),
            "tls.key": "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=",
          },
        }),
      ],
    };
    const records = kubernetesTlsSecretRecords(JSON.stringify(document), {
      file: "/l.JSON",
    });
    assert.deepStrictEqual(facts(records), [["json", "/l.JSON#data.tls.crt"]]);
    assert.ok(!JSON.stringify(records).includes("cHJpdmF0ZS1rZXk"));
    assert.strictEqual(srcFileOfLocation("/l.JSON#data.tls.crt"), "/l.JSON");
    // YAML that is not JSON is not read from a .json file.
    assert.deepStrictEqual(
      kubernetesTlsSecretRecords("kind: Secret\ntype: kubernetes.io/tls\n", {
        file: "/l.json",
      }),
      [],
    );
  });

  it("decodes UTF-8 and UTF-16 by the byte order mark", () => {
    const text = JSON.stringify(secret("bom"));
    const le = Buffer.from(`\ufeff${text}`, "utf16le");
    const be = Buffer.from(le).swap16();
    const inputs = [
      Buffer.from(`\ufeff${text}`),
      le,
      be,
      // An odd byte at the end is left out.
      Buffer.concat([le, Buffer.from([0])]),
      Buffer.concat([be, Buffer.from([0])]),
    ];
    for (const bytes of inputs) {
      const before = Buffer.from(bytes);
      for (const file of ["/l.yaml", "/l.json"]) {
        assert.deepStrictEqual(
          facts(kubernetesTlsSecretRecordsFromBytes(bytes, { file })),
          [["bom", `${file}#data.tls.crt`]],
        );
      }
      assert.deepStrictEqual(bytes, before);
    }
  });

  it("finds a Secret type written with an escaped slash", () => {
    const text = JSON.stringify(secret("escaped")).replace(
      "kubernetes.io/tls",
      "kubernetes.io\\/tls",
    );
    for (const file of ["/l.yaml", "/l.json"]) {
      assert.strictEqual(
        kubernetesTlsSecretRecordsFromBytes(Buffer.from(text), { file }).length,
        1,
      );
    }
  });

  it("resolves merge keys", () => {
    const yaml = `base: &base
  kind: Secret
  type: kubernetes.io/tls
---
apiVersion: v1
kind: List
base: &base
  kind: Secret
  type: kubernetes.io/tls
items:
- <<: *base
  metadata: {name: merged}
  data: {tls.crt: ${b64(pem("leaf.crt"))}}
`;
    assert.deepStrictEqual(
      facts(kubernetesTlsSecretRecords(yaml, { file: "/l.yaml" })),
      [["merged", "/l.yaml#data.tls.crt"]],
    );
  });

  it("ends on merge keys that expand without bound", () => {
    const lines = ["# kubernetes.io/tls", "a0: &a0 {x0: 1, x1: 1, x2: 1}"];
    for (let i = 1; i < 19; i++) {
      const merged = Array(10)
        .fill(`*a${i - 1}`)
        .join(", ");
      lines.push(`a${i}: &a${i} {<<: [${merged}], k${i}: [*a${i - 1}]}`);
    }
    lines.push("---", JSON.stringify(secret("after")));
    assert.deepStrictEqual(
      facts(kubernetesTlsSecretRecords(lines.join("\n"), { file: "/l.yaml" })),
      [["after", "/l.yaml#data.tls.crt"]],
    );
  });

  it("reads binary values of stringData and data", () => {
    const binary = (text) => `!!binary ${b64(text)}`;
    const yaml = `kind: Secret
type: kubernetes.io/tls
metadata: {name: plain}
stringData:
  tls.crt: ${binary(pem("leaf.crt"))}
---
kind: Secret
type: kubernetes.io/tls
metadata: {name: encoded}
data:
  tls.crt: ${binary(b64(pem("leaf.crt")))}
`;
    assert.deepStrictEqual(
      facts(kubernetesTlsSecretRecords(yaml, { file: "/l.yaml" })),
      [
        ["plain", "/l.yaml#stringData.tls.crt"],
        ["encoded", "/l.yaml#data.tls.crt"],
      ],
    );
  });

  it("lets an empty or null stringData key replace the one in data", () => {
    for (const value of ["", null]) {
      assert.deepStrictEqual(
        read(secret("replaced", { stringData: { "tls.crt": value } })),
        [],
      );
    }
  });

  it("names every Secret of a certificate once, in order", () => {
    const names = (components) =>
      components
        .filter((c) => c.cryptoProperties.assetType === "certificate")
        .map((c) =>
          c.properties
            .filter((p) => p.name === "cdx:crypto:k8sSecretName")
            .map((p) => p.value),
        );
    const build = (...secretNames) => {
      const collector = new CertificateCollector();
      collector.addRecords(
        read({ kind: "List", items: secretNames.map((n) => secret(n)) }),
      );
      return collector.build().components;
    };
    const components = build("web", "api", "web");
    assert.deepStrictEqual(names(components), [["api", "web"]]);
    const merged = mergeDuplicateCryptoComponents([
      ...build("web", "mail"),
      ...build("api", "web"),
    ]);
    assert.deepStrictEqual(names(merged), [["api", "mail", "web"]]);
  });

  it("reads JSON files only when their head names a Kubernetes object", () => {
    const dir = mkdtempSync(join(tmpdir(), "k8s-head-"));
    try {
      const check = (name, content) => {
        const file = join(dir, name);
        writeFileSync(file, content);
        return isKubernetesManifestFile(file);
      };
      assert.ok(check("a.json", '  {"apiVersion": "v1"}'));
      assert.ok(check("b.JSON", Buffer.from('\ufeff{"kind":"X"}', "utf16le")));
      assert.ok(check("c.yml", "a: 1"));
      assert.ok(!check("package.json", '{"name": "x"}'));
      assert.ok(!check("d.json", '["kind"]'));
      assert.ok(!check("e.txt", '{"kind":"X"}'));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("returns for a list that holds itself and reads what follows", () => {
    const yaml = `&all
kind: List
items: [*all]
---
${JSON.stringify(secret("after"))}
`;
    const records = kubernetesTlsSecretRecords(yaml, { file: "/l.yaml" });
    assert.deepStrictEqual(facts(records), [["after", "/l.yaml#data.tls.crt"]]);
  });
});
