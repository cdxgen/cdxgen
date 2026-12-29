import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import { validateBom } from "../validator/bomValidator.js";
import { renderCycloneDx20WithReport } from "./cyclonedx20Render.js";
import { importFirmwareKeys } from "./firmwareKeys.js";
import { firmwarePropertyValue } from "./firmwareModel.js";
import { firmwareComponentsFromReport } from "./firmwareReport.js";

// Reduced output of romi for the AAVMF variable stores of Ubuntu: one with the
// keys of Microsoft and one with the test key that Ubuntu ships.
const DATA = join(import.meta.dirname, "../../test/data/firmware/keys");
const fixture = (name) => JSON.parse(readFileSync(join(DATA, name), "utf-8"));

function importReport(report) {
  const bom = firmwareComponentsFromReport(report);
  const result = importFirmwareKeys(report, {
    imageSha256: report.input.sha256,
    byPath: bom.byPath,
  });
  return { ...bom, ...result, store: bom.byPath.get("0.0") };
}

const variableNamed = (report, name) =>
  report.nodes.find(
    (node) => node.format === "uefi-variable" && node.name === name,
  );
const counts = (store, name) =>
  ["certificateCount", "hashCount"].map((fact) =>
    firmwarePropertyValue(store, `secureboot:${name}:${fact}`),
  );
const cryptoProperty = (component, name) =>
  component.properties.find((entry) => entry.name === `cdx:crypto:${name}`)
    ?.value;

describe("importFirmwareKeys()", () => {
  it("counts the entries of each Secure Boot variable", () => {
    const report = fixture("microsoft-keys.json");
    const { store, certificateCount } = importReport(report);
    assert.strictEqual(certificateCount, 9);
    assert.deepStrictEqual(counts(store, "PK"), ["1", "0"]);
    assert.deepStrictEqual(counts(store, "KEK"), ["3", "0"]);
    assert.deepStrictEqual(counts(store, "db"), ["5", "0"]);
    assert.deepStrictEqual(counts(store, "dbx"), ["0", "1"]);
    const dbx = variableNamed(report, "dbx").attributes;
    assert.strictEqual(
      firmwarePropertyValue(store, "secureboot:dbx:sha256"),
      dbx.dataSha256,
    );
    // A revoked hash is counted and never listed.
    assert.ok(
      !JSON.stringify(store).includes(dbx.signatureTypes[0].samples[0].value),
    );
  });

  it("describes a certificate as cdxgen does elsewhere", () => {
    const { store } = importReport(fixture("microsoft-keys.json"));
    const certificate = store.components.find(
      ({ name }) => name === "Microsoft Corporation UEFI CA 2011",
    );
    const fingerprint =
      "48e99b991f57fc52f76149599bff0a58c47154229b9f8d603ac40d3500248507";
    assert.strictEqual(certificate.type, "cryptographic-asset");
    assert.strictEqual(certificate.purl, undefined);
    assert.strictEqual(certificate.version, fingerprint);
    const { assetType, certificateProperties } = certificate.cryptoProperties;
    assert.strictEqual(assetType, "certificate");
    assert.deepStrictEqual(certificateProperties, {
      serialNumber: "6108d3c4000000000004",
      subjectName:
        "CN=Microsoft Corporation UEFI CA 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
      issuerName:
        "CN=Microsoft Corporation Third Party Marketplace Root,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
      notValidBefore: "2011-06-27T21:22:45Z",
      notValidAfter: "2026-06-27T21:32:45Z",
      certificateFormat: "X.509",
      fingerprint: { alg: "SHA-256", content: fingerprint },
      certificateExtensions: [
        {
          commonExtensionName: "basicConstraints",
          commonExtensionValue: "CA:TRUE",
        },
      ],
    });
    assert.strictEqual(cryptoProperty(certificate, "algorithm"), "RSA");
    assert.strictEqual(cryptoProperty(certificate, "keyStrength"), "2048");
    assert.strictEqual(
      cryptoProperty(certificate, "signatureAlgorithm"),
      "SHA256-RSA",
    );
    assert.strictEqual(cryptoProperty(certificate, "certRole"), "intermediate");
    assert.strictEqual(firmwarePropertyValue(certificate, "variable"), "db");
    assert.strictEqual(
      firmwarePropertyValue(certificate, "container"),
      store["bom-ref"],
    );
  });

  it("gives a certificate in several variables a reference in each", () => {
    const { store, certificateCount } = importReport(fixture("test-key.json"));
    assert.strictEqual(certificateCount, 3);
    assert.strictEqual(
      new Set(store.components.map(({ version }) => version)).size,
      1,
    );
    assert.strictEqual(
      new Set(store.components.map((component) => component["bom-ref"])).size,
      3,
    );
    assert.deepStrictEqual(
      store.components
        .map((component) => firmwarePropertyValue(component, "variable"))
        .sort(),
      ["KEK", "PK", "db"],
    );
  });

  it("makes components that are valid at 1.6, 1.7 and 2.0", async () => {
    for (const name of ["microsoft-keys.json", "test-key.json"]) {
      const { image, components } = importReport(fixture(name));
      const document = (specVersion) => ({
        bomFormat: "CycloneDX",
        specVersion,
        serialNumber: "urn:uuid:11111111-2222-4333-8444-555555555555",
        version: 1,
        metadata: {
          timestamp: "2026-01-01T00:00:00Z",
          component: structuredClone(image),
        },
        components: structuredClone(components),
        dependencies: [],
      });
      for (const bomJson of [
        applySpecVersionCompatibility(document("1.6"), { specVersion: 1.6 }),
        document("1.7"),
        renderCycloneDx20WithReport(document("1.7")).bomJson,
      ]) {
        assert.ok(await validateBom(bomJson), bomJson.specVersion);
      }
    }
  });

  it("reads only variables that firmware reads", () => {
    const report = fixture("microsoft-keys.json");
    variableNamed(report, "PK").attributes.state = "deleted";
    variableNamed(report, "db").attributes.vendorGuid =
      "00000000-0000-0000-0000-000000000000";
    const { store } = importReport(report);
    assert.deepStrictEqual(counts(store, "PK"), [undefined, undefined]);
    assert.deepStrictEqual(counts(store, "db"), [undefined, undefined]);
    assert.deepStrictEqual(counts(store, "KEK"), ["3", "0"]);
    assert.strictEqual(store.components.length, 3);
  });

  it("reads the defaults and counts hashes of every type", () => {
    const report = fixture("microsoft-keys.json");
    const dbx = variableNamed(report, "dbx");
    dbx.name = "dbxDefault";
    dbx.attributes.vendorGuid = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
    dbx.attributes.signatureTypes = [
      { type: "sha256", count: 400 },
      { type: "x509Sha256", count: 3 },
      { type: "rsa2048", count: 5 },
      { type: "pkcs7", count: 7 },
    ];
    const { store } = importReport(report);
    assert.deepStrictEqual(counts(store, "dbxDefault"), ["0", "403"]);
  });

  it("keeps hostile names and broken facts out", async () => {
    const report = fixture("test-key.json");
    const [first, second] = report.nodes.filter(
      ({ format }) => format === "x509",
    );
    Object.assign(first.attributes, {
      subject:
        "O=Smith\\, John \\= Co, CN=DO NOT TRUST\u202e- AMI Test PK\u0007",
      issuer: "CN=Other",
      notAfter: "not a date",
      publicKeySize: 1024,
      signatureAlgorithm: "sha1WithRSAEncryption",
    });
    second.attributes.sha256Fingerprint = "zz";
    const { store, certificateCount } = importReport(report);
    assert.strictEqual(certificateCount, 2);
    const [certificate] = store.components;
    const { certificateProperties } = certificate.cryptoProperties;
    assert.strictEqual(certificate.name, "DO NOT TRUST - AMI Test PK");
    assert.strictEqual(
      certificateProperties.subjectName,
      "CN=DO NOT TRUST - AMI Test PK,O=Smith\\, John = Co",
    );
    assert.strictEqual(certificateProperties.notValidAfter, undefined);
    assert.strictEqual(cryptoProperty(certificate, "keyStrength"), "1024");
    assert.strictEqual(
      cryptoProperty(certificate, "signatureAlgorithm"),
      "SHA1-RSA",
    );
  });

  it("does nothing without a variable store", () => {
    assert.deepStrictEqual(
      importFirmwareKeys({ nodes: [] }, { byPath: new Map() }),
      { certificateCount: 0, dependencies: [] },
    );
  });
});
