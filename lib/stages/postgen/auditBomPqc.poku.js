import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  DEFAULT_BOM_AUDIT_POLICY,
  OPT_IN_BOM_AUDIT_CATEGORIES,
} from "../../inventory/auditCategories.js";
import { auditBom } from "./auditBom.js";
import { loadRules } from "./ruleEngine.js";

const RULES_DIR = fileURLToPath(
  new URL("../../../data/rules/", import.meta.url),
);

// The BOM shape each rule reads: the properties cdxgen writes (#4950 to
// #4959), the certificate properties the certificate collector writes, and
// the properties of the facts that do not exist yet (#4962 configured
// groups in code, #4953 SSH configuration), carried by fixtures only.
const algorithm = (name, properties, oid) => ({
  "bom-ref": `crypto/algorithm/${name}@${oid ?? "oid"}`,
  type: "cryptographic-asset",
  name,
  cryptoProperties: { assetType: "algorithm", ...(oid ? { oid } : {}) },
  properties: (properties ?? []).map(([n, v]) => ({ name: n, value: v })),
});

const certificate = (name, properties, notValidAfter) => ({
  "bom-ref": `crypto/certificate/${name}@sha256:00`,
  type: "cryptographic-asset",
  name,
  cryptoProperties: {
    assetType: "certificate",
    certificateProperties: { notValidAfter },
  },
  properties: (properties ?? []).map(([n, v]) => ({ name: n, value: v })),
});

const makeBom = (components, extra = {}) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  serialNumber: "urn:uuid:cbom-pqc-fixture",
  components,
  ...extra,
});

const runCategory = async (bom, categories, policy) => {
  const findings = [];
  for (const bomJson of Array.isArray(bom) ? [makeBom(bom)] : [bom]) {
    findings.push(
      ...(await auditBom(bomJson, {
        bomAuditCategories: categories,
        bomAuditPolicy: policy,
        bomAuditMinSeverity: "info",
      })),
    );
  }
  return findings;
};

describe("cbom-pqc rule pack (#4960)", async () => {
  const rules = await loadRules(RULES_DIR);
  const pqcRules = rules.filter((rule) => rule.category === "cbom-pqc");

  it("ships PQC-001 to PQC-010, each with a policy and a severity below the misuse rules", () => {
    const ids = pqcRules.map((rule) => rule.id).sort();
    assert.deepEqual(ids, [
      "PQC-001",
      "PQC-002",
      "PQC-003",
      "PQC-004",
      "PQC-005",
      "PQC-006",
      "PQC-007",
      "PQC-008",
      "PQC-009",
      "PQC-010",
    ]);
    for (const rule of pqcRules) {
      assert.ok(
        rule.policy === "nist-ir-8547" || rule.policy === "cnsa-2.0",
        `${rule.id} carries a policy`,
      );
      assert.ok(
        ["low", "medium"].includes(rule.severity),
        `${rule.id} stays below the misuse rules`,
      );
    }
  });

  it("is an opt-in category a default audit cannot activate", () => {
    assert.ok(OPT_IN_BOM_AUDIT_CATEGORIES.includes("cbom-pqc"));
  });

  const passing = {
    "PQC-001": () =>
      makeBom([
        algorithm(
          "ECDH-P256",
          [
            ["cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"],
            ["cdx:crypto:pqc:replacement", "ML-KEM-768"],
          ],
          "1.3.132.1.12",
        ),
        {
          "bom-ref": "crypto/protocol/tls@service",
          type: "cryptographic-asset",
          name: "tls",
          cryptoProperties: {
            assetType: "protocol",
            protocolProperties: { type: "tls", version: "1.3" },
          },
        },
      ]),
    "PQC-002": () =>
      makeBom([
        algorithm("go-1.22-module", [
          ["cdx:crypto:tls:defaultKeyExchange", "classical"],
          ["cdx:crypto:tls:hybridPqFrom", "1.24.0"],
          ["cdx:crypto:tls:hybridPqSource", "go@>=1.24.0,<1.26.0"],
        ]),
      ]),
    "PQC-003": () =>
      makeBom([
        algorithm("nginx-tls", [
          ["cdx:crypto:tls:configuredHybridPq", "false"],
          ["cdx:crypto:tls:configuredGroups", "x25519,secp256r1"],
          ["cdx:crypto:tls:defaultGroups", "X25519MLKEM768,x25519,secp256r1"],
          ["cdx:crypto:tls:configSource", "nginx"],
          ["cdx:crypto:sourceLocation", "conf/nginx.conf:12"],
        ]),
      ]),
    "PQC-004": () =>
      makeBom([
        algorithm("apache-tls", [
          ["cdx:crypto:tls:configuredHybridPq", "true"],
          [
            "cdx:crypto:tls:configuredGroups",
            "X25519MLKEM768,x25519,secp256r1",
          ],
          ["cdx:crypto:tls:configSource", "apache"],
        ]),
      ]),
    "PQC-005": () =>
      makeBom([
        algorithm("go-1.23-module", [
          ["cdx:crypto:tls:defaultKeyExchange", "pre-standard-hybrid"],
          ["cdx:crypto:tls:hybridPqFrom", "1.24.0"],
        ]),
      ]),
    "PQC-006": () =>
      makeBom([
        certificate(
          "root-ca",
          [
            ["cdx:crypto:certRole", "root"],
            ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
            ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
          ],
          "2032-01-01T00:00:00Z",
        ),
      ]),
    "PQC-007": () =>
      makeBom([
        certificate(
          "tls-server-cert",
          [["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"]],
          "2031-06-01T00:00:00Z",
        ),
      ]),
    "PQC-008": () =>
      makeBom(
        [
          algorithm(
            "RSA-4096",
            [["cdx:crypto:pqc:class", "quantum-vulnerable-public-key"]],
            "1.2.840.113549.1.1.1",
          ),
          {
            "bom-ref": "crypto/public-key/apt-repo-key@spki",
            type: "cryptographic-asset",
            name: "apt-repo-key",
            cryptoProperties: {
              assetType: "related-crypto-material",
              relatedCryptoMaterialProperties: {
                type: "public-key",
                algorithmRef: "crypto/algorithm/RSA-4096@1.2.840.113549.1.1.1",
              },
            },
          },
          {
            "bom-ref": "apt-repo",
            type: "data",
            name: "apt-repo",
            properties: [
              { name: "cdx:os:repo:url", value: "https://deb.example.com" },
            ],
          },
        ],
        {
          dependencies: [
            {
              ref: "apt-repo",
              dependsOn: ["crypto/public-key/apt-repo-key@spki"],
            },
          ],
        },
      ),
    // #4953: cdxgen does not read SSH configuration yet, so the fixture
    // carries the property a future producer writes.
    "PQC-009": () =>
      makeBom([
        algorithm("sshd-config", [
          [
            "cdx:crypto:ssh:kexAlgorithms",
            "curve25519-sha256,ecdh-sha2-nistp256",
          ],
        ]),
      ]),
    "PQC-010": () =>
      makeBom([
        algorithm(
          "EC-P256",
          [["cdx:crypto:cnsa:status", "outside-cnsa"]],
          "1.2.840.10045.2.1",
        ),
      ]),
  };

  const failing = {
    "PQC-001": () =>
      makeBom([
        algorithm(
          "ECDH-P256",
          [["cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"]],
          "1.3.132.1.12",
        ),
        // No TLS endpoint or listener beside the algorithm.
      ]),
    "PQC-002": () =>
      makeBom([
        algorithm("go-1.25-module", [
          ["cdx:crypto:tls:defaultKeyExchange", "hybrid-pq"],
        ]),
      ]),
    "PQC-003": () =>
      makeBom([
        algorithm("nginx-tls", [
          ["cdx:crypto:tls:configuredHybridPq", "true"],
          ["cdx:crypto:tls:configuredGroups", "X25519MLKEM768,x25519"],
        ]),
      ]),
    "PQC-004": () =>
      makeBom([
        algorithm("apache-tls", [
          ["cdx:crypto:tls:configuredHybridPq", "true"],
          ["cdx:crypto:tls:configuredGroups", "X25519MLKEM768"],
        ]),
      ]),
    "PQC-005": () =>
      makeBom([
        algorithm("go-1.25-module", [
          ["cdx:crypto:tls:defaultKeyExchange", "hybrid-pq"],
        ]),
      ]),
    "PQC-006": () =>
      makeBom([
        certificate(
          "pq-root-ca",
          [
            ["cdx:crypto:certRole", "root"],
            ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.3.19"],
            ["cdx:crypto:signatureAlgorithmOid", "2.16.840.1.101.3.4.3.19"],
          ],
          "2040-01-01T00:00:00Z",
        ),
      ]),
    "PQC-007": () =>
      makeBom([
        certificate(
          "pq-cert",
          [["cdx:crypto:signatureAlgorithmOid", "2.16.840.1.101.3.4.3.19"]],
          "2031-06-01T00:00:00Z",
        ),
      ]),
    "PQC-008": () =>
      makeBom([
        algorithm(
          "RSA-4096",
          [["cdx:crypto:pqc:class", "quantum-vulnerable-public-key"]],
          "1.2.840.113549.1.1.1",
        ),
        // The repo trusts no key: no dependency edge.
        {
          "bom-ref": "apt-repo",
          type: "data",
          name: "apt-repo",
          properties: [
            { name: "cdx:os:repo:url", value: "https://deb.example.com" },
          ],
        },
      ]),
    "PQC-009": () =>
      makeBom([
        algorithm("sshd-config", [
          [
            "cdx:crypto:ssh:kexAlgorithms",
            "mlkem768x25519-sha256,curve25519-sha256",
          ],
        ]),
      ]),
    "PQC-010": () =>
      makeBom([
        algorithm(
          "ML-KEM-1024",
          [["cdx:crypto:cnsa:status", "cnsa-2.0"]],
          "2.16.840.1.101.3.4.4.3",
        ),
      ]),
  };

  for (const rule of pqcRules) {
    describe(rule.id, () => {
      it("fires on its passing fixture", async () => {
        const findings = await runCategory(
          passing[rule.id](),
          "cbom-pqc",
          // The profile the rule names is the one that selects it.
          rule.policy,
        );
        const fired = findings.filter((finding) => finding.ruleId === rule.id);
        assert.strictEqual(
          fired.length,
          1,
          `${rule.id} expected one finding, got ${JSON.stringify(findings.map((f) => f.ruleId))}`,
        );
      });

      it("stays quiet on its failing fixture", async () => {
        const findings = await runCategory(
          failing[rule.id](),
          "cbom-pqc",
          DEFAULT_BOM_AUDIT_POLICY,
        );
        assert.strictEqual(
          findings.filter((finding) => finding.ruleId === rule.id).length,
          0,
          `${rule.id} fired on the failing fixture: ${JSON.stringify(findings.map((f) => f.ruleId))}`,
        );
      });

      it("applies only under the policy it names", async () => {
        const active = rule.policy === "cnsa-2.0" ? "nist-ir-8547" : "cnsa-2.0";
        const findings = await runCategory(
          passing[rule.id](),
          "cbom-pqc",
          active,
        );
        assert.strictEqual(
          findings.filter((finding) => finding.ruleId === rule.id).length,
          0,
          `${rule.id} fired under the ${active} policy`,
        );
      });

      it("names the concrete migration step in its mitigation", async () => {
        const findings = await runCategory(
          passing[rule.id](),
          "cbom-pqc",
          rule.policy,
        );
        const finding = findings.find((f) => f.ruleId === rule.id);
        assert.ok(finding, "no finding to inspect");
        assert.ok(
          finding.mitigation.length > 40,
          `${rule.id} mitigation is a sentence, not a stub`,
        );
      });
    });
  }

  it("leaves the cbom-security findings unchanged when the pack is on", async () => {
    const bom = makeBom([
      algorithm(
        "SHA1-RSA",
        [["cdx:crypto:pqc:class", "quantum-vulnerable-signature"]],
        "1.2.840.113549.1.1.5",
      ),
      algorithm("md5-cipher", [], undefined),
    ]);
    bom.components[1] = {
      "bom-ref": "crypto/algorithm/md5@oid",
      type: "cryptographic-asset",
      name: "md5-cipher",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { algorithmFamily: "MD5" },
      },
    };
    const without = await runCategory(bom, "cbom-security");
    const withPack = await runCategory(bom, "cbom-security,cbom-pqc");
    const securityIds = (findings) =>
      findings
        .filter((f) => f.category !== "cbom-pqc")
        .map((f) => f.ruleId)
        .sort();
    assert.deepEqual(securityIds(withPack), securityIds(without));
    assert.ok(securityIds(without).includes("CBS-001"));
  });

  it("carries the profile's standards on its findings", async () => {
    const findings = await runCategory(
      passing["PQC-010"](),
      "cbom-pqc",
      "cnsa-2.0",
    );
    const finding = findings.find((f) => f.ruleId === "PQC-010");
    assert.ok(finding, "no finding to inspect");
    assert.deepEqual(finding.standards, {
      "cnsa-2.0": [
        "CNSA 2.0 suite: AES-256, ML-KEM-1024, ML-DSA-87, SHA-384, SHA-512, LMS, XMSS",
      ],
    });
  });
});
