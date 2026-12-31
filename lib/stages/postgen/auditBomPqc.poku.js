import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "../../cli/managedBom.js";
import { collectGolemEvidence } from "../../ecosystems/golem.js";
import { OPT_IN_BOM_AUDIT_CATEGORIES } from "../../inventory/auditCategories.js";
import {
  CertificateCollector,
  certRecordFromDer,
  classifyCryptoFile,
} from "../../inventory/certificates.js";
import { signatureAlgorithmName } from "../../inventory/cryptoIdentity.js";
import {
  applyPqcComponentProperties,
  applyPqcReplacementProperties,
} from "../../inventory/pqcMigration.js";
import { tlsGroupConfigComponent } from "../../inventory/tlsGroupConfig.js";
import { auditBom } from "./auditBom.js";
import { evaluateRule, loadRules } from "./ruleEngine.js";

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

await describe("cbom-pqc rule pack (#4960)", async () => {
  const rules = await loadRules(RULES_DIR);
  const pqcRules = rules.filter((rule) => rule.category === "cbom-pqc");

  await it("ships PQC-001 to PQC-015, each with a policy and a severity below the misuse rules", () => {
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
      "PQC-011",
      "PQC-012",
      "PQC-013",
      "PQC-014",
      "PQC-015",
    ]);
    for (const rule of pqcRules) {
      assert.ok(
        rule.policy === "nist-ir-8547" || rule.policy === "cnsa-2.0",
        `${rule.id} carries a policy`,
      );
      // The migration findings stay below the cbom-security misuse rules,
      // except PQC-012: tlsauth=pq on a toolchain without ML-DSA
      // stops the program at startup, so there is no migration to plan.
      const allowed = rule.id === "PQC-012" ? ["high"] : ["low", "medium"];
      assert.ok(
        allowed.includes(rule.severity),
        `${rule.id} carries the severity ${rule.severity}`,
      );
    }
  });

  await it("is an opt-in category a default audit cannot activate", () => {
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
            [
              "cdx:crypto:pqc:replacementApi",
              "generateKeyPairSync('ml-kem-768')",
            ],
            ["cdx:crypto:pqc:replacementMinRuntime", "node@24.7.0"],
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
          ["cdx:crypto:tls:hybridPqSource", "go@>=1.24.0,<1.26.0"],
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
          algorithm("AES-256-GCM", [], "2.16.840.1.101.3.4.1.46"),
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
          "ML-KEM-1024",
          [["cdx:crypto:cnsa:status", "outside-cnsa"]],
          "2.16.840.1.101.3.4.4.3",
        ),
      ]),
    // A resolved toolchain below the 17 December 2026 backport, and a
    // tlsauth=pq module the toolchain or module cannot start with.
    "PQC-011": () =>
      makeBom([], {
        metadata: {
          component: {
            "bom-ref": "pkg:golang/example.com/x",
            type: "application",
            name: "example.com/x",
            properties: [
              { name: "cdx:go:goDirective", value: "1.25" },
              { name: "cdx:go:resolvedToolchain", value: "1.26.11" },
            ],
          },
        },
      }),
    "PQC-012": () =>
      makeBom([], {
        metadata: {
          component: {
            "bom-ref": "pkg:golang/example.com/pq",
            type: "application",
            name: "example.com/pq",
            properties: [
              { name: "cdx:go:goDirective", value: "1.26" },
              { name: "cdx:go:resolvedToolchain", value: "1.26.12" },
              { name: "cdx:go:godebug", value: "tlsauth=pq" },
            ],
          },
        },
      }),
    "PQC-013": () =>
      makeBom([
        algorithm(
          "ECDSA-P256",
          [
            ["cdx:crypto:pqc:class", "quantum-vulnerable-signature"],
            ["cdx:crypto:pqc:disallowedAfter", "2027"],
            [
              "cdx:crypto:pqc:transition",
              "Deprecated now; disallowed after 2027",
            ],
            ["cdx:crypto:pqc:replacement", "ML-DSA-65"],
          ],
          "1.2.840.10045.4.3.2",
        ),
      ]),
    "PQC-014": () =>
      makeBom([
        algorithm(
          "HMAC-SHA-1",
          [
            ["cdx:crypto:pqc:class", "legacy-hash-construction"],
            [
              "cdx:crypto:pqc:transition",
              "Deprecated now; disallowed after 2030",
            ],
          ],
          "1.2.840.113549.2.7",
        ),
      ]),
    "PQC-015": () =>
      makeBom([
        algorithm("ECDSA-P192", [
          ["cdx:crypto:pqc:class", "below-minimum-strength"],
          ["cdx:crypto:pqc:status", "disallowed"],
        ]),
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
    // The backport releases verify both checksum-database signatures, and
    // tlsauth=pq beside a toolchain that supports it stays quiet.
    "PQC-011": () =>
      makeBom([], {
        metadata: {
          component: {
            "bom-ref": "pkg:golang/example.com/current",
            type: "application",
            name: "example.com/current",
            properties: [
              // A directive alone is only a lower bound, so it gives no
              // finding on either side.
              { name: "cdx:go:goDirective", value: "1.25" },
              { name: "cdx:go:toolchainDirective", value: "go1.26.12" },
              { name: "cdx:go:resolvedToolchain", value: "1.27.5" },
            ],
          },
        },
      }),
    "PQC-012": () =>
      makeBom([], {
        metadata: {
          component: {
            "bom-ref": "pkg:golang/example.com/fine",
            type: "application",
            name: "example.com/fine",
            properties: [
              { name: "cdx:go:resolvedToolchain", value: "1.27.5" },
              { name: "cdx:go:godebug", value: "tlsauth=no256ecc" },
            ],
          },
        },
      }),
    // P-384 keeps the later dates, and SHA-1 on its own belongs to CBS-001.
    "PQC-013": () =>
      makeBom([
        algorithm(
          "ECDSA-P384",
          [
            ["cdx:crypto:pqc:class", "quantum-vulnerable-signature"],
            ["cdx:crypto:pqc:disallowedAfter", "2032"],
          ],
          "1.2.840.10045.4.3.3",
        ),
      ]),
    "PQC-014": () =>
      makeBom([
        algorithm(
          "SHA-1",
          [
            ["cdx:crypto:pqc:class", "hash-sha1"],
            ["cdx:crypto:pqc:disallowedAfter", "2030"],
          ],
          "1.3.14.3.2.26",
        ),
      ]),
    "PQC-015": () =>
      makeBom([
        algorithm("ECDSA-P256", [
          ["cdx:crypto:pqc:class", "quantum-vulnerable-signature"],
          ["cdx:crypto:pqc:status", "deprecated"],
        ]),
      ]),
  };

  // The concrete step each mitigation names for its passing fixture, taken
  // from the fixture's own properties or the rule's replacement guidance.
  const expectedStep = {
    "PQC-001":
      "ML-KEM-768 through generateKeyPairSync('ml-kem-768') (node@24.7.0 or later)",
    "PQC-002": "Update to 1.24.0 or later (go@>=1.24.0,<1.26.0)",
    "PQC-003": "Add X25519MLKEM768 as the first group of the list",
    "PQC-004": "reduce the list to the hybrid profile (X25519MLKEM768 first)",
    "PQC-005": "X25519MLKEM768 hybrid, 1.24.0 or later",
    "PQC-006": "ML-DSA-65",
    "PQC-007": "post-quantum or composite signature scheme",
    "PQC-008": "Rotate the repository signing key",
    "PQC-009": "mlkem768x25519-sha256",
    "PQC-010": "ML-KEM-1024 for key establishment",
    "PQC-011": "go1.26.12, go1.27.5 or newer",
    "PQC-012": "Move the project to go1.27.5, go1.28 or newer",
    "PQC-013": "Move to ML-DSA-65 before the end of 2027",
    "PQC-014": "HMAC-SHA-256",
    "PQC-015": "Legacy use remains",
  };

  for (const rule of pqcRules) {
    await describe(rule.id, async () => {
      await it("fires on its passing fixture", async () => {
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

      await it("stays quiet on its failing fixture", async () => {
        // Under the rule's own profile, so the condition itself is what
        // stays quiet and not the policy filter.
        const findings = await runCategory(
          failing[rule.id](),
          "cbom-pqc",
          rule.policy,
        );
        assert.strictEqual(
          findings.filter((finding) => finding.ruleId === rule.id).length,
          0,
          `${rule.id} fired on the failing fixture: ${JSON.stringify(findings.map((f) => f.ruleId))}`,
        );
      });

      await it("applies only under the policy it names", async () => {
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

      await it("names the concrete migration step in its mitigation", async () => {
        const findings = await runCategory(
          passing[rule.id](),
          "cbom-pqc",
          rule.policy,
        );
        const finding = findings.find((f) => f.ruleId === rule.id);
        assert.ok(finding, "no finding to inspect");
        for (const text of [finding.message, finding.mitigation]) {
          assert.ok(
            !/\{\{|\bnull\b|\bundefined\b/.test(text),
            `${rule.id} rendered a placeholder: ${text}`,
          );
        }
        assert.ok(
          finding.mitigation.includes(expectedStep[rule.id]),
          `${rule.id} mitigation does not name '${expectedStep[rule.id]}': ${finding.mitigation}`,
        );
      });
    });
  }

  const findingsOf = async (bom, ruleId, policy = "nist-ir-8547") =>
    (await runCategory(bom, "cbom-pqc", policy)).filter(
      (finding) => finding.ruleId === ruleId,
    );

  await it("PQC-001 reports the algorithm component, not the BOM", async () => {
    const [finding] = await findingsOf(passing["PQC-001"](), "PQC-001");
    assert.strictEqual(
      finding.location.bomRef,
      "crypto/algorithm/ECDH-P256@1.3.132.1.12",
    );
    assert.ok(finding.message.startsWith("ECDH-P256 "), finding.message);
  });

  await it("PQC-002 names the override setting to remove", async () => {
    const [finding] = await findingsOf(
      makeBom([
        algorithm("go-module", [
          ["cdx:crypto:tls:defaultKeyExchange", "classical"],
          ["cdx:crypto:tls:defaultOverride", "go-directive:go1.22"],
          ["cdx:crypto:tls:hybridPqFrom", "1.24.0"],
          ["cdx:crypto:tls:hybridPqSource", "go@>=1.24.0,<1.26.0"],
        ]),
      ]),
      "PQC-002",
    );
    assert.ok(
      finding.mitigation.startsWith(
        "Remove the go-directive:go1.22 setting, which keeps the hybrid group off, or update to 1.24.0 or later",
      ),
      finding.mitigation,
    );
  });

  await it("PQC-002 leaves a pre-standard hybrid default to PQC-005", async () => {
    assert.strictEqual(
      (await findingsOf(passing["PQC-005"](), "PQC-002")).length,
      0,
    );
  });

  // #5083: a Go main module carries its classical TLS default on the
  // metadata component, where the rules read only components.
  const subjectWithTlsDefault = (klass) =>
    makeBom([], {
      metadata: {
        component: {
          "bom-ref": "pkg:golang/example.com/x",
          type: "application",
          name: "example.com/x",
          properties: [
            { name: "cdx:crypto:tls:defaultKeyExchange", value: klass },
            { name: "cdx:crypto:tls:hybridPqFrom", value: "1.24.0" },
            {
              name: "cdx:crypto:tls:hybridPqSource",
              value: "go@>=1.24.0,<1.26.0",
            },
          ],
        },
      },
    });

  await it("PQC-002 fires on the metadata component of a Go 1.22 module", async () => {
    const findings = await findingsOf(
      subjectWithTlsDefault("classical"),
      "PQC-002",
    );
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].location.bomRef, "pkg:golang/example.com/x");
    assert.ok(
      findings[0].message.startsWith("example.com/x "),
      findings[0].message,
    );
  });

  await it("PQC-002 stays quiet when the metadata component defaults to hybrid", async () => {
    assert.strictEqual(
      (await findingsOf(subjectWithTlsDefault("hybrid-pq"), "PQC-002")).length,
      0,
    );
  });

  // The configuration component exactly as the nginx reader writes it, beside
  // the OS OpenSSL package whose default the TLS default table resolved.
  const nginxConfig = tlsGroupConfigComponent("nginx", "etc/nginx/nginx.conf", {
    groups: ["x25519", "secp256r1"],
    hybridPq: false,
    line: 12,
  });
  const libssl = (keyExchange) => ({
    "bom-ref": "pkg:deb/debian/libssl3t64@3.5.1-1",
    type: "library",
    name: "libssl3t64",
    version: "3.5.1-1",
    purl: "pkg:deb/debian/libssl3t64@3.5.1-1",
    properties: [
      { name: "cdx:crypto:tls:defaultKeyExchange", value: keyExchange },
    ],
  });

  await it("PQC-003 joins a configuration read from nginx.conf to the OS OpenSSL default", async () => {
    const [finding] = await findingsOf(
      makeBom([nginxConfig, libssl("hybrid-pq")]),
      "PQC-003",
    );
    assert.ok(finding, "no finding on the nginx configuration");
    assert.strictEqual(finding.location.bomRef, nginxConfig["bom-ref"]);
    assert.ok(
      finding.message.includes("etc/nginx/nginx.conf:12"),
      finding.message,
    );
    assert.deepEqual(finding.evidence.hybridStacks, "libssl3t64");
  });

  await it("PQC-003 stays quiet when the stack's default is classical or unknown", async () => {
    assert.strictEqual(
      (await findingsOf(makeBom([nginxConfig, libssl("classical")]), "PQC-003"))
        .length,
      0,
    );
    assert.strictEqual(
      (await findingsOf(makeBom([nginxConfig]), "PQC-003")).length,
      0,
    );
  });

  await it("PQC-003 does not join a Node.js setting to the OS OpenSSL package", async () => {
    const nodeSetting = tlsGroupConfigComponent("js-ast", "src/server.js", {
      groups: ["x25519"],
      hybridPq: false,
      line: 4,
    });
    assert.strictEqual(
      (await findingsOf(makeBom([nodeSetting, libssl("hybrid-pq")]), "PQC-003"))
        .length,
      0,
    );
  });

  // The golem TLS site exactly as the golem mapping writes it: the group
  // list, its hybrid state, the config source and the site location.
  const golemSite = (groups, hybridPq) => ({
    "bom-ref": "crypto/protocol/tls-site/main.go:10:10",
    type: "cryptographic-asset",
    name: "TLS",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", version: "1.2" },
    },
    properties: [
      { name: "cdx:crypto:tls:configuredGroups", value: groups },
      { name: "cdx:crypto:tls:configuredHybridPq", value: hybridPq },
      { name: "cdx:crypto:tls:configSource", value: "golem" },
      { name: "cdx:crypto:sourceLocation", value: "main.go:10:10" },
      { name: "cdx:golem:tls:minVersionSource", value: "constant" },
    ],
  });
  // The main-module component with the cdx:crypto:tls:* facts the TLS
  // default table writes from the cited go@ rows; the Go stack is read from
  // the go@ default source, never from the component name.
  const goToolchain = (keyExchange, extra = []) => ({
    "bom-ref": "pkg:golang/github.com/cdxgen/go-app",
    type: "library",
    name: "go-app",
    purl: "pkg:golang/github.com/cdxgen/go-app",
    properties: [
      { name: "cdx:crypto:tls:defaultKeyExchange", value: keyExchange },
      { name: "cdx:crypto:tls:defaultSource", value: "go@>=1.24.0,<1.26.0" },
      ...extra,
    ],
  });
  const hybridGroups = [
    {
      name: "cdx:crypto:tls:defaultGroups",
      value: "X25519MLKEM768,X25519,P-256",
    },
  ];

  await it("PQC-003 joins a golem TLS site to the Go toolchain's hybrid default", async () => {
    const [finding] = await findingsOf(
      makeBom([
        golemSite("secp256r1,x25519", "false"),
        goToolchain("hybrid-pq", hybridGroups),
      ]),
      "PQC-003",
    );
    assert.ok(finding, "no finding on the golem site");
    assert.strictEqual(finding.location.bomRef, golemSite()["bom-ref"]);
    assert.strictEqual(finding.location.configSource, "golem");
    assert.ok(finding.message.includes("main.go:10:10"), finding.message);
    assert.deepEqual(finding.evidence.hybridStacks, "go-app");
  });

  await it("PQC-003 stays quiet when the Go toolchain's default is classical", async () => {
    assert.strictEqual(
      (
        await findingsOf(
          makeBom([
            golemSite("secp256r1,x25519", "false"),
            goToolchain("classical"),
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  await it("PQC-003 stays quiet when the program turns the hybrid group off", async () => {
    // The program's effective setting rides with the component that
    // carries the stack facts, here an entry of components (the shape a
    // container scan records for a Go binary); the real-shape tests below
    // cover the metadata component, where a source scan and golem place
    // it. With the setting the stack negotiates no hybrid group by
    // default and an explicit classical list is no downgrade, whatever the
    // toolchain's out-of-box default is.
    assert.strictEqual(
      (
        await findingsOf(
          makeBom([
            golemSite("secp256r1,x25519", "false"),
            goToolchain("hybrid-pq", [
              ...hybridGroups,
              { name: "cdx:go:godebug:tlsmlkem", value: "0" },
            ]),
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  await it("PQC-003 stays quiet when a golem site lists a hybrid group", async () => {
    assert.strictEqual(
      (
        await findingsOf(
          makeBom([
            golemSite("X25519MLKEM768,secp256r1", "true"),
            goToolchain("hybrid-pq", hybridGroups),
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  await it("PQC-003 does not join a golem site to a hybrid Node.js or OpenSSL component", async () => {
    assert.strictEqual(
      (
        await findingsOf(
          makeBom([
            golemSite("secp256r1,x25519", "false"),
            goToolchain("classical"),
            {
              "bom-ref": "pkg:generic/node@24.5.0",
              type: "platform",
              name: "node",
              version: "24.5.0",
              properties: [
                {
                  name: "cdx:crypto:tls:defaultKeyExchange",
                  value: "hybrid-pq",
                },
                {
                  name: "cdx:crypto:tls:defaultSource",
                  value: "node@>=24.5.0,<25.0.0",
                },
              ],
            },
            libssl("hybrid-pq"),
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  // A real-shaped document, built from the two producers the way the
  // pipeline builds one: a Go source scan puts the program's TLS facts on
  // the metadata component (the main module), and the golem evidence stage
  // places its components into bom.components and its metadata properties
  // beside the same component. The fixture is the committed golem report
  // for the two-site program: one TLS 1.0 site with a classical group
  // list, one TLS 1.3 site with the hybrid group.
  const golemReportText = readFileSync(
    fileURLToPath(
      new URL(
        "../../../test/data/golem-tls-sites/golem-report.json",
        import.meta.url,
      ),
    ),
    "utf-8",
  );
  // The evidence stage over the committed two-site report. The report's
  // GODEBUG properties travel as cdx:go:godebug:* on the metadata
  // component; the hybrid and container shapes drop them, so the guard
  // has nothing to read.
  const golemEvidence = (keepGodebug) => {
    const report = JSON.parse(golemReportText);
    if (!keepGodebug) {
      report.crypto.properties = {};
    }
    return collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/tls_sites" },
    ]);
  };
  const evidenceWithGodebug = golemEvidence(true);
  const evidenceNoGodebug = golemEvidence(false);
  const classicalSite = evidenceNoGodebug.cryptoComponents.find((candidate) =>
    (candidate.properties || []).some(
      (property) =>
        property.name === "cdx:crypto:tls:configuredHybridPq" &&
        property.value === "false",
    ),
  );
  // The stack facts the TLS default table writes for a program on a
  // go1.24.0 line, in the shape a source scan records on the metadata
  // component.
  const goStackProperties = [
    { name: "cdx:crypto:tls:defaultKeyExchange", value: "hybrid-pq" },
    {
      name: "cdx:crypto:tls:defaultGroups",
      value: "X25519MLKEM768,x25519,secp256r1,secp384r1,secp521r1",
    },
    { name: "cdx:crypto:tls:defaultSource", value: "go@>=1.24.0,<1.26.0" },
  ];
  const nodeStackProperties = [
    { name: "cdx:crypto:tls:defaultKeyExchange", value: "hybrid-pq" },
    { name: "cdx:crypto:tls:defaultSource", value: "node@>=24.5.0,<25.0.0" },
  ];
  const realShapeBom = (metadataProperties, componentEntryProperties) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: "urn:uuid:cbom-pqc-real-shape",
    metadata: {
      component: {
        "bom-ref": "pkg:golang/example.com/tls_sites",
        type: "application",
        name: "tls_sites",
        purl: "pkg:golang/example.com/tls_sites",
        properties: metadataProperties,
      },
    },
    components: [
      { name: "stdlib", type: "library" },
      ...(componentEntryProperties
        ? [
            {
              name: "app",
              type: "library",
              properties: componentEntryProperties,
            },
          ]
        : []),
      ...evidenceNoGodebug.cryptoComponents,
    ],
  });

  await it("PQC-003 fires on a golem site beside the hybrid Go stack a source scan records on the metadata component", async () => {
    const findings = await findingsOf(
      realShapeBom([
        ...goStackProperties,
        ...evidenceNoGodebug.metadataProperties,
      ]),
      "PQC-003",
    );
    assert.strictEqual(
      findings.length,
      1,
      `expected the classical site only: ${JSON.stringify(findings.map((f) => f.location))}`,
    );
    assert.strictEqual(findings[0].location.bomRef, classicalSite["bom-ref"]);
    assert.strictEqual(findings[0].location.configSource, "golem");
    assert.ok(
      findings[0].message.includes("main.go:10:10"),
      findings[0].message,
    );
  });

  await it("PQC-003 stays quiet when the program's tlsmlkem=0 sits on the metadata component", async () => {
    // The evidence stage places the GODEBUG facts golem reports beside the
    // same metadata component a source scan puts the stack facts on: the
    // stack's own default then does not reflect the override, and the
    // guard is what keeps the classical site quiet.
    assert.strictEqual(
      (
        await findingsOf(
          realShapeBom([
            ...goStackProperties,
            ...evidenceWithGodebug.metadataProperties,
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  await it("PQC-003 fires on a golem site beside the Go stack facts a container scan records on a component entry", async () => {
    const findings = await findingsOf(
      realShapeBom(evidenceNoGodebug.metadataProperties, goStackProperties),
      "PQC-003",
    );
    assert.strictEqual(
      findings.length,
      1,
      `expected the classical site only: ${JSON.stringify(findings.map((f) => f.location))}`,
    );
    assert.strictEqual(findings[0].location.bomRef, classicalSite["bom-ref"]);
  });

  await it("PQC-003 stays quiet when the metadata component is a hybrid Node.js stack", async () => {
    assert.strictEqual(
      (
        await findingsOf(
          realShapeBom([
            ...nodeStackProperties,
            ...evidenceNoGodebug.metadataProperties,
          ]),
          "PQC-003",
        )
      ).length,
      0,
    );
  });

  await it("PQC-004 treats every group that is not an ML-KEM group as classical", async () => {
    const findings = await findingsOf(
      makeBom([
        algorithm("haproxy-tls", [
          ["cdx:crypto:tls:configuredHybridPq", "true"],
          [
            "cdx:crypto:tls:configuredGroups",
            "X25519MLKEM768:x448:secp521r1:ffdhe3072",
          ],
        ]),
      ]),
      "PQC-004",
      "cnsa-2.0",
    );
    assert.strictEqual(findings.length, 1);
  });

  await it("PQC-006 covers code-signing certificates", async () => {
    const codeSigning = certificate(
      "release-signing",
      [
        ["cdx:crypto:certRole", "leaf"],
        ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.10045.2.1"],
        ["cdx:crypto:signatureAlgorithmOid", "1.2.840.10045.4.3.3"],
      ],
      "2033-01-01T00:00:00Z",
    );
    codeSigning.cryptoProperties.certificateProperties.certificateExtensions = [
      {
        commonExtensionName: "extendedKeyUsage",
        commonExtensionValue: "codeSigning",
      },
    ];
    assert.strictEqual(
      (await findingsOf(makeBom([codeSigning]), "PQC-006")).length,
      1,
    );
    codeSigning.cryptoProperties.certificateProperties.certificateExtensions[0].commonExtensionValue =
      "serverAuth";
    assert.strictEqual(
      (await findingsOf(makeBom([codeSigning]), "PQC-006")).length,
      0,
    );
  });

  await it("PQC-006 reads after 2028 as 2029 onward (issue 4983)", async () => {
    // An RSA root CA is in scope from 2029-01-01T00:00:00Z, the first
    // instant past 2028; one expiring within 2028 stays out.
    const rootCa = (notValidAfter) =>
      certificate(
        "root-ca",
        [
          ["cdx:crypto:certRole", "root"],
          ["cdx:crypto:publicKeyAlgorithmOid", "1.2.840.113549.1.1.1"],
          ["cdx:crypto:signatureAlgorithmOid", "1.2.840.113549.1.1.11"],
        ],
        notValidAfter,
      );
    assert.strictEqual(
      (await findingsOf(makeBom([rootCa("2029-01-01T00:00:00Z")]), "PQC-006"))
        .length,
      1,
    );
    assert.strictEqual(
      (await findingsOf(makeBom([rootCa("2028-12-31T23:59:59Z")]), "PQC-006"))
        .length,
      0,
    );
  });

  await it("PQC-007 leaves CA certificates to PQC-006", async () => {
    const findings = await runCategory(passing["PQC-006"](), "cbom-pqc");
    assert.deepEqual(
      findings.map((f) => f.ruleId),
      ["PQC-006"],
    );
  });

  await it("PQC-007 covers RSA keys whose expiration passes 2028", async () => {
    const key = (expirationDate) => ({
      "bom-ref": "crypto/private-key/signing@spki",
      type: "cryptographic-asset",
      name: "signing-key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "private-key",
          algorithmRef: "crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1",
          expirationDate,
        },
      },
    });
    const rsa = algorithm(
      "RSA-3072",
      [["cdx:crypto:pqc:class", "quantum-vulnerable-public-key"]],
      "1.2.840.113549.1.1.1",
    );
    assert.strictEqual(
      (await findingsOf(makeBom([rsa, key("2034-01-01T00:00:00Z")]), "PQC-007"))
        .length,
      1,
    );
    assert.strictEqual(
      (await findingsOf(makeBom([rsa, key("2027-12-31T23:59:59Z")]), "PQC-007"))
        .length,
      0,
    );
    // "After 2028" reads as valid at or past 2029: a key still valid at
    // the first instant of 2029 is past 2028, and one expiring within
    // 2028 is not (issue 4983).
    assert.strictEqual(
      (await findingsOf(makeBom([rsa, key("2029-01-01T00:00:00Z")]), "PQC-007"))
        .length,
      1,
    );
    assert.strictEqual(
      (await findingsOf(makeBom([rsa, key("2028-12-31T23:59:59Z")]), "PQC-007"))
        .length,
      0,
    );
  });

  await it("PQC-007 reports a classical key certified with a quantum-resistant signature (#5040)", async () => {
    // The rule's description always covered "a key's algorithm". A leaf
    // certificate's public key counts as much as its signature, so a
    // classical key that a post-quantum, composite or stateful signature
    // certifies is reported once the certificate stays valid past 2028. A
    // certificate whose key and signature are both classical gets one
    // finding, not two.
    const rules = await loadRules(RULES_DIR);
    const pqc007 = rules.find((r) => r.id === "PQC-007");
    const ECDSA = "1.2.840.10045.2.1";
    const RSA = "1.2.840.113549.1.1.1";
    const ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
    const HSS_LMS = "1.2.840.113549.1.9.16.3.17";
    // label, key OID, signature OID, role, notValidAfter, findings
    const cases = [
      [
        "an ECDSA key certified with ML-DSA-65",
        ECDSA,
        ML_DSA_65,
        "leaf",
        "2032-12-31T00:00:00Z",
        1,
      ],
      [
        "an RSA key certified with HSS-LMS",
        RSA,
        HSS_LMS,
        "leaf",
        "2032-12-31T00:00:00Z",
        1,
      ],
      [
        "an ECDSA key certified with ECDSA-SHA384",
        ECDSA,
        "1.2.840.10045.4.3.3",
        "leaf",
        "2032-12-31T00:00:00Z",
        1,
      ],
      [
        "an ML-DSA-65 key certified with ML-DSA-65",
        ML_DSA_65,
        ML_DSA_65,
        "leaf",
        "2032-12-31T00:00:00Z",
        0,
      ],
      [
        "an ECDSA key without a curve, certified with ML-DSA-65, valid to the end of 2028",
        ECDSA,
        ML_DSA_65,
        "leaf",
        "2028-12-31T23:59:59Z",
        0,
      ],
      [
        "an ECDSA key without a curve, certified with ML-DSA-65, valid into 2029",
        ECDSA,
        ML_DSA_65,
        "leaf",
        "2029-01-01T00:00:00Z",
        1,
      ],
      [
        "an ECDSA key certified with ML-DSA-65 on a root",
        ECDSA,
        ML_DSA_65,
        "root",
        "2032-12-31T00:00:00Z",
        0,
      ],
    ];
    for (const [
      label,
      keyOid,
      sigOid,
      role,
      notValidAfter,
      expected,
    ] of cases) {
      const bom = makeBom([
        certificate(
          "cert",
          [
            ["cdx:crypto:certRole", role],
            ["cdx:crypto:publicKeyAlgorithmOid", keyOid],
            ["cdx:crypto:signatureAlgorithmOid", sigOid],
          ],
          notValidAfter,
        ),
      ]);
      assert.strictEqual(
        (await evaluateRule(pqc007, bom)).length,
        expected,
        `PQC-007 on ${label}`,
      );
    }
  });

  await it("a composite CA valid until 2040 stays out of the classical-only rules (#4983)", async () => {
    // The quantumResistantOid helper reads the shared table for both packs.
    // This CA is classical-keyed but RFC 10073 composite-signed, so it does
    // not authenticate classically: CBC-005 and PQC-006 leave it out, and
    // CBC-006 has nothing to say without a post-quantum key.
    const compositeCa = {
      "bom-ref": `crypto/certificate/composite-ca@sha256:${"1".repeat(64)}`,
      type: "cryptographic-asset",
      name: "composite-ca",
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { notValidAfter: "2040-06-30T00:00:00Z" },
      },
      properties: [
        { name: "cdx:crypto:certRole", value: "root" },
        {
          name: "cdx:crypto:publicKeyAlgorithmOid",
          value: "1.2.840.113549.1.1.1",
        },
        {
          name: "cdx:crypto:signatureAlgorithmOid",
          value: "1.3.6.1.5.5.7.6.46",
        },
      ],
    };
    const rules = await loadRules(RULES_DIR);
    const bom = makeBom([compositeCa]);
    for (const ruleId of ["CBC-005", "CBC-006", "PQC-006", "PQC-007"]) {
      const rule = rules.find((r) => r.id === ruleId);
      assert.ok(rule, `${ruleId} is in the packs`);
      const findings = await evaluateRule(rule, bom);
      assert.strictEqual(findings.length, 0, `${ruleId} on the composite CA`);
    }
    // The same CA with a classical signature is the case the rules exist
    // for: CBC-005 and PQC-006 fire, so the shared helpers did not swallow
    // everything.
    const classicalBom = makeBom([
      {
        ...compositeCa,
        "bom-ref": `crypto/certificate/classical-ca@sha256:${"2".repeat(64)}`,
        name: "classical-ca",
        properties: [
          { name: "cdx:crypto:certRole", value: "root" },
          {
            name: "cdx:crypto:publicKeyAlgorithmOid",
            value: "1.2.840.113549.1.1.1",
          },
          {
            name: "cdx:crypto:signatureAlgorithmOid",
            value: "1.2.840.113549.1.1.11",
          },
        ],
      },
    ]);
    assert.strictEqual(
      (
        await evaluateRule(
          rules.find((r) => r.id === "CBC-005"),
          classicalBom,
        )
      ).length,
      1,
    );
    assert.strictEqual(
      (
        await evaluateRule(
          rules.find((r) => r.id === "PQC-006"),
          classicalBom,
        )
      ).length,
      1,
    );
  });

  await it("every row of the shared table stays out of the classical-only rules (#5040)", async () => {
    // The classification comes from the shared table through the
    // quantumResistantOid helper, so all 54 rows are covered: the FIPS
    // 203/204/205 sets, the stateful hash-based signatures HSS/LMS, XMSS
    // and XMSS^MT, the pre-hash forms HashSLH-DSA and HashML-DSA, and the
    // RFC 10073 composites. A root keyed and signed with one row and valid
    // to 2040 gets no CBC-005 and no PQC-006, and an ML-DSA-65 leaf signed
    // with one row and valid past 2028 gets no CBC-006 and no PQC-007.
    const pqTable = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL("../../../data/crypto-pq-algorithms.json", import.meta.url),
        ),
      ),
    );
    assert.ok(pqTable.algorithms.length > 50, "the table is loaded");
    const rules = await loadRules(RULES_DIR);
    const ruleOf = (id) => {
      const rule = rules.find((r) => r.id === id);
      assert.ok(rule, `${id} is in the packs`);
      return rule;
    };
    const rootOf = (row) =>
      certificate(
        `${row.name}-root`,
        [
          ["cdx:crypto:certRole", "root"],
          ["cdx:crypto:publicKeyAlgorithmOid", row.oid],
          ["cdx:crypto:signatureAlgorithmOid", row.oid],
        ],
        "2040-06-30T00:00:00Z",
      );
    for (const row of pqTable.algorithms) {
      const rootBom = makeBom([rootOf(row)]);
      for (const ruleId of ["CBC-005", "PQC-006"]) {
        const findings = await evaluateRule(ruleOf(ruleId), rootBom);
        assert.strictEqual(
          findings.length,
          0,
          `${ruleId} on the ${row.name} root (${row.oid})`,
        );
      }
      const leafBom = makeBom([
        certificate(
          `${row.name}-leaf`,
          [
            ["cdx:crypto:certRole", "leaf"],
            ["cdx:crypto:publicKeyAlgorithmOid", "2.16.840.1.101.3.4.3.18"],
            ["cdx:crypto:signatureAlgorithmOid", row.oid],
          ],
          "2032-12-31T00:00:00Z",
        ),
      ]);
      for (const ruleId of ["CBC-006", "PQC-007"]) {
        const findings = await evaluateRule(ruleOf(ruleId), leafBom);
        assert.strictEqual(
          findings.length,
          0,
          `${ruleId} on the ${row.name} leaf (${row.oid})`,
        );
      }
    }
  });

  await it("a composite key and an HSS-LMS key certified by RSA each get CBC-006 (#5040)", async () => {
    // CBC-006 reports a post-quantum key whose certification is classical.
    // An RFC 10073 composite key and a stateful HSS/LMS key are post-quantum
    // keys too, so a certificate that binds one with a plain RSA signature
    // is reported.
    const certifiedByRsa = (name, suffix, keyOid) => ({
      "bom-ref": `crypto/certificate/${name}@sha256:${suffix.repeat(64)}`,
      type: "cryptographic-asset",
      name,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { notValidAfter: "2032-12-31T00:00:00Z" },
      },
      properties: [
        { name: "cdx:crypto:certRole", value: "leaf" },
        { name: "cdx:crypto:publicKeyAlgorithmOid", value: keyOid },
        {
          name: "cdx:crypto:signatureAlgorithmOid",
          value: "1.2.840.113549.1.1.11",
        },
      ],
    });
    const bom = makeBom([
      certifiedByRsa("composite-key-cert", "3", "1.3.6.1.5.5.7.6.46"),
      certifiedByRsa("hss-lms-key-cert", "4", "1.2.840.113549.1.9.16.3.17"),
    ]);
    const rules = await loadRules(RULES_DIR);
    const findings = await evaluateRule(
      rules.find((r) => r.id === "CBC-006"),
      bom,
    );
    assert.strictEqual(findings.length, 2, "CBC-006 on both certificates");
    const reportedRef = (name, suffix) =>
      `crypto/certificate/${name}@sha256:${suffix.repeat(64)}`;
    assert.deepEqual(
      findings.map((finding) => finding.location.bomRef).sort(),
      [
        reportedRef("composite-key-cert", "3"),
        reportedRef("hss-lms-key-cert", "4"),
      ].sort(),
    );
  });

  await it("an OID outside the table still counts as classical (#5040)", async () => {
    // The table is a positive test for quantum-resistant algorithms, and no
    // positive classical test exists, so every other OID is classical for
    // the four rules. SM2 is quantum-vulnerable but not quantum-resistant,
    // so its signature OID stays out of the table; the identity layer names
    // it SM2withSM3 (issue 5043), which quiets CBC-007 while the
    // classical-only rules keep reporting it. The other OID here appears in
    // no data file and stays named only by itself, so CBC-007 reports it
    // too. A positive classical test that relied on the NIST level would
    // stop reporting SM2-signed authorities.
    const rules = await loadRules(RULES_DIR);
    const ruleOf = (id) => rules.find((r) => r.id === id);
    const cases = [
      ["1.2.156.10197.1.501", "SM2withSM3", 0],
      ["1.2.840.113549.1.9.16.3.99", null, 1],
    ];
    for (const [oid, want, unrecognised] of cases) {
      const name = signatureAlgorithmName({ oid });
      assert.strictEqual(
        name,
        want ?? oid,
        want ? `${oid} is named ${want}` : `${oid} is named only by its OID`,
      );
      const signedWith = (role, notValidAfter) =>
        certificate(
          `unnamed-${role}`,
          [
            ["cdx:crypto:certRole", role],
            ["cdx:crypto:publicKeyAlgorithmOid", oid],
            ["cdx:crypto:signatureAlgorithmOid", oid],
            ["cdx:crypto:signatureAlgorithm", name],
          ],
          notValidAfter,
        );
      const rootBom = makeBom([signedWith("root", "2040-06-30T00:00:00Z")]);
      const rootFindings = [
        ["CBC-007", unrecognised],
        ["CBC-005", 1],
        ["PQC-006", 1],
      ];
      for (const [ruleId, count] of rootFindings) {
        assert.strictEqual(
          (await evaluateRule(ruleOf(ruleId), rootBom)).length,
          count,
          `${ruleId} on the root signed with ${oid}`,
        );
      }
      const leafBom = makeBom([signedWith("leaf", "2032-12-31T00:00:00Z")]);
      const leafFindings = [
        ["CBC-007", unrecognised],
        ["CBC-006", 0],
        ["PQC-007", 1],
      ];
      for (const [ruleId, count] of leafFindings) {
        assert.strictEqual(
          (await evaluateRule(ruleOf(ruleId), leafBom)).length,
          count,
          `${ruleId} on the leaf signed with ${oid}`,
        );
      }
    }
  });

  await it("PQC-008 reports the trusted key and only quantum-vulnerable ones", async () => {
    const [finding, ...rest] = await findingsOf(
      passing["PQC-008"](),
      "PQC-008",
    );
    assert.strictEqual(rest.length, 0);
    assert.strictEqual(
      finding.location.bomRef,
      "crypto/public-key/apt-repo-key@spki",
    );
  });

  await it("PQC-009 reports a classical SSH host key from the configured list", async () => {
    // The list property cdxgen writes, comma separated (#5083).
    const findings = await findingsOf(
      makeBom([
        algorithm("sshd-config", [
          ["cdx:crypto:ssh:hostKeyAlgorithms", "ssh-ed25519,rsa-sha2-512"],
        ]),
      ]),
      "PQC-009",
    );
    assert.strictEqual(findings.length, 1);
    assert.ok(
      findings[0].message.includes("host key ssh-ed25519,rsa-sha2-512"),
      findings[0].message,
    );
    // A list whose names no vulnerable family matches stays quiet.
    assert.strictEqual(
      (
        await findingsOf(
          makeBom([
            algorithm("sshd-config", [
              ["cdx:crypto:ssh:hostKeyAlgorithms", "mlkem-hybrid-key"],
            ]),
          ]),
          "PQC-009",
        )
      ).length,
      0,
    );
  });

  // The protocol component the sshd_config reader writes, with the effective
  // fact the key-exchange resolution adds.
  const sshdConfig = (properties) =>
    algorithm(
      "sshd-config",
      properties.map((p) => p),
    );

  await it("PQC-009 judges a + or ^ list by the effective key exchange, not the added names", async () => {
    for (const mode of ["append", "prepend"]) {
      const hybridDefault = await findingsOf(
        makeBom([
          sshdConfig([
            ["cdx:crypto:ssh:kexAlgorithms", "diffie-hellman-group14-sha256"],
            ["cdx:crypto:ssh:kexAlgorithmsMode", mode],
            ["cdx:crypto:ssh:effectiveKeyExchange", "hybrid-pq"],
          ]),
        ]),
        "PQC-009",
      );
      assert.strictEqual(
        hybridDefault.length,
        0,
        `a ${mode} list keeps the hybrid default offered`,
      );
      const unresolved = await findingsOf(
        makeBom([
          sshdConfig([
            ["cdx:crypto:ssh:kexAlgorithms", "diffie-hellman-group14-sha256"],
            ["cdx:crypto:ssh:kexAlgorithmsMode", mode],
          ]),
        ]),
        "PQC-009",
      );
      assert.strictEqual(
        unresolved.length,
        0,
        `a ${mode} list with no resolved default is not guessed`,
      );
    }
    const classicalDefault = await findingsOf(
      makeBom([
        sshdConfig([
          ["cdx:crypto:ssh:kexAlgorithms", "diffie-hellman-group14-sha256"],
          ["cdx:crypto:ssh:kexAlgorithmsMode", "append"],
          ["cdx:crypto:ssh:effectiveKeyExchange", "classical"],
        ]),
      ]),
      "PQC-009",
    );
    assert.strictEqual(classicalDefault.length, 1);
    assert.match(classicalDefault[0].message, /modified with append/);
    const removed = await findingsOf(
      makeBom([
        sshdConfig([
          ["cdx:crypto:ssh:kexAlgorithmsMode", "remove"],
          ["cdx:crypto:ssh:kexAlgorithmsRemoved", "mlkem768x25519-sha256"],
          ["cdx:crypto:ssh:effectiveKeyExchange", "classical"],
        ]),
      ]),
      "PQC-009",
    );
    assert.strictEqual(removed.length, 1, "removing the hybrid fires");
  });

  await it("PQC-009 names only the part that fired", async () => {
    const [hostOnly] = await findingsOf(
      makeBom([
        sshdConfig([
          [
            "cdx:crypto:ssh:kexAlgorithms",
            "mlkem768x25519-sha256,curve25519-sha256",
          ],
          ["cdx:crypto:ssh:hostKeyAlgorithms", "ssh-ed25519"],
        ]),
      ]),
      "PQC-009",
    );
    assert.strictEqual(
      hostOnly.message,
      "SSH host key ssh-ed25519 is a quantum-vulnerable algorithm",
    );
    const [kexOnly] = await findingsOf(
      makeBom([
        sshdConfig([
          ["cdx:crypto:ssh:kexAlgorithms", "curve25519-sha256"],
          ["cdx:crypto:ssh:hostKeyAlgorithms", "mlkem-hybrid-key"],
        ]),
      ]),
      "PQC-009",
    );
    assert.strictEqual(
      kexOnly.message,
      "SSH key exchange offers curve25519-sha256 without a post-quantum hybrid",
    );
    const [both] = await findingsOf(
      makeBom([
        sshdConfig([
          ["cdx:crypto:ssh:kexAlgorithms", "curve25519-sha256"],
          ["cdx:crypto:ssh:hostKeyAlgorithms", "rsa-sha2-512"],
        ]),
      ]),
      "PQC-009",
    );
    assert.match(both.message, /without a post-quantum hybrid; host key/);
  });

  await it("PQC-009 reads FIDO host keys as vulnerable", async () => {
    for (const key of [
      "sk-ssh-ed25519@openssh.com",
      "sk-ecdsa-sha2-nistp256@openssh.com",
    ]) {
      assert.strictEqual(
        (
          await findingsOf(
            makeBom([sshdConfig([["cdx:crypto:ssh:hostKeyAlgorithms", key]])]),
            "PQC-009",
          )
        ).length,
        1,
        key,
      );
    }
  });

  // A subject whose bom-ref is also listed in components[] is one component
  // seen twice, and a rule that reads both reports it once.
  const subjectAlsoListed = (properties) => {
    const subject = {
      "bom-ref": "pkg:golang/example.com/x",
      type: "application",
      name: "example.com/x",
      properties: properties.map(([name, value]) => ({ name, value })),
    };
    return makeBom([structuredClone(subject)], {
      metadata: { component: subject },
    });
  };

  await it("PQC-002 reports a subject listed in components[] once", async () => {
    const findings = await findingsOf(
      subjectAlsoListed([
        ["cdx:crypto:tls:defaultKeyExchange", "classical"],
        ["cdx:crypto:tls:hybridPqFrom", "1.24.0"],
        ["cdx:crypto:tls:hybridPqSource", "go@>=1.24.0,<1.26.0"],
      ]),
      "PQC-002",
    );
    assert.strictEqual(findings.length, 1);
  });

  await it("PQC-005 reads the metadata component, once", async () => {
    const properties = [
      ["cdx:crypto:tls:defaultKeyExchange", "pre-standard-hybrid"],
    ];
    const listedAlso = await findingsOf(
      subjectAlsoListed(properties),
      "PQC-005",
    );
    assert.strictEqual(listedAlso.length, 1);
    const subjectOnly = subjectAlsoListed(properties);
    subjectOnly.components = [];
    const [finding] = await findingsOf(subjectOnly, "PQC-005");
    assert.strictEqual(finding.location.bomRef, "pkg:golang/example.com/x");
  });

  await it("refuses a policy it does not know instead of reporting nothing", async () => {
    await assert.rejects(
      () => runCategory(passing["PQC-010"](), "cbom-pqc", "cnsa2"),
      /Unknown BOM audit policy 'cnsa2'/,
    );
  });

  await it("leaves the cbom-security findings unchanged when the pack is on", async () => {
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

  await it("carries the profile's standards on its findings", async () => {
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

  await it("PQC-010 mitigation attributes the 2033 and 2031 CNSA dates to their sources (issue 5059)", async () => {
    const findings = await runCategory(
      passing["PQC-010"](),
      "cbom-pqc",
      "cnsa-2.0",
    );
    const finding = findings.find((f) => f.ruleId === "PQC-010");
    assert.ok(finding, "no PQC-010 finding to inspect");
    assert.ok(
      finding.mitigation.includes(
        "may protect traffic through 2033 under the per-category timeline in the September 2022 CNSA 2.0 announcement",
      ),
      finding.mitigation,
    );
    assert.ok(
      finding.mitigation.includes("December 31, 2031"),
      finding.mitigation,
    );
    assert.ok(
      finding.mitigation.includes("October 2026, Ver. 2.2"),
      finding.mitigation,
    );
    assert.ok(finding.mitigation.includes("CNSSP 15"), finding.mitigation);
    assert.ok(
      finding.mitigation.includes(
        "cdx:crypto:cnsa:status property of every inventoried algorithm",
      ),
      finding.mitigation,
    );
    assert.ok(
      !finding.mitigation.includes("while the replacement ships"),
      `old unattributed 2033 claim remains: ${finding.mitigation}`,
    );
  });
});

// The issue 5040 certificates GenStatefulPqCerts.java issues (see
// test/data/cbom-certs/gen.sh): roots keyed and signed with the stateful
// hash-based signatures and the pre-hash forms, an ML-DSA-65 leaf under
// each root, and a leaf keyed and signed with one scheme for the three
// stateful schemes. The ECDSA P-384 chain is the classical control the
// four rules keep reporting.
await describe("stateful and pre-hash certificate fixtures (#5040)", async () => {
  const FIXTURE_DIR = fileURLToPath(
    new URL("../../../test/data/cbom-certs/generated/", import.meta.url),
  );
  const ML_DSA_65 = "2.16.840.1.101.3.4.3.18";
  // file stem, key OID, key name, signature OID, signature name, role
  const FIXTURES = [
    [
      "hss-lms-root",
      "1.2.840.113549.1.9.16.3.17",
      "HSS-LMS",
      "1.2.840.113549.1.9.16.3.17",
      "HSS-LMS",
      "root",
    ],
    [
      "xmss-root",
      "1.3.6.1.5.5.7.6.34",
      "XMSS",
      "1.3.6.1.5.5.7.6.34",
      "XMSS",
      "root",
    ],
    [
      "xmssmt-root",
      "1.3.6.1.5.5.7.6.35",
      "XMSSMT",
      "1.3.6.1.5.5.7.6.35",
      "XMSSMT",
      "root",
    ],
    [
      "hashslhdsa-root",
      "2.16.840.1.101.3.4.3.35",
      "HashSLH-DSA-SHA2-128s-SHA256",
      "2.16.840.1.101.3.4.3.35",
      "HashSLH-DSA-SHA2-128s-SHA256",
      "root",
    ],
    [
      "hashmldsa65-root",
      "2.16.840.1.101.3.4.3.33",
      "HashML-DSA-65-SHA512",
      "2.16.840.1.101.3.4.3.33",
      "HashML-DSA-65-SHA512",
      "root",
    ],
    [
      "sm2-root",
      "1.2.840.10045.2.1",
      "SM2",
      "1.2.156.10197.1.501",
      "SM2withSM3",
      "root",
    ],
    [
      "sm3rsa-root",
      "1.2.840.113549.1.1.1",
      "RSA-2048",
      "1.2.156.10197.1.504",
      "SM3withRSA",
      "root",
    ],
    [
      "ecdsa-p384-root",
      "1.2.840.10045.2.1",
      "ECDSA-P384",
      "1.2.840.10045.4.3.3",
      "ECDSA-SHA384",
      "root",
    ],
    [
      "hss-lms-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "1.2.840.113549.1.9.16.3.17",
      "HSS-LMS",
      "leaf",
    ],
    [
      "xmss-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "1.3.6.1.5.5.7.6.34",
      "XMSS",
      "leaf",
    ],
    [
      "xmssmt-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "1.3.6.1.5.5.7.6.35",
      "XMSSMT",
      "leaf",
    ],
    [
      "hashslhdsa-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "2.16.840.1.101.3.4.3.35",
      "HashSLH-DSA-SHA2-128s-SHA256",
      "leaf",
    ],
    [
      "hashmldsa65-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "2.16.840.1.101.3.4.3.33",
      "HashML-DSA-65-SHA512",
      "leaf",
    ],
    [
      "ecdsa-p384-mldsa65-leaf",
      ML_DSA_65,
      "ML-DSA-65",
      "1.2.840.10045.4.3.3",
      "ECDSA-SHA384",
      "leaf",
    ],
    [
      "lms-lms-leaf",
      "1.2.840.113549.1.9.16.3.17",
      "HSS-LMS",
      "1.2.840.113549.1.9.16.3.17",
      "HSS-LMS",
      "leaf",
    ],
    [
      "xmss-xmss-leaf",
      "1.3.6.1.5.5.7.6.34",
      "XMSS",
      "1.3.6.1.5.5.7.6.34",
      "XMSS",
      "leaf",
    ],
    [
      "xmssmt-xmssmt-leaf",
      "1.3.6.1.5.5.7.6.35",
      "XMSSMT",
      "1.3.6.1.5.5.7.6.35",
      "XMSSMT",
      "leaf",
    ],
    [
      "sm2-leaf",
      "1.2.840.10045.2.1",
      "SM2",
      "1.2.156.10197.1.501",
      "SM2withSM3",
      "leaf",
    ],
  ];

  const loadRulesFor = async () => {
    const rules = await loadRules(RULES_DIR);
    const ruleOf = (id) => rules.find((r) => r.id === id);
    for (const id of ["CBC-005", "CBC-006", "CBC-007", "PQC-006", "PQC-007"]) {
      assert.ok(ruleOf(id), `${id} is in the packs`);
    }
    return ruleOf;
  };

  const nodeComponents = () => {
    const components = [];
    for (const [name] of FIXTURES) {
      const { entries } = classifyCryptoFile(
        readFileSync(join(FIXTURE_DIR, `${name}.pem`)),
      );
      assert.strictEqual(entries.length, 1, `one certificate in ${name}.pem`);
      const record = certRecordFromDer(entries[0].der, {
        location: `/etc/ssl/certs/${name}.pem`,
      });
      components.push(record);
    }
    const collector = new CertificateCollector();
    collector.addRecords(components);
    return collector.build().components;
  };

  const statefulReport = () =>
    JSON.parse(
      readFileSync(
        join(FIXTURE_DIR, "..", "report-stateful-certs.json"),
        "utf-8",
      ),
    );

  const pluginComponents = (report) => {
    assert.strictEqual(report.schema, "trustinspector/report-2");
    assert.strictEqual(report.toolVersion, "4.7.0");
    const collector = new CertificateCollector();
    collector.addTrustInspectorMaterials(report.materials);
    return collector.build().components;
  };

  const componentOf = (components, name) => {
    const component = components.find(
      (c) => c.cryptoProperties?.assetType === "certificate" && c.name === name,
    );
    assert.ok(component, `the ${name} certificate component is in the BOM`);
    return component;
  };

  const oidProp = (component, propName) =>
    component.properties?.find((p) => p.name === propName)?.value;

  await it("the Node reader names every fixture from the shared table", () => {
    for (const [name, keyOid, keyName, sigOid, sigName, role] of FIXTURES) {
      const { entries } = classifyCryptoFile(
        readFileSync(join(FIXTURE_DIR, `${name}.pem`)),
      );
      const record = certRecordFromDer(entries[0].der, {
        location: `/etc/ssl/certs/${name}.pem`,
      });
      assert.strictEqual(record.keyAlgorithmOid, keyOid, `${name} key OID`);
      assert.strictEqual(record.keyName, keyName, `${name} key name`);
      assert.strictEqual(
        record.signatureAlgorithmOid,
        sigOid,
        `${name} signature OID`,
      );
      assert.strictEqual(
        record.signatureAlgorithm,
        sigName,
        `${name} signature name`,
      );
      assert.strictEqual(record.role, role, `${name} role`);
      assert.ok(
        record.notValidBefore.startsWith("2026-12-10"),
        `${name} notBefore`,
      );
      assert.strictEqual(
        record.notValidAfter.slice(0, 4),
        role === "root" ? "2040" : "2032",
        `${name} notAfter`,
      );
    }
  });

  await it("the 4.7.0 trustinspector report names every fixture too (#5047)", () => {
    const report = statefulReport();
    const components = pluginComponents(report);
    // The capture describes the certificates committed beside it: every
    // material carries the SHA-256 of one of them.
    const materials = new Map(report.materials.map((m) => [m.name, m]));
    // cdx:crypto:algorithm names the key type without a size: ECDSA where
    // keyName reads ECDSA-P384, and RSA where it reads RSA-3072.
    const KEY_TYPE = {
      "ecdsa-p384-root": "ECDSA",
      "sm2-root": "SM2",
      "sm2-leaf": "SM2",
      "sm3rsa-root": "RSA",
    };
    for (const [name, keyOid, keyName, sigOid, sigName, role] of FIXTURES) {
      const component = componentOf(components, name);
      const { entries } = classifyCryptoFile(
        readFileSync(join(FIXTURE_DIR, `${name}.pem`)),
      );
      assert.strictEqual(
        materials.get(name)?.certSha256,
        createHash("sha256").update(entries[0].der).digest("hex"),
        `${name} in the capture is the committed certificate`,
      );
      assert.ok(
        (
          component.cryptoProperties?.certificateProperties?.subjectName ?? ""
        ).includes(`CN=${name}`),
        `${name} subject in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(component, "cdx:crypto:publicKeyAlgorithmOid"),
        keyOid,
        `${name} key OID in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(component, "cdx:crypto:signatureAlgorithmOid"),
        sigOid,
        `${name} signature OID in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(component, "cdx:crypto:algorithm"),
        KEY_TYPE[name] ?? keyName,
        `${name} key name in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(component, "cdx:crypto:signatureAlgorithm"),
        sigName,
        `${name} signature name in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(component, "cdx:crypto:certRole"),
        role,
        `${name} role in the trustinspector BOM`,
      );
    }
    // The verdicts: every root verified its own signature and every leaf
    // links to one verified issuer key, with no unverified fallback
    // anywhere - except HashML-DSA, which RFC 9881 section 8.3 forbids in
    // certificates, so the plugin reports its root unverified by design
    // and its leaf's issuer unverified (issue 5043/#5047). A plugin that
    // stops verifying the others fails here.
    for (const [name, , , , , role] of FIXTURES) {
      const material = materials.get(name);
      const unverifiedRoot = name === "hashmldsa65-root";
      const unverifiedLeaf = name === "hashmldsa65-mldsa65-leaf";
      assert.strictEqual(
        material.selfSigned,
        role === "root",
        `${name} selfSigned in the capture`,
      );
      assert.strictEqual(
        material.selfSignedUnverified ?? false,
        unverifiedRoot,
        `${name} selfSignedUnverified in the capture`,
      );
      assert.strictEqual(
        (material.issuers ?? []).length,
        role === "root" || unverifiedLeaf ? 0 : 1,
        `${name} issuer links in the capture`,
      );
      assert.strictEqual(
        material.issuersUnverified ?? null,
        unverifiedLeaf ? material.issuersUnverified : null,
        `${name} issuersUnverified in the capture`,
      );
      if (unverifiedLeaf) {
        assert.ok(
          (material.issuersUnverified || []).length >= 1,
          `${name} names its unverified issuer`,
        );
      }
    }
  });

  await it("each leaf of the capture links to the root that signed it (#5047)", () => {
    const report = statefulReport();
    const materials = new Map(report.materials.map((m) => [m.name, m]));
    const rootOf = {
      "lms-lms-leaf": "hss-lms-root",
      "xmss-xmss-leaf": "xmss-root",
      "xmssmt-xmssmt-leaf": "xmssmt-root",
    };
    let leaves = 0;
    for (const [name, , , , , role] of FIXTURES) {
      const material = materials.get(name);
      // The capture states paths inside the scanned root, none of this host.
      assert.deepStrictEqual(material.paths, [`/etc/ssl/certs/${name}.pem`]);
      if (role !== "leaf" || name === "hashmldsa65-mldsa65-leaf") {
        continue;
      }
      const issuer = rootOf[name] ?? name.replace(/(-mldsa65)?-leaf$/, "-root");
      const { entries } = classifyCryptoFile(
        readFileSync(join(FIXTURE_DIR, `${issuer}.pem`)),
      );
      assert.deepStrictEqual(
        material.issuers,
        [createHash("sha256").update(entries[0].der).digest("hex")],
        `${name} is signed by ${issuer}`,
      );
      leaves++;
    }
    assert.strictEqual(leaves, 9);
  });

  await it("the plugin and Node reader agree on the stateful parameter sets (#5047)", () => {
    const report = statefulReport();
    const plugin = pluginComponents(report);
    const node = nodeComponents();
    const expected = {
      "hss-lms-root": "LMS_SHA256_M32_H5",
      "xmss-root": "XMSS-SHA2_10_256",
      "xmssmt-root": "XMSSMT-SHA2_20/2_256",
    };
    for (const [name, parameterSet] of Object.entries(expected)) {
      const material = report.materials.find((m) => m.name === name);
      assert.strictEqual(
        material.keyParameterSet,
        parameterSet,
        `${name} keyParameterSet in the capture`,
      );
      assert.strictEqual(
        oidProp(componentOf(plugin, name), "cdx:crypto:parameterSet"),
        parameterSet,
        `${name} parameterSet in the trustinspector BOM`,
      );
      assert.strictEqual(
        oidProp(componentOf(node, name), "cdx:crypto:parameterSet"),
        parameterSet,
        `${name} parameterSet in the Node-reader BOM`,
      );
    }
  });

  await it("the forbidden HashML-DSA root is reported as such, on both producers", async () => {
    const rules = await loadRules(RULES_DIR);
    const rule = rules.find((r) => r.id === "CBC-010");
    for (const [producer, components] of [
      ["the Node reader", nodeComponents()],
      ["the trustinspector report", pluginComponents(statefulReport())],
    ]) {
      const findings = await evaluateRule(rule, {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        serialNumber: "urn:uuid:cbom-stateful-fixtures",
        components,
      });
      assert.deepStrictEqual(
        findings.map((f) => f.location?.bomRef?.split("@")[0]),
        ["crypto/certificate/hashmldsa65-root"],
        producer,
      );
    }
  });

  await it("the four classical-only rules report only the control, on both producers", async () => {
    const ruleOf = await loadRulesFor();
    for (const [producer, components] of [
      ["the Node reader", nodeComponents()],
      ["the trustinspector report", pluginComponents(statefulReport())],
    ]) {
      const bom = {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        serialNumber: "urn:uuid:cbom-stateful-fixtures",
        components,
      };
      // CBC-007 is the guard for the plugin naming: a bare dotted OID as
      // the signature algorithm means the producer could not name the
      // scheme, which the 4.4.0 plugin did on sixteen certificates. The
      // SM2 and SM3-with-RSA roots are classical authorities, so the
      // classical-only rules report them beside the control.
      for (const ruleId of [
        "CBC-005",
        "CBC-006",
        "CBC-007",
        "PQC-006",
        "PQC-007",
      ]) {
        const findings = await evaluateRule(ruleOf(ruleId), bom);
        const expected = {
          "CBC-005": ["ecdsa-p384-root", "sm2-root", "sm3rsa-root"],
          "CBC-006": ["ecdsa-p384-mldsa65-leaf"],
          "CBC-007": [],
          "PQC-006": ["ecdsa-p384-root", "sm2-root", "sm3rsa-root"],
          "PQC-007": ["ecdsa-p384-mldsa65-leaf", "sm2-leaf"],
        }[ruleId];
        const reported = findings
          .map((finding) => {
            const fixtureName = expected.find((n) =>
              finding.location?.bomRef?.startsWith(`crypto/certificate/${n}@`),
            );
            assert.ok(
              fixtureName,
              `${ruleId} on ${producer} reported ${finding.location?.bomRef} outside the expected fixtures`,
            );
            return fixtureName;
          })
          .sort();
        assert.deepEqual(
          reported,
          [...expected].sort(),
          `${ruleId} targets on ${producer}`,
        );
      }
    }
  });
});

await describe("cbom-pqc rules over protocols and either key reference form", async () => {
  const protocol = (type, properties) => ({
    "bom-ref": `crypto/protocol/${type}`,
    type: "cryptographic-asset",
    name: type,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type },
    },
    properties: properties.map(([name, value]) => ({ name, value })),
  });
  const run = async (components, ruleId, policy = "nist-ir-8547") =>
    (await runCategory(makeBom(components), ["cbom-pqc"], policy)).filter(
      (finding) => finding.ruleId === ruleId,
    );

  await it("PQC-001 takes a DTLS or QUIC endpoint as it takes TLS", async () => {
    const x25519 = algorithm("x25519", [
      ["cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"],
    ]);
    for (const type of ["tls", "dtls", "quic"]) {
      const findings = await run([x25519, protocol(type, [])], "PQC-001");
      assert.strictEqual(findings.length, 1, type);
    }
    assert.strictEqual(
      (await run([x25519, protocol("ssh", [])], "PQC-001")).length,
      0,
    );
  });

  await it("reads crypto components nested in others, once each", async () => {
    const x25519 = algorithm("x25519", [
      ["cdx:crypto:pqc:class", "quantum-vulnerable-key-establishment"],
    ]);
    const holder = {
      type: "library",
      name: "holder",
      "bom-ref": "pkg:generic/holder@1",
      components: [
        { type: "library", name: "inner", components: [x25519] },
        protocol("tls", []),
      ],
    };
    for (const components of [
      [holder],
      [holder, structuredClone(x25519)],
      [holder, { ...structuredClone(holder), "bom-ref": "other" }],
    ]) {
      const before = structuredClone(components);
      const findings = await run(components, "PQC-001");
      assert.deepStrictEqual(
        findings.map((finding) => finding.location.bomRef),
        [x25519["bom-ref"]],
      );
      assert.deepStrictEqual(components, before);
    }
  });

  await it("PQC-004 and PQC-005 read the stated groups", async () => {
    const stated = (groups, unassessed) =>
      protocol("tls", [
        ["cdx:crypto:tls:statedGroups", groups],
        ["cdx:crypto:tls:statedHybridPq", "true"],
        ...(unassessed
          ? [["cdx:crypto:tls:unassessedGroups", unassessed]]
          : []),
      ]);
    const mixed = await run(
      [stated("X25519MLKEM768,x25519")],
      "PQC-004",
      "cnsa-2.0",
    );
    assert.strictEqual(mixed.length, 1);
    assert.ok(mixed[0].message.includes("X25519MLKEM768,x25519"));
    for (const component of [
      stated("X25519MLKEM768"),
      stated("X25519MLKEM768,DEFAULT", "DEFAULT"),
    ]) {
      assert.strictEqual(
        (await run([component], "PQC-004", "cnsa-2.0")).length,
        0,
      );
    }
    assert.strictEqual(
      (await run([stated("X25519Kyber768Draft00")], "PQC-005")).length,
      1,
    );
  });

  await it("PQC-007 and PQC-008 read relatedCryptographicAssets", async () => {
    const rsa = algorithm(
      "RSA-3072",
      [["cdx:crypto:pqc:class", "quantum-vulnerable-public-key"]],
      "1.2.840.113549.1.1.1",
    );
    const key = {
      "bom-ref": "crypto/public-key/signing@spki",
      type: "cryptographic-asset",
      name: "signing-key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "public-key",
          expirationDate: "2034-01-01T00:00:00Z",
          relatedCryptographicAssets: [
            { type: "algorithm", ref: rsa["bom-ref"] },
          ],
        },
      },
    };
    assert.strictEqual((await run([rsa, key], "PQC-007")).length, 1);
    const repository = {
      "bom-ref": "apt-repo",
      type: "data",
      name: "apt-repo",
      properties: [{ name: "cdx:os:repo:url", value: "https://example.test" }],
    };
    const findings = (
      await runCategory(
        makeBom([rsa, key, repository], {
          dependencies: [{ ref: "apt-repo", dependsOn: [key["bom-ref"]] }],
        }),
        ["cbom-pqc"],
        "nist-ir-8547",
      )
    ).filter((finding) => finding.ruleId === "PQC-008");
    assert.strictEqual(findings.length, 1);
  });

  await it("PQC-010 reports the groups outside the CNSA suites", async () => {
    const findings = await run(
      [protocol("tls", [["cdx:crypto:cnsa:groupsOutside", "x25519"]])],
      "PQC-010",
      "cnsa-2.0",
    );
    assert.strictEqual(findings.length, 1);
    assert.ok(findings[0].message.includes("x25519"), findings[0].message);
  });
});

// The rules read the classification cdxgen computes, so these BOMs go through
// it: an OID, a curve and a name are given, and no date or status.
await describe("cbom-pqc rules on the dates of the NIST transitions page", async () => {
  const EC = "1.2.840.10045.2.1";
  const RSA = "1.2.840.113549.1.1.1";
  const KEYS = {
    "P-256": algorithm("EC-P256", [], EC),
    Ed25519: algorithm("Ed25519", [], "1.3.101.112"),
    "P-384": algorithm("EC-P384", [], EC),
    "K-409": algorithm("EC-K409", [], EC),
    "RSA-3072": algorithm("RSA-3072", [], RSA),
  };
  KEYS["P-256"].cryptoProperties.algorithmProperties = {
    ellipticCurve: "nist/P-256",
  };
  KEYS["P-384"].cryptoProperties.algorithmProperties = {
    ellipticCurve: "nist/P-384",
  };
  KEYS["K-409"].cryptoProperties.algorithmProperties = {
    ellipticCurve: "nist/K-409",
  };
  const LAST_SECOND_2027 = "2027-12-31T23:59:59Z";
  const FIRST_SECOND_2028 = "2028-01-01T00:00:00Z";
  const LAST_SECOND_2028 = "2028-12-31T23:59:59Z";
  const FIRST_SECOND_2029 = "2029-01-01T00:00:00Z";
  // The first end of validity that is reported, and the last that is not.
  const BOUNDARIES = {
    "P-256": [FIRST_SECOND_2028, LAST_SECOND_2027, "2027"],
    Ed25519: [FIRST_SECOND_2028, LAST_SECOND_2027, "2027"],
    "P-384": [FIRST_SECOND_2029, LAST_SECOND_2028, "2028"],
    "K-409": [FIRST_SECOND_2029, LAST_SECOND_2028, "2028"],
    "RSA-3072": [FIRST_SECOND_2029, LAST_SECOND_2028, "2028"],
  };
  const classified = (components, extra) =>
    applyPqcReplacementProperties(
      applyPqcComponentProperties(
        makeBom(structuredClone(components), structuredClone(extra ?? {})),
      ),
    );
  const audit = async (bom, policy = "nist-ir-8547") =>
    await runCategory(bom, "cbom-pqc", policy);
  const only = (findings, ruleId) =>
    findings.filter((finding) => finding.ruleId === ruleId);
  const publicKey = (name) => ({
    "bom-ref": `crypto/public-key/${name}@spki-sha256:${name}`,
    type: "cryptographic-asset",
    name: `${name} key`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        algorithmRef: KEYS[name]["bom-ref"],
      },
    },
  });
  // ecdsa-with-SHA384 as the signature, which states no curve.
  const certified = (name, role, notValidAfter, extra = []) => {
    const cert = certificate(
      `${name}-${role}`,
      [
        ["cdx:crypto:certRole", role],
        ["cdx:crypto:publicKeyAlgorithmOid", KEYS[name].cryptoProperties.oid],
        ["cdx:crypto:signatureAlgorithmOid", "1.2.840.10045.4.3.3"],
        ...extra,
      ],
      notValidAfter,
    );
    cert.cryptoProperties.certificateProperties.relatedCryptographicAssets = [
      { type: "publicKey", ref: publicKey(name)["bom-ref"] },
    ];
    return cert;
  };

  for (const [name, [reported, quiet, year]] of Object.entries(BOUNDARIES)) {
    await it(`PQC-006 and PQC-007 date a certificate by its ${name} key`, async () => {
      for (const [role, ruleId] of [
        ["root", "PQC-006"],
        ["intermediate", "PQC-006"],
        ["leaf", "PQC-007"],
      ]) {
        const bomUntil = (end) =>
          classified([KEYS[name], publicKey(name), certified(name, role, end)]);
        const [finding, ...rest] = only(
          await audit(bomUntil(reported)),
          ruleId,
        );
        assert.ok(finding, `${ruleId} on ${role} until ${reported}`);
        assert.strictEqual(rest.length, 0);
        assert.match(finding.message, new RegExp(`valid past ${year}\\b`));
        assert.ok(
          finding.mitigation.includes(`before the end of ${year}.`),
          finding.mitigation,
        );
        assert.ok(!/\{\{/.test(finding.message + finding.mitigation));
        assert.deepStrictEqual(
          only(await audit(bomUntil(quiet)), ruleId),
          [],
          `${ruleId} on ${role} until ${quiet}`,
        );
        assert.deepStrictEqual(
          only(await audit(bomUntil(reported), "cnsa-2.0"), ruleId),
          [],
          `${ruleId} under cnsa-2.0`,
        );
      }
    });

    await it(`PQC-007 dates a stored ${name} key by its algorithm`, async () => {
      const bomUntil = (expirationDate) => {
        const key = publicKey(name);
        key.cryptoProperties.relatedCryptoMaterialProperties.expirationDate =
          expirationDate;
        return classified([KEYS[name], key]);
      };
      const findings = only(await audit(bomUntil(reported)), "PQC-007");
      assert.strictEqual(findings.length, 1);
      assert.match(findings[0].message, new RegExp(`valid past ${year}\\b`));
      assert.deepStrictEqual(only(await audit(bomUntil(quiet)), "PQC-007"), []);
    });
  }

  await it("PQC-007 dates a P-384 leaf by the P-256 key that issued it", async () => {
    const issued = (issuer) =>
      classified([
        KEYS["P-384"],
        KEYS[issuer],
        publicKey("P-384"),
        ...(issuer === "P-384" ? [] : [publicKey(issuer)]),
        certified("P-384", "leaf", FIRST_SECOND_2028, [
          ["cdx:crypto:issuerSpkiSha256", issuer],
        ]),
      ]);
    assert.strictEqual(only(await audit(issued("P-256")), "PQC-007").length, 1);
    assert.deepStrictEqual(
      only(await audit(issued("RSA-3072")), "PQC-007"),
      [],
    );
  });

  await it("PQC-007 reports an SSH certificate that never expires, whatever its key", async () => {
    for (const [name, [, , year]] of Object.entries(BOUNDARIES)) {
      const findings = only(
        await audit(
          classified([
            KEYS[name],
            publicKey(name),
            certified(name, "leaf", undefined, [
              ["cdx:crypto:ssh:certificateNeverExpires", "true"],
            ]),
          ]),
        ),
        "PQC-007",
      );
      assert.strictEqual(findings.length, 1, name);
      assert.match(findings[0].message, new RegExp(`valid past ${year}\\b`));
    }
  });

  const tls = {
    "bom-ref": "crypto/protocol/tls@1.3",
    type: "cryptographic-asset",
    name: "tls",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", version: "1.3" },
    },
  };
  const x25519 = algorithm("x25519", [], "1.3.101.110");
  const rsaKeyTransport = (padding) => {
    const rsa = algorithm("RSA", [["cdx:crypto:padding", padding]], RSA);
    rsa.cryptoProperties.algorithmProperties = {
      primitive: "pke",
      cryptoFunctions: ["encrypt"],
    };
    return rsa;
  };

  await it("PQC-013 reports the curves under 384 bits and no other key", async () => {
    const k283 = algorithm("ECDSA-K-283", [], "1.2.840.10045.4.3.2");
    const unknownCurve = algorithm("ECDSA", [], "1.2.840.10045.4.3.2");
    const bom = classified([
      ...Object.values(KEYS),
      x25519,
      k283,
      unknownCurve,
      algorithm("Ed448", [], "1.3.101.113"),
      algorithm("ML-DSA-65", [], "2.16.840.1.101.3.4.3.18"),
    ]);
    // The P-256, P-384 and K-409 key algorithms share an OID and differ in
    // their names, so every finding is told apart by its bom-ref.
    assert.deepStrictEqual(
      only(await audit(bom), "PQC-013")
        .map((finding) => finding.location.bomRef)
        .sort(),
      [KEYS["P-256"], KEYS.Ed25519, k283]
        .map((component) => component["bom-ref"])
        .sort(),
    );
    assert.deepStrictEqual(only(await audit(bom, "cnsa-2.0"), "PQC-013"), []);
  });

  await it("reports key establishment by PQC-001 beside TLS and by PQC-015 otherwise", async () => {
    const reportedBy = async (components) =>
      (await audit(classified(components)))
        .filter((finding) =>
          ["PQC-001", "PQC-013", "PQC-015"].includes(finding.ruleId),
        )
        .map((finding) => [finding.ruleId, finding.location.bomRef])
        .sort();
    const ssh = structuredClone(tls);
    ssh["bom-ref"] = "crypto/protocol/ssh";
    ssh.cryptoProperties.protocolProperties = { type: "ssh" };
    for (const others of [[], [ssh]]) {
      assert.deepStrictEqual(await reportedBy([x25519, ...others]), [
        ["PQC-015", x25519["bom-ref"]],
      ]);
    }
    // A signature key is not key establishment, so PQC-013 keeps it.
    assert.deepStrictEqual(await reportedBy([x25519, KEYS.Ed25519, tls]), [
      ["PQC-001", x25519["bom-ref"]],
      ["PQC-013", KEYS.Ed25519["bom-ref"]],
    ]);
  });

  await it("leaves the classical half of a hybrid out of PQC-001, PQC-013 and PQC-015", async () => {
    const combiner = algorithm("X25519MLKEM768", []);
    combiner.cryptoProperties.algorithmProperties = { primitive: "combiner" };
    const mlKem = algorithm("ML-KEM-768", [], "2.16.840.1.101.3.4.4.2");
    const dependencies = [
      {
        ref: combiner["bom-ref"],
        dependsOn: [x25519["bom-ref"], mlKem["bom-ref"]],
      },
      { ref: tls["bom-ref"], dependsOn: [combiner["bom-ref"]] },
    ];
    for (const protocols of [[tls], []]) {
      const findings = await audit(
        classified([x25519, mlKem, combiner, ...protocols], { dependencies }),
      );
      assert.deepStrictEqual(
        findings.filter((finding) =>
          ["PQC-001", "PQC-013", "PQC-015"].includes(finding.ruleId),
        ),
        [],
      );
    }
  });

  await it("PQC-001 reports RSA key transport that NIST does not approve, with its status", async () => {
    for (const padding of ["pkcs1v15", "raw"]) {
      const [finding, ...rest] = only(
        await audit(classified([rsaKeyTransport(padding), tls])),
        "PQC-001",
      );
      assert.ok(finding, padding);
      assert.strictEqual(rest.length, 0);
      assert.ok(
        finding.message.endsWith(": Disallowed for new protection"),
        finding.message,
      );
    }
    const p256 = algorithm("ECDH-P256", [], "1.3.132.1.12");
    const [dated] = only(await audit(classified([p256, tls])), "PQC-001");
    assert.ok(
      dated.message.endsWith(": Deprecated now; disallowed after 2027"),
      dated.message,
    );
    // An RSA key algorithm that states no encryption is not key transport.
    assert.deepStrictEqual(
      only(await audit(classified([KEYS["RSA-3072"], tls])), "PQC-001"),
      [],
    );
    assert.deepStrictEqual(
      only(await audit(classified([rsaKeyTransport("raw")])), "PQC-001"),
      [],
    );
  });

  await it("PQC-007 and PQC-008 count a key of the key transport class", async () => {
    const rsa = rsaKeyTransport("pkcs1v15");
    const key = publicKey("RSA-3072");
    Object.assign(key.cryptoProperties.relatedCryptoMaterialProperties, {
      algorithmRef: rsa["bom-ref"],
      expirationDate: FIRST_SECOND_2029,
    });
    const repository = {
      "bom-ref": "apt-repo",
      type: "data",
      name: "apt-repo",
      properties: [{ name: "cdx:os:repo:url", value: "https://example.test" }],
    };
    const findings = await audit(
      classified([rsa, key, repository], {
        dependencies: [{ ref: "apt-repo", dependsOn: [key["bom-ref"]] }],
      }),
    );
    assert.strictEqual(only(findings, "PQC-007").length, 1);
    assert.strictEqual(only(findings, "PQC-008").length, 1);
  });

  await it("PQC-014 reports the constructions and 224-bit hashes, not SHA-1 or their look-alikes", async () => {
    const reported = [
      algorithm("SHA-224", [], "2.16.840.1.101.3.4.2.4"),
      algorithm("SHA-512/224", [], "2.16.840.1.101.3.4.2.5"),
      algorithm("HMAC-SHA-1", [], "1.2.840.113549.2.7"),
      algorithm("PBKDF2WithHmacSHA1"),
      algorithm("HKDF-SHA-224"),
    ];
    const bom = classified([
      ...reported,
      algorithm("SHA-1", [], "1.3.14.3.2.26"),
      algorithm("SHA1-RSA", [], "1.2.840.113549.1.1.5"),
      algorithm("SHA-256", [], "2.16.840.1.101.3.4.2.1"),
      algorithm("HMAC-SHA-512/256", [], "1.2.840.113549.2.13"),
      algorithm("PBKDF2", [], "1.2.840.113549.1.5.12"),
      algorithm("HMAC-MD5", [], "1.3.6.1.5.5.8.1.1"),
    ]);
    const findings = only(await audit(bom), "PQC-014");
    assert.deepStrictEqual(
      findings.map((finding) => finding.location.bomRef).sort(),
      reported.map((component) => component["bom-ref"]).sort(),
    );
    for (const finding of findings) {
      assert.ok(
        finding.message.endsWith(": Deprecated now; disallowed after 2030"),
        finding.message,
      );
    }
    assert.deepStrictEqual(only(await audit(bom, "cnsa-2.0"), "PQC-014"), []);
  });

  await it("PQC-006 and PQC-007 say that a key is disallowed now instead of naming a year", async () => {
    const p192 = algorithm("EC-P192", [], EC);
    p192.cryptoProperties.algorithmProperties = {
      ellipticCurve: "nist/P-192",
    };
    for (const weak of [p192, algorithm("RSA-1024", [], RSA)]) {
      const key = (expirationDate) => ({
        "bom-ref": "crypto/public-key/weak@spki-sha256:weak",
        type: "cryptographic-asset",
        name: "weak key",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "public-key",
            algorithmRef: weak["bom-ref"],
            ...(expirationDate ? { expirationDate } : {}),
          },
        },
      });
      const cert = (role) => (end) => {
        const component = certificate(
          `weak-${role}`,
          [
            ["cdx:crypto:certRole", role],
            ["cdx:crypto:publicKeyAlgorithmOid", weak.cryptoProperties.oid],
            ["cdx:crypto:signatureAlgorithmOid", "1.2.840.10045.4.3.3"],
          ],
          end,
        );
        component.cryptoProperties.certificateProperties.relatedCryptographicAssets =
          [{ type: "publicKey", ref: key()["bom-ref"] }];
        return component;
      };
      for (const [ruleId, components] of [
        ["PQC-006", (end) => [key(), cert("root")(end)]],
        ["PQC-007", (end) => [key(), cert("leaf")(end)]],
        ["PQC-007", (end) => [key(end)]],
      ]) {
        const run = async (end) =>
          only(await audit(classified([weak, ...components(end)])), ruleId);
        const findings = await run("2026-12-30T00:00:00Z");
        assert.strictEqual(findings.length, 1, `${ruleId} on ${weak.name}`);
        const { message, mitigation } = findings[0];
        assert.match(message, /still valid.* is disallowed now by NIST$/);
        assert.doesNotMatch(message, /20\d\d/);
        assert.match(mitigation, / now\. /);
        assert.deepStrictEqual(await run("2026-12-29T23:59:59Z"), []);
      }
    }
  });

  await it("PQC-015 reports what NIST disallows when cbom-security is not run", async () => {
    // The names of a BOM from another producer, without an OID.
    const foreign = [
      ["RSAES-PKCS1-v1_5", "pke"],
      ["FFDH-modp24", "key-agree"],
      ["RSA-X931", "signature"],
      ["ECDSA-P192", "signature"],
      ["SHA1withECDSA", "signature"],
    ].map(([name, primitive]) => {
      const component = algorithm(name);
      component.cryptoProperties.algorithmProperties = { primitive };
      return component;
    });
    const accepted = [
      ...Object.values(KEYS),
      algorithm("SHA-1", [], "1.3.14.3.2.26"),
    ];
    const refsOf = async (components, ruleId) =>
      only(await audit(classified(components)), ruleId)
        .map((finding) => finding.location.bomRef)
        .sort();
    const refs = (components) => components.map((c) => c["bom-ref"]).sort();
    assert.deepStrictEqual(
      await refsOf([...foreign, ...accepted], "PQC-015"),
      refs(foreign),
    );
    // Beside TLS the key establishment moves to PQC-001 and nothing is
    // reported by both.
    assert.deepStrictEqual(
      await refsOf([...foreign, tls], "PQC-001"),
      refs(foreign.slice(0, 2)),
    );
    assert.deepStrictEqual(
      await refsOf([...foreign, tls], "PQC-015"),
      refs(foreign.slice(2)),
    );
    // A run of both categories reports the weak digest in each of them.
    const both = await runCategory(
      classified(foreign),
      "cbom-security,cbom-pqc",
    );
    for (const ruleId of ["CBS-001", "PQC-015"]) {
      assert.ok(
        only(both, ruleId).some(
          (finding) => finding.location.bomRef === foreign.at(-1)["bom-ref"],
        ),
        ruleId,
      );
    }
    assert.deepStrictEqual(
      only(await audit(classified(foreign), "cnsa-2.0"), "PQC-015"),
      [],
    );
  });

  await it("PQC-013 leaves out the P-256 key and Ed25519 signature of a hybrid", async () => {
    const withPrimitive = (component, primitive) => {
      component.cryptoProperties.algorithmProperties = { primitive };
      return component;
    };
    const hybrids = [
      [
        withPrimitive(algorithm("SecP256r1MLKEM768"), "combiner"),
        KEYS["P-256"],
        algorithm("ML-KEM-768", [], "2.16.840.1.101.3.4.4.2"),
        tls,
      ],
      [
        withPrimitive(algorithm("id-MLDSA44-Ed25519-SHA512"), "combiner"),
        KEYS.Ed25519,
        algorithm("ML-DSA-44", [], "2.16.840.1.101.3.4.3.17"),
      ],
    ];
    for (const [combiner, classical, postQuantum, protocol] of hybrids) {
      const components = [combiner, classical, postQuantum];
      const dependencies = [
        {
          ref: combiner["bom-ref"],
          dependsOn: [classical["bom-ref"], postQuantum["bom-ref"]],
        },
      ];
      if (protocol) {
        components.push(protocol);
        dependencies.push({
          ref: protocol["bom-ref"],
          dependsOn: [combiner["bom-ref"]],
        });
      }
      assert.deepStrictEqual(
        only(await audit(classified(components, { dependencies })), "PQC-013"),
        [],
        combiner.name,
      );
      // Used by something else as well, the classical half is reported.
      const direct = {
        ...structuredClone(tls),
        "bom-ref": "crypto/protocol/direct",
      };
      direct.cryptoProperties.protocolProperties.type = "ssh";
      dependencies.push({
        ref: direct["bom-ref"],
        dependsOn: [classical["bom-ref"]],
      });
      assert.strictEqual(
        only(
          await audit(classified([...components, direct], { dependencies })),
          "PQC-013",
        ).length,
        1,
        `${combiner.name} beside a direct use`,
      );
    }
  });

  await it("PQC-009 accepts sntrup761 and says that NIST has not approved it", async () => {
    const sshd = (kex) =>
      makeBom([
        algorithm("sshd_config", [["cdx:crypto:ssh:kexAlgorithms", kex]]),
      ]);
    assert.deepStrictEqual(
      only(
        await audit(sshd("sntrup761x25519-sha512,curve25519-sha256")),
        "PQC-009",
      ),
      [],
    );
    const [finding] = only(await audit(sshd("curve25519-sha256")), "PQC-009");
    assert.ok(
      finding.mitigation.includes("NIST has approved neither of its halves"),
      finding.mitigation,
    );
  });

  await it("the rules of the nist-ir-8547 policy cite the transitions page for their dates", async () => {
    const rules = await loadRules(RULES_DIR);
    for (const rule of rules.filter(
      ({ policy, standards }) => policy === "nist-ir-8547" && standards,
    )) {
      for (const entry of rule.standards["nist-ir-8547"]) {
        assert.ok(
          entry.startsWith("NIST Cryptographic Algorithm Transitions: ") ||
            // The page does not cover hybrid schemes.
            (rule.id === "PQC-005" &&
              entry.startsWith("NIST IR 8547, Section 3.2.1")),
          `${rule.id}: ${entry}`,
        );
      }
    }
  });
});

// Scans of small files, so that the conditions are tested on the names and
// property values the readers write.
await describe("CBS-005, CBS-006, CBS-011 and CBS-012 on scanned files", async () => {
  const RULES = ["CBS-005", "CBS-006", "CBS-011", "CBS-012"];
  const scan = async (files, category = "cbom-security", ids = RULES) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-nist-rules-"));
    try {
      for (const [name, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), text);
      }
      const { bomJson, dependencies } = await createCryptoCertsBom(dir, {
        specVersion: 1.7,
        projectType: ["js"],
        multiProject: true,
      });
      const bom = applyPqcComponentProperties(
        makeBom(bomJson.components, { dependencies }),
      );
      return (await runCategory(bom, category))
        .map((finding) => finding.ruleId)
        .filter((ruleId) => ids.includes(ruleId));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const encryption = (padding) =>
    `const { constants, publicEncrypt } = require("node:crypto");
exports.wrap = (key, data) =>
  publicEncrypt({ key, padding: constants.${padding} }, data);
`;

  for (const [title, code, expected] of [
    ["unpadded encryption", encryption("RSA_NO_PADDING"), ["CBS-005"]],
    ["PKCS #1 v1.5 encryption", encryption("RSA_PKCS1_PADDING"), ["CBS-006"]],
    ["OAEP encryption", encryption("RSA_PKCS1_OAEP_PADDING"), []],
    [
      "a PKCS #1 v1.5 signature",
      `const { constants, privateEncrypt, sign } = require("node:crypto");
exports.raw = (key, data) =>
  privateEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, data);
exports.sign = (key, data) =>
  sign("sha256", data, { key, padding: constants.RSA_PKCS1_PADDING });
`,
      [],
    ],
  ]) {
    await it(`JavaScript with ${title}`, async () => {
      assert.deepStrictEqual(await scan({ "rsa.js": code }), expected);
    });
  }

  for (const [kex, expected] of [
    ["curve25519-sha256,diffie-hellman-group-exchange-sha1", ["CBS-011"]],
    ["diffie-hellman-group-exchange-sha1", ["CBS-011"]],
    ["curve25519-sha256,diffie-hellman-group-exchange-sha256", []],
    // A removed name is not offered.
    ["-diffie-hellman-group-exchange-sha1", []],
  ]) {
    await it(`sshd_config with KexAlgorithms ${kex}`, async () => {
      assert.deepStrictEqual(
        await scan({ "etc/ssh/sshd_config": `KexAlgorithms ${kex}\n` }),
        expected,
      );
    });
  }

  for (const [proposal, weak] of [
    ["aes256-sha256-modp768", true],
    ["aes256-sha256-modp1024!", true],
    ["aes256-sha256-modp1536", true],
    ["aes256-sha256-modp1024s160", true],
    ["aes256-sha256-modp2048s224", true],
    ["aes256-sha256-modp2048s256", true],
    ["aes256-sha256-ecp384-ke1_modp1536", true],
    ["aes256-sha256-modp2048,aes256-sha256-modp1536", true],
    ["aes256-sha2;dh5", true],
    ["aes256-sha2;dh22", true],
    ["aes256-sha2;dh23", true],
    ["aes256-sha2;dh24", true],
    ["aes_gcm256-sha2+sha2_512-dh14+dh24", true],
    ['"aes256-sha2;MODP1536"', true],
    ["aes256-sha256-modp2048", false],
    ["aes256-sha256-modp3072", false],
    ["aes256-sha2;dh14", false],
    ["aes256-sha2;dh19", false],
    ["aes256-sha2;dh20", false],
    ["aes256-sha256-ecp384-ke1_mlkem768", false],
  ]) {
    await it(`ipsec.conf with the IKE and ESP proposal ${proposal}`, async () => {
      for (const key of ["ike", "esp"]) {
        assert.deepStrictEqual(
          await scan({
            "etc/ipsec.conf": `conn site\n  ${key}=${proposal}\n`,
          }),
          weak ? ["CBS-012"] : [],
          key,
        );
      }
    });
  }

  for (const [proposal, expected] of [
    ["aes256gcm16-prfsha384-ecp256-ke1_mlkem768!", []],
    ["aes256gcm16-prfsha384-ecp256!", ["PQC-013"]],
    // The second proposal can be negotiated without ML-KEM.
    [
      "aes256gcm16-prfsha384-ecp256-ke1_mlkem768,aes256gcm16-prfsha384-ecp256",
      ["PQC-013"],
    ],
  ]) {
    await it(`PQC-013 on the IKE proposal ${proposal}`, async () => {
      assert.deepStrictEqual(
        await scan(
          { "etc/ipsec.conf": `conn site\n  ike=${proposal}\n` },
          "cbom-pqc",
          ["PQC-013"],
        ),
        expected,
      );
    });
  }
});
