import { assert, describe, it } from "poku";

import {
  buildBenchmarkReports,
  evaluateAll,
  evaluateRule,
  listBenchmarks,
  resolveBenchmark,
  scoreBenchmark,
} from "./complianceEngine.js";
import { getAllComplianceRules } from "./complianceRules.js";

function richBom() {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
    metadata: {
      timestamp: "2024-02-02T00:00:00Z",
      tools: {
        components: [
          { type: "application", name: "cdxgen", version: "12.0.0" },
        ],
      },
      component: {
        name: "demo",
        version: "1.0.0",
        type: "application",
        "bom-ref": "pkg:generic/demo@1.0.0",
      },
      supplier: {
        name: "Acme",
        contact: [{ email: "psirt@example.com" }],
      },
    },
    components: [
      {
        type: "library",
        name: "lodash",
        version: "4.17.21",
        purl: "pkg:npm/lodash@4.17.21",
        "bom-ref": "pkg:npm/lodash@4.17.21",
        licenses: [{ license: { id: "MIT" } }],
        hashes: [{ alg: "SHA-256", content: "x" }],
        copyright: "© OpenJS",
      },
    ],
    dependencies: [
      { ref: "pkg:generic/demo@1.0.0", dependsOn: ["pkg:npm/lodash@4.17.21"] },
    ],
  };
}

describe("complianceEngine.resolveBenchmark/listBenchmarks", () => {
  it("resolves known aliases case-insensitively", () => {
    for (const alias of [
      "scvs",
      "scvs-l1",
      "SCVS-L2",
      "cra",
      "CISA",
      "CISA-AI",
    ]) {
      const b = resolveBenchmark(alias);
      assert.ok(b, `expected resolution for ${alias}`);
      assert.ok(typeof b.filter === "function");
    }
  });
  it("returns null for unknown aliases", () => {
    assert.strictEqual(resolveBenchmark("ntia"), null);
    assert.strictEqual(resolveBenchmark(null), null);
    assert.strictEqual(resolveBenchmark(42), null);
  });
  it("listBenchmarks exposes all aliases", () => {
    const ids = listBenchmarks().map((b) => b.id);
    assert.ok(ids.includes("scvs"));
    assert.ok(ids.includes("scvs-l1"));
    assert.ok(ids.includes("scvs-l2"));
    assert.ok(ids.includes("scvs-l3"));
    assert.ok(ids.includes("cra"));
    assert.ok(ids.includes("cisa"));
    assert.ok(ids.includes("cisa-ai"));
  });
});

describe("complianceEngine.evaluateRule", () => {
  it("marks non-automatable rules as info severity regardless of status", () => {
    const rule = getAllComplianceRules().find((r) => r.automatable === false);
    const f = evaluateRule(rule, richBom());
    assert.strictEqual(f.severity, "info");
    assert.strictEqual(f.status, "manual");
    assert.strictEqual(f.automatable, false);
  });

  it("converts a throwing rule into a fail finding", () => {
    const broken = {
      id: "TEST-001",
      name: "broken",
      description: "",
      standard: "SCVS",
      standardRefs: ["TEST-001"],
      category: "x",
      severity: "high",
      scvsLevels: [],
      automatable: true,
      evaluate: () => {
        throw new Error("boom");
      },
    };
    const f = evaluateRule(broken, {});
    assert.strictEqual(f.status, "fail");
    assert.match(f.message, /boom/);
  });
});

describe("complianceEngine.evaluateAll", () => {
  it("returns one finding per rule with no filters", () => {
    // richBom has no cryptographic assets, so the CBOM rules stay out.
    const findings = evaluateAll(richBom());
    assert.strictEqual(
      findings.length,
      getAllComplianceRules().filter((r) => r.standard !== "CBOM").length,
    );
    assert.ok(!findings.some((f) => f.ruleId.startsWith("CBOM-")));
  });

  it("runs the CBOM rules on a BOM with cryptographic assets or on request", () => {
    const withCrypto = richBom();
    withCrypto.components.push({
      type: "cryptographic-asset",
      name: "AES-256-GCM",
      "bom-ref": "crypto/algorithm/AES-256-GCM@2.16.840.1.101.3.4.1.46",
      cryptoProperties: { assetType: "algorithm" },
    });
    assert.strictEqual(
      evaluateAll(withCrypto).length,
      getAllComplianceRules().length,
    );
    for (const opts of [
      { benchmarks: ["cbom-completeness"] },
      { categories: ["cbom-completeness"] },
    ]) {
      const findings = evaluateAll(richBom(), opts);
      assert.strictEqual(findings.length, 9, JSON.stringify(opts));
    }
  });

  it("filters by category", () => {
    const cra = evaluateAll(richBom(), { categories: ["compliance-cra"] });
    assert.ok(cra.length > 0);
    for (const f of cra) {
      assert.strictEqual(f.category, "compliance-cra");
    }
  });

  it("filters by benchmark alias", () => {
    const l1 = evaluateAll(richBom(), { benchmarks: ["scvs-l1"] });
    for (const f of l1) {
      assert.ok(f.scvsLevels.includes("L1"));
    }
    assert.ok(l1.length < getAllComplianceRules().length);
  });

  it("the cisa benchmark selects exactly the CISA rule set", () => {
    const cisa = evaluateAll(richBom(), { benchmarks: ["cisa"] });
    const cisaRules = getAllComplianceRules().filter(
      (r) => r.standard === "CISA" && r.category === "compliance-cisa",
    );
    assert.strictEqual(cisa.length, cisaRules.length);
    for (const f of cisa) {
      assert.strictEqual(f.standard, "CISA");
      assert.strictEqual(f.category, "compliance-cisa");
    }
  });

  it("the cisa-ai benchmark selects only the AI element rules", () => {
    const ai = evaluateAll(richBom(), { benchmarks: ["cisa-ai"] });
    const aiRules = getAllComplianceRules().filter(
      (r) => r.category === "compliance-cisa-ai",
    );
    assert.strictEqual(ai.length, aiRules.length);
    for (const f of ai) {
      assert.strictEqual(f.category, "compliance-cisa-ai");
    }
    // The plain cisa benchmark must not pick the AI rules up.
    const plain = evaluateAll(richBom(), { benchmarks: ["cisa"] });
    assert.ok(
      plain.every((f) => f.category !== "compliance-cisa-ai"),
      "cisa and cisa-ai must stay separate scorecards",
    );
  });
});

describe("complianceEngine.scoreBenchmark", () => {
  it("computes per-benchmark pass/fail/manual totals", () => {
    const findings = evaluateAll(richBom());
    const cra = resolveBenchmark("cra");
    const report = scoreBenchmark(cra, findings);
    assert.strictEqual(report.id, "cra");
    assert.strictEqual(
      report.totalControls,
      report.pass + report.fail + report.manual,
    );
    assert.ok(report.scorePct >= 0 && report.scorePct <= 100);
    // On the rich BOM every CRA rule should pass.
    assert.strictEqual(report.fail, 0);
    assert.strictEqual(report.scorePct, 100);
  });

  it("scores the cisa benchmark with one control per rule", () => {
    const findings = evaluateAll(richBom());
    const report = scoreBenchmark(resolveBenchmark("cisa"), findings);
    assert.strictEqual(report.id, "cisa");
    assert.strictEqual(report.standard, "CISA");
    assert.strictEqual(
      report.totalControls,
      report.pass + report.fail + report.manual,
    );
    assert.ok(report.totalControls >= 15);
  });

  it("scores 0% when all automatable rules fail", () => {
    const scvs = resolveBenchmark("scvs-l1");
    const empty = { bomFormat: "CycloneDX", specVersion: "1.6" };
    const findings = evaluateAll(empty);
    const report = scoreBenchmark(scvs, findings);
    assert.ok(report.fail > 0);
    assert.ok(report.scorePct < 100);
  });
});

describe("complianceEngine.buildBenchmarkReports", () => {
  it("returns every benchmark when none requested", () => {
    // No CBOM rule ran on this plain SBOM, so its scorecard is left out
    // rather than printed as nine manual rows.
    const findings = evaluateAll(richBom());
    const reports = buildBenchmarkReports(findings);
    assert.deepStrictEqual(
      reports.map((r) => r.id),
      listBenchmarks()
        .map((b) => b.id)
        .filter((id) => id !== "cbom-completeness"),
    );
    const withCbom = buildBenchmarkReports(
      evaluateAll(richBom(), {
        categories: ["cbom-completeness", "compliance-cra"],
      }),
    );
    assert.strictEqual(withCbom.length, listBenchmarks().length);
  });
  it("returns only requested benchmarks and skips unknown aliases", () => {
    const findings = evaluateAll(richBom());
    const reports = buildBenchmarkReports(findings, ["scvs-l1", "unknown"]);
    assert.strictEqual(reports.length, 1);
    assert.strictEqual(reports[0].id, "scvs-l1");
  });
});

describe("cbom-completeness benchmark (#4970)", () => {
  const completeBom = {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    version: 1,
    metadata: {
      component: {
        type: "application",
        name: "app",
        "bom-ref": "pkg:npm/app@1.0.0",
        properties: [
          { name: "cdx:crypto:coverage:javascript", value: "source" },
        ],
      },
    },
    components: [
      {
        type: "cryptographic-asset",
        name: "RSA-2048",
        "bom-ref": "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: {
            primitive: "pke",
            parameterSetIdentifier: "2048",
            cryptoFunctions: ["encrypt"],
          },
        },
        evidence: { occurrences: [{ location: "src/a.js", line: 3 }] },
        properties: [
          {
            name: "cdx:crypto:pqc:class",
            value: "quantum-vulnerable-public-key",
          },
        ],
      },
      {
        type: "cryptographic-asset",
        name: "TLS 1.2",
        "bom-ref": "crypto/protocol/tls@1.2",
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: { type: "tls", version: "1.2" },
        },
        evidence: { occurrences: [{ location: "src/a.js", line: 9 }] },
        properties: [],
      },
    ],
    dependencies: [
      {
        ref: "pkg:npm/app@1.0.0",
        provides: [
          "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
          "crypto/protocol/tls@1.2",
        ],
      },
    ],
  };

  it("scores a complete CBOM at 100% and resolves by alias", () => {
    const findings = evaluateAll(completeBom, {
      benchmarks: ["cbom-completeness"],
    });
    assert.strictEqual(findings.length, 9);
    const [score] = buildBenchmarkReports(findings, ["cbom-completeness"]);
    assert.strictEqual(score.id, "cbom-completeness");
    assert.strictEqual(
      score.fail,
      0,
      JSON.stringify(score.controls.filter((c) => c.status === "fail")),
    );
    assert.strictEqual(score.scorePct, 100);
  });

  it("fails the bare-asset CBOM on the fields it lacks", () => {
    const bare = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components: [
        {
          type: "cryptographic-asset",
          name: "RSA",
          "bom-ref": "crypto/algorithm/RSA@2.5.8.1.1",
          cryptoProperties: { assetType: "algorithm" },
          properties: [],
        },
      ],
    };
    const findings = evaluateAll(bare, {
      benchmarks: ["cbom-completeness"],
    });
    const failed = findings
      .filter((f) => f.status === "fail")
      .map((f) => f.ruleId)
      .sort();
    assert.deepStrictEqual(failed, [
      "CBOM-1.1",
      "CBOM-1.2",
      "CBOM-1.3",
      "CBOM-1.4",
      "CBOM-1.5",
      "CBOM-1.6",
      "CBOM-1.8",
    ]);
  });

  it("reads the groups a protocol states and every reference form", () => {
    const status = (components, ruleId) =>
      evaluateAll(
        { ...structuredClone(completeBom), components, dependencies: [] },
        { benchmarks: ["cbom-completeness"] },
      ).find((f) => f.ruleId === ruleId).status;
    const protocol = (protocolProperties) => ({
      type: "cryptographic-asset",
      name: "protocol",
      "bom-ref": "crypto/protocol",
      cryptoProperties: { assetType: "protocol", protocolProperties },
    });
    const tls = (suite) => [protocol({ type: "tls", cipherSuites: [suite] })];
    assert.strictEqual(status(tls({ name: "suite" }), "CBOM-1.7"), "fail");
    assert.strictEqual(
      status(tls({ tlsGroups: ["x25519"] }), "CBOM-1.7"),
      "pass",
    );
    // The two assets name each other, the protocol through an IKEv2 transform.
    const key = {
      type: "cryptographic-asset",
      name: "key",
      "bom-ref": "crypto/key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "private-key",
          algorithmRef: "crypto/protocol",
        },
      },
    };
    const ike = (algorithm) =>
      protocol({ type: "ike", ikev2TransformTypes: { ke: [{ algorithm }] } });
    assert.strictEqual(status([ike("crypto/key"), key], "CBOM-1.6"), "pass");
    assert.strictEqual(status([ike("crypto/other"), key], "CBOM-1.6"), "fail");
  });

  it("does not ask fixed-size ciphers or hash-named MACs for a size", () => {
    const algorithm = (name, primitive) => ({
      type: "cryptographic-asset",
      name,
      "bom-ref": `crypto/algorithm/${name}`,
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive },
      },
    });
    const sized = (components) =>
      evaluateAll(
        { ...structuredClone(completeBom), components },
        { benchmarks: ["cbom-completeness"] },
      ).find((f) => f.ruleId === "CBOM-1.3");
    assert.strictEqual(
      sized([
        algorithm("3DES-CBC", "block-cipher"),
        algorithm("des-EDE", "block-cipher"),
        algorithm("ChaCha20-Poly1305", "ae"),
        algorithm("SM4-GCM", "ae"),
        algorithm("HMAC-SHA-256", "mac"),
        algorithm("PBKDF2-SHA-256", "kdf"),
      ]).status,
      "pass",
    );
    const unsized = sized([
      algorithm("AES-GCM", "ae"),
      algorithm("RSA", "pke"),
    ]);
    assert.strictEqual(unsized.status, "fail");
    assert.match(unsized.message, /AES-GCM/);
  });

  it("marks asset rules manual when the BOM has no crypto assets", () => {
    const findings = evaluateAll(
      {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: [],
      },
      { benchmarks: ["cbom-completeness"] },
    );
    assert.ok(
      findings.every((f) => f.status === "manual"),
      "no assets and no coverage statement is 'not assessed', not a pass or fail",
    );
  });
});
