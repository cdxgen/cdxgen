import { assert, describe, it } from "poku";

import { MAX_LISTED_READ_LOSS_CHARS } from "../inventory/cyclonedx20.js";
import { buildAnnotations } from "./reporters/annotations.js";
import { render } from "./reporters/index.js";

function sampleReport() {
  return {
    schemaValid: true,
    deepValid: true,
    signatureVerified: null,
    summary: {
      total: 2,
      pass: 0,
      fail: 1,
      manual: 1,
      errors: 1,
      warnings: 0,
      schemaValid: true,
      deepValid: true,
    },
    benchmarks: [
      {
        id: "scvs-l1",
        name: "OWASP SCVS Level 1",
        standard: "SCVS",
        totalControls: 2,
        pass: 0,
        fail: 1,
        manual: 1,
        automatable: 1,
        scorePct: 0,
        controls: [],
      },
    ],
    findings: [
      {
        engine: "compliance",
        ruleId: "SCVS-2.4",
        name: "SBOM is signed",
        description: "SBOM must be signed.",
        standard: "SCVS",
        standardRefs: ["SCVS-2.4"],
        scvsLevels: ["L2", "L3"],
        category: "compliance-scvs",
        status: "fail",
        severity: "high",
        automatable: true,
        message: "BOM is not signed.",
        mitigation: "Use cdx-sign.",
        locations: [{ file: "bom.json" }],
        evidence: { reason: "no-signature" },
      },
      {
        engine: "compliance",
        ruleId: "SCVS-1.5",
        name: "Manual procurement check",
        description: "Manual.",
        standard: "SCVS",
        standardRefs: ["SCVS-1.5"],
        scvsLevels: ["L2", "L3"],
        category: "compliance-scvs",
        status: "manual",
        severity: "info",
        automatable: false,
        message: "Manual review.",
        locations: [],
        evidence: null,
      },
    ],
  };
}

describe("reporter dispatcher", () => {
  it("throws for unknown reporter", () => {
    assert.throws(() => render("xml", sampleReport()), /Unknown reporter/);
  });

  it("console reporter renders a non-empty string", () => {
    const out = render("console", sampleReport());
    assert.ok(typeof out === "string");
    assert.match(out, /cdx-validate/);
    assert.match(out, /SCVS-2\.4/);
  });

  it("console reporter suggests cdx-audit when manual controls include predictive-audit guidance", () => {
    const report = sampleReport();
    report.findings[1].mitigation =
      "To support manual verification, run `cdx-audit --bom bom.json --scope required` against the same SBOM.";
    const out = render("console", report);
    assert.match(
      out,
      /Tip: some manual SCVS controls can be supported with predictive audit evidence/,
    );
    assert.match(out, /cdx-audit --bom bom\.json --scope required/);
  });

  it("json reporter emits stable schema", () => {
    const out = render("json", sampleReport());
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.schemaValid, true);
    assert.strictEqual(parsed.benchmarks.length, 1);
    assert.strictEqual(parsed.findings.length, 2);
    assert.strictEqual(parsed.findings[0].ruleId, "SCVS-2.4");
    assert.deepStrictEqual(parsed.readLosses, []);
    assert.deepStrictEqual(parsed.deepWarnings, []);
    assert.deepStrictEqual(parsed.duplicateBomRefs, []);
    const duplicateBomRefs = [
      { ref: "a", count: 2, paths: ["components[0]", "components[1]"] },
    ];
    const withDuplicates = JSON.parse(
      render("json", { ...sampleReport(), duplicateBomRefs }),
    );
    assert.deepStrictEqual(withDuplicates.duplicateBomRefs, duplicateBomRefs);
    const deepWarnings = [
      "cryptoProperties.oid is missing for cryptographic-asset of type algorithm alg/x x",
    ];
    const withWarnings = JSON.parse(
      render("json", { ...sampleReport(), deepWarnings }),
    );
    assert.deepStrictEqual(withWarnings.deepWarnings, deepWarnings);
    const withLosses = JSON.parse(
      render("json", {
        ...sampleReport(),
        readLosses: [{ pointer: "/risks/0", reason: "no 1.x field", extra: 1 }],
      }),
    );
    assert.deepStrictEqual(withLosses.readLosses, [
      { pointer: "/risks/0", reason: "no 1.x field" },
    ]);
    assert.strictEqual(withLosses.readLossCount, 1);
  });

  it("json reporter lists the read losses that fit its bound and counts all of them", () => {
    // Pointers as the reader builds them: one long prefix, shared.
    let prefix = "";
    prefix += `/${"x".repeat(50000)}`;
    const readLosses = Array.from({ length: 1500 }, (_, index) => ({
      pointer: `${prefix}/${index}`,
      reason: "not read",
    }));
    readLosses.push({ pointer: "/risks", reason: "no 1.x field" });
    const out = render("json", { ...sampleReport(), readLosses });
    assert.ok(
      out.length < 2 * MAX_LISTED_READ_LOSS_CHARS,
      `${out.length} characters`,
    );
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.readLossCount, 1501);
    // The first 20 long ones fit, whole, and the short one after them.
    assert.deepStrictEqual(parsed.readLosses, [
      ...readLosses.slice(0, 20),
      { pointer: "/risks", reason: "no 1.x field" },
    ]);
    assert.strictEqual(readLosses.length, 1501, "the report keeps every loss");
  });

  it("sarif reporter emits valid 2.1.0 structure", () => {
    const out = render("sarif", sampleReport(), {
      toolName: "cdx-validate",
      toolVersion: "1.2.3",
    });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.version, "2.1.0");
    assert.strictEqual(parsed.runs[0].tool.driver.name, "cdx-validate");
    assert.strictEqual(parsed.runs[0].tool.driver.version, "1.2.3");
    // Manual findings are hidden by default.
    assert.strictEqual(parsed.runs[0].results.length, 1);
    assert.strictEqual(parsed.runs[0].results[0].ruleId, "SCVS-2.4");
    assert.strictEqual(parsed.runs[0].results[0].level, "error");
    // Driver rules must be unique and reference the only remaining finding.
    assert.strictEqual(parsed.runs[0].tool.driver.rules.length, 1);
  });

  it("sarif reporter can include manual findings when requested", () => {
    const out = render("sarif", sampleReport(), { includeManual: true });
    const parsed = JSON.parse(out);
    assert.strictEqual(parsed.runs[0].results.length, 2);
  });

  it("annotations reporter returns the BOM with annotations appended", () => {
    const bomJson = {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
      metadata: {
        tools: {
          components: [
            { type: "application", name: "cdxgen", version: "12.0.0" },
          ],
        },
        component: { name: "demo", "bom-ref": "demo", type: "application" },
      },
      components: [{ name: "demo", "bom-ref": "demo", type: "library" }],
    };
    const out = render("annotations", sampleReport(), { bomJson });
    const parsed = JSON.parse(out);
    assert.ok(Object.keys(parsed?.annotations));
    assert.strictEqual(parsed.annotations.length, 2);
    const first = parsed.annotations[0];
    assert.ok(first.subjects[0].includes(bomJson.serialNumber));
    assert.ok(first.annotator);
    assert.match(first.text, /\| Property \| Value \|/);
  });

  it("annotations reporter skips when spec version is below 1.5", () => {
    const bomJson = {
      bomFormat: "CycloneDX",
      specVersion: "1.4",
      metadata: { component: { name: "old" } },
    };
    const ann = buildAnnotations(sampleReport().findings, bomJson);
    assert.strictEqual(Object.keys(ann).length, 0);
  });
});
