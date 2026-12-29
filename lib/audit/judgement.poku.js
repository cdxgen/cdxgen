import { assert, describe, it } from "poku";

import { judgeAuditReport } from "./judgement.js";

await describe("judgeAuditReport()", async () => {
  await it("names the findings that make a direct audit fail", () => {
    const judged = judgeAuditReport(
      {
        auditMode: "direct",
        summary: { inputBomCount: 1, totalFindings: 2 },
        results: [
          {
            findings: [
              { ruleId: "INT-002", severity: "high", location: { purl: "a" } },
              { ruleId: "INT-001", severity: "low", location: { purl: "b" } },
            ],
          },
        ],
      },
      { exitCode: 3 },
    );
    assert.strictEqual(judged.outcome, "failed");
    assert.strictEqual(
      judged.verdict.reason,
      "1 finding at high or above, first INT-002",
    );
    assert.deepStrictEqual(judged.figures, [
      { label: "high", value: 1, tone: "failure" },
      { label: "low", value: 1, tone: "muted" },
    ]);
  });

  await it("does not pass packages that were not analysed", () => {
    const judged = judgeAuditReport(
      { summary: { totalTargets: 2, erroredTargets: 2 }, results: [] },
      { exitCode: 0 },
    );
    assert.strictEqual(judged.outcome, "partial");
    assert.strictEqual(judged.verdict.text, "Nothing was audited");
    assert.strictEqual(judged.verdict.partial, true);
    assert.strictEqual(
      judged.verdict.reason,
      "2 packages could not be analysed",
    );
  });

  await it("gives prohibited licenses as the reason", () => {
    const judged = judgeAuditReport(
      {
        summary: {},
        results: [],
        licenseViolations: [{ alert: "error", ref: "pkg:npm/a@1" }],
      },
      { exitCode: 3 },
    );
    assert.strictEqual(judged.verdict.reason, "1 prohibited license");
  });
});
