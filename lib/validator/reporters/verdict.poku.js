import { assert, describe, it } from "poku";

import { resolveTheme } from "../../core/theme.js";
import {
  groupFindings,
  renderJudgement,
  severityFigures,
  verdictLine,
} from "./verdict.js";

const theme = resolveTheme({ color: false, unicode: false });

await describe("groupFindings()", async () => {
  await it("counts components and puts the most severe rule first", () => {
    const groups = groupFindings([
      { rule: "LOW", severity: "low", names: ["a", "b", "c", "d"] },
      { rule: "HIGH", severity: "high", names: ["a"] },
      { rule: "HIGH", severity: "high", names: ["a", "b"] },
      { rule: "STATED", severity: "medium", count: 6000, names: ["a"] },
    ]);
    assert.deepStrictEqual(
      groups.map((group) => [group.rule, group.count]),
      [
        ["HIGH", 2],
        ["STATED", 6000],
        ["LOW", 4],
      ],
    );
    assert.deepStrictEqual(groups[2].names, ["a", "b", "c"]);
  });
});

await describe("severityFigures()", async () => {
  await it("orders the counts by severity", () => {
    assert.deepStrictEqual(
      severityFigures([{ severity: "low" }, { severity: "critical" }, {}]),
      [
        { label: "critical", value: 1, tone: "failure" },
        { label: "low", value: 1, tone: "muted" },
        { label: "info", value: 1, tone: "muted" },
      ],
    );
  });
});

await describe("renderJudgement()", async () => {
  const groups = groupFindings(
    Array.from({ length: 80 }, (_, index) => ({
      rule: `R-${index}`,
      severity: "high",
      message: "message ".repeat(30),
      names: ["evil\u001b[2K\r", "b"],
    })),
  );
  const view = { theme, columns: 100, rows: 30 };

  await it("fits on the screen and escapes names from the BOM", () => {
    const text = renderJudgement(
      { verdict: { ok: false, text: "Failed", reason: "R-0." }, groups },
      view,
    );
    const lines = text.split("\n");
    assert.strictEqual(lines[0], "x Failed: R-0");
    assert.ok(lines.length <= 30, `${lines.length} lines`);
    assert.ok(lines.every((line) => line.length <= 100));
    assert.ok(!text.includes("\u001b"));
    assert.ok(text.includes("evil\\u001b[2K"));
    assert.match(text, /\d+ more rules/);
  });

  await it("shows some groups on a small terminal", () => {
    const text = renderJudgement(
      { verdict: { ok: true, text: "Passed" }, groups },
      { ...view, rows: 5 },
    );
    assert.strictEqual(text.match(/^ {2}high/gm).length, 3);
  });

  await it("states a passing verdict with its symbol", () => {
    assert.strictEqual(
      verdictLine(theme, { ok: true, text: "Passed", reason: "clean" }),
      "+ Passed: clean",
    );
  });
});
