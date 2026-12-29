import { assert, describe, it } from "poku";

import {
  cleanText,
  createBoardModel,
  reduceBoard,
  renderBoard,
} from "./board.js";
import { stringWidth } from "./text.js";
import { resolveTheme } from "./theme.js";

const T0 = Date.parse("2027-01-01T00:00:00.000Z");
const plain = resolveTheme({ color: false, unicode: true });
const ascii = resolveTheme({ color: false, unicode: false });
const colour = resolveTheme({ color: true, unicode: true });

function apply(events, model = createBoardModel()) {
  return events.reduce(
    (current, event) =>
      reduceBoard(current, { ts: new Date(T0).toISOString(), ...event }),
    model,
  );
}

function step(id, components, elapsedMs, outcome = "ok", name = id) {
  return [
    { type: "step.started", id, name },
    { type: "step.finished", id, name, components, elapsedMs, outcome },
  ];
}

const events = [
  { type: "scan.planned", title: "Scanning test/data", total: 20, steps: [] },
  ...step("csharp", 277, 100),
  ...step("js", 5117, 2100),
  ...step("ruby", 699, 200),
  ...step("python", 266, 900),
  ...step("golang", 196, 300),
  ...step("java", 0, 1500, "failed"),
  ...step("dart", 0, 10, "empty"),
  { type: "step.started", id: "cocoa", name: "cocoa" },
  { type: "note", kind: "k", severity: "warning", message: "m" },
];

const model = apply(events);

const screen = (view) =>
  renderBoard(model, { theme: plain, rows: 30, now: T0 + 6000, ...view });

await describe("renderBoard()", async () => {
  const wide = [
    "⠴ Scanning test/data  6.0s",
    "  ✔ js        ████████████████████████    5,117  2.1s",
    "  ✔ ruby      ███▎                          699  0.2s",
    "  ✔ csharp    █▎                            277  0.1s",
    "  ✖ java      failed                          0  1.5s",
    "    and 3 more",
    "  ⠴ cocoa     working for 6.0s",
    "  7 of 20 ecosystems checked · 6,555 components · 1 note",
  ];
  const cases = [
    {
      title: "40 columns",
      view: { columns: 40 },
      expected: [
        "⠴ Scanning test/data  6.0s",
        "  ✔ js        █████████████  5,117  2.1s",
        "  ✔ ruby      █▊               699  0.2s",
        "  ✔ csharp    ▊                277  0.1s",
        "  ✖ java      failed             0  1.5s",
        "    and 3 more",
        "  ⠴ cocoa     working for 6.0s",
        "  7/20 checked · 6,555 components · 1 n…",
      ],
    },
    { title: "80 columns", view: { columns: 80 }, expected: wide },
    { title: "120 columns", view: { columns: 120 }, expected: wide },
    {
      title: "a terminal five rows high",
      view: { columns: 80, rows: 5 },
      expected: [wide[0], wide[4], wide[6], wide[7]],
    },
    {
      title: "a terminal four rows high",
      view: { columns: 80, rows: 4 },
      expected: [wide[0], wide[4], wide[7]],
    },
  ];
  for (const { title, view, expected } of cases) {
    await it(`draws the board for ${title}`, () => {
      assert.deepStrictEqual(screen(view), expected);
    });
  }

  await it("never exceeds the width or eight rows", () => {
    for (const theme of [plain, ascii, colour]) {
      for (let columns = 40; columns <= 130; columns += 1) {
        for (const rows of [2, 3, 4, 6, 9, 50]) {
          const lines = screen({ theme, columns, rows });
          assert.ok(lines.length <= Math.max(1, Math.min(8, rows - 1)));
          for (const line of lines) {
            assert.ok(stringWidth(line) <= columns, `${columns}: ${line}`);
          }
        }
      }
    }
  });

  await it("writes no escape byte without colour and marks failures", () => {
    for (const theme of [plain, ascii]) {
      assert.ok(!screen({ theme, columns: 80 }).join("").includes("\u001b"));
    }
    assert.ok(screen({ theme: ascii, columns: 80 })[4].startsWith("  x java"));
    assert.ok(screen({ theme: colour, columns: 80 })[4].includes("\u001b[31m"));
  });

  await it("counts failures that do not fit", () => {
    const many = apply(
      ["a", "b", "c", "d", "e", "f", "g", "h"].flatMap((id) =>
        step(id, 0, 1, "failed"),
      ),
    );
    const lines = renderBoard(many, {
      theme: plain,
      columns: 60,
      rows: 30,
      now: T0,
    });
    assert.strictEqual(lines.length, 8);
    assert.strictEqual(lines[6], "    and 3 more (3 failed)");
  });

  await it("names the tool and counts paths and progress", () => {
    const busy = apply([
      { type: "step.started", id: "java", name: "Java" },
      { type: "step.updated", id: "java", tool: "gradle dependencies" },
      { type: "step.updated", id: "java", done: 3, total: 10, unit: "modules" },
      { type: "scan.updated", done: 12, total: 300 },
    ]);
    const lines = renderBoard(busy, {
      theme: plain,
      columns: 80,
      rows: 30,
      now: T0 + 4000,
    });
    assert.strictEqual(
      lines[1],
      "  ⠋ Java      gradle dependencies, 3 of 10 modules for 4.0s",
    );
    assert.strictEqual(
      lines[2],
      "  0 of 1 ecosystems checked · 0 components · 12 of 300 paths",
    );
  });

  await it("sanitises names, titles and tool names", () => {
    const hostile = apply([
      { type: "scan.planned", title: "Scanning a\nb\u001b[2J", steps: [] },
      ...step("x", 1, 1, "ok", "ev\ril\u202e"),
      { type: "step.started", id: "y", name: "y" },
      { type: "step.updated", id: "y", tool: "t\u0007\u001b]0;z\u0007" },
    ]);
    const text = renderBoard(hostile, {
      theme: plain,
      columns: 80,
      rows: 30,
      now: T0,
    }).join("");
    assert.ok(!/[\p{Cc}\u202e]/u.test(text));
  });

  await it("draws nothing for an empty model", () => {
    const view = { theme: plain, columns: 80, rows: 30, now: T0 };
    assert.deepStrictEqual(renderBoard(createBoardModel(), view), []);
  });
});

await describe("reduceBoard()", async () => {
  await it("adds up a step repeated across paths and keeps it failed", () => {
    const result = apply([
      ...step("js", 10, 5, "ok"),
      ...step("js", 0, 5, "failed"),
      ...step("js", 7, 5, "ok"),
    ]);
    assert.strictEqual(result.steps.length, 1);
    assert.strictEqual(result.steps[0].components, 17);
    assert.strictEqual(result.steps[0].elapsedMs, 15);
    assert.strictEqual(result.steps[0].outcome, "failed");
  });

  await it("leaves its input unchanged and stays cloneable", () => {
    const before = createBoardModel();
    const after = apply(events, before);
    assert.deepStrictEqual(before, createBoardModel());
    assert.deepStrictEqual(structuredClone(after), after);
  });

  await it("counts planned steps once", () => {
    const planned = {
      type: "scan.planned",
      title: "t",
      steps: [
        { id: "a", name: "a" },
        { id: "b", name: "b" },
      ],
    };
    assert.strictEqual(apply([planned, planned]).total, 2);
  });
});

await describe("cleanText()", async () => {
  await it("removes escapes and control characters", () => {
    assert.strictEqual(cleanText("a\u001b[31mb\u001b[0m\nc\u0000"), "ab c ");
    assert.strictEqual(cleanText(undefined), "");
  });
});
