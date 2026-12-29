import { assert, describe, it } from "poku";

import {
  renderPlainSummary,
  renderRunSummary,
  summaryRecord,
} from "./runSummary.js";
import { stringWidth } from "./text.js";
import { resolveTheme } from "./theme.js";

const plain = resolveTheme({ color: false, unicode: true });
const ascii = resolveTheme({ color: false, unicode: false });
const colour = resolveTheme({ color: true, unicode: true });

const facts = {
  command: "cdxgen",
  outcome: "partial",
  total: 6921,
  ecosystems: 20,
  elapsedMs: 7300,
  figures: [
    ["pypi", 266],
    ["npm", 5116],
    ["gem", 693],
    ["golang", 196],
    ["nuget", 277],
    ["maven", 300],
    ["cargo", 73],
  ].map(([label, value]) => ({ label, value })),
  notes: [
    {
      kind: "go.mod-graph",
      severity: "error",
      ecosystem: "go",
      message: "go mod graph command has failed",
      count: 5,
      subjects: ["/a", "/b"],
    },
    {
      kind: "go.list",
      severity: "warning",
      message: "go list -deps command has failed",
      count: 3,
      subjects: [],
    },
  ],
  outputs: [{ label: "BOM", path: "/tmp/ux/p.json", detail: "CycloneDX 1.7" }],
  next: "cdx-validate -i p.json",
};

const summary = (view, extra = {}) =>
  renderRunSummary({ ...facts, ...extra }, { theme: plain, ...view });

await describe("renderRunSummary()", async () => {
  const tail = [
    "",
    "  BOM   /tmp/ux/p.json  CycloneDX 1.7",
    "  Next  cdx-validate -i p.json",
  ];
  const wideNotes = [
    "",
    "  ✖ go: go mod graph command has failed  ×5",
    "  ! go list -deps command has failed  ×3",
    "    8 notes in all, --verbose shows each",
  ];
  const cases = [
    {
      columns: 40,
      expected: [
        "! Partial result: 6,921 components from",
        "  20 ecosystems in 7.3s",
        "",
        "  ███████████████████████████████▓▓▓▒░▚▞",
        "  █ npm 5,116   ▓ gem 693   ▒ maven 300",
        "  ░ nuget 277   ▚ pypi 266",
        "  ▞ 2 more 269",
        "",
        "  ✖ go: go mod graph command has  ×5",
        "    failed",
        "  ! go list -deps command has failed  ×3",
        "    8 notes in all, --verbose shows each",
        ...tail,
      ],
    },
    {
      columns: 80,
      expected: [
        "! Partial result: 6,921 components from 20 ecosystems in 7.3s",
        "",
        "  ██████████████████████████████████████████████▓▓▓▓▓▒▒░░▚▚▞▞",
        "  █ npm 5,116   ▓ gem 693   ▒ maven 300   ░ nuget 277   ▚ pypi 266",
        "  ▞ 2 more 269",
        ...wideNotes,
        ...tail,
      ],
    },
    {
      columns: 120,
      expected: [
        "! Partial result: 6,921 components from 20 ecosystems in 7.3s",
        "",
        "  ██████████████████████████████████████████████▓▓▓▓▓▒▒░░▚▚▞▞",
        "  █ npm 5,116   ▓ gem 693   ▒ maven 300   ░ nuget 277   ▚ pypi 266   ▞ 2 more 269",
        ...wideNotes,
        ...tail,
      ],
    },
  ];
  for (const { columns, expected } of cases) {
    await it(`draws the summary at ${columns} columns`, () => {
      assert.deepStrictEqual(summary({ columns }), expected);
    });
  }

  await it("keeps rows within the width in every theme", () => {
    for (const theme of [plain, ascii, colour]) {
      for (let columns = 40; columns <= 130; columns += 1) {
        for (const line of summary({ theme, columns })) {
          assert.ok(stringWidth(line) <= columns, `${columns}: ${line}`);
        }
      }
    }
  });

  await it("writes no escape byte without colour or links", () => {
    for (const theme of [plain, ascii]) {
      const text = summary({ theme, columns: 80, features: {} }).join("\n");
      assert.ok(!text.includes("\u001b"));
    }
    const text = summary({ theme: ascii, columns: 80 }).join("\n");
    assert.ok(text.includes("x go: go mod graph command has failed  x5"));
    assert.ok(text.includes("# npm 5,116"));
  });

  await it("lists every group and subject when verbose", () => {
    const lines = summary({ columns: 80, verbose: true });
    assert.ok(lines.includes("      /a"));
    assert.ok(lines.includes("      /b"));
    assert.ok(!lines.join("\n").includes("--verbose"));
  });

  await it("never cuts security notes out", () => {
    const notes = [1, 2, 3, 4, 5].map((n) => ({
      kind: `s${n}`,
      severity: "security",
      message: `Unsafe ${n}`,
      count: 1,
      subjects: [],
    }));
    const text = summary({ columns: 80 }, { notes }).join("\n");
    assert.ok(text.includes("Unsafe 5"));
  });

  const headlines = [
    [{ outcome: "ok" }, "✔ 6,921 components from 20 ecosystems in 7.3s"],
    [
      { outcome: "failed", total: 0, ecosystems: 0 },
      "✖ Scan failed after 7.3s with 0 components",
    ],
    [{ outcome: "empty", total: 0 }, "! No components found in 7.3s"],
    [{ outcome: "ok", total: 0 }, "! No components found in 7.3s"],
    [
      { outcome: "ok", total: 1, unit: "services", ecosystems: 0 },
      "✔ 1 service in 7.3s",
    ],
    [{ outcome: "partial", headline: "Build failed" }, "! Build failed"],
  ];
  for (const [extra, expected] of headlines) {
    await it(`starts with "${expected}"`, () => {
      assert.strictEqual(summary({ columns: 80 }, extra)[0], expected);
    });
  }

  await it("says what was searched when nothing was found", () => {
    const lines = renderRunSummary(
      {
        outcome: "empty",
        total: 0,
        elapsedMs: 400,
        searched: "20 project types under /tmp/empty",
      },
      { theme: plain, columns: 40 },
    );
    assert.deepStrictEqual(lines, [
      "! No components found in 0.4s",
      "  Searched: 20 project types under",
      "  /tmp/empty",
    ]);
  });

  await it("shows standard output, gaps and a long path whole", () => {
    const path = `/very/${"long/".repeat(20)}bom.json`;
    const lines = summary(
      { columns: 40 },
      {
        outputs: [
          { label: "BOM", path: "", detail: "CycloneDX 1.7" },
          { label: "SPDX", path, detail: "SPDX 3.0" },
        ],
        gaps: ["Licences were not looked up; set FETCH_LICENSE=true"],
      },
    );
    assert.ok(lines.includes("  BOM   standard output  CycloneDX 1.7"));
    assert.ok(lines.includes(`  SPDX  ${path}`));
    assert.ok(lines.includes("        SPDX 3.0"));
    assert.ok(lines.includes("  · Licences were not looked up; set"));
  });

  await it("sanitises untrusted text", () => {
    const lines = summary(
      { columns: 80 },
      {
        figures: [{ label: "a\u001b[2J", value: 1 }],
        notes: [
          {
            kind: "k",
            severity: "warning",
            message: "m\r\u001b]0;x\u0007",
            count: 1,
            subjects: ["s\u001b[1A"],
          },
        ],
        next: "n\nrm",
      },
    );
    assert.ok(!/\p{Cc}/u.test(lines.join("")));
  });
});

await describe("figures with a tone", async () => {
  await it("keep their order and take the colour of their role", () => {
    const lines = renderRunSummary(
      {
        outcome: "failed",
        headline: "Failed",
        figures: [
          { label: "high", value: 1, tone: "failure" },
          { label: "medium", value: 9, tone: "warning" },
        ],
      },
      { theme: colour, columns: 80 },
    );
    const legend = lines.at(-1);
    assert.ok(legend.indexOf("high 1") < legend.indexOf("medium 9"));
    assert.ok(legend.includes(colour.failure(colour.barParts[0])));
  });
});

await describe("renderPlainSummary()", async () => {
  await it("gives the same facts as plain lines", () => {
    assert.deepStrictEqual(renderPlainSummary(facts), [
      "Partial result: 6,921 components from 20 ecosystems in 7.3s",
      "Found: npm 5,116, gem 693, maven 300, nuget 277, pypi 266, 2 more 269",
      "Note (error, 5 times): go: go mod graph command has failed",
      "Note (warning, 3 times): go list -deps command has failed",
      "BOM: /tmp/ux/p.json (CycloneDX 1.7)",
      "Next: cdx-validate -i p.json",
    ]);
  });
});

await describe("summaryRecord()", async () => {
  await it("is one JSON object with every figure and subject", () => {
    const record = summaryRecord(facts);
    assert.strictEqual(JSON.parse(JSON.stringify(record)).figures.length, 7);
    assert.deepStrictEqual(record.notes[0].subjects, ["/a", "/b"]);
    assert.strictEqual(record.outcome, "partial");
  });

  await it("redacts credentials", () => {
    const record = summaryRecord({
      ...facts,
      next: "mvn -Dpassword=hunter2 https://u:p@host/x",
    });
    assert.ok(!/hunter2|u:p/u.test(JSON.stringify(record)));
  });
});
