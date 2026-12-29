import { assert, describe, it } from "poku";

import { reportRun, setupCommandUi } from "./commandUi.js";
import { createUi, restoreConsole } from "./ui.js";

const facts = {
  outcome: "ok",
  total: 3,
  ecosystems: 1,
  elapsedMs: 400,
  outputs: [{ label: "BOM", path: "bom.json", detail: "CycloneDX 1.7" }],
};

function capture(options) {
  const chunks = [];
  const controller = createUi({
    stream: { write: (chunk) => chunks.push(chunk), columns: 80, rows: 24 },
    color: false,
    unicode: true,
    level: 1,
    worker: false,
    ...options,
  });
  return { controller, text: () => chunks.join("") };
}

await describe("reportRun()", async () => {
  await it("prints plain lines without a terminal", () => {
    const { controller, text } = capture({ interactive: false });
    reportRun(facts, controller);
    assert.strictEqual(
      text(),
      "3 components from 1 ecosystem in 0.4s\nBOM: bom.json (CycloneDX 1.7)\n",
    );
  });

  await it("draws the summary on a terminal", () => {
    const { controller, text } = capture({ interactive: true });
    reportRun(facts, controller);
    assert.ok(text().includes("✔ 3 components from 1 ecosystem in 0.4s"));
    assert.ok(text().includes("  BOM   bom.json  CycloneDX 1.7"));
  });

  await it("writes one record in the JSON log", () => {
    const { controller, text } = capture({
      interactive: false,
      format: "json",
    });
    reportRun(facts, controller);
    const record = JSON.parse(text());
    assert.strictEqual(record.event, "run.summary");
    assert.strictEqual(record.total, 3);
    assert.strictEqual(text().trim().split("\n").length, 1);
  });

  await it("prints nothing in quiet mode", () => {
    const { controller, text } = capture({ interactive: false, level: 0 });
    reportRun(facts, controller);
    assert.strictEqual(text(), "");
  });
});

await describe("setupCommandUi()", async () => {
  await it("maps the options to the controller", () => {
    const { controller } = capture({ interactive: false });
    try {
      setupCommandUi(
        { verbose: 1, plain: true, logFormat: "json" },
        controller,
      );
      assert.strictEqual(controller.level, 2);
      assert.strictEqual(controller.plain, true);
      assert.strictEqual(controller.format, "json");
      setupCommandUi({ quiet: true }, controller);
      assert.strictEqual(controller.level, 0);
    } finally {
      restoreConsole();
    }
  });
});
