import process from "node:process";

import { assert, describe, it } from "poku";

import { readDataJson } from "../core/dataFiles.js";
import { onProgress } from "../core/progress.js";
import { resetRunState } from "../core/runState.js";
import {
  areaOfCategory,
  osQueryName,
  startOsQueryStep,
  summarizeOsInventory,
} from "./osqueryAreas.js";

await describe("areaOfCategory()", async () => {
  await it("places every category of the packs in an area", () => {
    for (const file of [
      "queries.json",
      "queries-win.json",
      "queries-darwin.json",
    ]) {
      for (const category of Object.keys(readDataJson(file))) {
        assert.notStrictEqual(areaOfCategory(category).id, "other", category);
      }
    }
  });

  await it("keeps look-alike names apart", () => {
    assert.strictEqual(areaOfCategory("system_extensions").id, "drivers");
    assert.strictEqual(areaOfCategory("chrome_extensions").id, "extensions");
    assert.strictEqual(areaOfCategory("etc_services").id, "network");
    assert.strictEqual(areaOfCategory("npm_packages").id, "languages");
    assert.strictEqual(areaOfCategory("deb_packages").id, "packages");
  });
});

await describe("startOsQueryStep()", async () => {
  await it("reports a query of the pack and no other", () => {
    resetRunState();
    const events = [];
    const stop = onProgress((event) => events.push(event));
    assert.strictEqual(startOsQueryStep("SELECT 1 AS probe"), undefined);
    assert.strictEqual(osQueryName("SELECT 1 AS probe"), "custom query");
    const pack = readDataJson(
      process.platform === "win32"
        ? "queries-win.json"
        : process.platform === "darwin"
          ? "queries-darwin.json"
          : "queries.json",
    );
    const [category, entry] = Object.entries(pack)[0];
    startOsQueryStep(entry.query)("ok", 3);
    stop();
    assert.deepStrictEqual(
      events.map((event) => event.type),
      ["scan.planned", "step.started", "step.finished"],
    );
    assert.strictEqual(events[1].tool, category);
    assert.strictEqual(events[2].components, 3);
    resetRunState();
  });
});

await describe("summarizeOsInventory()", async () => {
  await it("counts components by area, largest first", () => {
    const component = (category) => ({
      properties: [{ name: "cdx:osquery:category", value: category }],
    });
    const summary = summarizeOsInventory({
      components: [
        component("chrome_extensions"),
        component("deb_packages"),
        component("rpm_packages"),
      ],
    });
    assert.strictEqual(summary.total, 3);
    assert.deepStrictEqual(
      summary.areas.map((area) => [area.id, area.components]),
      [
        ["packages", 2],
        ["extensions", 1],
      ],
    );
    assert.ok(Array.isArray(summary.gaps));
  });
});
