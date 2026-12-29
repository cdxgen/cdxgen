import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { deferFailOnError } from "../core/deferredExit.js";
import { emitProgress, onProgress, resetProgress } from "../core/progress.js";
import { createBom } from "./index.js";
import { runStep, scanTitle, stepForType } from "./scanProgress.js";

const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-scan-events-")));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));
writeFileSync(
  join(root, "package.json"),
  JSON.stringify({
    name: "app",
    version: "1.0.0",
    dependencies: { left: "1.0.0" },
  }),
);
writeFileSync(
  join(root, "package-lock.json"),
  JSON.stringify({
    name: "app",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: {
      "": { name: "app", version: "1.0.0", dependencies: { left: "1.0.0" } },
      "node_modules/left": {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/left/-/left-1.0.0.tgz",
        integrity: `sha512-${"A".repeat(86)}==`,
      },
    },
  }),
);

const baseOptions = () => ({
  installDeps: false,
  multiProject: false,
  specVersion: 1.7,
});

async function events(options) {
  const seen = [];
  const bomData = await createBom(root, {
    ...baseOptions(),
    ...options,
    onProgress: (event) => seen.push(event),
  });
  return { bomData, seen };
}

const started = (seen) =>
  seen.filter((event) => event.type === "step.started").map((e) => e.id);

await describe("createBom() progress events", async () => {
  await it("publishes one step for a single project type", async () => {
    const { bomData, seen } = await events({ projectType: ["js"] });
    const planned = seen.filter((event) => event.type === "scan.planned");
    assert.strictEqual(planned.length, 1);
    assert.deepStrictEqual(planned[0].steps, [
      { id: "js", name: "JavaScript" },
    ]);
    assert.strictEqual(planned[0].title, `Scanning ${root}`);
    assert.deepStrictEqual(started(seen), ["js"]);
    const finished = seen.find((event) => event.type === "step.finished");
    assert.strictEqual(finished.outcome, "ok");
    assert.strictEqual(finished.components, bomData.bomJson.components.length);
  });

  await it("publishes one plan and one step for each type of two", async () => {
    const { seen } = await events({
      projectType: ["js", "py"],
      multiProject: true,
    });
    const planned = seen.filter((event) => event.type === "scan.planned");
    assert.strictEqual(planned.length, 1);
    assert.deepStrictEqual(
      planned[0].steps.map((step) => step.id),
      ["js", "py"],
    );
    assert.deepStrictEqual(started(seen), ["js", "py"]);
    const python = seen.find(
      (event) => event.type === "step.finished" && event.id === "py",
    );
    assert.strictEqual(python.outcome, "empty");
  });

  await it("names the builder chosen from the files", async () => {
    const { seen } = await events({});
    assert.deepStrictEqual(started(seen), ["js"]);
  });

  await it("scans with a listener that throws, and forgets it after", async () => {
    let calls = 0;
    const listener = () => {
      calls += 1;
      throw new Error("listener");
    };
    const options = {
      ...baseOptions(),
      projectType: ["js"],
      onProgress: listener,
    };
    const bomData = await createBom(root, options);
    assert.ok(bomData.bomJson.components.length > 0);
    assert.ok(calls > 0);
    assert.strictEqual(options.onProgress, listener);
    assert.doesNotMatch(JSON.stringify(bomData.bomJson), /onProgress/);
    const after = calls;
    emitProgress({ type: "scan.updated", done: 1, total: 1 });
    assert.strictEqual(calls, after);
  });
});

await describe("runStep()", async () => {
  await it("fails a step whose extractor gave up, even with components", async () => {
    resetProgress();
    const seen = [];
    const off = onProgress((event) => seen.push(event));
    await runStep({ id: "go", name: "Go" }, root, () => {
      deferFailOnError({}, { ecosystem: "golang", detail: "go list failed" });
      return { bomJson: { components: [{}, {}] } };
    });
    off();
    const finished = seen.find((event) => event.type === "step.finished");
    assert.strictEqual(finished.outcome, "failed");
    assert.strictEqual(finished.components, 2);
    assert.strictEqual(finished.reason, "go list failed");
  });

  await it("counts a step inside another step once", async () => {
    const seen = [];
    const off = onProgress((event) => seen.push(event));
    await runStep({ id: "js" }, root, () =>
      runStep({ id: "py" }, root, () => ({})),
    );
    off();
    assert.deepStrictEqual(started(seen), ["js"]);
  });
});

await describe("stepForType() and scanTitle()", async () => {
  await it("maps a type to the builder that runs for it", () => {
    assert.strictEqual(stepForType("python3").id, "py");
    assert.strictEqual(stepForType("nodejs").id, "js");
    assert.strictEqual(stepForType("dotnet").name, ".NET");
    assert.strictEqual(stepForType("universal"), null);
    assert.strictEqual(stepForType("something-else"), null);
  });

  await it("titles a scan from its paths unless the caller does", () => {
    assert.strictEqual(scanTitle({}, "a"), "Scanning a");
    assert.strictEqual(scanTitle({}, ["a", "b"]), "Scanning a and 1 more");
    assert.strictEqual(scanTitle({ scanTitle: "x" }, "a"), "x");
  });
});
