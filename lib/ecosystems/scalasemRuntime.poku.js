// A standalone executable must not run scalasem with itself, which would start
// cdxgen again.

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { getNotes } from "../core/notes.js";

const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-scalasem-runtime-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));
writeFileSync(path.join(workDir, "build.sbt"), "");

await describe("scalasem without a runtime", async () => {
  await it("says why there is no evidence, and starts nothing", async () => {
    const spawned = [];
    const { analyzeScalaProject } = await esmock("./scalasem.js", {
      "../core/invocation.js": { scriptRuntime: () => undefined },
      "../core/fs.js": {
        safeSpawnSync: (...args) => {
          spawned.push(args);
          return { status: 0 };
        },
      },
    });
    const originalWarn = console.warn;
    const warnings = [];
    console.warn = (message) => warnings.push(String(message));
    let result;
    try {
      result = analyzeScalaProject(workDir, {
        scalasemCommand: path.join(workDir, "scalasem.js"),
        output: path.join(workDir, "bom.json"),
      });
    } finally {
      console.warn = originalWarn;
    }
    assert.deepStrictEqual(spawned, []);
    assert.strictEqual(result.report, undefined);
    assert.ok(
      result.metadataProperties.some(
        (property) =>
          property.name === "cdx:scalasem:diagnostic:scalasem-runtime-missing",
      ),
    );
    assert.ok(
      getNotes().some((note) =>
        `${note.message} ${note.action}`.includes("NODE_CMD"),
      ),
    );
  });
});
