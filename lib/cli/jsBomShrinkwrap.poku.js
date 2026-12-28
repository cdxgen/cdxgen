import { cpSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createBom } from "./index.js";

const FIXTURES = "test/fixtures/bundler/issue-5239/source";

await describe("npm-shrinkwrap.json", async () => {
  const scan = async (prepare) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-shrinkwrap-"));
    try {
      cpSync(FIXTURES, dir, { recursive: true });
      prepare?.(dir);
      const { bomJson } = await createBom(dir, {
        projectType: ["js"],
        multiProject: true,
        installDeps: false,
        specVersion: 1.7,
      });
      return bomJson.components.map((component) => [
        component["bom-ref"],
        component.evidence.identity[0]?.methods?.[0]?.value ??
          component.evidence.identity.methods[0].value,
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  await it("is read like package-lock.json, which wins when both exist", async () => {
    const expected = await scan();
    assert.ok(expected.length > 1);
    assert.ok(expected[0][1].endsWith("package-lock.json"));
    const both = await scan((dir) =>
      cpSync(join(dir, "package-lock.json"), join(dir, "npm-shrinkwrap.json")),
    );
    assert.deepStrictEqual(
      both.map(([ref]) => ref),
      expected.map(([ref]) => ref),
    );
    assert.ok(both.every(([, file]) => file.endsWith("package-lock.json")));
    const only = await scan((dir) =>
      renameSync(
        join(dir, "package-lock.json"),
        join(dir, "npm-shrinkwrap.json"),
      ),
    );
    assert.deepStrictEqual(
      only.map(([ref]) => ref),
      expected.map(([ref]) => ref),
    );
    assert.ok(only.every(([, file]) => file.endsWith("npm-shrinkwrap.json")));
  });
});
