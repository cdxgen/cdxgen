import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";

import esmock from "esmock";
import { assert, it } from "poku";

import * as fsModule from "../core/fs.js";
import * as sbtutils from "../ecosystems/sbtutils.js";

const failed = { status: 1, stdout: "", stderr: "not here" };

/** The directories, below the scanned one, in which a tool was started. */
async function startedIn(directory, files, options) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-build-roots-"));
  try {
    const path = join(root, directory);
    for (const file of files) {
      mkdirSync(dirname(join(path, file)), { recursive: true });
      writeFileSync(join(path, file), "");
    }
    const started = new Set();
    const record = (_command, _args, spawned) => {
      if (spawned?.cwd) {
        started.add(relative(path, spawned.cwd) || ".");
      }
      return failed;
    };
    const { createJavaBom } = await esmock("./jvmBom.js", {
      "../core/fs.js": { ...fsModule, safeSpawnSync: record },
      "../ecosystems/sbtutils.js": { ...sbtutils, sbtSpawnSync: record },
    });
    await createJavaBom(path, {
      installDeps: true,
      multiProject: true,
      specVersion: 1.7,
      ...options,
    });
    return [...started].sort();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const sbt = { projectType: ["sbt"] };

await it("runs sbt for a build in a directory named project", async () => {
  assert.deepStrictEqual(
    await startedIn("project", ["build.sbt", "project/build.properties"], sbt),
    ["."],
  );
});

await it("does not take the project directory of an sbt build for a build", async () => {
  assert.deepStrictEqual(
    await startedIn(
      "app",
      [
        "build.sbt",
        "project/build.properties",
        "project/plugins.sbt",
        "project/project/plugins.sbt",
      ],
      sbt,
    ),
    ["."],
  );
  assert.deepStrictEqual(
    await startedIn("app", ["build.sbt", "project/project/plugins.sbt"], sbt),
    [],
  );
});

for (const file of ["build.mill", "build.sc"]) {
  await it(`runs Mill for a ${file}`, async () => {
    assert.deepStrictEqual(
      await startedIn("app", [file], { projectType: ["mill"] }),
      ["."],
    );
  });
}
