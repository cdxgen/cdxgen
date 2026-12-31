import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, it } from "poku";

const actualDeps = await import("../inventory/deps.js");

const COPIED = "pkg:maven/org.example/copied@1?type=jar";
const LOCAL = "pkg:maven/org.example/local@1?type=jar";
const MODULE = "pkg:maven/org.example/module@1?type=jar";

/** Catalog a project whose Maven run is described by `outcome`. */
async function catalog(outcome) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-evinse-mvn-"));
  const stored = [];
  const reported = [];
  const calls = [];
  const purlsJars = {};
  try {
    const { catalogMavenDeps } = await esmock("./evinser.js", {
      "../inventory/deps.js": {
        ...actualDeps,
        collectMvnDependencies: async (
          _command,
          _basePath,
          cleanup,
          _includeCacheDir,
          callerOutcome,
        ) => {
          calls.push({ cleanup });
          Object.assign(callerOutcome, outcome);
          return {
            [COPIED]: {
              jarFile: join(root, "removed", "copied-1.jar"),
              namespaces: ["org.example.Copied"],
            },
          };
        },
        collectMavenRepositoryJars: async (components, known) => {
          calls.push({ purls: components.map((c) => c.purl), known });
          return {
            [LOCAL]: {
              jarFile: process.execPath,
              namespaces: ["org.example.Local"],
            },
          };
        },
        reportIncompleteMavenCopy: (path, found) =>
          reported.push({ path, found }),
      },
    });
    await catalogMavenDeps(
      root,
      purlsJars,
      { findOrCreate: async ({ where }) => stored.push(where.purl) },
      { installDeps: true },
      [COPIED, LOCAL, MODULE].map((purl) => ({ purl })),
    );
    return { calls, purlsJars, reported, root, stored };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

await it("the jars Maven could not copy are stored from the local repository", async () => {
  const { calls, purlsJars, reported, root, stored } = await catalog({
    incomplete: true,
  });
  assert.deepStrictEqual(stored.sort(), [COPIED, LOCAL]);
  assert.strictEqual(calls[0].cleanup, true);
  assert.deepStrictEqual(calls[1].purls, [COPIED, LOCAL, MODULE]);
  assert.deepStrictEqual(reported, [{ path: root, found: "2 of 3" }]);
  // The copied jar is gone with the temporary directory.
  assert.deepStrictEqual(Object.keys(purlsJars), [LOCAL]);
  assert.ok(existsSync(purlsJars[LOCAL]));
});

await it("a complete copy leaves the local repository alone", async () => {
  const { calls, reported, stored } = await catalog({});
  assert.deepStrictEqual(stored, [COPIED]);
  assert.strictEqual(calls.length, 1);
  assert.deepStrictEqual(reported, []);
});
