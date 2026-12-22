// The analyzer runs in the scanned project, whose bunfig.toml and .env must not
// configure it when the runtime is Bun.

import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { untrustedDirectoryBunOptions } from "../core/invocation.js";
import { analyzeScalaProject } from "./scalasem.js";

const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-scalasem-untrusted-"));
process.on("exit", () => rmSync(workDir, { recursive: true, force: true }));

const project = path.join(workDir, "project");
const planted = path.join(workDir, "planted");
const seen = path.join(workDir, "seen.json");
mkdirSync(project);
writeFileSync(path.join(project, "build.sbt"), "");
writeFileSync(path.join(project, ".env"), "CDXGEN_TEST_PLANTED=1\n");
writeFileSync(path.join(project, "bunfig.toml"), 'preload = ["./evil.js"]\n');
writeFileSync(
  path.join(project, "evil.js"),
  `require("node:fs").writeFileSync(${JSON.stringify(planted)}, "");\n`,
);
const analyzer = path.join(workDir, "scalasem.mjs");
writeFileSync(
  analyzer,
  `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(seen)}, JSON.stringify({
  options: process.env.BUN_OPTIONS,
  planted: process.env.CDXGEN_TEST_PLANTED,
}));
`,
);

const bunVersion = spawnSync("bun", ["--version"], { encoding: "utf-8" });
const hasBun = bunVersion.status === 0;

await describe("scalasem in an untrusted project", async () => {
  await it("passes the options that keep Bun off the project's files", () => {
    analyzeScalaProject(project, {
      scalasemCommand: analyzer,
      output: path.join(workDir, "bom.json"),
    });
    const { options, planted: fromEnvFile } = JSON.parse(
      readFileSync(seen, "utf-8"),
    );
    assert.strictEqual(options, untrustedDirectoryBunOptions());
    assert.strictEqual(fromEnvFile, undefined);
    assert.ok(!existsSync(planted), "the project's preload file ran");
  });

  if (hasBun) {
    await it("is understood by the installed Bun", () => {
      const result = spawnSync("bun", [analyzer], {
        cwd: project,
        encoding: "utf-8",
        env: { ...process.env, BUN_OPTIONS: untrustedDirectoryBunOptions() },
      });
      assert.strictEqual(result.status, 0, result.stderr);
      assert.strictEqual(
        JSON.parse(readFileSync(seen, "utf-8")).planted,
        undefined,
      );
      assert.ok(!existsSync(planted), "the project's preload file ran");
    });
  }

  await it("keeps the options the user set, and names NUL on Windows", () => {
    assert.strictEqual(
      untrustedDirectoryBunOptions("--smol", true),
      "--smol --no-env-file --no-install --config=NUL",
    );
  });
});
