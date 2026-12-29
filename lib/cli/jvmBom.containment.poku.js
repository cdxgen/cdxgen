import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

function withRoot(body) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-jvm-inside-")));
  const repo = join(root, "repo");
  mkdirSync(repo);
  return Promise.resolve(body(repo)).finally(() =>
    rmSync(root, { recursive: true, force: true }),
  );
}

if (process.platform !== "win32") {
  await describe("createJavaBom() and files it opens by name", async () => {
    await it("does not wait for a FIFO in a Mill daemon directory", async () => {
      await withRoot((repo) => {
        const daemon = join(repo, "out", "mill-daemon");
        mkdirSync(daemon, { recursive: true });
        spawnSync("mkfifo", [join(daemon, "processId")]);
        const script = `const { createJavaBom } = await import(${JSON.stringify(new URL("./jvmBom.js", import.meta.url).href)});
await createJavaBom(${JSON.stringify(repo)}, { projectType: ["java"], installDeps: false, multiProject: true, specVersion: 1.6 });
process.exit(0);`;
        // Under Deno, process.execPath is the deno binary, which evaluates a
        // module with `deno eval`.
        const evalArgs = globalThis.Deno
          ? ["eval", script]
          : ["--input-type=module", "-e", script];
        const result = spawnSync(process.execPath, evalArgs, {
          timeout: 30000,
          killSignal: "SIGKILL",
          encoding: "utf-8",
        });
        assert.strictEqual(result.status, 0, result.stderr);
      });
    });
  });
}
