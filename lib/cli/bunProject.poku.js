import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { createNodejsBom } from "./jsBom.js";

// These tests change PATH and console for the whole process, so they have a
// file, and with it a process, of their own.
await describe("createNodejsBom() with a binary bun.lockb", async () => {
  await it("warns for each bun.lockb that has no bun.lock beside it", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "bun-lockb-"));
    const logStub = sinon.stub(console, "log");
    try {
      for (const name of ["text", "binary"]) {
        mkdirSync(join(tmpDir, name));
        writeFileSync(
          join(tmpDir, name, "package.json"),
          JSON.stringify({ name, version: "1.0.0" }),
        );
        writeFileSync(join(tmpDir, name, "bun.lockb"), "");
      }
      writeFileSync(
        join(tmpDir, "text", "bun.lock"),
        JSON.stringify({ lockfileVersion: 1, workspaces: {}, packages: {} }),
      );
      await createNodejsBom(tmpDir, {
        installDeps: false,
        multiProject: true,
        specVersion: 1.7,
      });
      const notes = getNotes().filter((note) => note.code === "CDX1314");
      assert.strictEqual(notes.length, 1);
      assert.strictEqual(notes[0].severity, "error");
      assert.strictEqual(notes[0].ecosystem, "js");
      assert.ok(notes[0].subject.endsWith(join("binary", "bun.lockb")));
    } finally {
      logStub.restore();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// The stand-ins for bun and npm are shell scripts.
await describe("createNodejsBom() and a project with only bun.lockb", async () => {
  await it("parses what bun converts and never runs npm", async () => {
    if (process.platform === "win32") {
      return;
    }
    const tmpDir = mkdtempSync(join(tmpdir(), "bun-lockb-only-"));
    const projectDir = join(tmpDir, "project");
    const binDir = join(tmpDir, "bin");
    const npmRecord = join(tmpDir, "npm-ran");
    mkdirSync(projectDir);
    mkdirSync(binDir);
    writeFileSync(join(projectDir, "bun.lockb"), "binary");
    writeFileSync(
      join(projectDir, "package.json"),
      JSON.stringify({ name: "app", version: "1.0.0" }),
    );
    writeFileSync(
      join(binDir, "bun"),
      `#!/bin/sh
if [ "$1" = "--version" ]; then echo 1.5.0; exit 0; fi
echo '{"lockfileVersion":1,"workspaces":{"":{"name":"app","dependencies":{"ms":"2.1.3"}}},"packages":{"ms":["ms@2.1.3","",{},"sha512-AAAA"]}}' > bun.lock
`,
      { mode: 0o755 },
    );
    writeFileSync(join(binDir, "npm"), `#!/bin/sh\ntouch '${npmRecord}'\n`, {
      mode: 0o755,
    });
    const originalPath = process.env.PATH;
    process.env.PATH = `${binDir}:${originalPath}`;
    try {
      const { bomJson } = await createNodejsBom(projectDir, {
        installDeps: true,
        specVersion: 1.7,
      });
      const ms = bomJson.components.find((c) => c.name === "ms");
      assert.strictEqual(ms.version, "2.1.3");
      assert.strictEqual(
        ms.evidence.identity[0].concludedValue,
        join(projectDir, "bun.lockb"),
      );
      assert.ok(!existsSync(npmRecord));
    } finally {
      process.env.PATH = originalPath;
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

await describe("createNodejsBom() and a bun project without a lockfile", async () => {
  const LOCK =
    '{"lockfileVersion":1,"workspaces":{"":{"name":"app","dependencies":{"ms":"2.1.3"}}},"packages":{"ms":["ms@2.1.3","",{},"sha512-AAAA"]}}';

  /** Scan a bun project with stand-ins for bun and npm first on PATH. */
  async function scan({ withBun, members = [], options }) {
    const tmpDir = mkdtempSync(join(tmpdir(), "bun-unlocked-"));
    const projectDir = join(tmpDir, "project");
    const binDir = join(tmpDir, "bin");
    const npmRecord = join(tmpDir, "npm-ran");
    mkdirSync(projectDir);
    mkdirSync(binDir);
    writeFileSync(
      join(projectDir, "package.json"),
      JSON.stringify({
        name: "app",
        version: "1.0.0",
        packageManager: "bun@1.5.0",
        workspaces: members.length ? ["packages/*"] : undefined,
        dependencies: { ms: "2.1.3" },
      }),
    );
    for (const name of members) {
      mkdirSync(join(projectDir, "packages", name), { recursive: true });
      writeFileSync(
        join(projectDir, "packages", name, "package.json"),
        JSON.stringify({ name, version: "1.0.0" }),
      );
    }
    if (withBun) {
      writeFileSync(
        join(binDir, "bun"),
        `#!/bin/sh
if [ "$1" = "--version" ]; then echo 1.5.0; exit 0; fi
echo '${LOCK}' > bun.lock
`,
        { mode: 0o755 },
      );
    }
    for (const manager of ["npm", "pnpm", "yarn"]) {
      writeFileSync(join(binDir, manager), `#!/bin/sh\n: > '${npmRecord}'\n`, {
        mode: 0o755,
      });
    }
    const originalPath = process.env.PATH;
    // Without a stand-in, no bun of this machine may be found.
    process.env.PATH = withBun ? `${binDir}:${originalPath}` : binDir;
    const warnStub = sinon.stub(console, "warn");
    resetRunState();
    try {
      const { bomJson } = await createNodejsBom(projectDir, {
        specVersion: 1.7,
        ...options,
      });
      return {
        ms: bomJson.components.find((c) => c.name === "ms"),
        warnings: getNotes()
          .map((note) => `${note.message} ${note.action}`)
          .join("\n"),
        ranAnother: existsSync(npmRecord),
        files: readdirSync(projectDir),
      };
    } finally {
      warnStub.restore();
      process.env.PATH = originalPath;
      rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  await it("has bun write the lockfile and runs no other package manager", async () => {
    if (process.platform === "win32") {
      console.log("Skipped on Windows: the stand-ins are shell scripts.");
      return;
    }
    const result = await scan({
      withBun: true,
      options: { installDeps: true },
    });
    assert.strictEqual(result.ms.version, "2.1.3");
    assert.ok(
      result.ms.properties.some((p) => p.name === "cdx:bun:resolvedAtScan"),
    );
    assert.ok(!result.ranAnother);
    assert.deepStrictEqual(result.files, ["package.json"]);
  });

  await it("counts a workspace as one project, however many members it has", async () => {
    if (process.platform === "win32") {
      console.log("Skipped on Windows: the stand-ins are shell scripts.");
      return;
    }
    const result = await scan({
      withBun: true,
      members: ["a", "b", "c", "d"],
      options: { installDeps: true, multiProject: true },
    });
    assert.strictEqual(result.ms?.version, "2.1.3", result.warnings);
    assert.ok(!result.ranAnother);
  });

  await it("names the command when bun is missing or installs are disabled", async () => {
    if (process.platform === "win32") {
      console.log("Skipped on Windows: the stand-ins are shell scripts.");
      return;
    }
    for (const [withBun, installDeps, reason] of [
      [false, true, "not found on PATH"],
      [true, false, "dependency installation is disabled"],
    ]) {
      const result = await scan({ withBun, options: { installDeps } });
      assert.ok(result.warnings.includes(reason), result.warnings);
      assert.ok(
        result.warnings.includes(
          "bun install --lockfile-only --save-text-lockfile",
        ),
      );
      assert.ok(!result.ranAnother);
      assert.deepStrictEqual(result.files, ["package.json"]);
    }
  });
});
