import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  record,
  recorderAvailable,
  runtimeArgs,
  terminalEnv,
} from "./recorder.js";
import {
  cursorHiddenAtEnd,
  finalScreen,
  longestPause,
  tabProgressLeftOn,
} from "./screen.js";

// Frames drawn in the two seconds during which the child blocks the main thread.
// A counter holds on a slow machine where a limit on a single pause does not.
const MIN_FRAMES_WHILE_BLOCKED = 10;
const SPINNER = /[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]/gu;

const size = { columns: 80, rows: 24 };

const fixture = (name) =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

async function withRecording(name, options, check) {
  const home = mkdtempSync(join(tmpdir(), "cdxgen-terminal-"));
  try {
    const recording = await record(
      process.execPath,
      runtimeArgs(fixture(name)),
      { ...size, env: terminalEnv(home), ...options?.(home) },
    );
    assert.strictEqual(
      recording.timedOut,
      false,
      "the fixture did not finish in time",
    );
    assert.strictEqual(recording.unsentInput, 0, "input was not reached");
    assert.deepStrictEqual(finalScreen(recording.chunks, size).unknown, []);
    assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false);
    assert.strictEqual(recording.termiosChanged, false);
    check(recording, home);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

async function main() {
  if (!recorderAvailable()) {
    console.log("Recorded terminal tests need python3 with pty support.");
    return;
  }

  await describe("recorded progress", async () => {
    await it("restores the terminal after a child that blocks", async () => {
      await withRecording("blocking-child.js", undefined, (recording) => {
        assert.strictEqual(recording.status, 0);
        const screen = finalScreen(recording.chunks, size);
        assert.ok(screen.text().includes("Resolving dependencies"));
        const drawn = recording.chunks.map(({ data }) => `${data}`).join("");
        const spinners = drawn.match(SPINNER) || [];
        const changes = spinners.filter(
          (glyph, index) => glyph !== spinners[index - 1],
        );
        assert.ok(changes.length >= MIN_FRAMES_WHILE_BLOCKED);
      });
    });

    await it("restores the terminal on Ctrl-C", async () => {
      await withRecording(
        "long-phase.js",
        () => ({
          input: [{ waitFor: "Waiting for Ctrl-C", signal: "SIGINT" }],
        }),
        (recording) => {
          assert.strictEqual(recording.signal, "SIGINT");
        },
      );
    });

    for (const signal of ["SIGHUP", "SIGTERM"]) {
      await it(`restores the terminal and clears progress on ${signal}`, async () => {
        await withRecording(
          "long-phase.js",
          (home) => ({
            env: terminalEnv(home, {
              TERM_PROGRAM: "ghostty",
              TERM_PROGRAM_VERSION: "1.2.0",
            }),
            input: [{ waitFor: "\x1b]9;4;3;0", signal }],
          }),
          (recording) => {
            assert.strictEqual(recording.signal, signal);
            assert.strictEqual(tabProgressLeftOn(recording.chunks), false);
            const screen = finalScreen(recording.chunks, size);
            assert.strictEqual(screen.syncing, false);
          },
        );
      });
    }

    await it("lets a child prompt for input", async () => {
      await withRecording(
        "prompting-child.js",
        () => ({ input: [{ waitFor: "Passphrase: ", send: "secret\r" }] }),
        (recording) => {
          assert.strictEqual(recording.status, 0);
          const text = finalScreen(recording.chunks, size).text();
          assert.ok(text.includes("Received 6 characters"));
          assert.ok(text.includes("Fetching sources"));
        },
      );
    });

    await it("survives a closed standard output", async () => {
      await withRecording(
        "closed-stdout.js",
        () => ({ stdoutClosed: true }),
        (recording) => {
          assert.strictEqual(recording.status, 0);
          const text = finalScreen(recording.chunks, size).text();
          assert.ok(text.includes("standard output was closed"));
          assert.strictEqual(text.includes('{"line"'), false);
        },
      );
    });

    await it("keeps a redirected standard output off the terminal", async () => {
      await withRecording(
        "closed-stdout.js",
        (home) => ({ stdoutFile: join(home, "report.json") }),
        (recording, home) => {
          const report = readFileSync(join(home, "report.json"), "utf8");
          assert.strictEqual(report.trim().split("\n").length, 100);
          const text = finalScreen(recording.chunks, size).text();
          assert.strictEqual(text.includes('{"line"'), false);
          assert.ok(text.includes("Writing the report"));
        },
      );
    });
  });

  await describe("recorder", async () => {
    await it("kills the whole session when a command hangs", async () => {
      // The command starts a child in a process group of its own, then both
      // wait far longer than the hang limit.
      const script = `
        const { spawn } = require("node:child_process");
        const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 600000)"], { detached: true, stdio: "ignore" });
        process.stderr.write("child " + child.pid + " end");
        setTimeout(() => {}, 600000);
      `;
      const recording = await record(
        process.execPath,
        [globalThis.Deno ? "eval" : "-e", script],
        { timeoutMs: 5000 },
      );
      assert.strictEqual(recording.timedOut, true);
      const pid = Number(
        finalScreen(recording.chunks)
          .text()
          .match(/child (\d+) end/)?.[1],
      );
      assert.ok(pid > 0, "the child did not start");
      await assertGone(pid);
    });
  });
}

// A killed process can stay listed for a moment until it is reaped.
async function assertGone(pid) {
  for (let attempt = 0; attempt < 600; attempt += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail(`process ${pid} outlived the recording`);
}

await main();
