import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  record,
  recorderAvailable,
  runtimeArgs,
  STOPPED,
  terminalEnv,
} from "./recorder.js";
import {
  cursorHiddenAtEnd,
  finalScreen,
  tabProgressLeftOn,
} from "./screen.js";

// Frames drawn in the two seconds during which the child blocks the main thread.
// A counter holds on a slow machine where a limit on a single pause does not.
const MIN_FRAMES_WHILE_BLOCKED = 10;
const SPINNER = /[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]/gu;

const size = { columns: 80, rows: 24 };

const fixture = (name) =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

// A terminal with progress on its tab.
const withTabProgress = (home) =>
  terminalEnv(home, { TERM_PROGRAM: "ghostty", TERM_PROGRAM_VERSION: "1.2.0" });
const TAB_BUSY = "\x1b]9;4;3;0";

function assertNoProgress(chunks) {
  const screen = finalScreen(chunks, size);
  assert.strictEqual(screen.cursorVisible, true);
  assert.strictEqual(screen.syncing, false);
  assert.strictEqual(tabProgressLeftOn(chunks), false);
  assert.strictEqual(screen.text().includes("Waiting for Ctrl-C"), false);
  assert.strictEqual(screen.text().search(SPINNER), -1);
}

// With `restored: false` the state of the terminal at the end is not checked.
async function withRecording(name, options, check, { restored = true } = {}) {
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
    if (restored) {
      assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false);
      assert.strictEqual(recording.termiosChanged, false);
    }
    check(recording, home);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

const MARKERS = ["blocking", "first-ended", "second-started", "finished"];

// The marker files that a fixture has left.
const markers = (home) =>
  readdirSync(home)
    .filter((name) => MARKERS.includes(name))
    .sort();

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

    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"]) {
      await it(`clears progress and restores the terminal on ${signal}`, async () => {
        await withRecording(
          "long-phase.js",
          (home) => ({
            env: withTabProgress(home),
            input: [{ waitFor: TAB_BUSY, signal }],
          }),
          (recording) => {
            assert.strictEqual(recording.signal, signal);
            assertNoProgress(recording.chunks);
          },
        );
      });
    }

    // The child signals cdxgen alone, so that it goes on by itself.
    for (const signal of ["SIGTERM", "SIGHUP", "SIGQUIT"]) {
      await it(`ends at once on ${signal} while a child blocks`, async () => {
        await withRecording(
          "child-chain.js",
          (home) => ({
            env: {
              ...terminalEnv(home),
              MARKER_DIR: home,
              CHILD_SENDS: signal.slice("SIG".length),
            },
          }),
          (recording, home) => {
            assert.strictEqual(recording.signal, signal);
            assert.deepStrictEqual(markers(home), ["blocking"]);
          },
          { restored: false },
        );
      });
    }

    await it("starts no further child after Ctrl-C ended one", async () => {
      await withRecording(
        "child-chain.js",
        (home) => ({
          env: { ...withTabProgress(home), MARKER_DIR: home },
          input: [{ waitFor: "The child is blocking", signal: "SIGINT" }],
        }),
        (recording, home) => {
          assert.strictEqual(recording.signal, "SIGINT");
          assert.deepStrictEqual(markers(home), ["blocking"]);
          // Deno's child does not receive Ctrl-C, so cdxgen does not wait for it.
          if (!globalThis.Deno) {
            assertNoProgress(recording.chunks);
          }
        },
        { restored: !globalThis.Deno },
      );
    });

    await it("leaves a clean terminal on Ctrl-Z and draws again after", async () => {
      await withRecording(
        "long-phase.js",
        (home) => ({
          env: withTabProgress(home),
          jobControl: true,
          input: [
            { waitFor: TAB_BUSY, signal: "SIGTSTP" },
            { waitFor: STOPPED, signal: "SIGCONT" },
            { waitFor: "Waiting for Ctrl-C", signal: "SIGINT" },
          ],
        }),
        (recording) => {
          const { chunks } = recording;
          const stopped = chunks.findIndex(({ data }) =>
            data.includes(STOPPED),
          );
          assert.ok(stopped >= 0);
          // Deno keeps the default action, so the display is not told.
          if (!globalThis.Deno) {
            assertNoProgress(chunks.slice(0, stopped + 1));
          }
          const redrawn = chunks.findIndex(
            ({ data }, index) =>
              index > stopped && data.includes("Waiting for Ctrl-C"),
          );
          assert.ok(redrawn > stopped, "the region was not drawn again");
          assert.strictEqual(
            cursorHiddenAtEnd(chunks.slice(0, redrawn + 1)),
            true,
          );
          assert.strictEqual(recording.signal, "SIGINT");
          assertNoProgress(chunks);
        },
      );
    });

    await it("ends on Ctrl-C with two live regions", async () => {
      await withRecording(
        "two-controllers.js",
        () => ({ input: [{ waitFor: "Second region", signal: "SIGINT" }] }),
        (recording) => {
          assert.strictEqual(recording.signal, "SIGINT");
        },
      );
    });

    await it("stops on Ctrl-Z with two live regions", async () => {
      await withRecording(
        "two-controllers.js",
        () => ({
          jobControl: true,
          input: [
            { waitFor: "Second region", signal: "SIGTSTP" },
            { waitFor: STOPPED, signal: "SIGCONT" },
            { waitFor: "Second region", signal: "SIGINT" },
          ],
        }),
        (recording) => {
          assert.strictEqual(recording.signal, "SIGINT");
        },
      );
    });

    await it("goes on when the terminal disappears", async () => {
      await withRecording(
        "vanished-terminal.js",
        (home) => ({
          env: { ...terminalEnv(home), MARKER_DIR: home },
          input: [{ waitFor: "Scanning without a terminal", hangup: true }],
        }),
        (recording, home) => {
          assert.strictEqual(recording.signal, null);
          assert.strictEqual(recording.status, 0);
          assert.deepStrictEqual(markers(home), ["finished"]);
        },
        { restored: false },
      );
    });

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
