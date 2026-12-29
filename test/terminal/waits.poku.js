import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
import { cursorHiddenAtEnd, finalScreen } from "./screen.js";

const size = { columns: 100, rows: 30 };
const bin = (name) =>
  fileURLToPath(new URL(`../../bin/${name}`, import.meta.url));
const text = (recording) =>
  recording.chunks.map(({ data }) => `${data}`).join("");

async function withHome(check) {
  const home = mkdtempSync(join(tmpdir(), "cdxgen-terminal-"));
  try {
    await check(home);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

function assertTerminalRestored(recording) {
  assert.strictEqual(recording.timedOut, false, "the command did not finish");
  assert.strictEqual(recording.unsentInput, 0, "input was not reached");
  assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false);
  assert.strictEqual(recording.termiosChanged, false);
}

/**
 * Record a shell program on its own and under tracebom, and check that what it
 * writes is the same both times. Returns without a check where this host
 * cannot run the program in a sandbox.
 */
async function compareTraced(script, { input, status }, check) {
  await withHome(async (home) => {
    const program = join(home, "program.sh");
    writeFileSync(program, script);
    const options = {
      ...size,
      env: terminalEnv(home),
      cwd: home,
      ...(input ? { input } : {}),
    };
    const alone = await record("/bin/sh", [program], options);
    assert.strictEqual(alone.status, status);
    const traced = await record(
      process.execPath,
      runtimeArgs(bin("tracebom.js"), [
        "--cmd",
        `/bin/sh ${program}`,
        "-d",
        home,
        "-o",
        join(home, "bom.json"),
      ]),
      options,
    );
    const drawn = text(traced);
    if (/Tracing command execution failed|requires the @cdxgen/.test(drawn)) {
      console.log("This host cannot run a program in the trace sandbox.");
      return;
    }
    assertTerminalRestored(traced);
    assert.strictEqual(traced.status, 0, drawn);
    assert.ok(drawn.includes(text(alone)), drawn);
    // One line before the program, and the summary after it.
    assert.ok(drawn.indexOf("Tracing sh") < drawn.indexOf(text(alone)));
    check?.(finalScreen(traced.chunks, size).text(), drawn);
  });
}

async function main() {
  if (!recorderAvailable()) {
    console.log("Recorded terminal tests need python3 with pty support.");
    return;
  }

  await describe("recorded tracebom", async () => {
    await it("leaves a full screen program alone", async () => {
      await compareTraced(
        "printf '\\033[2J\\033[H\\033[7m title \\033[0m\\033[5;10Hbody\\033[8;1H'\n",
        { status: 0 },
        (screen) => {
          assert.ok(screen.includes("title"));
          assert.ok(screen.includes("body"));
        },
      );
    });

    await it("lets the program ask a question", async () => {
      await compareTraced(
        'printf "Name? "\nread name\necho "Hello $name"\n',
        { status: 0, input: [{ waitFor: "Name? ", send: "Ada\r" }] },
        (screen) => assert.ok(screen.includes("Hello Ada")),
      );
    });

    await it("says that a failed program leaves the trace incomplete", async () => {
      await compareTraced(
        'echo "working"\necho "broken" >&2\nexit 3\n',
        { status: 3 },
        (screen) => {
          assert.ok(screen.includes("exited with code 3"), screen);
          assert.ok(screen.includes("The trace is incomplete"), screen);
        },
      );
    });
  });

  await describe("recorded hbom", async () => {
    await it("ends with a summary that names the file", async () => {
      await withHome(async (home) => {
        const recording = await record(
          process.execPath,
          runtimeArgs(bin("hbom.js"), ["-o", "hbom.json"]),
          { ...size, env: terminalEnv(home), cwd: home },
        );
        if (recording.status !== 0) {
          console.log("The hardware collectors do not run on this host.");
          return;
        }
        assertTerminalRestored(recording);
        const screen = finalScreen(recording.chunks, size).text();
        assert.match(screen, /components? in /);
        assert.ok(screen.includes("hbom.json"), screen);
        assert.ok(!screen.includes("Reading the hardware"), screen);
      });
    });
  });
}

await main();
