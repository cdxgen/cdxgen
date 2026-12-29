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
import { cursorHiddenAtEnd, finalScreen } from "./screen.js";

const size = { columns: 80, rows: 24 };
const root = new URL("../../", import.meta.url);
const { bin } = JSON.parse(readFileSync(new URL("package.json", root), "utf8"));

// How each command is started where --help is not its cheapest harmless call.
// cdxi takes any argument for a BOM to load, so it is started bare and left.
const CALLS = {
  cdxi: {
    args: [],
    input: [{ waitFor: "↝ ", send: ".exit\r" }],
  },
};

async function main() {
  if (!recorderAvailable()) {
    console.log("Recorded terminal tests need python3 with pty support.");
    return;
  }
  const home = mkdtempSync(join(tmpdir(), "cdxgen-terminal-"));
  try {
    await describe("every command of the package in a terminal", async () => {
      for (const [name, script] of Object.entries(bin)) {
        await it(`${name} exits and leaves the terminal as it was`, async () => {
          const { args = ["--help"], input } = CALLS[name] ?? {};
          const recording = await record(
            process.execPath,
            runtimeArgs(fileURLToPath(new URL(script, root)), args),
            {
              ...size,
              env: terminalEnv(home),
              cwd: home,
              input,
            },
          );
          const screen = finalScreen(recording.chunks, size);
          assert.strictEqual(
            recording.timedOut,
            false,
            `${name} did not finish in time`,
          );
          assert.strictEqual(recording.unsentInput, 0);
          assert.strictEqual(recording.status, 0, screen.text());
          assert.deepStrictEqual(screen.unknown, []);
          assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false);
          assert.strictEqual(recording.termiosChanged, false);
          assert.ok(
            screen.text().length > 0,
            `${name} has no output on the terminal`,
          );
        });
      }
    });
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

await main();
