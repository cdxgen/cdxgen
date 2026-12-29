// The scan board and the closing summary as a terminal shows them.

import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  record,
  recorderAvailable,
  runtimeArgs,
  terminalEnv,
} from "./recorder.js";
import { cursorHiddenAtEnd, finalScreen, Screen } from "./screen.js";

const BIN = fileURLToPath(new URL("../../bin/cdxgen.js", import.meta.url));

// The stand-in go command holds the step long enough to be drawn.
async function scan(columns, extraEnv = {}) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-scan-terminal-"));
  try {
    const tools = join(root, "tools");
    const module = join(root, "module");
    mkdirSync(tools);
    mkdirSync(module);
    writeFileSync(join(tools, "go"), "#!/bin/sh\nsleep 1\nexit 1\n");
    chmodSync(join(tools, "go"), 0o755);
    writeFileSync(
      join(module, "go.mod"),
      "module x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n",
    );
    const env = terminalEnv(root, {
      PATH: `${tools}${delimiter}${process.env.PATH}`,
      ...extraEnv,
    });
    const size = { columns, rows: 40 };
    const recording = await record(
      process.execPath,
      runtimeArgs(BIN, [
        "-t",
        "go",
        "--no-install-deps",
        "-o",
        "bom.json",
        "module",
      ]),
      { ...size, env, cwd: root, timeoutMs: 240000 },
    );
    const screen = new Screen(size);
    const frames = recording.chunks.map((chunk) => {
      screen.write(chunk.data);
      return screen.text();
    });
    return {
      recording,
      frames,
      text: finalScreen(recording.chunks, size).text(),
      raw: Buffer.concat(recording.chunks.map((c) => c.data)).toString(),
      hidden: cursorHiddenAtEnd(recording.chunks),
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function assertSummary(result) {
  assert.strictEqual(result.recording.status, 0, result.text);
  assert.strictEqual(result.hidden, false);
  // A narrow terminal wraps headlines and commands, so spaces do not count.
  const joined = result.text.replace(/\s/g, "");
  assert.match(joined, /Partialresult/);
  assert.match(joined, /Nextcdxgen-tgo--install-depsmodule/);
  assert.doesNotMatch(result.text, /ecosystems checked|1 checked/);
  assert.doesNotMatch(result.text, /Generating BOM|Scanning 1 path/);
}

await describe("scan board and summary in a terminal", async () => {
  if (!recorderAvailable()) {
    console.log("No pseudo-terminal on this host.");
    return;
  }
  for (const columns of [40, 80, 120]) {
    await it(`draws the running tool and the summary at ${columns} columns`, async () => {
      const result = await scan(columns);
      assert.ok(
        result.frames.some(
          (frame) => /Scanning module/.test(frame) && /go (list|mod)/.test(frame),
        ),
        result.frames.join("\n----\n"),
      );
      assertSummary(result);
    });
  }

  await it("draws without colour and in ASCII", async () => {
    const result = await scan(80, {
      NO_COLOR: "1",
      CDXGEN_UNICODE: "false",
    });
    assertSummary(result);
    assert.doesNotMatch(result.raw, /\x1b\[[0-9;]*3[0-9]m/);
    assert.doesNotMatch(result.text, /[^\x00-\x7f]/);
  });

  await it("redraws nothing in plain mode", async () => {
    const result = await scan(80, { CDXGEN_PLAIN: "true" });
    assert.strictEqual(result.recording.status, 0, result.text);
    assert.match(result.text, /Partial result: /);
    // Cursor movement, erasing and hiding the cursor all redraw something.
    assert.doesNotMatch(result.raw, /\x1b\[(?:[0-9;]*[A-HJKf]|\?25l)/);
  });
});
