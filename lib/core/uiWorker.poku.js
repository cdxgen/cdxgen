import { spawnSync } from "node:child_process";
import {
  closeSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import {
  acquireMain,
  buildFrame,
  CONTROL,
  composeWrite,
  reclaim,
  releaseMain,
} from "./uiWorker.js";

const moduleUrl = (name) => pathToFileURL(path.join(import.meta.dirname, name));

const state = (overrides = {}) => ({
  phases: [
    { label: "Scanning", detail: null, done: 0, total: 0, startedAt: 0 },
  ],
  board: null,
  columns: 40,
  rows: 10,
  theme: { color: false, unicode: false, depth: 16 },
  features: { tabProgress: false, syncOutput: false },
  ...overrides,
});

// A live region on the standard error of a process, redirected into a file, with a main thread that blocks as it does while a
// build tool runs. The frames drawn during the block are counted afterwards.
const PROBE = `
import { writeSync } from "node:fs";
import { createUi } from "${moduleUrl("ui.js")}";
const stream = { isTTY: true, columns: 80, rows: 24, fd: 2, write: (c) => writeSync(2, c) };
const ui = createUi({ stream, interactive: true, color: false, unicode: true, level: 1 });
const phase = ui.phase("Blocked");
ui.print("BEGIN");
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
ui.print("END");
for (let i = 0; i < 100; i += 1) ui.print("line " + i);
phase.succeed("done");
ui.stop();
`;

/**
 * Run the probe and return what it wrote to its stream.
 *
 * @param {string} command Runtime
 * @param {string[]} flags Runtime flags
 * @returns {{framesInBlock: number, lines: string[]}} Result
 */
function runProbe(command, flags) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "cdxgen-ui-worker-"));
  try {
    const probe = path.join(dir, "probe.mjs");
    const output = path.join(dir, "out.txt");
    writeFileSync(probe, PROBE);
    const fd = openSync(output, "w");
    let result;
    try {
      result = spawnSync(command, [...flags, probe], {
        cwd: dir,
        stdio: ["ignore", "ignore", fd],
        timeout: 60_000,
      });
    } finally {
      closeSync(fd);
    }
    assert.strictEqual(result.status, 0, readFileSync(output, "utf-8"));
    const text = readFileSync(output, "utf-8");
    const block = text.slice(text.indexOf("BEGIN\n"), text.indexOf("END\n"));
    return {
      framesInBlock: block.split("Blocked").length - 2,
      lines: [...text.matchAll(/(?:line \d+|BEGIN|END)\n/g)].map((m) =>
        m[0].trim(),
      ),
    };
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
}

const EXPECTED_LINES = [
  "BEGIN",
  "END",
  ...Array.from({ length: 100 }, (_v, i) => `line ${i}`),
];

await describe("frames", async () => {
  await it("fits the width and height of the terminal", () => {
    const phases = Array.from({ length: 12 }, (_v, i) => ({
      label: `phase ${i} ${"x".repeat(60)}`,
      detail: "d".repeat(60),
      done: 1,
      total: 3,
      startedAt: 0,
    }));
    const lines = buildFrame(state({ phases }), 100);
    assert.strictEqual(lines.length, 9);
    assert.ok(lines.every((line) => line.length <= 40));
    assert.ok(lines.at(-1).includes("and 4 more"));
  });

  await it("writes control characters of untrusted text as escapes", () => {
    const phases = [
      {
        label: "a\nb",
        detail: "\u001b[2Jc",
        done: 0,
        total: 0,
        startedAt: 0,
      },
    ];
    const [line, ...rest] = buildFrame(state({ phases }), 0);
    assert.strictEqual(rest.length, 0);
    assert.ok(!line.includes("\u001b[2J"), line);
  });

  await it("adds synchronized output and tab progress only when on", () => {
    const plain = composeWrite(state(), { height: 2, line: "l", now: 0 });
    assert.ok(!plain.text.includes("?2026"));
    assert.ok(!plain.text.includes("]9;4"));
    const features = { tabProgress: true, syncOutput: true };
    const rich = composeWrite(state({ features }), { height: 0, now: 0 });
    assert.ok(rich.text.startsWith("\u001b[?2026h"));
    assert.ok(rich.text.endsWith("\u001b[?2026l"));
    assert.ok(rich.text.includes("]9;4;3;0"));
    assert.strictEqual(rich.tab, true);
  });
});

await describe("ownership", async () => {
  await it("is taken back with a new epoch", () => {
    const control = new Int32Array(CONTROL.size);
    assert.ok(acquireMain(control));
    assert.ok(!acquireMain(control));
    releaseMain(control);
    reclaim(control);
    assert.strictEqual(control[CONTROL.epoch], 1);
    assert.ok(acquireMain(control));
  });
});

await describe("worker drawing", async () => {
  // The worker writes to a Windows descriptor through a console stream, which a
  // file is not.
  if (process.platform === "win32") {
    console.log("Skipping the worker probes: they draw into a file.");
    return;
  }
  const runtimes = [
    { name: "node", flags: [] },
    { name: "bun", flags: [] },
    { name: "deno", flags: ["run", "-A", "--node-modules-dir=false"] },
  ].filter((runtime) => spawnSync(runtime.name, ["--version"]).status === 0);
  for (const { name, flags } of runtimes) {
    await it(`keeps drawing while the main thread is blocked (${name})`, () => {
      const config =
        name === "deno"
          ? [
              "--config",
              path.join(import.meta.dirname, "..", "..", "deno.json"),
            ]
          : [];
      const { framesInBlock, lines } = runProbe(name, [...flags, ...config]);
      // A frame is due every 80 ms of the 2 s block; a few are enough to show
      // that the drawing did not stop.
      assert.ok(framesInBlock >= 5, `${framesInBlock} frames`);
      assert.deepStrictEqual(lines, EXPECTED_LINES);
    });
  }

  if (runtimes.some((runtime) => runtime.name === "node")) {
    await it("draws on the main thread when --permission refuses a worker", () => {
      const { framesInBlock, lines } = runProbe("node", [
        "--permission",
        "--allow-fs-read=*",
        "--allow-fs-write=*",
      ]);
      assert.strictEqual(framesInBlock, 0);
      assert.deepStrictEqual(lines, EXPECTED_LINES);
    });
  }
});

await describe("hint of a phase", async () => {
  const phases = [
    {
      label: "Waiting",
      detail: null,
      done: 0,
      total: 0,
      startedAt: 0,
      hint: { afterMs: 1000, text: "Set THE_TIMEOUT to limit this wait." },
    },
  ];

  await it("appears once the phase has run long enough", () => {
    assert.strictEqual(buildFrame(state({ phases }), 999).length, 1);
    const lines = buildFrame(state({ phases }), 1000);
    assert.ok(lines.length > 1);
    assert.ok(lines.join(" ").includes("THE_TIMEOUT"));
    assert.ok(lines.every((line) => line.length <= 40));
  });
});
