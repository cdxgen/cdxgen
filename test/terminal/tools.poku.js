/**
 * cdx-sign, cdx-convert, cdxi and a wide table, recorded in a terminal.
 */
import { generateKeyPairSync } from "node:crypto";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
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

const path = (relative) =>
  fileURLToPath(new URL(`../../${relative}`, import.meta.url));

async function main() {
  if (!recorderAvailable()) {
    console.log("Recorded terminal tests need python3 with pty support.");
    return;
  }
  const home = mkdtempSync(join(tmpdir(), "cdxgen-terminal-tools-"));
  const run = async (script, args = [], options = {}) => {
    const size = { columns: options.columns ?? 80, rows: options.rows ?? 200 };
    const recording = await record(
      process.execPath,
      runtimeArgs(path(script), args),
      {
        ...size,
        env: terminalEnv(home, options.env),
        cwd: home,
        input: options.input,
      },
    );
    const screen = finalScreen(recording.chunks, size);
    // Rows that the terminal wrapped itself are joined back for matching.
    const text = screen.text();
    const raw = Buffer.concat(recording.chunks.map((c) => c.data)).toString();
    assert.strictEqual(recording.timedOut, false, text);
    assert.strictEqual(recording.unsentInput, 0, text);
    assert.deepStrictEqual(screen.unknown, []);
    assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false, text);
    return { status: recording.status, text, raw };
  };

  try {
    copyFileSync(
      path("test/data/cbom-pqcdiff/hybrid-1.7.json"),
      join(home, "bom.json"),
    );
    const { privateKey } = generateKeyPairSync("ed25519");
    const pem = privateKey.export({ type: "pkcs8", format: "pem" });
    writeFileSync(join(home, "key.pem"), pem);
    const secretLine = pem.split("\n")[1];
    const project = join(home, "project");
    mkdirSync(project);
    writeFileSync(
      join(project, "package.json"),
      JSON.stringify({
        name: "demo",
        version: "1.0.0",
        dependencies: { "left-pad": "1.3.0" },
      }),
    );
    writeFileSync(
      join(project, "package-lock.json"),
      JSON.stringify({
        name: "demo",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": {
            name: "demo",
            version: "1.0.0",
            dependencies: { "left-pad": "^1.3.0" },
          },
          "node_modules/left-pad": { version: "1.3.0" },
        },
      }),
    );

    await describe("cdx-sign and cdx-convert in a terminal", async () => {
      await it("sign says in one line what was written", async () => {
        const { status, text, raw } = await run(
          "bin/sign.js",
          ["-k", "key.pem", "-a", "Ed25519", "--key-id", "release"],
          { columns: 200 },
        );
        assert.strictEqual(status, 0, text);
        assert.match(
          text,
          /✔ Signed bom\.json: JSF Ed25519, key id release, mode replace, written to bom\.json/,
        );
        assert.ok(raw.includes("\x1b["), "expected colour");
        assert.ok(!raw.includes(secretLine), "the key was printed");
      });

      await it("sign fails with a code and no colour under NO_COLOR", async () => {
        const { status, text, raw } = await run(
          "bin/sign.js",
          ["-i", "absent.json"],
          { env: { NO_COLOR: "1" } },
        );
        assert.strictEqual(status, 1, text);
        assert.match(text, /Input file 'absent\.json' not found\./);
        assert.match(text, /CDX1170 cdx-sign did not finish for absent\.json/);
        assert.ok(!/\x1b\[[0-9;]*m/.test(raw), "expected no colour");
      });

      await it("convert says in one line what was written", async () => {
        const { status, text } = await run(
          "bin/convert.js",
          ["--to", "1.6", "-o", "out.json"],
          { columns: 200 },
        );
        assert.strictEqual(status, 0, text);
        assert.match(
          text,
          /Converted bom\.json: CycloneDX 1\.7 to CycloneDX 1\.6, written to out\.json/,
        );
      });

      await it("convert --quiet prints nothing on success", async () => {
        const { status, text } = await run("bin/convert.js", [
          "--quiet",
          "--no-validate",
          "-o",
          "bom.spdx.json",
        ]);
        assert.strictEqual(status, 0, text);
        assert.strictEqual(text.trim(), "");
      });
    });

    await describe("cdxi in a terminal", async () => {
      await it("scans with progress and gives the prompt back", async () => {
        const { status, text } = await run("bin/repl.js", [], {
          columns: 100,
          input: [
            { waitFor: "↝ ", send: `.create ${project}\r` },
            { waitFor: "BOM imported successfully.", send: ".licenses\r" },
            { waitFor: "License Distribution", send: ".exit\r" },
          ],
        });
        assert.strictEqual(status, 0, text);
        assert.match(text, /✔ Creating the BOM /);
        assert.match(text, /✔ BOM imported successfully\./);
      });
    });

    await describe("a wide table", async () => {
      for (const columns of [40, 80, 120]) {
        await it(`fits ${columns} columns`, async () => {
          const { status, text } = await run(
            "test/terminal/fixtures/wide-table.js",
            [],
            { columns },
          );
          assert.strictEqual(status, 0, text);
          for (const line of text.split("\n")) {
            assert.ok(line.length <= columns, line);
          }
          assert.match(text, /10\.20\.30/);
          if (columns === 40) {
            assert.match(text, /^Version: 10\.20\.30$/m);
          } else {
            assert.match(text, /[│|] Name/);
          }
        });
      }
    });
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

await main();
