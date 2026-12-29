import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { romiCommand, romiExtract, romiScan } from "./romi.js";

const REPORT = join(
  import.meta.dirname,
  "../../test/data/firmware/core/qemu-efi-aarch64.romi.json",
);

/**
 * Run a check with a stand-in for romi. It is a script with an interpreter
 * line, which Windows cannot start, so these checks are skipped there.
 */
function withRomi(body, check) {
  const directory = mkdtempSync(join(tmpdir(), "romi-bridge-"));
  const saved = {
    cmd: process.env.ROMI_CMD,
    temp: process.env.CDXGEN_TEMP_DIR,
  };
  try {
    const command = join(directory, "romi");
    writeFileSync(
      command,
      `#!${process.execPath}
const fs = require("node:fs");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("romi 4.8.0"); process.exit(0); }
const output = args[args.indexOf("--output") + 1];
fs.writeFileSync(${JSON.stringify(join(directory, "args.json"))}, JSON.stringify(args));
${body}
`,
    );
    chmodSync(command, 0o755);
    process.env.ROMI_CMD = command;
    process.env.CDXGEN_TEMP_DIR = join(directory, "temp");
    const image = join(directory, "image.bin");
    writeFileSync(image, "image");
    check({
      directory,
      image,
      args: () =>
        JSON.parse(readFileSync(join(directory, "args.json"), "utf-8")),
      left: () => readdirSync(join(directory, "temp")),
    });
  } finally {
    for (const [name, value] of [
      ["ROMI_CMD", saved.cmd],
      ["CDXGEN_TEMP_DIR", saved.temp],
    ]) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
    rmSync(directory, { recursive: true, force: true });
  }
}

const COPY = `fs.copyFileSync(${JSON.stringify(REPORT)}, output);`;

describe("romi bridge", () => {
  it("says that romi is missing", () => {
    const saved = process.env.ROMI_CMD;
    process.env.ROMI_CMD = join(tmpdir(), "no-such-romi");
    try {
      const { failure } = romiCommand();
      assert.strictEqual(failure.code, "helper-missing");
      assert.ok(!failure.message.includes(tmpdir()));
      assert.strictEqual(romiScan(REPORT).failure.code, "helper-missing");
    } finally {
      if (saved === undefined) {
        delete process.env.ROMI_CMD;
      } else {
        process.env.ROMI_CMD = saved;
      }
    }
  });

  if (process.platform === "win32") {
    return;
  }

  it("returns a valid report and removes its directory", () => {
    withRomi(COPY, ({ image, args, left }) => {
      const { report, failure } = romiScan(image, {
        firmwareMaxDepth: 7,
        firmwareMaxBytes: 1024 * 1024 + 1,
      });
      assert.strictEqual(failure, undefined);
      assert.strictEqual(report.schema, "romi/1");
      const given = args();
      assert.deepStrictEqual(given.slice(0, 2), ["scan", image]);
      assert.deepStrictEqual(given.slice(4), [
        "--max-depth",
        "7",
        "--max-input",
        "2",
      ]);
      assert.deepStrictEqual(left(), []);
    });
  });

  it("ignores limits that are not numbers", () => {
    withRomi(COPY, ({ image, args }) => {
      romiScan(image, { firmwareMaxDepth: "x", firmwareMaxBytes: -1 });
      assert.strictEqual(args().length, 4);
    });
  });

  it("extracts filesystems and SBOM documents", () => {
    withRomi(COPY, ({ directory, image, args }) => {
      const destination = join(directory, "tree");
      assert.ok(romiExtract(image, destination).report);
      assert.deepStrictEqual(args().slice(4), [
        "--dest",
        destination,
        "--select",
        "filesystems,sboms",
      ]);
    });
  });

  it("names a report that is not valid", () => {
    for (const [body, code] of [
      [`fs.writeFileSync(output, "{");`, "report-invalid"],
      [`fs.writeFileSync(output, '{"schema":"romi/2"}');`, "report-invalid"],
      ["", "helper-failed"],
    ]) {
      withRomi(body, ({ image, left }) => {
        const result = romiScan(image);
        assert.strictEqual(result.failure.code, code);
        assert.strictEqual(result.report, undefined);
        assert.deepStrictEqual(left(), []);
      });
    }
  });

  it("repeats romi's error without the path", () => {
    withRomi(
      `console.error("romi: cannot read " + args[1]); process.exit(1);`,
      ({ image }) => {
        assert.ok(existsSync(image));
        assert.deepStrictEqual(romiScan(image).failure, {
          code: "helper-failed",
          message: "cannot read the image",
        });
      },
    );
  });
});
