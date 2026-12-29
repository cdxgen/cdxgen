/**
 * Tests for the `.firmware` commands of cdxi. Each case starts cdxi with a BOM
 * and types commands on its standard input.
 */
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, it } from "poku";

const binDir = path.dirname(fileURLToPath(import.meta.url));
const replEntry = path.join(binDir, "repl.js");
const fixtureDir = path.join(binDir, "..", "test", "data", "firmware", "rules");
const SCRUBBED_ENV = new Set(["NODE_OPTIONS", "NODE_PATH"]);

/**
 * Run commands in a cdxi session.
 *
 * @param {Object|undefined} bom BOM to load first
 * @param {string[]} commands Lines typed into the session
 * @returns {{status: number, output: string}} Exit status and output
 */
function runRepl(bom, commands) {
  const root = mkdtempSync(path.join(tmpdir(), "cdxgen-repl-firmware-"));
  try {
    const home = path.join(root, "home");
    mkdirSync(home);
    if (bom) {
      writeFileSync(path.join(root, "bom.json"), JSON.stringify(bom));
    }
    const env = {};
    for (const [name, value] of Object.entries(process.env)) {
      if (!name.startsWith("CDXGEN_") && !SCRUBBED_ENV.has(name)) {
        env[name] = value;
      } else if (globalThis.Deno) {
        // Deno merges the env option into its own environment.
        env[name] = "";
      }
    }
    env.HOME = home;
    env.USERPROFILE = home;
    env.CDXGEN_REPL_HISTORY = path.join(root, "repl_history");
    const args = globalThis.Deno
      ? ["run", "--allow-all", replEntry]
      : [replEntry];
    const result = spawnSync(process.execPath, args, {
      cwd: root,
      encoding: "utf-8",
      env,
      input: `${[...(bom ? [".import bom.json"] : []), ...commands].join("\n")}\n`,
      timeout: 120000,
    });
    return {
      status: result.status,
      output: `${result.stdout || ""}${result.stderr || ""}`,
    };
  } finally {
    rmSync(root, { force: true, recursive: true, maxRetries: 3 });
  }
}

const fixture = (name) =>
  JSON.parse(readFileSync(path.join(fixtureDir, `${name}.bom.json`), "utf-8"));

it("the firmware commands show a UEFI BOM", () => {
  const { status, output } = runRepl(fixture("uefi"), [
    ".firmware",
    ".firmwaremodules pxe",
    ".firmwaresboms",
    ".firmwarekeys",
  ]);
  assert.strictEqual(status, 0, output);
  assert.match(output, /Firmware BOM detected\. Try \.firmware/);
  assert.match(output, /NOT READ encrypted: the volume is encrypted/);
  assert.match(output, /1 of 5 module\(s\) listed\./);
  assert.match(output, /Part of the image was not read/);
  assert.match(
    output,
    /1 embedded SBOM document\(s\) or tag\(s\), 2 component/,
  );
  assert.match(output, /Microsoft UEFI CA 2023/);
});

it("the firmware commands show an embedded Linux BOM", () => {
  const { status, output } = runRepl(fixture("embedded-linux"), [
    ".firmware",
    ".firmwarekeys",
  ]);
  assert.strictEqual(status, 0, output);
  assert.match(output, /rootfs \[filesystem, squashfs, 5 MiB, xz\]/);
  assert.match(output, /No Secure Boot variables were found/);
});

it("the firmware commands print no escape sequence of an image", () => {
  const bom = fixture("uefi");
  const module = bom.components[0].components[0].components[1];
  module.name = "\u001b]0;owned\u0007Dxe\u001b[2J";
  const { output } = runRepl(bom, [
    ".firmware",
    ".firmwaremodules",
    ".firmwaresboms",
  ]);
  assert.match(output, /\\u001b\]0;owned/);
  assert.ok(!output.includes("\u001b]0;owned"), output);
  assert.ok(!output.includes("\u001b[2J"), output);
});

it("the firmware commands explain a BOM without firmware, or no BOM", () => {
  const commands = [
    ".firmware",
    ".firmwaremodules",
    ".firmwaresboms",
    ".firmwarekeys",
  ];
  const other = {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    components: [{ type: "library", name: "a", "bom-ref": "a" }],
  };
  assert.strictEqual(
    runRepl(other, commands).output.split("does not describe firmware").length,
    5,
  );
  assert.strictEqual(
    runRepl(undefined, commands).output.split("No BOM is loaded").length,
    5,
  );
});
