/**
 * `hbom diagnostics --input` summarises a CycloneDX 2.0 HBOM as it does the
 * 1.7 document it was converted from.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, it } from "poku";

import { renderCycloneDx20 } from "../lib/inventory/cyclonedx20.js";

const binDir = path.dirname(fileURLToPath(import.meta.url));
const hbomEntry = path.join(binDir, "hbom.js");

const HBOM = {
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  serialNumber: "urn:uuid:1b671687-395b-41f5-a30f-a58921a69b79",
  version: 1,
  metadata: {
    component: {
      type: "device",
      name: "demo-host",
      "bom-ref": "urn:hbom:host",
      properties: [{ name: "cdx:hbom:architecture", value: "amd64" }],
    },
  },
  properties: [
    { name: "cdx:hbom:platform", value: "linux" },
    {
      name: "cdx:hbom:evidence:commandDiagnostic",
      value: JSON.stringify({
        command: "lsusb",
        id: "usb",
        issue: "missing-command",
      }),
    },
  ],
};

/** The JSON report of the diagnostics command for an HBOM document. */
function diagnose(document) {
  const root = mkdtempSync(path.join(tmpdir(), "cdxgen-hbom-diagnostics-"));
  try {
    const input = path.join(root, "hbom.json");
    writeFileSync(input, JSON.stringify(document));
    const args = globalThis.Deno ? ["run", "--allow-all"] : [];
    const result = spawnSync(
      process.execPath,
      [...args, hbomEntry, "diagnostics", "--input", input, "--json"],
      { cwd: root, encoding: "utf-8", timeout: 120000 },
    );
    assert.strictEqual(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  } finally {
    rmSync(root, { force: true, recursive: true, maxRetries: 3 });
  }
}

it("hbom diagnostics reads a 2.0 HBOM like a 1.7 one", () => {
  const report = diagnose(renderCycloneDx20(HBOM));
  assert.strictEqual(report.metadataName, "demo-host");
  assert.strictEqual(report.architecture, "amd64");
  assert.strictEqual(report.missingCommandCount, 1);
  const plain = diagnose(HBOM);
  for (const key of ["metadataName", "architecture", "missingCommandCount"]) {
    assert.strictEqual(report[key], plain[key], key);
  }
});

it("hbom commands prints only JSON, ignores the allowlist and writes no file", () => {
  const root = mkdtempSync(path.join(tmpdir(), "cdxgen-hbom-commands-"));
  try {
    const args = globalThis.Deno ? ["run", "--allow-all"] : [];
    const run = (extraArgs, env) =>
      spawnSync(process.execPath, [...args, hbomEntry, ...extraArgs], {
        cwd: root,
        encoding: "utf-8",
        env: { ...process.env, ...env },
        timeout: 120000,
      });
    const plain = run(["commands"], {});
    assert.strictEqual(plain.status, 0, plain.stderr);
    const linuxCommands = (stdout) =>
      JSON.parse(stdout)
        .targets.find((target) => target.platform === "linux")
        .commands.map((entry) => entry.command);
    assert.ok(linuxCommands(plain.stdout).includes("lsusb"));

    const flagged = run(
      ["commands", "--dry-run", "--privileged", "--no-command-enrichment"],
      { CDXGEN_ALLOWED_COMMANDS: "git", CDXGEN_DEBUG_MODE: "debug" },
    );
    assert.strictEqual(flagged.status, 0, flagged.stderr);
    // lsusb is not on the allowlist, and stdout parses in debug mode too.
    assert.ok(linuxCommands(flagged.stdout).includes("lsusb"));
    assert.deepStrictEqual(readdirSync(root), []);
  } finally {
    rmSync(root, { force: true, recursive: true, maxRetries: 3 });
  }
});
