/**
 * evinse, cdx-audit, cdx-validate and cdx-verify in a pseudo-terminal, with an
 * input they accept and one they do not.
 */
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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

const root = new URL("../../", import.meta.url);
const script = (name) => fileURLToPath(new URL(`bin/${name}.js`, root));

function library(index, extra = {}) {
  const purl = `pkg:npm/pkg-${index}@1.0.0`;
  return {
    type: "library",
    name: `pkg-${index}`,
    version: "1.0.0",
    purl,
    "bom-ref": purl,
    ...extra,
  };
}

function bom(components) {
  return JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    metadata: {
      timestamp: "2026-01-01T00:00:00Z",
      tools: {
        components: [{ type: "application", name: "cdxgen", "bom-ref": "t" }],
      },
      component: { type: "application", name: "app", "bom-ref": "app" },
    },
    components,
  });
}

function writeFixtures(dir) {
  const file = (name, content) => writeFileSync(join(dir, name), content);
  file(
    "large.json",
    bom(
      Array.from({ length: 6000 }, (_, index) =>
        library(index, {
          properties: [
            { name: "cdx:npm:hasInstallScript", value: "true" },
            { name: "cdx:npm:nameMismatchError", value: "x" },
          ],
        }),
      ),
    ),
  );
  file("clean.json", bom([library(0)]));
  file(
    "used.json",
    bom([
      library(0, { evidence: { occurrences: [{ location: "index.js#1" }] } }),
      library(1),
    ]),
  );
  file("index.js", 'require("pkg-0");\n');
  const keys = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  file("public.pem", keys.publicKey);
  file("private.pem", keys.privateKey);
  // Stands in for atom: it writes empty slices, or fails when asked to.
  file(
    "atom.sh",
    `#!/bin/sh
[ "$FAIL_ATOM" = 1 ] && exit 2
while [ $# -gt 0 ]; do
  [ "$1" = "--slice-outfile" ] && printf '{}' > "$2"
  shift
done
`,
  );
  chmodSync(join(dir, "atom.sh"), 0o755);
}

async function main() {
  if (!recorderAvailable()) {
    console.log("Recorded terminal tests need python3 with pty support.");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-judge-"));
  let runs = 0;

  async function run(name, args, { columns, rows = 30, env = {} }) {
    const size = { columns, rows };
    // A directory of its own, so that no run reuses the slices of another.
    runs += 1;
    const cwd = mkdtempSync(join(dir, `run-${runs}-`));
    const recording = await record(
      process.execPath,
      runtimeArgs(script(name), args),
      { ...size, env: terminalEnv(cwd, env), cwd },
    );
    const screen = finalScreen(recording.chunks, size);
    assert.strictEqual(recording.timedOut, false, `${name} did not finish`);
    assert.deepStrictEqual(screen.unknown, []);
    assert.strictEqual(cursorHiddenAtEnd(recording.chunks), false);
    return {
      status: recording.status,
      visible: screen.rows().join("\n"),
      text: screen.text(),
      scrolled: screen.scrollback().length,
    };
  }

  try {
    writeFixtures(dir);
    const at = (name) => join(dir, name);
    const signed = await run(
      "sign",
      [
        "-i",
        at("clean.json"),
        "-o",
        at("signed.json"),
        "-k",
        at("private.pem"),
        "-a",
        "Ed25519",
      ],
      { columns: 100 },
    );
    assert.strictEqual(signed.status, 0, signed.text);

    for (const columns of [80, 100]) {
      await describe(`at ${columns} columns`, async () => {
        await it("cdx-validate keeps verdict and findings of 6000 components on one screen", async () => {
          const result = await run("validate", ["-i", at("large.json")], {
            columns,
          });
          assert.strictEqual(result.status, 3, result.text);
          assert.strictEqual(result.scrolled, 0, result.text);
          assert.match(result.visible, /^✖ Failed: Rule /);
          assert.match(result.visible, /schemaValid=true deepValid=true/);
          assert.match(result.visible, /6,000 components: pkg:npm/);
          assert.match(result.visible, /high \d+/);
        });

        await it("cdx-audit keeps verdict and findings of 6000 components on one screen", async () => {
          const result = await run(
            "audit",
            ["--bom", at("large.json"), "--direct-bom-audit"],
            { columns },
          );
          assert.strictEqual(result.status, 3, result.text);
          assert.strictEqual(result.scrolled, 0, result.text);
          assert.match(result.visible, /^✖ Failed: 6000 findings at high/);
          assert.match(result.visible, /INT-002/);
          assert.match(result.visible, /6,000 components/);
        });

        await it("cdx-audit passes a clean BOM", async () => {
          const result = await run(
            "audit",
            ["--bom", at("clean.json"), "--direct-bom-audit"],
            { columns },
          );
          assert.strictEqual(result.status, 0, result.text);
          assert.match(result.text, /✔ Passed: nothing at or above high/);
        });

        await it("cdx-validate and cdx-audit name a BOM they cannot read", async () => {
          const validated = await run("validate", ["-i", at("none.json")], {
            columns,
          });
          assert.strictEqual(validated.status, 1);
          assert.match(validated.text, /CDX1150/);
          const audited = await run("audit", ["--bom", at("none.json")], {
            columns,
          });
          assert.strictEqual(audited.status, 1);
          assert.match(audited.text, /CDX1153/);
          assert.match(audited.text, /✖ Not audited/);
        });

        await it("cdx-verify begins and ends with the verdict", async () => {
          const good = await run(
            "verify",
            ["-i", at("signed.json"), "--public-key", at("public.pem")],
            { columns },
          );
          assert.strictEqual(good.status, 0, good.text);
          assert.match(good.text, /^✔ Verified\n✓ Signature is valid!/);
          assert.match(good.text, /✔ Verified: the signatures match the key$/);
          const bad = await run(
            "verify",
            ["-i", at("clean.json"), "--public-key", at("public.pem")],
            { columns },
          );
          assert.strictEqual(bad.status, 1, bad.text);
          assert.match(bad.text, /^✖ Not verified: /);
          assert.match(bad.text, /\n✖ Not verified: [^✔]*$/);
        });

        await it("evinse ends with a different summary for each result", async () => {
          const evinse = (input, env = {}) =>
            run(
              "evinse",
              ["-i", at(input), "-o", at("out.json"), "-l", "js", dir],
              { columns, env: { ATOM_CMD: at("atom.sh"), ...env } },
            );
          const used = await evinse("used.json");
          assert.strictEqual(used.status, 0, used.text);
          assert.match(used.text, /Slicing usages with atom/);
          assert.match(used.text, /Evidence of use for 1 of 2 components/);
          assert.match(used.text, /with evidence 1/);
          assert.ok(!used.text.includes("███████╗"), "no banner");
          const none = await evinse("clean.json");
          assert.strictEqual(none.status, 0, none.text);
          assert.match(none.text, /No evidence of use for 1 component:/);
          assert.match(none.text, /CDX1950/);
          const failed = await evinse("clean.json", { FAIL_ATOM: "1" });
          assert.strictEqual(failed.status, 0, failed.text);
          assert.match(failed.text, /✖ No evidence of use: atom failed/);
          assert.match(failed.text, /CDX1903/);
        });
      });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

await main();
