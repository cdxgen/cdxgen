/**
 * Tests for how the `.import` and `.pqcdiff` commands of cdxi read BOMs: JSON
 * and protobuf files, CycloneDX 1.x and 2.0 documents, and a 2.0 BOM pulled
 * from a registry. Each case starts cdxi and types commands on its standard
 * input.
 */
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, it } from "poku";

import { convertCycloneDxToSpdx } from "../lib/stages/postgen/spdxConverter.js";

const binDir = path.dirname(fileURLToPath(import.meta.url));
const replEntry = path.join(binDir, "repl.js");
const fixtureDir = path.join(binDir, "..", "test", "data", "cbom-pqcdiff");
const activityModule = pathToFileURL(
  path.join(binDir, "..", "lib", "core", "activity.js"),
).href;

const SCRUBBED_ENV = new Set([
  "NODE_OPTIONS",
  "NODE_PATH",
  "HOME",
  "USERPROFILE",
]);

const UNCHANGED = "Added: 0, removed: 0, changed: 0";
const LOST_HYBRID = [
  "Added: 0, removed: 2, changed: 0",
  "- ML-KEM-768",
  "- X25519MLKEM768",
];

// Deno runs a script only through its run subcommand, with permissions.
function runtimeArgs(script) {
  return globalThis.Deno ? ["run", "--allow-all", script] : [script];
}

/**
 * Run a cdxi session in a temporary directory holding the fixtures.
 *
 * @param {string[]} commands Lines typed into the session
 * @param {Object} [opts]
 * @param {Object<string, string>} [opts.files] More files for the directory
 * @param {string[]} [opts.preload] Runtime arguments before the script
 * @param {string[]} [opts.args] Arguments of cdxi
 * @param {Function} [opts.prepare] Called with the directory before the run
 * @returns {{status: number, output: string, diffs: string[][]}} The exit
 *   status, the output, and per comparison its counts and listed assets
 */
function runRepl(commands, opts = {}) {
  const root = mkdtempSync(path.join(tmpdir(), "cdxgen-repl-pqcdiff-"));
  try {
    const home = path.join(root, "home");
    mkdirSync(home);
    for (const name of readdirSync(fixtureDir)) {
      copyFileSync(path.join(fixtureDir, name), path.join(root, name));
    }
    for (const [name, content] of Object.entries(opts.files || {})) {
      writeFileSync(path.join(root, name), content);
    }
    opts.prepare?.(root);
    const env = {};
    for (const [name, value] of Object.entries(process.env)) {
      if (!name.startsWith("CDXGEN_") && !SCRUBBED_ENV.has(name)) {
        env[name] = value;
      } else if (globalThis.Deno) {
        // Deno merges the env option into its own environment, so a variable
        // left out would still reach the child. An empty value hides it.
        env[name] = "";
      }
    }
    env.HOME = home;
    env.USERPROFILE = home;
    env.CDXGEN_REPL_HISTORY = path.join(root, "repl_history");
    const result = spawnSync(
      process.execPath,
      [
        ...(opts.preload || []),
        ...runtimeArgs(replEntry),
        ...(opts.args || []),
      ],
      {
        cwd: root,
        encoding: "utf-8",
        env,
        input: `${commands.join("\n")}\n`,
        timeout: 120000,
      },
    );
    const output = `${result.stdout || ""}${result.stderr || ""}`;
    const diffs = [];
    let current;
    for (const line of `${result.stdout || ""}`.split(/\r?\n/)) {
      const counts = line.indexOf("Added: ");
      if (counts !== -1) {
        current = [line.slice(counts)];
        diffs.push(current);
      } else if (current && /^ {2}[+~-] /.test(line)) {
        current.push(line.trim());
      } else {
        current = undefined;
      }
    }
    return { status: result.status, output, diffs };
  } finally {
    rmSync(root, { force: true, recursive: true, maxRetries: 3 });
  }
}

const fixture = (name) => readFileSync(path.join(fixtureDir, name), "utf-8");

it(".pqcdiff reads a 2.0 comparison file like a 1.7 one", () => {
  const { status, output, diffs } = runRepl([
    ".import hybrid-2.0.json",
    ".pqcdiff hybrid-2.0.json",
    ".pqcdiff hybrid-1.7.json",
    ".import hybrid-1.7.json",
    ".pqcdiff hybrid-2.0.json",
  ]);
  assert.strictEqual(status, 0, output);
  assert.deepStrictEqual(
    diffs,
    [[UNCHANGED], [UNCHANGED], [UNCHANGED]],
    output,
  );
});

it(".pqcdiff shows a lost ML-KEM hybrid as removed for any version pair", () => {
  const { output, diffs } = runRepl([
    ".import classical-1.7.json",
    ".pqcdiff hybrid-1.7.json",
    ".pqcdiff hybrid-2.0.json",
    ".import classical-2.0.json",
    ".pqcdiff hybrid-1.7.json",
    ".pqcdiff hybrid-2.0.json",
  ]);
  assert.deepStrictEqual(
    diffs,
    [LOST_HYBRID, LOST_HYBRID, LOST_HYBRID, LOST_HYBRID],
    output,
  );
});

it(".pqcdiff refuses a file that is not a BOM and prints no counts", () => {
  const { output, diffs } = runRepl(
    [
      ".import hybrid-1.7.json",
      ".pqcdiff object.json",
      ".pqcdiff array.json",
      ".pqcdiff null.json",
      ".pqcdiff spdx.json",
    ],
    {
      files: {
        "object.json": "{}",
        "array.json": "[1]",
        "null.json": "null",
        "spdx.json": JSON.stringify({
          "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
          "@graph": [{ type: "SpdxDocument", spdxId: "urn:example:doc" }],
        }),
      },
    },
  );
  for (const name of ["object", "array", "null"]) {
    assert.ok(
      output.includes(`${name}.json is not a CycloneDX or SPDX BOM`),
      output,
    );
  }
  assert.ok(
    output.includes("spdx.json is an SPDX document without crypto properties"),
    output,
  );
  assert.deepStrictEqual(diffs, [], output);
});

it(".pqcdiff compares with the SPDX export of a CBOM", () => {
  const spdx = (name) =>
    JSON.stringify(convertCycloneDxToSpdx(JSON.parse(fixture(name)), {}));
  const { output, diffs } = runRepl(
    [
      ".import hybrid-1.7.json",
      ".pqcdiff hybrid.spdx.json",
      ".import classical-1.7.json",
      ".pqcdiff hybrid.spdx.json",
    ],
    { files: { "hybrid.spdx.json": spdx("hybrid-1.7.json") } },
  );
  assert.deepStrictEqual(diffs, [[UNCHANGED], LOST_HYBRID], output);
});

it(".import refuses a file that is not a BOM and keeps the loaded one", () => {
  const { output, diffs } = runRepl(
    [
      ".import hybrid-1.7.json",
      ".import object.json",
      ".import null.json",
      ".pqcdiff hybrid-1.7.json",
    ],
    { files: { "object.json": "{}", "null.json": "null" } },
  );
  for (const name of ["object", "null"]) {
    assert.ok(
      output.includes(`${name}.json is not a CycloneDX or SPDX BOM`),
      output,
    );
  }
  assert.deepStrictEqual(diffs, [[UNCHANGED]], output);
});

it(".update reports an error and the session goes on", () => {
  const { status, output } = runRepl(
    [".import empty.json", ".update components[,", ".update"],
    {
      files: {
        "empty.json": JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          version: 1,
        }),
      },
    },
  );
  assert.strictEqual(status, 0, output);
  assert.match(output, /\.update failed: /);
  assert.ok(output.includes("Usage: .update"), output);
  const updated = runRepl([".import empty.json", '.update $|{"version": 2}'], {
    files: {
      "empty.json": JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
      }),
    },
  });
  assert.ok(
    updated.output.includes("BOM updated successfully."),
    updated.output,
  );
});

it(".pqcdiff names the comparison file its read losses belong to", () => {
  const lossy = JSON.parse(fixture("hybrid-2.0.json"));
  lossy.components = [];
  const { output, diffs } = runRepl(
    [".import hybrid-1.7.json", ".pqcdiff lossy.json"],
    { files: { "lossy.json": JSON.stringify(lossy) } },
  );
  assert.match(output, /lossy\.json: CycloneDX 2\.0 input: .*1 loss;/);
  assert.deepStrictEqual(diffs, [[UNCHANGED]], output);
});

await it(".pqcdiff reads a protobuf comparison file", async () => {
  let protobom;
  try {
    protobom = await import("../lib/inventory/protobom.js");
  } catch {
    // The protobuf packages are optional dependencies.
    return;
  }
  const { output, diffs } = runRepl(
    [".import classical-1.7.json", ".pqcdiff hybrid.cdx"],
    {
      prepare: (root) =>
        protobom.writeBinary(
          JSON.parse(fixture("hybrid-1.7.json")),
          path.join(root, "hybrid.cdx"),
        ),
    },
  );
  assert.deepStrictEqual(diffs, [LOST_HYBRID], output);
});

// The registry is answered by a module Node loads before cdxi, which Deno and
// Bun have no equivalent flag for.
it("cdxi reads a 2.0 BOM attached to an image like a 2.0 file", () => {
  if (globalThis.Deno || globalThis.Bun) {
    return;
  }
  const digest = (character) => `sha256:${character.repeat(64)}`;
  const registry = `
import { cdxgenAgent } from ${JSON.stringify(activityModule)};
const bom = ${JSON.stringify(fixture("hybrid-2.0.json"))};
const json = (body) => ({ statusCode: 200, headers: {}, body: JSON.stringify(body) });
cdxgenAgent.get = async (url) => {
  const address = String(url);
  if (address.endsWith("/v2/")) {
    return { statusCode: 200, headers: {}, body: "" };
  }
  if (address.includes("/blobs/")) {
    return { statusCode: 200, headers: {}, body: Buffer.from(bom) };
  }
  if (address.includes("/referrers/")) {
    return json({ manifests: [{ digest: "${digest("b")}", artifactType: "application/vnd.cyclonedx+json" }] });
  }
  const res = json({ layers: [{ digest: "${digest("c")}", mediaType: "application/vnd.cyclonedx+json" }] });
  res.headers["docker-content-digest"] = "${digest("a")}";
  return res;
};
`;
  let preload;
  const moduleDir = mkdtempSync(path.join(tmpdir(), "cdxgen-repl-registry-"));
  try {
    const moduleFile = path.join(moduleDir, "registry.mjs");
    writeFileSync(moduleFile, registry);
    preload = ["--import", pathToFileURL(moduleFile).href];
    const { output, diffs } = runRepl(
      [".pqcdiff hybrid-1.7.json", ".cryptocsv"],
      { preload, args: ["ghcr.io/example/demo:1.0.0"] },
    );
    assert.deepStrictEqual(diffs, [[UNCHANGED]], output);
    assert.ok(output.includes("ML-KEM-768"), output);
  } finally {
    rmSync(moduleDir, { force: true, recursive: true, maxRetries: 3 });
  }
});
