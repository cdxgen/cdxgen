// The closing summary of real runs of cdxgen without a terminal.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

const BIN = resolve("bin", "cdxgen.js");
const scratch = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-summary-")));
process.on("exit", () => rmSync(scratch, { recursive: true, force: true }));

const project = join(scratch, "app");
mkdirSync(project);
writeFileSync(
  join(project, "package.json"),
  JSON.stringify({
    name: "app",
    version: "1.0.0",
    dependencies: { left: "1.0.0" },
  }),
);
writeFileSync(
  join(project, "package-lock.json"),
  JSON.stringify({
    name: "app",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: {
      "": { name: "app", version: "1.0.0", dependencies: { left: "1.0.0" } },
      "node_modules/left": {
        version: "1.0.0",
        resolved: "https://registry.npmjs.org/left/-/left-1.0.0.tgz",
        integrity: `sha512-${"A".repeat(86)}==`,
      },
    },
  }),
);
const empty = join(scratch, "empty");
mkdirSync(empty);

function cdxgen(args, env = {}) {
  const runEnv = { ...process.env, CDXGEN_NO_CACHE: "true", ...env };
  delete runEnv.CDXGEN_SECURE_MODE;
  const runtime = process.versions.deno ? ["run", "-A"] : [];
  return spawnSync(process.execPath, [...runtime, BIN, ...args], {
    encoding: "utf-8",
    env: runEnv,
    timeout: 240000,
  });
}

const lastLines = (text, count) => text.trimEnd().split("\n").slice(-count);

await describe("closing summary of a scan", async () => {
  await it("ends a full scan with what was found and where", () => {
    const out = join(scratch, "full.json");
    const run = cdxgen(["-o", out, project]);
    assert.strictEqual(run.status, 0, run.stderr);
    assert.strictEqual(run.stdout, "");
    const tail = lastLines(run.stderr, 4).join("\n");
    assert.match(tail, /components? from 1 ecosystem in /);
    assert.match(tail, /Found: npm 1/);
    assert.ok(tail.includes(`BOM: ${out} (CycloneDX `), tail);
    assert.ok(tail.includes("Next: cdx-validate -i "), tail);
    assert.ok(!run.stderr.includes("\x1b["));
  });

  await it("says what was searched in an empty folder", () => {
    const run = cdxgen(["-o", join(scratch, "empty.json"), empty]);
    assert.strictEqual(run.status, 0, run.stderr);
    assert.match(run.stderr, /No components found in /);
    assert.match(run.stderr, /Searched: .*empty for JavaScript, /);
  });

  await it("covers a single type and two types", () => {
    for (const type of ["js", "js,py"]) {
      const run = cdxgen([
        "-t",
        type,
        "-o",
        join(scratch, "typed.json"),
        project,
      ]);
      assert.strictEqual(run.status, 0, run.stderr);
      assert.match(run.stderr, /Found: npm 1/);
    }
  });

  await it("reports a failed build as partial and exits 0", () => {
    if (process.platform === "win32") {
      console.log("The stand-in go command is a shell script.");
      return;
    }
    const tools = join(scratch, "tools");
    mkdirSync(tools);
    writeFileSync(join(tools, "go"), "#!/bin/sh\nexit 1\n");
    chmodSync(join(tools, "go"), 0o755);
    const module = join(scratch, "module");
    mkdirSync(module);
    writeFileSync(
      join(module, "go.mod"),
      "module x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n",
    );
    const run = cdxgen(
      ["-t", "go", "--no-install-deps", "-o", join(scratch, "go.json"), module],
      { PATH: `${tools}${delimiter}${process.env.PATH}` },
    );
    assert.strictEqual(run.status, 0, run.stderr);
    assert.match(run.stderr, /Partial result: /);
    assert.match(run.stderr, /Note \(error\): Go: /);
    assert.match(run.stderr, /Next: cdxgen -t go --install-deps /);
  });

  await it("prints nothing under --quiet", () => {
    const run = cdxgen(["-q", "-o", join(scratch, "quiet.json"), project]);
    assert.strictEqual(run.status, 0, run.stderr);
    assert.doesNotMatch(run.stderr, /Found:|BOM:|Next:/);
  });

  await it("keeps standard output to the BOM", () => {
    const run = cdxgen(["-t", "js", "-o", "-", project]);
    assert.strictEqual(run.status, 0, run.stderr);
    assert.strictEqual(JSON.parse(run.stdout).bomFormat, "CycloneDX");
    assert.match(run.stderr, /BOM: standard output/);
  });

  await it("writes events and one summary record as JSON", () => {
    const out = join(scratch, "json.json");
    const run = cdxgen([
      "-t",
      "js",
      "--log-format",
      "json",
      "-o",
      out,
      project,
    ]);
    assert.strictEqual(run.status, 0, run.stderr);
    const records = run.stderr
      .split("\n")
      .filter((line) => line.startsWith("{"))
      .map((line) => JSON.parse(line));
    const written = records.find((record) => record.event === "bom.written");
    assert.strictEqual(written.path, out);
    assert.strictEqual(written.outcome, "ok");
    assert.strictEqual(records.at(-1).event, "run.summary");
  });

  await it("keeps one line per event in plain mode", () => {
    const run = cdxgen([
      "-t",
      "js",
      "--plain",
      "-o",
      join(scratch, "plain.json"),
      project,
    ]);
    assert.strictEqual(run.status, 0, run.stderr);
    assert.match(run.stderr, /Found: npm 1/);
    assert.ok(!run.stderr.includes("\x1b["));
  });
});
