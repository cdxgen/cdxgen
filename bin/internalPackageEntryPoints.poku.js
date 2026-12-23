// Every way of running cdxgen has the pre-flight of package tools registered,
// writes the egress report and applies the exit status of `strict`.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, it } from "poku";

const moduleUrl = (path) => pathToFileURL(resolve(path)).href;
const root = mkdtempSync(join(tmpdir(), "cdxgen-entry-"));
const home = join(root, "home");
mkdirSync(home);
process.on("exit", () => rmSync(root, { recursive: true, force: true }));

const baseEnv = Object.fromEntries(
  Object.entries(process.env).filter(
    ([name]) => !/^(CDXGEN_|NODE_OPTIONS$|FETCH_LICENSE$)/.test(name),
  ),
);
Object.assign(baseEnv, {
  HOME: home,
  USERPROFILE: home,
  CDXGEN_NO_RUST: "true",
});

// At exit, ask for a pre-flight under the environment's policy: a process that
// never imported the checks answers that there is none.
const probe = join(root, "probe.mjs");
writeFileSync(
  probe,
  `import { preflightCommand } from "${moduleUrl("lib/core/packageTools.js")}";
process.on("exit", () => {
  process.env.CDXGEN_INTERNAL_PACKAGE_PREFIX = "cdxcanary-";
  preflightCommand("npm", ["install"], { cwd: ${JSON.stringify(home)} });
  console.error("probe ran");
});
`,
);

function node(args, { env = {}, input } = {}) {
  return spawnSync(process.execPath, args, {
    encoding: "utf-8",
    env: { ...baseEnv, ...env },
    input,
    timeout: 120_000,
  });
}

function probed(args, input) {
  const result = node(["--import", pathToFileURL(probe).href, ...args], {
    input,
  });
  assert.ok(result.stderr.includes("probe ran"), result.stderr);
  return !result.stderr.includes("it has no pre-flight check");
}

it("sees a process without the pre-flight checks", () => {
  const script = join(root, "empty.mjs");
  writeFileSync(script, "");
  assert.strictEqual(probed([script]), false);
});

for (const bin of [
  "cdxgen",
  "cdxgen-secure",
  "aibom",
  "cbom",
  "obom",
  "saasbom",
  "spdxgen",
  "evinse",
  "audit",
  "hbom",
  "tracebom",
]) {
  it(`registers the pre-flight checks in bin/${bin}.js`, () => {
    assert.ok(probed([join("bin", `${bin}.js`), "--version"]));
  });
}

it("registers the pre-flight checks in the REPL", () => {
  assert.ok(probed([join("bin", "repl.js")], ".exit\n"));
});

for (const library of [
  "lib/cli/index.js",
  "lib/evinser/evinser.js",
  "lib/audit/index.js",
  "lib/server/server.js",
]) {
  it(`registers the pre-flight checks for users of ${library}`, () => {
    const script = join(root, "import.mjs");
    writeFileSync(script, `await import("${moduleUrl(library)}");\n`);
    assert.ok(probed([script]));
  });
}

// An npm that records what it was asked, in place of the real one.
const stubs = join(root, "stubs");
const calls = join(root, "npm.calls");
mkdirSync(stubs);
writeFileSync(
  join(stubs, "npm"),
  `#!/bin/sh
echo "$1" >> "${calls}"
case "$1" in --version) echo 10.0.0;; config) echo "{}";; esac
`,
);
chmodSync(join(stubs, "npm"), 0o755);

function project(name) {
  const dir = mkdtempSync(join(root, `${name}-`));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({
      name: "app",
      version: "1.0.0",
      dependencies: { "cdxcanary-a": "1.0.0" },
    }),
  );
  return dir;
}

function scan(extraArgs, env = {}) {
  rmSync(calls, { force: true });
  const dir = project("scan");
  const report = join(dir, "..", "egress.json");
  rmSync(report, { force: true });
  const result = node(
    [
      "bin/cdxgen.js",
      "-t",
      "js",
      dir,
      "-o",
      join(dir, "bom.json"),
      "--egress-report",
      report,
      ...extraArgs,
    ],
    { env: { PATH: `${stubs}${delimiter}${baseEnv.PATH}`, ...env } },
  );
  return {
    result,
    bom: existsSync(join(dir, "bom.json")),
    installed:
      existsSync(calls) && readFileSync(calls, "utf-8").includes("install"),
    report: existsSync(report)
      ? JSON.parse(readFileSync(report, "utf-8"))
      : undefined,
  };
}

const strictArgs = [
  "--internal-package-prefix",
  "cdxcanary-",
  "--internal-package-policy",
  "strict",
];

it("exits 6 after writing the BOM when strict skips a tool", () => {
  // The stand-in for npm is a shell script.
  if (process.platform === "win32") {
    return;
  }
  const control = scan([]);
  assert.strictEqual(control.result.status, 0, control.result.stderr);
  assert.ok(control.installed, "the control did not run npm install");
  assert.strictEqual(control.report.policy.active, false);
  assert.ok(!control.result.stderr.includes("Internal packages"));

  const strict = scan(strictArgs);
  assert.strictEqual(strict.result.status, 6, strict.result.stderr);
  assert.strictEqual(strict.installed, false);
  assert.ok(strict.bom);
  assert.strictEqual(strict.report.exitCode, 6);
  assert.strictEqual(strict.report.tools[0].tool, "npm");
  assert.ok(!JSON.stringify(strict.report).includes("cdxcanary"));
  assert.match(strict.result.stderr, /Internal package policy strict/);

  const safe = scan(strictArgs.slice(0, 2));
  assert.strictEqual(safe.result.status, 0, safe.result.stderr);
  assert.strictEqual(safe.installed, false);
});

it("writes the egress report of a run that fails", () => {
  const report = join(root, "failed.json");
  const result = node([
    "bin/cdxgen.js",
    join(root, "not-there"),
    "--egress-report",
    report,
  ]);
  assert.strictEqual(result.status, 1, result.stderr);
  assert.strictEqual(JSON.parse(readFileSync(report, "utf-8")).exitCode, 1);
});

it("takes the options and the variables in evinse and cdx-audit", () => {
  const input = join(root, "input.json");
  writeFileSync(
    input,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: {},
      components: [],
    }),
  );
  const commands = {
    evinse: [
      "bin/evinse.js",
      "-i",
      input,
      "-o",
      join(root, "evinse.json"),
      "-l",
      "js",
      project("evinse"),
    ],
    "cdx-audit": [
      "bin/audit.js",
      "--bom",
      input,
      "--direct-bom-audit",
      "--offline",
    ],
  };
  for (const [command, args] of Object.entries(commands)) {
    const report = join(root, `${command}.json`);
    const result = node(
      [
        ...args,
        "--internal-package-prefix",
        "cdxcanary-",
        "--egress-report",
        report,
      ],
      { env: { CDXGEN_INTERNAL_PACKAGE_PREFIX: "@cdxcanary/" } },
    );
    assert.ok(existsSync(report), `${command}: ${result.stderr}`);
    const written = JSON.parse(readFileSync(report, "utf-8"));
    assert.strictEqual(written.command, command);
    assert.strictEqual(written.policy.patternCounts.operator, 2, command);
  }
});

it("stops on an invalid pattern without showing it", () => {
  for (const bin of ["cdxgen", "evinse", "audit", "verify"]) {
    const result = node([join("bin", `${bin}.js`), "--bom", "x.json"], {
      env: { CDXGEN_INTERNAL_PACKAGE_PREFIX: "pkg:npm/@cdxcanary/a@1" },
    });
    assert.strictEqual(result.status, 1, `${bin}: ${result.stderr}`);
    assert.ok(!result.stderr.includes("cdxcanary"), result.stderr);
  }
});
