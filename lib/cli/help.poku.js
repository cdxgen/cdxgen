import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { parseHelpRequest, renderHelp } from "./help.js";
import { COMMAND_NAMES, describeCommand } from "./options/index.js";
import { HELP_TOPICS } from "./options/topics.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const TOPIC_IDS = new Set(HELP_TOPICS.map((topic) => topic.id));
const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-help-"));
process.on("exit", () => rmSync(workDir, { force: true, recursive: true }));

function run(script, ...args) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [path.join(REPO_ROOT, "bin", script), ...args],
      {
        cwd: workDir,
        env: { ...process.env, CDXGEN_NO_PROGRESS: "true" },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

await describe("option tables", async () => {
  await it("gives every option of every command a topic", () => {
    for (const command of COMMAND_NAMES) {
      const { options } = describeCommand(command);
      assert.ok(Object.keys(options).length, command);
      for (const [name, definition] of Object.entries(options)) {
        assert.ok(TOPIC_IDS.has(definition.topic), `${command} --${name}`);
        assert.ok(definition.description, `${command} --${name}`);
      }
    }
  });

  await it("shows only fitting options for the aliases", () => {
    assert.ok(describeCommand("cdxgen").options.type);
    assert.strictEqual(describeCommand("obom").options.type, undefined);
    assert.strictEqual(describeCommand("cbom").options.server, undefined);
    assert.ok(describeCommand("saasbom").options.evidence);
  });
});

await describe("renderHelp()", async () => {
  await it("fits the short help in 40 lines of 80 columns", () => {
    for (const command of COMMAND_NAMES) {
      const lines = renderHelp(command, {}, { columns: 80 }).text.split("\n");
      assert.ok(lines.length <= 40, `${command}: ${lines.length} lines`);
      for (const line of lines) {
        assert.ok(line.length <= 80, `${command}: ${line}`);
      }
    }
  });

  await it("lists a topic, everything, and the matches of a word", () => {
    const audit = renderHelp("cdxgen", { term: "audit" }).text;
    assert.match(audit, /--bom-audit-categories/);
    assert.doesNotMatch(audit, /--tea-fetch/);
    assert.match(
      renderHelp("cdxgen", { term: "dt" }).text,
      /Dependency-Track options/,
    );
    const all = renderHelp("cdxgen", { term: "all" }).text;
    for (const name of Object.keys(describeCommand("cdxgen").options)) {
      assert.ok(all.includes(`--${name}`), name);
    }
    assert.match(
      renderHelp("cdxgen", { term: "license" }).text,
      /--license-policy/,
    );
  });

  await it("suggests the closest topic for a mistyped one", () => {
    const answer = renderHelp("cdxgen", { term: "adit" });
    assert.strictEqual(answer.found, false);
    assert.match(answer.text, /Did you mean cdxgen --help audit\?/);
  });
});

await describe("parseHelpRequest()", async () => {
  await it("reads the topic and keeps a path apart", () => {
    assert.deepStrictEqual(parseHelpRequest(["-t", "js"]), null);
    assert.deepStrictEqual(parseHelpRequest(["-h"]), {});
    assert.deepStrictEqual(parseHelpRequest(["--help", "tea"]), {
      term: "tea",
    });
    assert.deepStrictEqual(parseHelpRequest(["--help=tea"]), { term: "tea" });
    assert.deepStrictEqual(parseHelpRequest(["--help", "."]), { path: "." });
    assert.deepStrictEqual(parseHelpRequest(["--", "--help"]), null);
  });
});

await describe("the commands", async () => {
  await it("print help for -h without scanning or writing", async () => {
    const answers = await Promise.all(
      [
        "cdxgen.js",
        "obom.js",
        "evinse.js",
        "hbom.js",
        "tracebom.js",
        "audit.js",
        "convert.js",
        "sign.js",
        "validate.js",
        "verify.js",
        "repl.js",
      ].map((script) => run(script, "-h")),
    );
    for (const { status, stdout, stderr } of answers) {
      assert.strictEqual(status, 0, stderr);
      assert.match(stdout, /Usage:/);
    }
    assert.deepStrictEqual(readdirSync(workDir), []);
  });

  await it("say that a path after --help was not scanned", async () => {
    const { status, stdout } = await run("cdxgen.js", "--help", ".");
    assert.strictEqual(status, 0);
    assert.match(stdout, /was not scanned/);
    assert.deepStrictEqual(readdirSync(workDir), []);
  });

  await it("end a mistyped topic with status 1", async () => {
    const { status, stderr } = await run("cdxgen.js", "--help", "sigining");
    assert.strictEqual(status, 1);
    assert.match(stderr, /--help signing/);
  });

  await it("refuse an unknown option in every command", async () => {
    const scripts = [
      "cdxgen.js",
      "evinse.js",
      "hbom.js",
      "tracebom.js",
      "audit.js",
      "convert.js",
      "sign.js",
      "validate.js",
      "verify.js",
      "repl.js",
    ];
    const answers = await Promise.all(
      scripts.map((script) => run(script, "--no-such-option")),
    );
    answers.forEach(({ status, stderr }, index) => {
      assert.strictEqual(status, 1, `${scripts[index]}: ${stderr}`);
      assert.match(stderr, /Unknown option --no-such-option/, scripts[index]);
    });
    assert.deepStrictEqual(readdirSync(workDir), []);
  });

  await it("suggests an option of cdx-audit before asking for --bom", async () => {
    const { status, stderr } = await run("audit.js", "--bomb", "x.json");
    assert.strictEqual(status, 1);
    assert.match(stderr, /Did you mean --bom\?/);
  });

  await it("completes project types and options", async () => {
    const types = await run(
      "cdxgen.js",
      "--get-yargs-completions",
      "cdxgen",
      "-t",
      "jav",
    );
    assert.match(types.stdout, /^java$/m);
    const options = await run(
      "cdxgen.js",
      "--get-yargs-completions",
      "cdxgen",
      "--bom-aud",
    );
    assert.match(options.stdout, /--bom-audit/);
  });
});

await it("keeps the option tables of docs/CLI.md up to date", async () => {
  const status = await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [path.join(REPO_ROOT, "contrib", "gen-cli-docs.mjs"), "--check"],
      { stdio: "inherit" },
    );
    child.on("error", reject);
    child.on("close", resolve);
  });
  assert.strictEqual(status, 0);
});
