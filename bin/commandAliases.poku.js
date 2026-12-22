/**
 * Every command alias has to keep its defaults when the file package.json maps
 * it to is run by its own path, which is what the shims of npm on Windows and
 * of pnpm do. The command name is lost there if two commands share a file.
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

const repoRoot = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const { bin } = JSON.parse(
  readFileSync(path.join(repoRoot, "package.json"), "utf8"),
);
// The space checks that nothing on the way splits a path.
const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen alias "));
process.on("exit", () =>
  rmSync(workDir, { recursive: true, force: true, maxRetries: 3 }),
);

const jsProject = path.join(workDir, "js");
mkdirSync(jsProject);
writeFileSync(
  path.join(jsProject, "index.js"),
  'require("node:crypto").createHash("md5").update("x").digest("hex");\n',
);
writeFileSync(
  path.join(jsProject, "package.json"),
  '{"name":"alias-fixture","version":"1.0.0"}\n',
);
const aiProject = path.join(workDir, "ai");
mkdirSync(aiProject);
writeFileSync(path.join(aiProject, "Modelfile"), "FROM llama3\n");

/**
 * Run a command the way a shim does: the runtime, then the target file.
 *
 * @param {string} command Command name in package.json
 * @param {string[]} args Arguments
 * @returns {{dir: string, output: string}} Directory it ran in, and its output
 */
function run(command, args) {
  return runFile(path.join(repoRoot, bin[command]), args);
}

/**
 * Run a script with the runtime of this test, in a directory of its own.
 *
 * @param {string} file Script
 * @param {string[]} args Arguments
 * @returns {{dir: string, output: string}} Directory it ran in, and its output
 */
function runFile(file, args) {
  const dir = mkdtempSync(path.join(workDir, "run-"));
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !key.startsWith("CDXGEN_")),
  );
  const result = spawnSync(process.execPath, [file, ...args], {
    cwd: dir,
    encoding: "utf8",
    env: { ...env, CDXGEN_NO_CACHE: "true", CDXGEN_THINK_MODE: "true" },
    maxBuffer: 32 * 1024 * 1024,
  });
  assert.strictEqual(result.status, 0, result.stderr);
  return { dir, output: `${result.stdout}${result.stderr}` };
}

const scanArgs = ["--no-install-deps", "--no-validate", "-o", "bom.json"];
const readBom = (dir, name = "bom.json") =>
  JSON.parse(readFileSync(path.join(dir, name), "utf8"));
const componentTypes = ({ dir }) =>
  (readBom(dir).components || []).map((component) => component.type);

describe("command aliases", () => {
  it("recognises an alias whatever the case of its file name", () => {
    const entry = path.join(repoRoot, "lib", "core", "invocation.js");
    const cli = path.join(repoRoot, "bin", "cdxgen.js");
    const script = path.join(workDir, "upper.mjs");
    writeFileSync(
      script,
      `import { setCommandName } from ${JSON.stringify(pathToFileURL(entry).href)};
setCommandName("C:\\\\Tools\\\\OBOM.EXE");
await import(${JSON.stringify(pathToFileURL(cli).href)});
`,
    );
    const { output } = runFile(script, ["--dry-run", jsProject]);
    assert.match(output, /focus on a single type, 'os'/);
  });

  it("never maps two commands to one file", () => {
    const targets = Object.values(bin);
    assert.strictEqual(new Set(targets).size, targets.length);
  });

  it("shows each alias its own name in --help", () => {
    for (const command of ["aibom", "cbom", "obom", "saasbom", "spdxgen"]) {
      const { output } = run(command, ["--help"]);
      assert.ok(output.includes(`${command} -t java .`), command);
    }
  });

  it("collects cryptographic assets as cbom, and not as cdxgen", () => {
    const args = [...scanArgs, "--no-include-formulation", jsProject];
    assert.ok(
      componentTypes(run("cbom", args)).includes("cryptographic-asset"),
    );
    assert.ok(
      !componentTypes(run("cdxgen", args)).includes("cryptographic-asset"),
    );
  });

  it("inventories models as aibom, and not as cdxgen", () => {
    const args = [...scanArgs, aiProject];
    assert.ok(
      componentTypes(run("aibom", args)).includes("machine-learning-model"),
    );
    assert.ok(
      !componentTypes(run("cdxgen", args)).includes("machine-learning-model"),
    );
  });

  it("exports SPDX as spdxgen", () => {
    const { dir } = run("spdxgen", [...scanArgs, jsProject]);
    assert.ok(readBom(dir, "bom.spdx.json")["@graph"]);
    assert.ok(!existsSync(path.join(dir, "bom.json")));
  });

  // A dry run reports what would have run, without atom or osquery.
  it("collects evidence as saasbom, and not as cdxgen", () => {
    const args = ["--dry-run", jsProject];
    const skipsEvidence = /Dry run mode skips evidence/;
    assert.match(run("saasbom", args).output, skipsEvidence);
    assert.doesNotMatch(run("cdxgen", args).output, skipsEvidence);
  });

  it("scans the operating system as obom, and not as cdxgen", () => {
    const args = ["--dry-run", jsProject];
    const osOnly = /focus on a single type, 'os'/;
    assert.match(run("obom", args).output, osOnly);
    assert.doesNotMatch(run("cdxgen", args).output, osOnly);
  });
});
