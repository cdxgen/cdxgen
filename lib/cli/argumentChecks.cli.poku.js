import { spawn } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

import { assert, it } from "poku";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");
const projectDir = realpathSync(
  mkdtempSync(path.join(tmpdir(), "cdxgen-cli-messages-")),
);
const output = path.join(projectDir, "bom.json");
writeFileSync(path.join(projectDir, "requirements.txt"), "six==1.16.0\n");
process.on("exit", () => rmSync(projectDir, { force: true, recursive: true }));

function run(...args) {
  const env = {
    ...process.env,
    CDXGEN_NO_CACHE: "true",
    CDXGEN_NO_PROGRESS: "true",
  };
  delete env.CDXGEN_DEBUG_MODE;
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [path.join(REPO_ROOT, "bin", "cdxgen.js"), ...args],
      { cwd: projectDir, env, stdio: ["ignore", "ignore", "pipe"] },
    );
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stderr }));
  });
}

const SCAN = ["-t", "python", "--no-install-deps", "--no-validate"];

await it("refuses a mistyped option, type and extra path before scanning", async () => {
  const refused = path.join(projectDir, "refused.json");
  const { status, stderr } = await run(
    ...SCAN,
    "-t",
    "pyton",
    "-o",
    refused,
    ".",
    "extra",
    "--ouput",
    "x",
  );
  assert.strictEqual(status, 1, stderr);
  assert.match(stderr, /Unknown option --ouput\. Did you mean --output\?/);
  assert.match(stderr, /Unknown project type 'pyton'.*'python'\?/);
  assert.match(stderr, /takes one path\. Not used: 'extra'\./);
  assert.strictEqual(existsSync(refused), false);
});

await it("does not take the path as the value of an unknown option", async () => {
  const refused = path.join(projectDir, "swallowed.json");
  const { status, stderr } = await run("-o", refused, "--bogus-flag", ".");
  assert.strictEqual(status, 1, stderr);
  assert.match(stderr, /Unknown option --bogus-flag\./);
  assert.strictEqual(existsSync(refused), false);
});

await it("answers a bad --spec-version without the full help", async () => {
  const { status, stderr } = await run("--spec-version", "9", ".");
  assert.strictEqual(status, 1);
  assert.match(stderr, /--spec-version 9 is not supported/);
  assert.ok(stderr.split("\n").length < 8, stderr);
});

await it("names an output directory it cannot create", async () => {
  // A file stands where the directory would go, so this fails for root too.
  const { status, stderr } = await run(
    ...SCAN,
    "-o",
    path.join(projectDir, "requirements.txt", "sub", "bom.json"),
    ".",
  );
  assert.strictEqual(status, 1);
  assert.match(stderr, /cannot create the output directory/);
  assert.doesNotMatch(stderr, /\n\s+at /);
});

await it("keeps the scan lines inside the chosen log format", async () => {
  // The line per scanned path is printed when more than one type is scanned.
  const scan = [...SCAN, "-t", "js"];
  const [json, quiet] = await Promise.all([
    run(...scan, "--log-format", "json", "-o", output, "."),
    run(...scan, "-q", "-o", `${output}.quiet.json`, "."),
  ]);
  assert.strictEqual(json.status, 0, json.stderr);
  const records = json.stderr
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  assert.ok(records.some((record) => /^1 pypi in /.test(record.msg)));
  assert.strictEqual(quiet.stderr, "");
});

await it("explains a rejected Dependency-Track submission", async () => {
  const server = createServer((request, response) => {
    request.resume();
    response.writeHead(403, { "Content-Type": "text/plain" });
    response.end("no permission");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const { status, stderr } = await run(
      ...SCAN,
      "-o",
      output,
      "--server-url",
      `http://127.0.0.1:${server.address().port}`,
      "--api-key",
      "not-a-real-key",
      "--project-name",
      "demo",
      ".",
    );
    assert.strictEqual(status, 1);
    assert.match(
      stderr,
      /not submitted to Dependency-Track: the server answered HTTP 403: no permission/,
    );
    assert.doesNotMatch(stderr, /\n\s+at /);
    assert.doesNotMatch(stderr, /not-a-real-key/);
  } finally {
    server.close();
  }
});

await it("refuses a --golem-mod that go does not have", async () => {
  const refused = path.join(projectDir, "golem-mod.json");
  const { status, stderr } = await run(
    "--golem-mod",
    "all",
    "-o",
    refused,
    ".",
  );
  assert.strictEqual(status, 1, stderr);
  assert.match(stderr, /golem-mod.*"vendor", "readonly", "mod"/);
  assert.strictEqual(existsSync(refused), false);
});
