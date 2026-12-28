import { spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { afterEach, assert, describe, it } from "poku";

// A repository-mode purl without a version must keep producing a valid
// BOM: the scan keeps the identity its manifests describe, since the
// version a versionless purl names is the one the repository published.
// The registry and the clone are answered locally, so the CLI runs
// without a network.

import { spawnSync } from "node:child_process";

const CDXGEN = path.resolve(
  import.meta.dirname,
  "..",
  "..",
  "bin",
  "cdxgen.js",
);

const gitSync = (args) => spawnSync("git", args, { encoding: "utf-8" });

// The CLI subprocess asks the local registry this test serves, so the
// spawn must be asynchronous: a synchronous spawn would block this
// process's event loop and the server with it, deadlocking both.
const runCdxgenAsync = (args, cwd, env) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, args, { cwd, env });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => child.kill("SIGKILL"), 300000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code, stdout, stderr });
    });
  });

// The CLI subprocess asks the local registry this test serves, so the
const GIT_IDENTITY = [
  "-c",
  "user.email=test@example.invalid",
  "-c",
  "user.name=test",
];

const buildGitFixture = (fixtureDir, files) => {
  mkdirSync(fixtureDir, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(fixtureDir, name)), { recursive: true });
    writeFileSync(path.join(fixtureDir, name), content, "utf-8");
  }
  const init = gitSync(["init", "-b", "main", fixtureDir]);
  assert.strictEqual(init.status, 0, init.stderr);
  const add = gitSync(["-C", fixtureDir, "add", "."]);
  assert.strictEqual(add.status, 0, add.stderr);
  const commit = gitSync([
    ...GIT_IDENTITY,
    "-C",
    fixtureDir,
    "commit",
    "-m",
    "fixture",
  ]);
  assert.strictEqual(commit.status, 0, commit.stderr);
  return fixtureDir;
};

const fixtureRoot = mkdtempSync(
  path.join(tmpdir(), "cdxgen-purl-repo-fixture-"),
);
// A monorepo shape: the package the purl names lives in a subdirectory,
// so the run narrows the scan to it and must still clean the clone root.
const npmFixture = buildGitFixture(
  path.join(fixtureRoot, "fixtures", "demo-lib-repo"),
  {
    "package.json": JSON.stringify({
      name: "demo-lib-monorepo",
      private: true,
    }),
    "packages/demo-lib/package.json": JSON.stringify({
      name: "demo-lib",
      version: "1.2.3",
      description: "Fixture package for the repository-mode purl tests",
    }),
    "packages/demo-lib/index.js": "export const answer = 42;\n",
  },
);
const pypiFixture = buildGitFixture(
  path.join(fixtureRoot, "fixtures", "pyjwt-demo-repo"),
  {
    "pyproject.toml": [
      "[project]",
      'name = "pyjwt-demo"',
      'version = "2.1.0"',
      'description = "Fixture project for the repository-mode purl tests"',
    ].join("\n"),
  },
);
const runDir = mkdtempSync(path.join(tmpdir(), "cdxgen-purl-repo-run-"));
// The clones of this run only, so that another test run on the same machine
// cannot add or remove one between the two listings below.
const cloneTempDir = path.join(runDir, "tmp");
mkdirSync(cloneTempDir);

// The local registry answers the npm and PyPI lookups with repository
// URLs that point at the local fixtures.
const server = createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  if (req.url === "/demo-lib") {
    res.end(
      JSON.stringify({
        name: "demo-lib",
        repository: { url: `git+${pathToFileURL(npmFixture).href}` },
      }),
    );
    return;
  }
  if (req.url === "/pyjwt-demo/json") {
    res.end(
      JSON.stringify({
        info: {
          project_urls: { Homepage: `git+${pathToFileURL(pypiFixture).href}` },
        },
      }),
    );
    return;
  }
  res.end("{}");
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const runCdxgen = (purl, projectType, outputName) => {
  const env = {
    ...process.env,
    CDXGEN_NO_CACHE: "true",
    CDXGEN_TEMP_DIR: cloneTempDir,
    CDXGEN_FETCH_CONCURRENCY: "2",
    GIT_ALLOW_PROTOCOL: "https:git:ssh:file",
    NPM_URL: `http://127.0.0.1:${server.address().port}/`,
    PYPI_URL: `http://127.0.0.1:${server.address().port}/`,
  };
  for (const name of ["CDXGEN_DEBUG_MODE", "CDXGEN_DRY_RUN", "CDXGEN_TYPE"]) {
    delete env[name];
  }
  return runCdxgenAsync(
    [
      CDXGEN,
      purl,
      "--purl-source",
      "repo",
      "-t",
      projectType,
      "--no-install-deps",
      "-o",
      path.join(runDir, outputName),
    ],
    runDir,
    env,
  );
};

describe("repository-mode purl sources without a version", () => {
  // The local registry keeps the event loop alive, so it is closed as
  // soon as the last test of this file has finished; the exit handler
  // below would never run otherwise.
  let finished = 0;
  afterEach(() => {
    finished += 1;
    if (finished >= 2) {
      server.close();
    }
  });

  it("keeps the resolved identity for pkg:npm/demo-lib", async () => {
    // The clone lands directly under the temp directory, named after the last
    // segment of the repository URL, and the narrowed scan must leave no
    // trace of it.
    const cloneDirsBefore = readdirSync(cloneTempDir).filter((entry) =>
      entry.startsWith("demo-lib-repo"),
    );
    const result = await runCdxgen("pkg:npm/demo-lib", "js", "npm.json");

    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`);
    assert.ok(
      !`${result.stdout}${result.stderr}`.includes("schema validation failed"),
    );
    const bom = JSON.parse(
      readFileSync(path.join(runDir, "npm.json"), "utf-8"),
    );
    assert.strictEqual(bom.metadata.component.name, "demo-lib");
    assert.strictEqual(
      bom.metadata.component.version,
      "1.2.3",
      "the version the repository published decides, as before",
    );
    assert.strictEqual(bom.metadata.component.purl, "pkg:npm/demo-lib@1.2.3");
    const cloneDirsAfter = readdirSync(cloneTempDir).filter((entry) =>
      entry.startsWith("demo-lib-repo"),
    );
    assert.deepStrictEqual(
      cloneDirsAfter,
      cloneDirsBefore,
      "the clone root is removed after a narrowed scan",
    );
  });

  it("keeps the resolved identity for pkg:pypi/pyjwt-demo", async () => {
    const result = await runCdxgen(
      "pkg:pypi/pyjwt-demo",
      "python",
      "pypi.json",
    );

    assert.strictEqual(result.status, 0, `${result.stdout}\n${result.stderr}`);
    assert.ok(
      !`${result.stdout}${result.stderr}`.includes("schema validation failed"),
    );
    const bom = JSON.parse(
      readFileSync(path.join(runDir, "pypi.json"), "utf-8"),
    );
    assert.strictEqual(bom.metadata.component.name, "pyjwt-demo");
    assert.strictEqual(bom.metadata.component.version, "2.1.0");
    assert.strictEqual(
      bom.metadata.component.purl,
      "pkg:pypi/pyjwt-demo@2.1.0",
    );
  });
});

// Poku runs the tests of a file concurrently, so the server and the
// directories are closed and cleaned at process exit rather than in a
// test that would race the scans running beside it.
process.once("exit", () => {
  server.close();
  for (const dir of [runDir, fixtureRoot]) {
    if (existsSync(dir)) {
      rmSync(dir, {
        recursive: true,
        force: true,
        maxRetries: 5,
        retryDelay: 100,
      });
    }
  }
});
