import process from "node:process";

import { assert, describe, it } from "poku";

import "./go.js";
import { helpStub, preflight, writeFiles } from "./nativeTestKit.poku.js";

const run = (options) => preflight("go", ["list", "-deps", "./..."], options);

const globs = (value) => String(value ?? "").split(",");

describe("go pre-flight", () => {
  it("adds the internal patterns to all three variables", () => {
    const { verdict, env } = run({ patterns: "git.corp.invalid/org" });
    assert.strictEqual(verdict, "made-safe");
    for (const name of ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"]) {
      assert.ok(globs(env[name]).some((glob) => glob.startsWith("git.corp")));
    }
  });

  it("loses nothing for a user who only sets GOPRIVATE", () => {
    const { verdict, env } = run({
      patterns: [],
      env: { GOPRIVATE: "cdxcanary.invalid", GOENV: "off" },
    });
    // The only patterns of this run are the ones GOPRIVATE holds.
    assert.strictEqual(verdict, "safe");
    assert.strictEqual(env.GOPRIVATE, "cdxcanary.invalid");
    assert.strictEqual(env.GONOPROXY, "cdxcanary.invalid");
    assert.strictEqual(env.GONOSUMDB, "cdxcanary.invalid");
  });

  it("keeps a trusted proxy serving internal modules", () => {
    const { env } = run({
      env: {
        GOENV: "off",
        GOPROXY: "https://registry.corp.invalid/go,off",
        GOPRIVATE: "cdxcanary.invalid",
        GONOPROXY: "none",
      },
    });
    assert.strictEqual(env.GONOPROXY, "none");
    assert.ok(globs(env.GONOSUMDB).includes("cdxcanary.invalid"));
  });

  it("widens GONOPROXY when any proxy of the list is not trusted", () => {
    const { verdict, env } = run({
      env: {
        GOENV: "off",
        GOPROXY: "https://registry.corp.invalid/go|https://proxy.golang.org",
        GOPRIVATE: "cdxcanary.invalid",
        GONOPROXY: "none",
      },
    });
    assert.strictEqual(verdict, "made-safe");
    assert.ok(globs(env.GONOPROXY).includes("cdxcanary.invalid"));
  });

  it("merges the file of go env -w", () => {
    const file = "file.goenv";
    const result = preflight("go", ["mod", "graph"], {
      env: { GOENV: file },
    });
    // A relative GOENV that does not exist is no file.
    assert.strictEqual(result.verdict, "made-safe");

    const written = run({
      env: { GOENV: `${result.home}/go.env` },
    });
    assert.strictEqual(written.verdict, "made-safe");
    writeFiles(result.home, {
      "go.env":
        "GOPRIVATE=other.corp.invalid\nGOPROXY=https://registry.corp.invalid/go\n",
    });
    const merged = run({ env: { GOENV: `${result.home}/go.env` } });
    assert.ok(globs(merged.env.GOPRIVATE).includes("other.corp.invalid"));
    assert.ok(globs(merged.env.GONOSUMDB).includes("other.corp.invalid"));
    // The proxy of the file is trusted, and the file still provides it.
    assert.strictEqual(merged.env.GOPROXY, undefined);
    assert.ok(!globs(merged.env.GONOPROXY).includes("cdxcanary*"));
  });

  it("reads a relative GOENV from the directory go runs in", () => {
    const { env } = preflight("go", ["mod", "graph"], {
      project: { "go.env": "GOPRIVATE=other.corp.invalid\n" },
      env: { GOENV: "go.env" },
    });
    assert.ok(globs(env.GOPRIVATE).includes("other.corp.invalid"));
  });

  it("is unsafe when the file of go env -w cannot be read", () => {
    // A directory where the file should be.
    const { verdict } = run({ env: { GOENV: process.cwd() } });
    assert.strictEqual(verdict, "unsafe");
  });

  it("makes every module private for a leading wildcard", () => {
    const { verdict, env } = run({
      patterns: "*cdxcanary*",
      env: { GOENV: "off" },
    });
    assert.strictEqual(verdict, "made-safe");
    assert.ok(globs(env.GOPRIVATE).includes("*"));
  });
});

describe("golem pre-flight", () => {
  if (process.platform === "win32") {
    return;
  }
  // A proxy list that the added variables cannot keep the module away from
  // does not exist, so the Go check is made to fail on a file it cannot read.
  const env = { GOENV: process.cwd() };
  const args = ["analyze", "--dir", "."];

  it("goes offline when the binary documents the switch", () => {
    const tool = helpStub("golem", "  -offline\n    \tmake no network request");
    const outcome = preflight(tool, args, { env });
    assert.strictEqual(outcome.verdict, "made-safe");
    assert.deepStrictEqual(outcome.args, [...args, "--offline"]);
  });

  it("does not add the switch to --mod mod, which golem rejects", () => {
    const tool = helpStub("golem", "  -offline\n    \tmake no network request");
    const run = (mode) =>
      preflight(tool, [...args, "--mod", mode], { env }).verdict;
    assert.strictEqual(run("mod"), "unsafe");
    assert.strictEqual(run("vendor"), "made-safe");
  });

  it("answers as for go when the binary does not", () => {
    const tool = helpStub("golem", "  -dir string");
    assert.strictEqual(preflight(tool, args, { env }).verdict, "unsafe");
  });
});
