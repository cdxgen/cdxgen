import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import {
  dirNameStr,
  resolveCaxaAppDir,
  resolveRootDir,
  stripTrailingSlashes,
} from "./paths.js";

describe("stripTrailingSlashes()", () => {
  it("removes the slashes a string ends with and no others", () => {
    assert.strictEqual(stripTrailingSlashes("packages/web"), "packages/web");
    assert.strictEqual(stripTrailingSlashes("packages/web/"), "packages/web");
    assert.strictEqual(stripTrailingSlashes("packages/web///"), "packages/web");
    assert.strictEqual(
      stripTrailingSlashes("//packages//web"),
      "//packages//web",
    );
    assert.strictEqual(
      stripTrailingSlashes("packages\\web\\"),
      "packages\\web\\",
    );
    assert.strictEqual(stripTrailingSlashes("///"), "");
    assert.strictEqual(stripTrailingSlashes(""), "");
  });

  it("strips a run of slashes, wherever the run is", () => {
    const run = "/".repeat(100000);
    assert.strictEqual(stripTrailingSlashes(`${run}web`), `${run}web`);
    assert.strictEqual(stripTrailingSlashes(`web${run}`), "web");
    assert.strictEqual(stripTrailingSlashes(`web${run}web`), `web${run}web`);
  });
});

describe("resolveRootDir()", () => {
  const rootDir = fileURLToPath(new URL("../..", import.meta.url));
  const moduleUrl = (...parts) => pathToFileURL(path.resolve(...parts)).href;
  const sourceUrl = moduleUrl(rootDir, "lib", "core", "paths.js");
  const root = path.resolve(rootDir);

  it("is three levels above the module, and holds data/", () => {
    assert.strictEqual(resolveRootDir(sourceUrl, false, false), root);
    assert.strictEqual(dirNameStr, root);
  });

  it("is the embedded root when a bundle reports one module URL", () => {
    const bundleUrl = moduleUrl("$bunfs", "root", "cdx-validate");
    assert.strictEqual(resolveRootDir(bundleUrl, true, false), "/$bunfs/root");
    assert.strictEqual(resolveRootDir(bundleUrl, true, true), "B:\\~BUN\\root");
    assert.strictEqual(resolveRootDir(undefined, true, false), "/$bunfs/root");
  });

  it("follows the source layout an ahead-of-time executable keeps", () => {
    assert.strictEqual(resolveRootDir(sourceUrl, true, false), root);
  });
});

describe("resolveCaxaAppDir()", () => {
  const facts = (overrides) => ({
    isStandalone: true,
    appDir: "/tmp/caxa/apps/x/0",
    caxaExecutable: "/usr/local/bin/cdxgen",
    execPath: "/tmp/caxa/apps/x/0/app/main",
    isWindows: false,
    realpath: (filePath) => filePath,
    ...overrides,
  });

  it("trusts the directory that holds the running executable", () => {
    assert.strictEqual(resolveCaxaAppDir(facts()), "/tmp/caxa/apps/x/0");
  });

  it("needs a standalone executable and both variables", () => {
    for (const overrides of [
      { isStandalone: false },
      { appDir: undefined },
      { appDir: "" },
      { appDir: "tmp/caxa" },
      { caxaExecutable: undefined },
    ]) {
      assert.strictEqual(resolveCaxaAppDir(facts(overrides)), undefined);
    }
  });

  it("refuses a directory that does not hold the executable", () => {
    for (const appDir of [
      "/tmp/caxa/apps/x/1",
      // a name the executable's directory only begins with
      "/tmp/caxa/apps/x/0/ap",
      "/tmp/caxa/apps/x/0/app/main",
      "/",
    ]) {
      assert.strictEqual(
        resolveCaxaAppDir(facts({ appDir })),
        undefined,
        appDir,
      );
    }
  });

  it("refuses paths that cannot be resolved", () => {
    const realpath = () => {
      throw new Error("ENOENT");
    };
    assert.strictEqual(resolveCaxaAppDir(facts({ realpath })), undefined);
  });

  it("compares Windows paths without case or long-path prefixes", () => {
    const windows = (appDir, execPath) =>
      resolveCaxaAppDir(facts({ appDir, execPath, isWindows: true }));
    assert.strictEqual(
      windows("C:\\Temp\\caxa\\0", "\\\\?\\c:\\temp\\CAXA\\0\\app\\main.exe"),
      "C:\\Temp\\caxa\\0",
    );
    assert.strictEqual(
      windows("\\\\?\\UNC\\host\\share\\0", "\\\\host\\share\\0\\main.exe"),
      "\\\\host\\share\\0",
    );
    assert.strictEqual(
      windows("C:\\Temp\\caxa\\0", "D:\\Temp\\caxa\\0\\main.exe"),
      undefined,
    );
    assert.strictEqual(windows("C:\\", "C:\\main.exe"), undefined);
  });

  it("resolves symbolic links on both sides", () => {
    const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-caxa-"));
    try {
      const appDir = path.join(workDir, "app");
      mkdirSync(appDir);
      const executable = path.join(appDir, "main");
      writeFileSync(executable, "");
      const link = path.join(workDir, "link");
      symlinkSync(appDir, link, "junction");
      assert.strictEqual(
        resolveCaxaAppDir(
          facts({
            appDir: link,
            execPath: executable,
            isWindows: process.platform === "win32",
            realpath: undefined,
          }),
        ),
        realpathSync.native(appDir),
      );
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});
