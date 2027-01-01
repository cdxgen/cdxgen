import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { findDenoProjectsWithoutLock } from "./denoLockCheck.js";

const NPM_IMPORT = '{"imports": {"ms": "npm:ms@2.0.0"}}';
const JSR_IMPORT = '{"imports": {"a": "jsr:@std/assert@1"}}';

/**
 * Write the files below a fresh `scan` directory and return the projects
 * without a lock file, relative to it and with "/" separators. A name that
 * starts with "../" is written beside the scan directory.
 */
function check(files, prepare) {
  const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-deno-lock-check-"));
  const scanRoot = join(tmpDir, "scan");
  try {
    mkdirSync(scanRoot);
    for (const [name, content] of Object.entries(files)) {
      const file = join(scanRoot, name);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content);
    }
    prepare?.(scanRoot);
    const manifests = Object.keys(files)
      .filter((name) => /(?:^|\/)deno\.jsonc?$/.test(name))
      .map((name) => join(scanRoot, name));
    return findDenoProjectsWithoutLock(manifests, scanRoot).map(
      (dir) => relative(scanRoot, dir).split(sep).join("/") || ".",
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("findDenoProjectsWithoutLock()", () => {
  it("returns a project that has no lock file", () => {
    assert.deepStrictEqual(check({ "deno.json": NPM_IMPORT }), ["."]);
    assert.deepStrictEqual(check({ "app/deno.jsonc": NPM_IMPORT }), ["app"]);
    assert.deepStrictEqual(check({}), []);
  });

  it("leaves out a project that declares no external dependencies", () => {
    for (const config of [
      {},
      { fmt: { useTabs: true }, lint: {}, tasks: { dev: "deno run npm:vite" } },
      { compilerOptions: { lib: ["deno.window"] } },
      { imports: { "@/": "./src/", fs: "node:fs", none: null } },
      { importMap: "./missing.json" },
    ]) {
      assert.deepStrictEqual(
        check({ "deno.json": JSON.stringify(config) }),
        [],
      );
    }
  });

  it("reads the dependencies of the package.json beside the manifest", () => {
    const withPackage = (packageJson) => ({
      "deno.json": "{}",
      "package.json": JSON.stringify(packageJson),
    });
    for (const key of ["dependencies", "devDependencies"]) {
      const files = withPackage({ [key]: { ms: "2.0.0" } });
      assert.deepStrictEqual(check(files), ["."], key);
      assert.deepStrictEqual(check({ ...files, "yarn.lock": "" }), [], key);
      assert.deepStrictEqual(
        check({ "a/deno.json": "{}", "package.json": files["package.json"] }),
        [],
        key,
      );
    }
    for (const packageJson of [
      { name: "a" },
      { dependencies: {} },
      { dependencies: { a: "workspace:*", b: "file:./b", c: "link:../c" } },
      { peerDependencies: { ms: "2.0.0" } },
      { optionalDependencies: { ms: "2.0.0" } },
      { dependencies: null, devDependencies: "x" },
      [],
    ]) {
      assert.deepStrictEqual(check(withPackage(packageJson)), []);
    }
    assert.deepStrictEqual(
      check({ "deno.json": "{}", "package.json": '{"dependencies": ' }),
      [],
    );
  });

  it("accepts the deno.lock beside the manifest", () => {
    for (const lock of [undefined, true, { frozen: true }]) {
      const files = {
        "deno.json": JSON.stringify({ ...JSON.parse(NPM_IMPORT), lock }),
      };
      assert.deepStrictEqual(check(files), ["."]);
      assert.deepStrictEqual(check({ ...files, "deno.lock": "{}" }), []);
    }
  });

  it("leaves out a project that turns the lock file off", () => {
    assert.deepStrictEqual(
      check({
        "deno.json": '{"lock": false, "imports": {"a": "jsr:@std/assert@1"}}',
      }),
      [],
    );
    assert.deepStrictEqual(
      check({
        "deno.jsonc":
          '{\n// no lock\n"lock": false, /* yet */\n"imports": {"a": "jsr:@std/assert@1",},\n}',
      }),
      [],
    );
  });

  it("reads deno.json when deno.jsonc is there as well", () => {
    assert.deepStrictEqual(
      check({ "deno.json": NPM_IMPORT, "deno.jsonc": '{"lock": false}' }),
      ["."],
    );
  });

  it("accepts the file that the lock setting names", () => {
    const withLock = (lock) =>
      JSON.stringify({ ...JSON.parse(JSR_IMPORT), lock });
    for (const lock of [
      "./locks/app.lock",
      { path: "locks/app.lock", frozen: true },
    ]) {
      const files = { "deno.json": withLock(lock) };
      assert.deepStrictEqual(check(files), ["."]);
      assert.deepStrictEqual(check({ ...files, "locks/app.lock": "{}" }), []);
    }
    assert.deepStrictEqual(
      check({ "deno.json": withLock("locks"), "locks/app.lock": "{}" }),
      ["."],
    );
    assert.deepStrictEqual(
      check({ "app/deno.json": withLock("../deno.lock"), "deno.lock": "{}" }),
      [],
    );
  });

  it("does not accept a lock file outside the scan root", () => {
    const outside = { "../outside.lock": "{}" };
    for (const lock of [
      "../outside.lock",
      { path: process.execPath },
      "a\0b",
    ]) {
      assert.deepStrictEqual(
        check({
          ...outside,
          "deno.json": JSON.stringify({ ...JSON.parse(NPM_IMPORT), lock }),
        }),
        ["."],
      );
    }
    if (process.platform !== "win32") {
      assert.deepStrictEqual(
        check({ ...outside, "deno.json": NPM_IMPORT }, (scanRoot) =>
          symlinkSync("../outside.lock", join(scanRoot, "deno.lock")),
        ),
        ["."],
      );
    }
  });

  it("accepts the lock file of another package manager for npm packages", () => {
    for (const lockFile of [
      "package-lock.json",
      "npm-shrinkwrap.json",
      "yarn.lock",
      "pnpm-lock.yaml",
      "bun.lock",
      "bun.lockb",
    ]) {
      assert.deepStrictEqual(
        check({ "deno.json": NPM_IMPORT, [lockFile]: "" }),
        [],
        lockFile,
      );
    }
    assert.deepStrictEqual(
      check({ "app/deno.json": NPM_IMPORT, "yarn.lock": "" }),
      ["app"],
    );
  });

  it("wants a deno.lock for jsr: and URL imports", () => {
    for (const specifier of [
      "jsr:@std/assert@1",
      "https://deno.land/std/assert/mod.ts",
      "HTTP://example.com/mod.ts",
    ]) {
      const imports = { a: "npm:ms@2.0.0", b: specifier };
      for (const files of [
        { "deno.json": JSON.stringify({ imports }) },
        { "deno.json": JSON.stringify({ scopes: { "./x/": imports } }) },
        {
          "deno.json": '{"importMap": "./maps/imports.json"}',
          "maps/imports.json": JSON.stringify({ imports }),
        },
      ]) {
        const locked = { ...files, "pnpm-lock.yaml": "" };
        assert.deepStrictEqual(check(locked), ["."], specifier);
        assert.deepStrictEqual(check({ ...locked, "deno.lock": "{}" }), []);
      }
    }
    assert.deepStrictEqual(
      check({
        "deno.json": '{"importMap": "https://example.com/map.json"}',
        "pnpm-lock.yaml": "",
      }),
      ["."],
    );
  });

  it("does not read an import map outside the scan root", () => {
    assert.deepStrictEqual(
      check({
        "../map.json": JSR_IMPORT,
        "deno.json": '{"importMap": "../map.json"}',
      }),
      [],
    );
  });

  it("judges a workspace by the lock file and settings of its root", () => {
    for (const workspace of [
      ["./packages/a", "packages/b/"],
      ["./packages/*"],
      { members: ["packages/**"] },
    ]) {
      const files = {
        "deno.json": JSON.stringify({ workspace }),
        "packages/a/deno.json": NPM_IMPORT,
        "packages/b/deno.json": '{"lock": false}',
      };
      const label = JSON.stringify(workspace);
      assert.deepStrictEqual(check(files), ["."], label);
      assert.deepStrictEqual(check({ ...files, "deno.lock": "{}" }), [], label);
      assert.deepStrictEqual(
        check({ ...files, "packages/a/deno.lock": "{}" }),
        ["."],
        label,
      );
      assert.deepStrictEqual(
        check({
          ...files,
          "deno.json": JSON.stringify({ workspace, lock: false }),
        }),
        [],
        label,
      );
    }
  });

  it("wants a deno.lock when a workspace member has a jsr: import", () => {
    const files = {
      "deno.json": '{"workspace": ["a"]}',
      "a/deno.json": NPM_IMPORT,
      "pnpm-lock.yaml": "",
    };
    assert.deepStrictEqual(check(files), []);
    assert.deepStrictEqual(
      check({
        ...files,
        "a/deno.json": '{"imports": {"a": "jsr:@std/assert@1"}}',
      }),
      ["."],
    );
  });

  it("does not count the packages of the workspace as external", () => {
    const files = {
      "deno.json": '{"workspace": ["a", "b"]}',
      "a/deno.json": '{"name": "@me/a"}',
      "b/deno.json": '{"imports": {"a": "jsr:@me/a@^1", "x": "jsr:/@me/a/x"}}',
    };
    assert.deepStrictEqual(check(files), []);
    assert.deepStrictEqual(
      check({ ...files, "b/deno.json": '{"imports": {"a": "jsr:@me/ab@1"}}' }),
      ["."],
    );
  });

  it("accepts the lock file of an npm or pnpm workspace with the package", () => {
    const workspaces = JSON.stringify({ workspaces: ["./packages/*"] });
    const member = {
      "packages/a/deno.json": NPM_IMPORT,
      "packages/a/package.json": '{"name": "a"}',
    };
    const npmRoot = { ...member, "package.json": workspaces };
    const pnpmRoot = {
      ...member,
      "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
    };
    assert.deepStrictEqual(check(npmRoot), ["packages/a"]);
    for (const lockFile of ["package-lock.json", "yarn.lock", "bun.lock"]) {
      assert.deepStrictEqual(check({ ...npmRoot, [lockFile]: "" }), []);
      assert.deepStrictEqual(
        check({
          ...member,
          "package.json": '{"workspaces": {"packages": ["packages/**"]}}',
          [lockFile]: "",
        }),
        [],
      );
      // pnpm-workspace.yaml says nothing about the lock files of npm.
      assert.deepStrictEqual(check({ ...pnpmRoot, [lockFile]: "" }), [
        "packages/a",
      ]);
    }
    assert.deepStrictEqual(check({ ...pnpmRoot, "pnpm-lock.yaml": "" }), []);
    assert.deepStrictEqual(check({ ...npmRoot, "pnpm-lock.yaml": "" }), [
      "packages/a",
    ]);
    // A workspace root between the scan root and the package.
    assert.deepStrictEqual(
      check(
        Object.fromEntries(
          Object.entries({ ...pnpmRoot, "pnpm-lock.yaml": "" }).map(
            ([name, content]) => [`web/${name}`, content],
          ),
        ),
      ),
      [],
    );
    for (const root of [npmRoot, pnpmRoot]) {
      assert.deepStrictEqual(
        check({
          ...root,
          "packages/a/deno.json": JSR_IMPORT,
          "package-lock.json": "",
          "pnpm-lock.yaml": "",
        }),
        ["packages/a"],
      );
    }
  });

  it("does not accept the lock file of a workspace without the package", () => {
    const member = {
      "apps/a/deno.json": NPM_IMPORT,
      "apps/a/package.json": '{"name": "a"}',
      "package-lock.json": "",
      "pnpm-lock.yaml": "",
      "deno.lock": "{}",
    };
    for (const root of [
      {},
      { "package.json": '{"name": "root"}' },
      { "package.json": '{"workspaces": ["packages/*"]}' },
      { "package.json": '{"workspaces": ["apps/*", "!apps/a"]}' },
      { "package.json": '{"workspaces": ["../**", "/"]}' },
      { "pnpm-workspace.yaml": "packages: [packages/*]" },
      { "pnpm-workspace.yaml": "packages: [apps/*, '!apps/a']" },
      { "pnpm-workspace.yaml": "catalog: {}" },
      { "pnpm-workspace.yaml": "packages: [" },
    ]) {
      assert.deepStrictEqual(
        check({ ...member, ...root }),
        ["apps/a"],
        JSON.stringify(root),
      );
    }
    // A directory without a package.json is no package of the workspace.
    assert.deepStrictEqual(
      check({
        "apps/a/deno.json": NPM_IMPORT,
        "package.json": '{"workspaces": ["apps/*"]}',
        "package-lock.json": "",
      }),
      ["apps/a"],
    );
  });

  it("shares the deno.lock of an npm workspace with its packages", () => {
    const files = {
      "package.json": '{"workspaces": ["packages/*"]}',
      "packages/a/deno.json": JSR_IMPORT,
      "packages/a/package.json": '{"name": "a"}',
    };
    assert.deepStrictEqual(check(files), ["packages/a"]);
    assert.deepStrictEqual(check({ ...files, "deno.lock": "{}" }), []);
    assert.deepStrictEqual(
      check({ ...files, "deno.json": '{"lock": false}' }),
      [],
    );
    assert.deepStrictEqual(
      check({ ...files, "deno.json": '{"lock": "my.lock"}', "my.lock": "{}" }),
      [],
    );
    // Deno gives a pnpm package its own deno.lock.
    assert.deepStrictEqual(
      check({
        ...files,
        "package.json": "{}",
        "pnpm-workspace.yaml": "packages: [packages/*]",
        "deno.lock": "{}",
      }),
      ["packages/a"],
    );
  });

  it("does not look for a workspace above the scan root", () => {
    assert.deepStrictEqual(
      check({
        "../package.json": '{"workspaces": ["scan"]}',
        "../package-lock.json": "",
        "deno.json": NPM_IMPORT,
        "package.json": "{}",
      }),
      ["."],
    );
  });

  it("judges a directory that is no member of the workspace by itself", () => {
    assert.deepStrictEqual(
      check({
        "deno.json": '{"workspace": ["!packages/b", "packages/*"]}',
        "deno.lock": "{}",
        "packages/a/deno.json": NPM_IMPORT,
        "packages/b/deno.json": NPM_IMPORT,
        "other/packages/a/deno.json": NPM_IMPORT,
      }),
      ["packages/b", "other/packages/a"],
    );
  });

  it("ignores workspace entries that it cannot use", () => {
    assert.deepStrictEqual(
      check({
        "../deno.lock": "{}",
        "a/deno.json": JSON.stringify({
          workspace: [
            null,
            7,
            "",
            "../b",
            "/",
            "[",
            "{1..999999999}",
            "x".repeat(100000),
          ],
        }),
        "a/deno.lock": "{}",
        "b/deno.json": NPM_IMPORT,
      }),
      ["b"],
    );
    // Nested workspaces, which Deno refuses.
    assert.deepStrictEqual(
      check({
        "deno.json": '{"workspace": ["a", "a/b"]}',
        "a/deno.json": '{"workspace": ["b"]}',
        "a/b/deno.json": NPM_IMPORT,
        "deno.lock": "{}",
      }),
      ["a"],
    );
  });

  it("does not let an unrelated deno.lock hide a project", () => {
    assert.deepStrictEqual(
      check({
        "one/deno.json": NPM_IMPORT,
        "one/deno.lock": "{}",
        "two/deno.json": NPM_IMPORT,
        "deno.lock": "{}",
      }),
      ["two"],
    );
  });

  it("leaves out a project whose manifest cannot be parsed", () => {
    for (const text of [
      "",
      '{"imports": {"a": "jsr:@std/a"}',
      "/*",
      "[]",
      "7",
    ]) {
      assert.deepStrictEqual(
        check({
          "deno.json": text,
          "package.json": '{"dependencies": {"ms": "2.0.0"}}',
          "a/deno.json": NPM_IMPORT,
        }),
        [],
        text,
      );
    }
    for (const config of [
      '{"lock": 7, "imports": 7, "scopes": {"a": null}, "workspace": null}',
      '{"importMap": "a\\u0000b"}',
      '{"importMap": "broken.json"}',
    ]) {
      assert.deepStrictEqual(
        check({ "deno.json": config, "broken.json": "{" }),
        [],
        config,
      );
    }
  });
});
