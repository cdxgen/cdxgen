import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";

import { assert, describe, it } from "poku";

import {
  findLeftOutGoDirs,
  hasGoFlagsBuildSettings,
  selectGoModFiles,
} from "./goModules.js";

const scanDir = join("/", "home", "ci", "build", "vendor", "app");
const goMod = (...dirs) => join(scanDir, ...dirs, "go.mod");

describe("selectGoModFiles()", () => {
  it("orders by depth and then by path, whatever order the files arrive in", () => {
    const expected = [goMod(), goMod("a"), goMod("b"), goMod("a", "c")];
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [...expected].reverse()),
      expected,
    );
  });

  it("leaves out fixture, vendored and build directories below the scan", () => {
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [
        goMod(),
        goMod("vendor", "x"),
        goMod("pkg", "testdata", "x"),
        goMod("test-fixtures", "x"),
        goMod("build"),
        goMod("_examples"),
        goMod("builder"),
      ]),
      [goMod(), goMod("builder")],
    );
  });

  it("keeps every file when all of them sit in such directories", () => {
    const files = [goMod("build", "a"), goMod("testdata", "b")];
    assert.deepStrictEqual(selectGoModFiles(scanDir, files), files);
  });

  it("only orders the files with keepAll", () => {
    assert.deepStrictEqual(
      selectGoModFiles(scanDir, [goMod("build", "x"), goMod()], {
        keepAll: true,
      }),
      [goMod(), goMod("build", "x")],
    );
  });
});

describe("findLeftOutGoDirs()", () => {
  const leftOut = (files, exclude) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-go-dirs-"));
    try {
      for (const file of files) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), "package p\n");
      }
      return Array.from(findLeftOutGoDirs(root, root, exclude), (dir) =>
        relative(root, dir).split("\\").join("/"),
      ).sort();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  it("finds the Go directories below node_modules that ./... would match", () => {
    assert.deepStrictEqual(
      leftOut([
        "main.go",
        "web/node_modules/a/golang/a.go",
        "node_modules/b/testdata/b.go",
        "node_modules/c/_x/c.go",
        "node_modules/d/go.mod",
        "node_modules/d/d.go",
      ]),
      ["web/node_modules/a/golang"],
    );
  });

  it("finds the directories whose Go files are all excluded", () => {
    assert.deepStrictEqual(
      leftOut(
        ["main.go", "gen/a.go", "api/a.pb.go", "api/a.go", "old/b.go"],
        ["**/gen/**", "**/*.pb.go", "old/**"],
      ),
      ["gen", "old"],
    );
  });
});

describe("hasGoFlagsBuildSettings()", () => {
  it("finds the flags that decide what a build has", () => {
    for (const goflags of [
      "-tags=extra",
      "-tags=a,b\n",
      "-p=4 --overlay=/src/overlay.json",
      "-modfile=alt.mod",
      "'-tags=extra more' -v",
      '-v "-overlay=/a b/overlay.json"',
      "-tags= -tags=extra",
    ]) {
      assert.strictEqual(hasGoFlagsBuildSettings(goflags), true, goflags);
    }
  });

  it("ignores other flags, empty values and what go rejects", () => {
    for (const goflags of [
      undefined,
      "",
      "\n",
      "-p=4 -v -trimpath",
      "-modcacherw",
      "-mod=vendor",
      "--mod=mod -p=4",
      "-ldflags=-tags=extra",
      "'-ldflags=-X a=b -tags=extra'",
      "-tags=",
      "-tags=extra -tags=",
      "-tags extra",
      "tags=extra",
      "'-tags=extra",
    ]) {
      assert.strictEqual(hasGoFlagsBuildSettings(goflags), false, goflags);
    }
  });
});
