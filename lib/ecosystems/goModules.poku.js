import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";

import { assert, describe, it } from "poku";

import { createGoBom } from "../cli/nativeBom.js";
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

describe("the go.mod files of a Go toolchain", () => {
  it("are read only with their dependencies beside them, and name its release", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-go-root-"));
    const write = (path, text) => {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
      return join(root, path);
    };
    try {
      const std = write("usr/lib/go/src/go.mod", "module std\n\ngo 1.27\n");
      const cmd = write(
        "usr/lib/go/src/cmd/go.mod",
        "module cmd\n\ngo 1.27\n\nrequire golang.org/x/mod v0.36.0\n",
      );
      const generator = write(
        "usr/lib/go/src/runtime/_mkmalloc/go.mod",
        "module runtime/_mkmalloc\n\ngo 1.24\n\nrequire golang.org/x/tools v0.33.0\n",
      );
      const app = write("app/go.mod", "module example.com/app\n\ngo 1.25\n");
      for (const dir of ["src", "src/cmd"]) {
        write(`usr/lib/go/${dir}/vendor/modules.txt`, "");
      }
      assert.deepStrictEqual(
        selectGoModFiles(root, [std, cmd, generator, app], { keepAll: true }),
        [app, std, cmd],
      );

      const stdlib = async (projectType = ["oci", "go"]) => {
        const { bomJson, parentComponent } = await createGoBom(
          join(root, "usr/lib/go"),
          { multiProject: true, projectType },
        );
        return [
          bomJson.components.find((c) => c.name === "stdlib")?.version,
          (parentComponent || bomJson.metadata.component)?.properties?.find(
            (p) => p.name === "cdx:go:stdlibVersionSource",
          )?.value,
        ];
      };
      assert.notStrictEqual((await stdlib())[1], "goroot");
      write(
        "usr/lib/go/src/internal/buildcfg/zbootstrap.go",
        "package buildcfg\n\nconst version = `go1.27.5`\n",
      );
      assert.deepStrictEqual(await stdlib(), ["v1.27.5", "goroot"]);
      write("usr/lib/go/VERSION", "go1.27.6\ntime 2026-12-01T00:00:00Z\n");
      assert.deepStrictEqual(await stdlib(), ["v1.27.6", "goroot"]);
      // Without the type, go.mod is not read, and the release still listed
      assert.strictEqual((await stdlib(["oci"]))[0], "v1.27.6");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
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
