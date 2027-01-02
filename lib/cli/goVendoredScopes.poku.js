import "../ecosystems/preflight/index.js";

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { resetRunState } from "../core/runState.js";
import { filterBom } from "../stages/postgen/postgen.js";
import { createGoBom } from "./nativeBom.js";

// These tests run the installed go without a network. This file has its own
// process, so the environment it sets reaches no other test.
const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-go-vendor-")));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));

Object.assign(process.env, {
  GOPATH: join(root, "gopath"),
  GOMODCACHE: join(root, "modcache"),
  GOCACHE: join(root, "cache"),
  GOENV: "off",
  GOFLAGS: "-modcacherw",
  GOTELEMETRY: "off",
  GOTOOLCHAIN: "local",
  GOPROXY: pathToFileURL(join(root, "proxy")).href,
  GONOPROXY: "none",
  GOSUMDB: "off",
  GOOS: "linux",
  GOARCH: "amd64",
});
delete process.env.GOWORK;

function write(dir, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = join(dir, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
}

const sha256 = (text, encoding) =>
  createHash("sha256").update(text).digest(encoding);
const HASH = `h1:${sha256("module content", "base64")}`;
const NO_GO = spawnSync("go", ["version"]).status !== 0;

// Direct requirements by what imports them, and `deep`, which lib imports.
const DIRECT = ["lib", "other", "tagged", "testonly", "tool", "unused"];
const MODULES = [...DIRECT, "deep"].sort();
const goModOf = (name) =>
  `module example.com/${name}\n\ngo 1.16\n${
    name === "lib" ? "\nrequire example.com/deep v1.0.0\n" : ""
  }`;

const SOURCES = {
  "main.go": 'package main\n\nimport _ "example.com/lib"\n\nfunc main() {}\n',
  "main_test.go": 'package main\n\nimport _ "example.com/testonly"\n',
  "tagged.go":
    '//go:build extra\n\npackage main\n\nimport _ "example.com/tagged"\n',
  "main_windows.go": 'package main\n\nimport _ "example.com/other"\n',
  "tool.go": 'package main\n\nimport _ "example.com/tool"\n',
};

/**
 * The go.sum, and the vendor directory as `go mod vendor` writes it: every
 * module that a package, test or platform imports with its packages, and every
 * other requirement with its annotations alone.
 */
function vendorFiles(goVersion) {
  const isGraphComplete = goVersion !== "1.16";
  const files = {
    "go.sum": MODULES.flatMap((name) => [
      `example.com/${name} v1.0.0 ${HASH}`,
      `example.com/${name} v1.0.0/go.mod h1:${sha256(`${sha256(goModOf(name), "hex")}  go.mod\n`, "base64")}`,
    ])
      .join("\n")
      .concat("\n"),
    "vendor/modules.txt": MODULES.flatMap((name) => {
      const explicit = name !== "deep" || isGraphComplete ? ["explicit"] : [];
      const go = isGraphComplete ? ["go 1.16"] : [];
      const annotations = [...explicit, ...go].join("; ");
      return [
        `# example.com/${name} v1.0.0`,
        ...(annotations ? [`## ${annotations}`] : []),
        ...(name === "unused" ? [] : [`example.com/${name}`]),
      ];
    })
      .join("\n")
      .concat("\n"),
  };
  for (const name of MODULES) {
    if (name !== "unused") {
      files[`vendor/example.com/${name}/${name}.go`] =
        name === "lib"
          ? 'package lib\n\nimport _ "example.com/deep"\n'
          : `package ${name}\n`;
    }
  }
  return files;
}

const requires = (goVersion) =>
  [
    ...DIRECT.map((name) => `require example.com/${name} v1.0.0`),
    ...(goVersion === "1.16"
      ? []
      : ["require example.com/deep v1.0.0 // indirect"]),
  ].join("\n");

function writeProject(name, goVersion = "1.21") {
  const dir = join(root, name);
  write(dir, {
    "go.mod": `module example.com/app\n\ngo ${goVersion}\n\n${requires(goVersion)}\n`,
    ...SOURCES,
    ...vendorFiles(goVersion),
  });
  return dir;
}

/** The scope of every module of a scan, by the last element of its path. */
async function scopes(path, options = {}, env = {}) {
  const previous = { ...process.env };
  Object.assign(process.env, env);
  resetRunState();
  try {
    const { bomJson } = await createGoBom(path, {
      multiProject: true,
      installDeps: false,
      specVersion: 1.7,
      ...options,
    });
    return Object.fromEntries(
      filterBom(bomJson, options)
        .components.filter((c) => c.name.startsWith("example.com/"))
        .map((c) => [c.name.slice("example.com/".length), c.scope])
        .sort(([a], [b]) => (a < b ? -1 : 1)),
    );
  } finally {
    for (const name of Object.keys(env)) {
      if (previous[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = previous[name];
      }
    }
  }
}

// What a vendored scan lists on Linux: lib and tool are linked.
const LINUX_BUILD = {
  deep: "optional",
  lib: "required",
  other: "optional",
  tagged: "optional",
  testonly: "optional",
  tool: "required",
  unused: "optional",
};
// What go.mod and vendor/modules.txt say without go.
const MANIFESTS = {
  deep: "optional",
  lib: "required",
  other: "required",
  tagged: "required",
  testonly: "required",
  tool: "required",
  unused: "optional",
};

for (const name of MODULES) {
  write(join(root, "proxy", "example.com", name, "@v"), {
    list: "v1.0.0\n",
    "v1.0.0.info": '{"Version":"v1.0.0"}',
    "v1.0.0.mod": goModOf(name),
  });
}
const project = writeProject("project");
const oldProject = writeProject("old", "1.16");

await describe("scopes of vendored Go modules without go", async () => {
  await it("reads them from go.mod, and trusts vendor/modules.txt that nothing imports a module", async () => {
    for (const dir of [project, oldProject]) {
      assert.deepStrictEqual(
        await scopes(dir, { featureFlags: ["go-mod-only"] }),
        MANIFESTS,
      );
      assert.deepStrictEqual(
        await scopes(dir, { projectType: ["os"] }),
        MANIFESTS,
      );
    }
  });

  await it("keeps a module that another go.mod of the scan requires", async () => {
    const dir = writeProject("nested-manifest");
    write(dir, {
      "sub/go.mod":
        "module example.com/sub\n\ngo 1.21\n\nrequire example.com/unused v1.0.0\n",
    });
    assert.strictEqual(
      (await scopes(dir, { featureFlags: ["go-mod-only"] })).unused,
      "required",
    );
  });
});

if (NO_GO) {
  console.log("go is not installed, so the scopes of go list are not tested.");
} else {
  await describe("scopes of vendored Go modules with go list", async () => {
    await it("requires only the direct requirements the build uses", async () => {
      assert.deepStrictEqual(await scopes(project), LINUX_BUILD);
      assert.deepStrictEqual(await scopes(oldProject), LINUX_BUILD);
    });

    await it("filters the other modules with --required-only", async () => {
      assert.deepStrictEqual(await scopes(project, { requiredOnly: true }), {
        lib: "required",
        tool: "required",
      });
    });

    await it("follows the platform and keeps the modules of the others", async () => {
      assert.deepStrictEqual(await scopes(project, {}, { GOOS: "windows" }), {
        ...LINUX_BUILD,
        other: "required",
      });
    });

    await it("requires what another module of the scan uses", async () => {
      const dir = writeProject("nested");
      write(dir, {
        "sub/go.mod":
          "module example.com/sub\n\ngo 1.21\n\nrequire example.com/testonly v1.0.0\n",
        "sub/sub.go": 'package sub\n\nimport _ "example.com/testonly"\n',
        "sub/vendor/modules.txt":
          "# example.com/testonly v1.0.0\n## explicit; go 1.16\nexample.com/testonly\n",
        "sub/vendor/example.com/testonly/testonly.go": "package testonly\n",
      });
      assert.deepStrictEqual(await scopes(dir), {
        ...LINUX_BUILD,
        testonly: "required",
      });
    });

    await it("does not let the failure of another module change the answer", async () => {
      const dir = writeProject("nested-failure");
      write(dir, {
        "sub/go.mod":
          "module example.com/sub\n\ngo 1.21\n\nrequire example.com/gone v1.0.0\n",
        "sub/sub.go": 'package sub\n\nimport _ "example.com/gone"\n',
      });
      assert.deepStrictEqual(await scopes(dir), {
        ...LINUX_BUILD,
        gone: "required",
      });
    });

    await it("leaves out what the build settings in GOFLAGS leave out", async () => {
      const overlay = join(root, "overlay.json");
      write(root, {
        "overlay.json": JSON.stringify({
          Replace: { [join(project, "tool.go")]: "" },
        }),
        goenv: `GOFLAGS=-overlay=${overlay}\n`,
      });
      const plain = { deep: "optional", lib: "required", tool: "required" };
      const overlaid = { deep: "optional", lib: "required" };
      const tagged = { ...plain, tagged: "required" };
      for (const [env, expected] of [
        [{ GOFLAGS: `-overlay=${overlay}` }, overlaid],
        [{ GOFLAGS: `-p=2 '--overlay=${overlay}'` }, overlaid],
        // `go env -w` stores the value in the file GOENV names.
        [{ GOFLAGS: "", GOENV: join(root, "goenv") }, overlaid],
        [{ GOFLAGS: "-tags=extra" }, tagged],
        [{ GOFLAGS: '"-tags=extra more"' }, tagged],
        [{ GOFLAGS: "-mod=vendor -tags=extra" }, tagged],
      ]) {
        assert.deepStrictEqual(
          await scopes(project, {}, env),
          expected,
          JSON.stringify(env),
        );
      }
    });

    await it("keeps every vendored module when GOFLAGS holds no build setting", async () => {
      for (const env of [
        { GOFLAGS: "-p=2 -trimpath -ldflags=-tags=extra" },
        { GOFLAGS: "-tags=" },
        // CI images set the module mode for every command.
        { GOFLAGS: "-mod=vendor" },
        { GOFLAGS: "", CGO_ENABLED: "0" },
      ]) {
        assert.deepStrictEqual(
          await scopes(project, {}, env),
          LINUX_BUILD,
          JSON.stringify(env),
        );
      }
      // go does not run, so GOFLAGS has no effect.
      assert.deepStrictEqual(
        await scopes(
          project,
          { featureFlags: ["go-mod-only"] },
          { GOFLAGS: "-tags=extra" },
        ),
        MANIFESTS,
      );
    });

    await it("filters the vendor directory when only another module fails", async () => {
      const dir = writeProject("nested-vendor-failure");
      write(dir, {
        "sub/go.mod":
          "module example.com/sub\n\ngo 1.21\n\nrequire example.com/gone v1.0.0\n",
        "sub/sub.go": 'package sub\n\nimport _ "example.com/gone"\n',
      });
      const expected = {
        deep: "optional",
        gone: "required",
        lib: "required",
        tool: "required",
      };
      assert.deepStrictEqual(
        await scopes(dir, {}, { GOFLAGS: "-tags=none" }),
        expected,
      );
      assert.deepStrictEqual(
        await scopes(dir, { golemMod: "vendor" }),
        expected,
      );
    });

    await it("falls back to the manifests when go list fails", async () => {
      assert.deepStrictEqual(
        await scopes(
          project,
          {},
          { GOFLAGS: `-overlay=${join(root, "gone.json")}` },
        ),
        MANIFESTS,
      );
    });

    await it("reads the vendor directory of a workspace", async () => {
      const dir = join(root, "workspace");
      const vendored = vendorFiles("1.21");
      write(dir, {
        "go.work": "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n",
        "a/go.mod": `module example.com/a\n\ngo 1.21\n\n${requires("1.21")}\n`,
        "a/go.sum": vendored["go.sum"],
        ...Object.fromEntries(
          Object.entries(SOURCES).map(([name, text]) => [`a/${name}`, text]),
        ),
        "b/go.mod":
          "module example.com/b\n\ngo 1.21\n\nrequire example.com/testonly v1.0.0\n",
        "b/b.go": 'package b\n\nimport _ "example.com/testonly"\n',
        ...vendored,
        "vendor/modules.txt": `## workspace\n${vendored["vendor/modules.txt"]}`,
      });
      const { a: _a, b: _b, ...dependencies } = await scopes(dir);
      assert.deepStrictEqual(dependencies, {
        ...LINUX_BUILD,
        testonly: "required",
      });
      const { b: _sub, ...manifests } = await scopes(dir, {
        featureFlags: ["go-mod-only"],
      });
      assert.deepStrictEqual(manifests, MANIFESTS);
    });
  });
}
