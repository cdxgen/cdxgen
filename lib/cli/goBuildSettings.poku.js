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
import { createGoBom } from "./nativeBom.js";

// These tests run the installed go without a network. This file has its own
// process, so the environment it sets reaches no other test.
const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-go-build-")));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));

Object.assign(process.env, {
  GOPATH: join(root, "gopath"),
  GOMODCACHE: join(root, "modcache"),
  GOCACHE: join(root, "cache"),
  GOENV: "off",
  GOFLAGS: "-modcacherw",
  GOTELEMETRY: "off",
  GOTOOLCHAIN: "local",
  GOWORK: "off",
  GOPROXY: pathToFileURL(join(root, "proxy")).href,
  GONOPROXY: "none",
  GOSUMDB: "off",
  GOEXPERIMENT: "",
});

function write(dir, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = join(dir, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
}

const sha256 = (text, encoding) =>
  createHash("sha256").update(text).digest(encoding);

const PROJECT = join(root, "project");
const NO_GO = spawnSync("go", ["version"]).status !== 0;

// app imports lib and, only with the build tag `extra` or the experiment
// staticlockranking, one module more. lib imports heavy in a file that the
// overlay removes. cmd/tool is a program of its own.
const MODULES = {
  lib: [],
  heavy: [],
  tagged: [],
  experiment: [],
  tool: [],
};
const HASH = `h1:${sha256("module content", "base64")}`;

function writeProject() {
  const goMods = {};
  for (const name of Object.keys(MODULES)) {
    goMods[name] = `module example.com/${name}\n\ngo 1.21\n${
      name === "lib" ? "\nrequire example.com/heavy v1.0.0\n" : ""
    }`;
    write(join(root, "proxy", "example.com", name, "@v"), {
      list: "v1.0.0\n",
      "v1.0.0.info": '{"Version":"v1.0.0"}',
      "v1.0.0.mod": goMods[name],
    });
  }
  const names = Object.keys(MODULES);
  write(PROJECT, {
    "go.mod": [
      "module example.com/app",
      "",
      "go 1.21",
      "",
      ...names.map(
        (name) =>
          `require example.com/${name} v1.0.0${name === "heavy" ? " // indirect" : ""}`,
      ),
      "",
    ].join("\n"),
    "go.sum": names
      .flatMap((name) => [
        `example.com/${name} v1.0.0 ${HASH}`,
        `example.com/${name} v1.0.0/go.mod h1:${sha256(`${sha256(goMods[name], "hex")}  go.mod\n`, "base64")}`,
        "",
      ])
      .filter(Boolean)
      .join("\n"),
    "main.go": 'package main\n\nimport _ "example.com/lib"\n\nfunc main() {}\n',
    "tagged.go":
      '//go:build extra\n\npackage main\n\nimport _ "example.com/tagged"\n',
    "experiment.go":
      '//go:build goexperiment.staticlockranking\n\npackage main\n\nimport _ "example.com/experiment"\n',
    "cmd/tool/main.go":
      'package main\n\nimport _ "example.com/tool"\n\nfunc main() {}\n',
    "vendor/modules.txt": names
      .flatMap((name) => [
        `# example.com/${name} v1.0.0`,
        name === "heavy" ? "## go 1.21" : "## explicit; go 1.21",
        `example.com/${name}`,
      ])
      .join("\n")
      // heavy is required by go.mod too, so Go wants it marked.
      .replace("## go 1.21", "## explicit; go 1.21"),
    ...Object.fromEntries(
      names.map((name) => [
        `vendor/example.com/${name}/${name}.go`,
        `package ${name}\n`,
      ]),
    ),
    "vendor/example.com/lib/heavy.go":
      'package lib\n\nimport _ "example.com/heavy"\n',
    // Relative paths of an overlay start at the directory go runs in.
    "overlay.json": JSON.stringify({
      Replace: { "vendor/example.com/lib/heavy.go": "" },
    }),
  });
}

/**
 * The parts of a Go BOM these tests look at.
 */
async function scan(options = {}, path = PROJECT) {
  resetRunState();
  // The scans of this file run one after the other.
  const errors = [];
  const originalError = console.error;
  console.error = (message) => errors.push(`${message}`);
  let bomJson;
  try {
    ({ bomJson } = await createGoBom(path, {
      multiProject: true,
      installDeps: false,
      specVersion: 1.7,
      ...options,
    }));
  } finally {
    console.error = originalError;
  }
  const parent = bomJson.metadata.component;
  const known = new Set([
    parent["bom-ref"],
    ...bomJson.components.map((c) => c["bom-ref"]),
  ]);
  return {
    bomJson,
    parent,
    modules: bomJson.components
      .filter((c) => c.name.startsWith("example.com/"))
      .map((c) => c.name.slice("example.com/".length))
      .sort(),
    stdlib: bomJson.components.some((c) => c.name === "stdlib"),
    dangling: bomJson.dependencies
      .flatMap((d) => [d.ref, ...(d.dependsOn || [])])
      .filter((ref) => !known.has(ref)),
    source: parent.properties.find((p) => p.name === "cdx:go:dependencySource")
      ?.value,
    notes: errors.filter((message) =>
      message.includes("could not be listed with the given build settings"),
    ),
  };
}

if (NO_GO) {
  console.log("go is not installed, so the build settings are not tested.");
} else {
  writeProject();
  const overlay = join(PROJECT, "overlay.json");
  const everyModule = ["experiment", "heavy", "lib", "tagged", "tool"];

  await describe("createGoBom() with the build settings of the project", async () => {
    await it("keeps every vendored module without settings", async () => {
      const plain = await scan();
      assert.deepStrictEqual(plain.modules, everyModule);
      // Patterns alone are an option of golem.
      const patterns = await scan({ golemPatterns: "." });
      assert.deepStrictEqual(patterns.modules, everyModule);
    });

    await it("lists the modules of a vendored build with an overlay", async () => {
      const bom = await scan({ golemMod: "vendor", golemOverlay: overlay });
      assert.deepStrictEqual(bom.modules, ["lib", "tool"]);
      assert.deepStrictEqual(bom.dangling, []);
      assert.deepStrictEqual(bom.notes, []);
      assert.strictEqual(bom.source, "go-list");
      assert.strictEqual(bom.parent.name, "example.com/app");
      assert.strictEqual(bom.stdlib, true);
      const lib = bom.bomJson.components.find(
        (c) => c.name === "example.com/lib",
      );
      assert.strictEqual(lib.version, "v1.0.0");
      assert.deepStrictEqual(lib.hashes, [
        { alg: "SHA-256", content: sha256("module content", "hex") },
      ]);
      const edges = bom.bomJson.dependencies.find(
        (d) => d.ref === bom.parent["bom-ref"],
      ).dependsOn;
      assert.ok(edges.includes("pkg:golang/example.com/lib@v1.0.0"));
      assert.ok(!edges.includes("pkg:golang/example.com/heavy@v1.0.0"));
    });

    await it("resolves a relative overlay against the working directory", async () => {
      const cwd = process.cwd();
      process.chdir(root);
      try {
        const bom = await scan({ golemOverlay: "project/overlay.json" });
        assert.deepStrictEqual(bom.modules, ["lib", "tool"]);
      } finally {
        process.chdir(cwd);
      }
    });

    await it("follows build tags and GOEXPERIMENT", async () => {
      const tagged = await scan({ golemTags: "extra" });
      assert.deepStrictEqual(tagged.modules, [
        "heavy",
        "lib",
        "tagged",
        "tool",
      ]);
      const experiment = await scan({
        golemGoexperiment: "staticlockranking",
      });
      assert.deepStrictEqual(experiment.modules, [
        "experiment",
        "heavy",
        "lib",
        "tool",
      ]);
      assert.strictEqual(process.env.GOEXPERIMENT, "");
    });

    await it("lists the packages of --golem-patterns with the settings", async () => {
      const bom = await scan({ golemMod: "vendor", golemPatterns: "." });
      assert.deepStrictEqual(bom.modules, ["heavy", "lib"]);
      const two = await scan({
        golemMod: "vendor",
        golemPatterns: "pattern=., ./cmd/...",
      });
      assert.deepStrictEqual(two.modules, ["heavy", "lib", "tool"]);
    });

    await it("does not take a pattern for a flag of go", async () => {
      const bom = await scan({ golemMod: "vendor", golemPatterns: "-e" });
      assert.strictEqual(bom.notes.length, 1);
    });

    await it("says so when the overlay is missing", async () => {
      const bom = await scan({
        golemMod: "vendor",
        golemOverlay: join(PROJECT, "gone.json"),
      });
      assert.strictEqual(bom.notes.length, 1);
      assert.match(bom.notes[0], /gone\.json/);
      // The components are what go.mod names, and are marked as such.
      assert.notStrictEqual(bom.source, "go-list");
      assert.deepStrictEqual(bom.modules, everyModule);
    });

    await it("says so when the vendor directory does not match go.mod", async () => {
      const drifted = join(root, "drifted");
      write(drifted, {
        "go.mod":
          "module example.com/app\n\ngo 1.21\n\nrequire example.com/lib v1.0.0\n",
        "main.go":
          'package main\n\nimport _ "example.com/lib"\n\nfunc main() {}\n',
        "vendor/modules.txt": "# example.com/lib v0.9.0\nexample.com/lib\n",
        "vendor/example.com/lib/lib.go": "package lib\n",
      });
      const bom = await scan({ golemMod: "vendor" }, drifted);
      assert.strictEqual(bom.notes.length, 1);
      assert.match(bom.notes[0], /inconsistent vendoring/);
      assert.notStrictEqual(bom.source, "go-list");
    });

    await it("says so when no package matches the settings", async () => {
      const empty = join(root, "empty");
      write(empty, { "go.mod": "module example.com/empty\n\ngo 1.21\n" });
      const bom = await scan({ golemTags: "extra" }, empty);
      assert.strictEqual(bom.notes.length, 1);
      assert.deepStrictEqual((await scan({}, empty)).notes, []);
    });

    await it("reads the module of the patterns alone", async () => {
      const several = join(root, "several");
      write(several, {
        "go.mod": "module example.com/several\n\ngo 1.21\n",
        "main.go": "package main\n\nfunc main() {}\n",
        "tools/go.mod": "module example.com/tools\n\ngo 1.21\n",
        "tools/main.go": "package main\n\nfunc main() {}\n",
      });
      const names = ({ parent }) =>
        (parent.components || []).map((c) => c.name);
      assert.deepStrictEqual(names(await scan({ golemTags: "x" }, several)), [
        "example.com/tools",
      ]);
      assert.deepStrictEqual(
        names(await scan({ golemTags: "x", golemPatterns: "." }, several)),
        [],
      );
    });

    await it("says so when a feature keeps go from running", async () => {
      const bom = await scan({
        golemMod: "vendor",
        featureFlags: ["go-mod-only"],
      });
      assert.strictEqual(bom.notes.length, 1);
      assert.strictEqual(bom.source, "go-mod");
    });
  });
}

await it("refuses a module mode go does not have", async () => {
  await assert.rejects(
    createGoBom(root, { golemMod: "vendor -toolexec=x", multiProject: false }),
    /--golem-mod must be one of vendor, readonly, mod/,
  );
});
