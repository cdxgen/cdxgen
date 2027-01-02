import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { resetRecordedActivities, setDryRunMode } from "../ecosystems/utils.js";
import { auditBom } from "../stages/postgen/auditBom.js";
import { filterBom, postProcess } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";
import {
  buildMinimalCliEnv,
  cargoCacheFixtureDir,
  cargoFixtureDir,
  cargoManifestRangesFixtureDir,
  repoDir,
} from "./bomTestHelpers.poku.js";
import { createBom } from "./index.js";
import {
  createCppBom,
  createGoBom,
  createRustBom,
  findStackLockFiles,
} from "./nativeBom.js";

describe("nativeBom", () => {
  describe("createGoBom() with USE_GOSUM", () => {
    const gosumFixtureDir = join("test", "data", "gosum-mod-why");
    const whyConfirmed = (module, pkg = module) => ({
      status: 0,
      stdout: `# ${module}\nexample.com/gosum-mod-why\n${pkg}\n`,
    });
    const whyNotNeeded = (module) => ({
      status: 0,
      stdout: `# ${module}\n(main module does not need to vendor module ${module})\n`,
    });
    const whyFailed = {
      status: 1,
      stdout: "",
      stderr: "go: updates to go.mod needed",
    };

    // `answers` is keyed by module, or a function of the module and the options
    // of the spawn.
    const scanWithGoModWhy = async (
      answers,
      projectDir = gosumFixtureDir,
      { goWork = "", multiProject = false } = {},
    ) => {
      const actualFs = await import("../core/fs.js");
      const goModWhyCalls = [];
      const goModWhyArgs = [];
      const safeSpawnSync = sinon.stub().callsFake((cmd, args, opts) => {
        if (cmd === "go" && args?.[0] === "mod" && args?.[1] === "why") {
          const module = args[args.length - 1];
          goModWhyCalls.push(module);
          goModWhyArgs.push(args);
          return typeof answers === "function"
            ? answers(module, opts)
            : answers[module];
        }
        if (cmd === "go" && args?.[0] === "env" && args?.[1] === "GOWORK") {
          return { status: 0, stdout: `${goWork}\n`, stderr: "" };
        }
        return actualFs.safeSpawnSync(cmd, args, opts);
      });
      const { createGoBom } = await esmock("./nativeBom.js", {
        "../core/fs.js": { ...actualFs, safeSpawnSync },
      });
      const previousUseGosum = process.env.USE_GOSUM;
      process.env.USE_GOSUM = "true";
      try {
        const bomNSData = await createGoBom(projectDir, {
          multiProject,
          installDeps: false,
          specVersion: 1.7,
        });
        const scopeOf = (name) =>
          bomNSData.bomJson.components.find((component) =>
            component.purl?.includes(name),
          )?.scope;
        return { bomNSData, goModWhyArgs, goModWhyCalls, scopeOf };
      } finally {
        if (previousUseGosum === undefined) {
          delete process.env.USE_GOSUM;
        } else {
          process.env.USE_GOSUM = previousUseGosum;
        }
      }
    };

    it("scopes modules go mod why confirms as required and the rest as optional", async () => {
      const { goModWhyCalls, scopeOf } = await scanWithGoModWhy({
        "github.com/pkg/errors": whyConfirmed("github.com/pkg/errors"),
        "github.com/stretchr/testify": whyNotNeeded(
          "github.com/stretchr/testify",
        ),
        // Confirmed through a package of the module
        "golang.org/x/sys": whyConfirmed(
          "golang.org/x/sys",
          "golang.org/x/sys/unix",
        ),
      });

      assert.deepStrictEqual(goModWhyCalls, [
        "github.com/pkg/errors",
        "github.com/stretchr/testify",
        "golang.org/x/sys",
      ]);
      assert.strictEqual(scopeOf("github.com/pkg/errors"), "required");
      assert.strictEqual(scopeOf("github.com/stretchr/testify"), "optional");
      assert.strictEqual(scopeOf("golang.org/x/sys"), "required");
    });

    it("demotes nothing when go mod why fails part way", async () => {
      const { goModWhyCalls, scopeOf } = await scanWithGoModWhy({
        "github.com/pkg/errors": whyConfirmed("github.com/pkg/errors"),
        "github.com/stretchr/testify": whyNotNeeded(
          "github.com/stretchr/testify",
        ),
        "golang.org/x/sys": whyFailed,
      });

      assert.deepStrictEqual(goModWhyCalls, [
        "github.com/pkg/errors",
        "github.com/stretchr/testify",
        "golang.org/x/sys",
      ]);
      assert.strictEqual(scopeOf("github.com/pkg/errors"), "required");
      // go said testify is not needed, but the run is incomplete
      assert.strictEqual(scopeOf("github.com/stretchr/testify"), undefined);
      assert.strictEqual(scopeOf("golang.org/x/sys"), undefined);
    });

    it("stops calling go mod why after the first failure", async () => {
      const { goModWhyCalls, scopeOf } = await scanWithGoModWhy({
        "github.com/pkg/errors": whyFailed,
      });

      assert.deepStrictEqual(goModWhyCalls, ["github.com/pkg/errors"]);
      assert.strictEqual(scopeOf("github.com/pkg/errors"), undefined);
      assert.strictEqual(scopeOf("github.com/stretchr/testify"), undefined);
      assert.strictEqual(scopeOf("golang.org/x/sys"), undefined);
    });

    it("does not confirm a module from a package of a longer module path", async () => {
      const { scopeOf } = await scanWithGoModWhy({
        "github.com/pkg/errors": whyConfirmed(
          "github.com/pkg/errors",
          "github.com/pkg/errorsx/wrap",
        ),
        "github.com/stretchr/testify": whyNotNeeded(
          "github.com/stretchr/testify",
        ),
        "golang.org/x/sys": whyNotNeeded("golang.org/x/sys"),
      });

      assert.strictEqual(scopeOf("github.com/pkg/errors"), undefined);
    });

    it("never passes a go.sum name to go mod why as an option", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-gosum-option-"));
      copyFileSync(join(gosumFixtureDir, "go.mod"), join(tempDir, "go.mod"));
      writeFileSync(
        join(tempDir, "go.sum"),
        [
          "-modfile=/tmp/other.mod v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "-overlay=overlay.json v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
          "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=",
          "github.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=",
          "",
        ].join("\n"),
      );
      try {
        const { bomNSData, goModWhyArgs, scopeOf } = await scanWithGoModWhy(
          { "github.com/pkg/errors": whyConfirmed("github.com/pkg/errors") },
          tempDir,
        );

        // Only the module path is asked about, and after the end of options
        assert.deepStrictEqual(goModWhyArgs, [
          ["mod", "why", "-m", "-vendor", "--", "github.com/pkg/errors"],
        ]);
        assert.deepStrictEqual(
          bomNSData.bomJson.components.map((component) => component.purl),
          ["pkg:golang/github.com/pkg/errors@v0.9.1"],
        );
        // The crafted lines do not end scope detection for the other modules
        assert.strictEqual(scopeOf("github.com/pkg/errors"), "required");
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    const SUM = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const withGoSumProject = async (files, run) => {
      const dir = mkdtempSync(join(tmpdir(), "cdxgen-gosum-modules-"));
      try {
        for (const [name, content] of Object.entries(files)) {
          mkdirSync(dirname(join(dir, name)), { recursive: true });
          writeFileSync(join(dir, name), content);
        }
        await run(dir);
      } finally {
        rmSync(dir, { force: true, recursive: true });
      }
    };

    it("asks go mod why in the module each go.sum belongs to", async () => {
      await withGoSumProject(
        {
          "go.mod": "module example.com/app\n",
          "go.sum": `example.com/a v1.0.0 ${SUM}\nexample.com/none v1.0.0 ${SUM}\n`,
          "tools/go.mod": "module example.com/tools\n",
          "tools/go.sum": `example.com/b v1.0.0 ${SUM}\nexample.com/none v1.0.0 ${SUM}\n`,
          "broken/go.mod": "module example.com/broken\n",
          "broken/go.sum": `example.com/c v1.0.0 ${SUM}\n`,
        },
        async (dir) => {
          const neededIn = { "": "example.com/a", tools: "example.com/b" };
          const { scopeOf } = await scanWithGoModWhy(
            (module, { cwd }) => {
              const where = relative(dir, cwd);
              if (where === "broken") {
                return whyFailed;
              }
              return neededIn[where] === module
                ? whyConfirmed(module)
                : whyNotNeeded(module);
            },
            dir,
            { multiProject: true },
          );
          assert.strictEqual(scopeOf("example.com/a"), "required");
          assert.strictEqual(scopeOf("example.com/b"), "required");
          assert.strictEqual(scopeOf("example.com/none"), "optional");
          // The failure in one module leaves the answers of the others.
          assert.strictEqual(scopeOf("example.com/c"), undefined);
        },
      );
    });

    it("does not take a failed download for an unneeded module", async () => {
      const module = "github.com/pkg/errors";
      const downloading = {
        ...whyNotNeeded(module),
        stderr: "go: downloading github.com/pkg/errors v0.9.1\n",
      };
      // Without the sources, go answers the same each time.
      const offline = await scanWithGoModWhy(() => downloading);
      assert.deepStrictEqual(offline.goModWhyCalls, [module, module]);
      assert.strictEqual(offline.scopeOf(module), undefined);
      assert.strictEqual(offline.scopeOf("golang.org/x/sys"), undefined);
      // Once the sources are there, the second answer counts.
      let calls = 0;
      const online = await scanWithGoModWhy((name) =>
        calls++ ? whyNotNeeded(name) : downloading,
      );
      assert.strictEqual(online.scopeOf(module), "optional");
    });

    it("asks for the modules that a replacement stands for", async () => {
      await withGoSumProject(
        {
          "go.work":
            "go 1.21\n\nuse ./a\n\nreplace example.com/w => example.com/wfork v1.0.0\n",
          "a/go.mod": [
            "module example.com/a",
            "replace (",
            "\texample.com/one v1.0.0 => example.com/fork v1.0.0",
            "\texample.com/two => example.com/fork v1.0.0",
            "\texample.com/old => example.com/unusedfork v1.0.0",
            "\texample.com/dir => ./dir",
            ")",
            "",
          ].join("\n"),
          "a/go.sum": ["fork", "unusedfork", "wfork"]
            .map((name) => `example.com/${name} v1.0.0 ${SUM}\n`)
            .join(""),
        },
        async (dir) => {
          const { scopeOf } = await scanWithGoModWhy(
            (module) =>
              ["example.com/two", "example.com/w"].includes(module)
                ? whyConfirmed(module)
                : whyNotNeeded(module),
            dir,
            { goWork: join(dir, "go.work"), multiProject: true },
          );
          assert.strictEqual(scopeOf("example.com/fork"), "required");
          assert.strictEqual(scopeOf("example.com/wfork"), "required");
          assert.strictEqual(scopeOf("example.com/unusedfork"), "optional");
        },
      );
    });

    it("asks once for the members of a go.work, and apart from it for other modules", async () => {
      await withGoSumProject(
        {
          "go.work": "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n",
          "a/go.mod": "module example.com/a\n",
          "a/go.sum": `example.com/x v1.0.0 ${SUM}\n`,
          "b/go.mod": "module example.com/b\n",
          "b/go.sum": `example.com/x v1.1.0 ${SUM}\n`,
          "c/go.mod": "module example.com/c\n",
          "c/go.sum": `example.com/y v1.0.0 ${SUM}\n`,
        },
        async (dir) => {
          const asked = [];
          const { bomNSData } = await scanWithGoModWhy(
            (module, { cwd, env }) => {
              const where = relative(dir, cwd) === "c" ? "c" : "workspace";
              asked.push([module, where, env?.GOWORK]);
              return whyConfirmed(module);
            },
            dir,
            { goWork: join(dir, "go.work"), multiProject: true },
          );
          assert.deepStrictEqual(asked.sort(), [
            ["example.com/x", "workspace", undefined],
            ["example.com/y", "c", "off"],
          ]);
          // The workspace builds the higher version.
          assert.deepStrictEqual(
            bomNSData.bomJson.components
              .map((c) => [c["bom-ref"], c.scope])
              .sort(),
            [
              ["pkg:golang/example.com/x@v1.0.0", undefined],
              ["pkg:golang/example.com/x@v1.1.0", "required"],
              ["pkg:golang/example.com/y@v1.0.0", "required"],
            ],
          );
        },
      );
    });

    it("scopes only the version of a needed module that go.sum holds the content of", async () => {
      // Real `go mod why -m -vendor` answers for every module of the go.sum
      // `go mod tidy` wrote (Go 1.27), separated by `=== module` lines.
      const answers = {};
      const whyText = readFileSync(
        join("test", "data", "go-replace", "go-mod-why.txt"),
        "utf-8",
      );
      for (const block of whyText.split("=== ").filter(Boolean)) {
        const newline = block.indexOf("\n");
        answers[block.slice(0, newline).trim()] = {
          status: 0,
          stdout: block.slice(newline + 1),
        };
      }
      const actualFs = await import("../core/fs.js");
      const safeSpawnSync = sinon.stub().callsFake((cmd, args, opts) => {
        if (cmd === "go" && args?.[0] === "mod" && args?.[1] === "why") {
          return answers[args[args.length - 1]];
        }
        return actualFs.safeSpawnSync(cmd, args, opts);
      });
      const { createGoBom } = await esmock("./nativeBom.js", {
        "../core/fs.js": { ...actualFs, safeSpawnSync },
      });
      const previousUseGosum = process.env.USE_GOSUM;
      process.env.USE_GOSUM = "true";
      try {
        const bomNSData = await createGoBom(
          join("test", "data", "go-replace"),
          { multiProject: false, installDeps: false, specVersion: 1.7 },
        );
        const scopeOf = (ref) =>
          bomNSData.bomJson.components.find((c) => c["bom-ref"] === ref)?.scope;
        // go.sum names two versions of each of these modules, but holds the
        // content of only the one minimal version selection built; the other
        // was needed only to select versions.
        for (const [built, selectionOnly] of [
          [
            "pkg:golang/golang.org/x/sys@v0.1.0",
            "pkg:golang/golang.org/x/sys@v0.0.0-20210616094352-59db8d763f22",
          ],
          [
            "pkg:golang/github.com/ulikunitz/xz@v0.5.9",
            "pkg:golang/github.com/ulikunitz/xz@v0.5.8",
          ],
          [
            "pkg:golang/github.com/klauspost/compress@v1.11.4",
            "pkg:golang/github.com/klauspost/compress@v1.4.1",
          ],
        ]) {
          assert.strictEqual(scopeOf(built), "required", built);
          assert.strictEqual(scopeOf(selectionOnly), undefined, selectionOnly);
        }
        // go.sum names the replacement, and go needs the module it replaces.
        assert.strictEqual(
          scopeOf("pkg:golang/github.com/anchore/archiver/v3@v3.5.2"),
          "required",
        );
        assert.strictEqual(
          scopeOf("pkg:golang/github.com/creack/pty@v1.1.18"),
          "optional",
        );
      } finally {
        if (previousUseGosum === undefined) {
          delete process.env.USE_GOSUM;
        } else {
          process.env.USE_GOSUM = previousUseGosum;
        }
      }
    });
  });

  describe("createGoBom() with go list and go mod graph", () => {
    // `go list -deps` and `go mod graph` answer with output recorded from
    // Go 1.27 for the fixture project, its directories pointed at this
    // checkout.
    const scanWithGoOutput = async (projectDir, outputs, placeholders) => {
      const fill = (file) => {
        let text = readFileSync(file, "utf-8");
        for (const [placeholder, value] of Object.entries(placeholders)) {
          text = text.replaceAll(placeholder, value);
        }
        return text;
      };
      const actualFs = await import("../core/fs.js");
      const goCalls = [];
      const safeSpawnSync = sinon.stub().callsFake((cmd, args, opts) => {
        if (cmd === "go" && args?.[0] === "list") {
          goCalls.push("list");
          return { status: 0, stdout: fill(outputs.list), stderr: "" };
        }
        if (cmd === "go" && args?.[0] === "env") {
          goCalls.push("env");
          return {
            status: 0,
            stdout: outputs.env === undefined ? "go1.27.4\n" : outputs.env,
            stderr: "",
          };
        }
        if (cmd === "go" && args?.[0] === "mod" && args?.[1] === "graph") {
          goCalls.push("graph");
          return { status: 0, stdout: fill(outputs.graph), stderr: "" };
        }
        return actualFs.safeSpawnSync(cmd, args, opts);
      });
      const recordDegradation = sinon.stub();
      const actualLedger = await import("../core/buildLedger.js");
      const { createGoBom } = await esmock("./nativeBom.js", {
        "../core/fs.js": { ...actualFs, safeSpawnSync },
        "../core/buildLedger.js": { ...actualLedger, recordDegradation },
      });
      const bomNSData = await createGoBom(projectDir, {
        multiProject: false,
        installDeps: false,
        specVersion: 1.7,
      });
      return { bomNSData, goCalls, recordDegradation };
    };

    it("records no go.mod fallback for a module without dependencies", async () => {
      const projectDir = resolve(join("test", "data", "go-nodeps"));
      const { bomNSData, goCalls, recordDegradation } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
        },
        { "<PROJECT>": projectDir },
      );
      assert.deepStrictEqual(goCalls, ["list", "env", "graph"]);
      assert.deepStrictEqual(
        recordDegradation.getCalls().map((call) => call.args[0]),
        [],
      );
      assert.strictEqual(
        bomNSData.bomJson.metadata.component.name,
        "example.com/nodeps",
      );
      // A module without dependencies resolves to no module components, and
      // that is a complete answer; the stdlib the go directive declares
      // (go 1.22 stands for go1.22.0) still names what would have been
      // linked, whatever toolchain answered the scan.
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.22.0"],
      );
    });

    it("takes the parent from the go.work member it scans", async () => {
      const workspaceDir = resolve(
        join("test", "data", "go-replace", "workspace"),
      );
      const { bomNSData, recordDegradation } = await scanWithGoOutput(
        join(workspaceDir, "a"),
        {
          list: join(workspaceDir, "a-go-list-deps.txt"),
          graph: join(workspaceDir, "a-go-mod-graph.txt"),
        },
        { "<WORKSPACE>": workspaceDir, "<GOMODCACHE>": "/gomodcache" },
      );
      const parent = bomNSData.bomJson.metadata.component;
      assert.strictEqual(parent.name, "example.com/a");
      // The sibling member, which a imports, is a module of the same project.
      assert.deepStrictEqual(
        (parent.components || []).map((c) => c["bom-ref"]),
        ["pkg:golang/example.com/b"],
      );
      // The go.work of the workspace sits in the parent of the scanned
      // directory, which is outside it, so it is not consulted and the
      // member's own go 1.22 decides.
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        [
          "pkg:golang/github.com/burntsushi/toml@v1.3.2",
          "pkg:golang/stdlib@v1.22.0",
        ],
      );
      assert.strictEqual(recordDegradation.callCount, 0);
    });

    it("records the resolved toolchain while the go directive versions the stdlib", async () => {
      const projectDir = resolve(join("test", "data", "go-nodeps"));
      const { bomNSData, goCalls } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
          env: "go1.27.4\n",
        },
        { "<PROJECT>": projectDir },
      );
      // go list, then go env GOVERSION in the same directory, then go mod graph
      assert.deepStrictEqual(goCalls, ["list", "env", "graph"]);
      const parent = bomNSData.bomJson.metadata.component;
      assert.deepStrictEqual(
        parent.properties
          .filter((property) => property.name.startsWith("cdx:go:"))
          .map((property) => [property.name, property.value]),
        [
          ["cdx:go:moduleGoVersion", "1.22"],
          ["cdx:go:indirect", "false"],
          ["cdx:go:goDirective", "1.22"],
          ["cdx:go:dependencySource", "go-list"],
          ["cdx:go:resolvedToolchain", "1.27.4"],
          ["cdx:go:stdlibVersionSource", "go-directive"],
        ],
      );
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.22.0"],
      );
      // The edge runs from the root component to the stdlib, not the other way
      const rootEdge = bomNSData.bomJson.dependencies.find(
        (dependency) => dependency.ref === parent["bom-ref"],
      );
      assert.ok(rootEdge.dependsOn.includes("pkg:golang/stdlib@v1.22.0"));
    });

    it("copies only the crypto/tls and FIPS settings of the go.mod godebug block", async () => {
      // The block of the fixture also states http2client=0, which the
      // cdx:go:godebug vocabulary leaves out: the property carries the
      // settings the key-exchange enrichment reads, and the default line
      // that moves the GODEBUG base, so it says the same thing as the
      // DefaultGODEBUG line of a Go binary.
      const projectDir = resolve(join("test", "data", "go-godebug"));
      const { bomNSData } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
          env: "go1.27.4\n",
        },
        { "<PROJECT>": projectDir },
      );
      const parent = bomNSData.bomJson.metadata.component;
      assert.deepStrictEqual(
        parent.properties.find((property) => property.name === "cdx:go:godebug")
          ?.value,
        "default=go1.23,tlsmlkem=0,tlssecpmlkem=0",
      );
      assert.ok(
        !JSON.stringify(bomNSData.bomJson).includes("http2client"),
        "a setting outside the vocabulary stays out of the BOM",
      );
    });

    it("versions the stdlib from the go directive when go env named none", async () => {
      const projectDir = resolve(join("test", "data", "go-nodeps"));
      const { bomNSData } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
          env: "",
        },
        { "<PROJECT>": projectDir },
      );
      const parent = bomNSData.bomJson.metadata.component;
      assert.strictEqual(
        parent.properties.find(
          (property) => property.name === "cdx:go:resolvedToolchain",
        ),
        undefined,
      );
      assert.strictEqual(
        parent.properties.find(
          (property) => property.name === "cdx:go:stdlibVersionSource",
        )?.value,
        "go-directive",
      );
      // The go directive 1.22 stands for the toolchain go1.22.0, whether or
      // not a toolchain resolved the module graph.
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.22.0"],
      );
    });

    it("versions the stdlib from the toolchain directive the project declares", async () => {
      // The fixture from the issue: a project whose toolchain directive is
      // older than the Go on the scanner. Toolchain selection only moves up,
      // so go env GOVERSION reports the scanner's Go and says nothing about
      // the project; the declared toolchain versions the stdlib.
      const projectDir = resolve(join("test", "data", "go-declared-toolchain"));
      const { bomNSData, goCalls } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
          env: "go1.27.4\n",
        },
        { "<PROJECT>": projectDir },
      );
      assert.deepStrictEqual(goCalls, ["list", "env", "graph"]);
      const parent = bomNSData.bomJson.metadata.component;
      assert.deepStrictEqual(
        parent.properties
          .filter((property) => property.name.startsWith("cdx:go:"))
          .map((property) => [property.name, property.value]),
        [
          ["cdx:go:moduleGoVersion", "1.22.0"],
          ["cdx:go:indirect", "false"],
          ["cdx:go:goDirective", "1.22.0"],
          ["cdx:go:dependencySource", "go-list"],
          ["cdx:go:resolvedToolchain", "1.27.4"],
          ["cdx:go:toolchainDirective", "go1.22.1"],
          ["cdx:go:stdlibVersionSource", "toolchain-directive"],
        ],
      );
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.22.1"],
      );
      const stdlib = bomNSData.bomJson.components[0];
      assert.strictEqual(stdlib.version, "v1.22.1");
      assert.deepStrictEqual(stdlib.licenses, [
        { license: { id: "BSD-3-Clause" } },
      ]);
      assert.strictEqual(
        stdlib.cpe,
        "cpe:2.3:a:golang:go:1.22.1:*:*:*:*:*:*:*",
      );
      const rootEdge = bomNSData.bomJson.dependencies.find(
        (dependency) => dependency.ref === parent["bom-ref"],
      );
      assert.ok(rootEdge.dependsOn.includes("pkg:golang/stdlib@v1.22.1"));
    });

    it("keeps the resolved toolchain for a go.mod without a go line", async () => {
      // `go list` reports Go's implicit go 1.16 as the Go version of a module
      // whose go.mod has no go line. The project declared nothing there, so
      // the stdlib keeps the version go env reported.
      const projectDir = resolve(join("test", "data", "go-nogoline"));
      const { bomNSData, goCalls } = await scanWithGoOutput(
        projectDir,
        {
          list: join(projectDir, "go-list-deps.txt"),
          graph: join(projectDir, "go-mod-graph.txt"),
          env: "go1.27.4\n",
        },
        { "<PROJECT>": projectDir },
      );
      assert.deepStrictEqual(goCalls, ["list", "env", "graph"]);
      const parent = bomNSData.bomJson.metadata.component;
      assert.deepStrictEqual(
        parent.properties
          .filter((property) => property.name.startsWith("cdx:go:"))
          .map((property) => [property.name, property.value]),
        [
          ["cdx:go:moduleGoVersion", "1.16"],
          ["cdx:go:indirect", "false"],
          ["cdx:go:goDirective", "1.16"],
          ["cdx:go:dependencySource", "go-list"],
          ["cdx:go:resolvedToolchain", "1.27.4"],
          ["cdx:go:stdlibVersionSource", "go-env"],
        ],
      );
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.27.4"],
      );
    });

    it("falls back to the toolchain directive of the go.mod it parsed manually", async () => {
      const work = mkdtempSync(join(tmpdir(), "cdxgen-gomod-directives-"));
      try {
        writeFileSync(
          join(work, "go.mod"),
          [
            "module example.com/tc",
            "",
            "go 1.26.0",
            "",
            "toolchain go1.27.4",
            "",
            "require golang.org/x/text v0.21.0",
            "",
          ].join("\n"),
        );
        const actualFs = await import("../core/fs.js");
        const goCalls = [];
        const safeSpawnSync = sinon.stub().callsFake((cmd, args) => {
          if (cmd === "go" && args?.[0] === "list") {
            goCalls.push("list");
            return { status: 1, stdout: "", stderr: "no modules" };
          }
          if (cmd === "go" && args?.[0] === "env") {
            goCalls.push("env");
            return { status: 0, stdout: "", stderr: "" };
          }
          return actualFs.safeSpawnSync(cmd, args);
        });
        const { createGoBom } = await esmock("./nativeBom.js", {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
        });
        const bomNSData = await createGoBom(work, {
          multiProject: false,
          installDeps: false,
          specVersion: 1.7,
        });
        // The manual path records the directives without probing the toolchain
        // version. The one env call asks which go.work applies.
        assert.deepStrictEqual(goCalls, ["list", "env"]);
        const parent = bomNSData.bomJson.metadata.component;
        assert.deepStrictEqual(
          parent.properties
            .filter((property) => property.name.startsWith("cdx:go:"))
            .map((property) => [property.name, property.value]),
          [
            ["cdx:go:goDirective", "1.26.0"],
            ["cdx:go:toolchain", "go1.27.4"],
            ["cdx:go:toolchainDirective", "go1.27.4"],
            ["cdx:go:dependencySource", "go-mod"],
            ["cdx:go:stdlibVersionSource", "toolchain-directive"],
          ],
        );
        assert.deepStrictEqual(
          bomNSData.bomJson.components.map((c) => c["bom-ref"]),
          ["pkg:golang/golang.org/x/text@v0.21.0", "pkg:golang/stdlib@v1.27.4"],
        );
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    });

    // Creates a project from a go.mod text and an optional go.work text
    // beside the go.mod or above it, stubs the go commands the way the
    // existing manual-path test does (go list fails, go env answers nothing),
    // and scans through the manual go.mod path.
    const scanManualGoProject = async ({
      goMod,
      goWork,
      goWorkInModule = true,
      moduleDirName,
      multiProject = false,
      scanModuleDir = true,
    }) => {
      const work = mkdtempSync(join(tmpdir(), "cdxgen-go-declared-"));
      try {
        const moduleDir = moduleDirName ? join(work, moduleDirName) : work;
        mkdirSync(moduleDir, { recursive: true });
        writeFileSync(
          join(moduleDir, "go.mod"),
          ["module example.com/m", "", ...goMod, ""].join("\n"),
        );
        if (goWork !== undefined) {
          writeFileSync(
            join(goWorkInModule ? moduleDir : work, "go.work"),
            goWork,
          );
        }
        const actualFs = await import("../core/fs.js");
        const safeSpawnSync = sinon.stub().callsFake((cmd, args) => {
          if (cmd === "go" && args?.[0] === "list") {
            return { status: 1, stdout: "", stderr: "no modules" };
          }
          if (cmd === "go" && args?.[0] === "env") {
            return { status: 0, stdout: "", stderr: "" };
          }
          if (cmd === "go" && args?.[0] === "mod" && args?.[1] === "graph") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return actualFs.safeSpawnSync(cmd, args);
        });
        const { createGoBom } = await esmock("./nativeBom.js", {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
        });
        return await createGoBom(scanModuleDir ? moduleDir : work, {
          multiProject,
          installDeps: false,
          specVersion: 1.7,
        });
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    };
    const goProperties = (bomNSData) =>
      (bomNSData.bomJson.metadata.component.properties || [])
        .filter((property) => property.name.startsWith("cdx:go:"))
        .map((property) => [property.name, property.value]);

    describe("versions the stdlib from what the project declares on the manual path", () => {
      // The first row is the gap from the issue: before the change a go.mod
      // with only a go line and no usable Go produced no stdlib at all.
      const rows = [
        {
          name: "a go line with a patch versions the stdlib itself",
          goMod: ["go 1.22.0"],
          stdlibRef: "pkg:golang/stdlib@v1.22.0",
          source: "go-directive",
          goModProps: [["cdx:go:goDirective", "1.22.0"]],
        },
        {
          name: "a two-part go line from 1.21 on stands for go1.N.0",
          goMod: ["go 1.22"],
          stdlibRef: "pkg:golang/stdlib@v1.22.0",
          source: "go-directive",
          goModProps: [["cdx:go:goDirective", "1.22"]],
        },
        {
          name: "a two-part go line before 1.21 names the release itself",
          goMod: ["go 1.20"],
          stdlibRef: "pkg:golang/stdlib@v1.20",
          source: "go-directive",
          goModProps: [["cdx:go:goDirective", "1.20"]],
        },
        {
          name: "toolchain default names no version, so the go line decides",
          goMod: ["go 1.22.0", "", "toolchain default"],
          stdlibRef: "pkg:golang/stdlib@v1.22.0",
          source: "go-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "default"],
            ["cdx:go:toolchainDirective", "default"],
          ],
        },
        {
          name: "a toolchain pre-release is kept as written",
          goMod: ["go 1.22.0", "", "toolchain go1.28rc1"],
          stdlibRef: "pkg:golang/stdlib@v1.28rc1",
          source: "toolchain-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "go1.28rc1"],
            ["cdx:go:toolchainDirective", "go1.28rc1"],
          ],
        },
        {
          name: "the suffix of a rebuilt toolchain is stripped",
          goMod: ["go 1.22.0", "", "toolchain go1.21.3-mycorp"],
          stdlibRef: "pkg:golang/stdlib@v1.21.3",
          source: "toolchain-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "go1.21.3-mycorp"],
            ["cdx:go:toolchainDirective", "go1.21.3-mycorp"],
          ],
        },
        {
          name: "a go.mod without a go line declares nothing",
          goMod: ["require github.com/pkg/errors v0.9.1"],
          stdlibRef: undefined,
          source: undefined,
          goModProps: [],
        },
        {
          name: "the go.work of the module directory decides over go.mod",
          goMod: ["go 1.22.0", "", "toolchain go1.22.1"],
          goWork: "go 1.26.0\n\nuse .\n",
          stdlibRef: "pkg:golang/stdlib@v1.26.0",
          source: "go-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "go1.22.1"],
            ["cdx:go:toolchainDirective", "go1.22.1"],
          ],
          workProps: [["cdx:go:workGoDirective", "1.26.0"]],
        },
        {
          name: "the toolchain line of the go.work decides over its go line",
          goMod: ["go 1.22.0", "", "toolchain go1.22.1"],
          goWork: "go 1.26.0\n\ntoolchain go1.26.3\n\nuse .\n",
          stdlibRef: "pkg:golang/stdlib@v1.26.3",
          source: "toolchain-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "go1.22.1"],
            ["cdx:go:toolchainDirective", "go1.22.1"],
          ],
          workProps: [
            ["cdx:go:workGoDirective", "1.26.0"],
            ["cdx:go:workToolchainDirective", "go1.26.3"],
          ],
        },
        {
          name: "a go.work without go or toolchain lines leaves go.mod to decide",
          goMod: ["go 1.22.0", "", "toolchain go1.22.1"],
          goWork: "use .\n",
          stdlibRef: "pkg:golang/stdlib@v1.22.1",
          source: "toolchain-directive",
          goModProps: [
            ["cdx:go:goDirective", "1.22.0"],
            ["cdx:go:toolchain", "go1.22.1"],
            ["cdx:go:toolchainDirective", "go1.22.1"],
          ],
          workProps: [],
        },
      ];

      for (const row of rows) {
        it(row.name, async () => {
          const bomNSData = await scanManualGoProject({
            goMod: row.goMod,
            goWork: row.goWork,
          });
          const properties = goProperties(bomNSData);
          // The go.mod properties are unchanged in every row, and the work
          // properties hold the go.work lines as written.
          assert.deepStrictEqual(
            properties.filter(([name]) =>
              [
                "cdx:go:goDirective",
                "cdx:go:toolchain",
                "cdx:go:toolchainDirective",
              ].includes(name),
            ),
            row.goModProps,
            JSON.stringify(properties),
          );
          assert.deepStrictEqual(
            properties.filter(([name]) => name.startsWith("cdx:go:work")),
            row.workProps || [],
            JSON.stringify(properties),
          );
          assert.strictEqual(
            properties.find(
              ([name]) => name === "cdx:go:stdlibVersionSource",
            )?.[1],
            row.source,
          );
          const refs = bomNSData.bomJson.components.map((c) => c["bom-ref"]);
          if (row.stdlibRef) {
            assert.ok(refs.includes(row.stdlibRef), JSON.stringify(refs));
          } else {
            assert.ok(
              !refs.some((ref) => ref?.startsWith("pkg:golang/stdlib@")),
              JSON.stringify(refs),
            );
          }
        });
      }
    });

    it("lets the go.work of a parent inside the scanned directory decide", async () => {
      const bomNSData = await scanManualGoProject({
        goMod: ["go 1.22.0", "", "toolchain go1.22.1"],
        goWork: "go 1.26.0\n\nuse ./a\n",
        goWorkInModule: false,
        moduleDirName: "a",
        multiProject: true,
        scanModuleDir: false,
      });
      const parent = bomNSData.bomJson.metadata.component;
      assert.strictEqual(parent.name, "example.com/m");
      assert.deepStrictEqual(
        goProperties(bomNSData).filter(([name]) =>
          name.startsWith("cdx:go:work"),
        ),
        [["cdx:go:workGoDirective", "1.26.0"]],
      );
      assert.deepStrictEqual(
        goProperties(bomNSData).find(
          ([name]) => name === "cdx:go:stdlibVersionSource",
        )?.[1],
        "go-directive",
      );
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.26.0"],
      );
    });

    it("does not read a go.work above the scanned directory", async () => {
      const bomNSData = await scanManualGoProject({
        goMod: ["go 1.22.0"],
        goWork: "go 1.26.0\n",
        goWorkInModule: false,
        moduleDirName: "proj",
        scanModuleDir: true,
      });
      const properties = goProperties(bomNSData);
      assert.deepStrictEqual(
        properties.filter(([name]) => name.startsWith("cdx:go:work")),
        [],
      );
      assert.strictEqual(
        properties.find(([name]) => name === "cdx:go:stdlibVersionSource")?.[1],
        "go-directive",
      );
      assert.deepStrictEqual(
        bomNSData.bomJson.components.map((c) => c["bom-ref"]),
        ["pkg:golang/stdlib@v1.22.0"],
      );
    });
  });

  describe("createGoBom() with GO_CMD", () => {
    const scanWithCustomGo = async (useGosum) => {
      const work = mkdtempSync(join(tmpdir(), "cdxgen-go-cmd-"));
      const customGo = join(work, "bin", "custom-go");
      try {
        writeFileSync(
          join(work, "go.mod"),
          [
            "module example.com/tc",
            "",
            "go 1.26.0",
            "",
            "require golang.org/x/text v0.21.0",
            "",
          ].join("\n"),
        );
        writeFileSync(
          join(work, "go.sum"),
          "golang.org/x/text v0.21.0 h1:abc=\ngolang.org/x/text v0.21.0/go.mod h1:def=\n",
        );
        const actualFs = await import("../core/fs.js");
        const actualEnv = await import("../core/env.js");
        const goCalls = [];
        const safeSpawnSync = sinon.stub().callsFake((cmd, args, opts) => {
          if (cmd === customGo || cmd === "go") {
            goCalls.push([cmd, args.slice(0, 2).join(" ")]);
            return { status: 1, stdout: "", stderr: "stubbed" };
          }
          return actualFs.safeSpawnSync(cmd, args, opts);
        });
        const { createGoBom } = await esmock("./nativeBom.js", {
          "../core/fs.js": { ...actualFs, safeSpawnSync },
          "../core/env.js": { ...actualEnv, GO_CMD: customGo },
        });
        const previousUseGosum = process.env.USE_GOSUM;
        if (useGosum) {
          process.env.USE_GOSUM = "true";
        } else {
          delete process.env.USE_GOSUM;
        }
        try {
          await createGoBom(work, {
            multiProject: false,
            installDeps: false,
            specVersion: 1.7,
          });
        } finally {
          if (previousUseGosum === undefined) {
            delete process.env.USE_GOSUM;
          } else {
            process.env.USE_GOSUM = previousUseGosum;
          }
        }
        return { customGo, goCalls };
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    };

    it("runs go mod why through the configured executable", async () => {
      const { customGo, goCalls } = await scanWithCustomGo(true);
      assert.deepStrictEqual(goCalls, [
        [customGo, "env GOWORK"],
        [customGo, "mod why"],
      ]);
    });

    it("runs go list and go mod graph through the configured executable", async () => {
      const { customGo, goCalls } = await scanWithCustomGo(false);
      assert.deepStrictEqual(
        goCalls.filter(([cmd]) => cmd !== customGo),
        [],
      );
      const subcommands = goCalls.map(([, sub]) => sub);
      assert.ok(subcommands.includes("list -deps"));
      assert.ok(subcommands.includes("mod graph"));
    });
  });

  describe("createGoBom() resolves each module on its own", () => {
    const listRow = (path, { version = "", main = false, dir = "" } = {}) =>
      `'${path}|${version}|false||1.22|${main}|||||${dir}||||'`;
    const goModText = (name, requires = []) =>
      [
        `module ${name}`,
        "",
        "go 1.22",
        "",
        ...requires.map((r) => `require ${r}`),
        "",
      ].join("\n");

    // Writes a project from relative directory to file contents, and scans it
    // with a stub in place of every go command. `answer` gets the command and
    // the module directory relative to the project.
    const scanProject = async (
      files,
      answer,
      { featureFlags, projectType, env = {}, subDir, exclude } = {},
    ) => {
      const work = mkdtempSync(join(tmpdir(), "cdxgen-go-modules-"));
      const root = subDir ? join(work, subDir) : work;
      try {
        for (const [file, content] of Object.entries(files)) {
          const target = join(root, file);
          mkdirSync(dirname(target), { recursive: true });
          writeFileSync(target, content);
        }
        const actualFs = await import("../core/fs.js");
        const actualLedger = await import("../core/buildLedger.js");
        const actualExit = await import("../core/deferredExit.js");
        const actualActivity = await import("../core/activity.js");
        const actualTools = await import("../inventory/toolRequirements.js");
        const calls = [];
        const safeSpawnSync = sinon.stub().callsFake((cmd, args, opts) => {
          if (cmd !== "go") {
            return actualFs.safeSpawnSync(cmd, args, opts);
          }
          const call = {
            command: args.slice(0, args[0] === "list" ? 1 : 2).join(" "),
            module: relative(root, opts.cwd) || ".",
            gowork: opts.env?.GOWORK,
            shell: opts.shell,
          };
          calls.push(call);
          return {
            status: 0,
            stdout: "",
            stderr: "",
            ...answer(call, args, opts),
          };
        });
        const recordDegradation = sinon.stub();
        const deferFailOnError = sinon.stub();
        // The console and the environment are stubbed for this scan alone,
        // because the tests of this file run at the same time.
        const logs = [];
        const warnings = [];
        // The messages this scan reports, kept apart from those of the tests
        // that run at the same time.
        const notes = [];
        const actualMessages = await import("../core/messages.js");
        const { createGoBom } = await esmock(
          "./nativeBom.js",
          {
            "../core/fs.js": { ...actualFs, safeSpawnSync },
            "../ecosystems/goModules.js": await esmock(
              "../ecosystems/goModules.js",
              { "../core/fs.js": { ...actualFs, safeSpawnSync } },
            ),
            "../core/messages.js": {
              ...actualMessages,
              reportMessage: (code, values, options) => {
                const message = actualMessages.reportMessage(
                  code,
                  values,
                  options,
                );
                notes.push({
                  kind: code,
                  ecosystem: options?.ecosystem,
                  subject: options?.subject,
                  message: message.what,
                });
                return message;
              },
            },
            "../core/buildLedger.js": { ...actualLedger, recordDegradation },
            "../core/deferredExit.js": { ...actualExit, deferFailOnError },
            // A test that runs beside this one turns the dry-run mode on.
            "../inventory/toolRequirements.js": {
              ...actualTools,
              classifySpawnRestriction: () => undefined,
            },
            import: {
              console: {
                ...console,
                log: (message) => logs.push(`${message}`),
                warn: (message) => warnings.push(`${message}`),
              },
            },
          },
          {
            "../core/activity.js": {
              ...actualActivity,
              readEnvironmentVariable: (name, ...rest) =>
                name in env
                  ? env[name]
                  : actualActivity.readEnvironmentVariable(name, ...rest),
            },
          },
        );
        const bomNSData = await createGoBom(root, {
          multiProject: true,
          installDeps: false,
          specVersion: 1.7,
          featureFlags,
          projectType,
          exclude,
        });
        const bom = bomNSData.bomJson;
        const parent = bom.metadata.component;
        const source = (component) =>
          component.properties?.find(
            (p) => p.name === "cdx:go:dependencySource",
          )?.value;
        return {
          notes,
          bom,
          calls,
          deferred: deferFailOnError.getCalls().map((c) => c.args[1].detail),
          degradations: recordDegradation.getCalls().map((c) => c.args[0]),
          logs,
          warnings,
          refs: (bom.components || []).map((c) => c["bom-ref"]),
          root: [parent["bom-ref"], source(parent)],
          subs: (parent.components || []).map((c) => [c["bom-ref"], source(c)]),
          dependsOn: (ref) =>
            bom.dependencies.find((d) => d.ref === ref)?.dependsOn,
        };
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    };

    const rootRef = "pkg:golang/example.com/p";
    const toolsRef = "pkg:golang/example.com/tools";
    const uuidRef = "pkg:golang/github.com/google/uuid@v1.6.0";
    const pflagRef = "pkg:golang/github.com/spf13/pflag@v1.0.9";
    const twoModules = {
      "go.mod": goModText("example.com/p", ["github.com/google/uuid v1.6.0"]),
      "tools/go.mod": goModText("example.com/tools", [
        "github.com/spf13/pflag v1.0.9",
      ]),
    };
    const listFor = (module) => {
      if (module === "tools") {
        return [
          listRow("example.com/tools", { main: true }),
          listRow("github.com/spf13/pflag", { version: "v1.0.9" }),
        ].join("\n");
      }
      return [
        listRow("example.com/p", { main: true }),
        listRow("github.com/google/uuid", { version: "v1.6.0" }),
      ].join("\n");
    };
    const healthy = ({ command, module }) => {
      if (command === "list") {
        return { stdout: listFor(module) };
      }
      return command === "env GOVERSION" ? { stdout: "go1.27.4\n" } : {};
    };
    const failing = () => ({ status: 1, stderr: "stubbed" });

    // Answers `go list -e` with a package for each directory, and `go list
    // -deps` as for a healthy module. `runs` collects the patterns of the
    // latter.
    const listingPackages = (dirs, runs) => (call, args, opts) => {
      if (call.command === "list" && args[1] === "-e") {
        return {
          stdout: [
            "./...|",
            ...dirs.map((dir) => `example.com/p/${dir}|${join(opts.cwd, dir)}`),
          ].join("\n"),
        };
      }
      if (call.command === "list") {
        runs.push(args.slice(4));
      }
      return healthy(call);
    };
    const oneModule = {
      "go.mod": goModText("example.com/p", ["github.com/google/uuid v1.6.0"]),
      "src/a.go": "package src\n",
    };
    const templateDir = "node_modules/aws-cdk/lib/init-templates/app/go";
    const withTemplates = {
      ...oneModule,
      [`${templateDir}/%name%.template.go`]: "package main\n",
    };

    it("lists only the module's own packages when node_modules holds Go files", async () => {
      const runs = [];
      const scan = await scanProject(
        withTemplates,
        listingPackages(["src", templateDir], runs),
      );
      assert.deepStrictEqual(runs, [["example.com/p/src"]]);
      assert.deepStrictEqual(scan.root, [rootRef, "go-list"]);
      assert.deepStrictEqual(scan.degradations, []);
    });

    it("leaves out the packages of excluded directories", async () => {
      const runs = [];
      const files = { ...oneModule, "old/a.go": "package old\n" };
      await scanProject(files, listingPackages(["old", "src"], runs), {
        exclude: ["**/old/**"],
      });
      assert.deepStrictEqual(runs, [["example.com/p/src"]]);
    });

    it("keeps ./... when no directory with Go files is left out", async () => {
      const runs = [];
      const scan = await scanProject(
        { ...oneModule, "node_modules/x/index.js": "", "docs/a.md": "" },
        listingPackages(["src"], runs),
        { exclude: ["**/docs/**"] },
      );
      assert.deepStrictEqual(runs, [["./..."]]);
      assert.strictEqual(
        scan.calls.filter((c) => c.command === "list").length,
        1,
      );
    });

    it("splits a package list that would not fit a Windows command line", async () => {
      const runs = [];
      const dirs = Array.from(
        { length: 400 },
        (_, i) => `${"long".repeat(30)}${i}`,
      );
      await scanProject(withTemplates, listingPackages(dirs, runs));
      assert.ok(runs.length > 1);
      assert.ok(runs.every((run) => run.join(" ").length <= 30000));
      assert.deepStrictEqual(
        runs.flat(),
        dirs.map((dir) => `example.com/p/${dir}`),
      );
    });

    it("reads go.mod when the only Go files are below node_modules", async () => {
      const runs = [];
      const { "src/a.go": _source, ...files } = withTemplates;
      const scan = await scanProject(
        files,
        listingPackages([templateDir], runs),
      );
      assert.deepStrictEqual(runs, []);
      assert.ok(scan.refs.includes(uuidRef));
      assert.deepStrictEqual(scan.degradations, []);
    });

    it("uses the toolchain for a project below a directory named build", async () => {
      const scan = await scanProject(twoModules, healthy, {
        subDir: join("build", "app"),
      });
      assert.deepStrictEqual(
        scan.calls.filter((c) => c.command === "list").map((c) => c.module),
        [".", "tools"],
      );
      assert.deepStrictEqual(scan.root, [rootRef, "go-list"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-list"]]);
      assert.deepStrictEqual(scan.degradations, []);
    });

    it("reads only the module whose go list fails from its go.mod", async () => {
      const scan = await scanProject(twoModules, (call) =>
        call.module === "tools" && call.command !== "env GOWORK"
          ? failing()
          : healthy(call),
      );
      assert.deepStrictEqual(scan.root, [rootRef, "go-list"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod"]]);
      assert.ok(scan.refs.includes(uuidRef) && scan.refs.includes(pflagRef));
      assert.deepStrictEqual(scan.dependsOn(toolsRef), [pflagRef]);
      assert.deepStrictEqual(scan.degradations, ["go.mod-only-fallback"]);
      assert.deepStrictEqual(scan.deferred, ["the go list command failed"]);
    });

    it("keeps the first module as the root when only a later one resolves", async () => {
      const scan = await scanProject(twoModules, (call) =>
        call.module === "." && call.command !== "env GOWORK"
          ? failing()
          : healthy(call),
      );
      assert.deepStrictEqual(scan.root, [rootRef, "go-mod"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-list"]]);
      assert.deepStrictEqual(scan.dependsOn(rootRef), [
        uuidRef,
        "pkg:golang/stdlib@v1.22.0",
      ]);
    });

    it("names the module graph as the source when go mod graph answers", async () => {
      const scan = await scanProject(twoModules, (call) => {
        if (call.command === "mod graph") {
          return {
            stdout:
              "example.com/tools github.com/spf13/pflag@v1.0.9\nexample.com/p github.com/google/uuid@v1.6.0\n",
          };
        }
        return call.command === "list" ? failing() : {};
      });
      assert.deepStrictEqual(scan.root, [rootRef, "go-mod-graph"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod-graph"]]);
    });

    it("reports the failed go commands per module and drops no module", async () => {
      const scan = await scanProject(twoModules, failing);
      const failed = scan.notes.filter((note) => note.kind === "CDX1502");
      assert.ok(failed.length >= 2);
      assert.ok(failed.every((note) => note.ecosystem === "go"));
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod"]]);
      assert.deepStrictEqual(
        scan.calls.map((c) => c.shell),
        scan.calls.map(() => undefined),
      );
    });

    it("reports a failed go mod graph as such", async () => {
      const scan = await scanProject(twoModules, (call) =>
        call.command === "mod graph" ? failing() : healthy(call),
      );
      assert.deepStrictEqual(scan.deferred, [
        "the go module graph command failed",
        "the go module graph command failed",
      ]);
    });

    it("retries a module outside the go.work with GOWORK=off", async () => {
      const scan = await scanProject(twoModules, (call) => {
        if (call.command === "env GOWORK") {
          return { stdout: "/project/go.work\n" };
        }
        if (
          call.module === "tools" &&
          call.command === "list" &&
          call.gowork !== "off"
        ) {
          return failing();
        }
        return healthy(call);
      });
      assert.deepStrictEqual(
        scan.calls
          .filter((c) => c.module === "tools")
          .map((c) => [c.command, c.gowork]),
        [
          ["list", undefined],
          ["env GOWORK", undefined],
          ["list", "off"],
          ["env GOVERSION", "off"],
          ["mod graph", "off"],
        ],
      );
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-list"]]);
      assert.deepStrictEqual(scan.degradations, []);
      assert.deepStrictEqual(scan.deferred, []);
    });

    it("reads go.mod when every Go file of a module is excluded", async () => {
      const sources = {
        ...twoModules,
        "tools/tools.go": "//go:build tools\n\npackage tools\n",
      };
      const scan = await scanProject(sources, (call) => {
        if (call.command === "list" && call.module === "tools") {
          return { stdout: "" };
        }
        if (call.command === "mod graph" && call.module === "tools") {
          return {
            stdout: "example.com/tools github.com/spf13/pflag@v1.0.9\n",
          };
        }
        return healthy(call);
      });
      assert.ok(scan.refs.includes(uuidRef) && scan.refs.includes(pflagRef));
      assert.deepStrictEqual(scan.dependsOn(toolsRef), [pflagRef]);
      assert.deepStrictEqual(scan.root, [rootRef, "go-list"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod-graph"]]);
      assert.deepStrictEqual(scan.degradations, ["go.list-no-packages"]);
      const unmatched = scan.notes.filter((note) => note.kind === "CDX1503");
      assert.strictEqual(unmatched.length, 1);
      assert.ok(unmatched[0].message.includes("example.com/tools"));
      assert.ok(unmatched[0].message.includes("go.mod was used"));
      assert.strictEqual(unmatched[0].subject, "tools");
    });

    // These run the real go command, which decides what a build matches.
    for (const [name, source] of [
      [
        "a build tag",
        '//go:build cdxgen_never_set\n\npackage main\n\nimport "github.com/google/uuid"\n\nfunc main() { println(uuid.NewString()) }\n',
      ],
      [
        "a disabled cgo",
        'package main\n\nimport "C"\nimport "github.com/google/uuid"\n\nfunc main() { println(uuid.NewString()) }\n',
      ],
    ]) {
      it(`lists the dependencies of a module ${name} excludes`, async () => {
        const actualFs = await import("../core/fs.js");
        if (actualFs.safeSpawnSync("go", ["version"]).status !== 0) {
          return;
        }
        const scan = await scanProject(
          {
            "go.mod": goModText("example.com/p", [
              "github.com/google/uuid v1.6.0",
            ]),
            "go.sum":
              "github.com/google/uuid v1.6.0 h1:NIvaJDMOsjHA8n1jAhLSgzrAzy1Hgr+hNrb57e+94F0=\ngithub.com/google/uuid v1.6.0/go.mod h1:TIyPZe4MgqvfeYDBFedMoGGpEw/LqOeaOT+nhxU+yHo=\n",
            "main.go": source,
          },
          ({ command }, args, opts) =>
            command === "mod graph"
              ? { stdout: "example.com/p github.com/google/uuid@v1.6.0\n" }
              : actualFs.safeSpawnSync("go", args, {
                  ...opts,
                  env: { ...(opts.env || process.env), CGO_ENABLED: "0" },
                }),
        );
        assert.ok(scan.refs.includes(uuidRef));
        assert.deepStrictEqual(scan.dependsOn(rootRef), [uuidRef]);
        assert.deepStrictEqual(scan.root, [rootRef, "go-mod-graph"]);
        assert.deepStrictEqual(scan.degradations, ["go.list-no-packages"]);
        assert.strictEqual(
          scan.notes.filter((note) => note.kind === "CDX1503").length,
          1,
        );
      });
    }

    it("draws the edges of a module to the versions that module builds", async () => {
      const files = {
        "go.mod": goModText("example.com/app", [
          "github.com/spf13/pflag v1.0.5",
        ]),
        "tools/go.mod": goModText("example.com/tools", [
          "github.com/spf13/cobra v1.10.2",
          "github.com/spf13/pflag v1.1.0",
        ]),
      };
      const pflag = (version) => `github.com/spf13/pflag@${version}`;
      const scan = await scanProject(files, ({ command, module }) => {
        const isRoot = module === ".";
        const name = isRoot ? "example.com/app" : "example.com/tools";
        if (command === "list") {
          return {
            stdout: [
              listRow(name, { main: true }),
              listRow("github.com/spf13/pflag", {
                version: isRoot ? "v1.0.5" : "v1.1.0",
              }),
              ...(isRoot
                ? []
                : [listRow("github.com/spf13/cobra", { version: "v1.10.2" })]),
            ].join("\n"),
          };
        }
        if (command === "mod graph") {
          return {
            stdout: isRoot
              ? `${name} ${pflag("v1.0.5")}\n`
              : [
                  `${name} github.com/spf13/cobra@v1.10.2`,
                  `${name} ${pflag("v1.1.0")}`,
                  `github.com/spf13/cobra@v1.10.2 ${pflag("v1.0.5")}`,
                  "",
                ].join("\n"),
          };
        }
        return {};
      });
      assert.deepStrictEqual(
        scan.dependsOn("pkg:golang/github.com/spf13/cobra@v1.10.2"),
        [`pkg:golang/${pflag("v1.1.0")}`],
      );
      assert.deepStrictEqual(scan.dependsOn("pkg:golang/example.com/tools"), [
        "pkg:golang/github.com/spf13/cobra@v1.10.2",
        `pkg:golang/${pflag("v1.1.0")}`,
      ]);
    });

    it("reads go.mod when a module has no Go files", async () => {
      const scan = await scanProject(twoModules, (call) =>
        call.command === "list"
          ? { stdout: "" }
          : call.command === "mod graph"
            ? failing()
            : healthy(call),
      );
      assert.deepStrictEqual(scan.root, [rootRef, "go-mod"]);
      assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod"]]);
      assert.ok(scan.refs.includes(uuidRef) && scan.refs.includes(pflagRef));
      assert.deepStrictEqual(scan.degradations, []);
      assert.deepStrictEqual(scan.warnings, []);
      assert.ok(!scan.notes.some((note) => note.kind === "CDX1503"));
    });

    for (const [name, options] of [
      ["the feature flag", { featureFlags: ["go-mod-only"] }],
      ["GO_MOD_ONLY", { env: { GO_MOD_ONLY: "true" } }],
      [
        "the feature flag over USE_GOSUM",
        { featureFlags: ["go-mod-only"], env: { USE_GOSUM: "true" } },
      ],
    ]) {
      it(`starts no go process with ${name}`, async () => {
        const scan = await scanProject(
          {
            ...twoModules,
            "go.sum": "github.com/pkg/errors v0.9.1 h1:abc=\n",
          },
          healthy,
          options,
        );
        assert.deepStrictEqual(scan.calls, []);
        assert.deepStrictEqual(scan.root, [rootRef, "go-mod"]);
        assert.deepStrictEqual(scan.subs, [[toolsRef, "go-mod"]]);
        assert.ok(scan.refs.includes(uuidRef) && scan.refs.includes(pflagRef));
        assert.ok(!scan.refs.some((ref) => ref.includes("pkg/errors")));
        assert.deepStrictEqual(scan.degradations, ["go.mod-only-requested"]);
      });
    }

    it("runs no go command for a container file system", async () => {
      const scan = await scanProject(
        { ...twoModules, "build/go.mod": goModText("example.com/built") },
        healthy,
        { projectType: ["oci", "go"] },
      );
      assert.deepStrictEqual(scan.calls, []);
      assert.deepStrictEqual(
        scan.subs.map(([ref]) => ref),
        ["pkg:golang/example.com/built", toolsRef],
      );
      assert.deepStrictEqual(scan.degradations, []);
    });

    it("lists a module replaced by a directory once", async () => {
      // local is read before the module whose replace directive names it.
      const scan = await scanProject(
        {
          "go.mod": goModText("example.com/p"),
          "local/go.mod": goModText("example.com/local"),
          "x/go.mod": [
            goModText("example.com/x", ["example.com/local v0.0.0"]),
            "replace example.com/local => ../local",
            "",
          ].join("\n"),
        },
        healthy,
        { featureFlags: ["go-mod-only"] },
      );
      const local = "pkg:golang/example.com/local";
      assert.strictEqual(scan.refs.filter((ref) => ref === local).length, 1);
      assert.deepStrictEqual(
        scan.subs.map(([ref]) => ref),
        ["pkg:golang/example.com/x"],
      );
    });
  });

  describe("source file paths after post-processing", () => {
    it("leaves no absolute path of the scanning host in a scanned Go module", async () => {
      const work = mkdtempSync(join(tmpdir(), "cdxgen-gomod-relative-"));
      try {
        writeFileSync(
          join(work, "go.mod"),
          [
            "module example.com/tc",
            "",
            "go 1.26.0",
            "",
            "require golang.org/x/text v0.21.0",
            "",
          ].join("\n"),
        );
        const options = {
          multiProject: false,
          installDeps: false,
          specVersion: 1.7,
          // The module has no Go files, so go list would match no package.
          featureFlags: ["go-mod-only"],
        };
        const bomNSData = await createGoBom(work, options);
        // The CLI passes the scanned directory to postProcess and leaves
        // options.filePath unset, so the test does the same.
        const processed = await postProcess(bomNSData, { ...options }, work);
        const absolutePaths = [];
        const walk = (value) => {
          if (typeof value === "string") {
            if (
              value.startsWith("/") ||
              value.startsWith("\\") ||
              /^[A-Za-z]:[\\/]/.test(value)
            ) {
              if (value.includes(basename(work))) {
                absolutePaths.push(value);
              }
            }
            return;
          }
          if (Array.isArray(value)) {
            value.forEach(walk);
          } else if (value && typeof value === "object") {
            Object.values(value).forEach(walk);
          }
        };
        walk(processed.bomJson);
        assert.deepStrictEqual(absolutePaths, []);
        const text = processed.bomJson.components.find(
          (c) => c.name === "golang.org/x/text",
        );
        assert.ok(text, "the required module is a component");
        assert.strictEqual(
          text.properties?.find((p) => p.name === "internal:SrcFile")?.value,
          "go.mod",
        );
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    });
  });

  describe("createCocoaBom()", () => {
    it("should skip missing Podfile.lock when failOnError is false", async () => {
      const { createCocoaBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cocoa-"));
      const podFile = join(tempDir, "Podfile");
      writeFileSync(
        podFile,
        "platform :ios, '14.0'\n\ntarget 'TestApp' do\nend\n",
        "utf-8",
      );
      const consoleLogStub = sinon.stub(console, "log");
      try {
        const bomData = await createCocoaBom(tempDir, {
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: false,
        });
        assert.equal(bomData, undefined);
        assert.ok(
          getNotes().some(
            (note) => note.kind === "CDX1662" && note.ecosystem === "cocoa",
          ),
        );
      } finally {
        consoleLogStub.restore();
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    it("should not warn or exit for deep mode when Podfile.lock exists", async () => {
      const { createCocoaBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cocoa-deep-"));
      const podFile = join(tempDir, "Podfile");
      const lockFile = join(tempDir, "Podfile.lock");
      writeFileSync(
        podFile,
        "platform :ios, '14.0'\n\ntarget 'TestApp' do\nend\n",
        "utf-8",
      );
      writeFileSync(lockFile, "PODS: []\nDEPENDENCIES: []\n", "utf-8");
      const processExitStub = sinon.stub(process, "exit");
      try {
        await createCocoaBom(tempDir, {
          deep: true,
          failOnError: true,
          installDeps: false,
          multiProject: false,
        });
        sinon.assert.notCalled(processExitStub);
      } finally {
        processExitStub.restore();
        rmSync(tempDir, { force: true, recursive: true });
      }
    });
  });

  describe("createCocoaBom() with many pods", () => {
    // mergeDependencies rebuilds every edge it is given, so the number of
    // merges must not follow the number of pods.
    const scanPods = async (podCount) => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cocoa-many-"));
      const names = Array.from({ length: podCount }, (_, i) => `Pod${i}`);
      writeFileSync(
        join(tempDir, "Podfile"),
        "platform :ios, '14.0'\n\ntarget 'TestApp' do\nend\n",
        "utf-8",
      );
      writeFileSync(
        join(tempDir, "Podfile.lock"),
        [
          "PODS:",
          ...names.map((name) => `  - ${name} (1.0.0)`),
          "",
          "DEPENDENCIES:",
          ...names.map((name) => `  - ${name}`),
          "",
          "COCOAPODS: 1.15.0",
          "",
        ].join("\n"),
        "utf-8",
      );
      const previous = process.env.COCOA_FULL_SCAN;
      process.env.COCOA_FULL_SCAN = "false";
      let merges = 0;
      try {
        const depsUtils = await import("../inventory/depsUtils.js");
        const { createCocoaBom } = await esmock("./nativeBom.js", {
          "../inventory/depsUtils.js": {
            mergeDependencies: (...args) => {
              merges += 1;
              return depsUtils.mergeDependencies(...args);
            },
          },
        });
        const bomData = await createCocoaBom(tempDir, {
          failOnError: false,
          installDeps: false,
          multiProject: false,
        });
        return { bomData, merges };
      } finally {
        if (previous === undefined) {
          delete process.env.COCOA_FULL_SCAN;
        } else {
          process.env.COCOA_FULL_SCAN = previous;
        }
        rmSync(tempDir, { force: true, recursive: true });
      }
    };

    it("merges the pod dependencies once", async () => {
      const few = await scanPods(3);
      const many = await scanPods(12);
      assert.strictEqual(few.bomData.bomJson.components.length, 3);
      assert.strictEqual(many.bomData.bomJson.components.length, 12);
      assert.strictEqual(many.merges, few.merges);
    });
  });

  describe("createDartBom()", () => {
    it("names the project after the directory when pubspec.yaml is missing", async () => {
      const { createDartBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-dart-lock-only-"));
      copyFileSync("./test/data/pubspec.lock", join(tempDir, "pubspec.lock"));
      try {
        const bomData = await createDartBom(tempDir, {
          installDeps: false,
          multiProject: false,
          specVersion: 1.6,
        });
        const parentRef = bomData.parentComponent["bom-ref"];
        assert.ok(parentRef, "the lock file gets a parent component");
        assert.ok(bomData.bomJson.components.length > 0);
        const parentDeps = bomData.bomJson.dependencies.find(
          (d) => d.ref === parentRef,
        );
        assert.ok(parentDeps?.dependsOn.length, "direct dependencies are kept");
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });
  });

  describe("createLuaBom()", () => {
    it("lists a lock shared by several rockspecs once, against all of them", async () => {
      const { createLuaBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-lua-shared-lock-"));
      for (const file of [
        "luarocks.lock",
        "lua-resty-http-0.17.1-1.rockspec",
      ]) {
        copyFileSync(join("./test/data/lua-smoke", file), join(tempDir, file));
      }
      // A second rockspec for the same rock, as a scm-1 rockspec usually is,
      // declaring the one rock the committed rockspec leaves transitive.
      writeFileSync(
        join(tempDir, "lua-resty-http-scm-1.rockspec"),
        'package = "lua-resty-http"\nversion = "scm-1"\ndependencies = {\n   "lua-cjson >= 2.1",\n}\n',
      );
      try {
        const bomData = await createLuaBom(tempDir, {
          installDeps: false,
          multiProject: false,
          specVersion: 1.6,
        });
        const components = bomData.bomJson.components;
        assert.deepStrictEqual(components.map((c) => c.name).sort(), [
          "lua",
          "lua-cjson",
          "net-url",
        ]);
        for (const component of components) {
          assert.deepStrictEqual(
            component.properties
              .filter((p) => p.name === "cdx:luarocks:dependency")
              .map((p) => p.value),
            ["direct"],
          );
        }
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });
  });

  describe("createNimBom()", () => {
    it("lists a nimble.lock shared by several manifests once", async () => {
      const { createNimBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-nim-shared-lock-"));
      for (const file of ["example.nimble", "nimble.lock"]) {
        copyFileSync(join("./test/data/nim-smoke", file), join(tempDir, file));
      }
      writeFileSync(
        join(tempDir, "second.nimble"),
        'version = "0.1.0"\nrequires "results >= 0.5.0"\n',
      );
      try {
        const bomData = await createNimBom(tempDir, {
          installDeps: false,
          multiProject: false,
          specVersion: 1.6,
        });
        const refs = bomData.bomJson.dependencies.map((d) => d.ref);
        assert.strictEqual(new Set(refs).size, refs.length, refs.join(", "));
        assert.deepStrictEqual(
          bomData.bomJson.components.map((c) => c.name).sort(),
          ["results", "semver"],
        );
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    it("leaves every manifest its requirements when the lock lists none", async () => {
      const { createNimBom } = await import("./index.js");
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-nim-empty-lock-"));
      writeFileSync(join(tempDir, "nimble.lock"), '{"packages": {}}');
      writeFileSync(
        join(tempDir, "a.nimble"),
        'version = "0.1.0"\nrequires "alpha"\n',
      );
      writeFileSync(
        join(tempDir, "b.nimble"),
        'version = "0.1.0"\nrequires "beta"\n',
      );
      try {
        const bomData = await createNimBom(tempDir, {
          installDeps: false,
          multiProject: false,
          specVersion: 1.6,
        });
        assert.deepStrictEqual(
          bomData.bomJson.components.map((c) => c.name).sort(),
          ["alpha", "beta"],
        );
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });
  });

  describe("createBom() cargo cache support", () => {
    it("catalogs cached cargo crate archives via the cargo-cache project type", async () => {
      const originalCargoCacheDir = process.env.CARGO_CACHE_DIR;
      try {
        process.env.CARGO_CACHE_DIR = cargoCacheFixtureDir;
        const bomNSData = await createBom(cargoCacheFixtureDir, {
          deep: false,
          failOnError: true,
          installDeps: false,
          multiProject: false,
          projectType: ["cargo-cache"],
          specVersion: 1.6,
        });
        const bomJson = bomNSData?.bomJson || {};
        const components = bomJson.components || [];
        const serdeComponent = components.find(
          (component) => component.name === "serde",
        );
        assert.ok(serdeComponent);
        assert.strictEqual(serdeComponent.version, "1.0.217");
        assert.strictEqual(
          serdeComponent.properties.find(
            (property) => property.name === "cdx:cargo:cacheSource",
          )?.value,
          "registry-cache",
        );
      } finally {
        if (originalCargoCacheDir === undefined) {
          delete process.env.CARGO_CACHE_DIR;
        } else {
          process.env.CARGO_CACHE_DIR = originalCargoCacheDir;
        }
      }
    });

    it("creates a Cargo workspace BOM with workflow signals and matching audit findings", async () => {
      const options = {
        bomAudit: true,
        bomAuditCategories: "package-integrity",
        bomAuditMinSeverity: "low",
        failOnError: true,
        includeFormulation: true,
        installDeps: false,
        multiProject: true,
        projectType: ["cargo", "github"],
        specVersion: 1.7,
      };
      const bomNSData = await createBom(cargoFixtureDir, options);
      const processedBomNSData = await postProcess(
        bomNSData,
        options,
        cargoFixtureDir,
      );
      const bomJson = processedBomNSData?.bomJson || {};
      const coreComponent = (bomJson.components || []).find(
        (component) =>
          component.name === "core" &&
          component.properties?.some(
            (property) =>
              property.name === "cdx:cargo:workspaceDependencyResolved" &&
              property.value === "true",
          ),
      );
      const buildHelperComponent = (bomJson.components || []).find(
        (component) =>
          component.name === "build-helper" &&
          component.properties?.some(
            (property) =>
              property.name === "cdx:cargo:workspaceDependencyResolved" &&
              property.value === "true",
          ),
      );
      const cargoToolchainComponent = (bomJson.components || []).find(
        (component) =>
          component.properties?.some(
            (property) =>
              property.name === "cdx:github:action:role" &&
              property.value === "toolchain",
          ),
      );
      const cargoRunComponent = (bomJson.components || []).find((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:github:step:usesCargo" &&
            property.value === "true",
        ),
      );
      assert.strictEqual(
        coreComponent?.properties?.find(
          (property) =>
            property.name === "cdx:cargo:workspaceDependencyResolved",
        )?.value,
        "true",
      );
      assert.strictEqual(
        buildHelperComponent?.properties?.find(
          (property) => property.name === "cdx:cargo:dependencyKind",
        )?.value,
        "build",
      );
      assert.strictEqual(
        buildHelperComponent?.properties?.find(
          (property) => property.name === "cdx:cargo:resolvedWorkspaceMember",
        )?.value,
        "build-helper",
      );
      const ccComponent = (bomJson.components || []).find(
        (component) => component.name === "cc",
      );
      assert.ok(ccComponent, "expected the cc workspace dependency");
      // `cc = "1.2.0"` is a caret requirement inherited from
      // [workspace.dependencies], not a resolved version, so the component
      // keeps no version and a version-less purl (cdxgen issue #4716).
      assert.strictEqual(ccComponent.version, undefined);
      assert.strictEqual(ccComponent.purl, "pkg:cargo/cc");
      assert.strictEqual(
        cargoToolchainComponent?.properties?.find(
          (property) => property.name === "cdx:github:action:ecosystem",
        )?.value,
        "cargo",
      );
      assert.strictEqual(
        cargoRunComponent?.properties?.find(
          (property) => property.name === "cdx:github:step:cargoSubcommands",
        )?.value,
        "build,test",
      );
      const findings = await auditBom(bomJson, {
        bomAuditCategories: "package-integrity",
        bomAuditMinSeverity: "low",
      });
      assert.ok(findings.some((finding) => finding.ruleId === "INT-012"));
      assert.ok(findings.some((finding) => finding.ruleId === "INT-013"));
    });

    it("nests only manifest package components under the Rust parent component", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-rust-parent-"));
      const helperDir = join(tmpDir, "crates", "helper");
      mkdirSync(helperDir, { recursive: true });
      writeFileSync(
        join(tmpDir, "Cargo.toml"),
        `[package]
name = "demo-app"
version = "1.0.0"

[workspace]
members = ["crates/helper"]

[dependencies]
helper = { path = "crates/helper" }
serde = "1.0.0"
`,
      );
      writeFileSync(
        join(helperDir, "Cargo.toml"),
        `[package]
name = "helper"
version = "0.1.0"

[dependencies]
serde = "1.0.0"
`,
      );
      writeFileSync(
        join(tmpDir, "Cargo.lock"),
        `version = 3

[[package]]
name = "demo-app"
version = "1.0.0"
dependencies = ["helper", "serde"]

[[package]]
name = "helper"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.0"
checksum = "${"a".repeat(64)}"
`,
      );
      try {
        const bomData = await createRustBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          specVersion: 1.7,
        });
        const parentComponent = bomData.parentComponent;
        const nestedComponentNames = parentComponent.components.map(
          (component) => component.name,
        );
        assert.strictEqual(parentComponent.name, "demo-app");
        assert.deepStrictEqual(nestedComponentNames, ["helper"]);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });

    it("parses each Cargo manifest and resolves workspace members once per scan", async () => {
      const actualToml = await import("../core/toml.js");
      const actualGlob = await import("glob");
      const parseToml = sinon.spy(actualToml.parseToml);
      const globSync = sinon.spy(actualGlob.globSync);
      const { createRustBom: createRustBomWithSpies } = await esmock(
        "./nativeBom.js",
        {},
        {
          "../core/toml.js": { ...actualToml, parseToml },
          glob: { ...actualGlob, globSync },
        },
      );
      // The crates are the members of a workspace under the first root and
      // plain crates below a manifest without a [workspace] table under the
      // second. Either way every crate refers to the root and to `shared`,
      // and `three` reaches `shared` through a link back to the root.
      for (const rootManifest of [
        `[workspace]
members = ["crates/*"]
`,
        `[package]
name = "root"
version = "1.0.0"

[dependencies]
shared = { path = "crates/shared" }
`,
      ]) {
        const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-rust-once-"));
        const manifests = [rootManifest];
        writeFileSync(join(tmpDir, "Cargo.toml"), rootManifest);
        symlinkSync(tmpDir, join(tmpDir, "link"), "junction");
        for (const name of ["shared", "one", "two", "three"]) {
          const sharedPath =
            name === "three" ? "../../link/crates/shared" : "../shared";
          const manifest = `[package]
name = "${name}"
version = "1.0.0"
${name === "shared" ? "" : `\n[dependencies]\nshared = { path = "${sharedPath}" }\n`}`;
          mkdirSync(join(tmpDir, "crates", name), { recursive: true });
          writeFileSync(join(tmpDir, "crates", name, "Cargo.toml"), manifest);
          manifests.push(manifest);
        }
        try {
          for (const withLockFile of [false, true]) {
            if (withLockFile) {
              writeFileSync(
                join(tmpDir, "Cargo.lock"),
                `version = 3

[[package]]
name = "one"
version = "1.0.0"
dependencies = ["shared"]

[[package]]
name = "shared"
version = "1.0.0"
`,
              );
            }
            parseToml.resetHistory();
            globSync.resetHistory();
            const bomData = await createRustBomWithSpies(tmpDir, {
              installDeps: false,
              multiProject: true,
              specVersion: 1.7,
            });
            assert.deepStrictEqual(
              bomData.dependencies.find(
                (dependency) => dependency.ref === "pkg:cargo/three@1.0.0",
              )?.dependsOn,
              ["pkg:cargo/shared@1.0.0"],
            );
            for (const manifest of manifests) {
              assert.strictEqual(
                parseToml.getCalls().filter((call) => call.args[0] === manifest)
                  .length,
                1,
              );
            }
            assert.strictEqual(
              globSync
                .getCalls()
                .filter((call) =>
                  [call.args[0]].flat().includes("crates/*/Cargo.toml"),
                ).length,
              rootManifest.startsWith("[workspace]") ? 1 : 0,
            );
          }
        } finally {
          rmSync(tmpDir, { force: true, recursive: true });
        }
      }
    });

    it("keeps one component per path dependency crate in lockless scans (issue #4719)", async () => {
      const bomData = await createRustBom(cargoManifestRangesFixtureDir, {
        installDeps: false,
        multiProject: true,
        specVersion: 1.7,
      });
      const bomJson = bomData?.bomJson || {};
      const components = bomJson.components || [];
      // Without a Cargo.lock, a recursive scan parses both the root manifest
      // and each path crate's own manifest. Each crate must still end up as a
      // single component, described by its own [package] version, instead of a
      // version-less manifest entry next to the resolved crate.
      const localComponents = components.filter(
        (component) => component.name === "local",
      );
      assert.strictEqual(localComponents.length, 1);
      assert.strictEqual(localComponents[0].version, "0.2.3");
      assert.strictEqual(localComponents[0].purl, "pkg:cargo/local@0.2.3");
      // The merged component keeps the properties that trace the dependency
      // back to its local source.
      assert.strictEqual(
        localComponents[0].properties.find(
          (property) => property.name === "cdx:cargo:path",
        )?.value,
        "local",
      );
      const localNoverComponents = components.filter(
        (component) => component.name === "localnover",
      );
      assert.strictEqual(localNoverComponents.length, 1);
      assert.strictEqual(localNoverComponents[0].version, "0.3.0");
      assert.strictEqual(
        localNoverComponents[0].purl,
        "pkg:cargo/localnover@0.3.0",
      );
      assert.ok(
        !components.some((component) => component.purl === "pkg:cargo/local"),
        "the version-less manifest entry must not survive beside the resolved crate",
      );
      // The dependency graph names the same refs as the merged components.
      const rootEdges = (bomJson.dependencies || []).find(
        (dependency) => dependency.ref === "pkg:cargo/repro@0.1.0",
      );
      assert.ok(rootEdges?.dependsOn?.includes("pkg:cargo/local@0.2.3"));
      assert.ok(rootEdges?.dependsOn?.includes("pkg:cargo/localnover@0.3.0"));
    });

    it("converts transient keys on nested workspace members into schema-valid fields (issues #4326, #4327)", async () => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-rust-nested-"));
      const appDir = join(tmpDir, "crates", "amphora");
      const helperDir = join(tmpDir, "crates", "helper");
      mkdirSync(appDir, { recursive: true });
      mkdirSync(helperDir, { recursive: true });
      writeFileSync(
        join(tmpDir, "Cargo.toml"),
        `[workspace]
members = ["crates/*"]
resolver = "2"

[workspace.package]
repository = "https://github.com/example/amphora"
`,
      );
      writeFileSync(
        join(appDir, "Cargo.toml"),
        `[package]
name = "amphora"
version = "1.8.6-rc.1"
homepage = "https://example.com/amphora"
repository = "https://github.com/example/amphora"
license = "Apache-2.0"

[dependencies]
serde = "1.0.0"
`,
      );
      writeFileSync(
        join(helperDir, "Cargo.toml"),
        `[package]
name = "helper"

[dependencies]
libc = "0.2.159"
`,
      );
      writeFileSync(
        join(tmpDir, "Cargo.lock"),
        `# This file is automatically @generated by Cargo.
version = 3

[[package]]
name = "amphora"
version = "1.8.6-rc.1"
dependencies = ["serde"]

[[package]]
name = "helper"
version = "0.0.0"
dependencies = ["libc"]

[[package]]
name = "libc"
version = "0.2.159"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7065ecac245ccd827f4f93d1a94e9a5b3b2c69b0a07b7f045ad78a82e1706a29c"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8ab6ac9ca0e0b2f04e4c5552841e1c950c456d196d5e5c68c36e6e7b4410e2"
`,
      );
      const consoleWarnStub = sinon.stub(console, "warn");
      try {
        const bomData = await createBom(tmpDir, {
          installDeps: false,
          multiProject: true,
          projectType: ["rust"],
          projectName: "amphora",
          projectVersion: "1.8.6-rc.1",
          specVersion: 1.6,
        });
        // Unversioned local packages must not raise parse warnings (#4327).
        const parseWarnings = consoleWarnStub
          .getCalls()
          .map((call) => String(call.args[0] || ""))
          .filter((message) => message.includes("Failed to parse package"));
        assert.deepStrictEqual(
          parseWarnings,
          [],
          "unversioned cargo packages must parse without warnings",
        );
        const bomJson = bomData.bomJson;
        const collectNested = () => {
          const nested = [];
          for (const component of bomJson.components || []) {
            if (Array.isArray(component.components)) {
              nested.push(...component.components);
            }
          }
          if (Array.isArray(bomJson.metadata?.component?.components)) {
            nested.push(...bomJson.metadata.component.components);
          }
          return nested;
        };
        const nested = collectNested();
        assert.ok(nested.length >= 2, "expected nested workspace members");
        const nestedAmphora = nested.find((c) => c.name === "amphora");
        const nestedHelper = nested.find((c) => c.name === "helper");
        assert.ok(nestedAmphora, "expected amphora nested under the parent");
        assert.ok(nestedHelper, "expected helper nested under the parent");
        // Raw parser keys must never reach nested components (#4326).
        for (const component of nested) {
          for (const transientKey of [
            "homepage",
            "repository",
            "license",
            "bugs",
            "distribution",
            "_integrity",
            "qualifiers",
          ]) {
            assert.strictEqual(
              component[transientKey],
              undefined,
              `nested component ${component.name} must not carry ${transientKey}`,
            );
          }
        }
        // The data must be converted, not dropped.
        assert.ok(
          nestedAmphora.licenses?.some(
            (license) => license.license?.id === "Apache-2.0",
          ),
          "expected license converted into a licenses entry",
        );
        assert.ok(
          nestedAmphora.externalReferences?.some(
            (ref) =>
              ref.type === "website" &&
              ref.url === "https://example.com/amphora",
          ),
          "expected homepage converted to a website external reference",
        );
        assert.ok(
          nestedAmphora.externalReferences?.some(
            (ref) =>
              ref.type === "vcs" &&
              ref.url === "https://github.com/example/amphora",
          ),
          "expected repository converted to a vcs external reference",
        );
        // Cargo records unversioned packages as 0.0.0 (#4327).
        assert.strictEqual(nestedHelper.version, "0.0.0");
        assert.strictEqual(nestedHelper.purl, "pkg:cargo/helper@0.0.0");
        const flatHelper = bomJson.components.find(
          (component) => component.name === "helper",
        );
        assert.strictEqual(flatHelper?.purl, "pkg:cargo/helper@0.0.0");
        // The full document must survive strict schema validation.
        assert.ok(
          await validateBom(bomJson),
          "cargo workspace BOM must pass CycloneDX schema validation",
        );
      } finally {
        consoleWarnStub.restore();
        rmSync(tmpDir, { force: true, recursive: true });
      }
    });
  });

  describe("HBOM support", () => {
    it("delegates hbom project types to the hbom helper", async () => {
      const actualHbomHelpers = await import("../inventory/hbom.js");
      const createHbomDocument = sinon.stub().resolves({
        bomFormat: "CycloneDX",
        components: [],
        metadata: {
          component: {
            name: "Demo Board",
            type: "device",
            version: "rev-a",
          },
        },
        specVersion: "1.7",
      });
      const { createBom: createBomMocked } = await esmock("./index.js", {
        "../inventory/hbom.js": {
          ...actualHbomHelpers,
          createHbomDocument,
        },
      });

      const bomNSData = await createBomMocked(repoDir, {
        projectType: ["hbom"],
        specVersion: 1.7,
      });

      sinon.assert.calledOnce(createHbomDocument);
      assert.strictEqual(
        bomNSData?.bomJson?.metadata?.component?.name,
        "Demo Board",
      );
      assert.strictEqual(bomNSData?.parentComponent?.type, "device");
    });

    it("supports dry-run mode for hbom project types in the main CLI flow", async () => {
      setDryRunMode(true);
      resetRecordedActivities();

      try {
        const bomNSData = await createBom(repoDir, {
          projectType: ["hbom"],
          specVersion: 1.7,
        });

        assert.strictEqual(bomNSData?.bomJson?.bomFormat, "CycloneDX");
        assert.strictEqual(bomNSData?.bomJson?.specVersion, "1.7");
        assert.ok(Array.isArray(bomNSData?.bomJson?.components));
        assert.ok(bomNSData?.bomJson?.components.length >= 1);
        assert.ok(Array.isArray(bomNSData?.dependencies));
        assert.ok(
          ["darwin", "linux", "windows"].includes(
            hbomProperty(bomNSData.bomJson, "cdx:hbom:targetPlatform"),
          ),
        );
        // A dry run blocks every probe; that must not read as collector errors.
        for (const counter of [
          "commandErrorCount",
          "missingCommandCount",
          "partialSupportCount",
          "permissionDeniedCount",
          "timeoutCount",
        ]) {
          assert.strictEqual(
            hbomProperty(bomNSData.bomJson, `cdx:hbom:analysis:${counter}`),
            "0",
            counter,
          );
        }
      } finally {
        setDryRunMode(false);
        resetRecordedActivities();
      }
    });

    it("shows dedicated hbom command help", () => {
      const result = spawnSync(
        process.execPath,
        [join(repoDir, "bin", "hbom.js"), "--help", "all"],
        {
          cwd: repoDir,
          encoding: "utf8",
          env: buildMinimalCliEnv(),
        },
      );
      // The text is wrapped to the terminal width.
      const output = `${result.stdout}${result.stderr}`.replace(/\s+/g, " ");

      assert.strictEqual(result.status, 0);
      assert.match(output, /Output file\.\s+Default\s+hbom\.json/u);
      assert.match(output, /--include-runtime/u);
      assert.match(output, /--privileged/u);
      assert.match(output, /diagnostics/u);
      assert.match(output, /Windows: the TPM, BitLocker/u);
      assert.match(output, /elevated/u);
      assert.match(output, /Darwin only; ignored on Linux and Windows/u);
    });

    it("uses the invoked hbom binary name in help output", () => {
      const tempDir = mkdtempSync(join(repoDir, ".cdxgen-hbom-help-name-"));
      try {
        const slimScript = join(tempDir, "hbom-slim");
        copyFileSync(join(repoDir, "bin", "hbom.js"), slimScript);
        const result = spawnSync(process.execPath, [slimScript, "--help"], {
          cwd: tempDir,
          encoding: "utf8",
          env: buildMinimalCliEnv(),
        });
        const output = `${result.stdout}${result.stderr}`;

        assert.strictEqual(result.status, 0);
        assert.match(
          output,
          /Usage: hbom-slim \[diagnostics\|commands\] \[options\]/u,
        );
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    it("fails early when hbom include-runtime lacks osquery support", () => {
      const emptyPluginsDir = mkdtempSync(
        join(tmpdir(), "cdxgen-empty-plugins-"),
      );
      try {
        const result = spawnSync(
          process.execPath,
          [join(repoDir, "bin", "hbom.js"), "--include-runtime"],
          {
            cwd: repoDir,
            encoding: "utf8",
            env: buildMinimalCliEnv({
              CDXGEN_PLUGINS_DIR: emptyPluginsDir,
            }),
          },
        );
        const output = `${result.stdout}${result.stderr}`;

        assert.strictEqual(result.status, 1);
        assert.match(output, /--include-runtime/u);
        assert.match(output, /cdxgen-plugins-bin/u);
        assert.match(
          output,
          /'hbom' is the bundled option required for '--include-runtime' support/u,
        );
        assert.doesNotMatch(output, /About to generate OBOM/u);
      } finally {
        rmSync(emptyPluginsDir, { force: true, recursive: true });
      }
    });

    it("guides hbom-slim users to the standard binary for include-runtime", () => {
      const tempDir = mkdtempSync(join(repoDir, ".cdxgen-hbom-runtime-check-"));
      const emptyPluginsDir = mkdtempSync(
        join(tmpdir(), "cdxgen-empty-plugins-"),
      );
      try {
        const slimScript = join(tempDir, "hbom-slim");
        copyFileSync(join(repoDir, "bin", "hbom.js"), slimScript);
        const result = spawnSync(
          process.execPath,
          [slimScript, "--include-runtime"],
          {
            cwd: tempDir,
            encoding: "utf8",
            env: buildMinimalCliEnv({
              CDXGEN_PLUGINS_DIR: emptyPluginsDir,
            }),
          },
        );
        const output = `${result.stdout}${result.stderr}`;

        assert.strictEqual(result.status, 1);
        assert.match(output, /'hbom-slim' is hardware-only by default/u);
        assert.match(
          output,
          /Use 'hbom' for bundled '--include-runtime' support/u,
        );
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
        rmSync(emptyPluginsDir, { force: true, recursive: true });
      }
    });

    const hbomProperty = (bomJson, name) =>
      (bomJson?.properties || []).find((property) => property.name === name)
        ?.value;

    // Dry-run `cdxgen -t hbom` and return its execute rows from the JSON
    // activity report (printed after the progress lines on stderr).
    function dryRunCdxgenHbom(extraArgs = []) {
      const result = spawnSync(
        process.execPath,
        [
          join(repoDir, "bin", "cdxgen.js"),
          "-t",
          "hbom",
          "--no-banner",
          "--activity-report",
          "json",
          ...extraArgs,
        ],
        {
          cwd: repoDir,
          encoding: "utf8",
          env: buildMinimalCliEnv({ CDXGEN_DRY_RUN: "true" }),
        },
      );
      const reportStart = /(?:^|\n)\{\r?\n/u.exec(result.stderr);
      const report = reportStart
        ? JSON.parse(result.stderr.slice(reportStart.index))
        : undefined;
      return {
        result,
        rows: (report?.activities || []).filter(
          (activity) =>
            activity.kind === "execute" && activity.projectType === "hbom",
        ),
      };
    }

    it("reports the planned collector commands as blocked rows with short targets", () => {
      const { result, rows } = dryRunCdxgenHbom();

      assert.strictEqual(result.status, 0, result.stderr.slice(0, 500));
      assert.ok(rows.length > 0, "the plan should list at least one command");
      for (const row of rows) {
        assert.strictEqual(row.status, "blocked", row.commandId);
        assert.ok(row.commandId, JSON.stringify(row));
        assert.ok(
          row.target.length < 1000,
          `${row.commandId} target must not carry a script`,
        );
      }
      if (process.platform === "win32") {
        // One powershell.exe batch per domain, each named by its script digest
        assert.deepStrictEqual(
          rows.map((row) => row.commandId),
          [
            "windows-cim-platform",
            "windows-cim-storage-network",
            "windows-cim-display-media",
            "windows-pnp-devices",
            "windows-cim-trust",
          ],
        );
        for (const row of rows) {
          assert.match(
            row.target,
            /powershell\.exe -Command windows-[a-z-]+ script sha256:[0-9a-f]{12}$/iu,
          );
        }
        // the elevated-only batch is planned only when --privileged asks for it
        const privileged = dryRunCdxgenHbom(["--privileged"]).rows;
        assert.strictEqual(privileged.length, 6);
        assert.strictEqual(
          privileged.at(-1).commandId,
          "windows-cim-privileged",
        );
      }
    });

    it("honours --no-command-enrichment where cdx-hbom does", () => {
      const full = dryRunCdxgenHbom().rows.map((row) => row.commandId);
      const lean = dryRunCdxgenHbom(["--no-command-enrichment"]).rows.map(
        (row) => row.commandId,
      );

      if (process.platform === "linux") {
        assert.deepStrictEqual(lean, []);
      } else if (process.platform === "win32") {
        // windows-cim-platform is the core batch, so it always runs
        assert.deepStrictEqual(lean, ["windows-cim-platform"]);
      } else {
        // the Darwin collector only drops the battery enrichment
        assert.deepStrictEqual(
          lean,
          full.filter((id) => id !== "battery-status"),
        );
      }
    });

    it("honours --no-command-enrichment in the dedicated hbom command", () => {
      const blockedCount = (extraArgs) => {
        const result = spawnSync(
          process.execPath,
          [join(repoDir, "bin", "hbom.js"), "--dry-run", "-p", ...extraArgs],
          {
            cwd: repoDir,
            encoding: "utf8",
            env: buildMinimalCliEnv(),
          },
        );
        assert.strictEqual(result.status, 0, result.stderr.slice(0, 500));
        return Number(
          /(\d+) completed\s+(\d+) blocked/u.exec(result.stderr)?.[2],
        );
      };
      const full = blockedCount([]);
      const lean = blockedCount(["--no-command-enrichment"]);

      if (process.platform === "darwin") {
        assert.ok(lean <= full, `${lean} should not exceed ${full}`);
      } else {
        assert.ok(lean < full, `${lean} should be fewer than ${full}`);
      }
    });

    it("explains how to recover the denied enrichments of a Windows capture", () => {
      const inputFile = join(
        repoDir,
        "test",
        "data",
        "hbom-windows",
        "vm-parallels-std-local-privileged.json",
      );
      const result = spawnSync(
        process.execPath,
        [join(repoDir, "bin", "hbom.js"), "diagnostics", "--input", inputFile],
        {
          cwd: repoDir,
          encoding: "utf8",
          env: buildMinimalCliEnv(),
        },
      );
      const output = `${result.stdout}${result.stderr}`;

      assert.strictEqual(result.status, 0);
      assert.match(output, /Target: windows\/arm64/u);
      assert.match(output, /Permission denied: 5/u);
      assert.match(output, /windows-cim-privileged:tpm/u);
      assert.match(output, /elevated \(Run as administrator\) prompt/u);
      assert.match(output, /HBOM never prompts for elevation/u);
      assert.doesNotMatch(output, /Linux enrichments|non-interactive sudo/u);
    });

    it("supports the hbom diagnostics subcommand for existing BOM files", () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-hbom-diagnostics-"));
      try {
        const inputFile = join(tempDir, "hbom.json");
        writeFileSync(
          inputFile,
          JSON.stringify({
            bomFormat: "CycloneDX",
            components: [],
            metadata: {
              component: {
                name: "demo-host",
                properties: [
                  { name: "cdx:hbom:platform", value: "linux" },
                  { name: "cdx:hbom:architecture", value: "amd64" },
                ],
                type: "device",
              },
            },
            properties: [
              { name: "cdx:hbom:collectorProfile", value: "linux-amd64-v1" },
              {
                name: "cdx:hbom:evidence:commandDiagnosticCount",
                value: "2",
              },
              {
                name: "cdx:hbom:evidence:commandDiagnostic",
                value: JSON.stringify({
                  command: "lsusb",
                  installHint:
                    "Command not found: install the Linux package providing lsusb (commonly `usbutils`).",
                  issue: "missing-command",
                  message: "lsusb failed with missing-command",
                }),
              },
              {
                name: "cdx:hbom:evidence:commandDiagnostic",
                value: JSON.stringify({
                  command: "drm_info",
                  issue: "permission-denied",
                  message: "drm_info failed with permission-denied",
                  privilegeHint:
                    "Retry with --privileged to allow a non-interactive sudo attempt for permission-sensitive Linux commands.",
                }),
              },
            ],
            specVersion: "1.7",
            version: 1,
          }),
        );
        const result = spawnSync(
          process.execPath,
          [
            join(repoDir, "bin", "hbom.js"),
            "diagnostics",
            "--input",
            inputFile,
          ],
          {
            cwd: tempDir,
            encoding: "utf8",
            env: buildMinimalCliEnv(),
          },
        );
        const output = `${result.stdout}${result.stderr}`;

        assert.strictEqual(result.status, 0);
        assert.match(output, /HBOM diagnostics summary/u);
        assert.match(output, /Missing commands:\n- lsusb/u);
        assert.match(output, /Permission-sensitive enrichments:/u);
        assert.match(output, /--privileged/u);
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    it("supports dry-run mode in the dedicated hbom command", () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-hbom-dry-run-"));
      try {
        const outputFile = join(tempDir, "hbom.json");
        const result = spawnSync(
          process.execPath,
          [join(repoDir, "bin", "hbom.js"), "--dry-run"],
          {
            cwd: tempDir,
            encoding: "utf8",
            env: buildMinimalCliEnv(),
          },
        );
        const output = `${result.stdout}${result.stderr}`;

        assert.strictEqual(result.status, 0);
        assert.match(output, /cdxgen dry-run activity summary/u);
        assert.strictEqual(existsSync(outputFile), false);
      } finally {
        rmSync(tempDir, { force: true, recursive: true });
      }
    });

    it("rejects mixed hbom and sbom project types in the main CLI", () => {
      const result = spawnSync(
        process.execPath,
        [
          join(repoDir, "bin", "cdxgen.js"),
          "-t",
          "hbom",
          "-t",
          "js",
          "--no-banner",
        ],
        {
          cwd: repoDir,
          encoding: "utf8",
          env: buildMinimalCliEnv(),
        },
      );
      const output = `${result.stdout}${result.stderr}`;

      assert.strictEqual(result.status, 1);
      assert.match(output, /HBOM project types cannot be mixed/u);
    });
  });

  describe("createBom() CMake cache and submodule resolution", () => {
    // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable syntax
    it("strips unresolved ${VAR} from purls when no CMakeCache is available", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-"));
      writeFileSync(
        join(tempDir, "CMakeLists.txt"),
        // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake variable syntax
        'project(boost_algorithm VERSION "${BOOST_SUPERPROJECT_VERSION}" LANGUAGES CXX)\nfind_package(Boost ${BOOST_SUPERPROJECT_VERSION} REQUIRED)\n',
        "utf-8",
      );
      try {
        const bomData = await createBom(tempDir, {
          projectType: ["c"],
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: false,
        });
        const bom = bomData?.bomJson;
        assert.ok(bom, "BOM should be generated");
        const json = JSON.stringify(bom);
        assert.ok(
          !json.includes("%24%7B"),
          // biome-ignore lint/suspicious/noTemplateCurlyInString: literal CMake variable syntax
          "no percent-encoded ${...} should appear in any purl",
        );
        assert.ok(
          !json.includes("${"),
          // biome-ignore lint/suspicious/noTemplateCurlyInString: literal CMake variable syntax
          "no literal ${...} should appear in any purl or version",
        );
        const pc = bom.metadata?.component;
        assert.ok(pc.version === "" || !pc.version?.includes("$"));
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("keeps the root project the parent and one component per fetched dependency", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-"));
      mkdirSync(join(tempDir, "src"));
      mkdirSync(join(tempDir, "tools"));
      // a sub-project reusing the root name, read before the root file
      writeFileSync(
        join(tempDir, "src", "CMakeLists.txt"),
        "PROJECT(demo)\nfind_package(googletest REQUIRED)\n",
        "utf-8",
      );
      writeFileSync(
        join(tempDir, "tools", "CMakeLists.txt"),
        "project(demo_tools)\n",
        "utf-8",
      );
      writeFileSync(
        join(tempDir, "CMakeLists.txt"),
        [
          "cmake_minimum_required(VERSION 3.24)",
          "PROJECT(demo VERSION 1.0.0)",
          "include(FetchContent)",
          "FetchContent_Declare(googletest",
          "  GIT_REPOSITORY https://github.com/google/googletest.git",
          "  GIT_TAG v1.14.0)",
          "FetchContent_MakeAvailable(googletest)",
          "add_subdirectory(src)",
          "add_subdirectory(tools)",
          "",
        ].join("\n"),
        "utf-8",
      );
      try {
        // the scan root as given on the command line, absolute or relative
        for (const scanPath of [tempDir, relative(process.cwd(), tempDir)]) {
          const bomData = await createBom(scanPath, {
            projectType: ["c"],
            deep: false,
            failOnError: false,
            installDeps: false,
            multiProject: true,
          });
          const bom = bomData?.bomJson;
          assert.strictEqual(bom.metadata.component.name, "demo");
          assert.strictEqual(bom.metadata.component.version, "1.0.0");
          const names = bom.components.map((c) => c.name).sort();
          assert.deepStrictEqual(names, ["googletest"]);
          // a project() below the root is a part of the project
          const subs = bom.metadata.component.components || [];
          assert.deepStrictEqual(
            subs.map((c) => c.name),
            ["demo_tools"],
          );
          assert.ok(
            subs[0].properties.some(
              (p) =>
                p.name === "cdx:cmake:subprojectDir" && p.value === "tools",
            ),
          );
          const gtest = bom.components.find((c) => c.name === "googletest");
          assert.strictEqual(
            gtest.purl,
            "pkg:github/google/googletest@v1.14.0",
          );
        }
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("makes the project whose manifest is at the scan root the parent", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-parent-"));
      mkdirSync(join(tempDir, "tools", "ui"), { recursive: true });
      mkdirSync(join(tempDir, "scripts", "helper"), { recursive: true });
      writeFileSync(
        join(tempDir, "CMakeLists.txt"),
        "project(compiler VERSION 7.0 LANGUAGES C)\nfind_package(ZLIB REQUIRED)\n",
      );
      writeFileSync(
        join(tempDir, "tools", "ui", "package.json"),
        JSON.stringify({
          name: "compiler-ui",
          version: "0.1.0",
          dependencies: { "left-pad": "1.3.0" },
        }),
      );
      writeFileSync(
        join(tempDir, "tools", "ui", "package-lock.json"),
        JSON.stringify({
          name: "compiler-ui",
          version: "0.1.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "compiler-ui",
              version: "0.1.0",
              dependencies: { "left-pad": "1.3.0" },
            },
            "node_modules/left-pad": {
              version: "1.3.0",
              resolved:
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
          },
        }),
      );
      writeFileSync(
        join(tempDir, "scripts", "helper", "requirements.txt"),
        "requests==2.32.3\n",
      );
      try {
        const bomData = await createBom(tempDir, {
          projectType: ["js", "py", "c"],
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: true,
        });
        const parent = bomData.bomJson.metadata.component;
        assert.strictEqual(parent.name, "compiler");
        assert.ok(parent.purl.startsWith("pkg:generic/compiler"));
        const subs = (parent.components || []).map((c) => c.purl || c.name);
        assert.ok(
          subs.some((p) => `${p}`.startsWith("pkg:npm/compiler-ui")),
          JSON.stringify(subs),
        );
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("keeps the root package.json project the parent over a nested CMake project", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-parent-"));
      mkdirSync(join(tempDir, "native"), { recursive: true });
      writeFileSync(
        join(tempDir, "package.json"),
        JSON.stringify({
          name: "web-app",
          version: "2.0.0",
          dependencies: { "left-pad": "1.3.0" },
        }),
      );
      writeFileSync(
        join(tempDir, "package-lock.json"),
        JSON.stringify({
          name: "web-app",
          version: "2.0.0",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "web-app",
              version: "2.0.0",
              dependencies: { "left-pad": "1.3.0" },
            },
            "node_modules/left-pad": {
              version: "1.3.0",
              resolved:
                "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
            },
          },
        }),
      );
      writeFileSync(
        join(tempDir, "native", "CMakeLists.txt"),
        "project(addon VERSION 1.0 LANGUAGES CXX)\nfind_package(ZLIB REQUIRED)\n",
      );
      try {
        const bomData = await createBom(tempDir, {
          projectType: ["js", "c"],
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: true,
        });
        assert.strictEqual(bomData.bomJson.metadata.component.name, "web-app");
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("keeps the build's presets when C/C++ is scanned with other project types", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-"));
      writeFileSync(
        join(tempDir, "CMakeLists.txt"),
        "project(mixed VERSION 1.0.0 LANGUAGES C)\nfind_package(ZLIB REQUIRED)\n",
      );
      writeFileSync(
        join(tempDir, "CMakePresets.json"),
        JSON.stringify({
          version: 3,
          configurePresets: [{ name: "default", generator: "Ninja" }],
        }),
      );
      writeFileSync(
        join(tempDir, "package.json"),
        JSON.stringify({ name: "mixed-ui", version: "1.0.0" }),
      );
      try {
        const bomData = await createBom(tempDir, {
          projectType: ["c", "js"],
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: false,
        });
        assert.ok(
          (bomData.formulationList || []).some(
            (c) => c["bom-ref"] === "cmake-preset:default",
          ),
        );
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it("records the build's presets, compilers and hardening, and keeps its own headers out", async () => {
      const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-cmake-"));
      const buildDir = join(tempDir, "build", "release");
      mkdirSync(join(buildDir, "CMakeFiles", "3.30.2"), { recursive: true });
      mkdirSync(join(tempDir, "include", "demo"), { recursive: true });
      mkdirSync(join(tempDir, "src"));
      writeFileSync(
        join(tempDir, "CMakeLists.txt"),
        "project(demo VERSION 2.0.0 LANGUAGES C)\nadd_executable(demo src/main.c)\n",
      );
      writeFileSync(
        join(tempDir, "CMakePresets.json"),
        JSON.stringify({
          version: 3,
          configurePresets: [
            {
              name: "release",
              generator: "Ninja",
              // biome-ignore lint/suspicious/noTemplateCurlyInString: CMake preset macro
              binaryDir: "${sourceDir}/build/release",
              cacheVariables: { CMAKE_BUILD_TYPE: "Release" },
            },
          ],
        }),
      );
      writeFileSync(
        join(buildDir, "CMakeCache.txt"),
        "CMAKE_BUILD_TYPE:STRING=Release\nCMAKE_EXE_LINKER_FLAGS:STRING=-Wl,-z,relro\n",
      );
      writeFileSync(
        join(buildDir, "CMakeFiles", "3.30.2", "CMakeCCompiler.cmake"),
        'set(CMAKE_C_COMPILER "/opt/no-such-toolchain/bin/gcc")\nset(CMAKE_C_COMPILER_ID "GNU")\nset(CMAKE_C_COMPILER_VERSION "14.1.0")\n',
      );
      writeFileSync(
        join(buildDir, "compile_commands.json"),
        JSON.stringify([
          {
            directory: buildDir,
            file: join(tempDir, "src", "main.c"),
            arguments: [
              "/opt/no-such-toolchain/bin/gcc",
              `-I${join(tempDir, "include")}`,
              "-D_FORTIFY_SOURCE=2",
              "-c",
              join(tempDir, "src", "main.c"),
            ],
          },
        ]),
      );
      writeFileSync(
        join(tempDir, "include", "demo", "api.h"),
        "int api(void);\n",
      );
      writeFileSync(
        join(tempDir, "src", "main.c"),
        '#include "demo/api.h"\nint main(void) { return api(); }\n',
      );
      try {
        const bomData = await createBom(tempDir, {
          projectType: ["c"],
          deep: false,
          failOnError: false,
          installDeps: false,
          multiProject: false,
        });
        const formulation = bomData.formulationList || [];
        const preset = formulation.find(
          (c) => c["bom-ref"] === "cmake-preset:release",
        );
        assert.strictEqual(preset?.type, "data");
        const compiler = formulation.find(
          (c) => c["bom-ref"] === "cpp-compiler:gcc@14.1.0",
        );
        assert.strictEqual(compiler?.type, "platform");
        const props = Object.fromEntries(
          bomData.bomJson.metadata.component.properties.map((p) => [
            p.name,
            p.value,
          ]),
        );
        assert.strictEqual(props["cdx:cmake:buildType"], "Release");
        assert.strictEqual(props["cdx:cpp:hardening:fortifySource"], "2");
        assert.strictEqual(props["cdx:cpp:hardening:relro"], "partial");
        assert.ok(
          !(bomData.bomJson.components || []).some((c) => c.name === "api"),
          "the project's own header is not a component",
        );
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });
  });
});

describe("createCppBom() host development packages", () => {
  it("does not query the host's packages when hostDevPackages is off", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-cpp-hostdev-"));
    try {
      const slicesFile = join(dir, "usages.slices.json");
      writeFileSync(slicesFile, JSON.stringify({ objectSlices: [] }));
      const actualBinary = await import("../managers/binary.js");
      const executeOsQuery = sinon.stub().returns([]);
      const { createCppBom: createCppBomMocked } = await esmock(
        "./nativeBom.js",
        {
          "../managers/binary.js": { ...actualBinary, executeOsQuery },
        },
      );
      const options = {
        createMultiXBom: false,
        installDeps: false,
        multiProject: false,
        projectType: ["c"],
        usagesSlicesFile: slicesFile,
      };
      await createCppBomMocked(dir, { ...options, hostDevPackages: false });
      assert.strictEqual(executeOsQuery.callCount, 0);
      await createCppBomMocked(dir, { ...options });
      assert.ok(executeOsQuery.callCount > 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("createCppBom() in an image", () => {
  it("skips build files, and the manifests of installed packages, but not in a source scan", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-cpp-image-"));
    try {
      for (const [file, text] of Object.entries({
        "app/node_modules/nan/CMakeLists.txt":
          "project(nan)\nfind_package(Python)\n",
        "app/node_modules/nan/conanfile.txt": "[requires]\nzlib/1.2.13\n",
        "app/lib/python3.12/site-packages/sklearn/meson.build":
          "project('sklearn', 'c')\nomp = dependency('OpenMP')\n",
        "app/engine/CMakeLists.txt": "project(engine)\nfind_package(fmt)\n",
        "app/engine/conanfile.txt": "[requires]\npoco/1.13.3\n",
      })) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), text);
      }
      const namesOf = async (options) => {
        const { bomJson } = await createCppBom(join(root, "app"), {
          createMultiXBom: true,
          deep: false,
          installDeps: false,
          multiProject: true,
          ...options,
        });
        return bomJson.components.map(({ name }) => name).sort();
      };
      assert.deepStrictEqual(
        await namesOf({ projectType: ["oci"], allLayersExplodedDir: root }),
        ["poco"],
      );
      const inSource = await namesOf({ projectType: ["c"] });
      assert.ok(inSource.includes("OpenMP"), inSource.join());
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("createCppBom() without atom", () => {
  const fixtures = join("test", "data", "brotli-exposure");
  const autoOptions = {
    createMultiXBom: true,
    deep: false,
    installDeps: false,
    multiProject: false,
    projectType: ["c"],
  };

  it("keeps the ports a vcpkg manifest declares next to a CMake project", async () => {
    const bomData = await createCppBom(join(fixtures, "vcpkg-cmake"), {
      ...autoOptions,
    });
    const purls = bomData.bomJson.components.map((c) => c.purl);
    assert.ok(purls.includes("pkg:generic/brotli@1.1.0"), purls.join(", "));
    assert.ok(purls.includes("pkg:generic/zlib"), purls.join(", "));
    assert.ok(
      purls.includes("pkg:generic/unofficial-brotli"),
      purls.join(", "),
    );
  });

  it("reads a vcpkg manifest that has no CMake project beside it", async () => {
    const bomData = await createCppBom(join(fixtures, "vcpkg-only"), {
      ...autoOptions,
    });
    assert.ok(
      bomData.bomJson.components.some(
        (c) => c.purl === "pkg:generic/brotli@1.1.0",
      ),
    );
    assert.strictEqual(
      bomData.parentComponent?.purl,
      "pkg:generic/brotli-consumer@1.0.0",
    );
  });

  it("keeps only the required packages of a Conan manifest under --required-only", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-conan-required-"));
    try {
      // The manifest the report was filed with: a host requirement, tool and
      // test requirements, and sections after the requirements.
      const manifest = [
        "[requires]",
        "zlib/1.3.1",
        "",
        "[tool_requires]",
        "cmake/3.28.1",
        "",
        "[test_requires]",
        "gtest/1.14.0",
        "",
        "[generators]",
        "CMakeDeps",
        "CMakeToolchain",
        "",
        "[options]",
        "zlib/*:shared=True",
        "",
        "[conf]",
        "tools.cmake.cmaketoolchain:generator=Ninja",
        "",
        "[layout]",
        "cmake_layout",
        "",
      ].join("\n");
      const project = join(root, "conan-required");
      mkdirSync(project);
      writeFileSync(join(project, "conanfile.txt"), manifest);
      const bomData = await createCppBom(project, { ...autoOptions });
      assert.ok(bomData.bomJson.components.length, "no components");
      const requiredOnly = filterBom(bomData.bomJson, { requiredOnly: true });
      assert.deepStrictEqual(
        requiredOnly.components.map((c) => c.purl),
        ["pkg:conan/zlib@1.3.1"],
      );
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("merges the parent dependencies of every Conan lock in a scan", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-conan-parents-"));
    try {
      const lockOf = (refs) =>
        JSON.stringify(
          {
            graph_lock: {
              nodes: {
                0: { requires: ["1"], path: "conanfile.txt" },
                1: { ref: refs[0] },
                2: { ref: refs[1] },
              },
              revisions_enabled: false,
            },
            version: "0.4",
          },
          null,
          " ",
        );
      const subA = join(root, "sub-a");
      const subB = join(root, "sub-b");
      mkdirSync(subA);
      mkdirSync(subB);
      writeFileSync(join(subA, "conan.lock"), lockOf(["zstd/1.4.4"]));
      writeFileSync(join(subB, "conan.lock"), lockOf(["fmt/10.0.0"]));
      const bomData = await createCppBom(root, {
        ...autoOptions,
        multiProject: true,
        createMultiXBom: false,
      });
      const parentEntry = bomData.dependencies.find(
        (d) => d.ref === bomData.parentComponent?.["bom-ref"],
      );
      const parentRefs = parentEntry?.dependsOn || [];
      assert.ok(
        parentRefs.includes("pkg:conan/zstd@1.4.4"),
        `zstd missing from ${parentRefs}`,
      );
      assert.ok(
        parentRefs.includes("pkg:conan/fmt@10.0.0"),
        `fmt missing from ${parentRefs}`,
      );
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("reads a Conan manifest only as a regular file inside the scan, within a size limit", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-conan-bounded-"));
    const manifest = "[requires]\nzlib/1.2.13\n";
    // A scan that finds no component has no BOM at all.
    const purlsOf = async (dir) =>
      (await createCppBom(dir, { ...autoOptions }))?.bomJson?.components?.map(
        (c) => c.purl,
      ) ?? [];
    try {
      const plain = join(root, "plain");
      mkdirSync(plain);
      writeFileSync(join(plain, "conanfile.txt"), manifest);
      assert.ok((await purlsOf(plain)).some((p) => p.includes("zlib")));

      const oversized = join(root, "oversized");
      mkdirSync(oversized);
      writeFileSync(
        join(oversized, "conanfile.txt"),
        `${manifest}${"#".repeat(17 * 1024 * 1024)}\n`,
      );
      assert.ok(!(await purlsOf(oversized)).some((p) => p.includes("zlib")));

      // Creating a link needs a privilege on Windows.
      if (process.platform !== "win32") {
        const outside = join(root, "outside.txt");
        writeFileSync(outside, manifest);
        const linked = join(root, "linked");
        mkdirSync(linked);
        symlinkSync(outside, join(linked, "conanfile.txt"));
        assert.ok(!(await purlsOf(linked)).some((p) => p.includes("zlib")));
      }
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });

  it("versions a meson subproject from its wrap", async () => {
    const bomData = await createCppBom(join(fixtures, "meson-wrap"), {
      ...autoOptions,
    });
    const brotli = bomData.bomJson.components.find(
      (c) => c.name === "google-brotli",
    );
    assert.strictEqual(brotli?.purl, "pkg:generic/google-brotli@1.1.0");
  });

  it("versions a vendored brotli tree and records whether it has the fix", async () => {
    for (const [dir, version, fix] of [
      ["vendored", "1.2.0", "false"],
      ["vendored-fixed", "1.2.1", "true"],
    ]) {
      const bomData = await createCppBom(join(fixtures, dir), {
        ...autoOptions,
      });
      const brotli = bomData.bomJson.components.find(
        (c) =>
          c.purl?.startsWith("pkg:generic/brotli@") &&
          c.purl.includes("#third_party/brotli"),
      );
      assert.ok(
        brotli,
        `${dir}: ${bomData.bomJson.components.map((c) => c.purl).join(", ")}`,
      );
      assert.strictEqual(brotli.version, version);
      assert.strictEqual(
        brotli.cpe,
        `cpe:2.3:a:google:brotli:${version}:*:*:*:*:*:*:*`,
      );
      assert.ok(
        brotli.properties.some(
          (p) => p.name === "cdx:brotli:c:blockSwitchFix" && p.value === fix,
        ),
        dir,
      );
    }
  });
});

describe("createCppBom() with an installed vcpkg tree", () => {
  it("versions a declared port from vcpkg_installed in an auto-detected scan", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-vcpkg-installed-"));
    try {
      const fixture = join("test", "data", "brotli-exposure", "vcpkg-cmake");
      for (const file of ["vcpkg.json", "CMakeLists.txt", "main.c"]) {
        writeFileSync(join(dir, file), readFileSync(join(fixture, file)));
      }
      const info = join(dir, "build", "vcpkg_installed", "vcpkg", "info");
      mkdirSync(info, { recursive: true });
      writeFileSync(
        join(info, "brotli_1.1.0#2_x64-linux.list"),
        "x64-linux/include/brotli/decode.h\nx64-linux/lib/libbrotlidec.a\n",
      );
      const bomData = await createCppBom(dir, {
        createMultiXBom: true,
        deep: false,
        installDeps: false,
        multiProject: false,
        projectType: ["c"],
      });
      const brotli = bomData.bomJson.components.find(
        (c) => c.name === "brotli",
      );
      assert.strictEqual(brotli?.purl, "pkg:generic/brotli@1.1.0");
      const props = Object.fromEntries(
        brotli.properties.map((p) => [p.name, p.value]),
      );
      assert.strictEqual(props["cdx:vcpkg:triplet"], "x64-linux");
      assert.strictEqual(props["cdx:vcpkg:portVersion"], "2");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("createRustBom() with many lock files", () => {
  it("merges the Cargo.lock and Cargo.toml dependencies once", async () => {
    const lockCount = 6;
    const root = mkdtempSync(join(tmpdir(), "cdxgen-many-cargolocks-"));
    try {
      for (let i = 0; i < lockCount; i++) {
        const dir = join(root, `app${i}`);
        mkdirSync(dir);
        writeFileSync(
          join(dir, "Cargo.toml"),
          `[package]\nname = "app${i}"\nversion = "1.0.0"\n\n[dependencies]\ndep${i} = "2.0.0"\n`,
        );
        writeFileSync(
          join(dir, "Cargo.lock"),
          `version = 3\n\n[[package]]\nname = "app${i}"\nversion = "1.0.0"\ndependencies = ["dep${i}"]\n\n[[package]]\nname = "dep${i}"\nversion = "2.0.0"\nchecksum = "${"a".repeat(64)}"\n`,
        );
      }
      const depsUtils = await import("../inventory/depsUtils.js");
      const mergeDependencies = sinon.spy(depsUtils.mergeDependencies);
      const { createRustBom: createRustBomSpied } = await esmock(
        "./nativeBom.js",
        {
          "../inventory/depsUtils.js": { ...depsUtils, mergeDependencies },
        },
      );
      const bomData = await createRustBomSpied(root, {
        installDeps: false,
        multiProject: true,
        specVersion: 1.7,
      });
      assert.ok(
        mergeDependencies.callCount < lockCount,
        `mergeDependencies was called ${mergeDependencies.callCount} times`,
      );
      const refs = new Set(
        (bomData.bomJson.dependencies || []).map((d) => d.ref),
      );
      for (let i = 0; i < lockCount; i++) {
        assert.ok(
          [...refs].some((ref) => ref.includes(`/app${i}@1.0.0`)),
          `app${i}`,
        );
      }
    } finally {
      rmSync(root, { force: true, recursive: true });
    }
  });
  describe("findStackLockFiles()", () => {
    it("accepts a custom yaml lock only when its configuration names a snapshot", () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-stack-lock-"));
      try {
        writeFileSync(join(root, "ci.yaml.lock"), "");
        writeFileSync(join(root, "ci.yaml"), "\n\n  resolver: lts-22.0\n");
        writeFileSync(join(root, "other.yaml.lock"), "");
        writeFileSync(join(root, "other.yaml"), "name: x\nresolver_note: y\n");
        const found = findStackLockFiles(root, {}).map((f) => basename(f));
        assert.deepStrictEqual(found, ["ci.yaml.lock"]);
      } finally {
        rmSync(root, { force: true, recursive: true });
      }
    });

    it("reads a configuration made of blank lines in linear time", () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-stack-lock-"));
      try {
        writeFileSync(join(root, "ci.yaml.lock"), "");
        writeFileSync(join(root, "ci.yaml"), "\n".repeat(120000));
        const found = findStackLockFiles(root, {});
        assert.deepStrictEqual(found, []);
      } finally {
        rmSync(root, { force: true, recursive: true });
      }
    });
  });
});

describe("createRustBom() on a manifest-only project", () => {
  it("names the crate as the subject and records declared ranges without a lock", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-cargo-manifest-only-"));
    writeFileSync(
      join(tmpDir, "Cargo.toml"),
      `[package]
name = "manifest-only-crate"
version = "0.4.0"

[dependencies]
serde = "1.0"
pinned = "=2.1.0"

[dev-dependencies]
tempfile = "3.10"
`,
    );
    try {
      const bomData = await createRustBom(tmpDir, {
        installDeps: false,
        multiProject: false,
        specVersion: 1.7,
      });
      const bomJson = bomData?.bomJson || {};
      // The manifest's own crate names the component even without a lock.
      assert.strictEqual(
        bomJson.metadata?.component?.name,
        "manifest-only-crate",
      );
      assert.strictEqual(bomJson.metadata?.component?.version, "0.4.0");
      const comps = bomJson.components || [];
      const byName = (name) => comps.find((c) => c.name === name);
      // The crate is the subject, not an inventory row beside it.
      assert.strictEqual(byName("manifest-only-crate"), undefined);
      // A requirement range stays out of the version and is recorded as
      // declared on an external component.
      const serde = byName("serde");
      assert.strictEqual(serde?.version, undefined);
      assert.strictEqual(serde?.isExternal, true);
      assert.strictEqual(
        (serde?.properties || []).some(
          (p) =>
            p.name === "cdx:cargo:declaredVersionRange" && p.value === "1.0",
        ),
        true,
      );
      // An exact pin is a version, not a range.
      assert.strictEqual(byName("pinned")?.version, "2.1.0");
      assert.strictEqual(byName("pinned")?.isExternal, undefined);
      assert.strictEqual(await validateBom(bomJson), true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
