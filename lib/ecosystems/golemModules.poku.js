import { Buffer } from "node:buffer";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { collectGolemEvidence } from "./golem.js";
import { mergeGolemReports } from "./golemModules.js";
import { readLargeGolemReport } from "./golemReport.js";

const FIXTURES = resolve("test/data/golem-modules");

/**
 * A fixture report with the absolute paths of the fixture project filled in.
 */
function fixtureReport(name, file, root) {
  const text = readFileSync(
    join(FIXTURES, name, "golem-output", file),
    "utf-8",
  );
  return text
    .replaceAll("__ROOT__", root.split("\\").join("/"))
    .replaceAll("__CACHE__", "/gomodcache");
}

/**
 * analyzeGolemProject with golem replaced by a stub. `answer` receives the
 * directory golem was asked to analyze, relative to the project, and the
 * environment of the run; it returns a fixture file name, a report object, or
 * undefined for a failed run.
 */
async function analyzeWithStub(name, answer, options = {}, mocks = {}) {
  const root = join(FIXTURES, name, "project");
  const calls = [];
  const safeSpawnSync = sinon.stub().callsFake((_executable, args, spawn) => {
    const dir = relative(root, args[args.indexOf("--dir") + 1])
      .split("\\")
      .join("/");
    calls.push({ dir, gowork: spawn.env.GOWORK, args });
    const file = answer(dir, spawn.env);
    if (!file) {
      return { status: 1, stdout: "", stderr: "load failed" };
    }
    writeFileSync(
      args[args.indexOf("--out") + 1],
      typeof file === "string"
        ? fixtureReport(name, file, root)
        : JSON.stringify(file),
    );
    return { status: 0, stdout: "", stderr: "" };
  });
  const { analyzeGolemProject } = await esmock("./golem.js", {
    "../inventory/plugins.js": {
      resolvePluginBinary: sinon.stub().returns("golem"),
    },
    "../core/fs.js": { safeSpawnSync },
    ...mocks,
  });
  const logs = [];
  const errors = [];
  const originalLog = console.log;
  const originalError = console.error;
  console.log = (message) => logs.push(String(message));
  console.error = (message) => errors.push(String(message));
  resetRunState();
  try {
    const report = analyzeGolemProject(root, options);
    errors.push(
      ...getNotes()
        .filter((note) => note.ecosystem === "go")
        .map((note) => `${note.code} ${note.message}`),
    );
    return { report, calls, logs, errors, root };
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
}

const driftAnswer = (dir) => (dir === "svc" ? "svc.json" : "root.json");

const DRIFT_COMPONENTS = [
  { purl: "pkg:golang/example.com/m" },
  { purl: "pkg:golang/github.com/spf13/pflag@v1.0.5" },
  { purl: "pkg:golang/github.com/spf13/pflag@v1.1.0" },
];

const occurrences = (evidence, purl) =>
  Array.from(evidence.purlLocationMap[purl] || []).sort();

await describe("golem over the modules of a project", async () => {
  await it("runs golem in every project module and merges one report", async () => {
    const { report, calls, logs, root } = await analyzeWithStub(
      "drift",
      driftAnswer,
    );
    assert.deepStrictEqual(
      calls.map((call) => call.dir),
      ["", "svc"],
    );
    assert.strictEqual(report.options.directory, root);
    assert.strictEqual(report.runtime.workingDir, root);
    assert.deepStrictEqual(
      report.rootModules.map((module) => module.path),
      ["example.com/m", "example.com/m/svc"],
    );
    assert.strictEqual(report.stats.usageCount, 2);
    assert.strictEqual(report.stats.moduleCount, report.modules.length);
    assert.strictEqual(report.callGraph.stats.edgeCount, 2);
    assert.strictEqual(report.securitySignals.length, 2);
    assert.deepStrictEqual(
      report.memorySafetyFindings.map((finding) => [
        finding.file,
        finding.flow[0].file,
      ]),
      [
        ["main.go", "main.go"],
        ["svc/main.go", "svc/main.go"],
      ],
    );
    assert.ok(logs.some((line) => line.includes("2 Go modules")));
  });

  await it("puts the evidence on the version each module selects", async () => {
    const { report } = await analyzeWithStub("drift", driftAnswer);
    const evidence = collectGolemEvidence(report, DRIFT_COMPONENTS);
    assert.deepStrictEqual(
      occurrences(evidence, "pkg:golang/github.com/spf13/pflag@v1.0.5"),
      ["main.go#5"],
    );
    assert.deepStrictEqual(
      occurrences(evidence, "pkg:golang/github.com/spf13/pflag@v1.1.0"),
      ["svc/main.go#9"],
    );
    const frames =
      evidence.dataFlowFrames["pkg:golang/github.com/spf13/pflag@v1.1.0"];
    assert.ok(
      frames.flat().every((frame) => !frame.fullFilename.includes("v1.0.5")),
      "a call into v1.1.0 must not show a file of v1.0.5",
    );
  });

  await it("keeps the durable report equal to the merged one", async () => {
    const durableDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-modules-"));
    const durable = join(durableDir, "semantics.json");
    try {
      const { report } = await analyzeWithStub("drift", driftAnswer, {
        semanticsSlicesFile: durable,
      });
      assert.ok(existsSync(durable));
      assert.deepStrictEqual(
        JSON.parse(readFileSync(durable, "utf-8")),
        report,
      );
    } finally {
      rmSync(durableDir, { recursive: true, force: true });
    }
  });

  await it("keeps a report it cannot read at the durable path and says so", async () => {
    const durableDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-unread-"));
    const durable = join(durableDir, "semantics.json");
    try {
      const { report, errors } = await analyzeWithStub(
        "drift",
        () => "unreadable.json",
        { golemPatterns: "./...", semanticsSlicesFile: durable },
      );
      assert.strictEqual(report, undefined);
      assert.ok(existsSync(durable));
      assert.strictEqual(
        errors.filter((line) => line.includes("The golem analysis of")).length,
        1,
      );
    } finally {
      rmSync(durableDir, { recursive: true, force: true });
    }
  });

  await it("leaves out excluded modules and explicit patterns run at the root only", async () => {
    const excluded = await analyzeWithStub("drift", driftAnswer, {
      exclude: ["**/svc/**"],
    });
    assert.deepStrictEqual(
      excluded.calls.map((call) => call.dir),
      [""],
    );
    const patterns = await analyzeWithStub("drift", driftAnswer, {
      golemPatterns: "./svc/...",
    });
    assert.deepStrictEqual(
      patterns.calls.map((call) => call.dir),
      [""],
    );
    assert.strictEqual(patterns.logs.length, 0);
  });

  await it("names the module's own packages when node_modules holds Go files", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-golem-npm-"));
    try {
      mkdirSync(join(root, "node_modules", "x"), { recursive: true });
      writeFileSync(join(root, "go.mod"), "module example.com/p\n");
      writeFileSync(join(root, "node_modules", "x", "x.go"), "package x\n");
      const runs = [];
      const listFlags = [];
      const { analyzeGolemProject } = await esmock("./golem.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("golem"),
        },
        "../core/fs.js": {
          safeSpawnSync: (_executable, args) => {
            if (args.includes("--help")) {
              return { status: 0, stdout: "", stderr: "  -mod string" };
            }
            runs.push(args);
            writeFileSync(args[args.indexOf("--out") + 1], "{}");
            return { status: 0, stdout: "", stderr: "" };
          },
        },
        "./goModules.js": {
          listProjectGoPackages: (_dir, _leftOut, { flags } = {}) => {
            listFlags.push(flags);
            return ["example.com/p/a", "example.com/p/b"];
          },
        },
      });
      analyzeGolemProject(root, {});
      assert.strictEqual(
        runs[0][runs[0].indexOf("--patterns") + 1],
        "example.com/p/a,example.com/p/b",
      );
      // The packages are those of the build golem analyzes.
      analyzeGolemProject(root, { golemMod: "vendor", golemTags: "extra" });
      assert.deepStrictEqual(listFlags, [
        undefined,
        ["-mod=vendor", "-tags=extra"],
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  await it("keeps the other modules when one cannot be analyzed", async () => {
    const { report, errors } = await analyzeWithStub("drift", (dir) =>
      dir === "svc" ? undefined : "root.json",
    );
    assert.deepStrictEqual(
      report.rootModules.map((module) => module.path),
      ["example.com/m"],
    );
    assert.strictEqual(
      errors.filter((line) => line.includes("The golem analysis of")).length,
      1,
    );
    assert.ok(report.diagnostics.some((item) => item.kind === "recurse"));
  });

  await it("passes --no-recurse to the runs of a multi-module project only", async () => {
    const multi = await analyzeWithStub("drift", driftAnswer);
    assert.ok(multi.calls.every((call) => call.args.includes("--no-recurse")));
    const single = await analyzeWithStub("drift", driftAnswer, {
      exclude: ["**/svc/**"],
    });
    assert.ok(!single.calls[0].args.includes("--no-recurse"));
  });

  await it("reports a report without a main module and with a diagnostic as a failure", async () => {
    const nothing = {
      packages: [{ id: "./..." }],
      diagnostics: [{ kind: "load", message: "inconsistent vendoring" }],
    };
    const multi = await analyzeWithStub("drift", (dir) =>
      dir === "svc" ? nothing : "root.json",
    );
    assert.deepStrictEqual(
      multi.report.rootModules.map((module) => module.path),
      ["example.com/m"],
    );
    assert.strictEqual(
      multi.errors.filter((line) => line.includes("The golem analysis of"))
        .length,
      1,
    );
    assert.ok(
      multi.errors.some((line) => line.includes("inconsistent vendoring")),
    );
    const single = await analyzeWithStub("drift", () => nothing, {
      golemPatterns: "./...",
    });
    assert.strictEqual(single.report, undefined);
    assert.strictEqual(
      single.errors.filter((line) => line.includes("The golem analysis of"))
        .length,
      1,
    );
  });

  await it("does not call a module without Go files a failure", async () => {
    const { calls, errors, report } = await analyzeWithStub("drift", (dir) =>
      dir === "svc" ? {} : "root.json",
    );
    assert.strictEqual(calls.length, 2);
    assert.strictEqual(errors.length, 0);
    assert.strictEqual(report.rootModules.length, 1);
  });

  await it("analyzes the modules of a go.work without a root go.mod", async () => {
    const saved = process.env.GOWORK;
    delete process.env.GOWORK;
    try {
      const { report, calls, errors } = await analyzeWithStub(
        "workspace",
        (dir, env) => {
          if (dir === "a") {
            return "a.json";
          }
          // tools is not listed in go.work, so golem can load it only alone.
          return env.GOWORK === "off" ? "tools.json" : undefined;
        },
      );
      assert.deepStrictEqual(
        calls.map((call) => [call.dir, call.gowork]),
        [
          ["a", undefined],
          ["tools", undefined],
          ["tools", "off"],
        ],
      );
      assert.strictEqual(errors.length, 0);
      assert.strictEqual(report.supplyChain.goWorkPresent, true);
      const evidence = collectGolemEvidence(report, [
        { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
        { purl: "pkg:golang/github.com/spf13/cobra@v1.8.0" },
      ]);
      assert.deepStrictEqual(
        occurrences(evidence, "pkg:golang/github.com/spf13/cobra@v1.8.0"),
        ["tools/main.go#4"],
      );
    } finally {
      if (saved !== undefined) {
        process.env.GOWORK = saved;
      }
    }
  });
});

const signalReport = (modules, packagePaths) => ({
  modules,
  securitySignals: packagePaths.map((packagePath) => ({
    category: packagePath,
    packagePath,
  })),
});

const categories = (evidence, purl) =>
  (evidence.componentPropertiesMap[purl] || [])
    .filter((item) => item.name === "cdx:golem:securitySignalCategory")
    .map((item) => item.value);

const dependency = (path, version) => ({
  path,
  version,
  purl: `pkg:golang/${path}${version ? `@${version}` : ""}`,
});

await describe("golem module lookup", async () => {
  await it("gives a package the longest module path above it", () => {
    const modules = [
      dependency("github.com/a/b", "v1.0.0"),
      dependency("github.com/a/bc", "v1.0.0"),
      dependency("example.com/m", "v1.0.0"),
      dependency("example.com/m/svc", "v1.0.0"),
      dependency("gopkg.in/yaml.v3", "v3.0.1"),
    ];
    const evidence = collectGolemEvidence(
      signalReport(modules, [
        "github.com/a/bc/internal",
        "github.com/a/b/internal",
        "example.com/m/internal/h",
        "example.com/m/svc/internal",
        "gopkg.in/yaml.v3/internal",
      ]),
      modules,
    );
    assert.deepStrictEqual(
      modules.map((module) => categories(evidence, module.purl)),
      [
        ["github.com/a/b/internal"],
        ["github.com/a/bc/internal"],
        ["example.com/m/internal/h"],
        ["example.com/m/svc/internal"],
        ["gopkg.in/yaml.v3/internal"],
      ],
    );
  });

  await it("does not guess between two versions of one module path", () => {
    const v1 = dependency("github.com/spf13/pflag", "v1.0.5");
    const v2 = dependency("github.com/spf13/pflag", "v1.1.0");
    const evidence = collectGolemEvidence(
      {
        ...signalReport([v1, v2], ["github.com/spf13/pflag"]),
        cgo: {
          packages: [
            {
              packagePath: "github.com/spf13/pflag",
              modulePath: "github.com/spf13/pflag",
              modulePurl: v2.purl,
              directiveCount: 1,
            },
          ],
        },
      },
      [v1, v2],
    );
    assert.deepStrictEqual(categories(evidence, v1.purl), []);
    assert.deepStrictEqual(categories(evidence, v2.purl), []);
    assert.ok(
      evidence.componentPropertiesMap[v2.purl].some(
        (item) => item.name === "cdx:golem:cgo:directiveCount",
      ),
    );
  });

  await it("credits a version the BOM lacks only when the BOM has one version", () => {
    const report = {
      modules: [],
      usages: [
        {
          module: dependency("github.com/a/one", "v9.0.0"),
          range: { start: { filename: "a.go", line: 1 } },
        },
        {
          module: dependency("github.com/a/two", "v9.0.0"),
          range: { start: { filename: "a.go", line: 2 } },
        },
      ],
    };
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/github.com/a/one@v1.0.0" },
      { purl: "pkg:golang/github.com/a/two@v1.0.0" },
      { purl: "pkg:golang/github.com/a/two@v2.0.0" },
    ]);
    assert.deepStrictEqual(
      occurrences(evidence, "pkg:golang/github.com/a/one@v1.0.0"),
      ["a.go#1"],
    );
    assert.deepStrictEqual(Object.keys(evidence.purlLocationMap), [
      "pkg:golang/github.com/a/one@v1.0.0",
    ]);
  });

  await it("takes the target of a call from the purls of the edge", () => {
    const main = { ...dependency("example.com/m"), main: true };
    const v1 = dependency("github.com/spf13/pflag", "v1.0.5");
    const v2 = dependency("github.com/spf13/pflag", "v1.1.0");
    const evidence = collectGolemEvidence(
      {
        modules: [main, v1, v2],
        callGraph: {
          edges: [
            {
              sourceId: "example.com/m.main",
              targetId: "github.com/spf13/pflag.Parse",
              sourcePurl: main.purl,
              sinkPurl: v2.purl,
              position: { filename: "main.go", line: 3 },
            },
          ],
        },
      },
      [main, v1, v2],
    );
    assert.deepStrictEqual(occurrences(evidence, v1.purl), []);
    assert.deepStrictEqual(occurrences(evidence, v2.purl), ["main.go#3"]);
  });
});

describe("mergeGolemReports", () => {
  it("calls the module list complete only when every run says so", () => {
    const merge = (...known) =>
      mergeGolemReports(
        known.map((modulesComplete, index) => ({
          dir: join(FIXTURES, index ? "drift" : "workspace"),
          report: {
            runtime: modulesComplete === undefined ? {} : { modulesComplete },
          },
        })),
        FIXTURES,
      ).runtime.modulesComplete;
    assert.strictEqual(merge(true, true), true);
    assert.strictEqual(merge(true, false), false);
    assert.strictEqual(merge(false, true), false);
    assert.strictEqual(merge(true, undefined), false);
    assert.strictEqual(merge(undefined, undefined), undefined);
  });

  it("does not merge a __proto__ key into the shared prototype", () => {
    const merged = mergeGolemReports(
      [
        {
          dir: join(FIXTURES, "drift"),
          report: { stats: { usageCount: 1 } },
        },
        {
          dir: join(FIXTURES, "workspace"),
          report: JSON.parse(
            '{"stats":{"__proto__":{"polluted":true},"usageCount":1}}',
          ),
        },
      ],
      FIXTURES,
    );
    const { polluted } = {};
    delete Object.prototype.polluted;
    assert.strictEqual(polluted, undefined);
    assert.strictEqual(merged.stats.usageCount, 2);
  });
});

describe("a golem report too large for one JavaScript string", async () => {
  // The reports `isLarge` accepts count as too large, and are read in pieces.
  const limited = (isLarge = () => true, heapHolds = true) => ({
    "../parsers/largeJson.js": { isLargeJsonFile: isLarge },
    "./golemReport.js": {
      readLargeGolemReport: (file) =>
        heapHolds
          ? readLargeGolemReport(file, { maxTextBytes: 0, batchBytes: 512 })
          : undefined,
    },
  });
  // Run golem on the fixture project and return what is kept of the report.
  const analyze = async (answer, mocks, options = {}) => {
    const dir = mkdtempSync(join(tmpdir(), "golem-large-"));
    const durable = join(dir, "semantics.json");
    try {
      const outcome = await analyzeWithStub(
        "drift",
        answer,
        { semanticsSlicesFile: durable, ...options },
        mocks,
      );
      const kept = existsSync(durable)
        ? readFileSync(durable, "utf-8")
        : undefined;
      return { ...outcome, kept };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const evidence = (report) => {
    const components = report.modules.map(({ purl }) => ({ purl }));
    return collectGolemEvidence(report, components);
  };
  const one = { golemPatterns: "./..." };

  await it("gives the same evidence and is kept whole", async () => {
    const whole = await analyze(() => "root.json", {}, one);
    const pieces = await analyze(() => "root.json", limited(), one);
    assert.strictEqual(pieces.report.packages, undefined);
    assert.deepStrictEqual(evidence(pieces.report), evidence(whole.report));
    assert.strictEqual(pieces.kept, whole.kept);
    assert.strictEqual(pieces.calls.length, 1);
  });

  await it("is merged for the evidence and left out of the kept report", async () => {
    const whole = await analyze(driftAnswer, {});
    // The run of the second module, svc.
    const isLarge = (file) => file.endsWith("golem-1.json");
    const pieces = await analyze(driftAnswer, limited(isLarge));
    assert.strictEqual(
      evidence(pieces.report).metadataProperties.length,
      evidence(whole.report).metadataProperties.length,
    );
    assert.deepStrictEqual(
      evidence(pieces.report).purlLocationMap,
      evidence(whole.report).purlLocationMap,
    );
    const kept = JSON.parse(pieces.kept);
    assert.strictEqual(kept.rootModules.length, 1);
    assert.ok(kept.packages);
    assert.ok(
      kept.diagnostics.some(({ message }) => message.includes("too large")),
    );
  });

  await it("is kept and named with its size when it cannot be read", async () => {
    for (const [answer, mocks] of [
      ["root.json", limited(() => true, false)],
      ["unreadable.json", limited()],
    ]) {
      const { report, errors, kept, calls } = await analyze(
        () => answer,
        mocks,
        one,
      );
      assert.strictEqual(report, undefined);
      assert.strictEqual(calls.length, 1);
      const size = Buffer.byteLength(kept);
      assert.ok(size > 0);
      assert.ok(
        errors.some((line) =>
          line.includes(
            `could not be read; it may be too large, at ${size} bytes`,
          ),
        ),
      );
    }
  });
});
