import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

const writeBomFile = (bomFile, components = []) =>
  writeFileSync(
    bomFile,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: 1.7,
      components,
    }),
  );

const nugetComponent = {
  type: "library",
  name: "Serilog",
  purl: "pkg:nuget/Serilog@3.1.1",
};

const cryptoComponent = {
  type: "cryptographic-asset",
  name: "sha-256",
  "bom-ref": "crypto/algorithm/sha-256@2.16.840.1.101.3.4.2.1",
};

const methodsSlice = (pad = 0) => ({
  Metadata: { Tool: "Dosai", SchemaVersion: "4.0.0" },
  Methods: [],
  Dependencies: [],
  PackageReachability: [],
  CallGraph: { Nodes: [], Edges: [] },
  Services: [],
  AiComponents: [],
  Notes: "x".repeat(pad),
});

const writeMethodsSlice = (slicesFile, pad = 0) =>
  writeFileSync(slicesFile, JSON.stringify(methodsSlice(pad)));

const loadEvinser = (dosaiStubs = {}, cbomutilsStubs = {}) =>
  esmock("./evinser.js", {
    "../inventory/dosai.js": dosaiStubs,
    "../inventory/cbomutils.js": cbomutilsStubs,
  });

describe("evinse options wiring", () => {
  it("forwards exclude and the resolved deps slices file", async () => {
    const { buildEvinseOptions } = await import("./evinser.js");
    const sourceDir = join(tmpdir(), "some-dotnet-project");
    const evinseOptions = buildEvinseOptions(
      {
        projectType: ["dotnet"],
        deep: true,
        exclude: ["Tests/**"],
        depsSlicesFile: "deps.slices.json",
        includeCrypto: true,
        specVersion: 1.7,
      },
      { _: [sourceDir] },
      join(tmpdir(), "bom.cdx.json"),
    );
    assert.deepStrictEqual(evinseOptions.exclude, ["Tests/**"]);
    assert.strictEqual(
      evinseOptions.depsSlicesFile,
      resolve(sourceDir, "deps.slices.json"),
    );
  });

  it("forwards the dosai dependency-flow mode", async () => {
    const { buildEvinseOptions } = await import("./evinser.js");
    const evinseOptions = buildEvinseOptions(
      { projectType: ["dotnet"], dosaiDependencyFlows: "reachable" },
      { _: [join(tmpdir(), "some-dotnet-project")] },
      join(tmpdir(), "bom.cdx.json"),
    );
    assert.strictEqual(evinseOptions.dosaiDependencyFlows, "reachable");
  });

  it("forwards the settings a Go project is built with", async () => {
    const { buildEvinseOptions } = await import("./evinser.js");
    const forwarded = (options) => {
      const { golemOverlay, golemMod, golemTags, golemGoexperiment, ...rest } =
        buildEvinseOptions(options, { _: ["."] }, "bom.cdx.json");
      return [
        golemOverlay,
        golemMod,
        golemTags,
        golemGoexperiment,
        rest.golemPatterns,
      ];
    };
    assert.deepStrictEqual(
      forwarded({
        golemOverlay: "overlay.json",
        golemMod: "vendor",
        golemTags: "extra",
        golemGoexperiment: "jsonv2",
        golemPatterns: ".",
      }),
      ["overlay.json", "vendor", "extra", "jsonv2", "."],
    );
    // Patterns belong to the settings: alone they change nothing.
    assert.deepStrictEqual(forwarded({ golemPatterns: "." }), [
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
    ]);
  });

  it("forwards the choice to leave the Go standard library out", async () => {
    const { buildEvinseOptions } = await import("./evinser.js");
    const { golemIncludeStdlib } = buildEvinseOptions(
      { golemIncludeStdlib: false },
      { _: ["."] },
      "bom.cdx.json",
    );
    assert.strictEqual(golemIncludeStdlib, false);
  });

  it("forwards the project type so the slice creation can tell a container scan", async () => {
    const { buildEvinseOptions } = await import("./evinser.js");
    const evinseOptions = buildEvinseOptions(
      { projectType: ["oci"], deep: true },
      { _: [join(tmpdir(), "python:3.12-slim")] },
      join(tmpdir(), "bom.cdx.json"),
    );
    assert.deepStrictEqual(evinseOptions.projectType, ["oci"]);
    assert.deepStrictEqual(evinseOptions.language, ["oci"]);
    assert.strictEqual(evinseOptions.withReachables, true);
  });
});

describe("redirectEvidenceOutputForTemporaryScan()", () => {
  it("redirects the slice options a temporary scan did not name", async () => {
    const { redirectEvidenceOutputForTemporaryScan } = await import(
      "./evinser.js"
    );
    const ownedDir = join(tmpdir(), "cdxgen-evidence-test-owned");
    // deps.slices.json is the yargs default, so it counts as unnamed;
    // semantics.slices.json here differs from its default, so the
    // operator named it.
    const options = {
      scanPathIsTemporary: true,
      output: join(tmpdir(), "bom.json"),
      depsSlicesFile: "deps.slices.json",
      semanticsSlicesFile: "my-semantics.json",
    };
    const redirected = redirectEvidenceOutputForTemporaryScan(
      options,
      ownedDir,
    );
    assert.deepStrictEqual(redirected, [
      "depsSlicesFile",
      "usagesSlicesFile",
      "callsitesSlicesFile",
      "dataFlowSlicesFile",
      "reachablesSlicesFile",
    ]);
    assert.strictEqual(
      options.depsSlicesFile,
      join(ownedDir, "deps.slices.json"),
    );
    assert.strictEqual(
      options.usagesSlicesFile,
      join(ownedDir, "usages.slices.json"),
    );
    assert.strictEqual(options.semanticsSlicesFile, "my-semantics.json");
    // The BOM itself stays at the output path.
    assert.strictEqual(options.output, join(tmpdir(), "bom.json"));
  });

  it("leaves a scan whose directory is not temporary alone", async () => {
    const { redirectEvidenceOutputForTemporaryScan } = await import(
      "./evinser.js"
    );
    const options = { output: join(tmpdir(), "bom.json") };
    const redirected = redirectEvidenceOutputForTemporaryScan(
      options,
      join(tmpdir(), "cdxgen-evidence-elsewhere"),
    );
    assert.deepStrictEqual(redirected, []);
    assert.strictEqual(options.usagesSlicesFile, undefined);
    assert.strictEqual(options.depsSlicesFile, undefined);
  });
});

describe("createSlice() for container and OS scans", () => {
  it("never reaches atom for one, whatever the scan argument is", async () => {
    const executeAtomDetailed = sinon.stub().returns({ ran: true, ok: true });
    const { createSlice } = await esmock("./evinser.js", {
      "../inventory/atomUtils.js": { executeAtomDetailed },
    });
    // The image reference an evidence run would otherwise resolve as a path
    const imageRef = join(tmpdir(), "python:3.12-slim");
    for (const projectType of [["oci"], ["rootfs"], ["os"], ["windows"]]) {
      const retMap = await createSlice(projectType[0], imageRef, "reachables", {
        projectType,
      });
      assert.deepStrictEqual(retMap, {}, projectType);
    }
    assert.strictEqual(executeAtomDetailed.notCalled, true);

    // A usages run of the same shape is skipped as well
    const usagesRetMap = await createSlice("oci", imageRef, "usages", {
      projectType: ["oci"],
    });
    assert.deepStrictEqual(usagesRetMap, {});
    sinon.assert.notCalled(executeAtomDetailed);
  });

  it("still slices a source scan", async () => {
    const executeAtomDetailed = sinon.stub().returns({ ran: true, ok: false });
    const { createSlice } = await esmock("./evinser.js", {
      "../inventory/atomUtils.js": { executeAtomDetailed },
    });
    const sourceDir = mkdtempSync(join(tmpdir(), "cdxgen-slice-source-"));
    try {
      const retMap = await createSlice("python", sourceDir, "usages", {
        projectType: ["py"],
      });
      sinon.assert.calledOnce(executeAtomDetailed);
      assert.strictEqual(retMap.tempDirOwned, true);
      if (retMap.tempDir) {
        rmSync(retMap.tempDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(sourceDir, { recursive: true, force: true });
    }
  });
});

describe("defaultEvidenceLanguage() for a run without -t", () => {
  const bomOf = (...purls) => ({
    components: purls.map((purl) => ({ type: "library", purl })),
  });

  it("follows the packages of the generated BOM", async () => {
    const { defaultEvidenceLanguage } = await import("./evinser.js");
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-evidence-lang-"));
    try {
      const npm = (name) => `pkg:npm/${name}@1.0.0`;
      // Java stays the language of any project with Maven packages, however
      // many npm packages its frontend brings
      assert.strictEqual(
        defaultEvidenceLanguage(
          projectDir,
          bomOf(npm("a"), npm("b"), "pkg:maven/org.slf4j/slf4j-api@2.0.17"),
        ),
        "java",
      );
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, bomOf(npm("a"), npm("b"))),
        "js",
      );
      assert.strictEqual(
        defaultEvidenceLanguage(
          projectDir,
          bomOf(npm("a"), "pkg:pypi/requests@2.32.3", "pkg:pypi/flask@3.1.1"),
        ),
        "python",
      );
      assert.strictEqual(
        defaultEvidenceLanguage(
          projectDir,
          bomOf("pkg:golang/github.com/spf13/cobra@v1.9.1"),
        ),
        "go",
      );
      // Nothing the evidence step can analyse
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, bomOf()),
        undefined,
      );
      assert.strictEqual(defaultEvidenceLanguage(projectDir), undefined);
      assert.strictEqual(
        defaultEvidenceLanguage(
          projectDir,
          bomOf("pkg:hex/cowboy@2.12.0", "pkg:github/actions/checkout@v4"),
        ),
        undefined,
      );
      // Generic packages are C only when there are C sources
      const genericBom = bomOf("pkg:generic/zlib@1.3.1");
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, genericBom),
        undefined,
      );
      writeFileSync(
        join(projectDir, "main.c"),
        "int main(void) { return 0; }\n",
      );
      assert.strictEqual(defaultEvidenceLanguage(projectDir, genericBom), "c");
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, genericBom, {
          exclude: ["**/main.c"],
        }),
        undefined,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("counts the subject of a manifest-only BOM as the package it names", async () => {
    const { defaultEvidenceLanguage } = await import("./evinser.js");
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-evidence-lang-"));
    try {
      // A package.json with no lockfile and no dependencies produces a BOM
      // whose only package-shaped purl is the subject's own, so the evidence
      // language of the run comes from metadata.component (issue 5032).
      // Crypto-asset components carry no purl and cannot name it.
      const bom = {
        metadata: { component: { purl: "pkg:npm/jose@6.3.1" } },
        components: [
          { type: "cryptographic-asset", name: "AES-CBC 128" },
          { type: "cryptographic-asset", name: "RSASSA-PKCS1-v1_5" },
        ],
      };
      assert.strictEqual(defaultEvidenceLanguage(projectDir, bom), "js");
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, {
          metadata: { component: { purl: "pkg:maven/com.acme/app@1.0.0" } },
          components: [],
        }),
        "java",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("analyzeProject() dotnet slice reuse", () => {
  it("reuses the deps slice for usages instead of running dosai twice", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-reuse-"));
    try {
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeMethodsSlice(depsSlicesFile, 2048);
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon.stub();
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          depsSlicesFile,
        },
      );
      sinon.assert.notCalled(createDosaiMethodsSlice);
      assert.strictEqual(sliceArtefacts.usagesSlicesFile, depsSlicesFile);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("prefers the user's usages slices file over the deps slice", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-usages-"));
    try {
      const usagesSlicesFile = join(tmpDir, "usages.slices.json");
      writeMethodsSlice(usagesSlicesFile, 2048);
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeMethodsSlice(depsSlicesFile, 2048);
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon.stub();
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          usagesSlicesFile,
          depsSlicesFile,
        },
      );
      sinon.assert.notCalled(createDosaiMethodsSlice);
      assert.strictEqual(sliceArtefacts.usagesSlicesFile, usagesSlicesFile);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("runs dosai methods once with the exclude patterns when no deps slice exists", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-fresh-"));
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon
        .stub()
        .callsFake((_src, outputFile) => {
          writeMethodsSlice(outputFile);
          return true;
        });
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          exclude: ["Tests/**", "Build/**"],
        },
      );
      sinon.assert.calledOnce(createDosaiMethodsSlice);
      assert.deepStrictEqual(
        createDosaiMethodsSlice.firstCall.args[2].exclude,
        ["Tests/**", "Build/**"],
      );
      assert.ok(sliceArtefacts.usagesSlicesFile);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("reruns dosai when the deps slice is too small to be usable", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-tiny-"));
    try {
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeMethodsSlice(depsSlicesFile);
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon
        .stub()
        .callsFake((_src, outputFile) => {
          writeMethodsSlice(outputFile);
          return true;
        });
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          depsSlicesFile,
        },
      );
      sinon.assert.calledOnce(createDosaiMethodsSlice);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("never reuses a deps slice written with --sections, and reruns dosai full", async () => {
    // The reuse above ("reuses the deps slice...") pins a v4-shaped report,
    // which has no OmittedSections and counts as full. A --deep cdxgen run
    // that performs no evidence analysis writes a trimmed one
    // (Metadata.OmittedSections non-empty); evinse persists this file as the
    // full native report, so it must run dosai itself instead.
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-trimmed-"));
    try {
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeMethodsSlice(depsSlicesFile, 2048);
      const trimmed = JSON.parse(readFileSync(depsSlicesFile, "utf-8"));
      trimmed.Metadata.OmittedSections = ["Methods", "Reachability"];
      writeFileSync(depsSlicesFile, JSON.stringify(trimmed));
      const semanticsSlicesFile = join(tmpDir, "semantics.slices.json");
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon
        .stub()
        .callsFake((_src, outputFile) => {
          writeMethodsSlice(outputFile);
          return true;
        });
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          depsSlicesFile,
          semanticsSlicesFile,
        },
      );
      sinon.assert.calledOnce(createDosaiMethodsSlice);
      assert.strictEqual(
        createDosaiMethodsSlice.firstCall.args[2].dosaiMethodsSections,
        undefined,
        "the rerun asks for the full report",
      );
      assert.notStrictEqual(sliceArtefacts.usagesSlicesFile, depsSlicesFile);
      // The persisted native report is the full rerun, not the trimmed file.
      const persisted = JSON.parse(
        readFileSync(sliceArtefacts.semanticsSlicesFile, "utf-8"),
      );
      assert.ok(!persisted.methods.Metadata.OmittedSections);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("reruns dosai when the deps slice predates the sources it describes", async () => {
    // A slice a previous scan left behind describes the sources as they were
    // then. Reusing one that predates an edit keeps occurrences of call
    // sites the tree no longer has (issue 4675), so it is regenerated the
    // same way a trimmed one is.
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-stale-"));
    try {
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeMethodsSlice(depsSlicesFile, 2048);
      const sourceFile = join(tmpDir, "Program.cs");
      writeFileSync(sourceFile, "class Program { }");
      const newer = new Date(Date.now() + 60_000);
      utimesSync(sourceFile, newer, newer);
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const createDosaiMethodsSlice = sinon
        .stub()
        .callsFake((_src, outputFile) => {
          writeMethodsSlice(outputFile);
          return true;
        });
      const { analyzeProject } = await loadEvinser({ createDosaiMethodsSlice });
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          depsSlicesFile,
        },
      );
      sinon.assert.calledOnce(createDosaiMethodsSlice);
      assert.notStrictEqual(sliceArtefacts.usagesSlicesFile, depsSlicesFile);
      assert.ok(sliceArtefacts.usagesSlicesFile, "a fresh slice was written");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("uses a user usages slice written with --sections, and records a degradation only when cdxgen's inputs are missing", async () => {
    // A --usages-slices-file the user passed is their choice: it is used as
    // given even when partial. Leaving out sections cdxgen never reads costs
    // the evidence nothing; leaving out one it reads is recorded.
    const run = async (omittedSections) => {
      const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-usages-trim-"));
      try {
        const usagesSlicesFile = join(tmpDir, "usages.slices.json");
        writeMethodsSlice(usagesSlicesFile, 2048);
        const trimmed = JSON.parse(readFileSync(usagesSlicesFile, "utf-8"));
        trimmed.Metadata.OmittedSections = omittedSections;
        writeFileSync(usagesSlicesFile, JSON.stringify(trimmed));
        const bomFile = join(tmpDir, "bom.cdx.json");
        writeBomFile(bomFile, [nugetComponent]);
        const createDosaiMethodsSlice = sinon.stub();
        const recordDegradation = sinon.stub();
        const { analyzeProject } = await esmock("./evinser.js", {
          "../inventory/dosai.js": { createDosaiMethodsSlice },
          "../core/buildLedger.js": { recordDegradation },
        });
        const sliceArtefacts = await analyzeProject(
          {},
          {
            _: [tmpDir],
            language: ["dotnet"],
            input: bomFile,
            usagesSlicesFile,
          },
        );
        sinon.assert.notCalled(createDosaiMethodsSlice);
        assert.strictEqual(sliceArtefacts.usagesSlicesFile, usagesSlicesFile);
        return recordDegradation
          .getCalls()
          .filter((call) => call.args[0] === "dosai.usages.trimmed-report");
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    };
    assert.strictEqual((await run(["Methods", "DeadCode"])).length, 0);
    const recorded = await run(["Methods", "MethodCalls", "DeadCode"]);
    assert.strictEqual(recorded.length, 1);
    assert.match(recorded[0].args[1].detail, /cdxgen reads: MethodCalls\./);
  });
});

describe("analyzeProject() dotnet reports too large to parse whole", () => {
  it("keeps the evidence and persists the full native report", async () => {
    // Issue 1033: dotnet/efcore produces a 1.9 GB dosai slice, and reading it
    // with readFileSync threw ERR_STRING_TOO_LONG. The mocked limit sends this
    // small one down the same streamed path.
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-large-"));
    try {
      const report = {
        // Past usableSlicesFile's 1 KB floor.
        ...methodsSlice(2048),
        Methods: Array.from({ length: 40 }, (_, i) => ({ Name: `M${i}` })),
        CallGraph: {
          Edges: [],
          Nodes: [
            {
              Id: "n1",
              ClassName: "Log",
              Name: "Information",
              Path: "src/Logging.cs",
              FileName: "Logging.cs",
              LineNumber: 9,
            },
            { Id: "n2", ClassName: "Unused", Name: "Other" },
          ],
        },
        PackageReachability: [
          { Purl: "pkg:nuget/Serilog@3.1.1", EdgeIds: [], NodeIds: ["n1"] },
        ],
      };
      const depsSlicesFile = join(tmpDir, "deps.slices.json");
      writeFileSync(depsSlicesFile, JSON.stringify(report));
      const semanticsSlicesFile = join(tmpDir, "semantics.slices.json");
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const largeJson = await import("../parsers/largeJson.js");
      const indexJsonObject = sinon.spy(largeJson.indexJsonObject);
      // dosai.js is not mocked itself: a partial mock would keep its original
      // imports and bypass the largeJson mock.
      const { analyzeProject } = await esmock(
        "./evinser.js",
        {},
        {
          "../parsers/largeJson.js": {
            MAX_JSON_TEXT_BYTES: 0,
            indexJsonObject,
          },
        },
      );
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          depsSlicesFile,
          semanticsSlicesFile,
        },
      );
      // Reused rather than sliced again.
      assert.strictEqual(sliceArtefacts.usagesSlicesFile, depsSlicesFile);
      sinon.assert.calledWith(indexJsonObject, depsSlicesFile);
      assert.deepStrictEqual(
        [...sliceArtefacts.purlLocationMap["pkg:nuget/Serilog@3.1.1"]],
        ["src/Logging.cs#9"],
      );
      assert.strictEqual(
        sliceArtefacts.semanticsSlicesFile,
        semanticsSlicesFile,
      );
      assert.deepStrictEqual(
        JSON.parse(readFileSync(semanticsSlicesFile, "utf-8")),
        { Metadata: report.Metadata, methods: report, dataflows: {} },
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("createEvinseFile() --annotate with large slices", () => {
  it("skips a slices file too large to embed and keeps the rest", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-annotate-"));
    const warn = sinon.stub(console, "warn");
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
          metadata: {
            tools: { components: [{ type: "application", name: "cdxgen" }] },
          },
          components: [nugetComponent],
        }),
      );
      const smallSlices = join(tmpDir, "small.slices.json");
      writeFileSync(smallSlices, '{"Slices":[]}');
      const largeSlices = join(tmpDir, "large.slices.json");
      writeFileSync(largeSlices, JSON.stringify(methodsSlice(4096)));
      const { createEvinseFile } = await esmock(
        "./evinser.js",
        {},
        { "../parsers/largeJson.js": { MAX_JSON_TEXT_BYTES: 1024 } },
      );
      const bomJson = await createEvinseFile(
        {
          purlLocationMap: {},
          dataFlowFrames: {},
          usagesSlicesFile: largeSlices,
          dataFlowSlicesFile: smallSlices,
        },
        {
          input: bomFile,
          output: join(tmpDir, "bom.evinse.json"),
          annotate: true,
        },
      );
      assert.deepStrictEqual(
        bomJson.annotations.map((annotation) => annotation.text),
        ['{"Slices":[]}'],
      );
      sinon.assert.calledWith(warn, sinon.match(largeSlices));
    } finally {
      warn.restore();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("analyzeProject() dotnet crypto", () => {
  it("does not duplicate crypto components already present in the input BOM", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-crypto-"));
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      const outFile = join(tmpDir, "bom.evinse.json");
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          metadata: {},
          components: [nugetComponent, cryptoComponent],
        }),
      );
      const newCrypto = {
        ...cryptoComponent,
        name: "aes",
        "bom-ref": "crypto/algorithm/aes@2.16.840.1.101.3.4.1",
      };
      const { createEvinseFile } = await import("./evinser.js");
      const bomJson = await createEvinseFile(
        {
          purlLocationMap: {},
          dataFlowFrames: {},
          cryptoComponents: [{ ...cryptoComponent }, newCrypto],
        },
        { input: bomFile, output: outFile },
      );
      assert.deepStrictEqual(
        bomJson.components
          .filter((comp) => comp.type === "cryptographic-asset")
          .map((comp) => comp["bom-ref"]),
        [cryptoComponent["bom-ref"], newCrypto["bom-ref"]],
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("still collects dosai crypto components during evinse", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-crypto-new-"));
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      writeBomFile(bomFile, [nugetComponent]);
      const collectDosaiCryptoComponents = sinon.stub().resolves({
        components: [{ ...cryptoComponent }],
        metadataProperties: [],
      });
      const { analyzeProject } = await loadEvinser(
        {},
        {
          collectDosaiCryptoComponents,
        },
      );
      const sliceArtefacts = await analyzeProject(
        {},
        {
          _: [tmpDir],
          language: ["dotnet"],
          input: bomFile,
          includeCrypto: true,
        },
      );
      sinon.assert.calledOnce(collectDosaiCryptoComponents);
      assert.deepStrictEqual(sliceArtefacts.cryptoComponents, [
        { ...cryptoComponent },
      ]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("defaultEvidenceLanguage() for a package with no dependencies", () => {
  const subjectBom = (purl) => ({
    metadata: { component: { type: "application", name: "jose", purl } },
    components: [],
  });

  it("counts the subject component of the BOM", async () => {
    const { defaultEvidenceLanguage } = await import("./evinser.js");
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-evidence-subject-"));
    try {
      // A manifest-only package: the purl of the subject names the language
      // even though the BOM lists no dependency.
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, subjectBom("pkg:npm/jose@6.3.1")),
        "js",
      );
      assert.strictEqual(
        defaultEvidenceLanguage(
          projectDir,
          subjectBom("pkg:maven/org.acme/app@1.0.0"),
        ),
        "java",
      );
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, subjectBom("pkg:pypi/app@1.0.0")),
        "python",
      );
      // A subject no analyzer reads still counts nothing
      assert.strictEqual(
        defaultEvidenceLanguage(projectDir, subjectBom("pkg:hex/app@1.0.0")),
        undefined,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("reads the language from the build manifests of more ecosystems", async () => {
    const { defaultEvidenceLanguage } = await import("./evinser.js");
    for (const [manifest, language] of [
      ["package.json", "js"],
      ["go.mod", "go"],
      ["Cargo.toml", "rust"],
      ["composer.json", "php"],
      ["Gemfile", "ruby"],
      ["acme.gemspec", "ruby"],
      ["acme.csproj", "csharp"],
      ["Package.swift", "swift"],
    ]) {
      const projectDir = mkdtempSync(
        join(tmpdir(), "cdxgen-evidence-manifest-"),
      );
      try {
        writeFileSync(join(projectDir, manifest), "# manifest\n");
        assert.strictEqual(
          defaultEvidenceLanguage(projectDir, { components: [] }),
          language,
          manifest,
        );
      } finally {
        rmSync(projectDir, { recursive: true, force: true });
      }
    }
  });
});

describe("createSlice() atom failures", () => {
  it("reports a failed atom run whether or not a slices file lies beside the output", async () => {
    const executeAtomDetailed = sinon.stub().returns({ ran: true, ok: false });
    const { createSlice } = await esmock("./evinser.js", {
      "../inventory/atomUtils.js": { executeAtomDetailed },
    });
    const sourceDir = mkdtempSync(join(tmpdir(), "cdxgen-slice-failure-"));
    try {
      const retMap = await createSlice("js", sourceDir, "usages", {
        projectType: ["js"],
      });
      sinon.assert.calledOnce(executeAtomDetailed);
      assert.strictEqual(retMap.atomFailed, true);
      if (retMap.tempDir) {
        rmSync(retMap.tempDir, { recursive: true, force: true });
      }
      // A slices file an earlier run left at the output path does not hide
      // the failure: the slices are stale, and the run says so.
      const slicesFile = join(sourceDir, "js-usages.slices.json");
      writeFileSync(slicesFile, '{"Slices":[]}');
      const withStaleSlices = await createSlice("js", sourceDir, "usages", {
        projectType: ["js"],
        output: join(sourceDir, "bom.json"),
      });
      assert.strictEqual(withStaleSlices.atomFailed, true);
      assert.strictEqual(
        existsSync(join(sourceDir, "js-usages.slices.json")),
        true,
      );
      rmSync(join(sourceDir, "js-usages.slices.json"), { force: true });
    } finally {
      rmSync(sourceDir, { recursive: true, force: true });
    }
  });

  it("carries the per-language status of the failed atom run", async () => {
    const executeAtomDetailed = sinon.stub().returns({ ran: true, ok: false });
    const { analyzeProject } = await esmock("./evinser.js", {
      "../inventory/atomUtils.js": { executeAtomDetailed },
    });
    const outDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-stale-"));
    const bomFile = join(outDir, "bom.cdx.json");
    writeFileSync(
      bomFile,
      JSON.stringify({
        bomFormat: "CycloneDX",
        specVersion: 1.7,
        metadata: {
          component: {
            type: "application",
            name: "demo",
            purl: "pkg:npm/demo@1.0.0",
          },
        },
        components: [],
      }),
    );
    try {
      // No slices anywhere: the run collected no evidence for the language.
      const artefacts = await analyzeProject(
        {},
        {
          _: [outDir],
          language: ["js"],
          includeCrypto: true,
          input: bomFile,
          output: join(outDir, "bom.evinse.json"),
        },
      );
      assert.deepStrictEqual(artefacts.atomFailures, { js: "no-evidence" });
      // A slices file an earlier run left beside the output is joined, and
      // the run reports the evidence as possibly stale instead.
      writeFileSync(join(outDir, "js-usages.slices.json"), '{"Slices":[]}');
      const staleArtefacts = await analyzeProject(
        {},
        {
          _: [outDir],
          language: ["js"],
          includeCrypto: true,
          input: bomFile,
          output: join(outDir, "bom.evinse.json"),
        },
      );
      assert.deepStrictEqual(staleArtefacts.atomFailures, {
        js: "atom-failed",
      });
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});

describe("createEvinseFile() for a run whose atom failed", () => {
  it("records the failure status on the subject component", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-atomfail-"));
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      const outFile = join(tmpDir, "bom.evinse.json");
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          metadata: {
            component: {
              type: "application",
              name: "jose",
              purl: "pkg:npm/jose@6.3.1",
            },
          },
          components: [],
        }),
      );
      const { createEvinseFile } = await import("./evinser.js");
      const bomJson = await createEvinseFile(
        {
          purlLocationMap: {},
          dataFlowFrames: {},
          atomFailures: { js: "no-evidence" },
        },
        { input: bomFile, output: outFile },
      );
      assert.deepStrictEqual(
        bomJson.metadata.component.properties.find(
          (prop) => prop.name === "cdx:evinx:evidenceStatus",
        ),
        { name: "cdx:evinx:evidenceStatus", value: "js:no-evidence" },
      );
      // A run over a BOM that still carries an older failure, whose atom
      // succeeded this time, leaves no status property behind.
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          metadata: {
            component: {
              type: "application",
              name: "jose",
              purl: "pkg:npm/jose@6.3.1",
              properties: [
                { name: "cdx:evinx:evidenceStatus", value: "js:no-evidence" },
              ],
            },
          },
          components: [],
        }),
      );
      const rerunBom = await createEvinseFile(
        { purlLocationMap: {}, dataFlowFrames: {} },
        { input: bomFile, output: outFile },
      );
      assert.strictEqual(
        (rerunBom.metadata.component.properties || []).some(
          (prop) => prop.name === "cdx:evinx:evidenceStatus",
        ),
        false,
      );
      // A language whose atom failed beside slices an earlier run left
      // behind reports the possibly stale evidence.
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          metadata: {
            component: {
              type: "application",
              name: "jose",
              purl: "pkg:npm/jose@6.3.1",
            },
          },
          components: [],
        }),
      );
      const staleBom = await createEvinseFile(
        {
          purlLocationMap: {},
          dataFlowFrames: {},
          atomFailures: { js: "atom-failed" },
        },
        { input: bomFile, output: outFile },
      );
      assert.deepStrictEqual(
        staleBom.metadata.component.properties.find(
          (prop) => prop.name === "cdx:evinx:evidenceStatus",
        ),
        { name: "cdx:evinx:evidenceStatus", value: "js:atom-failed" },
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("records the failure at document level when the BOM has no subject", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-evinse-nosubject-"));
    try {
      const bomFile = join(tmpDir, "bom.cdx.json");
      const outFile = join(tmpDir, "bom.evinse.json");
      writeFileSync(
        bomFile,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: 1.7,
          metadata: {},
          components: [],
        }),
      );
      const { createEvinseFile } = await import("./evinser.js");
      const bomJson = await createEvinseFile(
        {
          purlLocationMap: {},
          dataFlowFrames: {},
          atomFailures: { js: "no-evidence" },
        },
        { input: bomFile, output: outFile },
      );
      assert.strictEqual(bomJson.metadata.component, undefined);
      assert.deepStrictEqual(
        bomJson.metadata.properties.find(
          (prop) => prop.name === "cdx:evinx:evidenceStatus",
        ),
        { name: "cdx:evinx:evidenceStatus", value: "js:no-evidence" },
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
