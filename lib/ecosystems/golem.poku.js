import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { fullFormats } from "ajv-formats/dist/formats.js";
import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";
import { resolvePluginBinary } from "../inventory/plugins.js";
import {
  analyzeGolemProject,
  collectGolemEvidence,
  collectGolemServices,
  golemSupportsMemorySafety,
  isGolemGoLanguage,
  normalizeGolemRoutePath,
  parseGolemRoutePattern,
  readGolemJsonFile,
  runGolemAnalysis,
  sanitizeGolemEndpointUrl,
} from "./golem.js";

/**
 * Assert every endpoint of a golem service map is an RFC 3986 reference:
 * ajv's uri-reference pattern, which lets a colon into the first segment of
 * a relative reference, plus that rule, so `:8080` fails as it should.
 */
function assertUriReferences(servicesMap) {
  for (const definition of Object.values(servicesMap)) {
    for (const endpoint of definition.endpoints) {
      assert.ok(
        fullFormats["uri-reference"].test(endpoint) &&
          (endpoint.startsWith("/") ||
            /^[a-z][a-z0-9+.-]*:\/\//.test(endpoint)),
        `${endpoint} is not an RFC 3986 reference`,
      );
    }
  }
}

describe("golem helpers", () => {
  it("recognizes Go language aliases", () => {
    assert.strictEqual(isGolemGoLanguage("go"), true);
    assert.strictEqual(isGolemGoLanguage("golang"), true);
    assert.strictEqual(isGolemGoLanguage("java"), false);
  });

  it("collects occurrence, callstack, and safe property evidence", () => {
    const report = {
      tool: { version: "2.2.0" },
      options: {
        noRecurse: false,
        includeAllFlows: false,
      },
      modules: [
        {
          path: "example.com/app",
          main: true,
          purl: "pkg:golang/example.com/app",
          goVersion: "1.26",
        },
        {
          path: "github.com/google/uuid",
          version: "v1.6.0",
          purl: "pkg:golang/github.com/google/uuid@v1.6.0",
          goVersion: "1.20",
        },
      ],
      imports: [
        {
          module: { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
          direct: true,
          aliasKind: "default",
          usageScope: "runtime",
          range: { start: { filename: "main.go", line: 2, column: 8 } },
        },
      ],
      usages: [
        {
          module: { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
          kind: "selector",
          symbolKind: "function",
          call: true,
          usageScope: "test",
          range: { start: { filename: "main.go", line: 3, column: 22 } },
          enclosing: {
            id: "example.com/app||main|func()",
            kind: "function",
            name: "main",
            usageScope: "test",
          },
        },
      ],
      files: [{ generatedBy: "protoc-gen-go" }],
      buildDirectives: [{ kind: "go-generate" }, { kind: "go-embed" }],
      nativeArtifacts: [{ kind: "assembly" }],
      supplyChain: {
        goDirectiveVersion: "1.26",
        toolchainDirective: "go1.26.3",
        goWorkPresent: true,
        vendorDirectoryPresent: true,
        replaces: [
          {
            modulePath: "github.com/google/uuid",
            targetPathKind: "relative",
            localReplacement: true,
          },
        ],
        excludes: [{ modulePath: "example.com/unused/module" }],
        modules: [
          {
            purl: "pkg:golang/github.com/google/uuid@v1.6.0",
            vendored: true,
            privateModuleCandidate: false,
            licenseFiles: ["LICENSE"],
            properties: { localReplacement: "true" },
          },
        ],
      },
      securitySignals: [
        {
          category: "weak-crypto",
          severity: "high",
          packagePath: "github.com/google/uuid",
        },
      ],
      callGraph: {
        mode: "static",
        stats: { nodeCount: 2, edgeCount: 1 },
        edges: [
          {
            sourceId: "example.com/app.main",
            sourceName: "example.com/app.main",
            targetId: "github.com/google/uuid.NewString",
            callType: "static",
            position: { filename: "main.go", line: 3, column: 36 },
          },
          {
            sourceId: "example.com/app.main",
            sourceName: "example.com/app.main",
            targetId: "opaque.generated.symbol",
            sourcePurl: "pkg:golang/example.com/app",
            sinkPurl: "pkg:golang/github.com/google/uuid@v1.6.0#uuid",
            purls: [
              "pkg:golang/example.com/app",
              "pkg:golang/github.com/google/uuid@v1.6.0#uuid",
            ],
            callType: "static",
            position: { filename: "main.go", line: 4, column: 11 },
          },
        ],
      },
      stats: {
        packageCount: 2,
        moduleCount: 2,
        fileCount: 1,
        importCount: 1,
        declarationCount: 1,
        usageCount: 1,
        runtimeUsageCount: 1,
        testUsageCount: 1,
        generatedFileCount: 1,
        buildDirectiveCount: 2,
        nativeArtifactCount: 1,
        securitySignalCount: 1,
        goModReplaceCount: 1,
        goModExcludeCount: 1,
        vendorModuleCount: 1,
        workspaceModuleCount: 1,
        licenseFileModuleCount: 1,
      },
    };

    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/app" },
      { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
    ]);

    assert.deepStrictEqual(
      Array.from(
        evidence.purlLocationMap["pkg:golang/github.com/google/uuid@v1.6.0"],
      ).sort(),
      ["main.go#2", "main.go#3", "main.go#4"],
    );
    assert.strictEqual(
      evidence.dataFlowFrames["pkg:golang/github.com/google/uuid@v1.6.0"]
        .length,
      3,
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/google/uuid@v1.6.0"
      ].some(
        (property) =>
          property.name === "cdx:golem:securitySignalCategory" &&
          property.value === "weak-crypto",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/google/uuid@v1.6.0"
      ].some(
        (property) =>
          property.name === "cdx:golem:usageScopes" &&
          property.value === "runtime,test",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/google/uuid@v1.6.0"
      ].some(
        (property) =>
          property.name === "cdx:golem:occurrenceEvidenceKinds" &&
          property.value === "import,symbolCall",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/google/uuid@v1.6.0"
      ].some(
        (property) =>
          property.name === "cdx:golem:licenseFiles" &&
          property.value === "LICENSE",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:buildDirectiveKinds" &&
          property.value === "go-embed,go-generate",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:generatorKinds" &&
          property.value === "protoc-gen-go",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:goModReplaceCount" &&
          property.value === "1",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:noRecurse" && property.value === "false",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:includeAllFlows" &&
          property.value === "false",
      ),
    );
    assert.ok(!JSON.stringify(evidence).includes("go run"));
    assert.ok(!JSON.stringify(evidence).includes("example.com/unused/module@"));
  });

  // A Windows golem report names files with backslashes; the occurrence keys
  // use forward slashes so the same place is one occurrence whatever spelled it
  // (issue 4726).
  it("keys occurrences with forward slashes whatever separator the report uses", () => {
    const report = {
      modules: [
        {
          path: "example.com/app",
          main: true,
          purl: "pkg:golang/example.com/app",
        },
        {
          path: "github.com/google/uuid",
          version: "v1.6.0",
          purl: "pkg:golang/github.com/google/uuid@v1.6.0",
        },
      ],
      imports: [
        {
          module: { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
          direct: true,
          range: {
            start: { filename: "src\\app\\main.go", line: 2, column: 8 },
          },
        },
      ],
    };
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/app" },
      { purl: "pkg:golang/github.com/google/uuid@v1.6.0" },
    ]);
    assert.deepStrictEqual(
      Array.from(
        evidence.purlLocationMap["pkg:golang/github.com/google/uuid@v1.6.0"],
      ),
      ["src/app/main.go#2"],
    );
  });

  it("keys no evidence map by a component purl that is not a purl", () => {
    // The purl of an input BOM component and of a report module both name a
    // key of the evidence maps; "__proto__" must not name one.
    const report = {
      supplyChain: {
        modules: [
          { purl: "__proto__", vendored: true },
          { purl: "constructor", vendored: true },
        ],
      },
    };
    try {
      const evidence = collectGolemEvidence(report, [
        { purl: "__proto__" },
        { purl: "constructor" },
        { purl: "pkg:golang/example.com/app" },
      ]);
      assert.deepStrictEqual(Object.keys(evidence.componentPropertiesMap), []);
      assert.strictEqual({}.vendored, undefined);
    } finally {
      delete Object.prototype.vendored;
    }
  });

  it("matches golem module purls to the canonical purls of mixed-case modules", () => {
    // golem 2.5.1 prints module paths as Go does, keeping their upper-case
    // letters, while cdxgen components carry the canonical golang purl.
    const report = JSON.parse(
      readFileSync(
        join("test", "data", "golem-mixed-case", "golem-report.json"),
        "utf-8",
      ),
    );
    assert.ok(
      report.modules.some(
        (module) =>
          module.purl === "pkg:golang/github.com/BurntSushi/toml@v1.3.2",
      ),
    );
    // The component purls `cdxgen -t go` reports for the same project.
    const purls = [
      "pkg:golang/github.com/burntsushi/toml@v1.3.2",
      "pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0%2Bincompatible",
      "pkg:golang/github.com/masterminds/semver/v3@v3.2.1",
    ];
    const evidence = collectGolemEvidence(
      report,
      purls.map((purl) => ({ purl })),
    );
    for (const purl of purls) {
      assert.ok(evidence.purlLocationMap[purl]?.size, purl);
    }
    // The module path keeps Go's spelling.
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/burntsushi/toml@v1.3.2"
      ].some(
        (property) =>
          property.name === "cdx:golem:modulePath" &&
          property.value === "github.com/BurntSushi/toml",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/masterminds/semver/v3@v3.2.1"
      ].some((property) => property.name === "cdx:golem:usageScopes"),
    );
  });

  it("uses direct Golem purl attributes for data-flow evidence matching", () => {
    const report = {
      modules: [
        {
          path: "example.com/app",
          main: true,
          purl: "pkg:golang/example.com/app",
        },
        {
          path: "github.com/acme/dep",
          version: "v1.2.3",
          purl: "pkg:golang/github.com/acme/dep@v1.2.3",
        },
      ],
      dataFlow: {
        nodes: [
          {
            id: "source",
            purl: "pkg:golang/github.com/acme/dep@v1.2.3#subpkg",
            function: "github.com/acme/dep/subpkg.Source",
            position: { filename: "dep.go", line: 12, column: 7 },
            category: "config",
          },
          {
            id: "sink",
            purl: "pkg:golang/github.com/acme/dep@v1.2.3#subpkg",
            function: "github.com/acme/dep/subpkg.Sink",
            position: { filename: "dep.go", line: 18, column: 3 },
            category: "filesystem",
          },
        ],
        slices: [
          {
            id: "slice",
            sourceId: "source",
            sinkId: "sink",
            nodeIds: ["source", "sink"],
            purls: ["pkg:golang/github.com/acme/dep@v1.2.3#subpkg"],
            sourceCategory: "config",
            sinkCategory: "filesystem",
            ruleId: "GOLEM-DATAFLOW-CONFIG-FILE",
            sinkScope: "runtime",
            taintKinds: ["config"],
          },
        ],
      },
    };

    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/app" },
      { purl: "pkg:golang/github.com/acme/dep@v1.2.3" },
    ]);

    assert.deepStrictEqual(
      Array.from(
        evidence.purlLocationMap["pkg:golang/github.com/acme/dep@v1.2.3"],
      ).sort(),
      ["dep.go#12", "dep.go#18"],
    );
    assert.strictEqual(
      evidence.dataFlowFrames["pkg:golang/github.com/acme/dep@v1.2.3"][0]
        .length,
      2,
    );
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/acme/dep@v1.2.3"
      ].some(
        (property) =>
          property.name === "cdx:golem:dataFlowRuleId" &&
          property.value === "GOLEM-DATAFLOW-CONFIG-FILE",
      ),
    );
  });

  it("attaches the evidence of a replaced module to the replacement cdxgen reports", () => {
    // Module records golem 2.5.1 printed for test/data/go-replace. cdxgen
    // reports a module replacement under the replacement's purl, and a
    // directory replacement without a version.
    const report = {
      modules: [
        {
          path: "example.com/local",
          version: "v0.0.0",
          purl: "pkg:golang/example.com/local@v0.0.0",
          replace: { path: "./local", goVersion: "1.22" },
        },
        {
          path: "github.com/mholt/archiver/v3",
          version: "v3.5.1",
          purl: "pkg:golang/github.com/mholt/archiver/v3@v3.5.1",
          replace: {
            path: "github.com/anchore/archiver/v3",
            version: "v3.5.2",
            goVersion: "1.13",
            purl: "pkg:golang/github.com/anchore/archiver/v3@v3.5.2",
          },
        },
      ],
    };
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/local" },
      { purl: "pkg:golang/github.com/anchore/archiver/v3@v3.5.2" },
    ]);
    assert.ok(
      evidence.componentPropertiesMap[
        "pkg:golang/github.com/anchore/archiver/v3@v3.5.2"
      ].some(
        (property) =>
          property.name === "cdx:golem:modulePath" &&
          property.value === "github.com/mholt/archiver/v3",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap["pkg:golang/example.com/local"].some(
        (property) =>
          property.name === "cdx:golem:modulePath" &&
          property.value === "example.com/local",
      ),
    );
  });

  it("converts golem crypto evidence into crypto components", () => {
    const report = {
      modules: [
        {
          path: "example.com/app",
          main: true,
          purl: "pkg:golang/example.com/app",
        },
      ],
      crypto: {
        assets: [
          {
            id: "asset-md5",
            name: "md5",
            assetType: "algorithm",
            primitive: "hash",
            oid: "1.2.840.113549.2.5",
            strength: "weak",
            packagePath: "example.com/app",
            symbol: "crypto/md5.Sum",
            usageScope: "runtime",
            range: { start: { filename: "main.go", line: 10, column: 8 } },
          },
        ],
        operations: [
          {
            operationType: "hash",
            algorithm: "md5",
            assetId: "asset-md5",
            packagePath: "example.com/app",
            symbol: "crypto/md5.Sum",
            usageScope: "runtime",
            range: { start: { filename: "main.go", line: 10, column: 8 } },
          },
        ],
        materials: [
          {
            id: "material-private-key",
            type: "private-key",
            name: "privateKeyPEM",
            packagePath: "example.com/app",
            symbol: "literal",
            usageScope: "runtime",
            range: { start: { filename: "main.go", line: 5, column: 6 } },
          },
        ],
        protocols: [
          {
            id: "protocol-tls",
            name: "TLS",
            type: "tls",
            packagePath: "example.com/app",
            symbol: "crypto/tls.Config",
            usageScope: "runtime",
            range: { start: { filename: "main.go", line: 12, column: 10 } },
          },
        ],
        findings: [
          {
            ruleId: "GOLEM-CRYPTO-WEAK-MD5",
            severity: "high",
            packagePath: "example.com/app",
            range: { start: { filename: "main.go", line: 10, column: 8 } },
          },
        ],
      },
      dataFlow: {
        mode: "all",
        nodes: [
          {
            id: "source-env",
            kind: "source",
            name: "Getenv",
            symbol: "os.Getenv",
            packagePath: "example.com/app",
            module: { purl: "pkg:golang/example.com/app" },
            purl: "pkg:golang/example.com/app",
            function: "example.com/app.main",
            position: { filename: "main.go", line: 9, column: 10 },
            source: true,
            category: "environment",
            taintKinds: ["secret", "crypto-key"],
          },
          {
            id: "sink-crypto",
            kind: "sink",
            name: "Sum",
            symbol: "crypto/md5.Sum",
            packagePath: "example.com/app",
            module: { purl: "pkg:golang/example.com/app" },
            purl: "pkg:golang/example.com/app",
            function: "example.com/app.main",
            position: { filename: "main.go", line: 10, column: 8 },
            sink: true,
            category: "crypto",
            taintKinds: ["secret", "crypto-key"],
          },
        ],
        slices: [
          {
            id: "slice-crypto",
            sourceId: "source-env",
            sinkId: "sink-crypto",
            nodeIds: ["source-env", "sink-crypto"],
            sourceCategory: "environment",
            sinkCategory: "crypto",
            sourcePackagePath: "example.com/app",
            sourcePurl: "pkg:golang/example.com/app",
            sinkPackagePath: "example.com/app",
            sinkPurl: "pkg:golang/example.com/app",
            sinkSymbol: "crypto/md5.Sum",
            ruleId: "GOLEM-DATAFLOW-CRYPTO-MATERIAL",
            severity: "high",
            confidence: "medium",
            sinkScope: "runtime",
            taintKinds: ["crypto-key", "secret"],
          },
        ],
        stats: {
          sourceCount: 1,
          sinkCount: 1,
          sliceCount: 1,
          nodeCount: 2,
          edgeCount: 1,
          summaryCount: 0,
          functionCount: 1,
          instructionCount: 4,
        },
      },
      options: {
        dataFlowMode: "all",
        dataFlowCallGraphMode: "none",
        dataFlowPacks: ["all"],
      },
      stats: {
        dataFlowSourceCount: 1,
        dataFlowSinkCount: 1,
        dataFlowSliceCount: 1,
      },
    };

    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/app" },
    ]);

    const algorithmComponent = evidence.cryptoComponents.find(
      (component) => component.name === "MD5",
    );
    assert.strictEqual(algorithmComponent.type, "cryptographic-asset");
    assert.strictEqual(
      algorithmComponent.cryptoProperties.assetType,
      "algorithm",
    );
    assert.strictEqual(
      algorithmComponent.cryptoProperties.oid,
      "1.2.840.113549.2.5",
    );
    assert.ok(
      evidence.cryptoComponents.some(
        (component) =>
          component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
          "private-key",
      ),
    );
    assert.ok(
      evidence.cryptoComponents.some(
        (component) =>
          component.cryptoProperties?.protocolProperties?.type === "tls",
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap["pkg:golang/example.com/app"].some(
        (property) =>
          property.name === "cdx:golem:cryptoFinding" &&
          property.value === "GOLEM-CRYPTO-WEAK-MD5",
      ),
    );
    assert.ok(
      evidence.cryptoGeneratePurls["pkg:golang/example.com/app"].has(
        algorithmComponent["bom-ref"],
      ),
    );
    assert.ok(
      evidence.componentPropertiesMap["pkg:golang/example.com/app"].some(
        (property) =>
          property.name === "cdx:golem:cryptoDataFlowRuleId" &&
          property.value === "GOLEM-DATAFLOW-CRYPTO-MATERIAL",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:golem:cryptoDataFlowCount" &&
          property.value === "1",
      ),
    );
    assert.strictEqual(
      evidence.dataFlowFrames["pkg:golang/example.com/app"][0].length,
      2,
    );
    assert.ok(!JSON.stringify(evidence).includes("PRIVATE KEY"));
  });

  it("keeps the scanning host's directories out of file names in evidence", () => {
    const root = resolve("/home/alice/checkout");
    const depDir = resolve("/home/alice/go/pkg/mod/github.com/acme/dep@v1.2.3");
    const at = (filename, line, column) => ({ filename, line, column });
    const mainFile = join(root, "cmd", "main.go");
    const depFile = join(depDir, "dep.go");
    const stdlibFile = resolve("/usr/local/go/src/crypto/md5/md5.go");
    const app = {
      path: "example.com/app",
      dir: root,
      main: true,
      purl: "pkg:golang/example.com/app",
    };
    const dep = {
      path: "github.com/acme/dep",
      version: "v1.2.3",
      dir: depDir,
      purl: "pkg:golang/github.com/acme/dep@v1.2.3",
    };
    const report = {
      options: { directory: root },
      runtime: { workingDir: root },
      modules: [app, dep],
      imports: [
        {
          module: { purl: dep.purl },
          range: { start: at(mainFile, 3, 2) },
        },
      ],
      usages: [
        {
          module: { purl: dep.purl },
          enclosing: { name: "main", kind: "function" },
          range: { start: at(mainFile, 8, 4) },
        },
      ],
      callGraph: {
        nodes: [
          {
            id: "github.com/acme/dep.Run",
            kind: "function",
            position: at(depFile, 12, 6),
          },
        ],
        edges: [
          {
            sourceId: "example.com/app.main",
            targetId: "github.com/acme/dep.Run",
            sourcePurl: app.purl,
            targetPurl: dep.purl,
            position: at(mainFile, 9, 5),
          },
        ],
      },
      dataFlow: {
        nodes: [
          { id: "source", position: at(mainFile, 7, 3) },
          { id: "sink", position: at(stdlibFile, 20, 1) },
        ],
        slices: [
          {
            sourceId: "source",
            sinkId: "sink",
            nodeIds: ["source", "sink"],
            sinkPurl: dep.purl,
          },
        ],
      },
      crypto: {
        assets: [
          {
            id: "asset-md5",
            name: "md5",
            assetType: "algorithm",
            oid: "1.2.840.113549.2.5",
            range: { start: at(depFile, 30, 9) },
          },
        ],
      },
    };

    const evidence = collectGolemEvidence(report, [
      { purl: app.purl },
      { purl: dep.purl },
    ]);

    const serialized = JSON.stringify({
      ...evidence,
      purlLocationMap: Object.fromEntries(
        Object.entries(evidence.purlLocationMap).map(([purl, locations]) => [
          purl,
          [...locations],
        ]),
      ),
    });
    assert.ok(!serialized.includes("alice"), serialized);
    assert.ok(!serialized.includes("/usr/local/go"), serialized);
    assert.deepStrictEqual([...evidence.purlLocationMap[dep.purl]].sort(), [
      "cmd/main.go#3",
      "cmd/main.go#7",
      "cmd/main.go#8",
      "cmd/main.go#9",
      "md5.go#20",
    ]);
    const frameFiles = evidence.dataFlowFrames[dep.purl]
      .flat()
      .map((frame) => frame.fullFilename);
    assert.ok(frameFiles.includes("cmd/main.go"));
    assert.ok(frameFiles.includes("github.com/acme/dep@v1.2.3/dep.go"));
    assert.ok(frameFiles.includes("md5.go"));
    assert.ok(
      evidence.cryptoComponents[0].properties.some(
        (property) =>
          property.name === "cdx:golem:crypto:sourceLocation" &&
          property.value === "github.com/acme/dep@v1.2.3/dep.go:30:9",
      ),
    );
    // The same sighting as occurrence evidence (#4967), not only a property.
    assert.deepStrictEqual(evidence.cryptoComponents[0].evidence.occurrences, [
      {
        location: "github.com/acme/dep@v1.2.3/dep.go",
        line: 30,
        offset: 9,
      },
    ]);
  });

  it("spawns golem deep mode with performance-oriented data-flow defaults", async () => {
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    const { runGolemAnalysis } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns("/tmp"),
        safeExistsSync: sinon.stub().returns(true),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
    });

    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", { deep: true }),
      true,
    );
    const args = safeSpawnSync.firstCall.args[1];
    assert.strictEqual(args[args.indexOf("--callgraph") + 1], "static");
    assert.strictEqual(args[args.indexOf("--dataflow") + 1], "all");
    assert.strictEqual(
      args[args.indexOf("--dataflow-callgraph") + 1],
      "static",
    );
    assert.strictEqual(
      args[args.indexOf("--dataflow-pattern-packs") + 1],
      "all",
    );
    assert.strictEqual(args[args.indexOf("--dataflow-max-slices") + 1], "250");
    assert.ok(args.includes("--dataflow-skip-generated"));
    assert.ok(args.includes("--dataflow-skip-tests"));
    assert.ok(args.includes("--max-procs"));
  });

  it("spawns golem with argument arrays and shell disabled", async () => {
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    const { runGolemAnalysis } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns("/tmp"),
        safeExistsSync: sinon.stub().returns(true),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
    });

    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {
        golemCallgraph: "rta",
      }),
      true,
    );
    sinon.assert.calledOnce(safeSpawnSync);
    assert.strictEqual(safeSpawnSync.firstCall.args[0], "golem");
    assert.ok(Array.isArray(safeSpawnSync.firstCall.args[1]));
    assert.strictEqual(safeSpawnSync.firstCall.args[2].shell, false);
  });

  it("falls back to the static call graph for an unrecognised mode", async () => {
    // The fallback used to be the data-flow mode ("security"), which is not
    // a call-graph mode and made golem reject the whole run.
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    const { runGolemAnalysis } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns("/tmp"),
        safeExistsSync: sinon.stub().returns(true),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
    });
    runGolemAnalysis("/tmp/project", "/tmp/out.json", {
      golemCallgraph: "bogus",
      golemDataflow: "security",
    });
    const args = safeSpawnSync.firstCall.args[1];
    assert.strictEqual(args[args.indexOf("--callgraph") + 1], "static");
  });

  it("resolves a doubled directory against the working directory for golem", async () => {
    // depscan launches cdxgen with cwd set to the project while forwarding a
    // repo-root-relative source path; a plain resolve joins the two into a
    // directory that does not exist. runGolemAnalysis must pass the working
    // directory (a Go module) to the plugin instead.
    // The working directory is the project the repo-root-relative argument
    // names: its trailing segments are the argument itself.
    const fixtureRoot = realpathSync(
      mkdtempSync(join(tmpdir(), "cdxgen-golem-cwd-")),
    );
    const projectDir = join(
      fixtureRoot,
      "test",
      "data",
      "golem",
      "repos",
      "some-app",
    );
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, "go.mod"), "module example.com/app\n");
    const previousCwd = process.cwd();
    process.chdir(projectDir);
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    try {
      const { runGolemAnalysis } = await esmock("./golem.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("golem"),
        },
        "../core/activity.js": {
          DEBUG_MODE: false,
          readEnvironmentVariable: () => undefined,
        },
        "../core/fs.js": {
          getTmpDir: sinon.stub().returns("/tmp"),
          // Only the report file exists; the doubled directory does not.
          safeExistsSync: (p) => p === "/tmp/out.json",
          safeMkdtempSync: sinon.stub(),
          safeRmSync: sinon.stub(),
          safeSpawnSync,
        },
      });
      assert.strictEqual(
        runGolemAnalysis("test/data/golem/repos/some-app", "/tmp/out.json", {
          deep: true,
        }),
        true,
      );
      const args = safeSpawnSync.firstCall.args[1];
      assert.strictEqual(args[args.indexOf("--dir") + 1], projectDir);
      assert.strictEqual(safeSpawnSync.firstCall.args[2].cwd, projectDir);
    } finally {
      process.chdir(previousCwd);
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  it("reports a failed analysis with its directory and honors fail-on-error", async () => {
    const safeSpawnSync = sinon
      .stub()
      .returns({ status: 3, stderr: "boom", error: undefined });
    const { runGolemAnalysis } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns("/tmp"),
        safeExistsSync: sinon.stub().returns(false),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
    });
    // Without introspection, --fail-on-error exits the process; stubbed here
    // so the test can observe the call instead of dying.
    const exitStub = sinon.stub(process, "exit");
    resetRunState();
    try {
      assert.strictEqual(
        runGolemAnalysis("/tmp/project", "/tmp/out.json", {
          failOnError: true,
        }),
        false,
      );
    } finally {
      exitStub.restore();
    }
    // resolve() keeps the assertion path-separator agnostic (Windows renders
    // the drive-relative form with backslashes).
    const projectDir = resolve("/tmp/project");
    const failures = getNotes().filter((note) => note.kind === "CDX1909");
    assert.ok(
      failures.some(
        (note) => note.ecosystem === "go" && note.subject === projectDir,
      ),
      `expected an analysis failure note naming the directory, got ${JSON.stringify(failures)}`,
    );
    assert.ok(
      !failures.some((note) => note.action.includes("installed successfully")),
      "an analysis failure must not be reported as an installation problem",
    );
    sinon.assert.calledOnceWithExactly(exitStub, 1);
  });

  it("persists the raw golem report to semanticsSlicesFile when provided", async () => {
    // Under --profile research, evinse passes --semantics-slices-file to golem;
    // analyzeGolemProject must persist the FULL raw report there (call graph +
    // data-flow slices + usages) instead of writing it to a throwaway temp dir.
    const durableDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-durable-"));
    const durablePath = join(durableDir, "go-semantics.slices.json");
    const mkdtempSpy = sinon.spy((...args) => mkdtempSync(...args));
    const rmSpy = sinon.spy((...args) => rmSync(...args));
    const syntheticReport = {
      schemaVersion: "0.1",
      tool: { name: "golem", version: "2.2.0" },
      callGraph: {
        mode: "static",
        nodes: [{ id: "n1", name: "main" }],
        edges: [],
      },
      dataFlow: {
        mode: "all",
        nodes: [],
        edges: [],
        slices: [],
        stats: { truncated: false },
      },
      usages: [],
      stats: { moduleCount: 1 },
    };
    // Stub the golem spawn to write the synthetic report to --out and succeed.
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeGolemProject: mockedAnalyze } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: () => tmpdir(),
        safeExistsSync: existsSync,
        safeMkdtempSync: mkdtempSpy,
        safeRmSync: rmSpy,
        safeSpawnSync,
      },
    });

    const report = mockedAnalyze("/tmp/project", {
      semanticsSlicesFile: durablePath,
      profile: "research",
    });

    // the returned report carries the full call graph + data flow
    assert.strictEqual(report?.schemaVersion, syntheticReport.schemaVersion);
    assert.ok(report?.callGraph, "returned report must carry callGraph");
    assert.ok(report?.dataFlow, "returned report must carry dataFlow");
    // the durable file persists on disk with the full report
    assert.ok(existsSync(durablePath), "durable report file must persist");
    const persisted = JSON.parse(readFileSync(durablePath, "utf-8"));
    assert.ok(persisted.callGraph, "persisted report must carry callGraph");
    assert.ok(persisted.dataFlow, "persisted report must carry dataFlow");
    assert.strictEqual(
      persisted.schemaVersion,
      "0.1",
      "persisted report must declare a schemaVersion",
    );
    // golem writes into a temp dir of this run, never to the durable path,
    // and the temp dir is cleaned up once the report is copied and parsed
    const spawnArgs = safeSpawnSync.firstCall.args[1];
    assert.notStrictEqual(
      spawnArgs[spawnArgs.indexOf("--out") + 1],
      resolve(durablePath),
    );
    assert.strictEqual(mkdtempSpy.callCount, 1);
    assert.strictEqual(rmSpy.callCount, 1);
    assert.ok(!existsSync(mkdtempSpy.firstCall.returnValue));

    rmSync(durableDir, { recursive: true, force: true });
  });

  it("does not write the report through a symbolic link at semanticsSlicesFile", async () => {
    // semantics.slices.json in the working directory is the default path, so
    // a scanned repository can commit it as a link to a file outside the tree.
    const rootDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-link-"));
    const projectDir = join(rootDir, "project");
    const victim = join(rootDir, "victim.txt");
    const durablePath = join(projectDir, "semantics.slices.json");
    mkdirSync(projectDir);
    writeFileSync(victim, "SENTINEL\n");
    try {
      symlinkSync(victim, durablePath);
    } catch (err) {
      console.log(`Skipping a symbolic link check: ${err.code}`);
      rmSync(rootDir, { recursive: true, force: true });
      return;
    }
    const syntheticReport = {
      schemaVersion: "0.1",
      tool: { name: "golem", version: "2.2.0" },
      callGraph: { mode: "static", nodes: [], edges: [] },
    };
    // Like golem, the stub opens --out as given and follows a link there.
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeGolemProject: mockedAnalyze } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": { safeSpawnSync },
    });
    const originalWarn = console.warn;
    const warnings = [];
    console.warn = (message) => warnings.push(message);
    try {
      const report = mockedAnalyze(projectDir, {
        semanticsSlicesFile: durablePath,
      });
      assert.strictEqual(report?.schemaVersion, syntheticReport.schemaVersion);
      assert.strictEqual(readFileSync(victim, "utf-8"), "SENTINEL\n");
      assert.strictEqual(lstatSync(durablePath).isSymbolicLink(), false);
      assert.ok(JSON.parse(readFileSync(durablePath, "utf-8")).callGraph);
      assert.ok(warnings.some((w) => w.includes("was a symbolic link")));
    } finally {
      console.warn = originalWarn;
      rmSync(rootDir, { recursive: true, force: true });
    }
  });

  it("uses a temp dir and deletes the report when semanticsSlicesFile is absent", async () => {
    // Default behaviour: without --semantics-slices-file the report is written
    // to a temp dir and removed after parsing, so no file persists on disk.
    const mkdtempSpy = sinon.spy((...args) => mkdtempSync(...args));
    const rmSpy = sinon.spy((...args) => rmSync(...args));
    const syntheticReport = {
      schemaVersion: "0.1",
      tool: { name: "golem", version: "2.2.0" },
      callGraph: { mode: "static", nodes: [], edges: [] },
      dataFlow: { mode: "all", nodes: [], edges: [], slices: [] },
    };
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeGolemProject: mockedAnalyze } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: () => tmpdir(),
        safeExistsSync: existsSync,
        safeMkdtempSync: mkdtempSpy,
        safeRmSync: rmSpy,
        safeSpawnSync,
      },
    });

    const report = mockedAnalyze("/tmp/project", { profile: "research" });

    // the report is still parsed and returned
    assert.strictEqual(report?.schemaVersion, syntheticReport.schemaVersion);
    // a temp dir was created and cleaned up in the finally block
    assert.strictEqual(mkdtempSpy.callCount, 1);
    assert.strictEqual(rmSpy.callCount, 1);
    const tempDir = mkdtempSpy.firstCall.returnValue;
    assert.ok(
      tempDir?.startsWith(tmpdir()),
      "temp dir should live under getTmpDir()",
    );
    assert.ok(
      !existsSync(tempDir),
      "temp dir must be removed in the finally block so no report persists",
    );
  });

  it("runs optional golem data-flow E2E smoke test when the binary is available", () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-e2e-"));
    const outputFile = join(projectDir, "golem.json");
    try {
      writeFileSync(
        join(projectDir, "go.mod"),
        "module example.com/app\n\ngo 1.22\n",
      );
      writeFileSync(
        join(projectDir, "main.go"),
        `package main

import (
  "crypto/aes"
  "os"
)

func main() {
  key := []byte(os.Getenv("APP_CRYPTO_KEY"))
  if len(key) >= 16 {
    _, _ = aes.NewCipher(key[:16])
  }
}
`,
      );
      if (
        !runGolemAnalysis(projectDir, outputFile, {
          deep: true,
          golemDataflowMaxSlices: 20,
          golemDataflowWorkers: 1,
          golemMaxProcs: 1,
        }) ||
        !existsSync(outputFile)
      ) {
        return;
      }
      const report = readGolemJsonFile(outputFile);
      assert.ok(report?.dataFlow);
      const evidence = collectGolemEvidence(report, [
        { purl: "pkg:golang/example.com/app" },
      ]);
      assert.ok(
        evidence.metadataProperties.some(
          (property) => property.name === "cdx:golem:dataFlowMode",
        ),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  // #4498 — golem rolls the routes it found into a services[] section. The
  // collector projects it into the evinse service map, the way kosi and dosai
  // already do for their languages, so a Go saasbom run can list services.
  it("collects services with normalized route paths", () => {
    const report = {
      services: [
        {
          id: "service|server|example.com/gotest-gin|gin",
          name: "gin",
          kind: "server",
          packagePath: "example.com/gotest-gin",
          endpoints: [
            {
              endpointId: "example.com/gotest-gin|endpoint|1",
              method: "GET",
              path: "/api/users/:id",
              properties: { framework: "gin", handler: "func literal" },
            },
            {
              endpointId: "example.com/gotest-gin|endpoint|2",
              method: "GET",
              path: "/ping",
              properties: { framework: "gin" },
            },
            {
              endpointId: "example.com/gotest-gin|endpoint|3",
              method: "POST",
              path: "/api/users",
              properties: { framework: "gin" },
            },
          ],
          properties: { evidence: "api-endpoint" },
        },
        {
          id: "service|server|example.com/gotest|:8080",
          name: ":8080",
          kind: "server",
          host: ":8080",
          scheme: "http",
          endpoints: [
            {
              endpointId: "example.com/gotest|endpoint|4",
              path: ":8080",
              properties: { framework: "net/http", handler: "r" },
            },
          ],
        },
      ],
    };
    const servicesMap = collectGolemServices(report);
    assert.deepStrictEqual(Object.keys(servicesMap).sort(), [
      "service|server|example.com/gotest-gin|gin",
      "service|server|example.com/gotest|:8080",
    ]);
    const ginService = servicesMap["service|server|example.com/gotest-gin|gin"];
    assert.deepStrictEqual(ginService.name, "gin");
    // CycloneDX types endpoints as iri-references, which cannot hold braces.
    assert.deepStrictEqual(Array.from(ginService.endpoints).sort(), [
      "/api/users",
      "/api/users/%7Bid%7D",
      "/ping",
    ]);
    const prop = (name) =>
      ginService.properties
        .filter((p) => p.name === name)
        .map((p) => p.value)
        .sort();
    assert.deepStrictEqual(prop("cdx:service:httpMethod"), ["get", "post"]);
    assert.deepStrictEqual(prop("cdx:golem:service:framework"), ["gin"]);
    assert.deepStrictEqual(prop("cdx:golem:service:kind"), ["server"]);
    assert.deepStrictEqual(prop("cdx:golem:service:package"), [
      "example.com/gotest-gin",
    ]);
    // A listener address is not a route or a valid URI reference: the
    // service keeps it as its host property only.
    const listener = servicesMap["service|server|example.com/gotest|:8080"];
    assert.deepStrictEqual(Array.from(listener.endpoints), []);
    const listenerProps = listener.properties
      .filter((p) => p.name === "cdx:golem:service:host")
      .map((p) => p.value);
    assert.deepStrictEqual(listenerProps, [":8080"]);
  });

  it("collects no services from a report without any", () => {
    const servicesMap = collectGolemServices({ tool: { name: "golem" } });
    assert.deepStrictEqual(servicesMap, {});
  });

  it("normalizes go route path placeholders", () => {
    // gin, echo and iris
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/api/users/:id"),
      "/api/users/{id}",
    );
    // chi and gorilla/mux, with and without a regex constraint
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/api/users/{id}"),
      "/api/users/{id}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/api/users/{id:[0-9]+}"),
      "/api/users/{id}",
    );
    // catch-all wildcards
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/static/*filepath"),
      "/static/{filepath}",
    );
    // Go 1.22 net/http pattern catch-alls
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/files/{path...}"),
      "/files/{path}",
    );
    // placeholders are only recognised at the start of a segment: literal
    // colons inside one are left alone
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/time/09:30"),
      "/time/09:30",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/colon:path"),
      "/colon:path",
    );
    // echo's bare catch-all has no placeholder name to normalise
    assert.deepStrictEqual(normalizeGolemRoutePath("/static/*"), "/static/*");
    // listener addresses and odd values are returned as they are
    assert.deepStrictEqual(normalizeGolemRoutePath(":8080"), ":8080");
    assert.deepStrictEqual(normalizeGolemRoutePath(undefined), undefined);
  });

  // The paths below are the ones golem 4.1.1 reported for gorilla/mux, gin,
  // chi, fiber and net/http routes registered in small sample programs.
  it("normalizes nested braces and framework placeholders", () => {
    // gorilla/mux counts brace depth, so a regex with its own braces or
    // slashes stays inside one variable
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/codes/{code:[0-9]{3}}"),
      "/codes/{code}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/files/{rest:[a-z/]+}"),
      "/files/{rest}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/hex/{hash:[0-9a-f]{40}}/raw"),
      "/hex/{hash}/raw",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/dates/{month}-{day}"),
      "/dates/{month}-{day}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/u/{user-id:[0-9]+}"),
      "/u/{user-id}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/chi/regex/{slug:[a-z-]+}"),
      "/chi/regex/{slug}",
    );
    // unbalanced braces are kept as written
    assert.deepStrictEqual(normalizeGolemRoutePath("/x/{open"), "/x/{open");
    // gin and echo names run to the next slash
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/u/:user-id", "gin"),
      "/u/{user-id}",
    );
    // fiber's optional marker and constraint are not part of the name, and
    // "-" and "." separate two parameters in one segment
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/fiber/:name?", "fiber"),
      "/fiber/{name}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/fapi/items/:id<int>", "fiber"),
      "/fapi/items/{id}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/opt/:id<int>?", "fiber"),
      "/opt/{id}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/flights/:from-:to", "fiber"),
      "/flights/{from}-{to}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/plantae/:genus.:species", "fiber"),
      "/plantae/{genus}.{species}",
    );
    assert.deepStrictEqual(
      normalizeGolemRoutePath("/fiber/+", "fiber"),
      "/fiber/+",
    );
    // net/http's {$} matches the trailing slash only and names nothing
    assert.deepStrictEqual(normalizeGolemRoutePath("/exact/{$}"), "/exact/");
  });

  it("splits Go 1.22 ServeMux patterns into method, host and path", () => {
    assert.deepStrictEqual(parseGolemRoutePattern("/GET /items/{id}"), {
      method: "GET",
      host: undefined,
      path: "/items/{id}",
    });
    assert.deepStrictEqual(
      parseGolemRoutePattern("/GET example.com/hosted2/{id}"),
      { method: "GET", host: "example.com", path: "/hosted2/{id}" },
    );
    assert.deepStrictEqual(parseGolemRoutePattern("/PUT\t/tabbed/{id}"), {
      method: "PUT",
      host: undefined,
      path: "/tabbed/{id}",
    });
    // a plain route, and a space inside a path rather than after a method
    assert.deepStrictEqual(parseGolemRoutePattern("/static/"), {
      method: undefined,
      host: undefined,
      path: "/static/",
    });
    assert.deepStrictEqual(
      parseGolemRoutePattern("/files/my file").path,
      "/files/my file",
    );
    // values that are not routes
    assert.deepStrictEqual(parseGolemRoutePattern("GET"), undefined);
    assert.deepStrictEqual(parseGolemRoutePattern(":8080"), undefined);
    assert.deepStrictEqual(parseGolemRoutePattern(undefined), undefined);
    // net/http rejects a brace in the host
    assert.deepStrictEqual(parseGolemRoutePattern("/GET {h}/x"), undefined);

    // The net/http service golem 4.1.1 reported for a ServeMux with
    // method, host and wildcard patterns.
    const servicesMap = collectGolemServices({
      services: [
        {
          id: "service|server|example.com/nethttp|net/http",
          name: "net/http",
          kind: "server",
          scheme: null,
          host: null,
          packagePath: "example.com/nethttp",
          endpoints: [
            "/GET /exact/{$}",
            "/GET /files/{path...}",
            "/GET /items/{id}",
            "/GET example.com/hosted2/{id}",
            "/POST /items/",
            "/default",
            "/example.com/hosted",
            "/get /lower",
            "/h",
            "/static/",
          ].map((path, index) => ({
            endpointId: `example.com/nethttp|endpoint|${index + 1}`,
            path,
            properties: { framework: "net/http", handler: "items" },
          })),
        },
        {
          id: "service|server|example.com/fw3|net/http",
          name: "net/http",
          kind: "server",
          scheme: null,
          host: null,
          packagePath: "example.com/fw3",
          endpoints: [
            "/DELETE /orgs/{org}/members/{user}",
            "/GET api.example.com/v2/{rest...}",
            "/PUT\t/tabbed/{id}",
          ].map((path) => ({
            path,
            properties: { framework: "net/http", handler: "h" },
          })),
        },
      ],
    });
    const mux = servicesMap["service|server|example.com/nethttp|net/http"];
    assert.deepStrictEqual(Array.from(mux.endpoints).sort(), [
      "/default",
      "/exact/",
      // a host pattern without a method reaches the report as a plain path
      "/example.com/hosted",
      "/files/%7Bpath%7D",
      "/h",
      "/hosted2/%7Bid%7D",
      "/items/",
      "/items/%7Bid%7D",
      "/lower",
      "/static/",
    ]);
    const prop = (service, name) =>
      service.properties
        .filter((p) => p.name === name)
        .map((p) => p.value)
        .sort();
    assert.deepStrictEqual(prop(mux, "cdx:service:httpMethod"), [
      "get",
      "post",
    ]);
    assert.deepStrictEqual(prop(mux, "cdx:golem:service:host"), [
      "example.com",
    ]);
    const fw3 = servicesMap["service|server|example.com/fw3|net/http"];
    assert.deepStrictEqual(Array.from(fw3.endpoints).sort(), [
      "/orgs/%7Borg%7D/members/%7Buser%7D",
      "/tabbed/%7Bid%7D",
      "/v2/%7Brest%7D",
    ]);
    assert.deepStrictEqual(prop(fw3, "cdx:service:httpMethod"), [
      "delete",
      "get",
      "put",
    ]);
    assert.deepStrictEqual(prop(fw3, "cdx:golem:service:host"), [
      "api.example.com",
    ]);
    assertUriReferences(servicesMap);
  });

  it("keeps only routes and HTTP methods from server services", () => {
    // Services golem 4.1.1 reported for gorilla/mux, gin, fiber and net/http
    // listeners in the sample programs.
    const servicesMap = collectGolemServices({
      services: [
        {
          id: "service|server|example.com/fw|gorilla/mux",
          name: "gorilla/mux",
          kind: "server",
          scheme: null,
          host: null,
          packagePath: "example.com/fw",
          endpoints: [
            {
              path: "/articles/{category}/{id:[0-9]+}",
              properties: { framework: "gorilla/mux", handler: "h" },
            },
            {
              path: "/{key}",
              properties: { framework: "gorilla/mux", handler: "h" },
            },
            // r.HandleFunc(...).Methods("GET", "POST")
            {
              method: "METHODS",
              path: "GET",
              properties: {
                framework: "gorilla/mux",
                handler: "*ast.BasicLit",
              },
            },
            // r.PathPrefix("/products").Subrouter()
            {
              method: "PATHPREFIX",
              path: "/products",
              properties: { framework: "gorilla/mux", handler: "" },
            },
          ],
        },
        {
          id: "service|server|example.com/fw|gin",
          name: "gin",
          kind: "server",
          scheme: null,
          host: null,
          packagePath: "example.com/fw",
          endpoints: [
            // g.Handle("PATCH", "/patch/:id", ...), method read as the path
            {
              path: "/PATCH",
              properties: { framework: "gin", handler: "func literal" },
            },
            {
              method: "ANY",
              path: "/any",
              properties: { framework: "gin", handler: "func literal" },
            },
            {
              method: "GET",
              path: "/files/*filepath",
              properties: { framework: "gin", handler: "func literal" },
            },
          ],
        },
        {
          id: "service|server|example.com/fw|:9092",
          name: ":9092",
          kind: "server",
          scheme: "http",
          host: ":9092",
          packagePath: "example.com/fw",
          endpoints: [
            {
              path: ":9092",
              properties: { framework: "net/http", handler: "r" },
            },
          ],
        },
        {
          id: "service|server|example.com/fw3|/127.0.0.1:9095",
          name: "/127.0.0.1:9095",
          kind: "server",
          scheme: "http",
          host: "/127.0.0.1:9095",
          packagePath: "example.com/fw3",
          endpoints: [
            {
              path: "/127.0.0.1:9095",
              properties: { framework: "net/http", handler: "mx" },
            },
          ],
        },
      ],
    });
    const prop = (service, name) =>
      service.properties
        .filter((p) => p.name === name)
        .map((p) => p.value)
        .sort();
    const gorilla = servicesMap["service|server|example.com/fw|gorilla/mux"];
    assert.deepStrictEqual(Array.from(gorilla.endpoints).sort(), [
      "/%7Bkey%7D",
      "/articles/%7Bcategory%7D/%7Bid%7D",
      "/products",
    ]);
    assert.deepStrictEqual(prop(gorilla, "cdx:service:httpMethod"), []);
    assert.deepStrictEqual(prop(gorilla, "cdx:golem:service:framework"), [
      "gorilla/mux",
    ]);
    const gin = servicesMap["service|server|example.com/fw|gin"];
    assert.deepStrictEqual(Array.from(gin.endpoints).sort(), [
      "/any",
      "/files/%7Bfilepath%7D",
    ]);
    assert.deepStrictEqual(prop(gin, "cdx:service:httpMethod"), ["any", "get"]);
    // A listener entry repeats the bound address; it stays a host property.
    const listener = servicesMap["service|server|example.com/fw|:9092"];
    assert.deepStrictEqual(Array.from(listener.endpoints), []);
    assert.deepStrictEqual(prop(listener, "cdx:golem:service:framework"), [
      "net/http",
    ]);
    const bound = servicesMap["service|server|example.com/fw3|/127.0.0.1:9095"];
    assert.deepStrictEqual(Array.from(bound.endpoints), []);
    assert.deepStrictEqual(prop(bound, "cdx:golem:service:host"), [
      "127.0.0.1:9095",
    ]);
    assertUriReferences(servicesMap);
  });

  it("normalizes framework placeholders in collected endpoints", () => {
    // Services golem 4.1.1 reported for gin, fiber and gorilla/mux routes.
    const servicesMap = collectGolemServices({
      services: [
        {
          id: "service|server|example.com/fw2|gin",
          name: "gin",
          kind: "server",
          endpoints: [
            {
              method: "GET",
              path: "/u/:user-id",
              properties: { framework: "gin", handler: "func literal" },
            },
            {
              method: "GET",
              path: "/time/09:30",
              properties: { framework: "gin", handler: "func literal" },
            },
          ],
        },
        {
          id: "service|server|example.com/fw2|gorilla/mux",
          name: "gorilla/mux",
          kind: "server",
          endpoints: [
            {
              path: "/codes/{code:[0-9]{3}}",
              properties: { framework: "gorilla/mux", handler: "h" },
            },
            {
              path: "/files/{rest:[a-z/]+}",
              properties: { framework: "gorilla/mux", handler: "h" },
            },
          ],
        },
        {
          id: "service|server|example.com/fw|fiber",
          name: "fiber",
          kind: "server",
          endpoints: [
            {
              method: "GET",
              path: "/fiber/+",
              properties: { framework: "fiber", handler: "func literal" },
            },
            {
              method: "GET",
              path: "/fiber/:name?",
              properties: { framework: "fiber", handler: "func literal" },
            },
            {
              method: "POST",
              path: "/fapi/items/:id<int>",
              properties: { framework: "fiber", handler: "func literal" },
            },
            {
              method: "GET",
              path: "/flights/:from-:to",
              properties: { framework: "fiber", handler: "func literal" },
            },
          ],
        },
      ],
    });
    assert.deepStrictEqual(
      Array.from(servicesMap["service|server|example.com/fw2|gin"].endpoints),
      ["/u/%7Buser-id%7D", "/time/09:30"],
    );
    assert.deepStrictEqual(
      Array.from(
        servicesMap["service|server|example.com/fw2|gorilla/mux"].endpoints,
      ),
      ["/codes/%7Bcode%7D", "/files/%7Brest%7D"],
    );
    assert.deepStrictEqual(
      Array.from(servicesMap["service|server|example.com/fw|fiber"].endpoints),
      [
        "/fiber/+",
        "/fiber/%7Bname%7D",
        "/fapi/items/%7Bid%7D",
        "/flights/%7Bfrom%7D-%7Bto%7D",
      ],
    );
    assertUriReferences(servicesMap);
  });

  it("collects no services from a null or malformed report", () => {
    assert.deepStrictEqual(collectGolemServices(null), {});
    assert.deepStrictEqual(collectGolemServices(undefined), {});
    assert.deepStrictEqual(collectGolemServices({ services: {} }), {});
    const servicesMap = collectGolemServices({
      services: [
        null,
        "gin",
        { id: 7 },
        {
          id: "s1",
          name: "gin",
          kind: "server",
          endpoints: [
            null,
            { method: 1, path: "/x", properties: { framework: ["gin"] } },
          ],
        },
        { id: "s2", name: "chi", kind: "server", endpoints: "/y" },
      ],
    });
    assert.deepStrictEqual(Object.keys(servicesMap).sort(), ["s1", "s2"]);
    assert.deepStrictEqual(Array.from(servicesMap.s1.endpoints), ["/x"]);
    assert.deepStrictEqual(
      servicesMap.s1.properties.map((p) => p.name),
      ["cdx:golem:service:kind"],
    );
    assert.deepStrictEqual(Array.from(servicesMap.s2.endpoints), []);
  });

  it("does not write to Object.prototype for a service id of __proto__", () => {
    const report = {
      services: [
        { id: "__proto__", name: "api.example.com", kind: "external" },
      ],
    };
    collectGolemServices(report, {});
    assert.strictEqual({}["x-trust-boundary"], undefined);
    // In a map without a prototype the service is recorded like any other
    const servicesMap = collectGolemServices(report, Object.create(null));
    assert.strictEqual({}["x-trust-boundary"], undefined);
    assert.deepStrictEqual(Object.keys(servicesMap), ["__proto__"]);
  });

  it("reads a golem report that is not a JSON object as no report", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "golem-null-report-"));
    try {
      for (const content of ["null", "[]", "5", '"report"']) {
        const reportFile = join(tempDir, "golem.json");
        writeFileSync(reportFile, content);
        assert.deepStrictEqual(readGolemJsonFile(reportFile), undefined);
      }
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  // #4498 — golem also rolls outbound hosts into services of kind
  // "external". Those are egress dependencies, so they carry the CycloneDX
  // trust-boundary flag and name full URLs rather than route paths.
  it("collects external services as trust-boundary crossings", () => {
    const report = {
      services: [
        {
          id: "service|external|https|api.example.com",
          name: "api.example.com",
          kind: "external",
          host: "api.example.com",
          scheme: "https",
          packagePath: "example.com/app",
          properties: { evidence: "external-url" },
          endpoints: [
            { url: "https://api.example.com/v1/users", path: "/v1/users" },
          ],
        },
      ],
    };
    const servicesMap = collectGolemServices(report);
    const external = servicesMap["service|external|https|api.example.com"];
    assert.ok(external, "the external service must be collected");
    assert.deepStrictEqual(Array.from(external.endpoints), [
      "https://api.example.com/v1/users",
    ]);
    assert.deepStrictEqual(external["x-trust-boundary"], true);
    const prop = (name) =>
      external.properties.filter((p) => p.name === name).map((p) => p.value);
    assert.deepStrictEqual(prop("cdx:golem:service:kind"), ["external"]);
    // A server service does not get the flag.
    const server = collectGolemServices({
      services: [
        {
          id: "s1",
          name: "gin",
          kind: "server",
          endpoints: [{ method: "GET", path: "/x" }],
        },
      ],
    });
    assert.deepStrictEqual(server.s1["x-trust-boundary"], undefined);
  });

  it("drops credentials and secret-bearing paths from external endpoints", () => {
    // External services golem 4.1.1 reported for hard-coded URLs. golem
    // already drops userinfo and the query, but keeps `;` path parameters
    // and secrets that sit in the path itself.
    const external = (host, scheme, urls) => ({
      id: `service|external|${scheme}|${host}`,
      name: host,
      kind: "external",
      scheme,
      host,
      packagePath: "example.com/urls",
      endpoints: urls.map((url) => ({
        path: new URL(url).pathname,
        url,
      })),
    });
    const services = [
      external("admin.example.com", "https", [
        "https://admin.example.com/panel;jsessionid=ABC123",
      ]),
      external("stream.example.com", "wss", [
        "wss://stream.example.com/feed;token=abcdef",
      ]),
      external("api.example.com", "https", [
        "https://api.example.com/v1/download;sig=0123456789abcdef/file",
        "https://api.example.com/v1/%7Bid%7D/details",
        "https://api.example.com/v1/a%7Cb%5Ec",
        "https://api.example.com/v1/x?",
      ]),
      external("hooks.slack.com", "https", [
        "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX",
      ]),
      external("discord.com", "https", [
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
      ]),
      external("api.telegram.org", "https", [
        "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
      ]),
      external("hooks.zapier.com", "https", [
        "https://hooks.zapier.com/hooks/catch/1234567/abcdefg/",
      ]),
      external("raw.example.com", "https", [
        "https://raw.example.com/ghp_abcdefghijklmnopqrstuvwxyz0123456789/file.txt",
      ]),
      external("[::1]:9000", "http", ["http://[::1]:9000/metrics"]),
      // Not what golem emits, but nothing upstream may be relied on.
      {
        id: "synthetic",
        name: "h.example",
        kind: "external",
        endpoints: [{ url: "https://u:p@h.example/x?token=abc#f" }],
      },
      {
        id: "synthetic-path",
        name: "h.example",
        kind: "external",
        scheme: "https",
        host: "h.example",
        endpoints: [{ path: "/y;token=abc" }],
      },
    ];
    const servicesMap = collectGolemServices({ services });
    const endpoints = (id) => Array.from(servicesMap[id].endpoints);
    assert.deepStrictEqual(
      endpoints("service|external|https|admin.example.com"),
      ["https://admin.example.com/panel"],
    );
    assert.deepStrictEqual(
      endpoints("service|external|wss|stream.example.com"),
      ["wss://stream.example.com/feed"],
    );
    assert.deepStrictEqual(
      endpoints("service|external|https|api.example.com"),
      [
        "https://api.example.com/v1/download/file",
        "https://api.example.com/v1/%7Bid%7D/details",
        "https://api.example.com/v1/a%7Cb%5Ec",
        "https://api.example.com/v1/x",
      ],
    );
    assert.deepStrictEqual(
      endpoints("service|external|https|hooks.slack.com"),
      ["https://hooks.slack.com/services"],
    );
    assert.deepStrictEqual(endpoints("service|external|https|discord.com"), [
      "https://discord.com/api/webhooks",
    ]);
    assert.deepStrictEqual(
      endpoints("service|external|https|api.telegram.org"),
      ["https://api.telegram.org/bot"],
    );
    assert.deepStrictEqual(
      endpoints("service|external|https|hooks.zapier.com"),
      ["https://hooks.zapier.com/hooks/catch"],
    );
    assert.deepStrictEqual(
      endpoints("service|external|https|raw.example.com"),
      ["https://raw.example.com/"],
    );
    assert.deepStrictEqual(endpoints("service|external|http|[::1]:9000"), [
      "http://[::1]:9000/metrics",
    ]);
    assert.deepStrictEqual(endpoints("synthetic"), ["https://h.example/x"]);
    assert.deepStrictEqual(endpoints("synthetic-path"), [
      "https://h.example/y",
    ]);
    const serialized = JSON.stringify(
      Object.values(servicesMap).map((definition) => ({
        ...definition,
        endpoints: Array.from(definition.endpoints),
      })),
    );
    for (const secret of [
      "ABC123",
      "abcdef",
      "0123456789abcdef",
      "XXXXXXXXXXXXXXXXXXXXXXXX",
      "abcdefghijklmnopqrstuvwxyzABCDEF",
      "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
      "abcdefg",
      "ghp_",
      "u:p@",
      "token",
    ]) {
      assert.ok(!serialized.includes(secret), `${secret} reached the BOM`);
    }
    assertUriReferences(servicesMap);
    // What is not a URL with a host is not an endpoint.
    assert.deepStrictEqual(sanitizeGolemEndpointUrl("not a url"), undefined);
    assert.deepStrictEqual(sanitizeGolemEndpointUrl("mailto:a@b"), undefined);
    assert.deepStrictEqual(sanitizeGolemEndpointUrl(undefined), undefined);
  });

  it("keeps no unlisted path of a host whose paths are secrets", () => {
    // Other spellings of a route the services accept, and routes that are not
    // listed. None may carry its path into the BOM.
    for (const [url, expected] of [
      [
        "https://discord.com/api/v10/webhooks/1103372091/versionedDiscordK3yvX9mQpLwZ",
        "https://discord.com/api/webhooks",
      ],
      [
        "https://hooks.slack.com//services/T024BE7LD/B04HFGS9X/slashedSlackpQ8rYw2mVb",
        "https://hooks.slack.com/services",
      ],
      [
        "https://api.telegram.org//bot123456789:slashedTelegramAAHdqTcvCH1v/sendMessage",
        "https://api.telegram.org/bot",
      ],
      [
        "https://discord.com/api/webhooks%2F1103372091/escapedDiscordK3yvX9mQpLwZ",
        "https://discord.com/api/webhooks",
      ],
      [
        "https://hooks.slack.com/%73ervices/T024BE7LD/B04HFGS9X/escapedSlackpQ8rYw2mVb",
        "https://hooks.slack.com/services",
      ],
      [
        "https://hooks.slack.com./services/T024BE7LD/B04HFGS9X/rootDotSlackpQ8rYw2mVb",
        "https://hooks.slack.com./services",
      ],
      [
        "https://discord.com/api/v10/interactions/1103372091/unlistedDiscordK3yvX9mQpLwZ/callback",
        "https://discord.com/",
      ],
      [
        "https://hooks.slack.com/commands/T024BE7LD/1103372091/unlistedSlackpQ8rYw2mVb",
        "https://hooks.slack.com/",
      ],
      [
        "https://maker.ifttt.com/use/unlistedIftttK3yvX9mQpLwZ",
        "https://maker.ifttt.com/",
      ],
      [
        "https://outlook.office.com/Webhook/1f0e@72f9/IncomingWebhook/upperCaseTeamsK3yvX9mQpLwZ/8d1c",
        "https://outlook.office.com/",
      ],
      // A route without what follows it stays the route.
      ["https://hooks.slack.com/services", "https://hooks.slack.com/services"],
      ["https://api.telegram.org/bot", "https://api.telegram.org/bot"],
      ["https://discord.com/", "https://discord.com/"],
      // Other hosts keep their path.
      [
        "https://api.example.com/api/v10/webhooks/1/x",
        "https://api.example.com/api/v10/webhooks/1/x",
      ],
    ]) {
      assert.deepStrictEqual(sanitizeGolemEndpointUrl(url), expected, url);
    }
  });

  it("drops secret-bearing paths from server routes", () => {
    // golem 4.2.0 reports `n.post("https://hooks.slack.com/…")`, a call to a
    // function named like an HTTP verb, as a route of a server whose host is
    // the URL's host, beside the external service for the same URL.
    const outbound = (host, urls) => ({
      id: `service|server|example.com/notifier|${host}`,
      name: host,
      kind: "server",
      scheme: "https",
      host,
      packagePath: "example.com/notifier",
      endpoints: urls.map((url) => ({
        method: "POST",
        path: new URL(url).pathname,
        url,
        properties: { framework: "", handler: "*ast.BasicLit" },
      })),
    });
    const services = [
      outbound("hooks.slack.com", [
        "https://hooks.slack.com/services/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",
      ]),
      outbound("api.telegram.org:443", [
        "https://api.telegram.org:443/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
      ]),
      outbound("builds.example.com", [
        "https://builds.example.com/trigger/ghp_R4nd0mR4nd0mR4nd0mR4nd0mR4nd0mR4nd0m",
      ]),
      // Not what golem emits: without the URL, the host of the service or of
      // the net/http pattern names the webhook.
      {
        id: "synthetic-host",
        name: "discord.com",
        kind: "server",
        host: "discord.com",
        endpoints: [
          { path: "/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwx" },
          {
            path: "/api/webhooks/123456789012345678/zyxwvutsrqponmlkjihgfedc",
            url: "mailto:ops@example.com",
          },
        ],
      },
      {
        id: "service|server|example.com/app|net/http",
        name: "net/http",
        kind: "server",
        endpoints: [
          {
            path: "/POST hooks.zapier.com/hooks/catch/1234567/abcdefg/",
            properties: { framework: "net/http" },
          },
        ],
      },
      // Routes a server registers keep their path, but not a literal secret.
      {
        id: "service|server|example.com/app|gin",
        name: "gin",
        kind: "server",
        host: ":8080",
        scheme: "http",
        endpoints: [
          { method: "GET", path: "/services/:id/status" },
          { method: "GET", path: "/bot/:name" },
          { method: "GET", path: "/exact/" },
          {
            method: "POST",
            path: "/hook/ghp_abcdefghijklmnopqrstuvwxyz0123456789",
          },
          { method: "GET", path: "/panel;jsessionid=ABC123/view" },
        ].map((endpoint) => ({
          ...endpoint,
          properties: { framework: "gin" },
        })),
      },
    ];
    const servicesMap = collectGolemServices({ services });
    const endpoints = (id) => Array.from(servicesMap[id].endpoints);
    assert.deepStrictEqual(
      endpoints("service|server|example.com/notifier|hooks.slack.com"),
      ["/services"],
    );
    assert.deepStrictEqual(
      endpoints("service|server|example.com/notifier|api.telegram.org:443"),
      ["/bot"],
    );
    assert.deepStrictEqual(
      endpoints("service|server|example.com/notifier|builds.example.com"),
      ["/trigger"],
    );
    assert.deepStrictEqual(endpoints("synthetic-host"), ["/api/webhooks"]);
    assert.deepStrictEqual(
      endpoints("service|server|example.com/app|net/http"),
      ["/hooks/catch"],
    );
    assert.deepStrictEqual(endpoints("service|server|example.com/app|gin"), [
      "/services/%7Bid%7D/status",
      "/bot/%7Bname%7D",
      "/exact/",
      "/hook",
      "/panel/view",
    ]);
    const serialized = JSON.stringify(
      Object.values(servicesMap).map((definition) => ({
        ...definition,
        endpoints: Array.from(definition.endpoints),
      })),
    );
    for (const secret of [
      "pQ8rYw2mVbN5xKc7ZtLdJ3fA",
      "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
      "ghp_",
      "abcdefghijklmnopqrstuvwx",
      "zyxwvutsrqponmlkjihgfedc",
      "abcdefg",
      "ABC123",
    ]) {
      assert.ok(!serialized.includes(secret), `${secret} reached the BOM`);
    }
    assertUriReferences(servicesMap);
  });
});

// A call-graph edge is attributed to the module with the longest path that
// is the symbol or ends before a "." in it, looked up per edge without
// walking every module of the report.
it("finds the module of a call-graph symbol by its longest module path", () => {
  const dependencies = Array.from({ length: 20000 }, (_, i) => ({
    path: `example.com/dep${i}`,
    version: "v1.0.0",
    purl: `pkg:golang/example.com/dep${i}@v1.0.0`,
  }));
  const modules = [
    { path: "example.com/app", main: true, purl: "pkg:golang/example.com/app" },
    ...dependencies,
    {
      path: "example.com/dep0/sub",
      version: "v2.0.0",
      purl: "pkg:golang/example.com/dep0/sub@v2.0.0",
    },
    {
      path: "gopkg.in/yaml.v3",
      version: "v3.0.1",
      purl: "pkg:golang/gopkg.in/yaml.v3@v3.0.1",
    },
  ];
  const edge = (targetId, line) => ({
    sourceId: "example.com/app.main",
    targetId,
    position: { filename: "main.go", line },
  });
  const edges = dependencies.map((_, i) =>
    edge(`example.com/dep${i}.F`, i + 1),
  );
  edges.push(
    edge("example.com/dep0/sub.G", 5001),
    edge("example.com/dep0/sub", 5002),
    edge("gopkg.in/yaml.v3.Marshal", 5003),
    // a path that only shares a prefix with a module names no module
    edge("example.com/dep1x.H", 5004),
  );
  const evidence = collectGolemEvidence(
    { modules, callGraph: { mode: "static", edges } },
    modules.map((module) => ({ purl: module.purl })),
  );
  const locations = (purl) =>
    Array.from(evidence.purlLocationMap[purl] || []).sort();
  assert.deepStrictEqual(locations("pkg:golang/example.com/dep0/sub@v2.0.0"), [
    "main.go#5001",
    "main.go#5002",
  ]);
  assert.deepStrictEqual(locations("pkg:golang/example.com/dep0@v1.0.0"), [
    "main.go#1",
  ]);
  assert.deepStrictEqual(locations("pkg:golang/example.com/dep1@v1.0.0"), [
    "main.go#2",
  ]);
  assert.deepStrictEqual(locations("pkg:golang/gopkg.in/yaml.v3@v3.0.1"), [
    "main.go#5003",
  ]);
  assert.strictEqual(
    locations("pkg:golang/example.com/dep19999@v1.0.0").length,
    1,
  );
});

it("spawns golem with cgo off and the CGO allow-loophole variables dropped", async () => {
  const safeSpawnSync = sinon.stub().returns({ status: 0 });
  const { runGolemAnalysis } = await esmock("./golem.js", {
    "../inventory/plugins.js": {
      resolvePluginBinary: sinon.stub().returns("golem"),
    },
    "../core/activity.js": {
      DEBUG_MODE: false,
      readEnvironmentVariable: () => undefined,
    },
    "../core/fs.js": {
      getTmpDir: sinon.stub().returns("/tmp"),
      safeExistsSync: sinon.stub().returns(true),
      safeMkdtempSync: sinon.stub(),
      safeRmSync: sinon.stub(),
      safeSpawnSync,
    },
  });
  const previousAllow = process.env.CGO_LDFLAGS_ALLOW;
  const previousFlags = process.env.CGO_CFLAGS;
  process.env.CGO_LDFLAGS_ALLOW = "-Wl,.*";
  process.env.CGO_CFLAGS = "-I/opt/host-include";
  try {
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {}),
      true,
    );
    const env = safeSpawnSync.firstCall.args[2].env;
    assert.strictEqual(env.CGO_ENABLED, "0");
    assert.strictEqual(env.CGO_LDFLAGS_ALLOW, undefined);
    // CGO_CFLAGS is the analyst's own setting and survives; golem records its
    // name in the report. Only the _ALLOW variables, which re-open refused
    // flags for every package, are dropped.
    assert.strictEqual(env.CGO_CFLAGS, "-I/opt/host-include");
    // The search path reaches the child spelled the way the platform spells
    // it: `PATH` on POSIX, `Path` on Windows, whose variable names keep the
    // case the environment gave them in a plain object.
    assert.ok(env.PATH ?? env.Path);
  } finally {
    if (previousAllow === undefined) {
      delete process.env.CGO_LDFLAGS_ALLOW;
    } else {
      process.env.CGO_LDFLAGS_ALLOW = previousAllow;
    }
    if (previousFlags === undefined) {
      delete process.env.CGO_CFLAGS;
    } else {
      process.env.CGO_CFLAGS = previousFlags;
    }
  }
});

it("spawns golem with cgo on when the analyst asks for it", async () => {
  const safeSpawnSync = sinon.stub().returns({ status: 0 });
  const { runGolemAnalysis } = await esmock("./golem.js", {
    "../inventory/plugins.js": {
      resolvePluginBinary: sinon.stub().returns("golem"),
    },
    "../core/activity.js": {
      DEBUG_MODE: false,
      readEnvironmentVariable: () => undefined,
    },
    "../core/fs.js": {
      getTmpDir: sinon.stub().returns("/tmp"),
      safeExistsSync: sinon.stub().returns(true),
      safeMkdtempSync: sinon.stub(),
      safeRmSync: sinon.stub(),
      safeSpawnSync,
    },
  });
  assert.strictEqual(
    runGolemAnalysis("/tmp/project", "/tmp/out.json", { golemCgo: true }),
    true,
  );
  const env = safeSpawnSync.firstCall.args[2].env;
  assert.strictEqual(env.CGO_ENABLED, "1");
});

it("maps the golem cgo object into metadata and component properties without raw values", () => {
  const modules = [
    {
      path: "example.com/app",
      purl: "pkg:golang/example.com/app@v1.0.0",
    },
    {
      path: "example.com/dep",
      purl: "pkg:golang/example.com/dep@v2.0.0",
    },
  ];
  const report = {
    modules,
    // A directive whose raw text carries a path and a token-shaped value.
    // New golem releases emit no text at all; the mapping must not put it
    // back even when a report still carries one.
    buildDirectives: [
      {
        kind: "cgo",
        variable: "CFLAGS",
        text: "CFLAGS: -I/secrets/host-path -DUPLOAD_TOKEN=abc123def456",
        flags: ["-I"],
        categories: ["path-escape"],
        range: { start: { filename: "native.go", line: 3 } },
      },
    ],
    cgo: {
      mode: "disabled",
      toolchainVersion: "go1.27.4",
      toolchainPatched: true,
      envOverrideNames: ["CGO_LDFLAGS_ALLOW"],
      packageCount: 2,
      fileCount: 2,
      directiveCount: 3,
      riskyFlagCount: 1,
      riskyFlags: ["--sysroot"],
      riskCategories: ["path-escape", "refused-by-go1.27.4"],
      pkgConfigCount: 1,
      sysoCount: 2,
      sysoInvalidCount: 1,
      unloadedPackageCount: 1,
      packages: [
        {
          packagePath: "example.com/app/native",
          modulePath: "example.com/app",
          loaded: false,
          fileCount: 1,
          directiveCount: 2,
          riskyFlags: ["--sysroot"],
          riskCategories: ["refused-by-go1.27.4"],
          pkgConfigCount: 1,
          sysoCount: 2,
          sysoInvalidCount: 1,
        },
        {
          packagePath: "example.com/dep",
          modulePath: "example.com/dep",
          loaded: true,
          fileCount: 1,
          directiveCount: 1,
          riskyFlags: [],
          riskCategories: [],
        },
      ],
    },
  };
  const evidence = collectGolemEvidence(
    report,
    modules.map((module) => ({ purl: module.purl })),
  );
  const metadataNames = evidence.metadataProperties.map((p) => p.name);
  for (const name of [
    "cdx:golem:cgoMode",
    "cdx:golem:cgoToolchainVersion",
    "cdx:golem:cgoToolchainPatched",
    "cdx:golem:cgoEnvOverrideNames",
    "cdx:golem:cgoRiskyFlags",
    "cdx:golem:cgoRiskCategories",
    "cdx:golem:cgoPackageCount",
    "cdx:golem:cgoUnloadedPackageCount",
  ]) {
    assert.ok(metadataNames.includes(name), `${name} missing`);
  }
  const appProperties =
    evidence.componentPropertiesMap["pkg:golang/example.com/app@v1.0.0"] || [];
  const propertyValue = (name) =>
    appProperties.find((p) => p.name === name)?.value;
  assert.strictEqual(propertyValue("cdx:golem:cgo:riskyFlags"), "--sysroot");
  assert.strictEqual(
    propertyValue("cdx:golem:cgo:riskCategories"),
    "refused-by-go1.27.4",
  );
  assert.strictEqual(propertyValue("cdx:golem:cgo:unloaded"), "true");
  assert.strictEqual(propertyValue("cdx:golem:cgo:sysoInvalidCount"), "1");
  // Neither the directive's raw text nor anything derived from it may reach
  // the BOM: names, booleans and counts only.
  const serialized = JSON.stringify(evidence);
  assert.ok(!serialized.includes("/secrets/host-path"));
  assert.ok(!serialized.includes("abc123def456"));
  assert.ok(!serialized.includes("UPLOAD_TOKEN"));
});

it("attaches cgo findings of a module golem never loaded to its component", () => {
  // With cgo off, a module made only of cgo files does not load, so the
  // report's module list does not name it.
  const evidence = collectGolemEvidence(
    {
      modules: [],
      cgo: {
        mode: "disabled",
        packages: [
          {
            packagePath: "example.com/probe",
            modulePath: "example.com/probe",
            loaded: false,
            directiveCount: 1,
            riskCategories: ["refused-by-go1.27.4"],
          },
        ],
      },
    },
    [{ purl: "pkg:golang/example.com/probe" }],
  );
  const properties =
    evidence.componentPropertiesMap["pkg:golang/example.com/probe"] || [];
  const value = (name) => properties.find((p) => p.name === name)?.value;
  assert.strictEqual(value("cdx:golem:cgo:unloaded"), "true");
  assert.strictEqual(
    value("cdx:golem:cgo:riskCategories"),
    "refused-by-go1.27.4",
  );
});

it("maps a golem report without a cgo object to no cgo properties", () => {
  const modules = [
    { path: "example.com/app", purl: "pkg:golang/example.com/app@v1.0.0" },
  ];
  const evidence = collectGolemEvidence(
    { modules, buildDirectives: [{ kind: "go-build", text: "linux" }] },
    modules.map((module) => ({ purl: module.purl })),
  );
  const names = [
    ...evidence.metadataProperties.map((p) => p.name),
    ...Object.values(evidence.componentPropertiesMap)
      .flat()
      .map((p) => p.name),
  ];
  assert.ok(names.every((name) => !name.includes("cgo")));
});

describe("golem memory-safety findings", () => {
  // A report the way golem's memorySafetyFindings section spells it: camel
  // case keys, one finding of the shared contract per site.
  const golemReport = {
    tool: { version: "0.9.0" },
    options: { directory: "/project" },
    runtime: { workingDir: "/project" },
    modules: [
      {
        path: "github.com/cgo/lib",
        purl: "pkg:golang/github.com/cgo/lib@v0.3.0",
      },
    ],
    memorySafetyFindings: [
      {
        ruleId: "GOLEM-MS-CGO-002",
        cwe: 415,
        kind: "cgo-double-free",
        severity: "high",
        confidence: "high",
        message: "cgoFree frees or uses the memory C.Calloc returned twice",
        file: "handlers/alloc.go",
        line: 30,
        column: 3,
        function: "example.com/app/handlers.cgoFree",
        purl: "pkg:golang/github.com/cgo/lib@v0.3.0",
        flow: [
          {
            file: "handlers/alloc.go",
            line: 22,
            column: 7,
            role: "alloc",
            note: "C.Calloc",
          },
          {
            file: "handlers/alloc.go",
            line: 30,
            column: 3,
            role: "free",
            note: "C.Free",
          },
        ],
        fingerprint: "e2c1a9b47d3051f8",
      },
      {
        ruleId: "GOLEM-MS-PTR-001",
        cwe: 119,
        kind: "uintptr-roundtrip-through-memory",
        severity: "high",
        confidence: "medium",
        message:
          "storeOffset stores a uintptr from unsafe.Pointer in memory and converts it back",
        file: "store.go",
        line: 12,
        column: 2,
        function: "example.com/app.storeOffset",
        flow: [
          {
            file: "store.go",
            line: 12,
            column: 5,
            role: "escape",
            note: "uintptr(unsafe.Pointer(p))",
          },
        ],
        fingerprint: "0f4b8d21c6a97e30",
      },
    ],
  };

  it("maps the findings onto their components and the project component", () => {
    const evidence = collectGolemEvidence(
      golemReport,
      [
        { purl: "pkg:golang/example.com/app@v1.0.0", name: "app" },
        { purl: "pkg:golang/github.com/cgo/lib@v0.3.0", name: "cgo/lib" },
      ],
      { projectPurl: "pkg:golang/example.com/app@v1.0.0" },
    );
    const cgoProperties = Object.fromEntries(
      evidence.componentPropertiesMap["pkg:golang/github.com/cgo/lib@v0.3.0"]
        .filter((property) =>
          property.name.startsWith("cdx:golem:memorySafety"),
        )
        .map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      cgoProperties["cdx:golem:memorySafety:ruleIds"],
      "GOLEM-MS-CGO-002",
    );
    assert.strictEqual(cgoProperties["cdx:golem:memorySafety:cwes"], "415");
    assert.strictEqual(
      cgoProperties["cdx:golem:memorySafety:findingCount"],
      "1",
    );
    assert.strictEqual(
      cgoProperties["cdx:golem:memorySafety:maxConfidence"],
      "high",
    );
    // The finding without a purl is the project's own code.
    const appProperties = Object.fromEntries(
      evidence.componentPropertiesMap["pkg:golang/example.com/app@v1.0.0"]
        .filter((property) =>
          property.name.startsWith("cdx:golem:memorySafety"),
        )
        .map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      appProperties["cdx:golem:memorySafety:ruleIds"],
      "GOLEM-MS-PTR-001",
    );
    // The flow sites of the cgo finding are occurrence evidence.
    const cgoLocations = [
      ...evidence.purlLocationMap["pkg:golang/github.com/cgo/lib@v0.3.0"],
    ];
    assert.ok(cgoLocations.includes("handlers/alloc.go#22"));
    assert.ok(cgoLocations.includes("handlers/alloc.go#30"));
  });

  it("keeps the finding messages, flow notes, and fingerprints out of the BOM", () => {
    const evidence = collectGolemEvidence(
      golemReport,
      [
        { purl: "pkg:golang/example.com/app@v1.0.0", name: "app" },
        { purl: "pkg:golang/github.com/cgo/lib@v0.3.0", name: "cgo/lib" },
      ],
      { projectPurl: "pkg:golang/example.com/app@v1.0.0" },
    );
    const values = [
      ...evidence.metadataProperties.map((property) => `${property.value}`),
      ...Object.values(evidence.componentPropertiesMap)
        .flat()
        .map((property) => `${property.value}`),
      ...Object.values(evidence.purlLocationMap)
        .flat()
        .map((location) => `${location}`),
    ];
    const forbidden = [
      "frees or uses the memory C.Calloc returned twice",
      "stores a uintptr from unsafe.Pointer",
      "C.Calloc",
      "C.Free",
      "uintptr(unsafe.Pointer(p))",
      "e2c1a9b47d3051f8",
      "0f4b8d21c6a97e30",
    ];
    for (const value of values) {
      for (const text of forbidden) {
        assert.ok(
          !value.includes(text),
          `BOM evidence must not carry "${text}", found in "${value}"`,
        );
      }
    }
  });

  it("a report without the section maps to no memory-safety properties", () => {
    const evidence = collectGolemEvidence(
      { modules: [], imports: [] },
      [{ purl: "pkg:golang/example.com/app@v1.0.0", name: "app" }],
      { projectPurl: "pkg:golang/example.com/app@v1.0.0" },
    );
    assert.ok(
      !evidence.metadataProperties.some((property) =>
        property.name.startsWith("cdx:golem:memorySafety"),
      ),
    );
    assert.ok(
      !evidence.componentPropertiesMap[
        "pkg:golang/example.com/app@v1.0.0"
      ]?.some((property) => property.name.startsWith("cdx:golem:memorySafety")),
    );
  });
});

describe("golem memory-safety wiring", () => {
  // golem's analyze usage text, the way Go's flag package prints it: the
  // flag list goes to stderr with one dash per flag, and the sarif flag's
  // description names the memory-safety flag in prose.
  const ANALYZE_HELP_WITH_MEMORY_SAFETY = [
    "Usage of golem analyze:",
    "  -memory-safety",
    "    \trun the memory-safety inventory and report findings in the report's memorySafetyFindings section",
    "  -sarif-out string",
    "    \twrite the memory-safety findings as SARIF 2.1.0 to this file; implies --memory-safety",
  ].join("\n");
  // A release before the memory-safety work, whose flag list names neither.
  const ANALYZE_HELP_WITHOUT_MEMORY_SAFETY = [
    "Usage of golem analyze:",
    "  -callgraph string",
    '    \tcall graph mode: none, static, cha, rta, vta, or auto (default "none")',
    "  -sarif-out string",
    "    \twrite the memory-safety findings as SARIF 2.1.0 to this file",
  ].join("\n");

  // The capability probe runs `analyze --help`; the analyze run carries
  // --out and is where the report is written.
  function stubbedGolem(helpText) {
    return sinon.stub().callsFake((_executable, args) => {
      if (args.includes("--help")) {
        return { status: 0, stdout: "", stderr: helpText };
      }
      return { status: 0, stdout: "", stderr: "" };
    });
  }

  async function mockedRunGolemAnalysis(safeSpawnSync) {
    const { runGolemAnalysis } = await esmock("./golem.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("golem"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        readEnvironmentVariable: () => undefined,
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns("/tmp"),
        safeExistsSync: sinon.stub().returns(true),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
    });
    return runGolemAnalysis;
  }

  it("spawns golem analyze with --memory-safety when the option asks for it", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_MEMORY_SAFETY);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {
        golemMemorySafety: true,
      }),
      true,
    );
    const analyzeRuns = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--out"));
    // The inventory rides the analyze run: one capability probe and one run,
    // with no second invocation of the binary.
    const probes = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--help"));
    assert.strictEqual(analyzeRuns.length, 1);
    assert.strictEqual(probes.length, 1);
    assert.ok(analyzeRuns[0].args[1].includes("--memory-safety"));
  });

  it("adds --memory-safety when --memory-safety-sarif names a path", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_MEMORY_SAFETY);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {
        memorySafetySarif: "memory-safety.sarif.json",
      }),
      true,
    );
    const analyzeRuns = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--out"));
    assert.strictEqual(analyzeRuns.length, 1);
    assert.ok(
      analyzeRuns[0].args[1].includes("--memory-safety"),
      "the SARIF document exists to carry the findings, so the inventory runs",
    );
  });

  it("leaves the inventory off, and probes nothing, unless it was requested", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_MEMORY_SAFETY);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {}),
      true,
    );
    const analyzeRuns = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--out"));
    assert.strictEqual(analyzeRuns.length, 1);
    assert.ok(
      safeSpawnSync
        .getCalls()
        .every((call) => !call.args[1].includes("--memory-safety")),
    );
    assert.ok(
      safeSpawnSync
        .getCalls()
        .every((call) => !call.args[1].includes("--help")),
      "no capability probe runs when the inventory was not asked for",
    );
  });

  it("keeps an older golem analyzing when its help does not document the inventory", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITHOUT_MEMORY_SAFETY);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    resetRunState();
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {
        golemMemorySafety: true,
      }),
      true,
    );
    const analyzeRuns = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--out"));
    assert.strictEqual(analyzeRuns.length, 1);
    assert.ok(!analyzeRuns[0].args[1].includes("--memory-safety"));
    assert.ok(
      getNotes().some(
        (note) => note.kind === "CDX1910" && note.ecosystem === "go",
      ),
      "the run says why no findings were collected",
    );
  });

  const BUILD_SETTINGS = {
    golemOverlay: join("sub", "overlay.json"),
    golemMod: "vendor",
    golemGoexperiment: "jsonv2",
    golemTags: "extra",
  };
  const ANALYZE_HELP_WITH_BUILD_FLAGS = [
    "Usage of golem analyze:",
    "  -goexperiment string",
    "    \tGOEXPERIMENT value",
    "  -mod string",
    "    \tmodule mode: vendor, readonly, or mod",
    "  -overlay string",
    "    \tgo build overlay JSON file",
  ].join("\n");

  it("includes the standard library unless it is turned off", async () => {
    for (const [golemIncludeStdlib, expected] of [
      [undefined, true],
      [true, true],
      [false, false],
    ]) {
      const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_BUILD_FLAGS);
      const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
      runGolemAnalysis("/tmp/project", "/tmp/out.json", { golemIncludeStdlib });
      const [, args] = safeSpawnSync
        .getCalls()
        .find((call) => call.args[1].includes("--out")).args;
      assert.strictEqual(args.includes("--include-stdlib"), expected);
    }
  });

  it("hands the build settings to golem", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_BUILD_FLAGS);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", {
        ...BUILD_SETTINGS,
        golemPatterns: ".",
      }),
      true,
    );
    const [, args, spawnOptions] = safeSpawnSync
      .getCalls()
      .find((call) => call.args[1].includes("--out")).args;
    const argOf = (flag) => args[args.indexOf(flag) + 1];
    // golem runs in the module directory, so the path is made absolute.
    assert.strictEqual(argOf("--overlay"), resolve("sub", "overlay.json"));
    assert.strictEqual(argOf("--mod"), "vendor");
    assert.strictEqual(argOf("--goexperiment"), "jsonv2");
    assert.strictEqual(argOf("--tags"), "extra");
    assert.strictEqual(spawnOptions.shell, false);
  });

  it("does not run an older golem without the build settings", async () => {
    // The flags are named in descriptions only.
    const safeSpawnSync = stubbedGolem(
      [
        "Usage of golem analyze:",
        "  -goexperiment string",
        "    \tGOEXPERIMENT value",
        "  -module string",
        "    \tlike go build with -mod and -overlay",
      ].join("\n"),
    );
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    resetRunState();
    assert.strictEqual(
      runGolemAnalysis("/tmp/project", "/tmp/out.json", BUILD_SETTINGS),
      false,
    );
    assert.ok(
      safeSpawnSync.getCalls().every((call) => call.args[1].includes("--help")),
    );
    const note = getNotes().find((entry) => entry.kind === "CDX1910");
    assert.match(note.message, /--overlay, --mod/);
  });

  it("refuses a module mode go does not have", async () => {
    const safeSpawnSync = stubbedGolem(ANALYZE_HELP_WITH_BUILD_FLAGS);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    assert.throws(
      () =>
        runGolemAnalysis("/tmp/project", "/tmp/out.json", { golemMod: "all" }),
      /--golem-mod must be one of/,
    );
    assert.strictEqual(safeSpawnSync.callCount, 0);
  });

  it("does not take a different flag that starts with the same name for the inventory flag", async () => {
    const helpText = [
      "Usage of golem analyze:",
      "  -memory-safety-sarif string",
      "    \twrite the findings to this file",
      "  --memory-safety-extra",
      "    \ta flag that only shares the prefix",
    ].join("\n");
    const safeSpawnSync = stubbedGolem(helpText);
    const runGolemAnalysis = await mockedRunGolemAnalysis(safeSpawnSync);
    const logSpy = sinon.stub(console, "log");
    try {
      assert.strictEqual(
        runGolemAnalysis("/tmp/project", "/tmp/out.json", {
          golemMemorySafety: true,
        }),
        true,
      );
    } finally {
      logSpy.restore();
    }
    const analyzeRuns = safeSpawnSync
      .getCalls()
      .filter((call) => call.args[1].includes("--out"));
    assert.strictEqual(analyzeRuns.length, 1);
    assert.ok(!analyzeRuns[0].args[1].includes("--memory-safety"));
  });

  it("collects memory-safety findings from a golem that carries the inventory (requires a golem binary that documents --memory-safety)", () => {
    const executable = process.env.GOLEM_CMD || resolvePluginBinary("golem");
    if (!executable || !golemSupportsMemorySafety(executable)) {
      console.log(
        "No golem binary with the memory-safety inventory is available; build one from the cdxgen-plugins-bin thirdparty/golem sources and point GOLEM_CMD at it to exercise this test.",
      );
      return;
    }
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-golem-memsafe-"));
    try {
      writeFileSync(
        join(projectDir, "go.mod"),
        "module example.com/app\n\ngo 1.22\n",
      );
      writeFileSync(
        join(projectDir, "main.go"),
        `package main

import "unsafe"

// stored holds a uintptr that came from an unsafe.Pointer.
var stored uintptr

func store(p *byte) {
	stored = uintptr(unsafe.Pointer(p))
}

// A uintptr that sat in memory converted back is the defect the rules report.
func load() {
	_ = *(*byte)(unsafe.Pointer(stored))
}

func main() {
	var b byte
	store(&b)
	load()
}
`,
      );
      const report = analyzeGolemProject(projectDir, {
        golemMemorySafety: true,
      });
      if (!report) {
        console.log(
          `The golem analyze run failed on this machine (${executable}); a working Go toolchain and a golem with the memory-safety inventory exercise the rest of this test.`,
        );
        return;
      }
      const findings = report.memorySafetyFindings || [];
      if (!findings.length) {
        console.log(
          `The golem this run used (${executable}) produced no memory-safety findings for the uintptr fixture; a golem whose rules fire on it exercises the rest of this test.`,
        );
        return;
      }
      const evidence = collectGolemEvidence(
        report,
        [{ purl: "pkg:golang/example.com/app@v1.0.0", name: "app" }],
        { projectPurl: "pkg:golang/example.com/app@v1.0.0" },
      );
      const appProperties =
        evidence.componentPropertiesMap["pkg:golang/example.com/app@v1.0.0"] ||
        [];
      assert.ok(
        appProperties.some(
          (property) => property.name === "cdx:golem:memorySafety:ruleIds",
        ),
        "the project component carries the rule ids of the findings",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("golem crypto identity and per-site TLS (#4957)", () => {
  const siteRange = { start: { filename: "main.go", line: 12, column: 10 } };

  function reportWith(crypto) {
    return {
      modules: [
        {
          path: "example.com/app",
          main: true,
          purl: "pkg:golang/example.com/app",
        },
      ],
      crypto,
    };
  }

  it("writes every identity field on an ML-KEM algorithm component", () => {
    const evidence = collectGolemEvidence(
      reportWith({
        assets: [
          {
            id: "asset-mlkem",
            name: "ml-kem-768",
            assetType: "algorithm",
            primitive: "kem",
            oid: "2.16.840.1.101.3.4.4.2",
            packagePath: "example.com/app",
            symbol: "crypto/mlkem.GenerateKey768",
            usageScope: "runtime",
            range: siteRange,
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    const component = evidence.cryptoComponents.find(
      (candidate) => candidate.name === "ML-KEM-768",
    );
    assert.ok(component, "the ML-KEM-768 component exists");
    const algorithmProperties = component.cryptoProperties.algorithmProperties;
    assert.strictEqual(algorithmProperties.primitive, "kem");
    assert.strictEqual(algorithmProperties.algorithmFamily, "ML-KEM");
    assert.strictEqual(algorithmProperties.parameterSetIdentifier, "768");
    assert.strictEqual(algorithmProperties.nistQuantumSecurityLevel, 3);
  });

  it("resolves a name-only ML-DSA asset through the identity table", () => {
    const evidence = collectGolemEvidence(
      reportWith({
        assets: [
          {
            id: "asset-mldsa",
            name: "ml-dsa-65",
            assetType: "algorithm",
            primitive: "signature",
            packagePath: "example.com/app",
            usageScope: "runtime",
            range: siteRange,
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    const component = evidence.cryptoComponents.find(
      (candidate) => candidate.name === "ML-DSA-65",
    );
    assert.ok(component, "the name-only ML-DSA-65 asset is kept");
    assert.strictEqual(
      component.cryptoProperties.oid,
      "2.16.840.1.101.3.4.3.18",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.algorithmFamily,
      "ML-DSA",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.parameterSetIdentifier,
      "65",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel,
      3,
    );
  });

  it("maps a per-site tls.Config record to version, suites and groups", () => {
    const evidence = collectGolemEvidence(
      reportWith({
        protocols: [
          {
            id: "protocol-tls-site",
            name: "tls",
            type: "tls",
            symbol: "crypto/tls.Config",
            usageScope: "runtime",
            packagePath: "example.com/app",
            range: siteRange,
            properties: {
              minVersion: "1.0",
              minVersionSource: "constant",
              curvePreferences: "secp256r1,x25519",
              curvePreferencesSource: "constant",
              cipherSuites:
                "TLS_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA",
              cipherSuitesSource: "constant",
            },
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    const component = evidence.cryptoComponents.find(
      (candidate) =>
        candidate.cryptoProperties?.protocolProperties?.type === "tls",
    );
    assert.ok(component, "the TLS protocol component exists");
    assert.strictEqual(
      component.cryptoProperties.protocolProperties.version,
      "1.0",
    );
    assert.deepStrictEqual(
      component.cryptoProperties.protocolProperties.cipherSuites,
      [
        { name: "TLS_AES_128_GCM_SHA256" },
        { name: "TLS_RSA_WITH_AES_128_CBC_SHA" },
      ],
    );
    const properties = component.properties;
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:crypto:tls:configuredGroups" &&
          property.value === "secp256r1,x25519",
      ),
      "the configured groups travel",
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:crypto:tls:configuredHybridPq" &&
          property.value === "false",
      ),
      "a classical group list says so",
    );
    assert.ok(
      properties.some(
        (property) => property.name === "cdx:golem:tls:minVersionSource",
      ),
    );
    assert.ok(
      properties.some(
        (property) =>
          property.name === "cdx:golem:crypto:sourceLocation" &&
          property.value === "main.go:12:10",
      ),
      "the site location is kept",
    );
  });

  it("carries the GODEBUG TLS settings on the metadata component", () => {
    const evidence = collectGolemEvidence(
      reportWith({
        properties: {
          "godebug:tlsmlkem": "0",
          "godebug:tlsmlkem:sources": "go.mod:3",
        },
        protocols: [
          {
            id: "protocol-tls",
            name: "tls",
            type: "tls",
            range: siteRange,
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:go:godebug:tlsmlkem" && property.value === "0",
      ),
      "the tlsmlkem value travels",
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:go:godebug:tlsmlkem:sources" &&
          property.value === "go.mod:3",
      ),
      "the places that state it travel",
    );
  });

  it("splits a two-source GODEBUG value on the separator golem writes (#4957)", () => {
    // golem joins the sources of one setting with ";" and every other
    // property value with "," (its internal/analyzer/crypto.go), so a
    // setting stated in go.mod and in a //go:debug directive arrives as one
    // ";"-joined string. Splitting on "," left the absolute path of the
    // second source in the BOM.
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-godebug-"));
    try {
      const evidence = collectGolemEvidence(
        {
          options: { directory: projectDir },
          modules: [{ path: "example.com/app", main: true, dir: projectDir }],
          crypto: {
            properties: {
              "godebug:tlsmlkem": "1",
              // go.mod:5 is relative because golem records the module path
              // as the invocation named it; the directive position of
              // main.go is absolute because golem names positions by their
              // host path.
              "godebug:tlsmlkem:sources": `go.mod:5;${join(projectDir, "main.go")}:1`,
            },
          },
        },
        [{ purl: "pkg:golang/example.com/app" }],
      );
      const sources = evidence.metadataProperties.find(
        (property) => property.name === "cdx:go:godebug:tlsmlkem:sources",
      );
      assert.ok(sources, "the sources property travels");
      assert.strictEqual(
        sources.value,
        "go.mod:5,main.go:1",
        `both entries relativised and comma-joined: ${sources.value}`,
      );
      assert.ok(
        !sources.value.includes(projectDir),
        `an absolute host path survived: ${sources.value}`,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("keeps a single-source GODEBUG value and a sourceless setting as they were", () => {
    // Negative controls for the two-source split: one entry stays one
    // entry, and a setting that states no sources gains none.
    const evidence = collectGolemEvidence(
      reportWith({
        properties: {
          "godebug:tlsmlkem": "0",
          "godebug:tlsmlkem:sources": "go.mod:3",
          "godebug:tlssecpmlkem": "0",
        },
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:go:godebug:tlsmlkem:sources" &&
          property.value === "go.mod:3",
      ),
      "a single-source value is unchanged",
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:go:godebug:tlssecpmlkem" &&
          property.value === "0",
      ),
      "a setting without sources is unchanged",
    );
    assert.strictEqual(
      evidence.metadataProperties.filter((property) =>
        property.name.startsWith("cdx:go:godebug:tlssecpmlkem"),
      ).length,
      1,
      "no sources property for a setting that states none",
    );
  });

  it("writes the location and source a rule reads on a site (#4957)", () => {
    // CBS-007 and PQC-003 read cdx:crypto:sourceLocation and
    // cdx:crypto:tls:configSource; without them a golem site was invisible
    // to the configuration rules however complete its facts were.
    const evidence = collectGolemEvidence(
      reportWith({
        protocols: [
          {
            id: "protocol-site",
            name: "tls",
            type: "tls",
            range: siteRange,
            properties: {
              minVersion: "1.2",
              maxVersion: "1.3",
              curvePreferences: "X25519",
              curvePreferencesSource: "constant",
            },
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    const site = evidence.cryptoComponents.find((candidate) =>
      candidate["bom-ref"].startsWith("crypto/protocol/tls-site/"),
    );
    assert.ok(site, "the site component exists");
    const property = (name) =>
      site.properties.find((candidate) => candidate.name === name)?.value;
    assert.strictEqual(property("cdx:crypto:sourceLocation"), "main.go:12:10");
    assert.strictEqual(property("cdx:crypto:tls:configSource"), "golem");
    // Both resolved versions travel, not only the one the version field
    // folds to.
    assert.strictEqual(property("cdx:crypto:tls:minVersion"), "1.2");
    assert.strictEqual(property("cdx:crypto:tls:maxVersion"), "1.3");
  });

  it("keeps a generic record's version on the component (#4957)", () => {
    const evidence = collectGolemEvidence(
      reportWith({
        protocols: [
          {
            id: "protocol-tls",
            name: "tls",
            type: "tls",
            version: "1.3",
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    // A generic record that states a version keys its ref by it, the way
    // the ref always spelled the version; the version is also on the
    // component now, not in the ref alone.
    const generic = evidence.cryptoComponents.find(
      (candidate) =>
        candidate.cryptoProperties?.protocolProperties?.type === "tls",
    );
    assert.ok(generic, "the generic record is kept");
    assert.strictEqual(
      generic.cryptoProperties.protocolProperties.version,
      "1.3",
      "the version lives on the component, not in the ref alone",
    );
  });

  it("resolves the names the OID tables miss and states what it drops (#4957)", () => {
    // The OIDs are RFC 8017's id-hmacWithSHA1, the RSADSI truncated-HMAC
    // OIDs OpenSSL's objects.txt registers (rsadsi 2 12 and 2 13), and the
    // curve-less id-ecPublicKey of RFC 5480.
    const evidence = collectGolemEvidence(
      reportWith({
        assets: [
          {
            id: "a1",
            name: "ecdsa",
            assetType: "algorithm",
            primitive: "signature",
            range: siteRange,
          },
          {
            id: "a2",
            name: "HMAC-SHA-1",
            assetType: "algorithm",
            primitive: "mac",
            range: siteRange,
          },
          {
            id: "a3",
            name: "HMAC-SHA-512/224",
            assetType: "algorithm",
            primitive: "mac",
            range: siteRange,
          },
          {
            id: "a4",
            name: "HMAC-SHA-512/256",
            assetType: "algorithm",
            primitive: "mac",
            range: siteRange,
          },
          {
            id: "a5",
            name: "HMAC",
            assetType: "algorithm",
            primitive: "mac",
            range: siteRange,
          },
          {
            id: "a6",
            name: "HKDF",
            assetType: "algorithm",
            primitive: "kdf",
            range: siteRange,
          },
          {
            id: "a7",
            name: "ML-DSA",
            assetType: "algorithm",
            primitive: "signature",
            range: siteRange,
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    const byOid = new Map(
      evidence.cryptoComponents
        .filter((c) => c.cryptoProperties?.oid)
        .map((c) => [c.cryptoProperties.oid, c]),
    );
    assert.strictEqual(
      byOid.get("1.2.840.10045.2.1")?.cryptoProperties.algorithmProperties
        .algorithmFamily,
      "ECDSA",
    );
    assert.strictEqual(byOid.get("1.2.840.113549.2.7")?.name, "HMAC-SHA-1");
    assert.strictEqual(
      byOid.get("1.2.840.113549.2.12")?.cryptoProperties.algorithmProperties
        .algorithmFamily,
      "HMAC",
    );
    assert.strictEqual(
      byOid.get("1.2.840.113549.2.13")?.cryptoProperties.algorithmProperties
        .algorithmFamily,
      "HMAC",
    );
    // The bare constructions keep a component with the family the name
    // decides and no invented OID.
    const bare = evidence.cryptoComponents.filter(
      (c) => !c.cryptoProperties?.oid,
    );
    const bareFamilies = new Map(
      bare.map((c) => [
        c.name,
        c.cryptoProperties.algorithmProperties?.algorithmFamily,
      ]),
    );
    assert.strictEqual(bareFamilies.get("HMAC"), "HMAC");
    assert.strictEqual(bareFamilies.get("HKDF"), "HKDF");
    assert.strictEqual(bareFamilies.get("ML-DSA"), "ML-DSA");
    for (const component of evidence.cryptoComponents) {
      assert.ok(
        !component["bom-ref"].includes("undefined"),
        `${component["bom-ref"]} names no undefined part`,
      );
    }
    // A name nothing answers is dropped, and the drop is stated.
    const dropped = collectGolemEvidence(
      reportWith({
        assets: [
          {
            id: "a8",
            name: "QuantumFlux9000",
            assetType: "algorithm",
            primitive: "kem",
            range: siteRange,
          },
        ],
      }),
      [{ purl: "pkg:golang/example.com/app" }],
    );
    assert.strictEqual(
      dropped.cryptoComponents.filter((c) => c.name === "QuantumFlux9000")
        .length,
      0,
    );
  });

  it("records an unresolved algorithm name once (#4957)", () => {
    // The crypto assets are walked twice: once to build their components
    // and once to map each asset id to its component ref. Both walks called
    // the component builders, so one unresolved name recorded its
    // golem.crypto.algorithm-unresolved degradation twice.
    process.env.CDXGEN_INTROSPECT = "true";
    try {
      resetLedgerEvents();
      const dropped = collectGolemEvidence(
        reportWith({
          assets: [
            {
              id: "a9",
              name: "QuantumFlux9000",
              assetType: "algorithm",
              primitive: "kem",
              range: siteRange,
            },
          ],
        }),
        [{ purl: "pkg:golang/example.com/app" }],
      );
      assert.strictEqual(
        dropped.cryptoComponents.filter((c) => c.name === "QuantumFlux9000")
          .length,
        0,
      );
      const events = getLedgerEvents().filter(
        (event) =>
          event.remediationId === "golem.crypto.algorithm-unresolved" &&
          String(event.detail ?? "").includes("QuantumFlux9000"),
      );
      assert.strictEqual(
        events.length,
        1,
        `one degradation per unresolved name, got ${events.length}`,
      );
    } finally {
      resetLedgerEvents();
      delete process.env.CDXGEN_INTROSPECT;
    }
  });

  it("keeps every site of a real golem report with its own TLS facts", () => {
    // A trimmed report golem (built from thirdparty/golem) wrote for a
    // program that configures two tls.Config sites: one with TLS 1.0,
    // P-256 and X25519, one with TLS 1.3 and X25519MLKEM768. golem also
    // sends the generic TLS record without properties, which used to share
    // the sites' bom-ref and win the merge, so every per-site fact was
    // discarded.
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/golem-tls-sites/golem-report.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/tls_sites" },
    ]);
    const tlsComponents = evidence.cryptoComponents.filter(
      (candidate) =>
        candidate.cryptoProperties?.protocolProperties?.type === "tls",
    );
    // One generic record plus one component per site.
    assert.strictEqual(tlsComponents.length, 3);
    const generic = tlsComponents.find(
      (candidate) => candidate["bom-ref"] === "crypto/protocol/TLS@tls",
    );
    assert.ok(generic, "the generic TLS record keeps its ref");
    const sites = tlsComponents.filter((candidate) =>
      candidate["bom-ref"].startsWith("crypto/protocol/tls-site/"),
    );
    assert.strictEqual(sites.length, 2, "each site has its own component");
    const byGroups = new Map(
      sites.map((candidate) => [
        candidate.properties.find(
          (property) => property.name === "cdx:crypto:tls:configuredGroups",
        )?.value,
        candidate,
      ]),
    );
    const legacy = byGroups.get("secp256r1,x25519");
    assert.ok(legacy, "the TLS 1.0 site is present");
    assert.strictEqual(
      legacy.cryptoProperties.protocolProperties.version,
      "1.0",
    );
    assert.deepStrictEqual(
      legacy.cryptoProperties.protocolProperties.cipherSuites,
      [{ name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256" }],
    );
    assert.strictEqual(
      legacy.properties.find(
        (property) => property.name === "cdx:crypto:tls:configuredHybridPq",
      )?.value,
      "false",
    );
    const modern = byGroups.get("X25519MLKEM768");
    assert.ok(modern, "the TLS 1.3 site is present");
    assert.strictEqual(
      modern.cryptoProperties.protocolProperties.version,
      "1.3",
    );
    assert.strictEqual(
      modern.properties.find(
        (property) => property.name === "cdx:crypto:tls:configuredHybridPq",
      )?.value,
      "true",
    );
  });

  it("relativises the file names a GODEBUG sources value names", () => {
    // golem prints the absolute path of its host in the sources value, and
    // the property used to be copied as given.
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/golem-tls-sites/golem-report.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/tls_sites" },
    ]);
    const sources = evidence.metadataProperties.filter((property) =>
      property.name.endsWith(":sources"),
    );
    assert.ok(sources.length >= 2, "the sources properties travel");
    for (const property of sources) {
      assert.match(
        property.value,
        /^go\.mod:\d+/,
        `${property.name} = ${property.value} starts with a relative file name`,
      );
    }
    assert.ok(
      evidence.metadataProperties.every(
        (property) =>
          !property.value.includes("/home/scanner/") &&
          !property.value.includes("/tmp/"),
      ),
      "no absolute host path reaches the metadata",
    );
    assert.ok(
      evidence.metadataProperties.some(
        (property) =>
          property.name === "cdx:go:godebug:tlsmlkem" && property.value === "0",
      ),
    );
  });

  it("states no configured groups for a site golem could not resolve", () => {
    // golem wrote curvePreferences "unknown" and source "unknown" for a
    // site whose CurvePreferences come from a runtime expression; a group
    // list emitted from that would read as a pin the program never stated
    // and fire CBS-007 and PQC-003 on it.
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/golem-tls-unknown/golem-report.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    const evidence = collectGolemEvidence(report, [
      { purl: "pkg:golang/example.com/runtimecurve" },
    ]);
    const site = evidence.cryptoComponents.find((candidate) =>
      candidate["bom-ref"].startsWith("crypto/protocol/tls-site/"),
    );
    assert.ok(site, "the site component exists");
    assert.strictEqual(
      site.cryptoProperties.protocolProperties.version,
      "1.2",
      "the version golem resolved still travels",
    );
    assert.ok(
      !site.properties.some(
        (property) =>
          property.name === "cdx:crypto:tls:configuredGroups" ||
          property.name === "cdx:crypto:tls:configuredHybridPq",
      ),
      `no group facts on an unresolved site: ${JSON.stringify(site.properties)}`,
    );
  });
});

describe("golem algorithm argument kinds", () => {
  const start = { filename: "main.go", line: 10, column: 8 };
  const collect = (fields) =>
    collectGolemEvidence({
      crypto: {
        assets: [
          {
            id: "asset-md5",
            name: "md5",
            assetType: "algorithm",
            oid: "1.2.840.113549.2.5",
            range: { start },
          },
        ],
        operations: [
          {
            assetId: "asset-md5",
            operationType: "digest",
            algorithm: "md5",
            range: { start },
            ...fields,
          },
        ],
      },
    }).cryptoComponents[0].evidence.occurrences;

  it("records the kind of a use on its occurrence", () => {
    assert.deepStrictEqual(
      collect({
        algorithmArgumentKind: "configuration",
        algorithmArgumentKey: "DIGEST",
      }).map((occurrence) => occurrence.additionalContext),
      ["nameSource=configuration; nameSourceDetail=DIGEST"],
    );
  });

  it("adds nothing for a report without the fields", () => {
    assert.deepStrictEqual(collect({}), [
      { location: "main.go", line: 10, offset: 8 },
    ]);
  });
});
