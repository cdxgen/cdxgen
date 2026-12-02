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

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import {
  analyzeRusiProject,
  collectRusiEvidence,
  isRusiRustLanguage,
  MAX_UNDECIDED_CRATE_VERSIONS,
  readRusiJsonFile,
  resolveCargoProjectDir,
  runRusiAnalysis,
  selectCargoProject,
} from "./rusi.js";

// rusi reports always declare this schema_version prefix; a report-0.1 JSON
// carries the full call_graph + data_flow that downstream tools consume.
const RUSI_SCHEMA_PREFIX = "https://appthreat.github.io/rusi/schema/report-";

describe("rusi helpers", () => {
  it("recognizes Rust language aliases", () => {
    assert.strictEqual(isRusiRustLanguage("rust"), true);
    assert.strictEqual(isRusiRustLanguage("rs"), true);
    assert.strictEqual(isRusiRustLanguage("rust-lang"), true);
    assert.strictEqual(isRusiRustLanguage("RUST"), true);
    assert.strictEqual(isRusiRustLanguage("java"), false);
    assert.strictEqual(isRusiRustLanguage("go"), false);
  });

  it("labels the backend rusi actually used, not the one requested", () => {
    const backendProps = (report) =>
      collectRusiEvidence(report, [])
        .metadataProperties.filter(
          (p) => p.name.endsWith("Backend") || p.name === "cdx:rusi:backend",
        )
        .map((p) => `${p.name}=${p.value}`);
    const capability = {
      kind: "backend-capability",
      message: "compiler backend capability detection",
    };
    const collected = {
      kind: "compiler-source-evidence",
      message: "collected compiler source evidence",
    };
    // Fallbacks seen in real reports: the older stub diagnostic, a wrapper
    // build failure, and missing rustc-dev components.
    for (const kind of ["backend", "backend-error", "backend-unsupported"]) {
      assert.deepStrictEqual(
        backendProps({
          options: { backend: "compiler" },
          diagnostics: [capability, { kind, message: "fell back" }],
        }),
        ["cdx:rusi:backend=stable", "cdx:rusi:requestedBackend=compiler"],
      );
    }
    // A native interop backend-error does not undo collected compiler evidence.
    assert.deepStrictEqual(
      backendProps({
        options: { backend: "compiler" },
        diagnostics: [
          capability,
          collected,
          { kind: "backend-error", message: "native interop failed" },
        ],
      }),
      ["cdx:rusi:backend=compiler"],
    );
    assert.deepStrictEqual(backendProps({ options: { backend: "stable" } }), [
      "cdx:rusi:backend=stable",
    ]);
  });

  it("collects metadata, import, usage, callgraph, dataflow, security, and crypto evidence", () => {
    const report = {
      schema_version: "1.0",
      tool: { version: "0.1.0" },
      runtime: {
        rustc_version: "1.75.0",
        cargo_version: "1.75.0",
        host: "x86_64-unknown-linux-gnu",
      },
      options: {
        backend: "stable",
        analysis_scope: "default",
        call_graph_mode: "static",
        data_flow_mode: "security",
      },
      modules: [{ name: "mini-redis", version: "0.1.0" }],
      imports: [
        {
          path: "tokio::net::TcpListener",
          purl: "pkg:cargo/tokio@1.35.0",
          position: { filename: "src/server.rs", line: 10, column: 5 },
        },
      ],
      usages: [
        {
          kind: "call",
          name: "bind",
          purl: "pkg:cargo/tokio@1.35.0",
          package_path: "mini-redis",
          position: { filename: "src/server.rs", line: 15, column: 10 },
        },
      ],
      security_signals: [
        {
          category: "unsafe-code",
          severity: "medium",
          purl: "pkg:cargo/tokio@1.35.0",
          position: { filename: "src/server.rs", line: 20, column: 1 },
        },
      ],
      call_graph: {
        mode: "static",
        nodes: [
          {
            id: "n1",
            name: "main",
            package_path: "mini-redis",
            purl: "pkg:cargo/mini-redis",
            position: { filename: "src/main.rs", line: 5, column: 1 },
            kind: "function",
          },
          {
            id: "n2",
            name: "run",
            package_path: "mini-redis",
            purl: "pkg:cargo/mini-redis",
            position: { filename: "src/server.rs", line: 10, column: 1 },
            kind: "function",
          },
        ],
        edges: [
          {
            source_id: "n1",
            target_id: "n2",
            source_name: "main",
            target_name: "run",
            sourcePurl: "pkg:cargo/mini-redis",
            targetPurl: "pkg:cargo/mini-redis",
            purls: ["pkg:cargo/mini-redis"],
            call_type: "static",
            position: { filename: "src/main.rs", line: 6, column: 5 },
          },
        ],
      },
      data_flow: {
        mode: "security",
        nodes: [
          {
            id: "s1",
            kind: "source",
            name: "env",
            purl: "pkg:cargo/mini-redis",
            position: { filename: "src/main.rs", line: 10, column: 5 },
            category: "environment",
          },
          {
            id: "k1",
            kind: "sink",
            name: "execute",
            purl: "pkg:cargo/mini-redis",
            position: { filename: "src/db.rs", line: 20, column: 5 },
            category: "sql",
          },
        ],
        slices: [
          {
            source_id: "s1",
            sink_id: "k1",
            node_ids: ["s1", "k1"],
            sourcePurl: "pkg:cargo/mini-redis",
            targetPurl: "pkg:cargo/mini-redis",
            purls: ["pkg:cargo/mini-redis"],
            source_category: "environment",
            sink_category: "sql",
            rule_name: "SQL_INJECTION",
          },
        ],
      },
      crypto: {
        components: [
          {
            algorithm: "SHA-256",
            kind: "hash",
            provider: "sha2",
            operation: "digest",
            symbol: "sha2::Sha256",
            purl: "pkg:cargo/sha2@0.10.8",
            position: { filename: "src/crypto.rs", line: 5, column: 1 },
          },
          {
            // BLAKE3 has no OID in data/crypto-oid.json; emitting it as an
            // algorithm asset would fail schema validation.
            algorithm: "BLAKE3",
            kind: "hash",
            provider: "blake3",
            operation: "digest",
            purl: "pkg:cargo/blake3@1.5.0",
            position: { filename: "src/crypto.rs", line: 9, column: 1 },
          },
        ],
        materials: [
          {
            kind: "key",
            name: "secret_key",
            function: "init_crypto",
            confidence: "high",
            position: { filename: "src/crypto.rs", line: 10, column: 1 },
          },
        ],
        findings: [
          {
            category: "weak-crypto",
            severity: "high",
            purl: "pkg:cargo/md5@0.7.0",
            position: { filename: "src/legacy.rs", line: 2, column: 1 },
          },
        ],
      },
      stats: {
        package_count: 1,
        file_count: 3,
        import_count: 1,
        declaration_count: 2,
        usage_count: 1,
        security_signal_count: 1,
        crypto_library_count: 1,
        crypto_component_count: 1,
        crypto_finding_count: 1,
        call_graph_node_count: 2,
        call_graph_edge_count: 1,
        data_flow_node_count: 2,
        data_flow_edge_count: 1,
        data_flow_slice_count: 1,
      },
    };

    const evidence = collectRusiEvidence(report, [
      { purl: "pkg:cargo/mini-redis" },
      { purl: "pkg:cargo/tokio@1.35.0" },
      { purl: "pkg:cargo/sha2@0.10.8" },
      { purl: "pkg:cargo/md5@0.7.0" },
    ]);

    // Metadata
    assert.ok(
      evidence.metadataProperties.some(
        (p) => p.name === "cdx:rusi:backend" && p.value === "stable",
      ),
    );
    assert.ok(
      evidence.metadataProperties.some(
        (p) => p.name === "cdx:rusi:dataFlowSliceCount" && p.value === "1",
      ),
    );

    // Imports & Usages
    assert.deepStrictEqual(
      Array.from(evidence.purlLocationMap["pkg:cargo/tokio@1.35.0"]).sort(),
      ["src/server.rs#10", "src/server.rs#15"],
    );
    assert.ok(
      evidence.componentPropertiesMap["pkg:cargo/tokio@1.35.0"].some(
        (p) =>
          p.name === "cdx:rusi:importPath" &&
          p.value === "tokio::net::TcpListener",
      ),
    );

    // Security Signals
    assert.ok(
      evidence.componentPropertiesMap["pkg:cargo/tokio@1.35.0"].some(
        (p) =>
          p.name === "cdx:rusi:securitySignalCategory" &&
          p.value === "unsafe-code",
      ),
    );

    // Call Graph & Data Flow
    assert.ok(evidence.dataFlowFrames["pkg:cargo/mini-redis"].length > 0);
    assert.ok(
      evidence.componentPropertiesMap["pkg:cargo/mini-redis"].some(
        (p) =>
          p.name === "cdx:rusi:dataFlowCategories" &&
          p.value === "environment->sql",
      ),
    );

    // Crypto
    const algoComp = evidence.cryptoComponents.find(
      (c) => c.name === "sha-256",
    );
    assert.ok(algoComp);
    assert.strictEqual(algoComp.type, "cryptographic-asset");
    // Algorithm assets carry the OID the schema requires.
    assert.strictEqual(algoComp.cryptoProperties.oid, "2.16.840.1.101.3.4.2.1");
    assert.ok(
      algoComp.properties.some(
        (p) => p.name === "cdx:rusi:crypto:provider" && p.value === "sha2",
      ),
    );
    // An algorithm the OID table cannot name is skipped entirely.
    assert.ok(!evidence.cryptoComponents.some((c) => c.name === "BLAKE3"));

    const matComp = evidence.cryptoComponents.find(
      (c) => c.name === "secret_key",
    );
    assert.ok(matComp);
    assert.strictEqual(
      matComp.cryptoProperties.assetType,
      "related-crypto-material",
    );

    assert.ok(
      evidence.componentPropertiesMap["pkg:cargo/md5@0.7.0"]?.some(
        (p) =>
          p.name === "cdx:rusi:cryptoFindingCategory" &&
          p.value === "weak-crypto",
      ),
    );
  });

  // A Windows rusi report names files with backslashes; the occurrence keys
  // use forward slashes so the same place is one occurrence whatever spelled it
  // (issue 4726).
  it("keys occurrences with forward slashes whatever separator the report uses", () => {
    const evidence = collectRusiEvidence(
      {
        modules: [{ name: "mini-redis", version: "0.1.0" }],
        imports: [
          {
            path: "tokio::net::TcpListener",
            purl: "pkg:cargo/tokio@1.35.0",
            position: { filename: "src\\server.rs", line: 10, column: 5 },
          },
        ],
      },
      [{ purl: "pkg:cargo/tokio@1.35.0" }],
    );
    assert.deepStrictEqual(
      Array.from(evidence.purlLocationMap["pkg:cargo/tokio@1.35.0"]),
      ["src/server.rs#10"],
    );
  });

  // rusi reports an import against the package that declares it, and the BOM
  // can hold the imported crate in several versions: every Cargo.lock of the
  // tree is read.
  describe("imports of a crate the BOM holds in several versions", () => {
    const owner = "pkg:cargo/demo@0.1.0";
    const crate = (name, version) => ({
      name,
      version,
      purl: `pkg:cargo/${name}@${version}`,
      "bom-ref": `pkg:cargo/${name}@${version}`,
    });
    const report = (imports) => ({
      imports: Array.from({ length: imports }, (_unused, i) => ({
        path: `cfg_if::item${i}`,
        purl: owner,
        position: { filename: "src/main.rs", line: i + 1, column: 5 },
      })),
    });
    const importPaths = (evidence, purl) =>
      (evidence.componentPropertiesMap[purl] || [])
        .filter((p) => p.name === "cdx:rusi:importPath")
        .map((p) => p.value);

    it("credits the version the importing package depends on", () => {
      const components = [
        crate("demo", "0.1.0"),
        crate("cfg-if", "0.1.10"),
        crate("cfg-if", "1.0.0"),
        crate("other", "2.0.0"),
      ];
      const evidence = collectRusiEvidence(report(1), components, [
        { ref: owner, dependsOn: ["pkg:cargo/cfg-if@1.0.0"] },
        {
          ref: "pkg:cargo/other@2.0.0",
          dependsOn: ["pkg:cargo/cfg-if@0.1.10"],
        },
      ]);
      assert.deepStrictEqual(importPaths(evidence, "pkg:cargo/cfg-if@1.0.0"), [
        "cfg_if::item0",
      ]);
      assert.deepStrictEqual(
        Array.from(evidence.purlLocationMap["pkg:cargo/cfg-if@1.0.0"]),
        ["src/main.rs#1"],
      );
      assert.ok(
        evidence.componentPropertiesMap["pkg:cargo/cfg-if@1.0.0"].some(
          (p) => p.name === "cdx:rusi:importedBy" && p.value === owner,
        ),
      );
      assert.strictEqual(
        evidence.componentPropertiesMap["pkg:cargo/cfg-if@0.1.10"],
        undefined,
      );
      assert.strictEqual(
        evidence.purlLocationMap["pkg:cargo/cfg-if@0.1.10"],
        undefined,
      );
    });

    it("credits every version when the dependency graph names none", () => {
      const components = [
        crate("demo", "0.1.0"),
        crate("cfg-if", "0.1.10"),
        crate("cfg-if", "1.0.0"),
      ];
      for (const dependencies of [
        undefined,
        null,
        [{ ref: owner, dependsOn: [] }],
      ]) {
        const evidence = collectRusiEvidence(
          report(1),
          components,
          dependencies,
        );
        for (const purl of [
          "pkg:cargo/cfg-if@0.1.10",
          "pkg:cargo/cfg-if@1.0.0",
        ]) {
          assert.deepStrictEqual(importPaths(evidence, purl), [
            "cfg_if::item0",
          ]);
        }
      }
    });

    it("credits no version when more than the limit are left undecided", () => {
      const imports = 20;
      const credited = (versions, dependencies) => {
        const crates = Array.from({ length: versions }, (_unused, i) =>
          crate("cfg-if", `0.0.${i}`),
        );
        const evidence = collectRusiEvidence(
          report(imports),
          [crate("demo", "0.1.0"), ...crates],
          dependencies?.(crates),
        );
        // The importing package keeps its own record of every import.
        assert.strictEqual(importPaths(evidence, owner).length, imports);
        assert.strictEqual(evidence.purlLocationMap[owner].size, imports);
        return crates.reduce(
          (sum, c) => sum + importPaths(evidence, c.purl).length,
          0,
        );
      };
      assert.strictEqual(
        credited(MAX_UNDECIDED_CRATE_VERSIONS),
        MAX_UNDECIDED_CRATE_VERSIONS * imports,
      );
      assert.strictEqual(credited(MAX_UNDECIDED_CRATE_VERSIONS + 1), 0);
      assert.strictEqual(credited(3000), 0);
      // A dependency graph that names one of many versions still decides.
      assert.strictEqual(
        credited(3000, (crates) => [
          { ref: owner, dependsOn: [crates[7].purl] },
        ]),
        imports,
      );
      // One that names too many does not.
      assert.strictEqual(
        credited(3000, (crates) => [
          { ref: owner, dependsOn: crates.map((c) => c.purl) },
        ]),
        0,
      );
    });
  });

  // rusi names a call by its callee, and reports the source text of a callee
  // that is not a path. The frame keeps the place and leaves out the text.
  it("names a frame only after a path, never after the source of the callee", () => {
    const purl = "pkg:cargo/ledger@1.4.2";
    const usage = (name, line) => ({
      kind: "call",
      name,
      purl,
      package_path: "ledger",
      position: { filename: "src/main.rs", line, column: 5 },
    });
    const paths = [
      "connect",
      "std::env::var",
      "crate::inner::r#try",
      "Self::mk",
      "übung",
    ];
    const sourceTexts = [
      '(| | -> Result < Session , Error > { let session = connect ("postgres://ledger-bot:Xq2v9LmT4pRz@db.internal.example/ledger") ? ; Ok (session) })',
      'signed_with ("hmac-4be19d07a6c85521-signing-key")',
      "[connect , connect] [0]",
      "(self . f)",
      "{ helper }",
      'mymac ! ("Xq2v9LmT4pRz")',
      "123456",
    ];
    const evidence = collectRusiEvidence(
      {
        usages: [...paths, ...sourceTexts].map((name, index) =>
          usage(name, index + 1),
        ),
        call_graph: {
          nodes: [
            {
              id: "n1",
              name: "main",
              package_path: "ledger",
              kind: "function",
              position: { filename: "src/main.rs", line: 40, column: 1 },
            },
            {
              id: "n2",
              name: " bar (s) })",
              package_path: '(| | { let s = connect ("Xq2v9LmT4pRz") ? ; Foo ',
              kind: "external-function",
              position: { filename: "src/main.rs", line: 42, column: 5 },
            },
          ],
          edges: [
            {
              source_id: "n1",
              target_id: "n2",
              source_name: "main",
              target_name: 'signed_with ("hmac-4be19d07a6c85521-signing-key")',
              purls: [purl],
              call_type: "external",
              position: { filename: "src/main.rs", line: 41, column: 5 },
            },
          ],
        },
      },
      [{ purl }],
    );
    const stacks = evidence.dataFlowFrames[purl];
    assert.deepStrictEqual(
      stacks.slice(0, -1).map(([frame]) => frame.function),
      [...paths, ...sourceTexts.map(() => "")],
    );
    assert.deepStrictEqual(
      stacks.slice(0, -1).map(([frame]) => `${frame.package}#${frame.line}`),
      [...paths, ...sourceTexts].map((_name, index) => `ledger#${index + 1}`),
    );
    assert.deepStrictEqual(stacks[stacks.length - 1], [
      {
        package: "ledger",
        module: "external",
        function: "main",
        line: 41,
        column: 5,
        fullFilename: "src/main.rs",
      },
      {
        package: "",
        module: "external-function",
        function: "",
        line: 42,
        column: 5,
        fullFilename: "src/main.rs",
      },
    ]);
    assert.ok(!JSON.stringify(evidence).includes("Xq2v9LmT4pRz"));
    assert.ok(!JSON.stringify(evidence).includes("signing-key"));
  });

  it("spawns rusi with expected arguments and shell disabled", async () => {
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    const { runRusiAnalysis } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
      runRusiAnalysis("/tmp/project", "/tmp/out.json", {
        rusiBackend: "compiler",
        rusiToolchain: "nightly",
        rusiCallgraph: "static",
        rusiDataflow: "security",
      }),
      true,
    );

    const analyzeCall = safeSpawnSync
      .getCalls()
      .find((call) => !call.args[1].includes("--help"));
    const args = analyzeCall.args[1];
    assert.strictEqual(args[0], "analyze");
    assert.ok(args.includes("--backend"));
    assert.ok(args.includes("compiler"));
    assert.ok(args.includes("--toolchain"));
    assert.ok(args.includes("nightly"));
    assert.strictEqual(safeSpawnSync.firstCall.args[2].shell, false);
  });

  it("resolves a doubled directory against the working directory for rusi", async () => {
    // depscan launches cdxgen with cwd set to the project while forwarding a
    // repo-root-relative source path; a plain resolve joins the two into a
    // directory that does not exist. runRusiAnalysis must pass the working
    // directory (a cargo project) to the plugin instead.
    // The working directory is the project the repo-root-relative argument
    // names: its trailing segments are the argument itself.
    const fixtureRoot = realpathSync(
      mkdtempSync(join(tmpdir(), "cdxgen-rusi-cwd-")),
    );
    const projectDir = join(
      fixtureRoot,
      "test",
      "data",
      "rusi",
      "repos",
      "reachable-app",
    );
    mkdirSync(projectDir, { recursive: true });
    writeFileSync(join(projectDir, "Cargo.toml"), "[package]\n");
    const previousCwd = process.cwd();
    process.chdir(projectDir);
    const safeSpawnSync = sinon.stub().returns({ status: 0 });
    try {
      const { runRusiAnalysis } = await esmock("./rusi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("rusi"),
        },
        "../core/activity.js": {
          DEBUG_MODE: false,
          isSecureMode: false,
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
        runRusiAnalysis("test/data/rusi/repos/reachable-app", "/tmp/out.json", {
          rusiDataflow: "security",
        }),
        true,
      );
      const analyzeCall = safeSpawnSync
        .getCalls()
        .find((call) => !call.args[1].includes("--help"));
      const args = analyzeCall.args[1];
      assert.strictEqual(args[args.indexOf("--dir") + 1], projectDir);
      assert.strictEqual(analyzeCall.args[2].cwd, projectDir);
    } finally {
      process.chdir(previousCwd);
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  it("reports a failed analysis as an analysis failure, not an installation problem", async () => {
    const safeSpawnSync = sinon
      .stub()
      .returns({ status: 2, stderr: "nope", error: undefined });
    const { runRusiAnalysis } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
    const errorSpy = sinon.spy(console, "error");
    try {
      assert.strictEqual(
        runRusiAnalysis("/tmp/project", "/tmp/out.json", {}),
        false,
      );
    } finally {
      errorSpy.restore();
    }
    const messages = errorSpy.getCalls().map((c) => c.args.join(" "));
    assert.ok(
      messages.some((m) => m.includes("rusi analysis")),
      `expected an analysis failure message, got ${JSON.stringify(messages)}`,
    );
    // resolve() keeps the assertion path-separator agnostic (Windows renders
    // the drive-relative form with backslashes).
    const projectDir = resolve("/tmp/project");
    assert.ok(
      messages.some(
        (m) => m.includes(projectDir) && m.includes("exit status 2"),
      ),
      `expected the directory and exit status in the message, got ${JSON.stringify(messages)}`,
    );
    assert.ok(
      !messages.some((m) => m.includes("installed successfully")),
      "an analysis failure must not be reported as an installation problem",
    );
  });

  it("reports a spawn error as an installation problem and honors fail-on-error", async () => {
    const safeSpawnSync = sinon
      .stub()
      .returns({ status: null, error: new Error("spawn ENOENT") });
    const { runRusiAnalysis } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
    const errorSpy = sinon.spy(console, "error");
    try {
      assert.strictEqual(
        runRusiAnalysis("/tmp/project", "/tmp/out.json", {
          failOnError: true,
        }),
        false,
      );
    } finally {
      errorSpy.restore();
      exitStub.restore();
    }
    const messages = errorSpy.getCalls().map((c) => c.args.join(" "));
    assert.ok(
      messages.some((m) => m.includes("could not be executed")),
      `expected a spawn failure message, got ${JSON.stringify(messages)}`,
    );
    assert.ok(
      messages.some((m) => m.includes("installed successfully")),
      "a spawn error is the one failure class that IS an installation problem",
    );
    sinon.assert.calledOnceWithExactly(exitStub, 1);
  });

  it("runs optional rusi data-flow E2E smoke test when the binary is available", () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-e2e-"));
    const outputFile = join(projectDir, "rusi.json");
    try {
      writeFileSync(
        join(projectDir, "Cargo.toml"),
        `[package]
name = "rusi-test"
version = "0.1.0"
edition = "2021"

[dependencies]
`,
      );
      mkdirSync(join(projectDir, "src"));
      writeFileSync(
        join(projectDir, "src", "main.rs"),
        `fn main() {
    println!("Hello, world!");
}
`,
      );
      if (
        !runRusiAnalysis(projectDir, outputFile, {
          rusiDataflow: "security",
        }) ||
        !existsSync(outputFile)
      ) {
        return;
      }
      const report = readRusiJsonFile(outputFile);
      assert.ok(report?.stats);
      const evidence = collectRusiEvidence(report, [
        { purl: "pkg:cargo/rusi-test" },
      ]);
      assert.ok(
        evidence.metadataProperties.some(
          (property) => property.name === "cdx:rusi:dataFlowMode",
        ),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("persists the raw rusi report to semanticsSlicesFile when provided", async () => {
    // Under --profile research, evinse passes --semantics-slices-file to rusi;
    // analyzeRusiProject must persist the FULL raw report there (call graph +
    // data-flow slices) instead of writing it to a throwaway temp dir.
    const durableDir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-durable-"));
    const durablePath = join(durableDir, "rust-semantics.slices.json");
    const mkdtempSpy = sinon.spy((...args) => mkdtempSync(...args));
    const rmSpy = sinon.spy((...args) => rmSync(...args));
    const syntheticReport = {
      schema_version: `${RUSI_SCHEMA_PREFIX}0.1`,
      tool: { name: "rusi", version: "2.5.2" },
      call_graph: {
        mode: "static",
        nodes: [{ id: "n1", name: "main" }],
        edges: [],
      },
      data_flow: { mode: "security", nodes: [], edges: [], slices: [] },
      stats: { file_count: 1 },
    };
    // Stub the rusi spawn to write the synthetic report to --out and succeed.
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      // The capability probe asks for help and writes no report.
      if (args.includes("--help")) {
        return { status: 0, stdout: "" };
      }
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeRusiProject: mockedAnalyze } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
    assert.strictEqual(report?.schema_version, syntheticReport.schema_version);
    assert.ok(report?.call_graph, "returned report must carry call_graph");
    assert.ok(report?.data_flow, "returned report must carry data_flow");
    // the durable file persists on disk with the full report
    assert.ok(existsSync(durablePath), "durable report file must persist");
    const persisted = JSON.parse(readFileSync(durablePath, "utf-8"));
    assert.ok(persisted.call_graph, "persisted report must carry call_graph");
    assert.ok(persisted.data_flow, "persisted report must carry data_flow");
    assert.ok(
      persisted.schema_version.startsWith(RUSI_SCHEMA_PREFIX),
      "persisted report must declare a report-* schema_version",
    );
    // rusi writes into a temp dir of this run, never to the durable path,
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
    const rootDir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-link-"));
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
      schema_version: `${RUSI_SCHEMA_PREFIX}0.1`,
      tool: { name: "rusi", version: "2.5.2" },
      call_graph: { mode: "static", nodes: [], edges: [] },
    };
    // Like rusi, the stub opens --out as given and follows a link there.
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      // The capability probe asks for help and writes no report.
      if (args.includes("--help")) {
        return { status: 0, stdout: "" };
      }
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeRusiProject: mockedAnalyze } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
      assert.strictEqual(
        report?.schema_version,
        syntheticReport.schema_version,
      );
      assert.strictEqual(readFileSync(victim, "utf-8"), "SENTINEL\n");
      assert.strictEqual(lstatSync(durablePath).isSymbolicLink(), false);
      assert.ok(JSON.parse(readFileSync(durablePath, "utf-8")).call_graph);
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
      schema_version: `${RUSI_SCHEMA_PREFIX}0.1`,
      tool: { name: "rusi", version: "2.5.2" },
      call_graph: { mode: "static", nodes: [], edges: [] },
      data_flow: { mode: "security", nodes: [], edges: [], slices: [] },
    };
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      // The capability probe asks for help and writes no report.
      if (args.includes("--help")) {
        return { status: 0, stdout: "" };
      }
      writeFileSync(
        args[args.indexOf("--out") + 1],
        JSON.stringify(syntheticReport),
      );
      return { status: 0, stdout: "", stderr: "" };
    });
    const { analyzeRusiProject: mockedAnalyze } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: false,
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
    assert.strictEqual(report?.schema_version, syntheticReport.schema_version);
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

  it("persists a report-0.1 JSON with call_graph and data_flow end-to-end (requires rusi)", () => {
    // E2E persistence smoke test through the real rusi binary. Skips silently
    // when the binary is unavailable (CI without the plugin).
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-persist-e2e-"));
    const durablePath = join(projectDir, "rust-semantics.slices.json");
    try {
      writeFileSync(
        join(projectDir, "Cargo.toml"),
        `[package]
name = "rusi-persist-test"
version = "0.1.0"
edition = "2021"

[dependencies]
`,
      );
      mkdirSync(join(projectDir, "src"));
      writeFileSync(
        join(projectDir, "src", "main.rs"),
        `fn main() {
    println!("Hello, world!");
}
`,
      );
      const report = analyzeRusiProject(projectDir, {
        semanticsSlicesFile: durablePath,
        profile: "research",
      });
      if (!report) {
        // rusi binary unavailable -- skip (mirrors the existing E2E smoke test)
        return;
      }
      assert.ok(existsSync(durablePath), "durable report must persist");
      const persisted = JSON.parse(readFileSync(durablePath, "utf-8"));
      assert.ok(
        persisted.schema_version?.startsWith(RUSI_SCHEMA_PREFIX),
        "persisted report must declare a report-* schema_version",
      );
      assert.ok(persisted.call_graph, "persisted report must carry call_graph");
      assert.ok(persisted.data_flow, "persisted report must carry data_flow");
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("resolveCargoProjectDir()", () => {
  const withTree = (files, run) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-rusi-dir-"));
    try {
      for (const file of files) {
        const full = join(root, ...file.split("/"));
        mkdirSync(join(full, ".."), { recursive: true });
        writeFileSync(full, '[package]\nname = "demo"\n');
      }
      run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  it("keeps the scanned directory when it holds the Cargo.toml", () => {
    withTree(["Cargo.toml", "stubs/Cargo.toml"], (root) => {
      assert.strictEqual(resolveCargoProjectDir(root), root);
    });
  });

  it("points at the crate when the only Cargo.toml is nested", () => {
    withTree(["README.md", "stubs/Cargo.toml"], (root) => {
      assert.strictEqual(resolveCargoProjectDir(root), join(root, "stubs"));
    });
  });

  it("prefers the nearest crate and skips target and excluded trees", () => {
    withTree(
      [
        "target/debug/build/x/Cargo.toml",
        "examples/demo/Cargo.toml",
        "crates/core/Cargo.toml",
        "tools/Cargo.toml",
      ],
      (root) => {
        assert.strictEqual(
          resolveCargoProjectDir(root, { exclude: ["tools/**"] }),
          join(root, "crates", "core"),
        );
      },
    );
  });

  it("returns the scanned directory when there is no crate", () => {
    withTree(["README.md"], (root) => {
      assert.strictEqual(resolveCargoProjectDir(root), root);
    });
  });
});

describe("selectCargoProject()", () => {
  const withTree = (files, run) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-rusi-select-"));
    try {
      for (const [file, text] of Object.entries(files)) {
        const full = join(root, ...file.split("/"));
        mkdirSync(join(full, ".."), { recursive: true });
        writeFileSync(full, text);
      }
      run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const PACKAGE = '[package]\nname = "demo"\n';

  it("names the sibling crates a single rusi run leaves out", () => {
    withTree(
      {
        "thirdparty/a/Cargo.toml": PACKAGE,
        "thirdparty/b/Cargo.toml": PACKAGE,
        "thirdparty/b/target/x/Cargo.toml": PACKAGE,
      },
      (root) => {
        const selected = selectCargoProject(root);
        assert.strictEqual(selected.dir, join(root, "thirdparty", "a"));
        assert.deepStrictEqual(selected.skipped, [join("thirdparty", "b")]);
      },
    );
  });

  it("uses a nested workspace root and leaves out nothing it holds", () => {
    withTree(
      {
        "a/Cargo.toml": PACKAGE,
        "ws/Cargo.toml": '[workspace]\nmembers = ["m1", "m2"]\n',
        "ws/m1/Cargo.toml": PACKAGE,
        "ws/m2/Cargo.toml": PACKAGE,
      },
      (root) => {
        const selected = selectCargoProject(root);
        assert.strictEqual(selected.dir, join(root, "ws"));
        assert.deepStrictEqual(selected.skipped, ["a"]);
      },
    );
  });

  it("records the crates left out in the build ledger", () => {
    const previous = process.env.CDXGEN_INTROSPECT;
    process.env.CDXGEN_INTROSPECT = "true";
    resetLedgerEvents();
    const warn = console.warn;
    const warned = [];
    console.warn = (...args) => warned.push(args.join(" "));
    try {
      withTree(
        {
          "one/Cargo.toml": PACKAGE,
          "two/Cargo.toml": PACKAGE,
        },
        (root) => {
          runRusiAnalysis(root, join(root, "out.json"), {
            installDeps: true,
            rusiCommand: process.execPath,
          });
        },
      );
      const events = getLedgerEvents().filter(
        (event) => event.tool === "rusi" && event.kind === "evidence.degraded",
      );
      assert.strictEqual(events.length, 1);
      assert.strictEqual(events[0].ecosystem, "rust");
      assert.match(events[0].detail, /1 other crate\(s\).*two/);
      assert.ok(warned.some((line) => line.includes("get no rusi evidence")));
    } finally {
      console.warn = warn;
      resetLedgerEvents();
      if (previous === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previous;
      }
    }
  });

  const withTreeAsync = async (files, run) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-rusi-find-")));
    try {
      for (const [file, text] of Object.entries(files)) {
        const full = join(root, ...file.split("/"));
        mkdirSync(join(full, ".."), { recursive: true });
        writeFileSync(full, text);
      }
      writeFileSync(join(root, "out.json"), "{}");
      await run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  const mockedRusi = async (helpText) => {
    const safeSpawnSync = sinon.stub().callsFake((_exe, args) => ({
      status: 0,
      stdout: args.includes("--help") ? helpText : "",
    }));
    const { runRusiAnalysis: run, rusiSupportsMultiDir: supports } =
      await esmock("./rusi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("rusi"),
        },
        "../core/fs.js": { safeSpawnSync },
      });
    return { run, supports, safeSpawnSync };
  };

  it("hands the scan root to a rusi that analyzes every crate below it", async () => {
    resetLedgerEvents();
    const warn = console.warn;
    const warned = [];
    console.warn = (...args) => warned.push(args.join(" "));
    try {
      await withTreeAsync(
        { "one/Cargo.toml": PACKAGE, "two/Cargo.toml": PACKAGE },
        async (root) => {
          const { run, safeSpawnSync } = await mockedRusi(
            "Usage: rusi analyze [OPTIONS]\n      --discover  every crate below each --dir\n",
          );
          assert.strictEqual(
            run(root, join(root, "out.json"), {
              installDeps: true,
              exclude: ["test/**", "docs/**"],
            }),
            true,
          );
          const analyzeCall = safeSpawnSync
            .getCalls()
            .find((call) => !call.args[1].includes("--help"));
          const args = analyzeCall.args[1];
          assert.strictEqual(args[args.indexOf("--dir") + 1], root);
          assert.ok(args.includes("--discover"));
          assert.deepStrictEqual(
            args.filter((_arg, index) => args[index - 1] === "--exclude"),
            ["test/**", "docs/**"],
          );
          assert.strictEqual(analyzeCall.args[2].cwd, root);
        },
      );
      assert.strictEqual(warned.length, 0);
      assert.strictEqual(
        getLedgerEvents().filter((event) => event.tool === "rusi").length,
        0,
      );
    } finally {
      console.warn = warn;
      resetLedgerEvents();
    }
  });

  it("keeps one crate and the warning for a rusi without --discover", async () => {
    const warn = console.warn;
    const warned = [];
    console.warn = (...args) => warned.push(args.join(" "));
    try {
      await withTreeAsync(
        { "one/Cargo.toml": PACKAGE, "two/Cargo.toml": PACKAGE },
        async (root) => {
          const { run, safeSpawnSync } = await mockedRusi(
            "Usage: rusi analyze [OPTIONS]\n      --dir <DIR>\n",
          );
          run(root, join(root, "out.json"), { installDeps: true });
          const analyzeCall = safeSpawnSync
            .getCalls()
            .find((call) => !call.args[1].includes("--help"));
          const args = analyzeCall.args[1];
          assert.strictEqual(
            args[args.indexOf("--dir") + 1],
            join(root, "one"),
          );
          assert.ok(!args.includes("--discover"));
        },
      );
      assert.ok(warned.some((line) => line.includes("get no rusi evidence")));
    } finally {
      console.warn = warn;
    }
  });

  it("asks the help text once per executable and subcommand", async () => {
    const { supports, safeSpawnSync } = await mockedRusi("      --discover\n");
    assert.strictEqual(supports("rusi"), true);
    assert.strictEqual(supports("rusi"), true);
    assert.strictEqual(supports("rusi", "cryptos"), true);
    sinon.assert.calledTwice(safeSpawnSync);
  });

  // --deps and rusi's on-disk cache: one help probe reports both flags, the
  // cache directory lands in the child environment only, and the user's own
  // RUSI_CACHE_DIR wins over cdxgen's default.
  const mockedDepsRusi = async ({
    helpText,
    isSecure = false,
    env = {},
    cacheDir = null,
  } = {}) => {
    const calls = [];
    const safeSpawnSync = sinon.stub().callsFake((exe, args, options) => {
      calls.push({ exe, args, options });
      return {
        status: 0,
        stdout: args.includes("--help") ? (helpText ?? "") : "",
      };
    });
    const { runRusiAnalysis: run } = await esmock("./rusi.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: sinon.stub().returns("rusi"),
      },
      "../core/fs.js": {
        getTmpDir: sinon.stub().returns(tmpdir()),
        safeExistsSync: sinon.stub().returns(true),
        safeMkdtempSync: sinon.stub(),
        safeRmSync: sinon.stub(),
        safeSpawnSync,
      },
      "../core/activity.js": {
        DEBUG_MODE: false,
        isSecureMode: isSecure,
        readEnvironmentVariable: (name) => env[name],
      },
      "../inventory/cacheDir.js": {
        resolveCacheDir: () => cacheDir,
      },
    });
    const analyzeCall = () =>
      calls.find((call) => !call.args.includes("--help"));
    return {
      run,
      calls,
      analyzeArgs: () => analyzeCall()?.args ?? [],
      analyzeEnv: () => analyzeCall()?.options?.env,
    };
  };

  // Runs `fn` against a fresh one-package Cargo project that is removed
  // afterwards.
  const withCargoProject = (fn) => {
    const project = mkdtempSync(join(tmpdir(), "cdxgen-rusi-deps-"));
    try {
      writeFileSync(join(project, "Cargo.toml"), '[package]\nname = "p"\n');
      return fn(project);
    } finally {
      rmSync(project, { recursive: true, force: true });
    }
  };

  const DEPS_HELP =
    "      --deps  also analyze dependency crates\n      --no-cache  run without the cache\n";
  const CACHE_ROOT = resolve(tmpdir(), "cdxgen-cache-root");

  it("passes --deps and the cache directory to a rusi that supports both", async () => {
    const { run, analyzeArgs, analyzeEnv } = await mockedDepsRusi({
      helpText: DEPS_HELP,
      cacheDir: CACHE_ROOT,
    });
    withCargoProject((project) => {
      assert.strictEqual(
        run(project, join(project, "out.json"), { rusiDeps: true }),
        true,
      );
    });
    const args = analyzeArgs();
    assert.ok(args.includes("--deps"), `expected --deps in ${args.join(" ")}`);
    assert.ok(!args.includes("--no-cache"), "no --no-cache without a reason");
    const env = analyzeEnv();
    assert.strictEqual(env?.RUSI_CACHE_DIR, join(CACHE_ROOT, "rusi"));
    // The rest of the environment travels intact, so cargo and rustc keep
    // their PATH and toolchain variables.
    assert.ok(
      Object.keys(env ?? {}).length > 3,
      "the parent env passes through",
    );
  });

  it("points a rusi with a cache at cdxgen's cache directory without --deps", async () => {
    const { run, analyzeArgs, analyzeEnv } = await mockedDepsRusi({
      helpText: DEPS_HELP,
      cacheDir: CACHE_ROOT,
    });
    withCargoProject((project) => {
      assert.strictEqual(run(project, join(project, "out.json"), {}), true);
    });
    assert.ok(!analyzeArgs().includes("--deps"));
    // The compiler backend keeps crate outputs in the same cache, so the
    // directory follows the binary's cache support, not the --deps choice.
    assert.strictEqual(analyzeEnv()?.RUSI_CACHE_DIR, join(CACHE_ROOT, "rusi"));
  });

  it("keeps the user's own RUSI_CACHE_DIR instead of cdxgen's default", async () => {
    const own = resolve(tmpdir(), "own-rusi-cache");
    const { run, analyzeEnv } = await mockedDepsRusi({
      helpText: DEPS_HELP,
      env: { RUSI_CACHE_DIR: own },
      cacheDir: CACHE_ROOT,
    });
    withCargoProject((project) => {
      assert.strictEqual(
        run(project, join(project, "out.json"), { rusiDeps: true }),
        true,
      );
    });
    assert.strictEqual(analyzeEnv()?.RUSI_CACHE_DIR, own);
  });

  it("gives a rusi without --no-cache support --deps alone and no cache variables", async () => {
    const { run, analyzeArgs, analyzeEnv } = await mockedDepsRusi({
      helpText: "      --deps  also analyze dependency crates\n",
      isSecure: true,
      cacheDir: CACHE_ROOT,
    });
    withCargoProject((project) => {
      assert.strictEqual(
        run(project, join(project, "out.json"), { rusiDeps: true }),
        true,
      );
    });
    const args = analyzeArgs();
    assert.ok(args.includes("--deps"));
    assert.ok(!args.includes("--no-cache"), "the flag is not documented");
    assert.strictEqual(
      analyzeEnv(),
      undefined,
      "no env override without the cache",
    );
  });

  it("adds --no-cache in secure mode and when CDXGEN_NO_CACHE is true or 1", async () => {
    for (const setup of [
      { label: "secure mode", isSecure: true, expected: true },
      {
        label: "CDXGEN_NO_CACHE=true",
        env: { CDXGEN_NO_CACHE: "true" },
        expected: true,
      },
      {
        label: "CDXGEN_NO_CACHE=1",
        env: { CDXGEN_NO_CACHE: "1" },
        expected: true,
      },
      {
        label: "CDXGEN_NO_CACHE=false",
        env: { CDXGEN_NO_CACHE: "false" },
        expected: false,
      },
    ]) {
      const { run, analyzeArgs } = await mockedDepsRusi({
        helpText: DEPS_HELP,
        cacheDir: CACHE_ROOT,
        ...setup,
      });
      withCargoProject((project) => {
        assert.strictEqual(
          run(project, join(project, "out.json"), { rusiDeps: true }),
          true,
          setup.label,
        );
      });
      assert.strictEqual(
        analyzeArgs().includes("--no-cache"),
        setup.expected,
        `--no-cache with ${setup.label}`,
      );
    }
  });

  it("leaves --deps off by default and turns it on for the research profile", async () => {
    const off = await mockedDepsRusi({ helpText: DEPS_HELP });
    withCargoProject((project) => {
      assert.strictEqual(off.run(project, join(project, "out.json")), true);
    });
    assert.ok(!off.analyzeArgs().includes("--deps"), "off without the option");
    const research = await mockedDepsRusi({ helpText: DEPS_HELP });
    withCargoProject((project) => {
      assert.strictEqual(
        research.run(project, join(project, "out.json"), {
          profile: "research",
        }),
        true,
      );
    });
    assert.ok(
      research.analyzeArgs().includes("--deps"),
      "the research profile implies --deps",
    );
    assert.ok(!research.analyzeArgs().includes("--no-cache"));
  });

  it("probes the help text once for --discover, --deps and --no-cache", async () => {
    const safeSpawnSync = sinon.stub().returns({
      status: 0,
      stdout: `      --discover\n${DEPS_HELP}`,
    });
    const { rusiDepsSupport, rusiSupportsMultiDir } = await esmock(
      "./rusi.js",
      { "../core/fs.js": { safeSpawnSync } },
    );
    assert.strictEqual(rusiSupportsMultiDir("rusi"), true);
    assert.deepStrictEqual(rusiDepsSupport("rusi"), {
      deps: true,
      noCache: true,
    });
    sinon.assert.calledOnce(safeSpawnSync);
  });
});
