import { randomUUID } from "node:crypto";
import {
  cpSync,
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
import { homedir, tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { readJsonFile } from "../parsers/largeJson.js";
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

// Synthetic rusi fixtures declare this schema_version prefix. The rusi
// binary declares none: the report shape is not final, the consumers read
// the fields that are present, and tool.version names the build. A report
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
      (c) => c.name === "SHA-256",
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
    // The sighting as occurrence evidence, not only a location property (#4967).
    assert.deepStrictEqual(algoComp.evidence.occurrences, [
      {
        location: "src/crypto.rs",
        line: 5,
        offset: 1,
        symbol: "sha2::Sha256",
      },
    ]);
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
    assert.strictEqual(matComp.evidence.occurrences[0].symbol, "init_crypto");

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

  it("records a crypto sighting spelled with either separator once", () => {
    const algorithm = (filename) => ({
      algorithm: "SHA-256",
      kind: "hash",
      provider: "sha2",
      symbol: "sha2::Sha256",
      purl: "pkg:cargo/sha2@0.10.8",
      position: { filename, line: 5, column: 1 },
    });
    const evidence = collectRusiEvidence(
      {
        modules: [{ name: "mini-redis", version: "0.1.0" }],
        crypto: {
          components: [algorithm("src\\crypto.rs"), algorithm("src/crypto.rs")],
        },
      },
      [{ purl: "pkg:cargo/sha2@0.10.8" }],
    );
    const algoComp = evidence.cryptoComponents.find(
      (c) => c.name === "SHA-256",
    );
    assert.strictEqual(algoComp.evidence.occurrences.length, 1);
  });

  it("records OIDs, key sizes, TLS groups and versions", () => {
    const at = (line) => ({ filename: "src/main.rs", line, column: 1 });
    const tls = (operation, algorithm, line, properties) => ({
      algorithm,
      kind: operation === "config-builder" ? "protocol" : "unknown",
      provider: "rustls",
      operation,
      symbol: `rustls::${algorithm}`,
      file_path: "src/main.rs",
      position: at(line),
      properties,
    });
    const config = { tlsConfig: "3:5", tlsRole: "client" };
    const evidence = collectRusiEvidence({
      modules: [{ name: "app", version: "0.1.0" }],
      crypto: {
        components: [
          {
            algorithm: "RSA",
            kind: "unknown",
            provider: "rsa",
            operation: "keygen",
            position: at(1),
            properties: { keyBits: "1024" },
          },
          {
            algorithm: "AES-128-GCM",
            kind: "ae",
            provider: "aes_gcm",
            operation: "key-init",
            position: at(2),
            properties: { oid: "2.16.840.1.101.3.4.1.6" },
          },
          tls("config-builder", "TLS", 3, config),
          tls("tls-key-exchange-group", "X25519MLKEM768", 4, {
            ...config,
            group: "X25519MLKEM768",
          }),
          tls("tls-protocol-version", "TLS", 5, {
            ...config,
            tlsVersion: "1.2",
          }),
          tls("tls-protocol-version", "TLS", 6, {
            ...config,
            tlsVersion: "1.3",
          }),
          tls("tls-key-exchange-group", "MLKEM1024", 9, {
            group: "MLKEM1024",
          }),
        ],
      },
    });
    const names = evidence.cryptoComponents.map((c) => c.name).sort();
    assert.deepStrictEqual(names, [
      "AES-128-GCM",
      "ML-KEM-1024",
      "ML-KEM-768",
      "RSA-1024",
      "TLS",
      "X25519MLKEM768",
      "x25519",
    ]);
    const protocol = evidence.cryptoComponents.find((c) => c.name === "TLS");
    const { protocolProperties } = protocol.cryptoProperties;
    assert.strictEqual(protocolProperties.version, "1.2");
    const fact = (name) =>
      protocol.properties.find((p) => p.name === `cdx:crypto:tls:${name}`)
        ?.value;
    assert.strictEqual(fact("configuredHybridPq"), "true");
    assert.strictEqual(fact("maxVersion"), "1.3");
    // The group named outside the configuration is not linked to it.
    assert.deepStrictEqual(
      protocolProperties.relatedCryptographicAssets.map((a) => a.ref).sort(),
      [
        "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2",
        "crypto/algorithm/X25519MLKEM768@combiner",
        "crypto/algorithm/x25519@1.3.101.110",
      ],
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

  it("reads a report too large for one string in pieces and keeps it whole", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-large-"));
    const durablePath = join(dir, "semantics.slices.json");
    const text = JSON.stringify({
      tool: { name: "rusi" },
      call_graph: { nodes: [{ id: "n1", name: "näme" }], edges: [] },
    });
    const analyze = async (written, heapCanHold) => {
      const { analyzeRusiProject: mockedAnalyze } = await esmock("./rusi.js", {
        "../inventory/plugins.js": {
          resolvePluginBinary: sinon.stub().returns("rusi"),
        },
        "../core/fs.js": {
          safeSpawnSync: (_executable, args) => {
            if (!args.includes("--help")) {
              writeFileSync(args[args.indexOf("--out") + 1], written);
            }
            return { status: 0, stdout: "", stderr: "" };
          },
        },
        "../parsers/largeJson.js": {
          heapCanHold: () => heapCanHold,
          isLargeJsonFile: () => true,
          readJsonFile: (file) =>
            readJsonFile(file, undefined, { maxTextBytes: 0, batchBytes: 8 }),
        },
      });
      const report = mockedAnalyze(dir, { semanticsSlicesFile: durablePath });
      assert.strictEqual(readFileSync(durablePath, "utf-8"), written);
      return report;
    };
    try {
      assert.deepStrictEqual(await analyze(text, true), JSON.parse(text));
      assert.strictEqual(await analyze(text, false), undefined);
      assert.strictEqual(await analyze(text.slice(0, 40), true), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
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

  it("persists a report with call_graph and data_flow end-to-end (requires rusi)", () => {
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
      // The binary declares no schema version; the tool block names the
      // build that wrote the report.
      assert.strictEqual(
        persisted.schema_version,
        undefined,
        "the rusi binary declares no schema_version",
      );
      assert.strictEqual(persisted.tool?.name, "rusi");
      assert.ok(
        typeof persisted.tool?.version === "string",
        "persisted report must name the tool version",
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

// Findings the rusi memory-safety command wrote for the memsafe fixtures, in
// the shared rusi/golem/kosi contract. The fingerprints are the ones the tool
// computed, so the assertions exercise real identifiers rather than invented
// ones.
const MEMORY_SAFETY_FINDINGS = [
  {
    ruleId: "RUSI-MS-SEND-001",
    cwe: 362,
    kind: "unbounded-send-impl",
    severity: "high",
    confidence: "medium",
    message:
      "SharedUnbounded<T> implements Send or Sync for a type parameter with no Send or Sync bound",
    file: "src/lib.rs",
    line: 24,
    column: 1,
    function: "SharedUnbounded<T>",
    flow: [
      {
        file: "src/lib.rs",
        line: 24,
        column: 1,
        role: "unsafe-impl",
        note: "unsafe impl std::marker::Send for SharedUnbounded<T> (T unbounded)",
      },
    ],
    fingerprint: "3ac3669d02d45853",
  },
  {
    ruleId: "RUSI-MS-TRUST-001",
    cwe: 125,
    kind: "untrusted-trait-value-as-index",
    severity: "high",
    confidence: "low",
    message:
      "memsafe_trust::bad_index_from_call sizes or indexes memory with the result of the untrusted method std::ptr::const_ptr::<impl *const T>::add",
    file: "src/lib.rs",
    line: 49,
    column: 30,
    function: "memsafe_trust::bad_index_from_call",
    flow: [
      {
        file: "src/lib.rs",
        line: 47,
        column: 25,
        role: "untrusted-call",
        note: "memsafe_trust::AsStrLike::as_str",
      },
      {
        file: "src/lib.rs",
        line: 49,
        column: 30,
        role: "index",
        note: "std::ptr::const_ptr::<impl *const T>::add",
      },
    ],
    fingerprint: "05727b8200516f7a",
  },
];

describe("rusi memory-safety findings", () => {
  it("maps the findings of the project's own code onto the project component", () => {
    const evidence = collectRusiEvidence(
      { memory_safety_findings: MEMORY_SAFETY_FINDINGS },
      [{ purl: "pkg:cargo/memsafe-app@0.1.0", name: "memsafe-app" }],
      [],
      { projectPurl: "pkg:cargo/memsafe-app@0.1.0" },
    );
    const properties =
      evidence.componentPropertiesMap["pkg:cargo/memsafe-app@0.1.0"];
    const byName = Object.fromEntries(
      properties.map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      byName["cdx:rusi:memorySafety:ruleIds"],
      "RUSI-MS-SEND-001,RUSI-MS-TRUST-001",
    );
    assert.strictEqual(byName["cdx:rusi:memorySafety:cwes"], "125,362");
    assert.strictEqual(byName["cdx:rusi:memorySafety:findingCount"], "2");
    // The highest confidence the findings carry, not the count of them.
    assert.strictEqual(byName["cdx:rusi:memorySafety:maxConfidence"], "medium");
    // Every finding site and every site of their flows becomes occurrence
    // evidence; the BOM writer turns them into evidence.occurrences.
    const locations = [
      ...evidence.purlLocationMap["pkg:cargo/memsafe-app@0.1.0"],
    ];
    for (const expected of [
      "src/lib.rs#24",
      "src/lib.rs#47",
      "src/lib.rs#49",
    ]) {
      assert.ok(locations.includes(expected), `missing ${expected}`);
    }
    const metadataByName = Object.fromEntries(
      evidence.metadataProperties.map((property) => [
        property.name,
        property.value,
      ]),
    );
    assert.strictEqual(
      metadataByName["cdx:rusi:memorySafety:findingCount"],
      "2",
    );
    assert.strictEqual(
      metadataByName["cdx:rusi:memorySafety:findings:RUSI-MS-TRUST-001"],
      "1",
    );
    assert.strictEqual(
      metadataByName["cdx:rusi:memorySafety:findings:RUSI-MS-SEND-001"],
      "1",
    );
  });

  it("resolves a finding purl through the component alias map and drops an unknown one", () => {
    const withPurls = MEMORY_SAFETY_FINDINGS.map((finding, index) => ({
      ...finding,
      purl: index === 0 ? "pkg:cargo/some-lib" : "pkg:cargo/other@9.9.9",
    }));
    const evidence = collectRusiEvidence(
      { memory_safety_findings: withPurls },
      [
        // The versionless purl of the first finding resolves to this one.
        { purl: "pkg:cargo/some-lib@2.0.1", name: "some-lib" },
      ],
      [],
    );
    assert.ok(
      evidence.componentPropertiesMap["pkg:cargo/some-lib@2.0.1"]?.some(
        (property) =>
          property.name === "cdx:rusi:memorySafety:findingCount" &&
          property.value === "1",
      ),
      "the versionless finding purl joins the versioned component",
    );
    // A finding whose purl names no component is dropped rather than
    // invented into the BOM.
    assert.ok(
      !evidence.componentPropertiesMap["pkg:cargo/other@9.9.9"],
      "a finding of an unknown purl must not create properties",
    );
    assert.strictEqual(
      evidence.metadataProperties.filter(
        (property) => property.name === "cdx:rusi:memorySafety:findingCount",
      )[0].value,
      "2",
      "the run's total counts the findings before the join",
    );
  });

  it("keeps finding messages, flow notes, and fingerprints out of the BOM", () => {
    const evidence = collectRusiEvidence(
      { memory_safety_findings: MEMORY_SAFETY_FINDINGS },
      [{ purl: "pkg:cargo/memsafe-app@0.1.0", name: "memsafe-app" }],
      [],
      { projectPurl: "pkg:cargo/memsafe-app@0.1.0" },
    );
    const propertyValues = [
      ...evidence.metadataProperties.map((property) => `${property.value}`),
      ...Object.values(evidence.componentPropertiesMap)
        .flat()
        .map((property) => `${property.value}`),
      ...Object.values(evidence.purlLocationMap)
        .flat()
        .map((location) => `${location}`),
      ...Object.values(evidence.dataFlowFrames)
        .flat(3)
        .map((frame) => JSON.stringify(frame)),
    ];
    const forbidden = [
      ...MEMORY_SAFETY_FINDINGS.map((finding) => finding.message),
      ...MEMORY_SAFETY_FINDINGS.flatMap((finding) =>
        (finding.flow || []).map((step) => step.note),
      ),
      ...MEMORY_SAFETY_FINDINGS.map((finding) => finding.fingerprint),
      // Distinctive fragments, in case a message ever moves around.
      "implements Send or Sync",
      "unsafe impl std::marker::Send",
      "AsStrLike::as_str",
    ];
    for (const value of propertyValues) {
      for (const text of forbidden) {
        assert.ok(
          !value.includes(text),
          `BOM evidence must not carry finding text "${text}", found in "${value}"`,
        );
      }
    }
  });

  it("returns no findings for a report without the section", () => {
    const evidence = collectRusiEvidence(
      { imports: [] },
      [{ purl: "pkg:cargo/memsafe-app@0.1.0", name: "memsafe-app" }],
      [],
      { projectPurl: "pkg:cargo/memsafe-app@0.1.0" },
    );
    assert.deepStrictEqual(
      Object.keys(evidence.componentPropertiesMap).filter((purl) =>
        purl.includes("memsafe"),
      ),
      [],
    );
    assert.ok(
      !evidence.metadataProperties.some((property) =>
        property.name.startsWith("cdx:rusi:memorySafety"),
      ),
    );
  });

  it("runs the standalone memory-safety pass when requested and attaches its findings", async () => {
    const syntheticReport = {
      schema_version: `${RUSI_SCHEMA_PREFIX}0.1`,
      tool: { name: "rusi", version: "2.5.2" },
      stats: {},
    };
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      if (args.includes("--help")) {
        // The memory-safety subcommand documents itself with --dir.
        return args[0] === "memory-safety"
          ? { status: 0, stdout: "--dir <DIR> --format <FORMAT> --out <OUT>" }
          : { status: 0, stdout: "" };
      }
      if (args[0] === "memory-safety") {
        writeFileSync(
          args[args.indexOf("--out") + 1],
          JSON.stringify(MEMORY_SAFETY_FINDINGS),
        );
        return { status: 0, stdout: "", stderr: "" };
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
        safeSpawnSync,
      },
    });
    const projectDir = join(tmpdir(), "cdxgen-rusi-memsafe-pass");
    const durablePath = join(projectDir, "semantics.slices.json");
    try {
      mkdirSync(projectDir, { recursive: true });
      writeFileSync(
        join(projectDir, "Cargo.toml"),
        '[package]\nname = "memsafe-app"\nversion = "0.1.0"\n',
      );
      const report = mockedAnalyze(projectDir, {
        rusiMemorySafety: true,
        semanticsSlicesFile: durablePath,
      });
      assert.deepStrictEqual(
        report?.memory_safety_findings,
        MEMORY_SAFETY_FINDINGS,
        "the findings of the subcommand ride the report",
      );
      assert.strictEqual(report?.stats?.memory_safety_finding_count, 2);
      // The persisted report carries the findings of the extra pass, so a
      // downstream consumer of the raw report reads one shape.
      assert.deepStrictEqual(
        JSON.parse(readFileSync(durablePath, "utf-8")).memory_safety_findings,
        MEMORY_SAFETY_FINDINGS,
      );
      // One analyze run and one memory-safety run; the capability probes ask
      // for --help and are not runs. The pass never reruns the analysis.
      const isRun = (call, subcommand) =>
        call.args[1][0] === subcommand && !call.args[1].includes("--help");
      const analyzeRuns = safeSpawnSync
        .getCalls()
        .filter((call) => isRun(call, "analyze"));
      const memorySafetyRuns = safeSpawnSync
        .getCalls()
        .filter((call) => isRun(call, "memory-safety"));
      assert.strictEqual(analyzeRuns.length, 1);
      assert.strictEqual(memorySafetyRuns.length, 1);
      assert.ok(
        memorySafetyRuns[0].args[1].includes("--format"),
        "the subcommand is asked for the findings JSON array",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("skips the standalone memory-safety pass unless it was requested", async () => {
    const syntheticReport = {
      schema_version: `${RUSI_SCHEMA_PREFIX}0.1`,
      tool: { name: "rusi", version: "2.5.2" },
    };
    const safeSpawnSync = sinon.stub().callsFake((_executable, args) => {
      if (args.includes("--help")) {
        return { status: 0, stdout: "--dir <DIR> --format <FORMAT>" };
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
        safeSpawnSync,
      },
    });
    const report = mockedAnalyze("/tmp/project", {});
    assert.ok(report?.schema_version);
    assert.ok(
      !report?.memory_safety_findings,
      "no pass, no findings key on the report",
    );
    assert.ok(
      safeSpawnSync
        .getCalls()
        .every((call) => call.args[1][0] !== "memory-safety"),
      "the memory-safety subcommand must not run unrequested",
    );
  });
});

describe("evinse with memory safety on a public crate", () => {
  it("runs evinse with memory safety on a public crate (requires a rusi with the memory-safety command)", async () => {
    // The public crate comes from the local cargo registry cache, where a
    // cargo build has unpacked it; the machine decides which version. A
    // crate in the cache keeps this test offline: the crate's sources are
    // local, and the memory-safety pass runs cargo check over them.
    const { globSync } = await import("node:fs");
    const candidates = globSync(
      join(homedir(), ".cargo", "registry", "src", "*", "smallvec-1.*"),
    ).filter((candidate) => existsSync(join(candidate, "Cargo.toml")));
    if (!candidates.length) {
      console.log(
        "No public crate in the local cargo registry cache (looked for smallvec-1.*); copy one there with `cargo fetch` and re-run to exercise this test.",
      );
      return;
    }
    const cacheCrateDir = candidates.sort().at(-1);
    // The memory-safety pass runs cargo check, which writes a target
    // directory and a lock file beside the sources, so the crate is analyzed
    // from a copy in this run's directory and the registry cache stays as
    // cargo unpacked it.
    const runDir = mkdtempSync(join(tmpdir(), "cdxgen-rusi-evinse-ms-"));
    const crateDir = join(runDir, "crate");
    cpSync(cacheCrateDir, crateDir, { recursive: true });
    const crateVersion = basename(cacheCrateDir).split("-").slice(1).join("-");
    // A rusi that carries the memory-safety command: the bundled plugin
    // binary of a released plugins package predates it, so point RUSI_CMD at
    // a build of the feat/rusi-memsafe branch to exercise the full flow.
    const rusiCommand = process.env.RUSI_CMD;
    const inputBom = join(runDir, "bom.json");
    const evinseBom = join(runDir, "bom.evinse.json");
    const sarifFile = join(runDir, "memory-safety.sarif.json");
    const slicesFile = join(runDir, "semantics.slices.json");
    try {
      writeFileSync(
        inputBom,
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          serialNumber: `urn:uuid:${randomUUID()}`,
          version: 1,
          metadata: {
            component: {
              type: "library",
              name: "smallvec",
              purl: `pkg:cargo/smallvec@${crateVersion}`,
              "bom-ref": `pkg:cargo/smallvec@${crateVersion}`,
            },
          },
          components: [
            {
              type: "library",
              name: "smallvec",
              purl: `pkg:cargo/smallvec@${crateVersion}`,
              "bom-ref": `pkg:cargo/smallvec@${crateVersion}`,
            },
          ],
        }),
      );
      const { prepareDB, analyzeProject, createEvinseFile } = await import(
        "../evinser/evinser.js"
      );
      const args = {
        _: [crateDir],
        input: inputBom,
        output: evinseBom,
        language: "rust",
        projectType: "rust",
        specVersion: 1.6,
        semanticsSlicesFile: slicesFile,
        rusiMemorySafety: true,
        rusiCommand,
        memorySafetySarif: sarifFile,
        profile: "generic",
      };
      const dbObjMap = await prepareDB(args);
      const sliceArtefacts = await analyzeProject(dbObjMap, args);
      await createEvinseFile(sliceArtefacts, args);
      const bomJson = JSON.parse(readFileSync(evinseBom, "utf-8"));
      const sarifDocument = JSON.parse(readFileSync(sarifFile, "utf-8"));
      if (!sarifDocument.runs.length) {
        console.log(
          `The rusi this run used produced no memory-safety findings for smallvec (${rusiCommand ? rusiCommand : "the bundled plugin binary"}); a run with RUSI_CMD pointed at a rusi that carries the memory-safety command exercises the rest of this test.`,
        );
        return;
      }
      // The findings of the crate's own code anchor on the project component.
      const projectComponent = bomJson.components.find(
        (component) => component.purl === `pkg:cargo/smallvec@${crateVersion}`,
      );
      const propertyNames = (projectComponent?.properties || []).map(
        (property) => property.name,
      );
      for (const name of [
        "cdx:rusi:memorySafety:ruleIds",
        "cdx:rusi:memorySafety:cwes",
        "cdx:rusi:memorySafety:findingCount",
        "cdx:rusi:memorySafety:maxConfidence",
      ]) {
        assert.ok(
          propertyNames.includes(name),
          `the project component must carry ${name}`,
        );
      }
      assert.ok(
        projectComponent?.evidence?.occurrences?.length,
        "the finding sites become evidence.occurrences",
      );
      // The SARIF document carries the findings with their messages.
      assert.strictEqual(sarifDocument.version, "2.1.0");
      assert.strictEqual(sarifDocument.runs[0].tool.driver.name, "rusi");
      const sarifMessages = sarifDocument.runs[0].results.map(
        (result) => result.message.text,
      );
      assert.ok(sarifMessages.length > 0);
      // No finding message, flow note, or fingerprint may sit anywhere in
      // the BOM document; the SARIF file is where the text lives.
      const bomText = readFileSync(evinseBom, "utf-8");
      for (const text of [...sarifMessages.slice(0, 5)]) {
        assert.ok(
          !bomText.includes(text),
          "a finding message must not reach the BOM",
        );
      }
      for (const fingerprint of sarifDocument.runs[0].results.slice(0, 5)) {
        assert.ok(
          !bomText.includes(
            fingerprint.partialFingerprints["memorySafetyFinding/v1"],
          ),
          "a finding fingerprint must not reach the BOM",
        );
      }
    } finally {
      rmSync(runDir, { recursive: true, force: true });
    }
  });
});

describe("rusi algorithm argument kinds", () => {
  const use = (line, fields) => ({
    algorithm: "SHA-256",
    kind: "hash",
    position: { filename: "src/main.rs", line, column: 5 },
    ...fields,
  });
  const collect = (...components) =>
    collectRusiEvidence({ crypto: { components } }).cryptoComponents[0].evidence
      .occurrences;

  it("keeps each use's kind on its own occurrence", () => {
    assert.deepStrictEqual(
      collect(
        use(3, { algorithmArgumentKind: "literal" }),
        use(9, { algorithmArgumentKind: "constant" }),
        use(12, {}),
      ).map((occurrence) => occurrence.additionalContext),
      ["nameSource=literal", "nameSource=constant", undefined],
    );
  });

  it("adds nothing for a report without the fields", () => {
    assert.deepStrictEqual(collect(use(3, {})), [
      { location: "src/main.rs", line: 3, offset: 5 },
    ]);
  });
});

// Trimmed from a rusi 4.7.1 report of an actix-web program: main and the
// GET /token handler both reach Sha256::digest in `digest`, and a higher-order
// call leads into a closure that calls it too.
function rusiReachReport() {
  const node = (id, name, line, extra = {}) => ({
    id,
    name,
    canonical_name: `app::${name}`,
    kind: "function",
    package_path: "app",
    file_path: "src/main.rs",
    position: { filename: "src/main.rs", line, column: 4 },
    ...extra,
  });
  const edge = (source_id, target_id, line, column, call_type = "static") => ({
    source_id,
    target_id,
    line,
    column,
    call_type,
  });
  return {
    crypto: {
      components: [
        {
          kind: "hash",
          algorithm: "SHA-256",
          symbol: "sha2::Sha256::digest",
          position: { filename: "src/main.rs", line: 5, column: 5 },
        },
        {
          kind: "hash",
          algorithm: "SHA-1",
          symbol: "sha1::Sha1::digest",
          position: { filename: "src/main.rs", line: 30, column: 5 },
        },
      ],
    },
    call_graph: {
      mode: "static",
      nodes: [
        node("digest", "digest", 4),
        node("sign", "sign", 8),
        node("token", "token", 17),
        node("main", "main", 22),
        node("closure", "closure_29", 29, { kind: "closure" }),
        { id: "ext", external: true, canonical_name: "sha2::Sha256::digest" },
      ],
      edges: [
        edge("digest", "ext", 5, 5, "external"),
        edge("sign", "digest", 9, 5),
        edge("token", "sign", 18, 5),
        edge("main", "closure", 29, 5, "higher-order"),
        edge("closure", "ext", 30, 5, "external"),
      ],
    },
    api_endpoints: [
      { method: "GET", path: "/token?key=s3cret", handler: "app::token" },
    ],
  };
}

it("collectRusiEvidence() follows no call that only a name connects", () => {
  for (const matchedByName of [true, undefined]) {
    const report = rusiReachReport();
    report.call_graph.edges.push({
      source_id: "main",
      target_id: "closure",
      line: 28,
      column: 5,
      call_type: "static",
      matchedByName,
    });
    const { cryptoComponents } = collectRusiEvidence(report, []);
    const sha1 = cryptoComponents.find((c) => c.name === "SHA-1");
    assert.deepStrictEqual(
      sha1.evidence.callstack?.frames.map((f) => f.function),
      matchedByName ? undefined : ["app::main", "app::closure_29"],
    );
  }
});

it("collectRusiEvidence() states the call stack and route of a crypto use", () => {
  const { cryptoComponents } = collectRusiEvidence(rusiReachReport(), []);
  const properties = (component) =>
    Object.fromEntries(
      component.properties.map(({ name, value }) => [name, value]),
    );
  const sha256 = cryptoComponents.find((c) => c.name === "SHA-256");
  assert.deepStrictEqual(
    sha256.evidence.callstack.frames.map((f) => [f.function, f.line, f.module]),
    [
      ["app::token", 18, "app"],
      ["app::sign", 9, "app"],
      ["app::digest", 5, "app"],
    ],
  );
  assert.strictEqual(properties(sha256)["cdx:crypto:exposedBy"], "GET /token");
  assert.strictEqual(
    properties(sha256)["cdx:rusi:crypto:callstackEngine"],
    "rusi-callgraph-static",
  );
  // The closure is only reached by a higher-order call, which proves nothing.
  const sha1 = cryptoComponents.find((c) => c.name === "SHA-1");
  assert.strictEqual(sha1.evidence.callstack, undefined);
  assert.strictEqual(properties(sha1)["cdx:crypto:exposedBy"], undefined);
});

describe("rusi usages of macros and files outside every build", () => {
  const owner = "pkg:cargo/demo@0.1.0";
  const serde = "pkg:cargo/serde";
  const crate = (purl) => ({
    name: purl.split("/")[1].split("@")[0],
    purl,
    "bom-ref": purl,
  });
  const derive = (targetPurl, line = 4) => ({
    kind: "derive",
    name: "serde::Serialize",
    package_path: "demo",
    purl: owner,
    targetPurl,
    position: { filename: "src/lib.rs", line, column: 10 },
  });
  const places = (evidence) =>
    Object.fromEntries(
      Object.entries(evidence.purlLocationMap).map(([purl, locations]) => [
        purl,
        Array.from(locations).sort(),
      ]),
    );

  it("credits the crate a derive comes from", () => {
    const evidence = collectRusiEvidence(
      { usages: [derive(`${serde}@1.0.230`)] },
      [owner, `${serde}@1.0.230`].map(crate),
    );
    assert.deepStrictEqual(places(evidence), {
      [owner]: ["src/lib.rs#4"],
      [`${serde}@1.0.230`]: ["src/lib.rs#4"],
    });
    const [frame] = evidence.dataFlowFrames[`${serde}@1.0.230`][0];
    assert.strictEqual(frame.function, "serde::Serialize");
    assert.strictEqual(frame.package, "demo");
    assert.ok(
      evidence.componentPropertiesMap[`${serde}@1.0.230`].some(
        ({ name, value }) =>
          name === "cdx:rusi:usageKind" && value === "derive",
      ),
    );
  });

  it("keeps an exact version and credits all versions otherwise", () => {
    const versions = [`${serde}@1.0.1`, `${serde}@1.0.230`];
    for (const [targetPurl, expected] of [
      [`${serde}@1.0.230`, [`${serde}@1.0.230`]],
      [serde, versions],
      [`${serde}@3.0.0`, versions],
      [undefined, []],
    ]) {
      const evidence = collectRusiEvidence(
        { usages: [derive(targetPurl)] },
        [owner, ...versions].map(crate),
      );
      assert.deepStrictEqual(
        Object.keys(places(evidence)).filter((purl) => purl !== owner),
        expected,
      );
    }
  });

  it("does not credit more versions than say anything", () => {
    const versions = (count) =>
      Array.from({ length: count }, (_unused, i) => `${serde}@1.0.${i}`);
    const credited = (count) =>
      Object.keys(
        places(
          collectRusiEvidence(
            { usages: [derive(serde)] },
            versions(count).map(crate),
          ),
        ),
      ).length;
    assert.strictEqual(
      credited(MAX_UNDECIDED_CRATE_VERSIONS),
      MAX_UNDECIDED_CRATE_VERSIONS,
    );
    assert.strictEqual(credited(MAX_UNDECIDED_CRATE_VERSIONS + 1), 0);
  });

  it("uses nothing from a file that no build has", () => {
    const at = (filename, line) => ({ filename, line, column: 1 });
    const off = "src/tests.rs";
    const parts = {
      imports: [
        { path: "serde::Serialize", purl: owner, position: at(off, 1) },
        { path: "hex::encode", purl: owner, position: at("src/lib.rs", 1) },
      ],
      crypto: {
        components: [
          {
            algorithm: "SHA-256",
            operation: "digest",
            file_path: off,
            position: at(off, 9),
          },
        ],
        materials: [],
      },
    };
    const usage = {
      ...derive(`${serde}@1.0.230`),
      cfgDisabled: true,
      position: at(off, 4),
    };
    const nodes = [
      { id: "t", file_path: off, local: true },
      { id: "x", external: true, purl: `${serde}@1.0.230` },
    ];
    const edge = {
      source_id: "t",
      target_id: "x",
      call_type: "macro",
      targetPurl: `${serde}@1.0.230`,
      position: at(off, 5),
      cfgDisabled: true,
    };
    const slice = {
      cfgDisabled: true,
      purls: [`${serde}@1.0.230`],
      node_ids: ["d"],
      source_id: "d",
      sink_id: "d",
    };
    const components = [owner, `${serde}@1.0.230`, "pkg:cargo/hex@0.4.3"].map(
      crate,
    );
    // Each of the marks alone names the file.
    for (const marked of [
      { usages: [usage] },
      { call_graph: { nodes, edges: [edge] } },
      { files: [{ path: off, cfgDisabled: true }] },
    ]) {
      const evidence = collectRusiEvidence(
        {
          ...parts,
          ...marked,
          data_flow: {
            nodes: [{ id: "d", position: at(off, 6) }],
            slices: [slice],
          },
        },
        components,
      );
      assert.deepStrictEqual(places(evidence), {
        [owner]: ["src/lib.rs#1"],
        "pkg:cargo/hex@0.4.3": ["src/lib.rs#1"],
      });
      // An asset describes the code, so the BOM keeps it.
      assert.strictEqual(evidence.cryptoComponents.length, 1);
    }
    // Without a mark the same places are evidence.
    assert.strictEqual(
      places(collectRusiEvidence(parts, components))[`${serde}@1.0.230`].length,
      1,
    );
  });
});

describe("rusi calls into another crate", () => {
  const app = "pkg:cargo/cdxrs@4.8.0";
  const json = "pkg:cargo/serde_json";
  const crate = (purl) => ({
    name: purl.split("/")[1].split("@")[0],
    purl,
    "bom-ref": purl,
  });
  const member = (purl) => ({ purl, module: { workspace_member: true } });
  // The nodes and edges have the shape rusi 4.8.0 writes: an edge states its
  // line and column, and the file and the purls are on the nodes.
  const source = {
    id: "decl-12b2a4959f442de8",
    name: "run",
    qualified_name: "cdxrs::cmd::fetch::run",
    canonical_name: "cdxrs::cmd::fetch::run",
    kind: "function",
    package_path: "cdxrs",
    purl: app,
    file_path: "src/cmd/fetch.rs",
    local: true,
    external: false,
    receiver: null,
    position: { filename: "src/cmd/fetch.rs", line: 81, column: 14 },
  };
  const target = (purl, name = "serde_json::to_string") => ({
    id: "cg-node-5adcc23bb4427d7f",
    name: name.split("::").pop(),
    qualified_name: name,
    canonical_name: name,
    kind: "external-function",
    package_path: name.split("::")[0],
    purl,
    file_path: "",
    local: false,
    external: true,
    receiver: null,
    position: { filename: "src/other.rs", line: 1, column: 1 },
  });
  const edge = (fields) => ({
    id: "cg-edge-27e48704dc77432f",
    source_id: source.id,
    target_id: "cg-node-5adcc23bb4427d7f",
    call_type: "external",
    line: 164,
    column: 26,
    callee_text: "serde_json::to_string",
    ...fields,
  });
  const collect = (
    { called = target(`${json}@1.0.157`), caller = source, edges = [edge()] },
    purls = [app, `${json}@1.0.157`],
    dependencies = undefined,
    packages = [member(app)],
  ) =>
    collectRusiEvidence(
      { packages, call_graph: { nodes: [caller, called], edges } },
      purls.map(crate),
      dependencies,
    );
  const places = (evidence) =>
    Object.fromEntries(
      Object.entries(evidence.purlLocationMap).map(([purl, locations]) => [
        purl,
        Array.from(locations),
      ]),
    );

  it("reads the place and the crate from the nodes", () => {
    const evidence = collect({});
    assert.deepStrictEqual(places(evidence), {
      [`${json}@1.0.157`]: ["src/cmd/fetch.rs#164"],
    });
    assert.deepStrictEqual(evidence.dataFlowFrames[`${json}@1.0.157`], [
      [
        {
          package: "cdxrs",
          module: "function",
          function: "cdxrs::cmd::fetch::run",
          line: 81,
          column: 14,
          fullFilename: "src/cmd/fetch.rs",
        },
        {
          package: "serde_json",
          module: "external",
          function: "serde_json::to_string",
          line: 164,
          column: 26,
          fullFilename: "src/cmd/fetch.rs",
        },
      ],
    ]);
  });

  it("counts several calls on one line as one place", () => {
    const evidence = collect({
      edges: [edge(), edge({ column: 40 }), edge({ line: 165 })],
    });
    assert.deepStrictEqual(places(evidence), {
      [`${json}@1.0.157`]: ["src/cmd/fetch.rs#164", "src/cmd/fetch.rs#165"],
    });
    assert.strictEqual(evidence.dataFlowFrames[`${json}@1.0.157`].length, 2);
  });

  it("takes the versioned purl of a macro edge before that of the node", () => {
    const versions = [app, `${json}@1.0.1`, `${json}@1.0.157`];
    const credited = (targetPurl, nodePurl) =>
      Object.keys(
        places(
          collect(
            {
              called: target(nodePurl),
              edges: [edge({ call_type: "macro", targetPurl })],
            },
            versions,
          ),
        ),
      );
    assert.deepStrictEqual(credited(`${json}@1.0.1`, `${json}@1.0.157`), [
      `${json}@1.0.1`,
    ]);
    assert.deepStrictEqual(credited(json, `${json}@1.0.157`), [
      `${json}@1.0.157`,
    ]);
    assert.deepStrictEqual(credited(json, ""), versions.slice(1));
  });

  it("asks the dependency graph for the version of a call or a macro", () => {
    const versions = [app, `${json}@1.0.1`, `${json}@1.0.157`];
    const dependencies = [{ ref: app, dependsOn: [`${json}@1.0.1`] }];
    for (const [graph, expected] of [
      [dependencies, [`${json}@1.0.1`]],
      [undefined, versions.slice(1)],
    ]) {
      assert.deepStrictEqual(
        Object.keys(places(collect({ called: target(json) }, versions, graph))),
        expected,
      );
      const macro = collectRusiEvidence(
        {
          usages: [
            {
              kind: "macro-call",
              name: "serde_json::json!",
              purl: app,
              targetPurl: json,
              position: { filename: "src/lib.rs", line: 4, column: 1 },
            },
          ],
        },
        versions.map(crate),
        graph,
      );
      assert.deepStrictEqual(
        Object.keys(places(macro)).filter((purl) => purl !== app),
        expected,
      );
    }
    // A version that rusi states and the BOM holds is not replaced.
    assert.deepStrictEqual(
      Object.keys(places(collect({}, versions, dependencies))),
      [`${json}@1.0.157`],
    );
  });

  it("ignores calls that show no use of another crate", () => {
    const other = "pkg:cargo/other@1.0.0";
    const purls = [app, other, `${json}@1.0.157`, "pkg:cargo/core@0.0.0"];
    for (const report of [
      { called: target(app, "cdxrs::error::CdxrsError") },
      { called: target("", "std::fs::read") },
      { called: target("pkg:cargo/core@0.0.0", "core::mem::swap") },
      { caller: { ...source, purl: other } },
      { edges: [edge({ cfgDisabled: true })] },
      { edges: [edge({ call_type: "static-overapprox" })] },
      { edges: [edge({ call_type: "static", matchedByName: true })] },
      { edges: [edge({ line: 0 })] },
      { edges: [edge({ source_id: "missing" })] },
    ]) {
      assert.deepStrictEqual(places(collect(report, purls)), {});
    }
  });

  it("credits another crate of the same workspace", () => {
    const core = "pkg:cargo/romi-core@4.8.0";
    const evidence = collect(
      { called: target(core, "romi_core::decode") },
      [app, core],
      undefined,
      [member(app), member(core)],
    );
    assert.deepStrictEqual(places(evidence), {
      [core]: ["src/cmd/fetch.rs#164"],
    });
  });

  it("reads a report that does not list its packages", () => {
    const evidence = collect({}, undefined, undefined, []);
    assert.strictEqual(evidence.purlLocationMap[`${json}@1.0.157`].size, 1);
  });
});
