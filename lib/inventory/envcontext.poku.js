import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { initGitRepo } from "../../test/helpers/gitFixture.js";
import {
  getLedgerEvents,
  LEDGER_EVENT_IMPACTS,
  LEDGER_EVENT_KINDS,
} from "../core/buildLedger.js";
import { isWin } from "../managers/docker.js";
import {
  collectComposerInfo,
  collectDotnetInfo,
  collectGccInfo,
  collectGoInfo,
  collectJavaInfo,
  collectNodeInfo,
  collectPhpInfo,
  collectPythonInfo,
  collectRustInfo,
  collectSwiftInfo,
  getBranch,
  getOriginUrl,
  isSdkmanAvailable,
  isSdkmanToolAvailable,
  isValidRubyVersionName,
  listFiles,
  nodeComponentLinkage,
} from "./envcontext.js";

it("git tests", () => {
  const repo = mkdtempSync(join(tmpdir(), "cdxgen-envcontext-git-"));
  try {
    for (let i = 0; i < 12; i++) {
      writeFileSync(join(repo, `file-${i}.txt`), `${i}\n`);
    }
    initGitRepo(repo, { origin: "https://example.com/acme/app.git" });
    assert.strictEqual(getBranch(undefined, repo), "main");
    assert.strictEqual(getOriginUrl(repo), "https://example.com/acme/app.git");
    assert.strictEqual(listFiles(repo).length, 12);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

it("listFiles() lists only the scanned directory of a larger repository", () => {
  const repo = mkdtempSync(join(tmpdir(), "cdxgen-envcontext-subdir-"));
  try {
    const project = join(repo, "services", "api");
    mkdirSync(project, { recursive: true });
    writeFileSync(join(repo, "README.md"), "root\n");
    writeFileSync(join(repo, "services", "Makefile"), "all:\n");
    for (const name of ["go.mod", "go.sum", "main.go"]) {
      writeFileSync(join(project, name), `${name}\n`);
    }
    initGitRepo(repo);
    const names = listFiles(project)
      .map((file) => file.name)
      .sort();
    assert.deepStrictEqual(names, ["go.mod", "go.sum", "main.go"]);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

it("every toolchain collector answers with a platform component or nothing", () => {
  // Which toolchains a machine carries is not a property of cdxgen, so the
  // contract under test is the shape of the answer: a collector either
  // describes the tool it found or returns undefined, and never invents a
  // component for a tool that is absent.
  const collectors = [
    ["dotnet", collectDotnetInfo],
    ["python", collectPythonInfo],
    ["gcc", collectGccInfo],
    ["rustc", collectRustInfo],
    ["swift", collectSwiftInfo],
    ["java", collectJavaInfo],
    ["go", collectGoInfo],
    ["php", collectPhpInfo],
    ["composer", collectComposerInfo],
  ];
  for (const [name, collect] of collectors) {
    const info = collect();
    if (info === undefined) {
      continue;
    }
    assert.equal(info.type, "platform", `${name} must report a platform type`);
    assert.equal(info.name, name, `${name} must name itself`);
    assert.ok(
      typeof info.version === "string" && info.version.length > 0,
      `${name} must report a non-empty version`,
    );
  }
  // The runtime running this test is by definition present, so the node
  // collector is the one that must always answer.
  const nodeInfo = collectNodeInfo();
  assert.ok(nodeInfo, "the running runtime must be detected");
  assert.equal(nodeInfo.type, "platform");
  assert.ok(typeof nodeInfo.version === "string" && nodeInfo.version.length);
});

it("sdkman tests", () => {
  if (process.env?.SDKMAN_VERSION) {
    assert.deepStrictEqual(isSdkmanAvailable(), true);
    assert.deepStrictEqual(isSdkmanToolAvailable("java", "23.0.2-tem"), true);
    // Version identifiers are directory names; absent versions must report
    // unavailable without touching the network.
    assert.deepStrictEqual(
      isSdkmanToolAvailable("maven", "0.0.0-not-installed"),
      false,
    );
  }
});

it("installSdkmanTool rejects unsafe version tokens before spawning", async () => {
  const spawnCalls = [];
  const { installSdkmanTool: installWithMock } = await esmock(
    "./envcontext.js",
    {},
    {
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: (...args) => {
          spawnCalls.push(args);
          return { status: 0, stdout: "", stderr: "" };
        },
      },
    },
  );
  for (const unsafeVersion of [
    "3.9.9;rm -rf",
    "$(whoami)",
    "9.9\nrm",
    "3.9.9`id`",
    "",
  ]) {
    assert.deepStrictEqual(
      installWithMock("maven", unsafeVersion),
      false,
      `${unsafeVersion} must be rejected`,
    );
  }
  assert.ok(
    spawnCalls.length === 0,
    "no shell command may run for unsafe version tokens",
  );
});

it("installSdkmanTool passes validated versions to sdk install", async () => {
  const spawnCalls = [];
  const candidatesDir = mkdtempSync(join(tmpdir(), "cdxgen-sdkman-test-"));
  const previousCandidatesDir = process.env.SDKMAN_CANDIDATES_DIR;
  process.env.SDKMAN_CANDIDATES_DIR = candidatesDir;
  try {
    const { installSdkmanTool: installWithMock } = await esmock(
      "./envcontext.js",
      {},
      {
        "../core/fs.js": {
          MAX_BUFFER: 104857600,
          getTmpDir: () => tmpdir(),
          // The candidate directory exists once sdk install has run.
          safeExistsSync: () => spawnCalls.length > 0,
          safeSpawnSync: (...args) => {
            spawnCalls.push(args);
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      },
    );
    if (!isWin) {
      assert.deepStrictEqual(installWithMock("maven", "3.9.9"), true);
      const shellCommand = `${spawnCalls[0][1].join(" ")}`;
      assert.ok(
        shellCommand.includes("sdk install maven 3.9.9"),
        `expected sdk install invocation, got: ${shellCommand}`,
      );
    }
  } finally {
    if (previousCandidatesDir === undefined) {
      delete process.env.SDKMAN_CANDIDATES_DIR;
    } else {
      process.env.SDKMAN_CANDIDATES_DIR = previousCandidatesDir;
    }
  }
});

it("installSdkmanTool shows why an install failed and which java the scan keeps", async () => {
  // Root can write to a read-only directory.
  if (isWin || process.getuid?.() === 0) {
    return;
  }
  const ledgerEvents = [];
  const lines = [];
  const candidatesDir = mkdtempSync(join(tmpdir(), "cdxgen-sdkman-ro-"));
  const previousCandidatesDir = process.env.SDKMAN_CANDIDATES_DIR;
  const log = console.log;
  try {
    chmodSync(candidatesDir, 0o500);
    const { installSdkmanTool: install } = await esmock(
      "./envcontext.js",
      {},
      {
        "../core/buildLedger.js": {
          LEDGER_ENABLED: true,
          isLedgerEnabled: () => true,
          LEDGER_EVENT_KINDS,
          recordLedgerEvent: (kind, fields = {}) => {
            ledgerEvents.push({ kind, ...fields });
            return { kind, ...fields };
          },
        },
        "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
        "../core/fs.js": {
          MAX_BUFFER: 104857600,
          getTmpDir: () => tmpdir(),
          safeExistsSync: () => false,
          safeSpawnSync: (_cmd, args) =>
            args.includes("-version")
              ? {
                  status: 0,
                  stdout: "",
                  stderr:
                    'openjdk version "25.0.4" 2026-10-20 LTS\nOpenJDK Runtime Environment Temurin-25.0.4+8 (build 25.0.4+8-LTS)\n',
                }
              : {
                  status: 1,
                  stdout: "",
                  stderr:
                    "curl: Failed to open /opt/.sdkman/tmp/java-17.0.20-tem.bin\n######## 100.0%\n",
                },
        },
      },
    );
    // Synchronous from here to the restore, so no concurrent test sees the
    // environment variable or the captured console.
    process.env.SDKMAN_CANDIDATES_DIR = candidatesDir;
    process.env.SDKMAN_DIR = candidatesDir;
    console.log = (...args) => lines.push(args.join(" "));
    let installed;
    try {
      installed = install("java", "17.0.20-tem");
    } finally {
      console.log = log;
      delete process.env.SDKMAN_DIR;
      if (previousCandidatesDir === undefined) {
        delete process.env.SDKMAN_CANDIDATES_DIR;
      } else {
        process.env.SDKMAN_CANDIDATES_DIR = previousCandidatesDir;
      }
    }
    assert.strictEqual(installed, false);
    const output = lines.join("\n");
    assert.match(output, /No writable place for a per-user sdkman overlay/);
    assert.match(output, /not writable/);
    assert.match(
      output,
      /continues with the active Eclipse Temurin 25\.0\.4\+8/,
    );
    const mismatch = ledgerEvents.find(
      (event) => event.kind === LEDGER_EVENT_KINDS.TOOL_MISMATCH,
    );
    assert.strictEqual(mismatch.wanted, "17.0.20-tem");
    assert.strictEqual(mismatch.found, "25.0.4");
    assert.strictEqual(mismatch.source, "sdkman");
  } finally {
    chmodSync(candidatesDir, 0o700);
    rmSync(candidatesDir, { force: true, recursive: true });
  }
});

it("version probes record tool.resolved ledger events", async () => {
  const ledgerEvents = [];
  const { collectGoInfo, collectJavaInfo, collectNodeInfo } = await esmock(
    "./envcontext.js",
    {},
    {
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: (cmd, args) => {
          if (args?.includes("-version")) {
            return {
              status: 0,
              stdout: "",
              stderr:
                'openjdk version "21.0.7" 2025-04-15 LTS\nOpenJDK Runtime Environment Temurin-21.0.7+6 (build 21.0.7+6-LTS)\n',
            };
          }
          if (args?.includes("--version") || args?.includes("version")) {
            return {
              status: 0,
              stdout:
                cmd === "go"
                  ? "go version go1.27.4 darwin/arm64\n"
                  : "tool version 1.2.3\n",
              stderr: "",
            };
          }
          return { status: 1, error: "not found", stdout: "", stderr: "" };
        },
      },
    },
  );
  const javaInfo = collectJavaInfo(tmpdir());
  assert.ok(javaInfo, "expected a java info object");
  const goInfo = collectGoInfo(tmpdir());
  assert.ok(goInfo, "expected a go info object");
  collectNodeInfo(tmpdir());
  const resolved = ledgerEvents.filter(
    (event) => event.kind === LEDGER_EVENT_KINDS.TOOL_RESOLVED,
  );
  assert.deepStrictEqual(
    resolved.map((event) => [event.ecosystem, event.tool, event.source]),
    [
      ["java", "java", "PATH"],
      ["go", "go", "PATH"],
      ["generic", "node", "runtime"],
      ["npm", "npm", "PATH"],
    ],
  );
  assert.strictEqual(resolved[0].found, "21.0.7");
  // The go collector records the parsed version, not the banner
  assert.strictEqual(resolved[1].found, "1.27.4");
  assert.strictEqual(goInfo.name, "go");
  assert.strictEqual(goInfo.version, "1.27.4");
  assert.strictEqual(goInfo.purl, "pkg:generic/go@1.27.4");
});

it("a failed probe records tool.missing rather than degraded evidence", async () => {
  const ledgerEvents = [];
  const { collectJavaInfo } = await esmock(
    "./envcontext.js",
    {},
    {
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({
          status: 1,
          error: "not found",
          stdout: "",
          stderr: "",
        }),
      },
    },
  );
  assert.strictEqual(collectJavaInfo(tmpdir()), undefined);
  assert.deepStrictEqual(
    ledgerEvents.map((event) => event.kind),
    [LEDGER_EVENT_KINDS.TOOL_MISSING],
  );
  assert.strictEqual(ledgerEvents[0].ecosystem, "java");
  assert.strictEqual(ledgerEvents[0].tool, "java");
  assert.strictEqual(ledgerEvents[0].source, "PATH");
});

it("a probe that exits with an error gives no version", async () => {
  // dotnet under a global.json that pins an SDK the host lacks: the probe
  // exits with an error and lists every installed SDK.
  const sdkNotFound = `${Array.from(
    { length: 12 },
    (_, i) => `8.0.${i}00 [C:\\Program Files\\dotnet\\sdk]`,
  ).join("\r\n")}\r\n\r\nA compatible .NET SDK was not found.\r\n`;
  const loadWith = (status) => {
    const ledgerEvents = [];
    return esmock(
      "./envcontext.js",
      {},
      {
        "../core/buildLedger.js": {
          LEDGER_ENABLED: true,
          isLedgerEnabled: () => true,
          LEDGER_EVENT_KINDS,
          recordLedgerEvent: (kind, fields = {}) => {
            ledgerEvents.push({ kind, ...fields });
            return { kind, ...fields };
          },
        },
        "../core/fs.js": {
          MAX_BUFFER: 104857600,
          getTmpDir: () => tmpdir(),
          safeExistsSync: () => false,
          safeSpawnSync: (_cmd, args) =>
            args?.includes("--version")
              ? status === 0
                ? { status, stdout: "10.0.100\n", stderr: "" }
                : { status, stdout: sdkNotFound, stderr: "" }
              : { status: 0, stdout: "", stderr: "" },
        },
      },
    ).then((m) => ({ ...m, ledgerEvents }));
  };
  const failed = await loadWith(155);
  assert.strictEqual(failed.collectDotnetInfo(tmpdir()), undefined);
  assert.deepStrictEqual(
    failed.ledgerEvents.map((event) => [event.kind, event.tool]),
    [[LEDGER_EVENT_KINDS.TOOL_MISSING, "dotnet"]],
  );
  const working = await loadWith(0);
  assert.strictEqual(working.collectDotnetInfo(tmpdir())?.version, "10.0.100");
});

it("collectDotnetInfo nests the installed runtimes and strips the carriage returns", async () => {
  // The stubbed `--list-runtimes` points at a framework directory the
  // temporary tree holds, so the deps.json read behind it is real.
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-probe-"));
  try {
    const frameworkDir = join(dir, "dotnet", "shared", "Microsoft.NETCore.App");
    mkdirSync(join(frameworkDir, "8.0.32"), { recursive: true });
    writeFileSync(
      join(frameworkDir, "8.0.32", "Microsoft.NETCore.App.deps.json"),
      JSON.stringify({
        runtimeTarget: { name: ".NETCoreApp,Version=v8.0/osx-arm64" },
        targets: {
          ".NETCoreApp,Version=v8.0/osx-arm64": {
            "Microsoft.NETCore.App.Runtime.osx-arm64/8.0.32": {},
          },
        },
      }),
    );
    const listRuntimes = [
      `Microsoft.NETCore.App 8.0.32 [${frameworkDir}]`,
      `Microsoft.NETCore.App 8.0.32 [${frameworkDir}]`,
      "",
      "Warning: Found unexpected directory",
    ].join("\r\n");
    const { collectDotnetInfo: probe } = await loadProbes({
      spawn: (_cmd, args) =>
        args?.includes("--version")
          ? { status: 0, stdout: "11.0.100-rc.1.26415.13\n", stderr: "" }
          : args?.includes("--list-runtimes")
            ? { status: 0, stdout: listRuntimes, stderr: "" }
            : { status: 1, stdout: "", stderr: "" },
    });
    const info = probe(dir);
    assert.strictEqual(info.type, "platform");
    assert.strictEqual(info.name, "dotnet");
    assert.strictEqual(info.version, "11.0.100-rc.1.26415.13");
    assert.strictEqual(info.purl, undefined, "the SDK gets no purl");
    assert.strictEqual(info.cpe, undefined, "the SDK gets no CPE");
    assert.ok(info.description.includes("\\n"));
    assert.ok(
      !info.description.includes("\r"),
      "the \\r of a Windows line ending must not survive",
    );
    assert.deepStrictEqual(info.components, [
      {
        type: "platform",
        name: "Microsoft.NETCore.App.Runtime.osx-arm64",
        version: "8.0.32",
        purl: "pkg:nuget/Microsoft.NETCore.App.Runtime.osx-arm64@8.0.32",
        cpe: "cpe:2.3:a:microsoft:.net:8.0.32:*:*:*:*:*:*:*",
        properties: [
          {
            name: "cdx:dotnet:sharedFramework",
            value: "Microsoft.NETCore.App",
          },
          { name: "cdx:dotnet:runtimeIdentifier", value: "osx-arm64" },
        ],
      },
    ]);
    for (const component of info.components) {
      assert.strictEqual(
        component["bom-ref"],
        undefined,
        "formulation shares the document's refs with the inventory",
      );
      assert.strictEqual(
        component.evidence,
        undefined,
        "host paths can name the user's home directory",
      );
    }
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("a denied probe records evidence.degraded, never tool.missing", async () => {
  const ledgerEvents = [];
  const { collectJavaInfo } = await esmock(
    "./envcontext.js",
    {},
    {
      "./toolRequirements.js": {
        // Simulates what the real classifier reports under Deno with
        // restricted --allow-run, or under any other spawn restriction.
        describeSpawnRestriction: () =>
          "the Deno run permission is not granted for this command",
      },
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({ status: 1, stdout: "", stderr: "" }),
      },
    },
  );
  assert.strictEqual(collectJavaInfo(tmpdir()), undefined);
  assert.deepStrictEqual(
    ledgerEvents.map((event) => event.kind),
    [LEDGER_EVENT_KINDS.EVIDENCE_DEGRADED],
  );
  assert.strictEqual(ledgerEvents[0].tool, "java");
  assert.match(ledgerEvents[0].detail, /could not run/);
});

it("a dry-run-denied probe records policy.dry-run with no impact", async () => {
  const ledgerEvents = [];
  const { collectJavaInfo } = await esmock(
    "./envcontext.js",
    {},
    {
      "./toolRequirements.js": {
        describeSpawnRestriction: () => "dry-run mode blocks command execution",
        classifySpawnRestriction: () => "dry-run",
      },
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        LEDGER_EVENT_IMPACTS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({ status: 1, stdout: "", stderr: "" }),
      },
    },
  );
  assert.strictEqual(collectJavaInfo(tmpdir()), undefined);
  assert.strictEqual(ledgerEvents[0].remediationId, "policy.dry-run");
  assert.strictEqual(ledgerEvents[0].impact, LEDGER_EVENT_IMPACTS.NONE);
});

it("a secure-mode-denied probe records policy.secure-mode with versions impact", async () => {
  const ledgerEvents = [];
  const { collectJavaInfo } = await esmock(
    "./envcontext.js",
    {},
    {
      "./toolRequirements.js": {
        describeSpawnRestriction: () =>
          "secure mode denies child process execution",
        classifySpawnRestriction: () => "secure-mode",
      },
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        LEDGER_EVENT_IMPACTS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({ status: 1, stdout: "", stderr: "" }),
      },
    },
  );
  assert.strictEqual(collectJavaInfo(tmpdir()), undefined);
  assert.strictEqual(ledgerEvents[0].remediationId, "policy.secure-mode");
  assert.strictEqual(ledgerEvents[0].impact, LEDGER_EVENT_IMPACTS.VERSIONS);
});

it("ruby installs record command.attempted and command.failed", async () => {
  const ledgerEvents = [];
  const { installRubyVersion } = await esmock(
    "./envcontext.js",
    {},
    {
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({
          status: 1,
          error: "install failed",
          stdout: "",
          stderr: "",
        }),
      },
    },
  );
  const consoleStub = sinon.stub(console, "log");
  try {
    const result = installRubyVersion("3.3.6", tmpdir());
    assert.strictEqual(result.status, false);
  } finally {
    consoleStub.restore();
  }
  assert.deepStrictEqual(
    ledgerEvents.map((event) => [event.kind, event.tool]),
    [
      [LEDGER_EVENT_KINDS.TOOL_MISSING, "ruby"],
      [LEDGER_EVENT_KINDS.COMMAND_ATTEMPTED, "rbenv"],
      [LEDGER_EVENT_KINDS.COMMAND_FAILED, "rbenv"],
    ],
  );
});

it("isValidRubyVersionName accepts only a single version token", () => {
  for (const version of [
    "3.3.6",
    "3.4.0-preview1",
    "3.4.0preview2",
    "2.6.0-dev",
    "1.8.7-p374",
    "3.5.0+0",
  ]) {
    assert.ok(isValidRubyVersionName(version), `${version} must be accepted`);
  }
  for (const version of [
    "",
    undefined,
    "3/definition",
    "3.3.6/../../proc/self/cwd/.toolchain",
    "3.3.6 --verbose",
    "3.3.6\nrm",
    "-3.3.6",
    "3..6",
    "3.3.6.",
    "jruby-9.4.8.0",
    `3.${"3".repeat(70)}`,
  ]) {
    assert.ok(!isValidRubyVersionName(version), `${version} must be rejected`);
  }
});

it("ruby installs reject an unsafe version before spawning rbenv", async () => {
  const spawnCalls = [];
  const { installRubyVersion, installRubyBundler, bundleInstallWithDocker } =
    await esmock(
      "./envcontext.js",
      {},
      {
        "../core/fs.js": {
          MAX_BUFFER: 104857600,
          getTmpDir: () => tmpdir(),
          safeExistsSync: () => true,
          safeSpawnSync: (...args) => {
            spawnCalls.push(args);
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      },
    );
  const consoleStub = sinon.stub(console, "log");
  try {
    for (const unsafeVersion of [
      "3/definition",
      "3.3.6/../../proc/self/cwd/.toolchain",
      "3.3.6 --verbose",
      "",
    ]) {
      assert.deepStrictEqual(installRubyVersion(unsafeVersion, tmpdir()), {
        fullToolBinDir: undefined,
        status: false,
      });
      assert.strictEqual(installRubyBundler(unsafeVersion, undefined), false);
      assert.strictEqual(
        bundleInstallWithDocker(unsafeVersion, tmpdir(), tmpdir()),
        false,
      );
    }
  } finally {
    consoleStub.restore();
  }
  assert.ok(
    spawnCalls.length === 0,
    "no command may run for unsafe ruby version tokens",
  );
});

it("bundle installs record command.attempted and command.failed", async () => {
  const ledgerEvents = [];
  const { performBundleInstall } = await esmock(
    "./envcontext.js",
    {},
    {
      "../core/buildLedger.js": {
        LEDGER_ENABLED: true,
        isLedgerEnabled: () => true,
        LEDGER_EVENT_KINDS,
        recordLedgerEvent: (kind, fields = {}) => {
          ledgerEvents.push({ kind, ...fields });
          return { kind, ...fields };
        },
      },
      "../core/fs.js": {
        MAX_BUFFER: 104857600,
        getTmpDir: () => tmpdir(),
        safeExistsSync: () => false,
        safeSpawnSync: () => ({
          status: 1,
          error: "bundle failed",
          stdout: "",
          stderr: "",
        }),
      },
    },
  );
  const consoleStub = sinon.stub(console, "log");
  try {
    const result = performBundleInstall(tmpdir(), "3.3.6", "bundle", tmpdir());
    assert.strictEqual(result, false);
  } finally {
    consoleStub.restore();
  }
  assert.deepStrictEqual(
    ledgerEvents.map((event) => [event.kind, event.tool]),
    [
      [LEDGER_EVENT_KINDS.COMMAND_ATTEMPTED, "bundler"],
      [LEDGER_EVENT_KINDS.COMMAND_FAILED, "bundler"],
    ],
  );
});

it("envcontext ledger recording stays inert when introspection is disabled", async () => {
  const { collectGoInfo } = await import("./envcontext.js");
  collectGoInfo(tmpdir());
  collectRustInfo(tmpdir());
  assert.deepStrictEqual(getLedgerEvents(), []);
});

const PHP_BANNER = [
  "PHP 8.5.11 (cli) (built: Sep 22 2026 13:32:06) (NTS)",
  "Copyright (c) The PHP Group",
  "Zend Engine v4.5.11, Copyright (c) Zend Technologies",
].join("\n");
const COMPOSER_BANNER = [
  "Composer version 2.10.3 2026-08-27 13:34:23",
  "PHP version 8.5.11 (/opt/homebrew/Cellar/php/8.5.11_1/bin/php)",
  'Run the "diagnose" command to get more detailed diagnostics output.',
].join("\n");

// A command that answers only to the arguments the probe is meant to send, so
// a probe that sends others finds no version.
function writeFakeCommand(dir, name, expectedArgs, output) {
  const script = join(dir, name);
  writeFileSync(`${script}.out`, `${output}\n`);
  writeFileSync(
    script,
    [
      "#!/bin/sh",
      `if [ "$*" = "${expectedArgs.join(" ")}" ]; then`,
      '  cat "$0.out"',
      "else",
      '  echo "unexpected arguments: $*" >&2',
      "  exit 2",
      "fi",
      "",
    ].join("\n"),
  );
  chmodSync(script, 0o755);
  return script;
}

// The module under test with a recording ledger, the commands it runs named by
// `env`, and, when `spawn` is given, that function in place of a real process.
// A java command that does not exist keeps the probes off this machine's JDK.
const NO_JDK_COMMAND = "/nonexistent/jdk/bin/java";

async function loadProbes({ env = {}, spawn, tmp = tmpdir() } = {}) {
  const ledgerEvents = [];
  const mocks = {
    "../core/buildLedger.js": {
      LEDGER_ENABLED: true,
      isLedgerEnabled: () => true,
      LEDGER_EVENT_KINDS,
      recordLedgerEvent: (kind, fields = {}) => {
        ledgerEvents.push({ kind, ...fields });
        return { kind, ...fields };
      },
    },
    "../core/env.js": { getJavaCommand: () => NO_JDK_COMMAND, ...env },
  };
  if (spawn) {
    mocks["../core/fs.js"] = {
      MAX_BUFFER: 104857600,
      getTmpDir: () => tmp,
      safeExistsSync: () => false,
      safeSpawnSync: spawn,
    };
  }
  const mod = await esmock("./envcontext.js", {}, mocks);
  return { ...mod, ledgerEvents };
}

const answer = (stdout) => () => ({ status: 0, stdout, stderr: "" });

// What spawnSync returns when the output reached maxBuffer.
const overflow = (stdout) => () => ({
  status: null,
  signal: "SIGTERM",
  error: Object.assign(new Error("spawnSync git ENOBUFS"), {
    code: "ENOBUFS",
  }),
  stdout,
  stderr: "",
});

it("git readers bound their output and keep what fits", async () => {
  // The stubbed git below does not answer the question of which repository
  // the directory has, so the operator's own setting stands in for it.
  const allowed = process.env.CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR;
  process.env.CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR = "true";
  try {
    await checkBoundedGitReaders();
  } finally {
    if (allowed === undefined) {
      delete process.env.CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR;
    } else {
      process.env.CDXGEN_GIT_ALLOW_EXTERNAL_GITDIR = allowed;
    }
  }
});

async function checkBoundedGitReaders() {
  const calls = [];
  const { listFiles: list, gitTreeHashes: hashes } = await loadProbes({
    spawn: (_cmd, args, options) => {
      calls.push({ args, options });
      if (args.includes("ls-tree")) {
        return overflow(
          `100644 blob ${"a".repeat(40)}      10\tsrc/one.js\n100644 blob ${"b".repeat(40)}      20\tsrc/tw`,
        )();
      }
      return overflow(
        `tree ${"c".repeat(40)}\nparent ${"d".repeat(40)}\nauthor a <a@a> 1 +0000\n\ntree ${"e".repeat(40)}\n`,
      )();
    },
  });
  const files = list(tmpdir());
  assert.deepStrictEqual(
    files.map((file) => file.name),
    ["src/one.js"],
  );
  assert.deepStrictEqual(hashes(tmpdir()), {
    tree: "c".repeat(40),
    parent: "d".repeat(40),
  });
  for (const call of calls) {
    assert.ok(call.options.maxBuffer <= 32 * 1024 * 1024);
    assert.strictEqual(call.options.shell, false);
    assert.strictEqual(call.options.env.GIT_TERMINAL_PROMPT, "0");
  }
  const { gitLogAuthors: authors } = await loadProbes({
    spawn: (_cmd, _args, options) => {
      assert.strictEqual(options.maxBuffer, 16 * 1024 * 1024);
      return overflow("a|a@a\n")();
    },
  });
  assert.deepStrictEqual(authors(tmpdir()), []);
}

it("collectJavaInfo leaves out the JVM's echo of its option variables", async () => {
  const echoes = [
    "Picked up JAVA_TOOL_OPTIONS: -Djavax.net.ssl.trustStorePassword=s3cret",
    // A value with a line break continues on lines of its own.
    "-Dhttps.proxyPassword=s3cret",
    "Picked up _JAVA_OPTIONS: -Dhttps.proxyPassword=s3cret",
    "NOTE: Picked up JDK_JAVA_OPTIONS: -Djavax.net.ssl.keyStorePassword=s3cret",
  ].join("\n");
  const TEMURIN_21 =
    'openjdk version "21.0.4" 2024-07-16 LTS\nOpenJDK Runtime Environment Temurin-21.0.4+7 (build 21.0.4+7-LTS)\n';
  const { collectJavaInfo: probe } = await loadProbes({
    spawn: (_cmd, args) => ({
      status: 0,
      stdout: args.includes("--version")
        ? "openjdk 21.0.4 2024-07-16 LTS\nOpenJDK Runtime Environment\n"
        : args.includes("-version")
          ? ""
          : "java.base@21.0.4\njava.logging@21.0.4\n",
      stderr: `${echoes}\n${args.includes("-version") ? TEMURIN_21 : ""}`,
    }),
  });
  const info = probe(tmpdir());
  assert.ok(!JSON.stringify(info).includes("s3cret"));
  assert.strictEqual(info.version, "21.0.4");
  assert.strictEqual(info.purl, "pkg:generic/temurin-jdk@21.0.4%2B7");
  assert.strictEqual(
    info.description,
    "openjdk 21.0.4 2024-07-16 LTS\nOpenJDK Runtime Environment",
  );
  assert.strictEqual(
    info.properties.find((property) => property.name === "java:modules").value,
    "java.base@21.0.4, java.logging@21.0.4",
  );
  // A JVM that sends its messages to standard output.
  const { collectJavaInfo: stdoutProbe } = await loadProbes({
    spawn: (_cmd, args) => ({
      status: 0,
      stdout: `Picked up JAVA_TOOL_OPTIONS: -Dpassword=s3cret\n${
        args.includes("-version") ? TEMURIN_21 : "openjdk 21.0.4 2024-07-16\n"
      }`,
      stderr: "",
    }),
  });
  const stdoutInfo = stdoutProbe(tmpdir());
  assert.ok(!JSON.stringify(stdoutInfo).includes("s3cret"));
  assert.strictEqual(stdoutInfo.version, "21.0.4");
  // Java 8 rejects --version and prints `-version` on standard error.
  const { collectJavaInfo: legacyProbe } = await loadProbes({
    spawn: (_cmd, args) =>
      args.includes("-version")
        ? {
            status: 0,
            stdout: "",
            stderr: `${echoes}\nopenjdk version "1.8.0_504"\nOpenJDK Runtime Environment (Temurin)(build 1.8.0_504-b09)\n`,
          }
        : { status: 1, stdout: "", stderr: `${echoes}\n` },
  });
  const legacyInfo = legacyProbe(tmpdir());
  assert.ok(!JSON.stringify(legacyInfo).includes("s3cret"));
  assert.strictEqual(legacyInfo.version, "1.8.0_504");
  assert.strictEqual(
    legacyInfo.purl,
    "pkg:generic/temurin-jdk@1.8.0_504%2Bb09",
  );
  // Nothing but the echo, and no version anywhere: no component.
  const { collectJavaInfo: silentProbe } = await loadProbes({
    spawn: () => ({ status: 1, stdout: "", stderr: `${echoes}\n` }),
  });
  assert.strictEqual(silentProbe(tmpdir()), undefined);
});

it("collectPhpInfo records the version `php -n -v` prints, as a generic component", async () => {
  if (isWin) {
    console.log("skip: the fake command is a shell script");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-php-probe-"));
  try {
    const script = writeFakeCommand(dir, "fake-php", ["-n", "-v"], PHP_BANNER);
    const { collectPhpInfo: probe, ledgerEvents } = await loadProbes({
      env: { PHP_CMD: script },
    });
    // No bom-ref: formulation shares the document's refs with the inventory,
    // where an image scan can hold this same pkg:generic/php runtime.
    assert.deepStrictEqual(probe(dir), {
      type: "platform",
      name: "php",
      version: "8.5.11",
      purl: "pkg:generic/php@8.5.11",
      cpe: "cpe:2.3:a:php:php:8.5.11:*:*:*:*:*:*:*",
    });
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool, event.found]),
      [[LEDGER_EVENT_KINDS.TOOL_RESOLVED, "php", "8.5.11"]],
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("collectPhpInfo keeps the version clean and puts a pre-release in the CPE update field", async () => {
  const { collectPhpInfo: probe } = await loadProbes({
    spawn: answer("PHP 8.6.0RC3 (cli) (built: Oct 1 2026 10:00:00) (NTS)\n"),
  });
  const info = probe(tmpdir());
  assert.strictEqual(info.version, "8.6.0RC3");
  assert.strictEqual(info.purl, "pkg:generic/php@8.6.0RC3");
  assert.strictEqual(info.cpe, "cpe:2.3:a:php:php:8.6.0:rc3:*:*:*:*:*:*");
});

it("collectPhpInfo reads the Windows banner and its CRLF line ends", async () => {
  const { collectPhpInfo: probe } = await loadProbes({
    spawn: answer(
      "PHP 8.3.12 (cli) (built: Sep 24 2024 08:17:14) ( NTS Visual C++ 2019 x64 )\r\nCopyright (c) The PHP Group\r\n",
    ),
  });
  assert.strictEqual(probe(tmpdir()).version, "8.3.12");
});

it("collectPhpInfo carries no property the PHP-RCE audit rules would match", async () => {
  const { collectPhpInfo: probe } = await loadProbes({
    spawn: answer(`${PHP_BANNER}\n`),
  });
  // The PHP of the build host is not the runtime of what the BOM describes.
  const info = probe(tmpdir());
  assert.strictEqual(info.properties, undefined);
  assert.ok(!JSON.stringify(info).includes("cdx:php:"));
});

it("collectPhpInfo records a probe failure and no component for a garbled banner", async () => {
  for (const output of [
    "Segmentation fault",
    "PHP",
    "PHP 8.5 (cli)",
    "php 8.5.11 (cli)",
    "HipHop VM 4.1.0 (rel)",
    "PHP 8.5.11.1 (cli)",
    "PHP 8.4.27-",
    // Only the first line is read, so a banner after a foreign line is not
    // trusted either.
    'Warning: Module "gd" is already loaded\nPHP 8.5.11 (cli)',
  ]) {
    const { collectPhpInfo: probe, ledgerEvents } = await loadProbes({
      spawn: answer(output),
    });
    assert.strictEqual(probe(tmpdir()), undefined, output);
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool]),
      [[LEDGER_EVENT_KINDS.TOOL_MISSING, "php"]],
      output,
    );
    assert.match(ledgerEvents[0].detail, /did not print a PHP version banner/);
  }
});

it("collectPhpInfo keeps the version a distro build reports, without a CPE", async () => {
  for (const [banner, version, purl] of [
    [
      "PHP 8.1.2-1ubuntu2.14 (cli) (built: Jan 1 2025 00:00:00) ( NTS )",
      "8.1.2-1ubuntu2.14",
      "pkg:generic/php@8.1.2-1ubuntu2.14",
    ],
    [
      "PHP 8.3.12-1+ubuntu22.04.1+deb.sury.org+1 (cli) (built: Sep 27 2024)",
      "8.3.12-1+ubuntu22.04.1+deb.sury.org+1",
      "pkg:generic/php@8.3.12-1%2Bubuntu22.04.1%2Bdeb.sury.org%2B1",
    ],
  ]) {
    const { collectPhpInfo: probe, ledgerEvents } = await loadProbes({
      spawn: answer(`${banner}\n`),
    });
    // The distro backports fixes under the old upstream number, so an upstream
    // CPE would match advisories the build no longer has.
    assert.deepStrictEqual(
      probe(tmpdir()),
      { type: "platform", name: "php", version, purl },
      banner,
    );
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool, event.found]),
      [[LEDGER_EVENT_KINDS.TOOL_RESOLVED, "php", version]],
      banner,
    );
  }
});

it("collectPhpInfo records a missing command", async () => {
  const { collectPhpInfo: probe, ledgerEvents } = await loadProbes({
    spawn: () => ({ status: 1, error: "ENOENT", stdout: "", stderr: "" }),
  });
  assert.strictEqual(probe(tmpdir()), undefined);
  assert.deepStrictEqual(
    ledgerEvents.map((event) => [event.kind, event.ecosystem, event.tool]),
    [[LEDGER_EVENT_KINDS.TOOL_MISSING, "php", "php"]],
  );
});

it("collectComposerInfo records the version on the first line and never the PHP path", async () => {
  if (isWin) {
    console.log("skip: the fake command is a shell script");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-composer-probe-"));
  try {
    const script = writeFakeCommand(
      dir,
      "fake-composer",
      ["--version", "--no-plugins", "--no-scripts", "--no-interaction"],
      COMPOSER_BANNER,
    );
    const { collectComposerInfo: probe, ledgerEvents } = await loadProbes({
      env: { COMPOSER_CMD: script },
    });
    const info = probe(dir);
    assert.deepStrictEqual(info, {
      type: "platform",
      name: "composer",
      version: "2.10.3",
      purl: "pkg:generic/composer@2.10.3",
      cpe: "cpe:2.3:a:getcomposer:composer:2.10.3:*:*:*:*:*:*:*",
    });
    for (const recorded of [info, ledgerEvents]) {
      assert.ok(!JSON.stringify(recorded).includes("homebrew"));
      assert.ok(!JSON.stringify(recorded).includes("/bin/php"));
    }
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool, event.found]),
      [[LEDGER_EVENT_KINDS.TOOL_RESOLVED, "composer", "2.10.3"]],
    );
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
});

it("collectComposerInfo finds the banner below deprecation notices and still skips the PHP path", async () => {
  const { collectComposerInfo: probe } = await loadProbes({
    spawn: answer(
      [
        "Deprecation Notice: Composer\\Util\\Platform::getEnv(): Implicitly marking parameter $name as nullable is deprecated in phar:///usr/local/bin/composer/src/Composer/Util/Platform.php:63",
        "Composer version 2.2.25 2024-12-11 11:57:47",
        "PHP version 8.5.11 (/opt/php/bin/php)",
      ].join("\n"),
    ),
  });
  const info = probe(tmpdir());
  assert.strictEqual(info.version, "2.2.25");
  assert.strictEqual(info.purl, "pkg:generic/composer@2.2.25");
  assert.ok(!JSON.stringify(info).includes("/opt/php"));
});

it("collectComposerInfo records a probe failure for a banner it cannot read and for a missing command", async () => {
  for (const output of [
    "Segmentation fault",
    "Composer version",
    "Composer version @package_version@ @release_date@",
    // Pre-release and snapshot builds carry no stable version to match.
    "Composer version 2.9.0-RC1 2026-01-01 00:00:00",
    "Composer version 2.8.0-dev+abc123 2026-01-01 00:00:00",
    // An error block echoes composer.json indented; that is not the banner.
    'In JsonFile.php line 344:\n  Composer version 9.9.9 2026-01-01 00:00:00\n  "./composer.json" does not contain valid JSON',
  ]) {
    const { collectComposerInfo: probe, ledgerEvents } = await loadProbes({
      spawn: answer(output),
    });
    assert.strictEqual(probe(tmpdir()), undefined, output);
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool]),
      [[LEDGER_EVENT_KINDS.TOOL_MISSING, "composer"]],
      output,
    );
  }
  const { collectComposerInfo: probe, ledgerEvents } = await loadProbes({
    spawn: () => ({ status: 127, error: "ENOENT", stdout: "", stderr: "" }),
  });
  assert.strictEqual(probe(tmpdir()), undefined);
  assert.strictEqual(ledgerEvents[0].kind, LEDGER_EVENT_KINDS.TOOL_MISSING);
});

it("collectEnvInfo probes php and composer in a temporary directory unless project tooling is allowed", async () => {
  const project = mkdtempSync(join(tmpdir(), "cdxgen-php-project-"));
  const scratch = mkdtempSync(join(tmpdir(), "cdxgen-php-scratch-"));
  try {
    const calls = [];
    const { collectEnvInfo: collect } = await loadProbes({
      tmp: scratch,
      spawn: (cmd, args, options) => {
        calls.push({ cmd, args, cwd: options?.cwd });
        if (cmd === "php") {
          return { status: 0, stdout: `${PHP_BANNER}\n`, stderr: "" };
        }
        if (cmd === "composer") {
          return { status: 0, stdout: `${COMPOSER_BANNER}\n`, stderr: "" };
        }
        return { status: 1, error: "ENOENT", stdout: "", stderr: "" };
      },
    });
    const phpProbes = () =>
      calls.filter((call) => call.cmd === "php" || call.cmd === "composer");

    // The scanned project must not choose the php or composer that runs.
    const gated = collect(project, { installDeps: false });
    assert.deepStrictEqual(
      phpProbes().map((call) => [call.cmd, call.cwd]),
      [
        ["php", scratch],
        ["composer", scratch],
      ],
    );
    assert.deepStrictEqual(
      gated
        .filter((c) => ["php", "composer"].includes(c.name))
        .map((c) => c.version),
      ["8.5.11", "2.10.3"],
    );
    assert.deepStrictEqual(phpProbes()[0].args, ["-n", "-v"]);
    assert.deepStrictEqual(phpProbes()[1].args, [
      "--version",
      "--no-plugins",
      "--no-scripts",
      "--no-interaction",
    ]);

    calls.length = 0;
    collect(project, { installDeps: true });
    assert.deepStrictEqual(
      phpProbes().map((call) => [call.cmd, call.cwd]),
      [
        ["php", project],
        ["composer", project],
      ],
    );
  } finally {
    rmSync(project, { force: true, recursive: true });
    rmSync(scratch, { force: true, recursive: true });
  }
});

it("nodeComponentLinkage() reads the node_shared_* configure variables", () => {
  const variables = {
    node_shared_brotli: true,
    node_shared_libuv: "true",
    node_shared_http_parser: false,
    node_shared_cares: false,
  };
  assert.strictEqual(nodeComponentLinkage("brotli", variables), "shared");
  assert.strictEqual(nodeComponentLinkage("uv", variables), "shared");
  assert.strictEqual(nodeComponentLinkage("llhttp", variables), "bundled");
  assert.strictEqual(nodeComponentLinkage("ares", variables), "bundled");
  assert.strictEqual(nodeComponentLinkage("v8", variables), undefined);
  assert.strictEqual(nodeComponentLinkage("brotli", {}), undefined);
});

it("collectNodeInfo() gives the runtime a matchable identity and its brotli state", () => {
  const nodeInfo = collectNodeInfo(process.cwd());
  if (nodeInfo.name !== "Node.js") {
    return;
  }
  assert.strictEqual(
    nodeInfo.purl,
    `pkg:generic/node@${process.versions.node}`,
  );
  assert.strictEqual(
    nodeInfo.cpe,
    `cpe:2.3:a:nodejs:node.js:${process.versions.node}:*:*:*:*:*:*:*`,
  );
  assert.strictEqual(
    nodeInfo["bom-ref"],
    undefined,
    "a toolchain has no bom-ref",
  );
  const brotli = nodeInfo.components?.find((c) => c.name === "brotli");
  if (brotli) {
    const linkage = brotli.properties?.find(
      (p) => p.name === "cdx:node:linkage",
    )?.value;
    assert.ok(["shared", "bundled"].includes(linkage));
    assert.ok(
      brotli.description.startsWith(
        linkage === "shared" ? "Linked by Node.js" : "Bundled with Node.js",
      ),
    );
  }
});

it("a version probe reads the standard output only, never the tool's log", async () => {
  // npm under a project .npmrc with `heading=${NPM_TOKEN}` and
  // `loglevel=info` exits with 0 and writes these lines to standard error.
  const npmLog = "s3cr3t info using npm@11.20.0\ns3cr3t info ok\n";
  const { collectNodeInfo: nodeProbe, ledgerEvents } = await loadProbes({
    env: { NPM_CMD: "npm" },
    spawn: () => ({ status: 0, stdout: "11.20.0\n", stderr: npmLog }),
  });
  const nodeInfo = nodeProbe(tmpdir());
  assert.strictEqual(nodeInfo.description, "npm: 11.20.0");
  assert.ok(!JSON.stringify([nodeInfo, ledgerEvents]).includes("s3cr3t"));
});

describe("Ruby toolchain probes", () => {
  // A command path that resolves nowhere, so the CPE decision does not depend
  // on which ruby the machine running the tests has on its PATH.
  const env = {
    RUBY_CMD: join(tmpdir(), "cdxgen-no-such-dir", "ruby"),
    GEM_CMD: "gem",
    BUNDLE_CMD: "bundle",
  };

  it("collectRubyInfo names the interpreter by version and keeps the banner", async () => {
    const banner = "ruby 3.3.6 (2024-11-05 revision 75015d4c1f) [x86_64-linux]";
    const { collectRubyInfo: probe, ledgerEvents } = await loadProbes({
      env,
      spawn: answer(`${banner}\n`),
    });
    assert.deepStrictEqual(probe(tmpdir()), {
      type: "platform",
      name: "ruby",
      version: "3.3.6",
      cpe: "cpe:2.3:a:ruby-lang:ruby:3.3.6:*:*:*:*:*:*:*",
      purl: "pkg:generic/ruby@3.3.6",
      description: banner,
      properties: [{ name: "cdx:ruby:platform", value: "x86_64-linux" }],
    });
    assert.deepStrictEqual(
      ledgerEvents.map((event) => [event.kind, event.tool]),
      [[LEDGER_EVENT_KINDS.TOOL_RESOLVED, "ruby"]],
    );
  });

  it("collectRubyInfo reads patchlevels, previews and other engines", async () => {
    for (const [banner, purl, cpe, properties] of [
      [
        "ruby 2.7.8p225 (2023-03-30 revision 1f4d455848) [x86_64-linux]",
        "pkg:generic/ruby@2.7.8",
        "cpe:2.3:a:ruby-lang:ruby:2.7.8:*:*:*:*:*:*:*",
        ["cdx:ruby:patchlevel=225", "cdx:ruby:platform=x86_64-linux"],
      ],
      [
        "ruby 3.4.0preview2 (2024-10-07 master 32c733f57b) +PRISM [arm64-darwin24]",
        "pkg:generic/ruby@3.4.0-preview2",
        "cpe:2.3:a:ruby-lang:ruby:3.4.0:preview2:*:*:*:*:*:*",
        ["cdx:ruby:platform=arm64-darwin24"],
      ],
      [
        "jruby 9.4.8.0 (3.1.4) 2024-07-02 4d41e55a67 OpenJDK 64-Bit Server VM 21.0.4+7-LTS on 21.0.4+7-LTS +jit [x86_64-linux]",
        "pkg:generic/jruby@9.4.8.0",
        "cpe:2.3:a:jruby:jruby:9.4.8.0:*:*:*:*:*:*:*",
        ["cdx:ruby:languageVersion=3.1.4"],
      ],
      [
        "truffleruby 24.1.0, like ruby 3.2.4, Oracle GraalVM Native [x86_64-linux]",
        "pkg:generic/truffleruby@24.1.0",
        undefined,
        ["cdx:ruby:languageVersion=3.2.4"],
      ],
    ]) {
      const { collectRubyInfo: probe } = await loadProbes({
        env,
        spawn: answer(banner),
      });
      const info = probe(tmpdir());
      assert.strictEqual(info.purl, purl, banner);
      assert.strictEqual(info.cpe, cpe, banner);
      assert.deepStrictEqual(
        info.properties.map((prop) => `${prop.name}=${prop.value}`),
        properties,
        banner,
      );
    }
  });

  it("collectRubyInfo records a failure for a garbled banner", async () => {
    for (const output of ["", "rbenv: ruby: command not found", "ruby 3.3"]) {
      const { collectRubyInfo: probe, ledgerEvents } = await loadProbes({
        env,
        spawn: answer(output),
      });
      assert.strictEqual(probe(tmpdir()), undefined, output);
      assert.deepStrictEqual(
        ledgerEvents.map((event) => [event.kind, event.tool]),
        [[LEDGER_EVENT_KINDS.TOOL_MISSING, "ruby"]],
        output,
      );
    }
  });

  it("isRubyVersionActive matches MRI by exact version", async () => {
    const { isRubyVersionActive } = await loadProbes({ env });
    assert.ok(isRubyVersionActive({ name: "ruby", version: "3.3.6" }, "3.3.6"));
    assert.ok(!isRubyVersionActive({ name: "ruby", version: "3.3.6" }, "3.3"));
    assert.ok(
      !isRubyVersionActive({ name: "jruby", version: "3.3.6" }, "3.3.6"),
    );
    assert.ok(!isRubyVersionActive(undefined, "3.3.6"));
  });

  it("isPackagedRubyPath leaves out the CPE of a packaged Ruby", async () => {
    const { isPackagedRubyPath } = await loadProbes({ env });
    for (const path of [
      "/usr/bin/ruby3.2",
      "/usr/lib/ruby/bin/ruby",
      "/nix/store/abc-ruby-3.3.6/bin/ruby",
    ]) {
      assert.ok(isWin || isPackagedRubyPath(path), path);
    }
    // Homebrew builds the upstream release and keeps the CPE, as in an OBOM
    for (const path of [
      "/opt/homebrew/Cellar/ruby/3.4.8/bin/ruby",
      "/usr/local/bin/ruby",
      "/home/dev/.rbenv/versions/3.3.6/bin/ruby",
      undefined,
    ]) {
      assert.ok(!isPackagedRubyPath(path), `${path}`);
    }
  });

  it("collects RubyGems and Bundler with their CPEs", async () => {
    const { collectRubyGemsInfo, collectBundlerInfo } = await loadProbes({
      env,
      spawn: (command) =>
        answer(
          command.includes("bundle") ? "Bundler version 2.5.22\n" : "3.5.22\n",
        )(),
    });
    assert.deepStrictEqual(collectRubyGemsInfo(tmpdir()), {
      type: "platform",
      name: "rubygems",
      version: "3.5.22",
      cpe: "cpe:2.3:a:rubygems:rubygems:3.5.22:*:*:*:*:*:*:*",
      purl: "pkg:generic/rubygems@3.5.22",
    });
    assert.deepStrictEqual(collectBundlerInfo(tmpdir()), {
      type: "platform",
      name: "bundler",
      version: "2.5.22",
      cpe: "cpe:2.3:a:bundler:bundler:2.5.22:*:*:*:*:*:*:*",
      purl: "pkg:gem/bundler@2.5.22",
    });
    // Bundler 2.6 prints the bare version
    const { collectBundlerInfo: bare } = await loadProbes({
      env,
      spawn: answer("2.6.9\n"),
    });
    assert.strictEqual(bare(tmpdir()).version, "2.6.9");
  });
});

describe("collectRubyInfo() through a version manager shim (#4645)", () => {
  const banner = "ruby 3.2.3 (2024-01-18 revision 52bb2ac0a6) [x86_64-linux]";
  const withShim = async (target) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-ruby-shim-"));
    const shim = join(dir, ".rbenv", "shims", "ruby");
    mkdirSync(dirname(shim), { recursive: true });
    writeFileSync(shim, "#!/bin/sh\n");
    try {
      const calls = [];
      const { collectRubyInfo: probe } = await loadProbes({
        env: { RUBY_CMD: shim },
        spawn: (_command, args) => {
          calls.push(args);
          return {
            status: 0,
            stdout: args.includes("-e") ? target : `${banner}\n`,
            stderr: "",
          };
        },
      });
      return { info: probe(tmpdir()), calls };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  it("keeps the CPE of the interpreter a shim runs", async () => {
    if (isWin) {
      return;
    }
    const { info, calls } = await withShim(
      "/home/dev/.rbenv/versions/3.2.3/bin/ruby",
    );
    assert.ok(calls.some((args) => args.includes("print RbConfig.ruby")));
    assert.strictEqual(
      info.cpe,
      "cpe:2.3:a:ruby-lang:ruby:3.2.3:*:*:*:*:*:*:*",
    );
  });
  it("drops it when the shim runs the distro's Ruby, or cannot say", async () => {
    if (isWin) {
      return;
    }
    assert.strictEqual(
      (await withShim("/usr/bin/ruby3.2")).info.cpe,
      undefined,
    );
    assert.strictEqual((await withShim("")).info.cpe, undefined);
  });
});

it("collectJavaInfo gives a shim no home and no occurrence", async () => {
  if (isWin) {
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-shim-"));
  try {
    const shim = join(dir, "usr", "bin", "java");
    mkdirSync(dirname(shim), { recursive: true });
    writeFileSync(shim, "#!/bin/sh\n", { mode: 0o755 });
    const { collectJavaInfo: probe } = await loadProbes({
      env: { getJavaCommand: () => shim },
      spawn: (_cmd, args) =>
        args.includes("-version")
          ? {
              status: 0,
              stdout: "",
              stderr:
                'openjdk version "21.0.13" 2026-10-21\nOpenJDK Runtime Environment (build 21.0.13+1-Ubuntu-1ubuntu0.24.04)\n',
            }
          : { status: 1, stdout: "", stderr: "" },
    });
    const info = probe(tmpdir());
    assert.strictEqual(info.version, "21.0.13");
    assert.ok(!info.properties.some((p) => p.name === "cdx:java:home"));
    assert.strictEqual(info.evidence, undefined);
    assert.strictEqual(info.cpe, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("installSdkmanTool installs into a per-user overlay when the candidates directory is read-only", async () => {
  // Root can write to a read-only directory.
  if (isWin || process.getuid?.() === 0) {
    return;
  }
  const base = mkdtempSync(join(tmpdir(), "cdxgen-sdkman-base-"));
  const overlayParent = mkdtempSync(join(tmpdir(), "cdxgen-sdkman-ovl-"));
  const readOnly = join(base, "candidates");
  const calls = [];
  const saved = {};
  const names = [
    "SDKMAN_CANDIDATES_DIR",
    "SDKMAN_DIR",
    "CDXGEN_SDKMAN_OVERLAY_DIR",
    "JAVA_HOME",
    "PATH",
  ];
  try {
    mkdirSync(join(base, "bin"), { recursive: true });
    mkdirSync(join(base, "var"), { recursive: true });
    writeFileSync(join(base, "bin", "sdkman-init.sh"), "# init\n");
    writeFileSync(join(base, "var", "candidates"), "java\n");
    mkdirSync(readOnly, { recursive: true });
    chmodSync(readOnly, 0o500);
    const { installSdkmanTool: install } = await esmock(
      "./envcontext.js",
      {},
      {
        "../core/fs.js": {
          MAX_BUFFER: 104857600,
          getTmpDir: () => tmpdir(),
          safeSpawnSync: (cmd, args, options) => {
            calls.push({ cmd, args, options });
            // sdk install writes the candidate into the overlay
            mkdirSync(
              join(
                options.env.CDXGEN_SDKMAN_OVERLAY,
                "candidates",
                "java",
                "99.0.1-tem",
                "bin",
              ),
              { recursive: true },
            );
            return { status: 0, stdout: "", stderr: "" };
          },
        },
      },
    );
    for (const name of names) {
      saved[name] = process.env[name];
    }
    process.env.SDKMAN_CANDIDATES_DIR = readOnly;
    process.env.SDKMAN_DIR = base;
    process.env.CDXGEN_SDKMAN_OVERLAY_DIR = join(overlayParent, "sdkman");
    const log = console.log;
    console.log = () => undefined;
    let installed;
    let javaHome;
    let pathValue;
    try {
      installed = install("java", "99.0.1-tem");
      javaHome = process.env.JAVA_HOME;
      pathValue = process.env.PATH;
    } finally {
      console.log = log;
      for (const name of names) {
        if (saved[name] === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = saved[name];
        }
      }
    }
    const overlay = join(overlayParent, "sdkman");
    assert.strictEqual(installed, true);
    assert.strictEqual(
      javaHome,
      join(overlay, "candidates", "java", "99.0.1-tem"),
    );
    assert.ok(pathValue.startsWith(join(javaHome, "bin")));
    assert.strictEqual(calls.length, 1);
    // The overlay is the install target and the command holds no path
    assert.strictEqual(calls[0].options.env.CDXGEN_SDKMAN_OVERLAY, overlay);
    assert.ok(!calls[0].args.join(" ").includes(overlay));
    assert.ok(calls[0].args.join(" ").includes("sdk install java 99.0.1-tem"));
    // sdkman's own scripts are linked, and the read-only original is untouched
    assert.ok(existsSync(join(overlay, "bin", "sdkman-init.sh")));
    assert.ok(existsSync(join(overlay, "var", "candidates")));
    assert.strictEqual(existsSync(join(readOnly, "java")), false);
  } finally {
    chmodSync(readOnly, 0o700);
    rmSync(base, { recursive: true, force: true });
    rmSync(overlayParent, { recursive: true, force: true });
  }
});
