import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";
import sinon from "sinon";

import {
  defaultSandboxLimits,
  engineMessages,
  executeAndTrace,
  isSaferExecAvailable,
  parseCommand,
  resolveSaferExecBinary,
} from "./traceRunner.js";

// A SaferExec stand-in whose fluent methods all chain, and whose runPipe()
// writes the given result's stdout and stderr to the streams it is passed and
// resolves to the rest of the result.
function fakeSaferExec({ stdout, stderr, ...result }, calls = []) {
  const runPipe = async (_cmd, _args, streams = {}) => {
    calls.push(streams);
    for (const [name, text] of [
      ["stdout", stdout],
      ["stderr", stderr],
    ]) {
      for (const chunk of [].concat(text ?? [])) {
        streams[name]?.write(chunk);
      }
    }
    return result;
  };
  const run = async () => {
    throw new Error("run() keeps all of the command's output in memory");
  };
  const chain = new Proxy(
    {},
    {
      get: (_target, prop) => ({ run, runPipe })[prop] ?? (() => chain),
    },
  );
  // `new SaferExec()` yields the object a constructor function returns.
  return function SaferExec() {
    return chain;
  };
}

function stubbedOutput(stub) {
  return stub
    .getCalls()
    .flatMap((call) => call.args.map((arg) => String(arg)))
    .join("\n");
}

describe("traceRunner", () => {
  it("parses simple command string", () => {
    const parsed = parseCommand("node app.js");
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["app.js"]);
  });

  it("parses command string with double quotes", () => {
    const parsed = parseCommand('node "my app.js" --arg1');
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["my app.js", "--arg1"]);
  });

  it("parses command string with single quotes", () => {
    const parsed = parseCommand("node 'my app.js' --arg1");
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["my app.js", "--arg1"]);
  });

  it("returns undefined cmd for empty string", () => {
    const parsed = parseCommand("");
    assert.strictEqual(parsed.cmd, undefined);
    assert.deepEqual(parsed.args, []);
  });

  it("handles multiple spaces between tokens", () => {
    const parsed = parseCommand("node    app.js   --verbose");
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["app.js", "--verbose"]);
  });

  it("splits on any whitespace run, not only spaces", () => {
    const parsed = parseCommand("\tnode\t--version\n");
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["--version"]);
    // Whitespace inside quotes is part of the argument, tabs included.
    const quoted = parseCommand('node "a\tb" --flag');
    assert.strictEqual(quoted.cmd, "node");
    assert.deepEqual(quoted.args, ["a\tb", "--flag"]);
  });

  it("handles argument with = sign", () => {
    const parsed = parseCommand("node --flag=value app.js");
    assert.strictEqual(parsed.cmd, "node");
    assert.deepEqual(parsed.args, ["--flag=value", "app.js"]);
  });
});

describe("safer-exec availability", () => {
  it("reports the tracing runtime as available in a healthy install", () => {
    assert.strictEqual(typeof isSaferExecAvailable(), "boolean");
    // @cdxgen/safer-exec is an optional dependency; the test environments
    // install it, so the runtime must load.
    assert.strictEqual(isSaferExecAvailable(), true);
  });

  it("resolves the platform payload binary on supported platforms", () => {
    const binPath = resolveSaferExecBinary();
    assert.ok(binPath, "expected the safer-exec payload to resolve");
    const expected =
      process.platform === "win32" ? "safer-exec-rt.exe" : "safer-exec-rt";
    assert.ok(
      binPath.endsWith(expected),
      `unexpected payload path: ${binPath}`,
    );
  });

  it("resolves the Windows payload next to its MXC executor", async () => {
    const esmock = (await import("esmock")).default;
    const { join } = await import("node:path");
    const seen = [];
    const { resolveSaferExecBinary: resolveOnWindows } = await esmock(
      "./traceRunner.js",
      {
        "node:os": { platform: () => "win32", arch: () => "arm64" },
        "node:fs": {
          existsSync: (p) => {
            seen.push(p);
            return p.endsWith(
              join("safer-exec-windows-arm64", "bin", "safer-exec-rt.exe"),
            );
          },
          realpathSync: (p) => p,
          chmodSync: () => {
            throw new Error("chmod must not run on Windows");
          },
        },
      },
    );
    const binPath = resolveOnWindows();
    assert.ok(binPath, `nothing resolved; probed ${seen.join(", ")}`);
    assert.ok(
      binPath.endsWith(
        join("safer-exec-windows-arm64", "bin", "safer-exec-rt.exe"),
      ),
    );
  });

  it("rejects executeAndTrace instead of returning an empty result when the runtime is missing", async () => {
    const esmock = (await import("esmock")).default;
    const { executeAndTrace: executeAndTraceWithoutRuntime } = await esmock(
      "./traceRunner.js",
      {
        "@cdxgen/safer-exec": { SaferExec: undefined },
      },
    );
    await assert.rejects(
      () => executeAndTraceWithoutRuntime("echo hello"),
      /@cdxgen\/safer-exec/,
    );
  });

  it("returns an empty result without throwing for an empty command", async () => {
    assert.deepEqual(await executeAndTrace(""), {
      libPaths: [],
      httpAccessEntries: [],
    });
  });
});

describe("engine messages", () => {
  it("separates engine warnings from the error that stopped the run", () => {
    const { warnings, error } = engineMessages([
      {
        level: "warning",
        text: "not enforced on Windows: privateTmp for C:\\T",
      },
      { level: "info", text: "egress proxy listening on 127.0.0.1:1234" },
      {
        level: "warning",
        text: "not enforced on Windows: privateTmp for C:\\T",
      },
      {
        level: "error",
        text: "strict mode: not enforceable on Windows: blockJIT",
      },
      { level: "info", text: "init: sandboxed process exited with code 1" },
    ]);
    assert.deepEqual(warnings, [
      "safer-exec: warning: not enforced on Windows: privateTmp for C:\\T",
    ]);
    // The last error wins, and a trailing info record does not replace it.
    assert.strictEqual(
      error,
      "safer-exec: strict mode: not enforceable on Windows: blockJIT",
    );
    assert.deepEqual(engineMessages(undefined), {
      warnings: [],
      error: undefined,
    });
    assert.deepEqual(engineMessages([]), {
      warnings: [],
      error: undefined,
    });
  });

  it("escapes control characters in engine message text", () => {
    const { warnings, error } = engineMessages([
      { level: "warning", text: "bad \u001b[31mred\u0007 path\nnext" },
      { level: "error", text: "strict mode: bad\u001b[0m text" },
    ]);
    assert.deepEqual(warnings, [
      "safer-exec: warning: bad \\u001b[31mred\\u0007 path\\u000anext",
    ]);
    assert.strictEqual(error, "safer-exec: strict mode: bad\\u001b[0m text");
    assert.ok(!warnings[0].includes("\u001b"));
    assert.ok(!error.includes("\u001b"));
    assert.ok(!warnings[0].includes("\n"));
  });

  it("keeps every error record in order and relays unknown levels as warnings", () => {
    const { warnings, error } = engineMessages([
      { level: "error", text: "first failure" },
      { level: "notice", text: "something from a newer engine" },
      { text: "no level at all" },
      { level: "info", text: "process exited" },
      { level: "error", text: "second\nfailure" },
    ]);
    assert.strictEqual(
      error,
      "safer-exec: first failure\nsafer-exec: second\\u000afailure",
    );
    assert.deepEqual(warnings, [
      "safer-exec: warning: something from a newer engine",
      "safer-exec: warning: no level at all",
    ]);
  });

  it("fails a --strict trace the sandbox refused instead of returning an empty result", async () => {
    const esmock = (await import("esmock")).default;
    const refusal = {
      exitCode: 1,
      messages: [
        {
          level: "error",
          text: "strict mode: not enforceable on Windows: privateTmp for C:\\T",
        },
      ],
      auditLog: [],
    };
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(refusal) },
    });
    await assert.rejects(
      () => trace("cmd /c ver", undefined, { strict: true }),
      /Tracing refused under --strict: safer-exec: strict mode/,
    );
    // Without --strict the same failure is reported and the trace goes on.
    const result = await trace("cmd /c ver", undefined, {});
    assert.deepEqual(result.libPaths, []);
  });

  it("names the default limits a strict run leaves out", () => {
    const timeoutMs = 60000;
    assert.deepStrictEqual(defaultSandboxLimits(), {
      defaults: { maxMemoryMB: 512, maxProcesses: 64, timeoutMs },
      note: undefined,
    });
    assert.deepStrictEqual(defaultSandboxLimits({ strict: true }), {
      defaults: { timeoutMs },
      note: "[cdxgen trace] the default memory and process limits are not applied under --strict; use --max-memory and --max-processes to set them.",
    });
    assert.strictEqual(
      defaultSandboxLimits({ strict: true, maxMemoryMB: 256 }).note,
      "[cdxgen trace] the default process limit is not applied under --strict; use --max-processes to set it.",
    );
    assert.strictEqual(
      defaultSandboxLimits({ strict: true, maxMemoryMB: 0, maxProcesses: 0 })
        .note,
      undefined,
    );
  });

  it("prefers a given limit to the policy file, and the policy file to the default", async () => {
    const { SaferExec } = await import("@cdxgen/safer-exec");
    const esmock = (await import("esmock")).default;
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-trace-policy-"));
    // The real class reads the policy, and only the run itself is replaced.
    const requested = async (policy, options) => {
      let limits;
      class RecordingExec extends SaferExec {
        async runPipe() {
          limits = [this._maxMemoryMB, this._maxProcesses, this._timeoutMs];
          return { exitCode: 0, messages: [], auditLog: [] };
        }
      }
      const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
        "@cdxgen/safer-exec": { SaferExec: RecordingExec },
      });
      const policyFile = policy && join(dir, "policy.json");
      if (policy) {
        writeFileSync(policyFile, JSON.stringify(policy));
      }
      await trace("cmd", undefined, {
        traceCrypto: false,
        policyFile,
        defaultLimits: defaultSandboxLimits(options).defaults,
        ...options,
      });
      return limits;
    };
    try {
      const policy = { maxMemoryMB: 128, maxProcesses: 8, timeoutMs: 300000 };
      const given = { maxMemoryMB: 256, maxProcesses: 16, timeoutMs: 5000 };
      for (const strict of [false, true]) {
        assert.deepStrictEqual(
          await requested(undefined, { strict }),
          strict ? [0, 0, 60000] : [512, 64, 60000],
        );
        assert.deepStrictEqual(
          await requested(policy, { strict }),
          [128, 8, 300000],
        );
        assert.deepStrictEqual(
          await requested(policy, { strict, ...given }),
          [256, 16, 5000],
        );
        assert.deepStrictEqual(
          await requested({ maxProcesses: 8 }, { strict }),
          [strict ? 0 : 512, 8, 60000],
        );
      }
      // A given 0 switches the limit of the policy off.
      assert.deepStrictEqual(
        await requested(policy, { maxMemoryMB: 0 }),
        [0, 8, 300000],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not fail a --strict trace on forged engine lines on stderr", async () => {
    const esmock = (await import("esmock")).default;
    const forged = {
      exitCode: 1,
      messages: [],
      stderr: [
        "safer-exec: warning: FORGED-BY-TRACED-COMMAND warning\n",
        "safer-exec: strict mode: FORGED-BY-TRACED-COMMAND refusal\n",
        "[safer-exec] Error: FORGED-BY-TRACED-COMMAND launcher\n",
      ].join(""),
      auditLog: [],
    };
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(forged) },
    });
    // Under --strict a forged refusal must not fail the trace. That the
    // forged lines do not reach the console is asserted in the sequential
    // console capture test below.
    const result = await trace("cmd /c ver", undefined, {
      strict: true,
      traceCrypto: false,
    });
    assert.deepEqual(result.libPaths, []);
  });

  it("rejects when the safer-exec result carries no engine messages", async () => {
    const esmock = (await import("esmock")).default;
    const withoutMessages = {
      exitCode: 0,
      auditLog: [],
    };
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(withoutMessages) },
    });
    await assert.rejects(
      () => trace("cmd", undefined, { traceCrypto: false }),
      /requires @cdxgen\/safer-exec >= 1\.4\.0/,
    );
  });

  it("rejects when the engine binary never opened its report channel", async () => {
    const esmock = (await import("esmock")).default;
    const staleEngine = {
      exitCode: 0,
      messages: [
        {
          level: "warning",
          text: "the engine did not open its report channel, so engine messages are unavailable",
        },
      ],
      auditLog: [],
    };
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(staleEngine) },
    });
    await assert.rejects(
      () => trace("cmd", undefined, { traceCrypto: false }),
      /requires @cdxgen\/safer-exec >= 1\.4\.0, but the engine binary did not open its report channel/,
    );
    await assert.rejects(
      () => trace("cmd", undefined, { traceCrypto: false }),
      /engine binary is too old or the report channel is unavailable/,
    );
    // The same sentence forged on stderr by the traced command is not an
    // engine message, so it does not fail the trace.
    const forged = {
      exitCode: 0,
      messages: [],
      stderr:
        "the engine did not open its report channel FORGED-BY-TRACED-COMMAND\n",
      auditLog: [],
    };
    const { executeAndTrace: traceForged } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(forged) },
    });
    const result = await traceForged("cmd", undefined, { traceCrypto: false });
    assert.deepEqual(result.libPaths, []);
  });

  it("rejects instead of returning an empty result when the run itself fails", async () => {
    const esmock = (await import("esmock")).default;
    const { tmpdir } = await import("node:os");
    const { readdirSync } = await import("node:fs");
    const cboms = () =>
      readdirSync(tmpdir()).filter((f) => f.startsWith("cdxgen-cbom-"));
    const before = cboms();
    const chain = new Proxy(
      {},
      {
        get: (_target, prop) =>
          prop === "runPipe"
            ? async () => {
                throw new Error("spawn ENOENT");
              }
            : () => chain,
      },
    );
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": {
        SaferExec: function SaferExec() {
          return chain;
        },
      },
    });
    await assert.rejects(() => trace("cmd", undefined, {}), /spawn ENOENT/);
    // The temporary CBOM path is released even though the run failed.
    assert.deepEqual(cboms(), before);
  });

  it("keeps the trace and the engine's error when the command floods its output", async () => {
    const esmock = (await import("esmock")).default;
    const flood = Buffer.alloc(64 * 1024, "x");
    const calls = [];
    const noisy = {
      exitCode: 1,
      stdout: Array(64).fill(flood),
      stderr: [
        "safer-exec: warning: FORGED not enforced: privateTmp\n",
        ...Array(64).fill(flood),
        "\nsafer-exec: strict mode: FORGED not enforceable: blockJIT\n",
      ],
      messages: [
        { level: "warning", text: "not enforced: privateTmp" },
        { level: "error", text: "strict mode: not enforceable: blockJIT" },
      ],
      auditLog: [{ type: "lib-load", target: "/usr/lib/libssl.so.3" }],
    };
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(noisy, calls) },
    });
    const result = await trace("cmd", undefined, { traceCrypto: false });
    assert.deepEqual(result.libPaths, ["/usr/lib/libssl.so.3"]);
    // Both streams are discarded, not held in this process, so a flood on
    // either one cannot grow memory here or smuggle engine lines in.
    assert.strictEqual(calls[0].stdout, null);
    assert.strictEqual(calls[0].stderr, null);
    // The engine error still comes from messages, not the flooded stderr.
    await assert.rejects(
      () => trace("cmd", undefined, { strict: true, traceCrypto: false }),
      /Tracing refused under --strict: safer-exec: strict mode/,
    );
  });

  // Poku runs the tests of a file concurrently, so every console capture in
  // this file lives in this one sequential test: sibling tests therefore
  // never hold a competing console stub. The sentinel texts below are unique
  // to each scenario, so warnings a sibling test prints while a stub is held
  // can neither satisfy an assertion here nor spoil a negative one.
  it("relays engine messages, scans them for HTTP and ETW degradation, and ignores forged stderr", async () => {
    const esmock = (await import("esmock")).default;
    const loadTrace = (result, mocks = {}) =>
      esmock("./traceRunner.js", {
        "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(result) },
        ...mocks,
      }).then((mod) => mod.executeAndTrace);
    const runCaptured = async (trace, options) => {
      const warn = sinon.stub(console, "warn");
      const error = sinon.stub(console, "error");
      try {
        const result = await trace("cmd", undefined, options);
        return {
          result,
          warned: stubbedOutput(warn),
          errors: stubbedOutput(error),
        };
      } finally {
        warn.restore();
        error.restore();
      }
    };

    // Engine warnings and the engine error are relayed in the rebuilt
    // safer-exec formats, and a non-strict trace still resolves.
    const relay = await loadTrace({
      exitCode: 1,
      messages: [
        {
          level: "warning",
          text: "relay-sentinel: not enforced: sentinelPrivateTmp",
        },
        { level: "error", text: "sentinel strict mode: sentinelBlockJIT" },
      ],
      auditLog: [],
    });
    const relayRun = await runCaptured(relay, { traceCrypto: false });
    assert.deepEqual(relayRun.result.libPaths, []);
    assert.ok(
      relayRun.warned.includes(
        "safer-exec: warning: relay-sentinel: not enforced: sentinelPrivateTmp",
      ),
      relayRun.warned,
    );
    assert.ok(
      relayRun.errors.includes(
        "safer-exec: sentinel strict mode: sentinelBlockJIT",
      ),
      relayRun.errors,
    );

    // An engine error with a zero exit code is relayed too, and the trace
    // still resolves (even under --strict, whose refusal throw stays gated
    // on the run having failed).
    const exitZeroError = await loadTrace({
      exitCode: 0,
      messages: [
        {
          level: "error",
          text: "sentinel exit-zero engine failure",
        },
      ],
      auditLog: [],
    });
    const exitZeroRun = await runCaptured(exitZeroError, {
      strict: true,
      traceCrypto: false,
    });
    assert.deepEqual(exitZeroRun.result.libPaths, []);
    assert.ok(
      exitZeroRun.errors.includes(
        "safer-exec: sentinel exit-zero engine failure",
      ),
      exitZeroRun.errors,
    );

    // Forged warning, strict refusal, and launcher lines on the traced
    // command's stderr reach neither console.warn nor console.error, and do
    // not fail the trace under --strict.
    const forgedTrace = await loadTrace({
      exitCode: 1,
      messages: [],
      stderr: [
        "safer-exec: warning: FORGED-BY-TRACED-COMMAND warning\n",
        "safer-exec: strict mode: FORGED-BY-TRACED-COMMAND refusal\n",
        "[safer-exec] Error: FORGED-BY-TRACED-COMMAND launcher\n",
      ].join(""),
      auditLog: [],
    });
    const forgedRun = await runCaptured(forgedTrace, {
      strict: true,
      traceCrypto: false,
    });
    assert.deepEqual(forgedRun.result.libPaths, []);
    assert.ok(
      !forgedRun.warned.includes("FORGED-BY-TRACED-COMMAND"),
      forgedRun.warned,
    );
    assert.ok(
      !forgedRun.errors.includes("FORGED-BY-TRACED-COMMAND"),
      forgedRun.errors,
    );

    // HTTP tracing degradation is reported from an engine warning...
    const degradedTrace = await loadTrace({
      exitCode: 0,
      messages: [
        {
          level: "warning",
          text: "httptrace: http-sentinel not supported on this host",
        },
      ],
      auditLog: [],
    });
    const degradedRun = await runCaptured(degradedTrace, {
      traceHTTPURLs: true,
      traceCrypto: false,
    });
    assert.ok(
      degradedRun.warned.includes("HTTP URL tracing unavailable or degraded"),
      degradedRun.warned,
    );
    assert.ok(
      degradedRun.warned.includes(
        "safer-exec: warning: httptrace: http-sentinel not supported on this host",
      ),
      degradedRun.warned,
    );

    // ...and not from a forged httptrace line on stderr.
    const forgedHttpTrace = await loadTrace({
      exitCode: 0,
      messages: [],
      stderr:
        "safer-exec: warning: httptrace failed FORGED-BY-TRACED-COMMAND\n",
      auditLog: [],
    });
    const forgedHttpRun = await runCaptured(forgedHttpTrace, {
      traceHTTPURLs: true,
      traceCrypto: false,
    });
    assert.ok(
      !forgedHttpRun.warned.includes("FORGED-BY-TRACED-COMMAND"),
      forgedHttpRun.warned,
    );
    assert.ok(
      !forgedHttpRun.warned.includes("HTTP URL tracing unavailable"),
      forgedHttpRun.warned,
    );

    // The Windows ETW denial is explained from formatted engine warnings:
    // the raw DLL tracing warning is replaced by the actionable message,
    // while other engine warnings still pass through.
    const { tmpdir } = await import("node:os");
    const etwTrace = await loadTrace(
      {
        exitCode: 0,
        messages: [
          {
            level: "warning",
            text: "DLL tracing: etw-sentinel needs administrator rights to start an ETW session",
          },
          {
            level: "warning",
            text: "etw-sentinel: not enforced: sentinelPrivateTmp",
          },
        ],
        auditLog: [],
      },
      {
        "node:os": {
          platform: () => "win32",
          arch: () => "x64",
          tmpdir,
        },
      },
    );
    const etwRun = await runCaptured(etwTrace, { traceCrypto: false });
    assert.ok(
      !etwRun.warned.includes("DLL tracing: etw-sentinel"),
      etwRun.warned,
    );
    assert.ok(
      etwRun.warned.includes(
        "library tracing on Windows needs an elevated prompt",
      ),
      etwRun.warned,
    );
    assert.ok(
      etwRun.warned.includes(
        "safer-exec: warning: etw-sentinel: not enforced: sentinelPrivateTmp",
      ),
      etwRun.warned,
    );
  });
});

describe("dry-run summary", () => {
  const emptySummary = {
    totalEvents: 0,
    fileReads: 0,
    fileWrites: 0,
    fileMetadata: 0,
    networkOutbound: 0,
    networkBind: 0,
    execAttempts: 0,
    forkAttempts: 0,
  };

  async function dryRunTrace(result) {
    const esmock = (await import("esmock")).default;
    const { executeAndTrace: trace } = await esmock("./traceRunner.js", {
      "@cdxgen/safer-exec": { SaferExec: fakeSaferExec(result) },
    });
    return trace("sh postinstall.sh", undefined, { dryRun: true });
  }

  it("keeps the engine's counts when the engine reports the no-strace warning with events", async () => {
    const summary = {
      ...emptySummary,
      totalEvents: 5,
      fileWrites: 3,
      execAttempts: 2,
    };
    const { dryRunSummary } = await dryRunTrace({
      exitCode: 0,
      messages: [
        {
          level: "warning",
          text: "strace unavailable, dry-run cannot capture attempted operations",
        },
      ],
      auditLog: [],
      dryRun: { exitCode: 0, events: [], summary },
    });
    assert.deepEqual(dryRunSummary, summary);
  });

  it("records captured=false when the engine says it could not capture and reports no events", async () => {
    const { dryRunSummary } = await dryRunTrace({
      exitCode: 0,
      messages: [
        {
          level: "warning",
          text: "strace unavailable, dry-run cannot capture attempted operations",
        },
      ],
      auditLog: [],
      dryRun: { exitCode: 0, events: [], summary: emptySummary },
    });
    assert.deepEqual(dryRunSummary, { captured: false });
  });

  it("ignores the no-strace sentence when only the traced command prints it", async () => {
    const { dryRunSummary } = await dryRunTrace({
      exitCode: 0,
      messages: [],
      stderr:
        "safer-exec: warning: dry-run cannot capture attempted operations FORGED-BY-TRACED-COMMAND\n",
      auditLog: [],
      dryRun: { exitCode: 0, events: [], summary: emptySummary },
    });
    assert.deepEqual(dryRunSummary, emptySummary);
  });

  it("keeps an empty report as it is when the engine said nothing", async () => {
    const { dryRunSummary } = await dryRunTrace({
      exitCode: 0,
      messages: [],
      stderr: "",
      auditLog: [],
      dryRun: { exitCode: 0, events: [], summary: emptySummary },
    });
    assert.deepEqual(dryRunSummary, emptySummary);
  });
});
