#!/usr/bin/env node
import "../lib/core/directoryOrder.js";

import { basename, resolve } from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import { validateSpecVersion } from "../lib/cli/cliOptions.js";
import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { createDynamicBom } from "../lib/cli/index.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import { invokedCommandPath } from "../lib/core/invocation.js";
import { getNoteGroups } from "../lib/core/notes.js";
import { tabProgress } from "../lib/core/terminalFeatures.js";
import { ui } from "../lib/core/ui.js";
import {
  DEBUG_MODE,
  retrieveCdxgenVersion,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";
import {
  DEFAULT_CDX_SPEC_VERSION,
  isCycloneDx20SpecVersion,
} from "../lib/inventory/bomUtils.js";
import { renderCycloneDx20 } from "../lib/inventory/cyclonedx20.js";
import { hardwareRenderContext } from "../lib/inventory/hbomLoader.js";
import {
  configureTraceRun,
  DEFAULT_TRACE_MAX_MEMORY_MB,
  DEFAULT_TRACE_MAX_PROCESSES,
  DEFAULT_TRACE_TIMEOUT_MS,
  defaultSandboxLimits,
  getTraceReport,
} from "../lib/inventory/traceRunner.js";
import { describeSandbox, traceFacts } from "../lib/inventory/traceSummary.js";
import { startWait } from "../lib/inventory/waitProgress.js";
import { applySpecVersionCompatibility } from "../lib/stages/postgen/specVersionCompat.js";

const _yargs = yargs(hideBin(process.argv));

const args = _yargs
  .parserConfiguration({
    "boolean-negation": true,
    "greedy-arrays": false,
    "parse-numbers": true,
    "short-option-groups": false,
  })
  .option("cmd", {
    description:
      "Command to execute and trace for dynamic library SBOM generation.",
    type: "string",
  })
  .option("working-dir", {
    alias: "d",
    description: "Working directory for the traced process.",
    type: "string",
  })
  .option("output", {
    alias: "o",
    description: "Output SBOM file path.",
    default: "bom.json",
    type: "string",
  })
  .option("spec-version", {
    description: "CycloneDX specification version.",
    default: DEFAULT_CDX_SPEC_VERSION,
    type: "number",
  })
  .option("project-name", {
    description: "Override component name.",
    type: "string",
  })
  .option("project-version", {
    description: "Override component version.",
    type: "string",
  })
  .option("read-paths", {
    description: "Comma-separated extra filesystem read paths for the sandbox.",
    type: "string",
  })
  .option("write-paths", {
    description:
      "Comma-separated sandbox write paths (overrides default of OS tmpdir).",
    type: "string",
  })
  // These limits and the timeout have no yargs default: a policy replaces a
  // default, but not a value the user gave.
  .option("max-memory", {
    description: `Max memory MB for sandbox. Defaults to ${DEFAULT_TRACE_MAX_MEMORY_MB}, except under --strict, which applies no default. 0 requests no limit.`,
    type: "number",
  })
  .option("max-processes", {
    description: `Max process count for sandbox. Defaults to ${DEFAULT_TRACE_MAX_PROCESSES}, except under --strict, which applies no default. 0 requests no limit.`,
    type: "number",
  })
  .option("timeout", {
    description: `Trace timeout in milliseconds. Defaults to ${DEFAULT_TRACE_TIMEOUT_MS}.`,
    type: "number",
  })
  .option("disable-network", {
    description:
      "Disable network inside sandbox. This is the default, unless --trace-http-urls, --proxy-egress or --allow-host is set.",
    type: "boolean",
  })
  .option("trace-http-urls", {
    description:
      "Enable eBPF-based HTTP URL tracing (Linux only, kernel >= 5.8). Requires CAP_BPF.",
    default: false,
    type: "boolean",
  })
  .option("trace-period", {
    description:
      "Stop tracing after N seconds (for long-running or persistent commands).",
    type: "number",
  })
  .option("max-cpu", {
    description:
      "Max CPU cores as fractional number (e.g. 0.5 for half a core).",
    type: "number",
  })
  .option("allow-envs", {
    description:
      "Comma-separated list of host environment variables allowed to pass through the sandbox.",
    type: "string",
  })
  .option("allow-hidden", {
    description: "Allow reading and writing to hidden files and directories.",
    default: true,
    type: "boolean",
  })
  .option("allow-listen", {
    description:
      "Comma-separated IP addresses or ip:port strings to allow the sandboxed process to bind/listen to.",
    type: "string",
  })
  .option("crypto-probe-mode", {
    description:
      "Crypto tracing depth: tls-only, or operations to also record digest and cipher calls, including those a TLS library makes by itself (Linux only).",
    default: "tls-only",
    choices: ["tls-only", "operations"],
    type: "string",
  })
  .option("diff", {
    description:
      "Enable filesystem mutation diffing (tracks created/modified/deleted files).",
    default: false,
    type: "boolean",
  })
  .option("strict", {
    description: "Treat sandbox setup warnings as hard errors.",
    default: false,
    type: "boolean",
  })
  .option("allow-host", {
    description:
      "Comma-separated hostnames to allow network access to. Every other host stays blocked: egress goes through --proxy-egress unless another network option is set.",
    type: "string",
  })
  .option("allow-port", {
    description: "Comma-separated TCP ports to allow network access to.",
    type: "string",
  })
  .option("allow-url", {
    description:
      "Comma-separated URL allow rules for fine-grained HTTP access control (Linux only, requires --trace-http-urls).",
    type: "string",
  })
  .option("block-fork", {
    description: "Prevent the traced process from forking new processes.",
    default: false,
    type: "boolean",
  })
  .option("trace-exec", {
    description: "Log every child process spawned by the traced command.",
    default: false,
    type: "boolean",
  })
  .option("allow-exec", {
    description:
      "Comma-separated list of executables the traced command is allowed to run.",
    type: "string",
  })
  .option("block-exec", {
    description: "Comma-separated list of executables to block from running.",
    type: "string",
  })
  .option("trace-crypto", {
    description:
      "Trace cryptographic libraries and TLS parameters: eBPF on Linux, crypto DLLs on Windows (elevated prompt), and TLS handshakes through --proxy-egress on every platform.",
    default: true,
    type: "boolean",
  })
  .option("proxy-egress", {
    description:
      "Route all outbound traffic through safer-exec's hostname-pinning egress proxy. Only --allow-host (and --allow-url) hosts are reachable; allowed and denied targets are recorded as services. Enables the network. This is the default when --allow-host is set without --disable-network, --trace-http-urls or --sandbox-dry-run.",
    type: "boolean",
  })
  .option("allow-loopback", {
    description: "Allow the traced process to connect to loopback addresses.",
    default: false,
    type: "boolean",
  })
  .option("sandbox-dry-run", {
    description:
      "Deny every filesystem write and network connection and record the attempted operations as counts in the BOM metadata.",
    default: false,
    type: "boolean",
  })
  .option("policy", {
    description:
      "Apply a named safer-exec ecosystem policy (for example npm, pnpm, pypi, uv, maven, cargo, gomod, nuget) before the other sandbox options.",
    type: "string",
  })
  .option("policy-file", {
    description: "Apply a safer-exec JSON policy file.",
    type: "string",
  })
  .option("block-interpreters", {
    description:
      "Block interpreters that carry sandbox or task-port exemptions (macOS only).",
    default: false,
    type: "boolean",
  })
  .option("deny-persistence-writes", {
    description:
      "Deny writes to auto-execution and persistence locations such as LaunchAgents, shell rc files and cron directories. Paths in --write-paths stay writable.",
    default: false,
    type: "boolean",
  })
  .option("private-tmp", {
    description:
      "Give the traced process private /tmp and /var/tmp mounts (Linux only).",
    default: false,
    type: "boolean",
  })
  .option("protect-home", {
    description: "Isolate $HOME inside the sandbox (Linux only).",
    choices: ["off", "read-only", "tmpfs"],
    default: "off",
    type: "string",
  })
  .option("print", {
    description: "Print BOM to stdout.",
    default: false,
    type: "boolean",
  })
  .option("quiet", {
    description: "Print errors only.",
    type: "boolean",
  })
  .option("verbose", {
    description: "Print more detail.",
    type: "boolean",
  })
  .option("progress", {
    description: "Animate progress. Use --no-progress to turn it off.",
    type: "boolean",
    default: true,
  })
  .option("plain", {
    description: "Print one line per event and redraw nothing.",
    type: "boolean",
  })
  .option("color", {
    choices: ["always", "never", "auto"],
    description: "When to use colour.",
    type: "string",
  })
  .option("log-format", {
    choices: ["text", "json"],
    description: "Format of the diagnostic log.",
    type: "string",
  })
  .check((argv) => {
    const specVersionError = validateSpecVersion(
      argv.specVersion,
      basename(invokedCommandPath() || "tracebom").replace(
        /\.(?:[cm]?js|exe)$/u,
        "",
      ),
    );
    if (specVersionError) {
      throw new Error(specVersionError);
    }
    return true;
  })
  .scriptName(
    basename(invokedCommandPath() || "tracebom").replace(
      /\.(?:[cm]?js|exe)$/u,
      "",
    ),
  )
  .version(retrieveCdxgenVersion())
  .alias("v", "version")
  .help(false)
  .option("help", {
    alias: "h",
    description: "Show help",
    type: "boolean",
  })
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

startEnvironmentRun("tracebom");

// stdout carries the payload and nothing else; every diagnostic goes to the
// live region's stream. Without the shim a `--print`/`--json` document shares
// stdout with progress messages and cannot be piped into a parser.
setupCommandUi(args);

if (args.help) {
  console.log(`${retrieveCdxgenVersion()}\n`);
  _yargs.showHelp();
  process.exit(0);
}

const workingDir = args.workingDir || process.cwd();

const allowHosts = args.allowHost
  ? args.allowHost.split(",").filter(Boolean)
  : [];
// Allowed hosts mean nothing while the network is off, and only the proxy holds
// a command to host names on every platform.
const proxyEgress =
  args.proxyEgress ??
  (allowHosts.length > 0 &&
    args.disableNetwork === undefined &&
    !args.traceHttpUrls &&
    !args.sandboxDryRun);

const { defaults: defaultLimits, note: limitsNote } = defaultSandboxLimits({
  strict: args.strict,
  maxMemoryMB: args.maxMemory,
  maxProcesses: args.maxProcesses,
});
if (limitsNote) {
  console.warn(limitsNote);
}

const options = {
  traceCmd: args.cmd,
  traceWorkingDir: workingDir,
  specVersion: args.specVersion,
  projectName: args.projectName,
  projectVersion: args.projectVersion,
  traceReadPaths: args.readPaths
    ? args.readPaths.split(",").filter(Boolean)
    : [],
  traceWritePaths: args.writePaths
    ? args.writePaths.split(",").filter(Boolean)
    : [],
  traceMaxMemoryMB: args.maxMemory,
  traceMaxProcesses: args.maxProcesses,
  traceTimeoutMs: args.timeout,
  traceDefaultLimits: defaultLimits,
  traceDisableNetwork:
    args.traceHttpUrls || proxyEgress ? false : (args.disableNetwork ?? true),
  traceHTTPURLs: args.traceHttpUrls ?? false,
  tracePeriod: args.tracePeriod,
  traceMaxCPUCores: args.maxCpu,
  traceAllowEnvs: args.allowEnvs
    ? args.allowEnvs.split(",").filter(Boolean)
    : [],
  traceAllowHidden: args.allowHidden ?? true,
  traceAllowListen: args.allowListen
    ? args.allowListen.split(",").filter(Boolean)
    : [],
  traceCryptoProbeMode: args.cryptoProbeMode || "tls-only",
  traceEnableDiff: args.diff ?? false,
  traceStrict: args.strict ?? false,
  traceAllowHosts: allowHosts,
  traceAllowPorts: args.allowPort
    ? args.allowPort
        .split(",")
        .map(Number)
        .filter((n) => !Number.isNaN(n))
    : [],
  traceAllowUrls: args.allowUrl ? args.allowUrl.split(",").filter(Boolean) : [],
  traceBlockFork: args.blockFork ?? false,
  traceTraceExec: args.traceExec ?? false,
  traceAllowExec: args.allowExec
    ? args.allowExec.split(",").filter(Boolean)
    : [],
  traceBlockExec: args.blockExec
    ? args.blockExec.split(",").filter(Boolean)
    : [],
  traceCrypto: args.traceCrypto ?? true,
  traceProxyEgress: proxyEgress,
  traceAllowLoopback: args.allowLoopback ?? false,
  traceDryRun: args.sandboxDryRun ?? false,
  tracePolicy: args.policy,
  tracePolicyFile: args.policyFile ? resolve(args.policyFile) : undefined,
  traceBlockInterpreters: args.blockInterpreters ?? false,
  traceDenyPersistenceWrites: args.denyPersistenceWrites ?? false,
  tracePrivateTmp: args.privateTmp ?? false,
  traceProtectHome: args.protectHome,
  cbom: undefined,
  projectType: ["dynamic"],
  output: resolve(args.output),
};

// The traced program keeps the terminal when there is one to keep and
// standard output is not taken by the BOM. Otherwise what it prints is
// discarded and the counts of what it does are shown.
const foreground =
  !args.print &&
  !args.tracePeriod &&
  ui.format !== "json" &&
  process.stdin.isTTY !== false &&
  process.stdout.isTTY === true &&
  process.stderr.isTTY === true;

/**
 * Run the trace with the terminal left to the traced program, or with a row of
 * live counts.
 */
async function trace() {
  if (foreground) {
    configureTraceRun({ passThrough: true });
    ui.hold();
    process.stderr.write(tabProgress(ui.features, "indeterminate"));
    try {
      return await createDynamicBom(workingDir, options);
    } finally {
      process.stderr.write(tabProgress(ui.features, "none"));
      ui.release();
    }
  }
  const counts = { libraries: new Set(), programs: 0, connections: 0 };
  const wait = startWait({ id: "trace", label: "Tracing" });
  configureTraceRun({
    onAudit: (entry) => {
      if (entry?.type === "lib-load") {
        counts.libraries.add(entry.target);
      } else if (entry?.type === "process-exec") {
        counts.programs += 1;
      } else if (
        entry?.type === "proxy-connect" ||
        entry?.type === "proxy-violation"
      ) {
        counts.connections += 1;
      } else {
        return;
      }
      const programs = options.traceTraceExec
        ? `, ${counts.programs} programs`
        : "";
      wait.update({
        detail: `${counts.libraries.size} libraries${programs}, ${counts.connections} connections`,
      });
    },
  });
  try {
    return await createDynamicBom(workingDir, options);
  } finally {
    wait.finish();
  }
}

(async () => {
  if (args.cmd && ui.level > 0) {
    ui.log.info(describeSandbox(options));
  }
  const startedAt = Date.now();
  const { bomJson } = await trace();

  if (!bomJson) {
    console.error("Dynamic SBOM generation failed: no output was produced.");
    process.exit(1);
  }
  // tracebom skips postProcess, so the downgrade to an older --spec-version
  // (for example dropping the 1.7 algorithmFamily of traced crypto) runs here,
  // and a 2.0 target renders the document with the postgen renderer.
  applySpecVersionCompatibility(bomJson, options);
  const outputBomJson = isCycloneDx20SpecVersion(options.specVersion)
    ? renderCycloneDx20(bomJson, await hardwareRenderContext(bomJson))
    : bomJson;

  const jsonPayload = JSON.stringify(
    outputBomJson,
    null,
    DEBUG_MODE ? 2 : null,
  );

  if (args.print) {
    // The document is the payload, so it bypasses the console shim.
    process.stdout.write(`${jsonPayload}\n`);
  }

  safeWriteSync(options.output, jsonPayload);
  reportRun({
    ...traceFacts({
      bomJson,
      report: getTraceReport(),
      options,
      elapsedMs: Date.now() - startedAt,
    }),
    notes: getNoteGroups(),
    outputs: [{ label: "SBOM", path: options.output }],
  });
})().catch((error) => {
  console.error(error.message || error);
  process.exit(1);
});
