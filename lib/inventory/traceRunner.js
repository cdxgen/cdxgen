import {
  chmodSync,
  existsSync,
  readFileSync,
  realpathSync,
  unlinkSync,
} from "node:fs";
import { createRequire } from "node:module";
import { arch, platform, tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import process from "node:process";

import { thoughtLog } from "../core/logger.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { isStandaloneExecutable, packagesRoot } from "../core/packagesRoot.js";
import { refuseUncheckedTool } from "../core/packageTools.js";
import { registerRunReset } from "../core/runState.js";
import { escapeControlCharacters } from "../core/text.js";

let SaferExec;

try {
  ({ SaferExec } = await import("@cdxgen/safer-exec"));
} catch {
  SaferExec = undefined;
}

/**
 * Whether the @cdxgen/safer-exec tracing runtime could be loaded. When false,
 * dynamic tracing cannot run at all, and every trace would otherwise exit 0
 * with a valid but empty BOM, hiding the broken installation (#4378).
 *
 * @returns {boolean} True when the tracing runtime is available
 */
export function isSaferExecAvailable() {
  return Boolean(SaferExec);
}

/** The memory limit, in MB, that tracebom asks for when none is given. */
export const DEFAULT_TRACE_MAX_MEMORY_MB = 512;

/** The process limit that tracebom asks for when none is given. */
export const DEFAULT_TRACE_MAX_PROCESSES = 64;

/** The trace timeout, in milliseconds, that tracebom uses when none is given. */
export const DEFAULT_TRACE_TIMEOUT_MS = 60000;

let traceRun = {};
let traceReport;

registerRunReset("inventory:trace-run", () => {
  traceRun = {};
  traceReport = undefined;
});

/**
 * How the next traces run for a command that reports on them.
 *
 * @param {Object} [settings] Settings
 * @param {boolean} [settings.passThrough] Give the traced program this
 *   process's input and output instead of discarding what it prints
 * @param {(entry: Object) => void} [settings.onAudit] Called for every audit
 *   entry while the program runs
 */
export function configureTraceRun(settings = {}) {
  traceRun = settings;
  traceReport = undefined;
}

/**
 * How the last trace ended, beyond what goes into the BOM.
 *
 * @returns {{exitCode: number, timedOut: boolean, programsRun: (number|undefined), denials: (Object[]|null|undefined), denialNote: (string|undefined), engineError: boolean, libraryTracingDenied: boolean, dryRunNotCaptured: boolean}|undefined}
 *   Undefined when no trace has finished
 */
export function getTraceReport() {
  return traceReport;
}

// The engine writes its messages and audit entries to the same stream as the
// program's standard error, as strings; what the program wrote arrives as
// bytes.
const programStderr = {
  write: (chunk) => typeof chunk === "string" || process.stderr.write(chunk),
};

/**
 * The limits tracebom asks the sandbox for when neither the user nor a
 * safer-exec policy sets them. A strict run is refused when a limit it asks
 * for cannot be applied, which happens with a memory limit on Apple silicon
 * and with any resource limit in a container without systemd, so it gets no
 * default memory or process limit. The timeout works everywhere and is kept.
 *
 * @param {Object} [requested] - What the user asked for
 * @param {boolean} [requested.strict] - Whether the run is strict
 * @param {number} [requested.maxMemoryMB] - Memory limit in MB, if given
 * @param {number} [requested.maxProcesses] - Process limit, if given
 * @returns {{defaults: {maxMemoryMB?: number, maxProcesses?: number, timeoutMs: number}, note: string|undefined}}
 *   The defaults, and the line that tells the user which of them a strict run
 *   left out
 */
export function defaultSandboxLimits({
  strict,
  maxMemoryMB,
  maxProcesses,
} = {}) {
  if (!strict) {
    return {
      defaults: {
        maxMemoryMB: DEFAULT_TRACE_MAX_MEMORY_MB,
        maxProcesses: DEFAULT_TRACE_MAX_PROCESSES,
        timeoutMs: DEFAULT_TRACE_TIMEOUT_MS,
      },
      note: undefined,
    };
  }
  const dropped = [];
  if (maxMemoryMB === undefined) {
    dropped.push({ name: "memory", option: "--max-memory" });
  }
  if (maxProcesses === undefined) {
    dropped.push({ name: "process", option: "--max-processes" });
  }
  let note;
  if (dropped.length) {
    const names = dropped.map((limit) => limit.name).join(" and ");
    const options = dropped.map((limit) => limit.option).join(" and ");
    const plural = dropped.length > 1;
    note = `[cdxgen trace] the default ${names} ${plural ? "limits are" : "limit is"} not applied under --strict; use ${options} to set ${plural ? "them" : "it"}.`;
  }
  return { defaults: { timeoutMs: DEFAULT_TRACE_TIMEOUT_MS }, note };
}

/**
 * Parses a command string into command and arguments array.
 * @param {string} cmdStr - Command string to parse
 * @returns {{cmd: string, args: string[]}} Parsed command and arguments
 */
export function parseCommand(cmdStr) {
  const args = [];
  let current = "";
  let inDoubleQuote = false;
  let inSingleQuote = false;
  for (let i = 0; i < cmdStr.length; i++) {
    const char = cmdStr[i];
    if (char === '"' && !inSingleQuote) {
      inDoubleQuote = !inDoubleQuote;
    } else if (char === "'" && !inDoubleQuote) {
      inSingleQuote = !inSingleQuote;
    } else if (/\s/.test(char) && !inDoubleQuote && !inSingleQuote) {
      if (current) {
        args.push(current);
        current = "";
      }
    } else {
      current += char;
    }
  }
  if (current) {
    args.push(current);
  }
  return {
    cmd: args[0],
    args: args.slice(1),
  };
}

/**
 * Custom cdxgen resolver for @cdxgen/safer-exec binary dependency.
 * Validates existence and ensures executable permissions to prevent EACCES issues.
 *
 * @returns {string|undefined} Path to the resolved binary or undefined if not found
 */
export function resolveSaferExecBinary() {
  const currentPlatform = platform();
  const currentArch = arch();
  const isWindows = currentPlatform === "win32";
  let pkgName = "";

  if (currentPlatform === "darwin") {
    if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-darwin-arm64";
    } else if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-darwin-amd64";
    }
  } else if (currentPlatform === "linux") {
    if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-linux-amd64";
    } else if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-linux-arm64";
    }
  } else if (isWindows) {
    // The Windows packages ship the MXC executor (wxc-exec.exe) next to the
    // engine, which is where the engine looks for it.
    if (currentArch === "x64") {
      pkgName = "@cdxgen/safer-exec-windows-amd64";
    } else if (currentArch === "arm64") {
      pkgName = "@cdxgen/safer-exec-windows-arm64";
    }
  }

  if (!pkgName) {
    return undefined;
  }

  try {
    // An executable cannot resolve packages on disk, so it starts from the
    // directory that holds them.
    const mainPkgPath = isStandaloneExecutable
      ? join(
          packagesRoot,
          "node_modules",
          "@cdxgen",
          "safer-exec",
          "package.json",
        )
      : createRequire(import.meta.url).resolve("@cdxgen/safer-exec");

    // Resolve standard pnpm, npm, and yarn physical locations of node_modules relative to resolved package file
    const searchDirs = [];
    let curDir = dirname(mainPkgPath);
    while (curDir && curDir !== dirname(curDir)) {
      if (basename(curDir) === "node_modules") {
        searchDirs.push(curDir);
      }
      const nodeModulesSub = join(curDir, "node_modules");
      if (existsSync(nodeModulesSub)) {
        searchDirs.push(nodeModulesSub);
      }
      curDir = dirname(curDir);
    }

    for (const modulesDir of searchDirs) {
      // Direct structure under node_modules. The Go runtime inside the
      // platform package is bin/safer-exec-rt(.exe); "safer-exec" is the JS
      // dispatcher's npm bin name, not a file on disk.
      const directPath = join(
        modulesDir,
        pkgName,
        "bin",
        isWindows ? "safer-exec-rt.exe" : "safer-exec-rt",
      );
      let realDirectPath;
      try {
        realDirectPath = realpathSync(directPath);
      } catch (_err) {
        realDirectPath = directPath;
      }
      if (existsSync(realDirectPath)) {
        if (!isWindows) {
          try {
            chmodSync(realDirectPath, 0o755);
          } catch (_err) {
            // ignore
          }
        }
        return realDirectPath;
      }
    }
  } catch (err) {
    console.log(
      "[cdxgen trace] error resolving safer-exec package path:",
      err.message,
    );
  }
  return undefined;
}

/**
 * The safer-exec check of whether a host path was readable inside the
 * sandbox of the last run, bound to that run, or undefined when the installed
 * safer-exec has no such check (before 1.3.0). The check returns the real
 * path to read, or null for a path the traced program could not read.
 *
 * @param {Object} exec SaferExec instance that ran the trace
 * @returns {Function|undefined} Path resolver, or undefined
 */
function visiblePathResolver(exec) {
  if (typeof exec?.resolveVisiblePath !== "function") {
    return undefined;
  }
  return (path) => {
    try {
      return exec.resolveVisiblePath(path);
    } catch {
      return null;
    }
  };
}

/**
 * Whether the sandbox leaves the traced command a way to a host that is not
 * trusted. The proxy admits the hosts of `allowHosts` only, unless a policy
 * adds its own.
 */
function canReachUntrustedHosts(options) {
  if (options.proxyEgress) {
    const policy = currentPackagePolicy();
    return Boolean(
      options.policy ||
        options.policyFile ||
        options.allowUrls?.length ||
        options.allowHosts?.some((host) => !policy.isTrustedHost(host)),
    );
  }
  return options.disableNetwork === false || Boolean(options.traceHTTPURLs);
}

/** Asks the sandbox for the limits that are set, and leaves the others alone. */
function applyLimits(exec, { maxMemoryMB, maxProcesses, timeoutMs } = {}) {
  if (maxMemoryMB != null) {
    exec.maxMemory(maxMemoryMB);
  }
  if (maxProcesses != null) {
    exec.maxProcesses(maxProcesses);
  }
  if (timeoutMs != null) {
    exec.timeout(timeoutMs);
  }
}

/**
 * Executes a command under safer-exec tracing and returns an array of loaded library paths
 * and collected HTTP access entries.
 *
 * @param {string} commandStr - Command to execute and trace
 * @param {string} [workingDir] - Working directory for the command
 * @param {Object} [options] - Additional sandbox options
 * @param {string[]} [options.readPaths] - Extra filesystem read paths merged with READ_PATHS
 * @param {string[]} [options.writePaths] - Sandbox write paths (default: [tmpdir()])
 * @param {number} [options.maxMemoryMB] - Max memory in MB, not requested when omitted
 * @param {number} [options.maxCPUCores] - Max CPU cores as fractional number
 * @param {number} [options.maxProcesses] - Max process count, not requested when omitted
 * @param {number} [options.timeoutMs] - Trace timeout in ms, not requested when omitted
 * @param {{maxMemoryMB?: number, maxProcesses?: number, timeoutMs?: number}} [options.defaultLimits] - Limits that a policy and the options above replace
 * @param {boolean} [options.disableNetwork] - Disable network in sandbox (default: true)
 * @param {boolean} [options.traceHTTPURLs] - Enable eBPF-based HTTP URL tracing (Linux only)
 * @param {number} [options.tracePeriod] - Stop tracing after N seconds (for long-running commands)
 * @param {boolean} [options.sanitizeEnv] - Strip sensitive env vars before sandboxed execution
 * @param {boolean} [options.enableDiff] - Enable filesystem mutation diffing
 * @param {boolean} [options.strict] - Treat sandbox setup warnings as hard errors
 * @param {string[]} [options.allowHosts] - Hostnames to allow network access to
 * @param {number[]} [options.allowPorts] - TCP ports to allow
 * @param {string[]} [options.allowUrls] - URL-based allow rules (Linux, requires traceHTTPURLs)
 * @param {boolean} [options.blockFork] - Prevent forking new processes
 * @param {boolean} [options.traceExec] - Log every child process spawned
 * @param {string[]} [options.allowExec] - Executables the command is allowed to run
 * @param {string[]} [options.blockExec] - Executables to block from running
 * @param {boolean} [options.proxyEgress] - Route egress through safer-exec's hostname-pinning proxy (network stays enabled; only allowHosts are reachable)
 * @param {boolean} [options.allowLoopback] - Allow loopback connections
 * @param {boolean} [options.dryRun] - Deny every filesystem and network side effect and collect a dry-run report
 * @param {string} [options.policy] - Named safer-exec ecosystem policy (npm, pypi, maven, ...)
 * @param {string} [options.policyFile] - Path to a safer-exec JSON policy file
 * @param {boolean} [options.blockInterpreters] - Block interpreters with sandbox or task-port exemptions (macOS)
 * @param {boolean} [options.denyPersistenceWrites] - Deny writes to auto-execution and persistence locations
 * @param {boolean} [options.privateTmp] - Private tmpfs /tmp and /var/tmp (Linux)
 * @param {string} [options.protectHome] - Home isolation: read-only, tmpfs, or off (Linux)
 * @returns {Promise<{libPaths: string[], httpAccessEntries: Object[], cryptoEntries?: Object[], cryptoComponents?: Object[], cryptoResult?: Object, egressEntries?: Object[], dryRunSummary?: Object}>} Collected libraries, HTTP URLs, crypto observations, proxy egress decisions, and the dry-run summary
 * @throws {Error} When the @cdxgen/safer-exec tracing runtime is not installed
 *   (for example after pruning it from a standalone payload), or when the
 *   trace itself fails, since the BOM would otherwise silently be empty
 */
export async function executeAndTrace(commandStr, workingDir, options = {}) {
  const emptyResult = { libPaths: [], httpAccessEntries: [] };
  if (!commandStr) {
    return emptyResult;
  }
  const { cmd, args } = parseCommand(commandStr);
  if (!cmd) {
    return emptyResult;
  }

  if (canReachUntrustedHosts(options)) {
    const tool = refuseUncheckedTool(cmd, args);
    if (tool) {
      throw new Error(
        `${tool} was not traced, because internal package names could reach an untrusted registry. Trace it without network access, or use --proxy-egress and allow only trusted hosts.`,
      );
    }
  }

  thoughtLog(
    `Executing and tracing command: ${cmd} with args: ${args.join(", ")} in dir: ${workingDir || process.cwd()}`,
  );

  if (!SaferExec) {
    throw new Error(
      "Dynamic tracing requires the @cdxgen/safer-exec package, which could not be loaded from this installation. Re-install with optional dependencies enabled, or use the official tracebom standalone binary.",
    );
  }

  const exec = new SaferExec();
  // The last setting wins: a policy replaces the defaults, and the explicit
  // options below replace both. Policies are applied outside the try, so that
  // an unknown policy or unreadable policy file fails the run instead of
  // producing an empty BOM.
  applyLimits(exec, options.defaultLimits);
  if (options.policy) {
    exec.applyPolicy(options.policy);
  }
  if (options.policyFile) {
    exec.applyPolicyFile(options.policyFile);
  }

  // The CBOM the engine writes when no --cbom path was given; removed once
  // read, whatever the run's outcome.
  let tempCbomPath;
  try {
    if (workingDir) {
      exec.workingDir(workingDir);
    }
    const detectedBinary = resolveSaferExecBinary();
    if (detectedBinary) {
      thoughtLog(`Using the safer-exec binary ${detectedBinary}.`);
      exec.binaryPath(detectedBinary);
    }
    exec.traceLibraries().suppressLibLoadStderr(true).enableAudit();

    // Apply sandbox options
    // The egress proxy runs on the host side and must be reachable, so it
    // needs the network enabled (an isolated namespace would bypass it).
    if (
      options.disableNetwork !== false &&
      !options.traceHTTPURLs &&
      !options.proxyEgress
    ) {
      exec.disableNetwork();
    }
    if (options.proxyEgress) {
      if (!options.allowHosts?.length && !options.allowUrls?.length) {
        console.warn(
          "[cdxgen trace] egress proxy enabled without --allow-host: every outbound connection will be denied.",
        );
      }
      exec.proxyEgress();
    }
    if (options.allowLoopback) {
      exec.allowLoopback();
    }
    if (options.dryRun) {
      exec.enableDryRun();
    }
    if (platform() === "win32" && options.blockInterpreters) {
      // safer-exec reports --private-tmp and --protect-home on Windows when a
      // grant defeats them, but --block-interpreters is macOS-only and stays
      // silent (cdxgen/safer-exec#4).
      console.warn(
        "[cdxgen trace] --block-interpreters has no effect on Windows.",
      );
    }
    if (options.blockInterpreters) {
      exec.blockInterpreters();
    }
    if (options.denyPersistenceWrites) {
      exec.denyPersistenceWrites();
    }
    if (options.privateTmp) {
      exec.privateTmp();
    }
    if (options.protectHome && options.protectHome !== "off") {
      exec.protectHome(options.protectHome);
    }
    if (options.readPaths?.length) {
      exec.readPaths(options.readPaths);
    }
    if (options.writePaths?.length) {
      exec.writePaths(options.writePaths);
    }
    applyLimits(exec, options);
    if (options.maxCPUCores != null) {
      exec.maxCPUCores(options.maxCPUCores);
    }

    // Sanitize environment
    if (options.sanitizeEnv) {
      exec.sanitizeEnv(true);
    }
    if (options.allowEnvs?.length) {
      exec.allowEnvs(...options.allowEnvs);
    }
    if (options.allowHidden != null) {
      exec.allowHidden(options.allowHidden);
    }
    if (options.allowListen?.length) {
      exec.allowListen(options.allowListen);
    }
    if (options.cryptoProbeMode) {
      exec.cryptoProbeMode(options.cryptoProbeMode);
    }

    // Filesystem diff
    if (options.enableDiff) {
      exec.enableDiff();
    }

    // Strict mode
    if (options.strict) {
      exec.strict();
    }

    // Network allow lists
    if (options.allowHosts?.length) {
      exec.allowHosts(...options.allowHosts);
    }
    if (options.allowPorts?.length) {
      exec.allowPorts(...options.allowPorts);
    }
    if (options.allowUrls?.length) {
      exec.allowUrls(...options.allowUrls);
    }

    // Fork and exec control
    if (options.blockFork) {
      exec.blockFork();
    }
    if (options.traceExec) {
      exec.traceExec();
    }
    if (options.allowExec?.length) {
      exec.allowExec(...options.allowExec);
    }
    if (options.blockExec?.length) {
      exec.blockExec(...options.blockExec);
    }

    // Enable HTTP URL tracing
    if (options.traceHTTPURLs) {
      exec.traceHTTPURLs();
    }

    // Set trace period as timeout to auto-stop long-running commands
    if (options.tracePeriod != null && options.tracePeriod > 0) {
      const periodMs = options.tracePeriod * 1000;
      exec.timeout(periodMs);
    }

    // Collect HTTP URLs and crypto from audit events
    const collectedUrls = [];
    const collectedCrypto = [];
    exec.on("audit", (entry) => {
      traceRun.onAudit?.(entry);
      if (entry?.type === "http-request") {
        collectedUrls.push(entry);
      } else if (
        entry?.type === "crypto-library" ||
        entry?.type === "crypto-cipher"
      ) {
        collectedCrypto.push(entry);
      }
    });

    if (options.traceCrypto !== false) {
      exec.traceCrypto();
      if (options.cbom) {
        exec.cbom(options.cbom);
      } else {
        tempCbomPath = join(
          tmpdir(),
          `cdxgen-cbom-${Math.random().toString(36).substring(2, 15)}.json`,
        );
        exec.cbom(tempCbomPath);
      }
    }

    // run() would hold everything the traced command prints in this process,
    // outside the sandbox's memory limit, and fail the whole trace once a
    // stream outgrows a string. Neither stream is read here, so both are
    // drained. The engine's own warnings and errors arrive as structured
    // records in result.messages, which the traced command cannot forge by
    // printing look-alike lines to the stderr it shares with the engine.
    // Refusals are read for the closing report only.
    if (typeof exec.reportDenials === "function") {
      exec.reportDenials();
    }
    let streams = { stdout: null, stderr: null };
    if (traceRun.passThrough && typeof exec.stdin === "function") {
      exec.stdin("inherit");
      streams = { stdout: process.stdout, stderr: programStderr };
    }
    const result = await exec.runPipe(cmd, args, streams);
    if (!Array.isArray(result?.messages)) {
      throw new Error(
        "Dynamic tracing requires @cdxgen/safer-exec >= 1.4.0, but the installed version did not return engine messages (result.messages). Re-install with optional dependencies enabled, or use the official tracebom standalone binary.",
      );
    }
    // The 1.4.1 runner reports a missing report channel as a warning
    // message when the engine binary on PATH never opened it, which the
    // array check above cannot see. That run traced nothing, so it fails
    // the same way as a result with no messages at all.
    if (
      result.messages.some(
        (message) =>
          typeof message?.text === "string" &&
          message.text.includes("did not open its report channel"),
      )
    ) {
      throw new Error(
        "Dynamic tracing requires @cdxgen/safer-exec >= 1.4.0, but the engine binary did not open its report channel, so no engine messages were returned. The engine binary is too old or the report channel is unavailable. Re-install with optional dependencies enabled, or use the official tracebom standalone binary.",
      );
    }
    const { warnings, error: engineError } = engineMessages(result.messages);
    // Windows records DLL loads through an ETW session, which only an
    // elevated process (or a Performance Log Users member) may start.
    const etwDenied =
      platform() === "win32" &&
      warnings.some(
        (line) =>
          line.includes("DLL tracing:") &&
          line.includes("administrator rights"),
      );
    // Engine warnings are relayed here, so a control the sandbox could not
    // apply would otherwise read like one it did.
    for (const line of warnings) {
      if (etwDenied && line.includes("DLL tracing:")) {
        continue;
      }
      console.warn(line);
    }
    if (etwDenied) {
      console.warn(
        "[cdxgen trace] library tracing on Windows needs an elevated prompt (or membership in the Performance Log Users group); the BOM has no library components. Egress services from --proxy-egress are still recorded.",
      );
    }
    // Engine errors are relayed whatever the exit code, exactly like the
    // warnings above: an error-level record with a zero exit (a sandbox
    // control that could not be applied, say) must not vanish and leave a
    // clean-looking empty trace. Only the strict-mode refusal throw stays
    // gated on the run having failed.
    if (engineError) {
      console.error(engineError);
      if (result && result.exitCode !== 0 && options.strict) {
        // Under --strict the sandbox refused the run; an empty BOM would
        // read as a command that loaded nothing.
        throw Object.assign(
          new Error(`Tracing refused under --strict: ${engineError}`),
          { strictRefusal: true },
        );
      }
    } else if (result && result.exitCode !== 0) {
      // A failing command usually means a partial trace (for example a
      // sandbox denial), so the BOM may be incomplete.
      console.warn(
        `[cdxgen trace] traced command exited with code ${result.exitCode}; the BOM may be incomplete.`,
      );
    }
    if (options.traceHTTPURLs) {
      // eBPF URL tracing needs CAP_BPF/CAP_PERFMON. Surface why it was not
      // available whatever the command's exit code, since the BOM otherwise
      // silently lacks services.
      const httpLines = warnings.filter(
        (line) =>
          line.includes("http-trace") ||
          line.includes("httptrace") ||
          line.includes("SSL/TLS libraries"),
      );
      if (
        httpLines.some((line) => /warning|not supported|failed/i.test(line))
      ) {
        console.warn(
          "[cdxgen trace] HTTP URL tracing unavailable or degraded (it needs root or CAP_BPF and CAP_PERFMON):",
          httpLines.join("\n"),
        );
      }
    }

    traceReport = {
      exitCode: result.exitCode,
      timedOut: Boolean(result.timedOut),
      programsRun: options.traceExec
        ? (result.auditLog || []).filter((e) => e.type === "process-exec")
            .length
        : undefined,
      denials: result.denials,
      denialNote: result.denialReport?.note,
      engineError: Boolean(engineError),
      libraryTracingDenied: etwDenied,
      dryRunNotCaptured: false,
    };

    // Without an event source (strace on Linux) a dry run still denies every
    // side effect but reports nothing, which must not read as "no activity".
    // The engine says so in its messages, and the sentence counts only when
    // the report the engine sent over its private pipe holds no events.
    let dryRunSummary = result?.dryRun?.summary;
    if (
      options.dryRun &&
      !(dryRunSummary?.totalEvents > 0) &&
      warnings.some((line) =>
        line.includes("dry-run cannot capture attempted operations"),
      )
    ) {
      console.warn(
        "[cdxgen trace] dry run could not capture attempted operations on this host (install strace or relax ptrace_scope); the BOM records no counts.",
      );
      dryRunSummary = { captured: false };
      traceReport.dryRunNotCaptured = true;
    }

    // Read and parse CBOM file if temp/explicit path was used
    let cryptoComponents = [];
    const cbomPathToRead = options.cbom || tempCbomPath;
    if (cbomPathToRead && existsSync(cbomPathToRead)) {
      try {
        const cbomData = JSON.parse(readFileSync(cbomPathToRead, "utf8"));
        if (cbomData && Array.isArray(cbomData.components)) {
          cryptoComponents = cbomData.components;
        }
      } catch (err) {
        console.warn("[cdxgen trace] failed to parse CBOM:", err.message);
      }
    }

    // Also collect any http-request entries from the audit log that arrived after event emission
    if (result?.auditLog) {
      const libs = result.auditLog
        .filter((e) => e.type === "lib-load")
        .map((e) => e.target)
        .filter(Boolean);
      const urls = result.auditLog
        .filter((e) => e.type === "http-request")
        .filter(
          (e) =>
            !collectedUrls.some(
              (u) =>
                u.host === e.host && u.path === e.path && u.method === e.method,
            ),
        );
      const cryptoLogs = result.auditLog
        .filter(
          (e) => e.type === "crypto-library" || e.type === "crypto-cipher",
        )
        .filter(
          (e) =>
            !collectedCrypto.some(
              (c) => c.type === e.type && c.name === e.name && c.pid === e.pid,
            ),
        );
      return {
        libPaths: Array.from(new Set(libs)),
        resolveVisiblePath: visiblePathResolver(exec),
        httpAccessEntries: [...collectedUrls, ...urls],
        cryptoEntries: [...collectedCrypto, ...cryptoLogs],
        cryptoComponents,
        // The CRYPTO result from the report channel: the cipher entries carry
        // the certificate chains servers presented (safer-exec ≥ 1.2.0).
        cryptoResult: result?.crypto,
        egressEntries: parseEgressEntries(result.auditLog),
        dryRunSummary,
      };
    }

    return {
      libPaths: [],
      resolveVisiblePath: visiblePathResolver(exec),
      httpAccessEntries: collectedUrls,
      cryptoEntries: collectedCrypto,
      cryptoComponents,
      cryptoResult: result?.crypto,
      egressEntries: [],
      dryRunSummary,
    };
  } catch (err) {
    if (err?.strictRefusal) {
      throw err;
    }
    // A trace that failed must not end as a valid BOM that reads as a
    // command which loaded nothing (#4378); the caller reports the error and
    // fails the run.
    thoughtLog("Tracing command execution failed", err);
    throw new Error(
      `Tracing command execution failed: ${err?.message || err}`,
      { cause: err },
    );
  } finally {
    if (tempCbomPath) {
      try {
        unlinkSync(tempCbomPath);
      } catch (_err) {
        // ignore
      }
    }
  }
}

/**
 * Formats the safer-exec engine messages carried in result.messages. Those
 * records arrive over a private report channel, so a traced command cannot
 * forge them by printing look-alike lines to stderr. Warnings are rebuilt as
 * "safer-exec: warning: ..." lines, de-duplicated, and every error record is
 * kept in order, each rebuilt as a "safer-exec: ..." line, so no failure is
 * dropped when the engine reports more than one. Records at a level this
 * build does not know are relayed as warnings rather than dropped silently.
 * Info records are ignored, since they include the sandboxed process's own
 * exit notice. Control characters in the message text are escaped, because
 * that text can interpolate second-order data such as config paths and
 * environment variable names.
 *
 * @param {{level: string, text: string}[]} messages Engine messages from a safer-exec run
 * @returns {{warnings: string[], error: string|undefined}} Unique engine warnings, and the engine's error if any
 */
export function engineMessages(messages) {
  const warnings = new Set();
  const errors = [];
  for (const message of Array.isArray(messages) ? messages : []) {
    if (typeof message?.text !== "string") {
      continue;
    }
    if (message.level === "error") {
      errors.push(`safer-exec: ${escapeControlCharacters(message.text)}`);
    } else if (message.level !== "info") {
      // A warning, or a level added by a newer engine that this build does
      // not know: relay it rather than dropping the record on the floor.
      warnings.add(
        `safer-exec: warning: ${escapeControlCharacters(message.text)}`,
      );
    }
  }
  return {
    warnings: [...warnings],
    error: errors.length ? errors.join("\n") : undefined,
  };
}

/**
 * Returns the sorted, de-duplicated parameter names of a query string.
 *
 * @param {string} query - Raw query string, with or without a leading "?"
 * @returns {string} Comma-separated parameter names, or "" when there are none
 */
function queryParameterNames(query) {
  if (!query) {
    return "";
  }
  const names = new Set();
  for (const pair of String(query).replace(/^\?/, "").split("&")) {
    const eqIdx = pair.indexOf("=");
    const name = (eqIdx >= 0 ? pair.substring(0, eqIdx) : pair).trim();
    if (name) {
      names.add(name);
    }
  }
  return Array.from(names).sort().join(",");
}

/**
 * Extracts the egress proxy's decisions from a safer-exec audit log.
 * "proxy-connect" targets are "host:port"; "proxy-violation" targets are
 * "CONNECT host:port" or "METHOD http://host[:port]/path". Only the authority
 * is kept, never a path or query.
 *
 * @param {Object[]} auditLog - safer-exec audit entries
 * @returns {{host: string, port: number, protocol: string, decision: string}[]} Unique egress decisions
 */
export function parseEgressEntries(auditLog) {
  const seen = new Set();
  const entries = [];
  for (const e of auditLog || []) {
    if (e?.type !== "proxy-connect" && e?.type !== "proxy-violation") {
      continue;
    }
    const target = String(e.target || "");
    let authority = target;
    let protocol = "https";
    if (e.type === "proxy-connect") {
      protocol = e.details === "http" ? "http" : "https";
    } else {
      const spaceIdx = target.indexOf(" ");
      authority = spaceIdx >= 0 ? target.substring(spaceIdx + 1) : target;
      const schemeIdx = authority.indexOf("://");
      if (schemeIdx >= 0) {
        protocol = authority.substring(0, schemeIdx);
        authority = authority.substring(schemeIdx + 3);
        const slashIdx = authority.indexOf("/");
        if (slashIdx >= 0) {
          authority = authority.substring(0, slashIdx);
        }
      }
    }
    let host = authority;
    let port = protocol === "http" ? 80 : 443;
    const colonIdx = authority.lastIndexOf(":");
    if (colonIdx > 0 && !authority.endsWith("]")) {
      const parsedPort = Number.parseInt(authority.substring(colonIdx + 1), 10);
      if (!Number.isNaN(parsedPort)) {
        port = parsedPort;
        host = authority.substring(0, colonIdx);
      }
    }
    host = host.replace(/^\[|\]$/g, "").toLowerCase();
    if (!host) {
      continue;
    }
    const decision = e.type === "proxy-connect" ? "allowed" : "denied";
    const key = `${decision}|${protocol}|${host}|${port}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    entries.push({ host, port, protocol, decision });
  }
  return entries;
}

/**
 * Groups HTTP access entries into a CycloneDX services-ready map.
 * Each unique (host, port, protocol) combination becomes a service.
 *
 * @param {Object[]} httpAccessEntries - Collected HTTP access entries
 * @returns {Object.<string, { endpoints: Set<string>, properties: Object[] }>} Services map
 */
export function groupHttpEntriesToServices(httpAccessEntries) {
  const servicesMap = {};
  for (const entry of httpAccessEntries) {
    const serviceName = `dynamic-${entry.host}-${entry.port || 443}`;
    if (!servicesMap[serviceName]) {
      servicesMap[serviceName] = {
        endpoints: new Set(),
        properties: [],
      };
    }
    const scheme = entry.protocol === "http" ? "http" : "https";
    const defaultPort = scheme === "http" ? 80 : 443;
    const endpoint = `${scheme}://${entry.host}${entry.port && entry.port !== defaultPort ? `:${entry.port}` : ""}${entry.path || "/"}`;
    servicesMap[serviceName].endpoints.add(endpoint);
    if (entry.method) {
      const methodProp = {
        name: "cdx:service:httpMethod",
        value: entry.method,
      };
      if (
        !servicesMap[serviceName].properties.some(
          (p) => p.name === methodProp.name && p.value === methodProp.value,
        )
      ) {
        servicesMap[serviceName].properties.push(methodProp);
      }
    }
    // Query values can carry tokens and signatures, so only the parameter
    // names are recorded.
    const queryParams = queryParameterNames(entry.query);
    if (queryParams) {
      const queryProp = {
        name: "cdx:dynamic:httpQueryParams",
        value: queryParams,
      };
      if (
        !servicesMap[serviceName].properties.some(
          (p) => p.name === queryProp.name && p.value === queryProp.value,
        )
      ) {
        servicesMap[serviceName].properties.push(queryProp);
      }
    }
  }
  return servicesMap;
}
