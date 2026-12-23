/**
 * `--internal-registry-only`: package tools run under safer-exec, with all
 * egress forced through a proxy that admits only the operator's trusted hosts
 * and loopback. A tool that cannot be held to that is not run.
 *
 * `fs.js` calls this module on every spawn, so it imports neither `fs.js` nor
 * the build ledger.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { currentPackagePolicy } from "./packagePolicy.js";
import {
  findInvocations,
  isNetworkCapable,
  PACKAGE_TOOL_FAMILIES,
  skipTool,
  TOOL_REMEDIATION_IDS,
} from "./packageTools.js";

const RUNNER = fileURLToPath(
  new URL("../inventory/confinedRunner.js", import.meta.url),
);

/** Why a tool cannot be confined. The texts go into the reports. */
export const CONFINEMENT_REASONS = Object.freeze({
  noHosts: "no trusted registry is named with --internal-registry",
  platform: "confinement is not supported on this operating system",
  runtime: "confinement needs the Node.js runtime",
  ports:
    "a trusted registry uses a port other than 80 or 443, which Linux cannot enforce",
  notInstalled: "@cdxgen/safer-exec is not installed",
  unenforceable: "this host cannot enforce proxy-only egress",
  background:
    "it hands work to a background process or daemon that cannot be confined",
  proxy:
    "it reads no proxy setting from the environment, so it could reach no registry",
  input: "it reads input, which the sandbox cannot pass on",
});

// Written this way for the check of the remediation catalog.
const REMEDIATION = { remediationId: "internal.confinement.unavailable" };

/** Tools that delegate to processes that outlive them or run elsewhere. */
const BACKGROUND_TOOLS = new Set([
  "bazel",
  "buildah",
  "docker",
  "dotnet",
  "gradle",
  "mill",
  "msbuild",
  "nerdctl",
  "nuget",
  "podman",
  "sbt",
  "scala-cli",
]);

/** Java tools that connect directly, whatever the proxy variables say. */
const PROXYLESS_TOOLS = new Set(["mvn"]);

/** Tools that may download even to answer a version query, through corepack. */
const ALWAYS_CONFINED = new Set(["corepack", "pnpm", "pnpx", "yarn"]);

/** Project wrapper scripts download their tool before they run it. */
const WRAPPER_SCRIPT = /(^|[\\/\s])(gradlew|mvnw|millw)(\.(bat|cmd))?(\s|$)/;

/** Installers cdxgen runs through a shell or directly. */
const INSTALLER_LINE = /(^|[\s;&|])(sdk|nvm|rbenv)\s+install(\s|$)/;

let probeResult;

/**
 * Forget the result of the enforcement probe. Tests only.
 *
 * @param {Object} [result] Answer to give instead of probing
 * @returns {void}
 */
export function resetConfinementProbe(result) {
  probeResult = result;
}

/** The invocations of a spawn that must run confined or not at all. */
function confinedInvocations(command, args, options) {
  const words = [command, ...(Array.isArray(args) ? args : [])].join(" ");
  const wrapper = WRAPPER_SCRIPT.test(words);
  const found = findInvocations(command, args, options).filter(
    ({ tool, args: toolArgs }) =>
      wrapper ||
      ALWAYS_CONFINED.has(tool) ||
      isNetworkCapable(tool, toolArgs, options?.env),
  );
  if (INSTALLER_LINE.test(words)) {
    found.push({ tool: INSTALLER_LINE.exec(words)[2], args: [] });
  }
  if (/(^|[\\/])corepack(\.cmd)?$/.test(command)) {
    found.push({ tool: "corepack", args: [] });
  }
  if (found.length && /(^|[\\/\s])mvnd(\.(cmd|sh))?(\s|$)/.test(words)) {
    found.push({ tool: "mvnd", args: [] });
  }
  return found;
}

function isFile(path) {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** Whether a spawn of the command would find a program. */
function commandExists(command, env, cwd) {
  if (command.includes("/")) {
    return isFile(resolve(cwd, command));
  }
  return String(env.PATH || "")
    .split(delimiter)
    .some((dir) => isFile(resolve(cwd, dir || ".", command)));
}

/** Run the helper and read the report it leaves. */
function runRunner(mode, spec, options) {
  let dir;
  try {
    dir = mkdtempSync(join(tmpdir(), "cdxgen-confine-"));
    const report = join(dir, "report.json");
    const result = spawnSync(
      process.execPath,
      [RUNNER, mode, JSON.stringify({ ...spec, report })],
      options,
    );
    return { result, report: JSON.parse(readFileSync(report, "utf-8")) };
  } catch {
    return { report: { failed: "failed" } };
  } finally {
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

/** Why this host cannot confine any tool, asked once. */
function hostReason() {
  if (!probeResult) {
    const { report } = runRunner(
      "probe",
      { hosts: [], ports: [], timeout: 60000 },
      { stdio: "ignore", timeout: 90000 },
    );
    probeResult = {
      reason: report.ok
        ? undefined
        : report.failed === "not-installed"
          ? CONFINEMENT_REASONS.notInstalled
          : CONFINEMENT_REASONS.unenforceable,
    };
  }
  return probeResult.reason;
}

/** The hosts and ports the proxy is to admit, or why it cannot be told. */
function proxyTargets(trusted) {
  if (!trusted.length) {
    return { reason: CONFINEMENT_REASONS.noHosts };
  }
  const hosts = [
    ...new Set(trusted.map(({ hostname }) => hostname.replace(/^\[|\]$/g, ""))),
  ];
  const ports = new Set(
    trusted.flatMap(({ port }) => (port ? [Number(port)] : [80, 443])),
  );
  const standard = [...ports].every((port) => port === 80 || port === 443);
  if (standard) {
    return { hosts, ports: [] };
  }
  // Explicit ports open them to direct connections on Linux.
  return process.platform === "linux"
    ? { reason: CONFINEMENT_REASONS.ports }
    : { hosts, ports: [...ports] };
}

/** Installers belong to no family of package tools. */
function familyRemediationId(tool) {
  const family = Object.keys(PACKAGE_TOOL_FAMILIES).find((name) =>
    PACKAGE_TOOL_FAMILIES[name].includes(tool),
  );
  return TOOL_REMEDIATION_IDS[family || "other"];
}

function skip(found, reason) {
  return { result: skipTool(found, REMEDIATION.remediationId, reason) };
}

/**
 * Put a spawn under confinement.
 *
 * @param {Object} invoked The command, arguments and options as the caller
 *   gave them, which say what runs
 * @param {string} invoked.command
 * @param {string[]} [invoked.args]
 * @param {Object} spawned The same after a shell line was joined
 * @param {string} spawned.command
 * @param {string[]} [spawned.args]
 * @param {Object} spawned.options Spawn options with their environment
 * @returns {undefined|{result: Object}|{command: string, args: string[], options: Object, finish: Function}}
 *   Undefined to spawn as asked, `result` to return instead of spawning, or
 *   the spawn to make in its place with the function that reads its result
 */
export function confineSpawn(invoked, spawned) {
  const policy = currentPackagePolicy();
  if (!policy.registryOnly) {
    return undefined;
  }
  const { options } = spawned;
  const found = confinedInvocations(invoked.command, invoked.args, options);
  if (!found.length) {
    return undefined;
  }
  const [{ tool }] = found;
  const background = found.find(
    (item) => item.tool === "mvnd" || BACKGROUND_TOOLS.has(item.tool),
  );
  if (background) {
    return skip(background.tool, CONFINEMENT_REASONS.background);
  }
  const proxyless = found.find((item) => PROXYLESS_TOOLS.has(item.tool));
  if (proxyless) {
    return skip(proxyless.tool, CONFINEMENT_REASONS.proxy);
  }
  const targets = proxyTargets(policy.confinementHosts());
  const unsupported =
    targets.reason ||
    (process.platform !== "darwin" && process.platform !== "linux"
      ? CONFINEMENT_REASONS.platform
      : globalThis.Bun || globalThis.Deno
        ? CONFINEMENT_REASONS.runtime
        : options.input !== undefined
          ? CONFINEMENT_REASONS.input
          : undefined);
  if (unsupported) {
    return skip(tool, unsupported);
  }
  const cwd = resolve(String(options.cwd || process.cwd()));
  const shell = options.shell;
  const command = shell
    ? typeof shell === "string"
      ? shell
      : "/bin/sh"
    : spawned.command;
  const args = shell
    ? ["-c", [spawned.command, ...(spawned.args || [])].join(" ")]
    : spawned.args || [];
  if (!shell && !commandExists(command, options.env, cwd)) {
    const error = new Error(`spawn ${command} ENOENT`);
    error.code = "ENOENT";
    return { result: { status: null, signal: null, pid: 0, error } };
  }
  const reason = hostReason();
  if (reason) {
    return skip(tool, reason);
  }
  let dir;
  try {
    dir = mkdtempSync(join(tmpdir(), "cdxgen-confine-"));
  } catch {
    return skip(tool, CONFINEMENT_REASONS.unenforceable);
  }
  const report = join(dir, "report.json");
  const spec = {
    command,
    args,
    cwd,
    hosts: targets.hosts,
    ports: targets.ports,
    timeout: options.timeout,
    report,
  };
  return {
    command: process.execPath,
    args: [RUNNER, "run", JSON.stringify(spec)],
    options: {
      ...options,
      shell: false,
      // The helper ends the tool at its timeout, and itself soon after.
      ...(options.timeout ? { timeout: options.timeout + 15000 } : {}),
    },
    finish(result) {
      let outcome;
      try {
        outcome = JSON.parse(readFileSync(report, "utf-8"));
      } catch {
        outcome = undefined;
      }
      rmSync(dir, { recursive: true, force: true });
      if (outcome?.failed) {
        return skipTool(
          tool,
          REMEDIATION.remediationId,
          CONFINEMENT_REASONS.unenforceable,
        );
      }
      for (const host of outcome?.denied || []) {
        policy.recordRefused(host, "package-tool");
      }
      policy.recordTool(tool, "made-safe", familyRemediationId(tool));
      if (outcome?.timedOut) {
        const error = new Error(`spawn ${invoked.command} ETIMEDOUT`);
        error.code = "ETIMEDOUT";
        return { ...result, status: null, signal: "SIGTERM", error };
      }
      return result;
    },
  };
}
