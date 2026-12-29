/**
 * Options of the tracebom command.
 */
import { DEFAULT_CDX_SPEC_VERSION } from "../../inventory/bomUtils.js";
import {
  DEFAULT_TRACE_MAX_MEMORY_MB,
  DEFAULT_TRACE_MAX_PROCESSES,
  DEFAULT_TRACE_TIMEOUT_MS,
} from "../../inventory/traceRunner.js";
import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the tracebom command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function tracebomOptions() {
  return {
    cmd: {
      description:
        "Command to execute and trace for dynamic library SBOM generation.",
      type: "string",
      topic: "tracing",
    },
    "working-dir": {
      alias: "d",
      description: "Working directory for the traced process.",
      type: "string",
      topic: "tracing",
    },
    output: {
      alias: "o",
      description: "Output SBOM file path.",
      default: "bom.json",
      type: "string",
      topic: "output",
    },
    "spec-version": {
      description: "CycloneDX specification version.",
      default: DEFAULT_CDX_SPEC_VERSION,
      type: "number",
      topic: "output",
    },
    "project-name": {
      description: "Override component name.",
      type: "string",
      topic: "output",
    },
    "project-version": {
      description: "Override component version.",
      type: "string",
      topic: "output",
    },
    "read-paths": {
      description:
        "Comma-separated extra filesystem read paths for the sandbox.",
      type: "string",
      topic: "tracing",
    },
    "write-paths": {
      description:
        "Comma-separated sandbox write paths (overrides default of OS tmpdir).",
      type: "string",
      topic: "tracing",
    },
    // These limits and the timeout have no yargs default: a policy replaces a
    // default, but not a value the user gave.
    "max-memory": {
      description: `Max memory MB for sandbox. Defaults to ${DEFAULT_TRACE_MAX_MEMORY_MB}, except under --strict, which applies no default. 0 requests no limit.`,
      type: "number",
      topic: "tracing",
    },
    "max-processes": {
      description: `Max process count for sandbox. Defaults to ${DEFAULT_TRACE_MAX_PROCESSES}, except under --strict, which applies no default. 0 requests no limit.`,
      type: "number",
      topic: "tracing",
    },
    timeout: {
      description: `Trace timeout in milliseconds. Defaults to ${DEFAULT_TRACE_TIMEOUT_MS}.`,
      type: "number",
      topic: "tracing",
    },
    "disable-network": {
      description:
        "Disable network inside sandbox. This is the default, unless --trace-http-urls, --proxy-egress or --allow-host is set.",
      type: "boolean",
      topic: "tracing",
    },
    "trace-http-urls": {
      description:
        "Enable eBPF-based HTTP URL tracing (Linux only, kernel >= 5.8). Requires CAP_BPF.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "trace-period": {
      description:
        "Stop tracing after N seconds (for long-running or persistent commands).",
      type: "number",
      topic: "tracing",
    },
    "max-cpu": {
      description:
        "Max CPU cores as fractional number (e.g. 0.5 for half a core).",
      type: "number",
      topic: "tracing",
    },
    "allow-envs": {
      description:
        "Comma-separated list of host environment variables allowed to pass through the sandbox.",
      type: "string",
      topic: "tracing",
    },
    "allow-hidden": {
      description: "Allow reading and writing to hidden files and directories.",
      default: true,
      type: "boolean",
      topic: "tracing",
    },
    "allow-listen": {
      description:
        "Comma-separated IP addresses or ip:port strings to allow the sandboxed process to bind/listen to.",
      type: "string",
      topic: "tracing",
    },
    "crypto-probe-mode": {
      description:
        "Crypto tracing depth: tls-only, or operations to also record digest and cipher calls, including those a TLS library makes by itself (Linux only).",
      default: "tls-only",
      choices: ["tls-only", "operations"],
      type: "string",
      topic: "tracing",
    },
    diff: {
      description:
        "Enable filesystem mutation diffing (tracks created/modified/deleted files).",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    strict: {
      description: "Treat sandbox setup warnings as hard errors.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "allow-host": {
      description:
        "Comma-separated hostnames to allow network access to. Every other host stays blocked: egress goes through --proxy-egress unless another network option is set.",
      type: "string",
      topic: "tracing",
    },
    "allow-port": {
      description: "Comma-separated TCP ports to allow network access to.",
      type: "string",
      topic: "tracing",
    },
    "allow-url": {
      description:
        "Comma-separated URL allow rules for fine-grained HTTP access control (Linux only, requires --trace-http-urls).",
      type: "string",
      topic: "tracing",
    },
    "block-fork": {
      description: "Prevent the traced process from forking new processes.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "trace-exec": {
      description: "Log every child process spawned by the traced command.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "allow-exec": {
      description:
        "Comma-separated list of executables the traced command is allowed to run.",
      type: "string",
      topic: "tracing",
    },
    "block-exec": {
      description: "Comma-separated list of executables to block from running.",
      type: "string",
      topic: "tracing",
    },
    "trace-crypto": {
      description:
        "Trace cryptographic libraries and TLS parameters: eBPF on Linux, crypto DLLs on Windows (elevated prompt), and TLS handshakes through --proxy-egress on every platform.",
      default: true,
      type: "boolean",
      topic: "tracing",
    },
    "proxy-egress": {
      description:
        "Route all outbound traffic through safer-exec's hostname-pinning egress proxy. Only --allow-host (and --allow-url) hosts are reachable; allowed and denied targets are recorded as services. Enables the network. This is the default when --allow-host is set without --disable-network, --trace-http-urls or --sandbox-dry-run.",
      type: "boolean",
      topic: "tracing",
    },
    "allow-loopback": {
      description: "Allow the traced process to connect to loopback addresses.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "sandbox-dry-run": {
      description:
        "Deny every filesystem write and network connection and record the attempted operations as counts in the BOM metadata.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    policy: {
      description:
        "Apply a named safer-exec ecosystem policy (for example npm, pnpm, pypi, uv, maven, cargo, gomod, nuget) before the other sandbox options.",
      type: "string",
      topic: "tracing",
    },
    "policy-file": {
      description: "Apply a safer-exec JSON policy file.",
      type: "string",
      topic: "tracing",
    },
    "block-interpreters": {
      description:
        "Block interpreters that carry sandbox or task-port exemptions (macOS only).",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "deny-persistence-writes": {
      description:
        "Deny writes to auto-execution and persistence locations such as LaunchAgents, shell rc files and cron directories. Paths in --write-paths stay writable.",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "private-tmp": {
      description:
        "Give the traced process private /tmp and /var/tmp mounts (Linux only).",
      default: false,
      type: "boolean",
      topic: "tracing",
    },
    "protect-home": {
      description: "Isolate $HOME inside the sandbox (Linux only).",
      choices: ["off", "read-only", "tmpfs"],
      default: "off",
      type: "string",
      topic: "tracing",
    },
    print: {
      description: "Print BOM to stdout.",
      default: false,
      type: "boolean",
      topic: "output",
    },
    ...consoleOptions(),
    help: {
      alias: "h",
      description: "Show help",
      type: "boolean",
      topic: "general",
    },
  };
}
