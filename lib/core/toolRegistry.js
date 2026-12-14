import { basename } from "node:path";

import { registerRunReset } from "./runState.js";

/**
 * Run-scoped registry of the external tools cdxgen actually executed, feeding
 * the `metadata.tools` section (issue #598). `safeSpawnSync` records a command
 * once the process has started, so a binary that is missing or a spawn that
 * was blocked never appears, and the stages that already know a tool's
 * version - such as the JVM tool resolution in pregen - enrich the entry; no
 * process is ever spawned just to learn a version.
 *
 * The registry is filled in as the run progresses and read once per BOM when
 * the metadata section is assembled. A run that spawns nothing external keeps
 * it empty, which is what keeps such BOMs byte-identical to the previous
 * behaviour. It is per-run state: a long-lived process such as the server
 * empties it between scans through {@link resetRunState}.
 *
 * @type {Map<string, {name: string, version: (string|undefined), command: string, cwd: (string|undefined)}>}
 */
const EXECUTED_TOOLS = new Map();

/**
 * Versions stages already resolved for a tool, keyed like EXECUTED_TOOLS. They
 * are applied only to tools that actually started, so provisioning a tool the
 * run then never invokes adds nothing to `metadata.tools`.
 *
 * @type {Map<string, string>}
 */
const KNOWN_VERSIONS = new Map();

/**
 * Interpreter and shell binaries that wrap the real work. They appear on
 * nearly every spawn, so recording them would drown the tools that actually
 * generated the BOM.
 *
 * @type {Set<string>}
 */
const WRAPPER_BASENAMES = new Set([
  "bash",
  "cmd",
  "cmd.exe",
  "node",
  "powershell",
  "powershell.exe",
  "pwsh",
  "sh",
  "zsh",
]);

/**
 * Commands cdxgen runs to learn about the machine it runs on rather than the
 * project, such as `ldd --version` choosing between the glibc and musl
 * plugin binaries. They did not help generate the BOM, so they are not tools
 * of it.
 *
 * @type {Set<string>}
 */
const HOST_PROBE_BASENAMES = new Set(["ldd"]);

/**
 * Strip a trailing Windows executable suffix from a binary name.
 *
 * @param {string} name Binary name
 * @returns {string} Name without a trailing `.exe`, `.bat`, or `.cmd`
 */
export function trimWindowsSuffix(name) {
  for (const suffix of [".exe", ".bat", ".cmd"]) {
    if (name.endsWith(suffix)) {
      return name.slice(0, -suffix.length);
    }
  }
  return name;
}

/**
 * Name a tool the way the registry keys it: the basename without a Windows
 * executable suffix, and without the `-cdxgen-<os>-<arch>` suffix of a
 * bundled cdxgen-plugins-bin helper, so `trivy-cdxgen-linux-amd64` is `trivy`
 * on every platform and matches its plugin manifest entry.
 *
 * @param {string} name Tool name as invoked (a bare name or a path)
 * @returns {string} Tool name
 */
export function toolNameOf(name) {
  const toolName = trimWindowsSuffix(basename(`${name}`.split("\\").join("/")));
  const pluginSuffixAt = toolName.lastIndexOf("-cdxgen-");
  if (
    pluginSuffixAt > 0 &&
    toolName.slice(pluginSuffixAt + "-cdxgen-".length).split("-").length === 2
  ) {
    return toolName.slice(0, pluginSuffixAt);
  }
  return toolName;
}

/**
 * Record an external tool cdxgen executed. The first version seen wins unless
 * it was unknown, so an enriched probe never overwrites a concrete version
 * with `undefined` and a later concrete version fills an earlier gap.
 *
 * @param {string} name Tool name as invoked (a bare name or a path)
 * @param {string|undefined} version Version when cheaply known
 * @param {{cwd: (string|undefined)}} [invocation] Where it was run, kept so a
 *   later stage can find a version from the executable or its wrapper
 */
export function recordExecutedTool(name, version, invocation) {
  if (typeof name !== "string" || !name) {
    return;
  }
  const toolName = toolNameOf(name);
  if (
    !toolName ||
    WRAPPER_BASENAMES.has(toolName) ||
    HOST_PROBE_BASENAMES.has(toolName)
  ) {
    return;
  }
  const key = toolName.toLowerCase();
  const existing = EXECUTED_TOOLS.get(key);
  if (!existing) {
    EXECUTED_TOOLS.set(key, {
      name: toolName,
      version: typeof version === "string" && version ? version : undefined,
      command: name,
      cwd: typeof invocation?.cwd === "string" ? invocation.cwd : undefined,
    });
    return;
  }
  if (typeof version === "string" && version && !existing.version) {
    existing.version = version;
  }
}

/**
 * Remember the version a stage already resolved for a tool, such as the JVM
 * build tool pregen provisioned. The version shows in `metadata.tools` only if
 * the tool is executed; the first version recorded wins.
 *
 * @param {string} name Tool name as it will be invoked (a bare name or a path)
 * @param {string} version Resolved version
 */
export function recordToolVersion(name, version) {
  if (typeof name !== "string" || !name) {
    return;
  }
  if (typeof version !== "string" || !version) {
    return;
  }
  const key = toolNameOf(name).toLowerCase();
  if (key && !KNOWN_VERSIONS.has(key)) {
    KNOWN_VERSIONS.set(key, version);
  }
}

/**
 * How a recorded tool was first invoked: the command as written and the
 * directory it ran in.
 *
 * @param {string} name Tool name as recorded
 * @returns {{command: string, cwd: (string|undefined)}|undefined}
 */
export function getExecutedToolInvocation(name) {
  const tool = EXECUTED_TOOLS.get(toolNameOf(`${name}`).toLowerCase());
  return tool && { command: tool.command, cwd: tool.cwd };
}

/**
 * Snapshot of the tools recorded so far, sorted by name so the assembled
 * `metadata.tools` diff stays stable between runs.
 *
 * @returns {Array<{name: string, version: (string|undefined)}>} Sorted tool records
 */
export function getExecutedTools() {
  return [...EXECUTED_TOOLS.entries()]
    .map(([key, tool]) => ({
      name: tool.name,
      version: tool.version || KNOWN_VERSIONS.get(key),
    }))
    .sort((a, b) =>
      a.name === b.name
        ? 0
        : a.name.toLowerCase() < b.name.toLowerCase()
          ? -1
          : 1,
    );
}

/**
 * Clear the registry. The server calls it between scans through the run-state
 * reset; tests call it directly.
 *
 * @returns {void}
 */
export function resetExecutedTools() {
  EXECUTED_TOOLS.clear();
  KNOWN_VERSIONS.clear();
}

registerRunReset("toolRegistry.executedTools", resetExecutedTools);
