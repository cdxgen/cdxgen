import { readdirSync } from "node:fs";
import { basename, join } from "node:path";

import { readUserFileText } from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";
import { parse as loadYaml } from "../core/yaml.js";
import { agentOriginProperties } from "./agentOrigin.js";
import { mcpConfigParser } from "./mcpConfigParser.js";
import { sanitizeMcpRefToken } from "./mcpDiscovery.js";

/**
 * Helpers shared by the harness registry readers: bounded reads, the bom-ref
 * and child-component shapes of a plugin's contents, and the hook manifest
 * reading that keeps command strings out of the BOM.
 */

// Largest registry or content file read. Registry files grow with the number
// of plugins only, so a few megabytes are generous.
export const MAX_REGISTRY_JSON_BYTES = 8 * 1024 * 1024;

/**
 * Read a text file of bounded size, or undefined.
 *
 * @param {string} filePath Absolute path
 * @param {number} [maxBytes] Size limit
 * @returns {string|undefined} File text
 */
export function readBoundedText(filePath, maxBytes = MAX_REGISTRY_JSON_BYTES) {
  try {
    const raw = readUserFileText(filePath, maxBytes);
    return typeof raw === "string" ? raw : undefined;
  } catch {
    return undefined;
  }
}

/**
 * List the entries of a directory, or an empty list when it is missing or
 * unreadable.
 *
 * @param {string} dirPath Directory to list
 * @returns {string[]} Entry names
 */
export function listNames(dirPath) {
  try {
    return readdirSync(dirPath, { withFileTypes: true }).map(
      (entry) => entry.name,
    );
  } catch {
    return [];
  }
}

/**
 * A urn bom-ref with every part reduced to a safe token.
 *
 * @param {...string} parts Reference parts
 * @returns {string} The bom-ref
 */
export function urnRef(...parts) {
  return `urn:agent:${parts
    .map((part) => sanitizeMcpRefToken(String(part)))
    .join(":")}`;
}

/**
 * The `name` of a SKILL.md or agent markdown frontmatter.
 *
 * @param {string} raw File text
 * @returns {string|undefined} The name, or undefined
 */
export function frontmatterName(raw) {
  const text = `${raw || ""}`.trim();
  const match = text.match(/^---[ \t]*\r?\n([\s\S]*?)\n---/u);
  if (!match) {
    return undefined;
  }
  try {
    const metadata = loadYaml(match[1]);
    const name = `${metadata?.name ?? ""}`.trim();
    return name || undefined;
  } catch {
    return undefined;
  }
}

/**
 * The cdx:agent:* property list of an origin record.
 *
 * @param {Object} record Origin record
 * @returns {Object[]} Properties
 */
export function originPropertyList(record) {
  return agentOriginProperties(record);
}

// Hook event names of the Claude Code and Codex hook schema, kept as an
// allowlist so a crafted hooks.json cannot smuggle text into the BOM through
// an event name. Codex shares the Claude Code hook events; an unknown event
// is counted, not copied.
const HOOK_EVENTS = new Set([
  "PreToolUse",
  "PostToolUse",
  "UserPromptSubmit",
  "Notification",
  "Stop",
  "SubagentStop",
  "PreCompact",
  "SessionStart",
  "SessionEnd",
]);

// Hook types and the matcher characters a plain tool selector uses. Anything
// else stays a count.
const HOOK_TYPES = new Set(["command", "prompt", "agent"]);
const MATCHER_SAFE = /^[A-Za-z0-9_.:,|*-]{1,64}$/u;

/**
 * Summarize a hooks.json manifest into the properties a hook file component
 * carries: counts, allowlisted event names, plain tool-name matchers and
 * allowlisted hook types. The command strings are never read into a
 * property.
 *
 * @param {string} raw hooks.json text
 * @returns {Object[]} Property list without the origin properties
 */
export function hookSummaryProperties(raw) {
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch {
    return [
      { name: "cdx:file:kind", value: "hook-file" },
      { name: "cdx:agent:hookCount", value: "0" },
    ];
  }
  const hookMap =
    manifest?.hooks && typeof manifest.hooks === "object"
      ? manifest.hooks
      : manifest && typeof manifest === "object"
        ? manifest
        : undefined;
  const events = [];
  const matchers = [];
  const types = new Set();
  let hookCount = 0;
  if (hookMap && typeof hookMap === "object") {
    for (const [eventName, entries] of Object.entries(hookMap)) {
      if (!Array.isArray(entries)) {
        continue;
      }
      if (HOOK_EVENTS.has(eventName)) {
        events.push(eventName);
      }
      for (const entry of entries) {
        if (!entry || typeof entry !== "object") {
          continue;
        }
        hookCount += 1;
        const matcher = `${entry.matcher ?? ""}`.trim();
        if (matcher && MATCHER_SAFE.test(matcher)) {
          matchers.push(matcher);
        }
        for (const hook of Array.isArray(entry.hooks) ? entry.hooks : []) {
          const hookType = `${hook?.type ?? ""}`.toLowerCase();
          if (HOOK_TYPES.has(hookType)) {
            types.add(hookType);
          }
        }
      }
    }
  }
  const properties = [
    { name: "cdx:file:kind", value: "hook-file" },
    { name: "cdx:agent:hookCount", value: String(hookCount) },
  ];
  if (events.length) {
    properties.push({
      name: "cdx:agent:hookEvents",
      value: [...new Set(events)].sort().join(","),
    });
  }
  if (matchers.length) {
    properties.push({
      name: "cdx:agent:hookMatchers",
      value: [...new Set(matchers)].sort().join(","),
    });
  }
  if (types.size) {
    properties.push({
      name: "cdx:agent:hookActionTypes",
      value: [...types].sort().join(","),
    });
  }
  return properties;
}

/**
 * Read one installed plugin copy: the skills, agents, commands, hooks, MCP
 * servers and apps it ships, each as a child component of the plugin, and
 * the refs that hang them from it. MCP servers go through the same parser as
 * a project .mcp.json, so the argument and credential redaction of the
 * project scan applies.
 *
 * @param {string} installPath Installed copy of the plugin
 * @param {Object} record The plugin's origin record, carried onto every
 *   child
 * @param {Object} options Scan options, passed to the MCP parser
 * @param {Object} [shapes] What this harness's plugins can ship
 * @param {Object} [shapes.lspServers] LSP server map from the plugin
 *   manifest, counted without their commands
 * @param {boolean} [shapes.apps] Whether to read `.app.json` app manifests
 * @returns {{ components: Object[], services: Object[], contentRefs: string[] }}
 *   The plugin's children
 */
export function readPluginContents(installPath, record, options, shapes = {}) {
  const components = [];
  const services = [];
  const contentRefs = [];

  // Skills.
  const skillsDir = join(installPath, "skills");
  for (const name of listNames(skillsDir)) {
    const skillFile = join(skillsDir, name, "SKILL.md");
    const raw = readBoundedText(skillFile, 512 * 1024);
    if (raw === undefined) {
      continue;
    }
    const ref = urnRef(
      "skill",
      record.marketplace || "",
      record.pluginName || "",
      name,
    );
    components.push({
      "bom-ref": ref,
      name: frontmatterName(raw) || name,
      properties: [
        { name: "cdx:file:kind", value: "skill-file" },
        ...originPropertyList(record),
      ],
      type: "file",
      version: undefined,
    });
    contentRefs.push(ref);
  }

  // Subagents and commands.
  for (const [dirName, kind] of [
    ["agents", "agent-definition"],
    ["commands", "custom-command"],
  ]) {
    const dirPath = join(installPath, dirName);
    for (const name of listNames(dirPath)) {
      if (!name.endsWith(".md")) {
        continue;
      }
      const raw = readBoundedText(join(dirPath, name), 512 * 1024);
      if (raw === undefined) {
        continue;
      }
      const ref = urnRef(
        kind,
        record.marketplace || "",
        record.pluginName || "",
        name,
      );
      components.push({
        "bom-ref": ref,
        name: frontmatterName(raw) || basename(name, ".md"),
        properties: [
          { name: "cdx:file:kind", value: kind },
          ...originPropertyList(record),
        ],
        type: "file",
        version: undefined,
      });
      contentRefs.push(ref);
    }
  }

  // Hooks.
  const hooksPath = join(installPath, "hooks", "hooks.json");
  const hooksRaw = readBoundedText(hooksPath, 512 * 1024);
  if (hooksRaw !== undefined) {
    const ref = urnRef(
      "hooks",
      record.marketplace || "",
      record.pluginName || "",
      "hooks.json",
    );
    components.push({
      "bom-ref": ref,
      name: "hooks.json",
      properties: [
        ...hookSummaryProperties(hooksRaw),
        ...originPropertyList(record),
      ],
      type: "file",
      version: undefined,
    });
    contentRefs.push(ref);
  }

  // MCP servers.
  const mcpPath = join(installPath, ".mcp.json");
  let parsed;
  try {
    parsed = mcpConfigParser.parse([mcpPath], options, {
      rootDir: installPath,
    });
  } catch (err) {
    thoughtLog(
      `Skipping an unreadable plugin MCP config: ${err?.message || err}`,
    );
    parsed = undefined;
  }
  for (const service of parsed?.services || []) {
    const properties = [
      ...(service.properties || []).filter(
        (property) => !property.name.startsWith("cdx:agent:origin"),
      ),
      ...originPropertyList(record),
    ];
    services.push({ ...service, properties });
    contentRefs.push(service["bom-ref"]);
  }

  // Apps, where the harness ships them (Codex `.app.json`).
  if (shapes.apps) {
    const appPath = join(installPath, ".app.json");
    const appRaw = readBoundedText(appPath, 512 * 1024);
    if (appRaw !== undefined) {
      let app;
      try {
        app = JSON.parse(appRaw);
      } catch {
        app = undefined;
      }
      const appName = `${app?.name ?? ""}`.trim() || record.pluginName || "app";
      const ref = urnRef(
        "app",
        record.marketplace || "",
        record.pluginName || "",
        appName,
      );
      components.push({
        "bom-ref": ref,
        name: appName,
        properties: [
          { name: "cdx:file:kind", value: "app" },
          ...originPropertyList(record),
        ],
        type: "application",
        version: `${app?.version ?? ""}`.trim() || undefined,
      });
      contentRefs.push(ref);
    }
  }

  // LSP servers are counted; their commands stay out of the BOM.
  const lspServers = shapes.lspServers;
  if (
    lspServers &&
    typeof lspServers === "object" &&
    !Array.isArray(lspServers)
  ) {
    for (const name of Object.keys(lspServers)) {
      const ref = urnRef(
        "lsp",
        record.marketplace || "",
        record.pluginName || "",
        name,
      );
      components.push({
        "bom-ref": ref,
        name,
        properties: [
          { name: "cdx:file:kind", value: "lsp-server" },
          ...originPropertyList(record),
        ],
        type: "application",
        version: undefined,
      });
      contentRefs.push(ref);
    }
  }

  return { components, services, contentRefs };
}
