import { readdirSync } from "node:fs";
import { basename, join } from "node:path";

import { readUserFileText } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { isMac, isWin } from "../core/paths.js";
import { parse as loadYaml } from "../core/yaml.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  agentOriginProperties,
  pluginRefFor,
  readBoundedJson,
  reduceMarketplaceSource,
} from "./agentOrigin.js";
import { mcpConfigParser } from "./mcpConfigParser.js";
import { sanitizeMcpRefToken } from "./mcpDiscovery.js";
import { tryBuildPurl } from "./purl.js";

/**
 * The state Claude Code keeps about installed plugins and marketplaces, read
 * from CLAUDE_CONFIG_DIR (default ~/.claude) and the managed settings
 * directories. Everything needed to decide a plugin's origin is on disk; no
 * network request is made and a remote source is recorded, not fetched.
 *
 * The files and their shapes are described in cdxgen/cdxgen#5072 with links to
 * the Claude Code plugin documentation. A malformed registry file is reported
 * through thoughtLog and skipped, never fatal.
 */

// Largest registry or marketplace file read. installed_plugins.json grows
// with the number of plugins only, so a few megabytes are generous.
const MAX_REGISTRY_JSON_BYTES = 8 * 1024 * 1024;

// Managed settings live in one directory per platform (managed settings
// documentation, code.claude.com/docs/en/managed-settings, pinned in
// cdxgen/cdxgen#5072). Only the running platform's directory is read, so a
// scan never mixes another platform's policy into the BOM.
const CLAUDE_MANAGED_DIRS = isWin
  ? ["C:\\Program Files\\ClaudeCode"]
  : isMac
    ? ["/Library/Application Support/ClaudeCode"]
    : ["/etc/claude-code"];

// Reserved marketplace names are refused unless the marketplace's source sits
// under github.com/anthropics (marketplace reference documentation,
// code.claude.com/docs/en/plugins/marketplace-reference). Only these two
// shapes are known; anything else is decided by its source alone.
const RESERVED_MARKETPLACE_NAMES = (name) =>
  name === "claude-plugins-official" || name.startsWith("anthropic-");

// Claude Code hook events (hooks reference). Events outside this list are
// recorded only as a count, so a crafted hooks.json cannot smuggle text into
// the BOM through an event name.
const CLAUDE_HOOK_EVENTS = new Set([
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

// Hook types (command, prompt, agent) and matcher characters that a plain
// tool selector uses. Anything else stays a count.
const CLAUDE_HOOK_TYPES = new Set(["command", "prompt", "agent"]);
const MATCHER_SAFE = /^[A-Za-z0-9_.:,|*-]{1,64}$/u;

function urnRef(...parts) {
  return `urn:agent:${parts.map((part) => sanitizeMcpRefToken(String(part))).join(":")}`;
}

function frontmatterName(raw) {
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
 * Read a text file of bounded size, or undefined.
 */
function readBoundedText(filePath, maxBytes = MAX_REGISTRY_JSON_BYTES) {
  try {
    const raw = readUserFileText(filePath, maxBytes);
    return typeof raw === "string" ? raw : undefined;
  } catch {
    return undefined;
  }
}

function listNames(dirPath) {
  try {
    return readdirSync(dirPath, { withFileTypes: true }).map(
      (entry) => entry.name,
    );
  } catch {
    return [];
  }
}

/**
 * The marketplace's own record: its source reduced to host and repository,
 * and the parsed listing of the plugins it offers.
 */
function readMarketplace(marketplacePath, marketplaceName, dirName) {
  const listingPath = join(
    marketplacePath,
    ".claude-plugin",
    "marketplace.json",
  );
  const listingRaw = readBoundedText(listingPath);
  let listing;
  if (listingRaw !== undefined) {
    try {
      listing = JSON.parse(listingRaw);
    } catch {
      thoughtLog(
        `Skipping an unreadable Claude Code marketplace listing for ${dirName}.`,
      );
      listing = undefined;
    }
  }
  return {
    name: dirName || marketplaceName,
    listingPath,
    listing:
      listing && typeof listing === "object" && !Array.isArray(listing)
        ? listing
        : undefined,
  };
}

/**
 * Decide a plugin entry's origin from its marketplace and the entry's source,
 * as cdxgen/cdxgen#5072 specifies. A marketplace whose source is the
 * vendor's own GitHub organisation is the vendor marketplace; a plugin entry
 * that lives in that repository is vendor content, and one whose entry
 * points at another repository, including the external_plugins folder, is
 * listed by the vendor but authored elsewhere.
 */
function classifyPluginEntry(marketplace, entrySource) {
  const marketplaceSource = marketplace.reducedSource;
  const owner = marketplaceSource?.startsWith("github:")
    ? marketplaceSource.slice("github:".length).split("/")[0]
    : undefined;
  const isVendor = owner === "anthropics";
  const reserved = RESERVED_MARKETPLACE_NAMES(marketplace.name);
  const relative =
    typeof entrySource === "string" &&
    (entrySource.startsWith("./") || entrySource.startsWith("../"));
  const external =
    typeof entrySource === "string" &&
    entrySource.replace(/^\.?\//u, "").startsWith("external_plugins/");
  const evidence = [AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD];
  if (reserved) {
    evidence.push(AGENT_ORIGIN_EVIDENCE.RESERVED_MARKETPLACE);
  }
  let origin;
  if (!isVendor) {
    origin = AGENT_ORIGINS.THIRD_PARTY_MARKETPLACE;
  } else if (relative && !external) {
    origin = AGENT_ORIGINS.VENDOR_MARKETPLACE;
  } else {
    origin = AGENT_ORIGINS.VENDOR_LISTED_THIRD_PARTY;
  }
  return { origin, evidence: evidence.join(","), marketplaceSource };
}

/**
 * A purl for a git-sourced entry that pins a 40-hex commit, as the plan
 * requires. Other sources have no pinned coordinate and get no purl; the
 * bom-ref stays a urn.
 */
function purlForEntrySource(entrySource) {
  if (!entrySource || typeof entrySource !== "object") {
    return undefined;
  }
  const sha = `${entrySource.sha ?? ""}`.toLowerCase();
  if (!/^[0-9a-f]{40}$/u.test(sha)) {
    return undefined;
  }
  const url = `${entrySource.url ?? ""}`;
  const githubMatch =
    /^https?:\/\/github\.com\/([^/]+)\/([^/#?]+?)(?:\.git)?(?:[/?#]|$)/iu.exec(
      url,
    );
  if (githubMatch) {
    return (
      tryBuildPurl({
        type: "github",
        namespace: githubMatch[1],
        name: githubMatch[2],
        version: sha,
        subpath: entrySource.path || undefined,
      }) || undefined
    );
  }
  return undefined;
}

/**
 * Read one installed plugin copy: its manifest, and the skills, agents,
 * commands, hooks, MCP servers and LSP servers it ships, each as a child
 * component of the plugin.
 */
function readPluginContents(installPath, record, options) {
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
    const childRecord = { ...record };
    components.push({
      "bom-ref": urnRef(
        "skill",
        record.marketplace || "",
        record.pluginName || "",
        name,
      ),
      name: frontmatterName(raw) || name,
      properties: [
        { name: "cdx:file:kind", value: "skill-file" },
        ...originPropertyList(childRecord),
      ],
      type: "file",
      version: undefined,
    });
    contentRefs.push(components[components.length - 1]["bom-ref"]);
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
      const childRecord = { ...record };
      components.push({
        "bom-ref": urnRef(
          kind,
          record.marketplace || "",
          record.pluginName || "",
          name,
        ),
        name: frontmatterName(raw) || basename(name, ".md"),
        properties: [
          { name: "cdx:file:kind", value: kind },
          ...originPropertyList(childRecord),
        ],
        type: "file",
        version: undefined,
      });
      contentRefs.push(components[components.length - 1]["bom-ref"]);
    }
  }

  // Hooks: event names, allowlisted types, matcher names and counts. The
  // command strings are never read into a property.
  const hooksPath = join(installPath, "hooks", "hooks.json");
  const hooksRaw = readBoundedText(hooksPath, 512 * 1024);
  if (hooksRaw !== undefined) {
    let hooksManifest;
    try {
      hooksManifest = JSON.parse(hooksRaw);
    } catch {
      hooksManifest = undefined;
    }
    const hookMap =
      hooksManifest?.hooks && typeof hooksManifest.hooks === "object"
        ? hooksManifest.hooks
        : hooksManifest && typeof hooksManifest === "object"
          ? hooksManifest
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
        if (CLAUDE_HOOK_EVENTS.has(eventName)) {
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
            if (CLAUDE_HOOK_TYPES.has(hookType)) {
              types.add(hookType);
            }
          }
        }
      }
    }
    const childRecord = { ...record };
    const hookProperties = [
      { name: "cdx:file:kind", value: "hook-file" },
      { name: "cdx:agent:hookCount", value: String(hookCount) },
      ...originPropertyList(childRecord),
    ];
    if (events.length) {
      hookProperties.push({
        name: "cdx:agent:hookEvents",
        value: [...new Set(events)].sort().join(","),
      });
    }
    if (matchers.length) {
      hookProperties.push({
        name: "cdx:agent:hookMatchers",
        value: [...new Set(matchers)].sort().join(","),
      });
    }
    if (types.size) {
      hookProperties.push({
        name: "cdx:agent:hookActionTypes",
        value: [...types].sort().join(","),
      });
    }
    components.push({
      "bom-ref": urnRef(
        "hooks",
        record.marketplace || "",
        record.pluginName || "",
        "hooks.json",
      ),
      name: "hooks.json",
      properties: hookProperties,
      type: "file",
      version: undefined,
    });
    contentRefs.push(components[components.length - 1]["bom-ref"]);
  }

  // MCP servers go through the same parser as a project .mcp.json, so the
  // argument and credential redaction of the project scan applies.
  const mcpPath = join(installPath, ".mcp.json");
  if (safeExistsSync(mcpPath)) {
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
      const childRecord = { ...record };
      const properties = [
        ...(service.properties || []).filter(
          (property) => !property.name.startsWith("cdx:agent:origin"),
        ),
        ...originPropertyList(childRecord),
      ];
      services.push({ ...service, properties });
      contentRefs.push(service["bom-ref"]);
    }
  }

  // LSP servers are counted; their commands stay out of the BOM.
  const lspServers = record.pluginManifest?.lspServers;
  if (
    lspServers &&
    typeof lspServers === "object" &&
    !Array.isArray(lspServers)
  ) {
    for (const [name] of Object.entries(lspServers)) {
      const childRecord = { ...record };
      components.push({
        "bom-ref": urnRef(
          "lsp",
          record.marketplace || "",
          record.pluginName || "",
          name,
        ),
        name,
        properties: [
          { name: "cdx:file:kind", value: "lsp-server" },
          ...originPropertyList(childRecord),
        ],
        type: "application",
        version: undefined,
      });
      contentRefs.push(components[components.length - 1]["bom-ref"]);
    }
  }

  return { components, services, contentRefs };
}

/**
 * The cdx:agent:* property list of an origin record, without reclassifying.
 */
function originPropertyList(record) {
  return agentOriginProperties(record);
}

/**
 * Read the managed policy facts of one platform location, as counts and
 * booleans. Marketplace names, server lists and rule patterns stay out of
 * the BOM.
 */
function readManagedPolicy(managedDirs, policy) {
  for (const managedDir of managedDirs) {
    const settingsFiles = [
      join(managedDir, "managed-settings.json"),
      ...listNames(join(managedDir, "managed-settings.d"))
        .filter((name) => name.endsWith(".json"))
        .map((name) => join(managedDir, "managed-settings.d", name)),
    ];
    for (const settingsPath of settingsFiles) {
      const settings = readBoundedJson(settingsPath);
      if (!settings) {
        continue;
      }
      if (settings.strictKnownMarketplaces) {
        policy["cdx:agent:strictKnownMarketplaces"] = "true";
        if (Array.isArray(settings.strictKnownMarketplaces)) {
          policy["cdx:agent:allowedMarketplaceCount"] = String(
            settings.strictKnownMarketplaces.length,
          );
        }
      }
      if (Array.isArray(settings.blockedMarketplaces)) {
        policy["cdx:agent:blockedMarketplaceCount"] = String(
          settings.blockedMarketplaces.length,
        );
      }
      if (settings.allowManagedMcpServersOnly) {
        policy["cdx:agent:managedMcpOnly"] = "true";
      }
    }
  }
}

/**
 * Read the Claude Code plugin and marketplace state into the shared harness
 * registry shape.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} Records keyed by install path, the components and
 *   services of every installed plugin, the dependency edges between
 *   marketplace, plugin and contents, and the managed policy facts.
 */
export function readClaudeCodeRegistry(harnessDirs, options = {}) {
  const claudeDir = harnessDirs.claudeDir;
  const pluginsDir = join(claudeDir, "plugins");
  const records = [];
  const components = [];
  const services = [];
  const dependencies = [];
  const policy = {};
  let installedCount = 0;

  // The managed policy is read even when the user has no plugin state yet:
  // a locked-down host can have both.
  readManagedPolicy(
    Array.isArray(options.claudeManagedDirs)
      ? options.claudeManagedDirs
      : Array.isArray(harnessDirs.claudeManagedDirs)
        ? harnessDirs.claudeManagedDirs
        : CLAUDE_MANAGED_DIRS,
    policy,
  );

  if (!safeExistsSync(pluginsDir)) {
    return {
      harness: "claude-code",
      records,
      components,
      services,
      dependencies,
      policy,
      counts: {},
    };
  }

  // 1. Known marketplaces.
  const knownMarketplaces = readBoundedJson(
    join(pluginsDir, "known_marketplaces.json"),
  );
  const marketplaces = new Map();
  if (knownMarketplaces) {
    for (const [name, entry] of Object.entries(knownMarketplaces)) {
      if (!entry || typeof entry !== "object") {
        continue;
      }
      const installLocation =
        `${entry.installLocation ?? ""}`.trim() ||
        join(pluginsDir, "marketplaces", name);
      const marketplace = readMarketplace(installLocation, name, name);
      marketplace.reducedSource = reduceMarketplaceSource(entry.source);
      marketplaces.set(name, marketplace);
      components.push({
        "bom-ref": urnRef("marketplace", "claude-code", name),
        name,
        properties: [
          { name: "cdx:agent:harness", value: "claude-code" },
          { name: "cdx:agent:marketplace", value: name },
          ...(marketplace.reducedSource
            ? [
                {
                  name: "cdx:agent:marketplaceSource",
                  value: marketplace.reducedSource,
                },
              ]
            : []),
        ],
        type: "application",
        version: undefined,
      });
    }
  } else if (safeExistsSync(join(pluginsDir, "known_marketplaces.json"))) {
    thoughtLog("Skipping a malformed Claude Code known_marketplaces.json.");
  }

  const listingEntryFor = (marketplaceName, pluginName) => {
    const marketplace = marketplaces.get(marketplaceName);
    const entries = Array.isArray(marketplace?.listing?.plugins)
      ? marketplace.listing.plugins
      : [];
    return entries.find((entry) => `${entry?.name ?? ""}` === pluginName);
  };

  // 2. Installed plugins.
  const installed = readBoundedJson(join(pluginsDir, "installed_plugins.json"));
  if (installed) {
    const pluginMap = installed.plugins;
    if (pluginMap && typeof pluginMap === "object") {
      for (const [key, entries] of Object.entries(pluginMap)) {
        if (!Array.isArray(entries)) {
          continue;
        }
        const atIndex = key.lastIndexOf("@");
        const pluginName = atIndex > 0 ? key.slice(0, atIndex) : key;
        const marketplaceName =
          atIndex > 0 ? key.slice(atIndex + 1) : undefined;
        for (const entry of entries) {
          if (!entry || typeof entry !== "object") {
            continue;
          }
          installedCount += 1;
          const installPath = `${entry.installPath ?? ""}`.trim();
          if (!installPath) {
            continue;
          }
          const marketplace = marketplaceName
            ? marketplaces.get(marketplaceName)
            : undefined;
          const listingEntry = marketplaceName
            ? listingEntryFor(marketplaceName, pluginName)
            : undefined;
          const classification = classifyPluginEntry(
            marketplace ?? { name: marketplaceName, reducedSource: undefined },
            listingEntry?.source,
          );
          // A managed install is placed by the organisation's settings, not
          // by the user, whatever marketplace it came from.
          const installScopeValue = `${entry.scope ?? ""}`.trim() || undefined;
          if (installScopeValue === "managed") {
            classification.origin = AGENT_ORIGINS.ADMIN;
          }
          const version =
            `${entry.version ?? ""}`.trim() ||
            `${listingEntry?.version ?? ""}`.trim() ||
            undefined;
          const record = {
            harness: ["claude-code"],
            pluginName,
            origin: classification.origin,
            installScope: installScopeValue,
            evidence: classification.evidence,
            marketplace: marketplaceName,
            marketplaceSource: classification.marketplaceSource,
            pluginRef: pluginRefFor(pluginName, marketplaceName),
            publisherDeclared: Boolean(
              listingEntry?.author || marketplace?.listing?.owner,
            ),
          };
          records.push({ pathPrefix: installPath, record });

          const purl = purlForEntrySource(listingEntry?.source);
          const authorName =
            typeof listingEntry?.author === "string"
              ? listingEntry.author
              : listingEntry?.author?.name;
          const ownerName = marketplace?.listing?.owner?.name;
          const pluginProperties = [
            ...originPropertyList(record),
            { name: "cdx:file:kind", value: "agent-plugin" },
          ];
          const component = {
            "bom-ref":
              purl ||
              urnRef(
                "plugin",
                marketplaceName || "",
                pluginName,
                version || "",
              ),
            name: pluginName,
            properties: pluginProperties,
            type: "application",
            version,
          };
          if (purl) {
            component.purl = purl;
          }
          if (ownerName) {
            component.supplier = { name: ownerName };
          }
          if (authorName) {
            component.authors = [{ name: authorName }];
          }
          const contents = readPluginContents(installPath, record, options);
          components.push(component, ...contents.components);
          services.push(...contents.services);
          const pluginRefOut = component["bom-ref"];
          if (marketplaceName && marketplaces.has(marketplaceName)) {
            dependencies.push({
              ref: urnRef("marketplace", "claude-code", marketplaceName),
              dependsOn: [pluginRefOut],
            });
          }
          if (contents.contentRefs.length) {
            dependencies.push({
              ref: pluginRefOut,
              dependsOn: contents.contentRefs.sort(),
            });
          }
        }
      }
    }
  } else if (safeExistsSync(join(pluginsDir, "installed_plugins.json"))) {
    thoughtLog("Skipping a malformed Claude Code installed_plugins.json.");
  }

  // 3. Built-in plugins recorded in the store.
  const storeDir = join(pluginsDir, "store");
  for (const name of listNames(storeDir)) {
    const builtinAt = name.indexOf("_builtin-");
    if (builtinAt <= 0 || !name.endsWith(".json")) {
      continue;
    }
    const pluginName = name.slice(0, builtinAt);
    const record = {
      harness: ["claude-code"],
      origin: AGENT_ORIGINS.BUNDLED,
      evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
    };
    components.push({
      "bom-ref": urnRef("bundled-plugin", "claude-code", pluginName),
      name: pluginName,
      properties: [
        { name: "cdx:file:kind", value: "agent-plugin" },
        ...originPropertyList(record),
      ],
      type: "application",
      version: undefined,
    });
  }

  // 4. Organisation-synced plugins. The directory segments under synced/ are
  // organisation and user identifiers and are never emitted.
  const syncedDir = join(pluginsDir, "synced");
  for (const orgDir of listNames(syncedDir)) {
    const orgPath = join(syncedDir, orgDir);
    for (const name of listNames(orgPath)) {
      const manifestPath = join(orgPath, name, ".claude-plugin", "plugin.json");
      const manifest = readBoundedJson(manifestPath, 512 * 1024);
      const pluginName = `${manifest?.name ?? ""}`.trim() || name;
      const record = {
        harness: ["claude-code"],
        origin: AGENT_ORIGINS.ORG_SYNCED,
        evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
        pluginRef: pluginRefFor(pluginName, "synced"),
      };
      components.push({
        "bom-ref": urnRef("synced-plugin", "claude-code", pluginName),
        name: pluginName,
        properties: [
          { name: "cdx:file:kind", value: "agent-plugin" },
          ...originPropertyList(record),
        ],
        type: "application",
        version: `${manifest?.version ?? ""}`.trim() || undefined,
      });
    }
  }

  return {
    harness: "claude-code",
    records,
    components,
    services,
    dependencies,
    policy,
    counts: { pluginCount: installedCount },
  };
}
