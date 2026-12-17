import { join } from "node:path";

import { safeExistsSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { isMac, isWin } from "../core/paths.js";
import {
  applyDeclaredIdentity,
  declaredAuthorName,
  declaredName,
  installTag,
  isGithubOrgSource,
  isPathInside,
  listNames,
  originPropertyList,
  purlForGitSource,
  readMarketplaceListing,
  readPluginContents,
  urnRef,
  windowsMachineDir,
} from "./agentHarnessUtils.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  pluginRefFor,
  readBoundedJson,
  reduceMarketplaceSource,
} from "./agentOrigin.js";

/**
 * The state Claude Code keeps about installed plugins and marketplaces, read
 * from CLAUDE_CONFIG_DIR (default ~/.claude) and the managed settings
 * directories. Everything needed to decide a plugin's origin is on disk; no
 * network request is made and a remote source is recorded, not fetched.
 *
 * The files and their shapes are described in cdxgen/cdxgen#5072 with links
 * to the Claude Code plugin documentation. A malformed registry file is
 * reported through thoughtLog and skipped, never fatal.
 */

// Managed settings live in one directory per platform (managed settings
// documentation, code.claude.com/docs/en/managed-settings, pinned in
// cdxgen/cdxgen#5072). Only the running platform's directory is read, so a
// scan never mixes another platform's policy into the BOM.
function claudeManagedDirs() {
  if (isWin) {
    return [windowsMachineDir("ProgramFiles", "ClaudeCode")];
  }
  return [
    isMac ? "/Library/Application Support/ClaudeCode" : "/etc/claude-code",
  ];
}

// The marketplace names Claude Code reserves for Anthropic, as listed in the
// marketplace reference (code.claude.com/docs/en/plugins/marketplace-reference,
// "Reserved names"). The official, community and plugin directory names are
// refused unless the marketplace comes from a github or git source under
// github.com/anthropics/.
const RESERVED_MARKETPLACE_NAMES = new Set([
  "claude-code-marketplace",
  "claude-code-plugins",
  "claude-plugins-official",
  "anthropic-marketplace",
  "anthropic-plugins",
  "agent-skills",
  "anthropic-agent-skills",
  "life-sciences",
  "knowledge-work-plugins",
  "claude-for-legal",
  "claude-for-financial-services",
  "financial-services-plugins",
  "first-party-plugins",
  "claude-tag-plugins",
  "claude-community",
  "claude-plugins-community",
  "healthcare",
  "anthropic-plugin-directory",
  "claude-plugin-directory",
]);

// A marketplace name or plugin name the registry files may use as a path
// segment and a plugin id part (plugin id rules, marketplace reference).
const ID_PART = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;

/**
 * The marketplace's own record: its name and the parsed listing of the
 * plugins it offers.
 */
function readMarketplace(marketplacePath, dirName) {
  const { listing, listingPath } = readMarketplaceListing(
    marketplacePath,
    dirName,
    [[".claude-plugin", "marketplace.json"]],
  );
  return { name: dirName, listingPath, listing };
}

/**
 * Decide a plugin entry's origin from its marketplace and the entry's
 * source, as cdxgen/cdxgen#5072 specifies. A marketplace whose source is the
 * vendor's own GitHub organisation is the vendor marketplace; a plugin entry
 * that lives in that repository is vendor content, and one whose entry
 * points at another repository, including the external_plugins folder, is
 * listed by the vendor but authored elsewhere.
 */
function classifyPluginEntry(marketplace, entrySource) {
  const marketplaceSource = marketplace.reducedSource;
  const isVendor = isGithubOrgSource(marketplaceSource, "anthropics");
  const reserved = RESERVED_MARKETPLACE_NAMES.has(marketplace.name);
  const relative =
    typeof entrySource === "string" &&
    (entrySource.startsWith("./") || entrySource.startsWith("../"));
  const external =
    typeof entrySource === "string" &&
    entrySource.replace(/^\.?\//u, "").startsWith("external_plugins/");
  const evidence = [AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD];
  // A reserved name only counts when Anthropic's own source backs it; the
  // same name over a foreign source is the impersonation the reservation
  // exists to stop, and stays a third-party marketplace.
  if (reserved && isVendor) {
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
 * Read the managed policy facts of the platform locations, as counts and
 * booleans. Marketplace names, server lists and rule patterns stay out of
 * the BOM. Returns the plugin ids the managed settings enable, which decide
 * whether an install recorded with the `managed` scope is the
 * organisation's.
 */
function readManagedPolicy(managedDirs, policy) {
  // The plugin ids the managed settings enable, for the install check below.
  const enabledPlugins = new Set();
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
      if (
        settings.enabledPlugins &&
        typeof settings.enabledPlugins === "object" &&
        !Array.isArray(settings.enabledPlugins)
      ) {
        for (const [pluginId, enabled] of Object.entries(
          settings.enabledPlugins,
        )) {
          if (enabled === true) {
            enabledPlugins.add(pluginId);
          }
        }
      }
    }
  }
  return enabledPlugins;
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
  const managedDirs = Array.isArray(options.claudeManagedDirs)
    ? options.claudeManagedDirs
    : Array.isArray(harnessDirs.claudeManagedDirs)
      ? harnessDirs.claudeManagedDirs
      : claudeManagedDirs();
  const managedEnabledPlugins = readManagedPolicy(managedDirs, policy);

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

  // 1. Known marketplaces. The file is the user's to write, so a name that
  // is not a plain id part, or an install location outside the plugins
  // folder's marketplaces directory, drops the record.
  const marketplacesDir = join(pluginsDir, "marketplaces");
  const knownMarketplaces = readBoundedJson(
    join(pluginsDir, "known_marketplaces.json"),
  );
  const marketplaces = new Map();
  if (knownMarketplaces) {
    for (const [name, entry] of Object.entries(knownMarketplaces)) {
      if (!entry || typeof entry !== "object" || !ID_PART.test(name)) {
        continue;
      }
      const declaredLocation = `${entry.installLocation ?? ""}`.trim();
      const installLocation = declaredLocation || join(marketplacesDir, name);
      if (!isPathInside(installLocation, marketplacesDir)) {
        thoughtLog(
          `Dropping the Claude Code marketplace ${name}: its install location is outside the marketplaces folder.`,
        );
        continue;
      }
      const marketplace = readMarketplace(installLocation, name);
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

  // 2. Installed plugins. installed_plugins.json is the user's to write, so
  // an install path outside the plugins folder (or a managed plugin
  // directory) drops the record, and so does a repeat of one install.
  const installed = readBoundedJson(join(pluginsDir, "installed_plugins.json"));
  const seenInstalls = new Set();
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
          const inManagedDir = managedDirs.some((managedDir) =>
            isPathInside(installPath, managedDir),
          );
          if (!inManagedDir && !isPathInside(installPath, pluginsDir)) {
            thoughtLog(
              `Dropping an installed Claude Code plugin record: ${pluginName} is installed outside the plugins folder.`,
            );
            continue;
          }
          const installScopeValue = `${entry.scope ?? ""}`.trim() || undefined;
          const installKey = `${key}\u0000${installScopeValue ?? ""}\u0000${installPath}`;
          if (seenInstalls.has(installKey)) {
            continue;
          }
          seenInstalls.add(installKey);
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
          // A managed install is placed by the organisation, not the user.
          // The `managed` scope in the user-writable registry file does not
          // prove that: the install must sit in a managed plugin directory,
          // or the managed settings must enable the plugin.
          if (
            inManagedDir ||
            (installScopeValue === "managed" && managedEnabledPlugins.has(key))
          ) {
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
          };
          records.push({ pathPrefix: installPath, record });

          const purl = purlForGitSource(listingEntry?.source);
          const component = {
            "bom-ref":
              purl ||
              urnRef(
                "plugin",
                marketplaceName || "",
                pluginName,
                version || "",
                installScopeValue || "",
                installTag(installPath, installScopeValue),
              ),
            name: pluginName,
            properties: [
              ...originPropertyList(record),
              { name: "cdx:file:kind", value: "agent-plugin" },
            ],
            type: "application",
            version,
          };
          if (purl) {
            component.purl = purl;
          }
          applyDeclaredIdentity(component, record, {
            ownerName: declaredName(marketplace?.listing?.owner?.name),
            authorName: declaredAuthorName(listingEntry?.author),
          });
          const manifest = readBoundedJson(
            join(installPath, ".claude-plugin", "plugin.json"),
            512 * 1024,
          );
          const contents = readPluginContents(installPath, record, options, {
            lspServers: manifest?.lspServers,
          });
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
      pluginName,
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
  for (const orgDir of listNames(syncedDir, { dirsOnly: true })) {
    const orgPath = join(syncedDir, orgDir);
    for (const name of listNames(orgPath, { dirsOnly: true })) {
      const manifestPath = join(orgPath, name, ".claude-plugin", "plugin.json");
      const manifest = readBoundedJson(manifestPath, 512 * 1024);
      const pluginName = `${manifest?.name ?? ""}`.trim() || name;
      const record = {
        harness: ["claude-code"],
        pluginName,
        origin: AGENT_ORIGINS.ORG_SYNCED,
        evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
        pluginRef: pluginRefFor(pluginName, "synced"),
      };
      components.push({
        "bom-ref": urnRef(
          "synced-plugin",
          "claude-code",
          pluginName,
          installTag(orgDir, name),
        ),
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
