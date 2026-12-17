import { join } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { safeExistsSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { isWin } from "../core/paths.js";
import { parseToml } from "../core/toml.js";
import {
  frontmatterName,
  installTag,
  isGithubOrgSource,
  listNames,
  npmPurl,
  originPropertyList,
  purlForSource,
  readBoundedText,
  readMarketplaceListing,
  readPluginContents,
  urnRef,
} from "./agentHarnessUtils.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  classifyAgentArtifactOrigin,
  pluginRefFor,
  readBoundedJson,
  readCodexSystemSkillsFingerprint,
  reduceMarketplaceSource,
  skillContentHashProperties,
} from "./agentOrigin.js";

/**
 * The state Codex keeps about bundled, admin and plugin skills and about its
 * managed configuration, read from CODEX_HOME (default ~/.codex), the system
 * configuration directory, and the plugin cache.
 *
 * The layouts come from the pinned Codex sources named in cdxgen/cdxgen#5073:
 * skill scopes from codex-rs/ext/skills/src/host_roots.rs, the bundled
 * system skills and their marker from codex-rs/skills/src/lib.rs, the plugin
 * cache layout from codex-rs/core-plugins/src/script_attribution.rs, the
 * reserved marketplace names from the plugin sources, and the managed
 * configuration keys from the Codex managed configuration documentation. A
 * malformed file is reported through thoughtLog and skipped, never fatal.
 */

// The marketplaces only OpenAI names (utils/plugins/src/lib.rs L20,
// cli/src/plugin_cmd.rs L57-L58, core-plugins/src/lib.rs L47-L56,
// plugin-materialization/src/remote.rs L37, pinned in cdxgen/cdxgen#5073).
const CODEX_RESERVED_MARKETPLACES = new Set([
  "openai-bundled",
  "openai-bundled-alpha",
  "openai-primary-runtime",
  "openai-curated",
  "openai-api-curated",
  "openai-curated-remote",
]);

// The bundled marketplaces live in .tmp/bundled-marketplaces and the
// user-added ones in .tmp/marketplaces (cli/src/plugin_cmd.rs L1145,
// core-plugins/src/installed_marketplaces.rs L12, pinned in
// cdxgen/cdxgen#5073).

// Marker of the embedded system skills tree. Its content is a 16-hex
// fingerprint (Rust DefaultHasher over paths and contents, salt v1); it is
// emitted only when it matches that shape.
const SYSTEM_SKILLS_MARKER = ".codex-system-skills.marker";

function readCodexToml(filePath) {
  const raw = readBoundedText(filePath, 4 * 1024 * 1024);
  if (raw === undefined) {
    return undefined;
  }
  try {
    const parsed = parseToml(raw);
    return parsed && typeof parsed === "object" ? parsed : undefined;
  } catch {
    thoughtLog(`Skipping an unreadable Codex config file: ${filePath}.`);
    return undefined;
  }
}

/**
 * The system config directory per platform. The POSIX location is documented
 * (config/src/loader/mod.rs L155, L874); the Windows requirements.toml lives
 * under %ProgramData%\OpenAI\Codex (managed configuration documentation,
 * pinned in cdxgen/cdxgen#5073). No Windows path is documented for admin
 * skills, so only the requirements and managed config files are read there.
 */
function codexManagedDirs() {
  if (isWin) {
    const programData =
      readEnvironmentVariable("ProgramData") || "C:\\ProgramData";
    return [join(programData, "OpenAI", "Codex")];
  }
  return ["/etc/codex"];
}

/**
 * Read one marketplace directory: the listing under .agents/plugins or
 * .claude-plugin, and the source reduced to host and repository.
 */
function readCodexMarketplace(marketplacePath, name) {
  const { listing } = readMarketplaceListing(marketplacePath, name, [
    [".agents", "plugins", "marketplace.json"],
    [".claude-plugin", "marketplace.json"],
    ["marketplace.json"],
  ]);
  return {
    name,
    listing,
    reducedSource: reduceMarketplaceSource(
      listing?.source ?? listing?.meta?.source,
    ),
  };
}

function listingEntryFor(marketplace, pluginName) {
  const entries = Array.isArray(marketplace?.listing?.plugins)
    ? marketplace.listing.plugins
    : [];
  return entries.find((entry) => `${entry?.name ?? ""}` === pluginName);
}

/**
 * Whether a reserved OpenAI marketplace name is backed: the marketplace is
 * one of the bundled set Codex materialises itself, or its source is a
 * repository of the vendor's GitHub organisation. A user-added marketplace
 * that borrows a reserved name through its directory name is not.
 */
function isVendorMarketplace(marketplaceName, marketplace) {
  if (!CODEX_RESERVED_MARKETPLACES.has(marketplaceName) || !marketplace) {
    return false;
  }
  return (
    marketplace.kind === "bundled" ||
    isGithubOrgSource(marketplace.reducedSource, "openai")
  );
}

/**
 * Decide a cached plugin's origin from its marketplace name, the marketplace
 * record and the version directory, as cdxgen/cdxgen#5073 specifies. A
 * `local` version is an unpackaged local plugin; a reserved OpenAI
 * marketplace that is bundled or sourced from the vendor is the vendor's,
 * with entries pointing at another repository recorded as listed by the
 * vendor but authored elsewhere.
 */
function classifyCodexPlugin(marketplaceName, marketplace, version) {
  if (`${version}`.toLowerCase() === "local") {
    return {
      origin: AGENT_ORIGINS.USER_LOCAL,
      installScope: "local",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      marketplaceSource: undefined,
    };
  }
  const vendor = isVendorMarketplace(marketplaceName, marketplace);
  const evidence = [AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD];
  if (vendor) {
    evidence.push(AGENT_ORIGIN_EVIDENCE.RESERVED_MARKETPLACE);
  }
  return {
    origin: vendor
      ? AGENT_ORIGINS.VENDOR_MARKETPLACE
      : AGENT_ORIGINS.THIRD_PARTY_MARKETPLACE,
    installScope: "user",
    evidence: evidence.join(","),
    marketplaceSource: marketplace?.reducedSource,
  };
}

/**
 * Decide the origin of one plugin entry of a marketplace listing, when the
 * listing is available: an entry whose source is relative lives in the
 * vendor's repository, and one that points at another repository is listed
 * by the vendor but authored elsewhere.
 */
function refineByEntrySource(record, marketplace, pluginName) {
  const entry = listingEntryFor(marketplace, pluginName);
  if (!entry || record.origin !== AGENT_ORIGINS.VENDOR_MARKETPLACE) {
    return record;
  }
  const source = entry.source;
  const relative =
    typeof source === "string" &&
    (source.startsWith("./") || source.startsWith("../"));
  if (typeof source === "object" && source !== null) {
    return {
      ...record,
      origin: AGENT_ORIGINS.VENDOR_LISTED_THIRD_PARTY,
      purlSource: source,
    };
  }
  if (!relative) {
    return {
      ...record,
      origin: AGENT_ORIGINS.VENDOR_LISTED_THIRD_PARTY,
      purlSource: source,
    };
  }
  return { ...record, purlSource: undefined };
}

// An occurrence for a skill component. Absolute paths belong in
// evidence.occurrences, as with the osquery rows.
function buildOccurrence(skillFile) {
  return { occurrences: [{ location: skillFile }] };
}

/**
 * Read the Codex state into the shared harness registry shape: the bundled
 * system skills with their marker fingerprint, the admin skills, the user
 * skills of $CODEX_HOME, the cached plugins with their marketplaces, and the
 * managed policy facts.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export function readCodexRegistry(harnessDirs, options = {}) {
  const codexDir = harnessDirs.codexDir;
  const home = harnessDirs.home;
  const records = [];
  const components = [];
  const services = [];
  const dependencies = [];
  const policy = {};
  let bundledSkillCount = 0;
  let pluginCount = 0;

  // 1. Bundled system skills, and the marker fingerprint that dates them. A
  // skill under .system is bundled only when the marker holds a valid
  // fingerprint: without one the folder is just a path, and anything in it,
  // a planted skill included, is reported with an unknown origin.
  const systemDir = join(codexDir, "skills", ".system");
  const markerPath = join(systemDir, SYSTEM_SKILLS_MARKER);
  const markerRaw = readCodexSystemSkillsFingerprint(markerPath);
  const markerValid = Boolean(markerRaw);
  if (markerValid) {
    policy["cdx:codex:systemSkillsFingerprint"] = markerRaw;
  }
  for (const name of listNames(systemDir, { dirsOnly: true })) {
    if (name.startsWith(".")) {
      continue;
    }
    const skillFile = join(systemDir, name, "SKILL.md");
    const raw = readBoundedText(skillFile, 512 * 1024);
    if (raw === undefined) {
      continue;
    }
    if (!markerValid) {
      const record = {
        harness: ["codex"],
        pluginName: name,
        origin: AGENT_ORIGINS.UNKNOWN,
        installScope: "system",
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      components.push({
        "bom-ref": urnRef("system-skill", "codex", name),
        name: frontmatterName(raw) || name,
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          ...originPropertyList(record),
          ...skillContentHashProperties(skillFile),
        ],
        type: "file",
        version: undefined,
        evidence: buildOccurrence(skillFile),
      });
      continue;
    }
    bundledSkillCount += 1;
    // The shared classifier keeps the marker evidence and compares the
    // skill with the installed Codex binary, so a skill the binary carries
    // is verified and a planted one is flagged.
    const classified = classifyAgentArtifactOrigin(skillFile, {
      scanKind: "host",
      homeDir: home,
      harnessDirs,
    });
    const record = {
      harness: ["codex"],
      pluginName: name,
      origin: classified.origin || AGENT_ORIGINS.BUNDLED,
      installScope: classified.installScope || "system",
      evidence: classified.evidence || AGENT_ORIGIN_EVIDENCE.MARKER_FILE,
      verifiedAgainst: classified.verifiedAgainst,
      bundledMismatch: classified.bundledMismatch,
    };
    components.push({
      "bom-ref": urnRef("bundled-skill", "codex", name),
      name: frontmatterName(raw) || name,
      properties: [
        { name: "cdx:file:kind", value: "skill-file" },
        ...originPropertyList(record),
        ...skillContentHashProperties(skillFile),
      ],
      type: "file",
      version: undefined,
      evidence: buildOccurrence(skillFile),
    });
  }

  // 2. Admin skills from the system configuration folder. No Windows path is
  // documented for them, so on Windows only the managed config files below
  // are read.
  const adminSkillsDir =
    harnessDirs.codexAdminSkillsDir ||
    (isWin ? undefined : join("/etc", "codex", "skills"));
  if (adminSkillsDir && safeExistsSync(adminSkillsDir)) {
    for (const name of listNames(adminSkillsDir, { dirsOnly: true })) {
      const skillFile = join(adminSkillsDir, name, "SKILL.md");
      const raw = readBoundedText(skillFile, 512 * 1024);
      if (raw === undefined) {
        continue;
      }
      const record = {
        harness: ["codex"],
        pluginName: name,
        origin: AGENT_ORIGINS.ADMIN,
        installScope: "admin",
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const ref = urnRef("admin-skill", "codex", name);
      components.push({
        "bom-ref": ref,
        name: frontmatterName(raw) || name,
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          ...originPropertyList(record),
          ...skillContentHashProperties(skillFile),
        ],
        type: "file",
        version: undefined,
        evidence: buildOccurrence(skillFile),
      });
    }
  }

  // 3. User skills of $CODEX_HOME/skills. The .system folder is step 1, and
  // the origin comes from the shared classifier, so a path the harness roots
  // name differently still reports honestly.
  const userSkillsDir = join(codexDir, "skills");
  if (safeExistsSync(userSkillsDir)) {
    for (const name of listNames(userSkillsDir, { dirsOnly: true })) {
      if (name.startsWith(".")) {
        continue;
      }
      const skillFile = join(userSkillsDir, name, "SKILL.md");
      const raw = readBoundedText(skillFile, 512 * 1024);
      if (raw === undefined) {
        continue;
      }
      const classified = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "host",
        homeDir: home,
        harnessDirs,
      });
      const record = {
        harness: classified.harness.length ? classified.harness : ["codex"],
        pluginName: name,
        origin: classified.origin,
        installScope: classified.installScope,
        evidence: classified.evidence,
      };
      const ref = urnRef("user-skill", "codex", name);
      components.push({
        "bom-ref": ref,
        name: frontmatterName(raw) || name,
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          ...originPropertyList(record),
          ...skillContentHashProperties(skillFile),
        ],
        type: "file",
        version: undefined,
        evidence: buildOccurrence(skillFile),
      });
    }
  }

  // 4. Marketplaces: the bundled ones under .tmp/bundled-marketplaces and
  // the user-added ones under .tmp/marketplaces.
  const marketplaces = new Map();
  const marketplaceRefs = new Map();
  const readMarketplaceSet = (baseDir, kind) => {
    for (const name of listNames(baseDir, { dirsOnly: true })) {
      const marketplacePath = join(baseDir, name);
      const marketplace = readCodexMarketplace(marketplacePath, name);
      marketplace.kind = kind;
      // A user-added marketplace of the same name replaces the bundled one
      // as the record plugins are read against, and keeps its own ref.
      const ref = marketplaces.has(name)
        ? urnRef("marketplace", "codex", kind, name)
        : urnRef("marketplace", "codex", name);
      marketplaceRefs.set(name, ref);
      marketplaces.set(name, marketplace);
      components.push({
        "bom-ref": ref,
        name,
        properties: [
          { name: "cdx:agent:harness", value: "codex" },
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
  };
  readMarketplaceSet(join(codexDir, ".tmp", "bundled-marketplaces"), "bundled");
  readMarketplaceSet(join(codexDir, ".tmp", "marketplaces"), "user");

  // 5. Cached plugins: plugins/cache/<marketplace>/<plugin>/<version>.
  const pluginCacheDir = join(codexDir, "plugins", "cache");
  // config.toml holds the enablement of every plugin, so it is read once.
  const codexConfig = readCodexToml(join(codexDir, "config.toml"));
  const usedPurls = new Set();
  for (const marketplaceName of listNames(pluginCacheDir, {
    dirsOnly: true,
  })) {
    const marketplaceRoot = join(pluginCacheDir, marketplaceName);
    const marketplace = marketplaces.get(marketplaceName);
    for (const pluginName of listNames(marketplaceRoot, { dirsOnly: true })) {
      const pluginRoot = join(marketplaceRoot, pluginName);
      for (const version of listNames(pluginRoot, { dirsOnly: true })) {
        const installPath = join(pluginRoot, version);
        if (
          !safeExistsSync(join(installPath, "plugin.json")) &&
          !safeExistsSync(join(installPath, ".codex-plugin", "plugin.json"))
        ) {
          continue;
        }
        pluginCount += 1;
        const base = classifyCodexPlugin(marketplaceName, marketplace, version);
        let record = {
          harness: ["codex"],
          pluginName,
          origin: base.origin,
          installScope: base.installScope,
          evidence: base.evidence,
          marketplace: marketplaceName,
          marketplaceSource: base.marketplaceSource,
          pluginRef: pluginRefFor(pluginName, marketplaceName),
        };
        record = refineByEntrySource(
          record,
          marketplace ?? { name: marketplaceName },
          pluginName,
        );
        records.push({ pathPrefix: installPath, record });

        const manifest =
          readBoundedJson(join(installPath, "plugin.json"), 512 * 1024) ??
          readBoundedJson(
            join(installPath, ".codex-plugin", "plugin.json"),
            512 * 1024,
          );
        const manifestVersion = `${manifest?.version ?? ""}`.trim();
        // An unpackaged local copy is not the packaged plugin its manifest
        // names, and one purl names one component: a second cache folder
        // for the same package keeps its urn ref and carries no purl.
        let purl =
          record.origin === AGENT_ORIGINS.USER_LOCAL
            ? undefined
            : purlForSource(record.purlSource, manifestVersion || version) ||
              purlForNpmManifest(manifest, manifestVersion || version);
        if (purl && usedPurls.has(purl)) {
          purl = undefined;
        }
        if (purl) {
          usedPurls.add(purl);
        }
        const component = {
          "bom-ref":
            purl ||
            urnRef(
              "plugin",
              "codex",
              marketplaceName,
              pluginName,
              version,
              installTag(installPath),
            ),
          name: `${manifest?.name ?? ""}`.trim() || pluginName,
          properties: [
            ...originPropertyList(record),
            { name: "cdx:file:kind", value: "agent-plugin" },
          ],
          type: "application",
          version: manifestVersion || version,
        };
        if (purl) {
          component.purl = purl;
        }
        const enablement = readPluginEnablement(
          codexConfig,
          pluginName,
          marketplaceName,
        );
        if (enablement !== undefined) {
          component.properties.push({
            name: "cdx:agent:pluginEnabled",
            value: enablement ? "true" : "false",
          });
        }
        const contents = readPluginContents(installPath, record, options, {
          apps: true,
        });
        components.push(component, ...contents.components);
        services.push(...contents.services);
        const pluginRefOut = component["bom-ref"];
        if (marketplaces.has(marketplaceName)) {
          dependencies.push({
            ref: marketplaceRefs.get(marketplaceName),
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

  // 6. Managed configuration: requirements.toml with the marketplace source
  // policy and the required MCP identities, plus the managed config files.
  // The names of the allowed sources are needed by the audit rule that
  // checks a plugin's marketplace against them, so they are listed once;
  // only plain marketplace names survive the allowlist pattern.
  const managedDirs = harnessDirs.codexManagedDirs || codexManagedDirs();
  for (const managedDir of managedDirs) {
    const requirements = readCodexToml(join(managedDir, "requirements.toml"));
    if (requirements) {
      const marketplacesPolicy = requirements.marketplaces;
      if (
        marketplacesPolicy &&
        typeof marketplacesPolicy === "object" &&
        marketplacesPolicy.restrict_to_allowed_sources === true
      ) {
        policy["cdx:agent:marketplacesRestricted"] = "true";
      }
      const allowedSources = marketplacesPolicy?.allowed_sources;
      if (
        allowedSources &&
        typeof allowedSources === "object" &&
        !Array.isArray(allowedSources)
      ) {
        policy["cdx:agent:allowedSourceCount"] = String(
          Object.keys(allowedSources).length,
        );
        const names = Object.keys(allowedSources)
          .filter((name) => /^[A-Za-z0-9_.-]{1,64}$/u.test(name))
          .sort();
        if (names.length) {
          policy["cdx:agent:allowedSources"] = names.join(",");
        }
      }
      const requiredIdentityCount = countMcpIdentityRequirements(
        requirements.mcp_servers,
      );
      if (requiredIdentityCount > 0) {
        policy["cdx:agent:requiredMcpIdentityCount"] = String(
          requiredIdentityCount,
        );
      }
    }
  }

  return {
    harness: "codex",
    records,
    components,
    services,
    dependencies,
    policy,
    counts: { pluginCount, bundledSkillCount },
  };
}

// Count the managed MCP servers that require an identity
// ([mcp_servers.<id>.identity] in requirements.toml; managed configuration
// documentation, pinned in cdxgen/cdxgen#5073).
function countMcpIdentityRequirements(mcpServers) {
  if (!mcpServers || typeof mcpServers !== "object") {
    return 0;
  }
  return Object.values(mcpServers).filter(
    (server) => server && typeof server === "object" && server.identity,
  ).length;
}

// The enablement of a plugin, from [plugins."<name>@<marketplace>"] in the
// user's config.toml.
function readPluginEnablement(config, pluginName, marketplaceName) {
  const plugins = config?.plugins;
  if (!plugins || typeof plugins !== "object") {
    return undefined;
  }
  const key = `${pluginName}@${marketplaceName}`;
  const entry = plugins[key];
  if (
    entry &&
    typeof entry === "object" &&
    typeof entry.enabled === "boolean"
  ) {
    return entry.enabled;
  }
  return undefined;
}

// A purl for a plugin whose manifest names an npm package.
function purlForNpmManifest(manifest, version) {
  const npmSource = manifest?.npm_source ?? manifest?.source;
  if (!npmSource || typeof npmSource !== "object") {
    return undefined;
  }
  const kind = `${npmSource.source ?? npmSource.type ?? ""}`.toLowerCase();
  if (kind !== "npm") {
    return undefined;
  }
  const name = `${npmSource.package ?? npmSource.name ?? ""}`.trim();
  return name
    ? npmPurl(name, `${npmSource.version ?? version ?? ""}`.trim() || undefined)
    : undefined;
}
