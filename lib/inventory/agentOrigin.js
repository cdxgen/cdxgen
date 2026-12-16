import { createHash } from "node:crypto";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { safeExistsSync, safeReadFileSync } from "../core/fs.js";
import { dirNameStr, isWin, redactHomePath } from "../core/paths.js";
import { sanitizeBomPropertyValue } from "../core/propertySanitizer.js";

/**
 * Where an agent artifact (a skill, plugin, subagent, command, hook file or
 * MCP server) came from, whichever discovery path found it.
 *
 * The values are tried in this order by classifyAgentArtifactOrigin(), and the
 * first match wins. `unknown` is a real answer: the artifact is reported, but
 * nothing about its origin is guessed.
 */
export const AGENT_ORIGINS = {
  BUNDLED: "harness-bundled",
  ADMIN: "admin-managed",
  ORG_SYNCED: "org-synced",
  VENDOR_MARKETPLACE: "vendor-marketplace",
  VENDOR_LISTED_THIRD_PARTY: "vendor-listed-third-party",
  THIRD_PARTY_MARKETPLACE: "third-party-marketplace",
  PACKAGE_REGISTRY: "package-registry",
  PROJECT: "project",
  USER_LOCAL: "user-local",
  UNKNOWN: "unknown",
};

/** What the origin decision rests on. Rules may treat `path-convention` as weaker than the rest. */
export const AGENT_ORIGIN_EVIDENCE = {
  REGISTRY_RECORD: "registry-record",
  MARKER_FILE: "marker-file",
  RESERVED_MARKETPLACE: "reserved-marketplace",
  CATALOG_HASH: "catalog-hash",
  PACKAGE_OWNER: "package-owner",
  PATH_CONVENTION: "path-convention",
};

/**
 * The harnesses whose loaders this vocabulary names. A file read by several
 * harnesses, such as `.agents/skills`, carries a comma-separated sorted list.
 */
export const AGENT_HARNESSES = [
  "claude-code",
  "claude-desktop",
  "codex",
  "gemini-cli",
  "opencode",
  "copilot",
  "cursor",
  "kiro",
  "windsurf",
  "amp",
  "unknown",
];

// Property names of the shared origin vocabulary.
export const AGENT_ORIGIN_PROPERTY_NAMES = {
  harness: "cdx:agent:harness",
  origin: "cdx:agent:origin",
  installScope: "cdx:agent:installScope",
  evidence: "cdx:agent:originEvidence",
  marketplace: "cdx:agent:marketplace",
  marketplaceSource: "cdx:agent:marketplaceSource",
  pluginRef: "cdx:agent:pluginRef",
};

const MARKER_FILE_NAME = ".codex-system-skills.marker";

// The versioned catalog of bundled content, built by a maintainer with
// contrib/gen-agent-harness-catalog.js. Scans read the committed file and
// never fetch anything.
let bundledCatalog;
let bundledCatalogFile;

/**
 * Load the catalog of harness-bundled content, once per process. A context
 * may carry its own catalog (an object, or a path for tests); a missing or
 * malformed file disables the catalog checks, which then never flag a
 * mismatch.
 *
 * @param {Object} [context] Classifier context
 * @returns {Object|undefined} The parsed catalog
 */
function loadBundledCatalog(context = {}) {
  if (context.bundledCatalog && typeof context.bundledCatalog === "object") {
    return context.bundledCatalog;
  }
  const catalogFile =
    context.bundledCatalogPath ||
    join(dirNameStr, "data", "agent-harness-bundled.json");
  if (bundledCatalog && bundledCatalogFile === catalogFile) {
    return bundledCatalog;
  }
  try {
    const raw = safeReadFileSync(catalogFile, "utf-8");
    const parsed = typeof raw === "string" ? JSON.parse(raw) : undefined;
    bundledCatalog = parsed && typeof parsed === "object" ? parsed : undefined;
    bundledCatalogFile = catalogFile;
  } catch {
    bundledCatalog = undefined;
    bundledCatalogFile = catalogFile;
  }
  return bundledCatalog;
}

// The catalog keys its versions by the upstream release tag, so a harness
// version is matched after the tag prefix is stripped ("rust-v0.137.0").
const CATALOG_TAG_PREFIXES = ["rust-v", "v"];

function catalogVersionKey(version) {
  const text = `${version ?? ""}`.trim();
  if (!text) {
    return undefined;
  }
  for (const prefix of CATALOG_TAG_PREFIXES) {
    if (text.startsWith(prefix)) {
      return text.slice(prefix.length);
    }
  }
  return text;
}

/**
 * The versions of a harness whose bundled set holds a file with the given
 * SHA-256.
 */
function catalogVersionsForHash(catalog, harness, hash) {
  const section = catalog?.harnesses?.[harness];
  if (!section) {
    return [];
  }
  const versions = [];
  for (const [tag, artifacts] of Object.entries(section.versions || {})) {
    for (const contentKey of Object.values(artifacts)) {
      const content = section.contents?.[contentKey];
      if (
        content &&
        Object.values(content).some((fileHash) => fileHash === hash)
      ) {
        versions.push(catalogVersionKey(tag) || tag);
        break;
      }
    }
  }
  return versions;
}

/**
 * Whether the catalog covers a harness version, so a file in a bundled
 * location that matches nothing is a real mismatch and not just a release
 * newer than the catalog.
 */
function catalogCoversVersion(catalog, harness, version) {
  const section = catalog?.harnesses?.[harness];
  const key = catalogVersionKey(version);
  if (!section || !key) {
    return false;
  }
  return Object.keys(section.versions || {}).some(
    (tag) => (catalogVersionKey(tag) || tag) === key,
  );
}

// SHA-256 of each small bundled file this process has hashed, keyed by
// path. The catalog compares file contents; a skill directory holds a few
// small files, so one hash each is enough.
const bundledHashCache = new Map();

function hashBundledFile(filePath) {
  const cached = bundledHashCache.get(filePath);
  if (cached !== undefined) {
    return cached;
  }
  try {
    const raw = safeReadFileSync(filePath);
    const hash = raw
      ? createHash("sha256").update(raw).digest("hex")
      : undefined;
    bundledHashCache.set(filePath, hash);
    return hash;
  } catch {
    bundledHashCache.set(filePath, undefined);
    return undefined;
  }
}

/**
 * Compare a bundled file against the catalog: a matching hash upgrades the
 * evidence to catalog-hash and dates the content, a mismatch against a
 * catalog that covers the detected harness version flags the file.
 */
function applyBundledCatalog(record, filePath, context) {
  const catalog = loadBundledCatalog(context);
  const harness = record.harness?.[0];
  if (!catalog || !harness) {
    return record;
  }
  const hash = hashBundledFile(filePath);
  if (hash) {
    const versions = catalogVersionsForHash(catalog, harness, hash);
    if (versions.length) {
      return {
        ...record,
        evidence: AGENT_ORIGIN_EVIDENCE.CATALOG_HASH,
        bundledVersions: versions,
      };
    }
  }
  const version = context.harnessVersions?.[harness];
  if (catalogCoversVersion(catalog, harness, version)) {
    return { ...record, bundledMismatch: true };
  }
  return record;
}

/**
 * The harnesses in a skill's reader list whose bundled set contains a skill
 * of the same name, so the clash the harness resolves by precedence is
 * recorded.
 */
function shadowsBundled(record, filePath, context) {
  const catalog = loadBundledCatalog(context);
  if (!catalog || !filePath.toLowerCase().endsWith("/skill.md")) {
    return undefined;
  }
  const name = basename(dirname(filePath));
  const shadows = (record.harness || []).filter((harness) =>
    Object.values(catalog.harnesses?.[harness]?.versions || {}).some(
      (artifacts) => Object.hasOwn(artifacts, name),
    ),
  );
  return shadows.length ? shadows : undefined;
}

/**
 * Resolve the per-harness directories a scan classifies paths against.
 *
 * Harnesses replace their home directory with an environment variable
 * (CODEX_HOME, CLAUDE_CONFIG_DIR, GEMINI_CLI_HOME, OPENCODE_CONFIG_DIR). The
 * variables describe the current user, so they are read only when the scan's
 * home directory is the scanning user's own home, mirroring
 * getAgenticToolDirs(); a fixture home or an image root uses the defaults.
 *
 * @param {string} [homeDir] Home directory the scan resolves against
 * @param {Object} [context] Scan context with an optional scanKind
 * @returns {Object} Harness root directories, POSIX-normalised on arrival
 */
export function resolveHarnessDirs(homeDir, context = {}) {
  const home = homeDir || homedir();
  const ownHome = home === homedir();
  const readVar = (name) =>
    ownHome ? readEnvironmentVariable(name) : undefined;
  const xdgConfigHome =
    (ownHome && readEnvironmentVariable("XDG_CONFIG_HOME")) ||
    join(home, ".config");
  const appData =
    (ownHome && readEnvironmentVariable("APPDATA")) ||
    join(home, "AppData", "Roaming");
  return {
    home,
    claudeDir: readVar("CLAUDE_CONFIG_DIR") || join(home, ".claude"),
    codexDir: readVar("CODEX_HOME") || join(home, ".codex"),
    geminiDir: join(readVar("GEMINI_CLI_HOME") || home, ".gemini"),
    opencodeConfigDir:
      readVar("OPENCODE_CONFIG_DIR") || join(xdgConfigHome, "opencode"),
    xdgConfigHome,
    ampConfigDir: join(xdgConfigHome, "amp"),
    cursorDir: join(home, ".cursor"),
    copilotDir: join(home, ".copilot"),
    windsurfDir: join(home, ".codeium", "windsurf"),
    devinConfigDir: join(xdgConfigHome, "devin"),
    // Claude Desktop keeps its extensions beside claude_desktop_config.json.
    // The Windows location is documented for the config file and observed for
    // the extensions folder on macOS only; the reader that walks it confirms
    // the layout before it emits anything (cdxgen/cdxgen#5076).
    claudeDesktopDir: isWin
      ? join(appData, "Claude")
      : join(home, "Library", "Application Support", "Claude"),
    scanRoot: context.scanRoot,
  };
}

/**
 * Whether a directory carries the per-user state only a harness home
 * directory holds. A repository can carry project-level `.claude/skills` or
 * `.codex/skills`, but not a plugin install registry or the Codex system
 * skills marker, so their presence marks the scanned directory itself as a
 * home directory: an ai-skill scan of $HOME must report the user's own
 * skills as user-local, not as project artifacts.
 *
 * @param {string} rootDir Candidate directory
 * @returns {boolean} True when the directory looks like a harness home
 */
export function looksLikeHomeDir(rootDir) {
  if (!rootDir) {
    return false;
  }
  const cached = homeDirShapeCache.get(rootDir);
  if (cached !== undefined) {
    return cached;
  }
  const stateMarkers = [
    join(rootDir, ".codex", "skills", ".system", MARKER_FILE_NAME),
    join(rootDir, ".claude", "plugins", "installed_plugins.json"),
    join(rootDir, ".claude", "plugins", "known_marketplaces.json"),
    join(rootDir, ".claude", "plugins", "cache"),
    join(rootDir, ".claude", "plugins", "synced"),
    join(rootDir, ".gemini", "extensions"),
    join(rootDir, ".gemini", "extension_integrity.json"),
    join(rootDir, ".config", "opencode", "node_modules"),
  ];
  const result = stateMarkers.some((marker) => safeExistsSync(marker));
  // The shape of a scanned root does not change during a scan.
  homeDirShapeCache.set(rootDir, result);
  return result;
}
// Bounded by the number of scanned roots in one process, one entry each.
const homeDirShapeCache = new Map();

/** Normalise a path to forward slashes for segment comparisons. */
function toPosixPath(p) {
  return `${p || ""}`.replaceAll("\\", "/");
}

function posixJoin(...parts) {
  return toPosixPath(join(...parts));
}

function hasTrailingSepPrefix(lowerPath, rootPosix) {
  const prefix = toPosixPath(rootPosix).toLowerCase();
  return lowerPath.startsWith(`${prefix}/`);
}

/**
 * Read a JSON file of a bounded size, returning undefined for a missing,
 * oversized or malformed file. Registry files that cannot be parsed are the
 * caller's problem; this only keeps the read safe.
 *
 * @param {string} filePath Path to read
 * @param {number} [maxBytes] Size limit
 * @returns {Object|undefined} Parsed object
 */
export function readBoundedJson(filePath, maxBytes = 4 * 1024 * 1024) {
  try {
    const raw = safeReadFileSync(filePath, "utf-8");
    if (typeof raw !== "string" || raw.length > maxBytes) {
      return undefined;
    }
    const value = JSON.parse(raw);
    return value && typeof value === "object" && !Array.isArray(value)
      ? value
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reduce a marketplace or plugin source to scheme, host and repository, as
 * the plan describes. Userinfo, query strings and fragments are stripped; a
 * source that is a local path becomes `local`.
 *
 * @param {Object|string|undefined} source The `source` value of a marketplace
 *   or plugin entry
 * @returns {string|undefined} Reduced source, or undefined when nothing
 *   reducible remains
 */
export function reduceMarketplaceSource(source) {
  if (!source) {
    return undefined;
  }
  if (typeof source === "string") {
    const text = source.trim();
    if (!text) {
      return undefined;
    }
    // A relative source ("./plugins/gopls-lsp") means the plugin lives in the
    // marketplace repository itself, so the marketplace's own source names it.
    if (text.startsWith("./") || text.startsWith("../")) {
      return undefined;
    }
    if (text.startsWith("github:")) {
      return reduceRepositoryRef("github", text.slice("github:".length));
    }
    if (text.startsWith("file://")) {
      return "local";
    }
    if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(text)) {
      return reduceUrlSource(text);
    }
    // The VS Code agent plugin shorthand is a GitHub repository
    // ("owner/repo", optionally "#ref"; agent plugin reference, pinned in
    // cdxgen/cdxgen#5080). A first segment without a dot is an owner, not
    // a host, so "github.com/x" still reads as a git URL, and a bare name
    // with no repository part is left out rather than given a host.
    const hashAt = text.indexOf("#");
    const shorthand = hashAt >= 0 ? text.slice(0, hashAt) : text;
    const slash = shorthand.indexOf("/");
    if (slash > 0) {
      if (!shorthand.slice(0, slash).includes(".")) {
        return reduceRepositoryRef("github", shorthand);
      }
      return reduceGitUrl(text);
    }
    if (shorthand.includes(".")) {
      return reduceGitUrl(text);
    }
    return undefined;
  }
  const kind = `${source.source ?? source.type ?? ""}`.toLowerCase();
  if (kind === "github" || kind === "git-subdir") {
    const repo = `${source.repo ?? ""}`.trim();
    if (repo) {
      return reduceRepositoryRef("github", repo);
    }
    const url = `${source.url ?? ""}`.trim();
    if (url) {
      return reduceGitUrl(url);
    }
    return undefined;
  }
  if (kind === "git") {
    return reduceGitUrl(`${source.url ?? ""}`.trim());
  }
  if (kind === "npm") {
    const name = `${source.package ?? source.name ?? ""}`.trim();
    return name ? `npm:${name}` : undefined;
  }
  if (kind === "url") {
    return reduceUrlSource(`${source.url ?? ""}`.trim());
  }
  if (kind === "directory" || kind === "local") {
    return "local";
  }
  return undefined;
}

function reduceRepositoryRef(scheme, repo) {
  const cleaned = repo
    .replace(/\.git$/iu, "")
    .replace(/^\/+|\/+$/gu, "")
    .split("?")[0]
    .split("#")[0];
  return cleaned ? `${scheme}:${cleaned}` : undefined;
}

function reduceGitUrl(url) {
  // An scp-style git URL (git@github.com:owner/repo) carries no scheme.
  const scpMatch = /^git@([^:/]+):(.+)$/iu.exec(url);
  if (scpMatch) {
    return reduceRepositoryRef("git", `${scpMatch[1]}/${scpMatch[2]}`);
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//iu.test(url)) {
    return reduceUrlSource(url);
  }
  if (url.startsWith("/") || url.startsWith("./") || url.startsWith("../")) {
    return "local";
  }
  return reduceRepositoryRef("git", url);
}

function reduceUrlSource(url) {
  if (!url) {
    return undefined;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return undefined;
    }
    // A repository path is kept to host and path; userinfo, query and
    // fragment never survive.
    const path = parsed.pathname
      .replace(/\.git$/iu, "")
      .replace(/^\/+|\/+$/gu, "");
    return path ? `git:${parsed.host}/${path}` : `url:${parsed.host}`;
  } catch {
    return undefined;
  }
}

/**
 * The `<plugin>@<marketplace>` reference that groups a plugin's contents.
 *
 * @param {string} pluginName Plugin name
 * @param {string|undefined} marketplace Marketplace name
 * @returns {string|undefined} The reference, or undefined without a marketplace
 */
export function pluginRefFor(pluginName, marketplace) {
  const name = `${pluginName ?? ""}`.trim();
  const market = `${marketplace ?? ""}`.trim();
  if (!name || !market) {
    return undefined;
  }
  return `${name}@${market}`;
}

/**
 * Match a file path against the harness registry's install-path prefixes.
 *
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object|undefined} harnessRegistry Registry built by loadHarnessRegistries()
 * @returns {Object|undefined} The record whose install path contains the file
 */
export function matchRegistryRecord(filePath, harnessRegistry) {
  const records = harnessRegistry?.records;
  if (!records?.length) {
    return undefined;
  }
  const posix = toPosixPath(filePath);
  let best;
  let bestLength = -1;
  for (const entry of records) {
    const prefix = toPosixPath(entry.pathPrefix);
    const withSep = prefix.endsWith("/") ? prefix : `${prefix}/`;
    if (posix.startsWith(withSep) && withSep.length > bestLength) {
      best = entry;
      bestLength = withSep.length;
    }
  }
  return best?.record;
}

// The origin the path rules decide, one row per harness layout. Each rule
// cites the documentation or source it comes from; a layout with no citation
// was observed on an installed copy and says so.

/**
 * Codex bundled skills. install_system_skills writes the embedded skill tree
 * to $CODEX_HOME/skills/.system and skips the write while the
 * .codex-system-skills.marker fingerprint matches (codex-rs/skills/src/lib.rs
 * L61-L110, pinned in cdxgen/cdxgen#5071). The marker must be present: a
 * .system directory without it was not written by that code path, and the
 * classifier does not guess.
 */
function classifyCodexSystemSkills(lower, dirs) {
  const systemRoot = posixJoin(dirs.codexDir, "skills", ".system");
  if (!hasTrailingSepPrefix(lower, systemRoot)) {
    return undefined;
  }
  if (
    safeExistsSync(join(dirs.codexDir, "skills", ".system", MARKER_FILE_NAME))
  ) {
    return {
      harness: ["codex"],
      origin: AGENT_ORIGINS.BUNDLED,
      installScope: "system",
      evidence: AGENT_ORIGIN_EVIDENCE.MARKER_FILE,
    };
  }
  return {
    harness: ["codex"],
    origin: AGENT_ORIGINS.UNKNOWN,
  };
}

/**
 * Codex admin skills. The system config folder is /etc/codex/skills
 * (codex-rs/ext/skills/src/host_roots.rs L128-L188, pinned in
 * cdxgen/cdxgen#5071; Codex skills documentation). No Windows path is
 * documented for admin skills, so the rule matches the POSIX location only.
 */
function classifyCodexAdminSkills(lower) {
  if (lower.startsWith("/etc/codex/skills/")) {
    return {
      harness: ["codex"],
      origin: AGENT_ORIGINS.ADMIN,
      installScope: "admin",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  return undefined;
}

/**
 * Cursor bundled skills. ~/.cursor/skills-cursor holds the skills Cursor
 * ships; the location is observed and listed in osquery's kUserSkillRoots
 * (osquery/tables/applications/ai_agent_skills.cpp L45-L57, pinned in
 * cdxgen/cdxgen#5071). Cursor documents no scope word for it.
 */
function classifyCursorBundledSkills(lower, dirs) {
  const root = posixJoin(dirs.cursorDir, "skills-cursor");
  if (hasTrailingSepPrefix(lower, root)) {
    return {
      harness: ["cursor"],
      origin: AGENT_ORIGINS.BUNDLED,
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  return undefined;
}

/**
 * Claude Desktop managed skills. The skills-plugin folder under
 * local-agent-mode-sessions holds the Anthropic-managed `anthropic-skills`
 * plugin; the layout was observed on macOS (cdxgen/cdxgen#5076) and is not
 * documented. The organisation and user UUID segments in between are never
 * emitted; the classifier only reads the two fixed names around them.
 */
function classifyClaudeDesktopManagedSkills(lower) {
  const marker = "/skills-plugin/";
  const at = lower.indexOf(marker);
  if (at === -1) {
    return undefined;
  }
  const rest = lower.slice(at + marker.length).split("/");
  for (let index = 0; index < rest.length && index < 4; index += 1) {
    if (rest[index] === "anthropic-skills") {
      return {
        harness: ["claude-desktop"],
        origin: AGENT_ORIGINS.BUNDLED,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
    }
  }
  return undefined;
}

// Largest package.json read while walking up for the owner of a bundled
// skill. A package.json beyond this is skipped unread.
const MAX_OWNER_PACKAGE_JSON_BYTES = 256 * 1024;
const MAX_OWNER_PACKAGE_DEPTH = 12;

/**
 * Gemini CLI built-in skills ship inside the npm package under
 * skills/builtin/ and load with isBuiltin when the owning package is the
 * Gemini CLI core package (packages/core/src/skills/skillManager.ts L85-L135,
 * pinned in cdxgen/cdxgen#5071). The nearest package.json must name a
 * @google/gemini-cli package, so a copy of the same tree outside the package
 * is not mistaken for a shipped skill.
 */
function classifyGeminiPackageBuiltinSkills(posix, lower) {
  const marker = "/skills/builtin/";
  const at = lower.indexOf(marker);
  if (at === -1 || !lower.includes("/@google/gemini-cli")) {
    return undefined;
  }
  let current = dirname(posix);
  for (let depth = 0; depth < MAX_OWNER_PACKAGE_DEPTH; depth += 1) {
    const manifestPath = join(current, "package.json");
    if (safeExistsSync(manifestPath)) {
      try {
        const raw = safeReadFileSync(manifestPath, "utf-8");
        if (
          typeof raw === "string" &&
          raw.length <= MAX_OWNER_PACKAGE_JSON_BYTES
        ) {
          const manifest = JSON.parse(raw);
          const name = `${manifest?.name ?? ""}`;
          if (name.startsWith("@google/gemini-cli")) {
            return {
              harness: ["gemini-cli"],
              origin: AGENT_ORIGINS.BUNDLED,
              evidence: AGENT_ORIGIN_EVIDENCE.PACKAGE_OWNER,
            };
          }
          // A named package that is not Gemini CLI ends the walk: the skill
          // belongs to that package, not to the harness.
          if (name) {
            return undefined;
          }
        }
      } catch {
        // A malformed manifest is not proof of ownership either way.
      }
    }
    const parent = dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
  return undefined;
}

/**
 * OpenCode managed directories. /etc/opencode, /Library/Application
 * Support/opencode and %ProgramData%\opencode load agents, commands, skills
 * and plugins for every user (OpenCode configuration documentation, pinned in
 * cdxgen/cdxgen#5071). OpenCode names no install scope for them.
 */
function classifyOpencodeManaged(lower) {
  const roots = [
    "/etc/opencode/",
    "/library/application support/opencode/",
    "/programdata/opencode/",
    "c:/programdata/opencode/",
  ];
  if (roots.some((root) => lower.startsWith(root))) {
    return {
      harness: ["opencode"],
      origin: AGENT_ORIGINS.ADMIN,
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  return undefined;
}

/**
 * Claude Code @synced plugins. ~/.claude/plugins/synced/ holds the plugins an
 * organisation enabled on claude.ai (plugin loading documentation, pinned in
 * cdxgen/cdxgen#5072). The directory segments under synced/ are organisation
 * and user identifiers and are never emitted.
 */
function classifyClaudeSyncedPlugins(lower, dirs) {
  const root = posixJoin(dirs.claudeDir, "plugins", "synced");
  if (hasTrailingSepPrefix(lower, root)) {
    return {
      harness: ["claude-code"],
      origin: AGENT_ORIGINS.ORG_SYNCED,
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  return undefined;
}

// A user-level harness root: [rootPath, harness list, installScope].
// Sources: Codex skills documentation and host_roots.rs L128-L188 (user
// roots); Claude Code skills documentation (code.claude.com/docs/en/skills);
// Gemini CLI storage.ts L146 and paths.ts L22-L28; OpenCode skills, plugins
// and agents documentation; Amp skills documentation
// (ampcode.com/docs/customize/skills); the VS Code agent skills reference
// (code.visualstudio.com/docs/agents/reference/agent-skills-reference);
// Cursor skill roots observed and listed in osquery's kUserSkillRoots;
// Windsurf skills documented by the vendor (cdxgen/cdxgen#5080).
function userSkillRoots(dirs, home) {
  const sharedUserAgents = ["amp", "codex", "gemini-cli", "opencode"];
  return [
    [posixJoin(dirs.claudeDir, "skills"), ["claude-code"], "user"],
    [posixJoin(dirs.claudeDir, "agents"), ["claude-code"], "user"],
    [posixJoin(dirs.claudeDir, "commands"), ["claude-code"], "user"],
    [posixJoin(dirs.codexDir, "skills"), ["codex"], "user"],
    [posixJoin(home, ".agents", "skills"), sharedUserAgents, "user"],
    [posixJoin(dirs.xdgConfigHome, "agents", "skills"), ["amp"], "user"],
    [posixJoin(dirs.ampConfigDir, "skills"), ["amp"], "user"],
    [posixJoin(dirs.copilotDir, "skills"), ["copilot"], "user"],
    [posixJoin(dirs.geminiDir, "skills"), ["gemini-cli"], "user"],
    [posixJoin(dirs.geminiDir, "commands"), ["gemini-cli"], "user"],
    [posixJoin(dirs.cursorDir, "skills"), ["cursor"], "user"],
    [posixJoin(dirs.windsurfDir, "skills"), ["windsurf"], "user"],
    [posixJoin(dirs.devinConfigDir, "skills"), ["windsurf"], "user"],
    [posixJoin(dirs.opencodeConfigDir, "skills"), ["opencode"], "local"],
    [posixJoin(dirs.opencodeConfigDir, "agents"), ["opencode"], "local"],
    [posixJoin(dirs.opencodeConfigDir, "plugins"), ["opencode"], "local"],
  ];
}

// A project-level harness root: [dirName, harness list, installScope].
// The scope word is the harness's own: Codex names the repository scope
// `repo` (SkillScope in host_roots.rs), Claude Code names it `project`, and
// OpenCode's local plugins and skills keep scope `local` in projects. Where
// several harnesses read one folder, the list is anchored on the harness the
// scope word comes from, and cdx:agent:harness lists every reader sorted.
function projectSkillRoots() {
  const sharedProjectAgents = [
    "amp",
    "codex",
    "copilot",
    "gemini-cli",
    "opencode",
  ];
  // VS Code Copilot also reads project .claude/skills, and Amp searches it
  // (agent skills reference; Amp skills documentation, cdxgen/cdxgen#5080).
  const claudeProjectAgents = ["amp", "claude-code", "copilot"];
  return [
    [".claude/skills", claudeProjectAgents, "project"],
    [".claude/agents", claudeProjectAgents, "project"],
    [".claude/commands", claudeProjectAgents, "project"],
    [".codex/skills", ["codex"], "repo"],
    [".agents/skills", sharedProjectAgents, "repo"],
    [".agents/plugins", sharedProjectAgents, "repo"],
    [".cursor-plugin", ["cursor"], "project"],
    [".opencode/skills", ["opencode"], "local"],
    [".opencode/agents", ["opencode"], "local"],
    [".opencode/plugins", ["opencode"], "local"],
    [".github/skills", ["copilot"], "project"],
    [".gemini/skills", ["gemini-cli"], "project"],
    [".gemini/commands", ["gemini-cli"], "project"],
    [".windsurf/skills", ["windsurf"], "project"],
    [".devin/skills", ["windsurf"], "project"],
  ];
}

/**
 * Match a project-level root. The scan root must contain the harness
 * directory, so `<scanRoot>/.claude/skills` matches while
 * `<scanRoot>/sub/.claude/skills` matches too but `/lib/.claude/x` outside a
 * scan does not.
 */
function matchProjectRoot(lowerPath, scanRoot) {
  if (!scanRoot) {
    return undefined;
  }
  const scanPosix = toPosixPath(scanRoot).toLowerCase().replace(/\/+$/u, "");
  if (!lowerPath.startsWith(`${scanPosix}/`)) {
    return undefined;
  }
  for (const [dirName, harness, installScope] of projectSkillRoots()) {
    const marker = `/${dirName}/`;
    const at = lowerPath.indexOf(marker, scanPosix.length);
    // Any harness directory inside the scanned tree is project scope, however
    // deeply it sits: the plan decides project by "a file inside the scanned
    // project tree", not by the tree's shape.
    if (at !== -1) {
      return { harness, installScope };
    }
  }
  return undefined;
}

/**
 * Decide where an agent artifact came from.
 *
 * The classifier tries, in order: the harness registry's install records
 * (D2 to D6), the bundled locations only a harness itself writes, the admin
 * and managed locations, the @synced folder, the user layout roots in the
 * scanned home directory, and finally the project layout rules. When nothing
 * matches it returns origin `unknown` rather than guessing; the harness list
 * may still name the harnesses whose layout the path sits in.
 *
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object} context What the caller knows:
 *   { scanKind: "project" | "host" | "osquery" | "rootfs", scanRoot, homeDir,
 *     harnessDirs, harnessRegistry, osqueryScope, osqueryAgent }
 * @returns {{ harness: string[], origin: string, installScope?: string,
 *   evidence?: string, marketplace?: string, marketplaceSource?: string,
 *   pluginRef?: string }} The origin record
 */
export function classifyAgentArtifactOrigin(filePath, context = {}) {
  const dirs =
    context.harnessDirs || resolveHarnessDirs(context.homeDir, context);
  const home = context.homeDir || dirs.home;
  const posix = toPosixPath(filePath);
  const lower = posix.toLowerCase();

  // 1. A registry record whose install path contains the file decides.
  const record = matchRegistryRecord(posix, context.harnessRegistry);
  if (record) {
    return { ...record };
  }

  // 2. Bundled locations only the harness writes. The versioned catalog
  // then compares the file content: a matching hash dates the file, a
  // mismatch against a covered version flags it (cdxgen/cdxgen#5077).
  const bundled =
    classifyCodexSystemSkills(lower, dirs) ||
    classifyCursorBundledSkills(lower, dirs) ||
    classifyClaudeDesktopManagedSkills(lower) ||
    classifyGeminiPackageBuiltinSkills(posix, lower);
  if (bundled) {
    if (
      bundled.evidence === AGENT_ORIGIN_EVIDENCE.MARKER_FILE ||
      bundled.evidence === AGENT_ORIGIN_EVIDENCE.PACKAGE_OWNER
    ) {
      return applyBundledCatalog(bundled, filePath, context);
    }
    return bundled;
  }

  // 3. Admin-managed system locations.
  const admin =
    classifyCodexAdminSkills(lower) || classifyOpencodeManaged(lower);
  if (admin) {
    return admin;
  }

  // 4. Organisation-synced plugins.
  const synced = classifyClaudeSyncedPlugins(lower, dirs);
  if (synced) {
    return synced;
  }

  // 5. User-level harness roots in the scanned home directory. These are
  // checked before the project rules, so a scan whose root is the home
  // directory itself (an ai-skill scan of $HOME) reports the user's own
  // skills as user-local instead of project artifacts.
  for (const [root, harness, installScope] of userSkillRoots(dirs, home)) {
    if (hasTrailingSepPrefix(lower, root)) {
      const record = {
        harness,
        origin: AGENT_ORIGINS.USER_LOCAL,
        installScope,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const shadows = shadowsBundled(record, filePath, context);
      if (shadows) {
        record.shadowsBundled = shadows;
      }
      return record;
    }
  }

  // 6. The project tree of a project scan.
  if (context.scanKind === "project" || context.scanKind === "rootfs") {
    const project = matchProjectRoot(lower, context.scanRoot);
    if (project) {
      const record = {
        harness: project.harness,
        origin: AGENT_ORIGINS.PROJECT,
        installScope: project.installScope,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const shadows = shadowsBundled(record, filePath, context);
      if (shadows) {
        record.shadowsBundled = shadows;
      }
      return record;
    }
    // A rootfs walk has no project tree; anything else stays unknown.
    if (context.scanKind === "rootfs") {
      return { harness: [], origin: AGENT_ORIGINS.UNKNOWN };
    }
  }

  // 7. osquery rows keep their own scope and agent columns, which decide
  // when the local path rules cannot (a remote OBOM has no home directory).
  if (context.scanKind === "osquery") {
    return classifyFromOsqueryRow(context);
  }

  // 8. A file the project scan found inside its own tree is a project
  // artifact even when no harness layout names it (a bare `skills/` folder).
  // A scan of a home directory is not a project, so its unruled files stay
  // unknown rather than being called project artifacts.
  if (
    context.scanKind === "project" &&
    context.scanRoot &&
    !looksLikeHomeDir(context.scanRoot)
  ) {
    const scanPosix = toPosixPath(context.scanRoot)
      .toLowerCase()
      .replace(/\/+$/u, "");
    if (lower.startsWith(`${scanPosix}/`)) {
      return {
        harness: [],
        origin: AGENT_ORIGINS.PROJECT,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
    }
  }

  return { harness: [], origin: AGENT_ORIGINS.UNKNOWN };
}

// osquery's `agent` column names the harness in the table's own words
// (osquery/tables/applications/ai_agent_skills.cpp, pinned in
// cdxgen/cdxgen#5078). The mapping to the harness keys is fixed; an agent
// name outside the table stays unknown.
const OSQUERY_AGENT_HARNESSES = new Map([
  ["claude", "claude-code"],
  ["claude-code", "claude-code"],
  ["codex", "codex"],
  ["gemini", "gemini-cli"],
  ["gemini-cli", "gemini-cli"],
  ["cursor", "cursor"],
  ["opencode", "opencode"],
  ["copilot", "copilot"],
  ["kiro", "kiro"],
  ["amp", "amp"],
]);

/**
 * Classify an osquery row from its `scope` and `agent` columns. The table's
 * `system` scope means /etc/codex/skills, which Codex calls `admin`, not its
 * bundled `system` scope (cdxgen/cdxgen#5078).
 */
function classifyFromOsqueryRow(context) {
  const harness = OSQUERY_AGENT_HARNESSES.get(
    `${context.osqueryAgent ?? ""}`.toLowerCase(),
  );
  const scope = `${context.osqueryScope ?? ""}`.toLowerCase();
  if (scope === "system" && harness === "codex") {
    return {
      harness: harness ? [harness] : [],
      origin: AGENT_ORIGINS.ADMIN,
      installScope: "admin",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  if (scope === "project") {
    return {
      harness: harness ? [harness] : [],
      origin: AGENT_ORIGINS.PROJECT,
      installScope: "project",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  if (scope === "user") {
    return {
      harness: harness ? [harness] : [],
      origin: AGENT_ORIGINS.USER_LOCAL,
      installScope: "user",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
  }
  return {
    harness: harness ? [harness] : [],
    origin: AGENT_ORIGINS.UNKNOWN,
  };
}

/**
 * Turn an origin record into cdx:agent:* properties. Values pass the BOM
 * property sanitizer, so a marketplace name that carries a token cannot
 * reach a BOM through them.
 *
 * @param {Object} record An origin record from classifyAgentArtifactOrigin()
 *   or a registry reader
 * @returns {Object[]} Property list
 */
export function agentOriginProperties(record = {}) {
  const properties = [];
  const push = (name, value) => {
    if (value === undefined || value === null || value === "") {
      return;
    }
    const sanitized = sanitizeBomPropertyValue(name, value);
    if (sanitized === undefined || sanitized === null || sanitized === "") {
      return;
    }
    properties.push({ name, value: String(sanitized) });
  };
  if (Array.isArray(record.harness) && record.harness.length) {
    push(
      AGENT_ORIGIN_PROPERTY_NAMES.harness,
      [...new Set(record.harness)].sort().join(","),
    );
  }
  push(AGENT_ORIGIN_PROPERTY_NAMES.origin, record.origin);
  push(AGENT_ORIGIN_PROPERTY_NAMES.installScope, record.installScope);
  push(AGENT_ORIGIN_PROPERTY_NAMES.evidence, record.evidence);
  push(AGENT_ORIGIN_PROPERTY_NAMES.marketplace, record.marketplace);
  push(AGENT_ORIGIN_PROPERTY_NAMES.marketplaceSource, record.marketplaceSource);
  push(AGENT_ORIGIN_PROPERTY_NAMES.pluginRef, record.pluginRef);
  if (record.publisherDeclared) {
    push("cdx:agent:publisherDeclared", "true");
  }
  if (record.installed === false) {
    push("cdx:agent:installed", "false");
  }
  if (record.bundledMismatch) {
    push("cdx:agent:bundledMismatch", "true");
  }
  if (Array.isArray(record.bundledVersions) && record.bundledVersions.length) {
    push("cdx:agent:bundledVersions", record.bundledVersions.join(","));
  }
  if (Array.isArray(record.shadowsBundled) && record.shadowsBundled.length) {
    push("cdx:skill:shadowsBundled", record.shadowsBundled.join(","));
  }
  return properties;
}

/**
 * Attach the origin properties of an artifact to an existing property list,
 * keeping the first value of each property name.
 *
 * @param {Object[]} properties Property list to extend
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object} context Classifier context
 * @returns {Object} The origin record that was applied
 */
export function addAgentOriginProperties(properties, filePath, context) {
  const record = classifyAgentArtifactOrigin(filePath, context);
  const existing = new Set((properties || []).map((property) => property.name));
  for (const property of agentOriginProperties(record)) {
    if (!existing.has(property.name)) {
      properties.push(property);
    }
  }
  return record;
}

/**
 * A home-relative display form of a path for descriptions and debug logs.
 * Properties never carry it; evidence.occurrences keeps the absolute path,
 * as elsewhere in cdxgen.
 *
 * @param {string} filePath Absolute path
 * @param {string} [homeDir] Home directory to redact against
 * @returns {string} Redacted path
 */
export function displayAgentPath(filePath, homeDir) {
  return redactHomePath(filePath, homeDir);
}
