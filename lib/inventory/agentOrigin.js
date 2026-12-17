import { readdirSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";

import { readEnvironmentVariable } from "../core/activity.js";
import {
  hashRegularFile,
  readRegularTextFile,
  readUserFileText,
} from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { isWin } from "../core/paths.js";
import { sanitizeBomPropertyValue } from "../core/propertySanitizer.js";
import {
  findCodexBinary,
  verifyCodexSystemSkills,
} from "./agentHarnessVerify.js";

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
  HARNESS_BINARY: "harness-binary",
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
const MARKER_FINGERPRINT_PATTERN = /^[0-9a-f]{16}$/u;

/**
 * Reads the fingerprint Codex writes to .codex-system-skills.marker. Codex
 * writes 16 lower-case hex digits, so a marker with any other content is not
 * evidence that Codex installed the skills beside it.
 *
 * @param {string} markerPath Absolute path of the marker file
 * @returns {string|undefined} The fingerprint, or undefined when the file is missing or malformed
 */
export function readCodexSystemSkillsFingerprint(markerPath) {
  let raw;
  try {
    raw = readUserFileText(markerPath, 1024);
  } catch {
    return undefined;
  }
  const text = typeof raw === "string" ? raw.trim() : "";
  return MARKER_FINGERPRINT_PATTERN.test(text) ? text : undefined;
}

// Names of the skills a harness ships, read from what is installed on the
// scanned system. A harness that is not installed contributes no names.
const MAX_BUNDLED_NAMES = 256;
const GEMINI_BUILTIN_SKILL_DIRS = [
  ["dist", "src", "skills", "builtin"],
  ["src", "skills", "builtin"],
  ["skills", "builtin"],
];

function listDirectoryNames(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
      .map((entry) => entry.name)
      .sort()
      .slice(0, MAX_BUNDLED_NAMES);
  } catch {
    return [];
  }
}

/**
 * The folder names under the Codex `.system` folder of the scanned home,
 * which are the bundled skill names of the installed Codex. Without a valid
 * marker the folder is not Codex's own and names nothing.
 */
function codexBundledSkillNames(dirs, fsRoot) {
  const systemDir = join(fsRoot || "", dirs.codexDir, "skills", ".system");
  if (!readCodexSystemSkillsFingerprint(join(systemDir, MARKER_FILE_NAME))) {
    return [];
  }
  return listDirectoryNames(systemDir);
}

// The library folders (the ones that hold node_modules) where an installed
// Gemini CLI package is looked up: the scanned project, and the npm global
// folders of the machine for the scanning user's own home or of an image.
function geminiLibraryRoots(dirs, fsRoot, context) {
  const roots = [];
  if (context.scanKind === "project" && context.scanRoot) {
    roots.push(context.scanRoot);
  }
  const npmRoots = context.npmRoots
    ? context.npmRoots
    : isWin
      ? [
          join(
            (!fsRoot && readEnvironmentVariable("APPDATA")) ||
              join(dirs.home, "AppData", "Roaming"),
            "npm",
          ),
        ]
      : ["/usr/local/lib", "/usr/lib"];
  if (fsRoot) {
    roots.push(...npmRoots.map((root) => join(fsRoot, root)));
  } else if (dirs.ownHome || context.npmRoots) {
    roots.push(...npmRoots);
  }
  return roots;
}

/**
 * The folder names of `skills/builtin` in an installed Gemini CLI package,
 * which are the bundled skill names of that Gemini CLI. Only a package whose
 * package.json carries the exact package name counts.
 */
function geminiBundledSkillNames(dirs, fsRoot, context) {
  const names = [];
  for (const libraryRoot of geminiLibraryRoots(dirs, fsRoot, context)) {
    for (const packageName of GEMINI_PACKAGE_NAMES) {
      const packageRoot = join(libraryRoot, "node_modules", packageName);
      const raw = readRegularTextFile(
        join(packageRoot, "package.json"),
        MAX_OWNER_PACKAGE_JSON_BYTES,
      );
      let manifest;
      try {
        manifest = typeof raw === "string" ? JSON.parse(raw) : undefined;
      } catch {
        manifest = undefined;
      }
      if (manifest?.name !== packageName) {
        continue;
      }
      const roots = [
        packageRoot,
        join(packageRoot, "node_modules", "@google", "gemini-cli-core"),
      ];
      for (const root of roots) {
        for (const segments of GEMINI_BUILTIN_SKILL_DIRS) {
          names.push(...listDirectoryNames(join(root, ...segments)));
        }
      }
    }
  }
  return names;
}

/**
 * The harnesses in a skill's reader list whose installed, bundled skills
 * include one of the same name, so the clash the harness resolves by
 * precedence is recorded. The bundled names come from the scanned system:
 * the Codex `.system` folder and the `skills/builtin` folder of an installed
 * Gemini CLI package.
 */
function shadowsBundled(record, filePath, dirs, fsRoot, context) {
  const segments = toPosixPath(filePath).split("/");
  if (segments.at(-1)?.toLowerCase() !== "skill.md") {
    return undefined;
  }
  const name = segments.at(-2);
  const shadows = (record.harness || []).filter((harness) => {
    if (harness === "codex") {
      return codexBundledSkillNames(dirs, fsRoot).includes(name);
    }
    if (harness === "gemini-cli") {
      return geminiBundledSkillNames(dirs, fsRoot, context).includes(name);
    }
    return false;
  });
  return shadows.length ? shadows : undefined;
}

// Largest SKILL.md hashed for cdx:agent:contentHash.
const MAX_SKILL_HASH_BYTES = 1024 * 1024;

/**
 * SHA-256 of a skill's SKILL.md, hex, so the same version of a skill can be
 * compared across hosts. A link, a directory or a file over 1 MiB gives no
 * hash.
 *
 * @param {string} filePath Absolute path of the skill file
 * @returns {string|undefined} The digest, or undefined
 */
export function skillContentHash(filePath) {
  const name = toPosixPath(filePath).split("/").at(-1) || "";
  if (name.toLowerCase() !== "skill.md") {
    return undefined;
  }
  return hashRegularFile(filePath, MAX_SKILL_HASH_BYTES);
}

/**
 * The cdx:agent:contentHash property of a skill file, as a list that is
 * empty when the file cannot be hashed.
 *
 * @param {string} filePath Absolute path of the skill file
 * @returns {Object[]} Property list
 */
export function skillContentHashProperties(filePath) {
  const hash = skillContentHash(filePath);
  return hash ? [{ name: "cdx:agent:contentHash", value: hash }] : [];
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
  // The variables belong to the scanning user. A scan of an image root
  // reads another system's directories, so it never consults them.
  const ownHome = context.scanKind !== "rootfs" && isSamePath(home, homedir());
  // A variable that names a relative directory is taken from the working
  // directory, as the harnesses themselves take it.
  const readVar = (name) => {
    const value = ownHome ? readEnvironmentVariable(name) : undefined;
    return value ? resolve(value) : undefined;
  };
  const xdgConfigHome = readVar("XDG_CONFIG_HOME") || join(home, ".config");
  const appData = readVar("APPDATA") || join(home, "AppData", "Roaming");
  return {
    home,
    ownHome,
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

// Windows and macOS file systems are case-insensitive by default; Linux and
// the other Unix systems are not, so a path that differs only in case is a
// different path there.
const FOLD_PATH_CASE = isWin || process.platform === "darwin";

/**
 * Normalise a path to forward slashes for segment comparisons. A Windows
 * drive letter is lower-cased, since `C:` and `c:` name one drive.
 *
 * @param {string} p Path
 * @returns {string} The POSIX-style form
 */
export function toPosixPath(p) {
  return `${p || ""}`
    .replaceAll("\\", "/")
    .replace(/^[A-Za-z]:(?=\/|$)/u, (drive) => drive.toLowerCase());
}

/**
 * The form of a POSIX-style path two paths are compared in: the case is
 * folded only where the file system ignores it.
 *
 * @param {string} posixPath A path from toPosixPath()
 * @returns {string} The comparison form
 */
function foldPath(posixPath) {
  return FOLD_PATH_CASE ? posixPath.toLowerCase() : posixPath;
}

function posixJoin(...parts) {
  return toPosixPath(join(...parts));
}

function hasTrailingSepPrefix(foldedPath, rootPosix) {
  const prefix = foldPath(toPosixPath(rootPosix)).replace(/\/+$/u, "");
  return foldedPath.startsWith(`${prefix}/`);
}

/**
 * Whether two directories are the same place: resolved, compared with the
 * file system's case rule, and with symbolic links followed when the path
 * exists.
 */
function isSamePath(left, right) {
  const canonical = (value) => {
    let resolved = resolve(`${value}`);
    try {
      resolved = realpathSync(resolved);
    } catch {
      // A path that does not exist is compared as written.
    }
    return foldPath(toPosixPath(resolved)).replace(/\/+$/u, "");
  };
  return canonical(left) === canonical(right);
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
    // The size is checked against the file on disk before any byte is read,
    // so an oversized or special file is never loaded.
    const raw = readUserFileText(filePath, maxBytes);
    if (typeof raw !== "string") {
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

// Fewest path segments an install path may have. A record whose path is a
// drive, a home directory or a top-level folder would match files that were
// never installed through the registry.
const MIN_INSTALL_PATH_SEGMENTS = 3;

/**
 * Whether a registry install path may decide the origin of the files under
 * it. The path must be absolute, free of `..` segments, deep enough, and
 * neither the filesystem root nor the home directory, so a malformed or
 * hostile record cannot claim every file on the host.
 *
 * @param {string} prefix Install path from a registry record
 * @param {string} [homeDir] Home directory the registry was read from
 * @returns {boolean} True when the path is a usable prefix
 */
export function isUsableInstallPrefix(prefix, homeDir) {
  const posix = toPosixPath(prefix).replace(/\/+$/u, "");
  if (!posix || !(posix.startsWith("/") || /^[a-z]:\//u.test(posix))) {
    return false;
  }
  const segments = posix.split("/").filter(Boolean);
  if (
    segments.includes("..") ||
    segments.includes(".") ||
    segments.length < MIN_INSTALL_PATH_SEGMENTS
  ) {
    return false;
  }
  return !(homeDir && isSamePath(posix, homeDir));
}

/**
 * Whether a file lies under an install path, comparing as the file system
 * does and treating Windows and POSIX separators alike.
 *
 * @param {string} filePath Path of the file
 * @param {string} prefix Install path
 * @param {string} [homeDir] Home directory, for the prefix check
 * @returns {boolean} True when the prefix is usable and contains the file
 */
export function isUnderInstallPath(filePath, prefix, homeDir) {
  if (!isUsableInstallPrefix(prefix, homeDir)) {
    return false;
  }
  return hasTrailingSepPrefix(foldPath(toPosixPath(filePath)), prefix);
}

/**
 * Match a file path against the harness registry's install-path prefixes.
 * Prefixes that fail isUsableInstallPrefix() are ignored.
 *
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object|undefined} harnessRegistry Registry built by loadHarnessRegistries()
 * @param {string} [homeDir] Home directory the registry was read from
 * @returns {Object|undefined} The record whose install path contains the file
 */
export function matchRegistryRecord(filePath, harnessRegistry, homeDir) {
  const records = harnessRegistry?.records;
  if (!records?.length) {
    return undefined;
  }
  const folded = foldPath(toPosixPath(filePath));
  let best;
  let bestLength = -1;
  for (const entry of records) {
    if (!isUsableInstallPrefix(entry.pathPrefix, homeDir)) {
      continue;
    }
    const prefix = foldPath(toPosixPath(entry.pathPrefix)).replace(/\/+$/u, "");
    const withSep = `${prefix}/`;
    if (folded.startsWith(withSep) && withSep.length > bestLength) {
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
 * L61-L110, pinned in cdxgen/cdxgen#5071). The marker must be present and hold a fingerprint: a
 * .system directory without it was not written by that code path, and the
 * classifier does not guess.
 */
function classifyCodexSystemSkills(posix, folded, dirs, fsRoot, context) {
  const systemRoot = posixJoin(dirs.codexDir, "skills", ".system");
  if (!hasTrailingSepPrefix(folded, systemRoot)) {
    return undefined;
  }
  // The marker is looked up where the file really is: inside the image root
  // for a rootfs scan.
  const markerPath = join(dirs.codexDir, "skills", ".system", MARKER_FILE_NAME);
  if (
    readCodexSystemSkillsFingerprint(
      fsRoot ? join(fsRoot, markerPath) : markerPath,
    )
  ) {
    const record = {
      harness: ["codex"],
      origin: AGENT_ORIGINS.BUNDLED,
      installScope: "system",
      evidence: AGENT_ORIGIN_EVIDENCE.MARKER_FILE,
    };
    const skillName = posix
      .slice(systemRoot.replace(/\/+$/u, "").length + 1)
      .split("/")[0];
    return applyBinaryVerification(record, skillName, dirs, fsRoot, context);
  }
  return {
    harness: ["codex"],
    origin: AGENT_ORIGINS.UNKNOWN,
  };
}

/**
 * The places outside the Codex home where an installed Codex binary can be:
 * the npm library folders and the Homebrew Caskroom. They belong to the
 * machine, so only the scanning user's own home looks at them.
 */
function codexBinaryLookup(dirs, fsRoot, context) {
  const lookup = { imageRoot: fsRoot };
  if (fsRoot) {
    return lookup;
  }
  if (context.codexBinaryOptions) {
    return { ...lookup, ...context.codexBinaryOptions };
  }
  if (dirs.ownHome) {
    lookup.npmRoots = isWin
      ? [
          join(
            readEnvironmentVariable("APPDATA") ||
              join(dirs.home, "AppData", "Roaming"),
            "npm",
          ),
        ]
      : ["/usr/local/lib", "/usr/lib"];
    lookup.caskRoots =
      process.platform === "darwin"
        ? ["/opt/homebrew/Caskroom/codex", "/usr/local/Caskroom/codex"]
        : [];
  }
  return lookup;
}

/**
 * Compare a bundled Codex skill with the installed Codex binary, which
 * embeds the skills it installs. Every file of the skill found in the binary
 * gives the evidence `harness-binary` and the binary's version; a file the
 * binary does not carry sets bundledMismatch. Without an installed binary,
 * or for a name that is not a skill folder, the record is returned as it is
 * and nothing is said about verification.
 */
function applyBinaryVerification(record, skillName, dirs, fsRoot, context) {
  if (!skillName || skillName.startsWith(".")) {
    return record;
  }
  const lookup = codexBinaryLookup(dirs, fsRoot, context);
  const binary = findCodexBinary(dirs.codexDir, lookup);
  if (!binary) {
    return record;
  }
  const systemDir = join(fsRoot || "", dirs.codexDir, "skills", ".system");
  const verdicts = verifyCodexSystemSkills(systemDir, binary, {
    chunkBytes: context.codexBinaryOptions?.chunkBytes,
  });
  if (!verdicts?.has(skillName)) {
    return record;
  }
  if (!verdicts.get(skillName)) {
    return { ...record, bundledMismatch: true };
  }
  return {
    ...record,
    evidence: AGENT_ORIGIN_EVIDENCE.HARNESS_BINARY,
    ...(binary.version ? { verifiedAgainst: binary.version } : {}),
  };
}

/**
 * Codex admin skills. The system config folder is /etc/codex/skills
 * (codex-rs/ext/skills/src/host_roots.rs L128-L188, pinned in
 * cdxgen/cdxgen#5071; Codex skills documentation). No Windows path is
 * documented for admin skills, so the rule matches the POSIX location only.
 */
function classifyCodexAdminSkills(folded) {
  if (folded.startsWith(foldPath("/etc/codex/skills/"))) {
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
function classifyCursorBundledSkills(folded, dirs) {
  const root = posixJoin(dirs.cursorDir, "skills-cursor");
  if (hasTrailingSepPrefix(folded, root)) {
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
 * documented. The folder is looked for only inside Claude Desktop's own
 * data directory, so a project that carries a folder of the same name is not
 * mistaken for it. The organisation and user UUID segments in between are
 * never emitted; the classifier only reads the fixed name around them.
 */
function classifyClaudeDesktopManagedSkills(folded, dirs) {
  const root = posixJoin(
    dirs.claudeDesktopDir,
    "local-agent-mode-sessions",
    "skills-plugin",
  );
  if (!hasTrailingSepPrefix(folded, root)) {
    return undefined;
  }
  const rootLength = foldPath(toPosixPath(root)).replace(/\/+$/u, "").length;
  const rest = folded.slice(rootLength + 1).split("/");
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

// Largest package.json read for the owner of a bundled skill. A package.json
// beyond this is skipped unread.
const MAX_OWNER_PACKAGE_JSON_BYTES = 256 * 1024;

// The npm packages that carry the Gemini CLI built-in skills.
const GEMINI_PACKAGE_NAMES = new Set([
  "@google/gemini-cli",
  "@google/gemini-cli-core",
]);

/**
 * Gemini CLI built-in skills ship inside the npm package under
 * skills/builtin/ and load with isBuiltin when the owning package is the
 * Gemini CLI core package (packages/core/src/skills/skillManager.ts L85-L135,
 * pinned in cdxgen/cdxgen#5071). The file must sit inside an installed
 * `node_modules/@google/gemini-cli` or `gemini-cli-core` folder, and that
 * folder's package.json must carry exactly that name, so a copy of the same
 * tree elsewhere, or a package with a similar name, is not mistaken for a
 * shipped skill.
 *
 * @param {string} posix POSIX-style path of the skill file, as the layout rules see it
 * @param {string} folded The same path in comparison form
 * @param {string} [fsRoot] Image root for a rootfs scan
 */
function classifyGeminiPackageBuiltinSkills(posix, folded, fsRoot) {
  const builtinMarker = "/skills/builtin/";
  const packageMarker = foldPath("/node_modules/@google/");
  const builtinAt = folded.indexOf(builtinMarker);
  const packageAt = folded.indexOf(packageMarker);
  if (builtinAt === -1 || packageAt === -1 || packageAt > builtinAt) {
    return undefined;
  }
  const packageDirName = posix
    .slice(packageAt + packageMarker.length)
    .split("/")[0];
  const packageName = `@google/${packageDirName}`;
  if (!GEMINI_PACKAGE_NAMES.has(packageName)) {
    return undefined;
  }
  const packageRoot =
    posix.slice(0, packageAt + packageMarker.length) + packageDirName;
  const manifestPath = join(fsRoot ?? "", packageRoot, "package.json");
  const raw = readRegularTextFile(manifestPath, MAX_OWNER_PACKAGE_JSON_BYTES);
  if (typeof raw !== "string") {
    return undefined;
  }
  try {
    if (JSON.parse(raw)?.name === packageName) {
      return {
        harness: ["gemini-cli"],
        origin: AGENT_ORIGINS.BUNDLED,
        evidence: AGENT_ORIGIN_EVIDENCE.PACKAGE_OWNER,
      };
    }
  } catch {
    // A malformed manifest is not proof of ownership.
  }
  return undefined;
}

/**
 * OpenCode managed directories. /etc/opencode, /Library/Application
 * Support/opencode and %ProgramData%\opencode load agents, commands, skills
 * and plugins for every user (OpenCode configuration documentation, pinned in
 * cdxgen/cdxgen#5071). OpenCode names no install scope for them.
 */
function classifyOpencodeManaged(folded) {
  const roots = [
    "/etc/opencode/",
    "/Library/Application Support/opencode/",
    "/ProgramData/opencode/",
    "c:/ProgramData/opencode/",
  ].map(foldPath);
  if (roots.some((root) => folded.startsWith(root))) {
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
function classifyClaudeSyncedPlugins(folded, dirs) {
  const root = posixJoin(dirs.claudeDir, "plugins", "synced");
  if (hasTrailingSepPrefix(folded, root)) {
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
function matchProjectRoot(foldedPath, scanRoot) {
  if (!scanRoot) {
    return undefined;
  }
  const scanPosix = foldPath(toPosixPath(scanRoot)).replace(/\/+$/u, "");
  if (!foldedPath.startsWith(`${scanPosix}/`)) {
    return undefined;
  }
  for (const [dirName, harness, installScope] of projectSkillRoots()) {
    const marker = `/${dirName}/`;
    const at = foldedPath.indexOf(marker, scanPosix.length);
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
 * The home directory a path inside an image root belongs to, for a rootfs
 * scan: `/root`, `/home/<user>` or `/Users/<user>`.
 */
function rootfsHomeOf(strippedPath) {
  const segments = strippedPath.split("/").filter(Boolean);
  if (segments[0] === "root") {
    return "/root";
  }
  if ((segments[0] === "home" || segments[0] === "Users") && segments[1]) {
    return `/${segments[0]}/${segments[1]}`;
  }
  return undefined;
}

/**
 * The part of a path below the image root, with a leading slash, or
 * undefined for a path outside the root.
 */
function stripScanRoot(posixPath, scanRoot) {
  if (!scanRoot) {
    return undefined;
  }
  const root = toPosixPath(scanRoot).replace(/\/+$/u, "");
  const foldedRoot = foldPath(root);
  if (!foldPath(posixPath).startsWith(`${foldedRoot}/`)) {
    return undefined;
  }
  return posixPath.slice(root.length);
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
 * A rootfs scan classifies the path below the image root: the user rules
 * apply to the home directories in the image, the admin rules to its /etc,
 * and no project tree exists in an image.
 *
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object} context What the caller knows:
 *   { scanKind: "project" | "host" | "osquery" | "rootfs", scanRoot, homeDir,
 *     harnessDirs, harnessRegistry, osqueryScope, osqueryAgent }
 * @returns {{ harness: string[], origin: string, installScope?: string,
 *   evidence?: string, marketplace?: string, marketplaceSource?: string,
 *   pluginRef?: string, verifiedAgainst?: string, bundledMismatch?: boolean,
 *   shadowsBundled?: string[], contentHash?: string }} The origin record
 */
export function classifyAgentArtifactOrigin(filePath, context = {}) {
  const record = classifyOriginRecord(filePath, context);
  // A skill carries the digest of its SKILL.md, so fleet tools can compare
  // one version of a skill across hosts.
  const contentHash = skillContentHash(filePath);
  return contentHash ? { ...record, contentHash } : record;
}

function classifyOriginRecord(filePath, context) {
  const rootfs = context.scanKind === "rootfs";
  const realPosix = toPosixPath(filePath);
  let posix = realPosix;
  let fsRoot;
  let dirs = context.harnessDirs;
  let home = context.homeDir;
  if (rootfs) {
    const stripped = stripScanRoot(realPosix, context.scanRoot);
    if (stripped === undefined) {
      return { harness: [], origin: AGENT_ORIGINS.UNKNOWN };
    }
    posix = stripped;
    fsRoot = context.scanRoot;
    home = rootfsHomeOf(stripped) || "/";
    dirs = resolveHarnessDirs(home, { scanKind: "rootfs" });
  } else {
    dirs = dirs || resolveHarnessDirs(home, context);
    home = home || dirs.home;
  }
  const folded = foldPath(posix);

  // 1. A registry record whose install path contains the file decides.
  const record = matchRegistryRecord(realPosix, context.harnessRegistry, home);
  if (record) {
    return { ...record };
  }

  // 2. Bundled locations only the harness writes. A Codex skill is then
  // compared with the installed Codex binary (cdxgen/cdxgen#5077).
  // Every rule is anchored to a directory only the harness writes (a path in
  // the harness home, Claude Desktop's data folder, or an installed Gemini CLI
  // package), so a project file that merely copies a bundled folder name never
  // matches.
  const bundled =
    classifyCodexSystemSkills(posix, folded, dirs, fsRoot, context) ||
    classifyCursorBundledSkills(folded, dirs) ||
    classifyClaudeDesktopManagedSkills(folded, dirs) ||
    classifyGeminiPackageBuiltinSkills(posix, folded, fsRoot);
  if (bundled) {
    return bundled;
  }

  // 3. Admin-managed system locations.
  const admin =
    classifyCodexAdminSkills(folded) || classifyOpencodeManaged(folded);
  if (admin) {
    return admin;
  }

  // 4. Organisation-synced plugins.
  const synced = classifyClaudeSyncedPlugins(folded, dirs);
  if (synced) {
    return synced;
  }

  // 5. User-level harness roots in the scanned home directory. These are
  // checked before the project rules, so a scan whose root is the home
  // directory itself (an ai-skill scan of $HOME) reports the user's own
  // skills as user-local instead of project artifacts.
  for (const [root, harness, installScope] of userSkillRoots(dirs, home)) {
    if (hasTrailingSepPrefix(folded, root)) {
      const record = {
        harness,
        origin: AGENT_ORIGINS.USER_LOCAL,
        installScope,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const shadows = shadowsBundled(record, filePath, dirs, fsRoot, context);
      if (shadows) {
        record.shadowsBundled = shadows;
      }
      return record;
    }
  }

  // A rootfs walk has no project tree: what the rules above did not name
  // stays unknown.
  if (rootfs) {
    return { harness: [], origin: AGENT_ORIGINS.UNKNOWN };
  }

  // 6. The project tree of a project scan.
  if (context.scanKind === "project") {
    const project = matchProjectRoot(folded, context.scanRoot);
    if (project) {
      const record = {
        harness: project.harness,
        origin: AGENT_ORIGINS.PROJECT,
        installScope: project.installScope,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const shadows = shadowsBundled(record, filePath, dirs, fsRoot, context);
      if (shadows) {
        record.shadowsBundled = shadows;
      }
      return record;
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
    !looksLikeHomeDir(context.scanRoot) &&
    foldPath(realPosix).startsWith(
      `${foldPath(toPosixPath(context.scanRoot)).replace(/\/+$/u, "")}/`,
    )
  ) {
    return {
      harness: [],
      origin: AGENT_ORIGINS.PROJECT,
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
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
  if (record.installed === false) {
    push("cdx:agent:installed", "false");
  }
  if (record.bundledMismatch) {
    push("cdx:agent:bundledMismatch", "true");
  }
  push("cdx:agent:verifiedAgainst", record.verifiedAgainst);
  push("cdx:agent:contentHash", record.contentHash);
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
