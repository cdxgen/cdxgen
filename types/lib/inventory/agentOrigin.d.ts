/**
 * Where an agent artifact (a skill, plugin, subagent, command, hook file or
 * MCP server) came from, whichever discovery path found it.
 *
 * The values are tried in this order by classifyAgentArtifactOrigin(), and the
 * first match wins. `unknown` is a real answer: the artifact is reported, but
 * nothing about its origin is guessed.
 */
export declare const AGENT_ORIGINS: {
    BUNDLED: string;
    ADMIN: string;
    ORG_SYNCED: string;
    VENDOR_MARKETPLACE: string;
    VENDOR_LISTED_THIRD_PARTY: string;
    THIRD_PARTY_MARKETPLACE: string;
    PACKAGE_REGISTRY: string;
    PROJECT: string;
    USER_LOCAL: string;
    UNKNOWN: string;
};
/** What the origin decision rests on. Rules may treat `path-convention` as weaker than the rest. */
export declare const AGENT_ORIGIN_EVIDENCE: {
    REGISTRY_RECORD: string;
    MARKER_FILE: string;
    RESERVED_MARKETPLACE: string;
    HARNESS_BINARY: string;
    PACKAGE_OWNER: string;
    PATH_CONVENTION: string;
};
/**
 * The harnesses whose loaders this vocabulary names. A file read by several
 * harnesses, such as `.agents/skills`, carries a comma-separated sorted list.
 */
export declare const AGENT_HARNESSES: string[];
export declare const AGENT_ORIGIN_PROPERTY_NAMES: {
    harness: string;
    origin: string;
    installScope: string;
    evidence: string;
    marketplace: string;
    marketplaceSource: string;
    pluginRef: string;
};
/**
 * Reads the fingerprint Codex writes to .codex-system-skills.marker. Codex
 * writes 16 lower-case hex digits, so a marker with any other content is not
 * evidence that Codex installed the skills beside it.
 *
 * @param {string} markerPath Absolute path of the marker file
 * @returns {string|undefined} The fingerprint, or undefined when the file is missing or malformed
 */
export declare function readCodexSystemSkillsFingerprint(markerPath: string): string | undefined;
/**
 * SHA-256 of a skill's SKILL.md, hex, so the same version of a skill can be
 * compared across hosts. A link, a directory or a file over 1 MiB gives no
 * hash.
 *
 * @param {string} filePath Absolute path of the skill file
 * @returns {string|undefined} The digest, or undefined
 */
export declare function skillContentHash(filePath: string): string | undefined;
/**
 * The cdx:agent:contentHash property of a skill file, as a list that is
 * empty when the file cannot be hashed.
 *
 * @param {string} filePath Absolute path of the skill file
 * @returns {Object[]} Property list
 */
export declare function skillContentHashProperties(filePath: string): Object[];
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
export declare function resolveHarnessDirs(homeDir?: string, context?: Object): Object;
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
export declare function looksLikeHomeDir(rootDir: string): boolean;
/**
 * Normalise a path to forward slashes for segment comparisons. A Windows
 * drive letter is lower-cased, since `C:` and `c:` name one drive.
 *
 * @param {string} p Path
 * @returns {string} The POSIX-style form
 */
export declare function toPosixPath(p: string): string;
/**
 * Read a JSON file of a bounded size, returning undefined for a missing,
 * oversized or malformed file. Registry files that cannot be parsed are the
 * caller's problem; this only keeps the read safe.
 *
 * @param {string} filePath Path to read
 * @param {number} [maxBytes] Size limit
 * @returns {Object|undefined} Parsed object
 */
export declare function readBoundedJson(filePath: string, maxBytes?: number): Object | undefined;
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
export declare function reduceMarketplaceSource(source: Object | string | undefined): string | undefined;
/**
 * The `<plugin>@<marketplace>` reference that groups a plugin's contents.
 *
 * @param {string} pluginName Plugin name
 * @param {string|undefined} marketplace Marketplace name
 * @returns {string|undefined} The reference, or undefined without a marketplace
 */
export declare function pluginRefFor(pluginName: string, marketplace: string | undefined): string | undefined;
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
export declare function isUsableInstallPrefix(prefix: string, homeDir?: string): boolean;
/**
 * Whether a file lies under an install path, comparing as the file system
 * does and treating Windows and POSIX separators alike.
 *
 * @param {string} filePath Path of the file
 * @param {string} prefix Install path
 * @param {string} [homeDir] Home directory, for the prefix check
 * @returns {boolean} True when the prefix is usable and contains the file
 */
export declare function isUnderInstallPath(filePath: string, prefix: string, homeDir?: string): boolean;
/**
 * Match a file path against the harness registry's install-path prefixes.
 * Prefixes that fail isUsableInstallPrefix() are ignored.
 *
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object|undefined} harnessRegistry Registry built by loadHarnessRegistries()
 * @param {string} [homeDir] Home directory the registry was read from
 * @returns {Object|undefined} The record whose install path contains the file
 */
export declare function matchRegistryRecord(filePath: string, harnessRegistry: Object | undefined, homeDir?: string): Object | undefined;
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
export declare function classifyAgentArtifactOrigin(filePath: string, context?: Object): {
    harness: string[];
    origin: string;
    installScope?: string;
    evidence?: string;
    marketplace?: string;
    marketplaceSource?: string;
    pluginRef?: string;
    verifiedAgainst?: string;
    bundledMismatch?: boolean;
    shadowsBundled?: string[];
    contentHash?: string;
};
/**
 * Turn an origin record into cdx:agent:* properties. Values pass the BOM
 * property sanitizer, so a marketplace name that carries a token cannot
 * reach a BOM through them.
 *
 * @param {Object} record An origin record from classifyAgentArtifactOrigin()
 *   or a registry reader
 * @returns {Object[]} Property list
 */
export declare function agentOriginProperties(record?: Object): Object[];
/**
 * Attach the origin properties of an artifact to an existing property list,
 * keeping the first value of each property name.
 *
 * @param {Object[]} properties Property list to extend
 * @param {string} filePath Absolute path of the artifact's main file
 * @param {Object} context Classifier context
 * @returns {Object} The origin record that was applied
 */
export declare function addAgentOriginProperties(properties: Object[], filePath: string, context: Object): Object;
//# sourceMappingURL=agentOrigin.d.ts.map