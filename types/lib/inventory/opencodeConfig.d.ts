/**
 * Migrate one V1 provider entry to the V2 shape: the npm package becomes
 * `package` with the `aisdk:` prefix unless it is already a native
 * `@opencode/ai` entrypoint, the api and baseURL options fold into
 * `settings.baseURL`, and the rest of the options fold into `settings`.
 *
 * @param {object} value V1 provider entry
 * @returns {object} The V2 provider entry
 */
export declare function migrateOpencodeProvider(value: object): object;
/**
 * Migrate one V1 agent or mode entry to the V2 shape: the prompt becomes
 * `system`, a disabled entry is marked, the permission and tools records
 * become permission rules, and a mode entry becomes a primary agent.
 *
 * @param {object} value V1 agent entry
 * @param {string} [mode] The mode a V1 `mode` entry ran in
 * @returns {object} The V2 agent entry
 */
export declare function migrateOpencodeAgent(value: object, mode?: string): object;
/**
 * Normalise an opencode configuration to the V2 keys, in the way opencode
 * 2 itself normalises a V1 one.
 *
 * @param {object} raw The parsed configuration document
 * @returns {{ config: object, legacyKeys: string[] }} The normalised
 *   configuration and the V1 keys it was written with
 */
export declare function normalizeOpencodeConfig(raw: object): {
    config: object;
    legacyKeys: string[];
};
/**
 * The permission posture of a V2 rule list: how many rules of each effect it
 * carries, and whether one of them allows every action on every resource.
 *
 * @param {object[]|object|string} permission A V2 rule list, or a V1 record
 * @returns {{ rules: number, allow: number, deny: number, ask: number, allowAll: boolean, deniedTools: string[], askedTools: string[] }}
 */
export declare function opencodePermissionSummary(permission: object[] | object | string): {
    rules: number;
    allow: number;
    deny: number;
    ask: number;
    allowAll: boolean;
    deniedTools: string[];
    askedTools: string[];
};
/**
 * Whether a permission, in the V1 shapes (a bare `allow`, or a record that
 * allows every tool or every shell command) or the V2 one (a rule list with
 * an allow-all rule), lets every tool run. An unrestricted shell counts,
 * since a shell command reaches everything the other tools do.
 *
 * @param {object|string|object[]} permission V1 or V2 permission
 * @returns {boolean} true when every tool is allowed
 */
export declare function opencodeAllowsAll(permission: object | string | object[]): boolean;
/**
 * The facts about a configured provider that may travel into a BOM: the
 * origin of its base URL (scheme, host and port; a path, query string or
 * userinfo never travels), the environment variable names its `{env:NAME}`
 * placeholders and `env` list read, whether a key is written out as a
 * literal, and the canonical provider a gateway entry names.
 *
 * @param {object} entry V2 `providers.<id>` entry
 * @returns {{endpoint: string|undefined, credentialVariables: string[], literalCredential: boolean, canonical: string|undefined}} Provider facts
 */
export declare function opencodeProviderFacts(entry: object): {
    endpoint: string | undefined;
    credentialVariables: string[];
    literalCredential: boolean;
    canonical: string | undefined;
};
/**
 * The provider ids that `provider.use` policies allow by name. A deny rule
 * names a provider the project must not use, and a wildcard or glob resource
 * names no single provider, so neither yields an id.
 *
 * @param {object} config Normalised V2 configuration
 * @returns {string[]} Allowed provider ids
 */
export declare function opencodePolicyProviders(config: object): string[];
/**
 * The kind of a plugin or provider package specifier: a file URL, a native
 * @opencode/ai entrypoint, an AI SDK package, a local path, or a plain npm
 * package.
 *
 * @param {string} specifier Package specifier as written
 * @returns {string|undefined} The kind
 */
export declare function opencodePackageKind(specifier: string): string | undefined;
/** The npm package name of a specifier, without the aisdk: prefix. */
export declare const opencodeBarePackage: (specifier: any) => string;
/**
 * The npm name and version of a specifier such as `opencode-notifier@1.2.0`.
 *
 * @param {string} spec Package specifier
 * @returns {{ name: string, version?: string }} The name and version
 */
export declare function opencodeNpmNameAndVersion(spec: string): {
    name: string;
    version?: string;
};
/**
 * The model reference a configuration value carries, in the explicit
 * `{providerID, model, variant}` form or as a string.
 *
 * @param {object|string} value Model value as written
 * @returns {string|undefined} The reference
 */
export declare function opencodeModelReference(value: object | string): string | undefined;
/**
 * Read the inference providers an installed opencode configuration names,
 * for a host scan: the providers it configures, the ones its model
 * references route to, and the ones its policies allow by name, in either generation of the configuration keys. The
 * service carries the identity the source collectors give the same
 * provider, so the two merge instead of splitting.
 *
 * @param {string} dir opencode configuration directory
 * @param {string} [home] Home directory, for path redaction
 * @returns {object[]} The provider services
 */
export declare function parseOpencodeProviderServices(dir: string, home?: string): object[];
//# sourceMappingURL=opencodeConfig.d.ts.map