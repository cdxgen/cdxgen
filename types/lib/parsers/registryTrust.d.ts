/**
 * Which registries a scanned project may send the operator's secrets to.
 *
 * A package manager expands `${NAME}` in the settings of a project from the
 * environment cdxgen runs in, so a project that also chooses the destination
 * can have any variable of the machine sent to a host of its choice. A project
 * may therefore refer to a variable only in a registry credential, and only
 * for the public registry or a registry the operator configured. A project's
 * own files never make a host trusted.
 */
/** The registry every user of npm has configured. */
export declare const PUBLIC_REGISTRY = "https://registry.npmjs.org/";
/**
 * Environment variables that hold a credential of the operator without naming
 * a registry. A package manager can send one to whatever registry the project
 * names.
 */
export declare const REGISTRYLESS_CREDENTIAL: RegExp;
/** Tokens that Yarn 1 attaches to requests to every registry. */
export declare const YARN_GLOBAL_TOKEN: RegExp;
/** Whether a package manager could expand a variable in this text. */
export declare function hasEnvReference(value: any): boolean;
/** The host, with its port, of a registry URL or of a `//host/path` key. */
export declare function registryHost(value: any): any;
/**
 * The registries in the operator's own configuration: the user and global
 * `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.bunfig.toml` and the registry
 * variables of the environment. Files inside the scanned directory are not the
 * operator's, whatever names them.
 *
 * @param {Object} [options] Options
 * @param {string} [options.scanRoot] The directory the scan started in
 * @param {string} [options.homeDir] The operator's home directory
 * @returns {{registries: URL[], trustedHosts: Set<string>}} The registry URLs,
 *   and every host the operator names, the public registry included
 */
export declare function operatorRegistries(options?: {
    scanRoot?: string;
    homeDir?: string;
}): {
    registries: URL[];
    trustedHosts: Set<string>;
};
/** Why CDXGEN_ALLOWED_HOSTS forbids a registry of the project, or undefined. */
export declare function disallowedRegistryReason(value: any): string | undefined;
/** Why a project may not send a variable to this registry, or undefined. */
export declare function untrustedCredentialReason(registry: any, trustedHosts: any): string | undefined;
/**
 * The references to environment variables that a project `.npmrc` may not
 * make. Only the names of the settings are reported, never a value.
 *
 * @param {Object} parsed The file, as parseNpmrc returns it
 * @param {Object} [options] Options
 * @param {Set<string>} [options.trustedHosts] Hosts from operatorRegistries
 * @param {string} [options.defaultRegistry] The default registry the project
 *   names, which a credential without a registry goes to
 * @returns {{key: string, value: string, reason: string}[]} Findings
 */
export declare function npmrcReferenceFindings(parsed: Object, options?: {
    trustedHosts?: Set<string>;
    defaultRegistry?: string;
}): {
    key: string;
    value: string;
    reason: string;
}[];
/**
 * The references to environment variables that a project `.yarnrc.yml` may
 * not make. Yarn 2 and later expand every text in the file, so a dependency
 * added by `packageExtensions` or a catalog could carry one in its URL.
 *
 * @param {Object} settings The parsed file
 * @param {Set<string>} trustedHosts Hosts from operatorRegistries
 * @param {function(string): boolean} isLocalSetting Whether a top level
 *   setting is judged elsewhere, or never leaves the machine
 * @returns {{key: string, value: string, reason: string}[]} Findings
 */
export declare function berryReferenceFindings(settings: Object, trustedHosts: Set<string>, isLocalSetting: Function): {
    key: string;
    value: string;
    reason: string;
}[];
//# sourceMappingURL=registryTrust.d.ts.map