/**
 * The internal package policy: which package names belong to the organization,
 * which hosts may be told about them, and what a run did to keep them in.
 *
 * One policy is built per run from the operator's options and environment,
 * pattern files, project configuration, server requests and detection. It
 * lives in an AsyncLocalStorage store (`withPackagePolicy`), so concurrent
 * runs in one process never see each other's patterns, and nothing is ever
 * written to `process.env`. Code outside a run gets a policy built from the
 * environment (`currentPackagePolicy`).
 *
 * Patterns and trusted hosts stay in memory. Everything this module reports
 * (`summary()`, errors and warnings) carries counts, ecosystems, source kinds
 * and positions, never the text of a pattern or a package name.
 *
 * `activity.js` and `fs.js` import this module, so it must import neither.
 */
/** Policy levels, from the loosest to the strictest. */
export declare const PACKAGE_POLICY_LEVELS: readonly string[];
/** Error code of a request refused because it names an internal package. */
export declare const INTERNAL_PACKAGE_ERROR_CODE = "CDXGEN_INTERNAL_PACKAGE";
/** Error code of an invalid pattern, level or trusted host. */
export declare const INTERNAL_PATTERN_ERROR_CODE = "CDXGEN_INTERNAL_PATTERN";
/** Most patterns a project configuration or a server request may list. */
export declare const UNTRUSTED_PATTERN_LIMIT = 200;
/** Longest pattern a project configuration or a server request may list. */
export declare const UNTRUSTED_PATTERN_LENGTH_LIMIT = 256;
/**
 * Public registry and metadata hosts, `{ host, ecosystem, decoder }`. None of
 * them is trusted unless the operator names it with `--internal-registry`.
 */
export declare const PUBLIC_REGISTRY_HOSTS: any;
/**
 * The public registry entry of a host.
 *
 * @param {string} hostname Host name, without a port
 * @returns {{host: string, ecosystem: string, decoder: string}|undefined}
 */
export declare function findPublicRegistry(hostname: string): {
    host: string;
    ecosystem: string;
    decoder: string;
} | undefined;
/**
 * The error a request that names an internal package is refused with. It
 * carries the host and the ecosystem, never the URL.
 *
 * @param {string} host Host the request was for
 * @param {string} [ecosystem] Ecosystem of the package
 * @returns {Error}
 */
export declare function createInternalPackageError(host: string, ecosystem?: string): Error;
/**
 * Build the policy of one run.
 *
 * @param {Object} [input]
 * @param {Object} [input.options] `internalPackagePrefix`,
 *   `internalPackagePrefixFile`, `internalRegistry`, `internalPackagePolicy`
 *   and `internalPackageDetect` are the operator's.
 *   `projectInternalPackagePrefix` and `projectInternalPackagePolicy` come from
 *   a project configuration file. `serverMode` (or `server`) and `secureMode`
 *   stop hosts that only the project names from being trusted.
 * @param {Object} [input.env] Environment variables, `process.env` by default
 * @param {Array<{patterns: string|string[], sourceKind: string, level?: string}>} [input.extraPatterns]
 *   Further sources, such as a server request with kind `server-request`
 * @param {Function} [input.readFile] Reads a pattern file
 * @returns {Object} The policy
 * @throws {Error} For an invalid pattern, level or trusted host of the
 *   operator, a project configuration or a request. The message names the
 *   position and a reason code, never the text.
 */
export declare function createPackagePolicy({ options, env, extraPatterns, readFile, }?: {
    options?: Object;
    env?: Object;
    extraPatterns?: Array<{
        patterns: string | string[];
        sourceKind: string;
        level?: string;
    }>;
    readFile?: Function;
}): Object;
/**
 * Run a function, and everything it starts, under a policy.
 *
 * @template T
 * @param {Object} policy A policy from `createPackagePolicy`
 * @param {() => T} fn Function to run
 * @returns {T} What `fn` returns
 */
export declare function withPackagePolicy<T>(policy: Object, fn: () => T): T;
/**
 * The policy of the current run, or one built from the environment for code
 * that runs outside of any. The latter is rebuilt when the variables it reads
 * change.
 *
 * The variables are read from `process.env` directly: this is asked on every
 * request and spawn, and recording the reads would add entries to the activity
 * report of a run that declares nothing.
 *
 * @returns {Object}
 * @throws {Error} When the environment holds an invalid pattern, level or host
 */
export declare function currentPackagePolicy(): Object;
//# sourceMappingURL=packagePolicy.d.ts.map