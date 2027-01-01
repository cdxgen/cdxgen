export declare const AI_PROVIDERS_TABLE: any;
/**
 * The catalog's provider ids that name a provider cdxgen emits under
 * another id, mapped to the cdxgen id (azure to azure-openai, fireworks-ai
 * to fireworks), together with the opencode configuration ids that were
 * retired.
 *
 * @type {Map<string, string>}
 */
export declare const AI_PROVIDER_ALIASES: Map<string, string>;
/**
 * The id cdxgen emits for a provider id from any source: a catalog id, an
 * opencode configuration id, or a cdxgen id itself.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {string} The cdxgen provider id
 */
export declare const catalogProviderId: (provider: string) => string;
/**
 * Host patterns of the hosted providers, biggest catalogue first, so a host
 * that several providers share resolves the same way on every run.
 *
 * @type {Array<[string, RegExp]>}
 */
export declare const HOST_PROVIDER_PATTERNS: Array<[string, RegExp]>;
/**
 * The hosts the table knows, mapped to the providers that answer on them.
 * A host two different services share lists every provider behind it, so a
 * host alone cannot tell them apart.
 *
 * @type {Map<string, { pattern: RegExp, providers: string[] }>}
 */
export declare const HOST_PROVIDER_MAP: Map<string, {
    pattern: RegExp;
    providers: string[];
}>;
/**
 * Environment variable names that hold a provider key, mapped to the
 * providers they name. Variables of a whole cloud platform or developer
 * service (AWS_REGION, GITLAB_TOKEN), marked platform in the table, are left
 * out, because a program reads them for many reasons besides inference.
 *
 * @type {Map<string, string[]>}
 */
export declare const PROVIDER_ENVIRONMENT_VARIABLES: Map<string, string[]>;
/**
 * npm packages that name a provider, either an AI SDK package of it or a
 * native @opencode/ai/providers entrypoint, mapped to the providers they
 * name.
 *
 * @type {Map<string, string[]>}
 */
export declare const PROVIDER_NPM_PACKAGES: Map<string, string[]>;
/**
 * Canonical endpoint and provider url of each hosted provider with a known
 * base, and the url alone for a tenant-scoped provider. A provider with
 * neither has no entry.
 *
 * @type {Map<string, {endpoint?: string, url?: string}>}
 */
export declare const AI_PROVIDER_PROFILES: Map<string, {
    endpoint?: string;
    url?: string;
}>;
/**
 * Hosted providers by id, whether or not they have a profile.
 *
 * @type {Set<string>}
 */
export declare const HOSTED_PROVIDER_IDS: Set<string>;
/**
 * Hosted providers whose endpoint depends on the tenant or the region.
 *
 * @type {Set<string>}
 */
export declare const TENANT_SCOPED_PROVIDERS: Set<string>;
/**
 * Conventional loopback port of each local inference server. On a port two
 * runtimes share (jan and atomic-chat on 1337, llamafile and privatemode-ai
 * on 8080, ollama and qvac on 11434) the runtime marked portDefault keeps the
 * port; LOCAL_RUNTIMES_BY_PORT lists every runtime behind it.
 *
 * @type {Map<string, string>}
 */
export declare const LOCAL_INFERENCE_PORTS: Map<string, string>;
/**
 * Local inference runtimes by every port they are known to bind, shared or
 * not.
 *
 * @type {Map<string, string[]>}
 */
export declare const LOCAL_RUNTIMES_BY_PORT: Map<string, string[]>;
/**
 * Display name of a provider, when the table has one.
 *
 * @param {string} provider Provider id
 * @returns {string|undefined} Display name
 */
export declare const providerDisplayName: (provider: string) => string | undefined;
/**
 * Whether a loopback URL found in a text is that of an inference server. The
 * port alone says so only where no other kind of server uses it.
 *
 * @param {URL} url Parsed URL on the loopback interface
 * @param {Object} evidence What is known about the place of the URL
 * @param {string} evidence.before Text of the line before the URL
 * @param {boolean} evidence.hasAiImport Whether the file imports an AI package
 * @returns {boolean} true when the URL is an inference endpoint
 */
export declare const isLocalInferenceUrl: (url: URL, { before, hasAiImport }: {
    before: string;
    hasAiImport: boolean;
}) => boolean;
/**
 * Whether a URL on a host of a provider is an endpoint of its API, and not a
 * page to read, such as news, documentation or a repository. On a host that
 * serves the website, the URL must be below the path of the default endpoint
 * or have a path of the inference API.
 *
 * @param {string} provider Provider id the host belongs to
 * @param {URL} url Parsed URL
 * @returns {boolean} true when the URL is an endpoint
 */
export declare const isProviderEndpointUrl: (provider: string, url: URL) => boolean;
//# sourceMappingURL=aiEndpoints.d.ts.map