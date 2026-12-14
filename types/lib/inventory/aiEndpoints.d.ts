/**
 * Host patterns of the hosted providers, in table order.
 *
 * @type {Array<[string, RegExp]>}
 */
export declare const HOST_PROVIDER_PATTERNS: Array<[string, RegExp]>;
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
 * Conventional loopback port of each local inference server.
 *
 * @type {Map<string, string>}
 */
export declare const LOCAL_INFERENCE_PORTS: Map<string, string>;
/**
 * Display name of a provider, when the table has one.
 *
 * @param {string} provider Provider id
 * @returns {string|undefined} Display name
 */
export declare const providerDisplayName: (provider: string) => string | undefined;
//# sourceMappingURL=aiEndpoints.d.ts.map