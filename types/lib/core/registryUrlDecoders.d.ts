/**
 * Read the package names out of the URLs of public registries, one small
 * decoder per host family. The HTTP guard and the fetch layer use this to
 * catch a request that names an internal package.
 *
 * A decoder returns the identifiers a URL names, an empty list for a URL that
 * names no package (a service index, a checksum database tile), or undefined
 * for a shape it does not know. Where a path is ambiguous, every reading is
 * returned: asking about one name too many only suppresses a request.
 */
/**
 * Read a URL of a public registry.
 *
 * @param {string|URL} url Request URL
 * @returns {{known: boolean, ecosystem: string|undefined, identifiers: Object[], parsed: boolean}}
 *   `known` for a public registry host. `parsed` is false when the shape of
 *   the URL is not understood.
 */
export declare function decodeRegistryUrl(url: string | URL): {
    known: boolean;
    ecosystem: string | undefined;
    identifiers: Object[];
    parsed: boolean;
};
/**
 * Decide whether a request would tell an untrusted host an internal name.
 *
 * @param {Object} policy The run's package policy
 * @param {string|URL} url Request URL
 * @param {Object} [identifier] What the caller says the request is about
 * @returns {{host: string, ecosystem: string}|undefined} Set when the request
 *   must not be made
 */
export declare function findInternalRequest(policy: Object, url: string | URL, identifier?: Object): {
    host: string;
    ecosystem: string;
} | undefined;
//# sourceMappingURL=registryUrlDecoders.d.ts.map