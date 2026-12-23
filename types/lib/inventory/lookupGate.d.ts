/**
 * The question a call site asks before it builds or sends a lookup: would the
 * request tell an untrusted host an internal name? It is the decision the fetch
 * layer and the HTTP guard make, asked early enough that a skipped component is
 * neither requested nor retried.
 */
/**
 * The first of the requests that must not be made. Nothing is recorded.
 *
 * @param {string[]} urls Request URLs
 * @param {Array<Object|undefined>} [identifiers] Every reading of the package
 *   asked about, such as `{type, namespace, name, purl, properties}`
 * @returns {{host: string, ecosystem: string}|undefined}
 */
export declare function findRefusedLookup(urls: string[], identifiers?: Array<Object | undefined>): {
    host: string;
    ecosystem: string;
} | undefined;
/**
 * Whether a package may be looked up at these URLs. One suppressed lookup is
 * recorded when it may not, so the caller must then make none of the requests.
 *
 * @param {string[]} urls Request URLs
 * @param {Array<Object|undefined>} [identifiers] As for `findRefusedLookup`
 * @returns {boolean}
 */
export declare function mayRequest(urls: string[], identifiers?: Array<Object | undefined>): boolean;
//# sourceMappingURL=lookupGate.d.ts.map