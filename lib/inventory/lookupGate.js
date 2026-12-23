/**
 * The question a call site asks before it builds or sends a lookup: would the
 * request tell an untrusted host an internal name? It is the decision the fetch
 * layer and the HTTP guard make, asked early enough that a skipped component is
 * neither requested nor retried.
 */

import { currentPackagePolicy } from "../core/packagePolicy.js";
import { findInternalRequest } from "../core/registryUrlDecoders.js";

/**
 * The first of the requests that must not be made. Nothing is recorded.
 *
 * @param {string[]} urls Request URLs
 * @param {Array<Object|undefined>} [identifiers] Every reading of the package
 *   asked about, such as `{type, namespace, name, purl, properties}`
 * @returns {{host: string, ecosystem: string}|undefined}
 */
export function findRefusedLookup(urls, identifiers = []) {
  const policy = currentPackagePolicy();
  for (const url of urls) {
    for (const identifier of identifiers.length ? identifiers : [undefined]) {
      const refused = findInternalRequest(policy, url, identifier);
      if (refused) {
        return refused;
      }
    }
  }
  return undefined;
}

/**
 * Whether a package may be looked up at these URLs. One suppressed lookup is
 * recorded when it may not, so the caller must then make none of the requests.
 *
 * @param {string[]} urls Request URLs
 * @param {Array<Object|undefined>} [identifiers] As for `findRefusedLookup`
 * @returns {boolean}
 */
export function mayRequest(urls, identifiers = []) {
  const refused = findRefusedLookup(urls, identifiers);
  if (refused) {
    currentPackagePolicy().recordSuppressed(refused.ecosystem, "internal-name");
  }
  return !refused;
}
