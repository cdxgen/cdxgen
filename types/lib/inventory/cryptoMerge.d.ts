/**
 * The cryptoFunctions enum in CycloneDX schema order, with 2.0's `tagver`
 * after `tag`. Every producer and merge orders a component's functions by
 * it, so a merged list keeps one order whatever order the sightings came in.
 */
export declare const CRYPTO_FUNCTIONS_ORDER: string[];
/**
 * Merge the `key=value` parts of several occurrence additionalContext
 * strings. The first value of a key wins, and parts without a key are
 * dropped.
 *
 * @param {...(string|undefined)} contexts additionalContext strings, in priority order
 * @returns {string|undefined} The merged context, or undefined when no part has a key
 */
export declare function mergeOccurrenceContexts(...contexts: (string | undefined)[]): string | undefined;
/**
 * The cryptoFunctions a CycloneDX 1.x document can hold. `tagver` (checking
 * a supplied MAC tag) is a 2.0 function that every 1.x enum lacks (#5036),
 * so it becomes `tag`.
 *
 * @param {string[]} cryptoFunctions Functions, possibly with tagver
 * @returns {{cryptoFunctions: string[], downgraded: boolean}} The 1.x list and whether tagver was replaced
 */
export declare function downgradeTagverFunctions(cryptoFunctions: string[]): {
    cryptoFunctions: string[];
    downgraded: boolean;
};
/**
 * Unions occurrence lists by call site (location, line, offset, symbol),
 * merging each site's additionalContext parts (nameSource, primitive,
 * cryptoFunction, ...) instead of keeping duplicate occurrences that
 * differ only by context, or dropping the richer one (review B3).
 *
 * @param {Object[]} occurrences Occurrences from every sighting
 * @returns {Object[]} Merged occurrences, sorted by location/line/offset
 */
export declare function unionOccurrences(occurrences: Object[]): Object[];
/**
 * Split a `<file>:<line>:<column>` location. The line and the column are
 * undefined where the location does not state them.
 *
 * @param {string} location a `cdx:crypto:sourceLocation` value
 * @returns {{file: string, line: string|undefined, column: string|undefined}} its parts
 */
export declare function parseSourceLocation(location: string): {
    file: string;
    line: string | undefined;
    column: string | undefined;
};
/**
 * Merge the properties of a second sighting of an asset into the first. This
 * is the one definition of which properties repeat, for every merge of crypto
 * components: a repeatable property keeps each distinct value, a list property
 * joins its entries, and any other property keeps the value of the first. A
 * place stated with and without its column is listed once, with the column.
 * It runs while the evidence of the two is still separate.
 *
 * @param {object} existing component that stays, changed in place
 * @param {object} incoming component whose properties are added
 * @returns {void}
 */
export declare function mergeCryptoProperties(existing: object, incoming: object): void;
/**
 * Add the crypto components one analyzer found to those already known. An
 * asset both name keeps one component, with the lines and the properties of
 * both. What is known about the algorithm, and about a line, stays as it is.
 *
 * @param {object[]} known components, changed in place
 * @param {object[]} found components to add
 * @returns {object[]} known
 */
export declare function addCryptoComponents(known: object[], found: object[]): object[];
/**
 * Rewrite every reference through the alias map. Exported for
 * trimComponents' alias safety net: a merge that drops a bom-ref (two
 * sightings of one package spelling their refs differently) must not leave
 * references naming the dropped ref.
 *
 * @param {object[]} components Components, changed in place
 * @param {object[]} dependencies Dependency entries, changed in place
 * @param {Map} aliases lost bom-ref to the surviving bom-ref
 * @returns {number} how many references were rewritten
 */
export declare function rewriteRefs(components: object[], dependencies: object[], aliases: Map<any, any>): number;
/**
 * One merge-and-remap pass over a component list that contains
 * cryptographic assets. Without crypto assets it is a cheap no-op, so a
 * caller can run it on every BOM.
 *
 * @param {object[]} components Component list, changed in place
 * @param {object[]} [dependencies] Dependency entries, changed in place
 * @returns {{aliases: Map, rewrites: number}} the aliases that no longer
 *   resolve and how many references were rewritten through them
 */
export declare function mergeCryptoAssets(components: object[], dependencies?: object[]): {
    aliases: Map<any, any>;
    rewrites: number;
};
//# sourceMappingURL=cryptoMerge.d.ts.map