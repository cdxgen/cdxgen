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