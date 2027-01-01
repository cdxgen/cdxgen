/**
 * Create the lookup of the gem a Ruby constant belongs to.
 *
 * The longest prefix of the constant that a gem claims decides. Claims on the
 * same prefix rank in this order: names collected from the gem
 * (`internal:Namespaces`), the table of known modules, the gem's name in camel
 * case, and the library a `-rails` gem wraps. The last two are guesses. They
 * are not made for a gem whose names were collected, and they give way to a
 * constant the scanned project declares itself. Two gems with an equal claim
 * leave the constant unattributed.
 *
 * @param {Object[]} components Components of the BOM that have a purl
 * @param {Object[]} collectedClaims Claims `{purl, names}` from collected names
 * @param {Object} userDefinedTypesMap Types the scanned sources declare
 * @param {string} [projectDir] Directory of the scanned sources
 * @returns {{gemOf: Function, runtimeGemOf: Function}} `gemOf(module, file)`
 *   returns `{purls, namesFrom}` or undefined; `runtimeGemOf(module)` the purls of the
 *   gem that replaces a library of the Ruby runtime
 */
export declare function createRubyConstantResolver(components: Object[], collectedClaims: Object[], userDefinedTypesMap: Object, projectDir?: string): {
    gemOf: Function;
    runtimeGemOf: Function;
};
/**
 * Record on a gem where the constant names its use sites were matched by come
 * from. The sources of an earlier run are kept, since its use sites are too.
 *
 * @param {Object} component Component, updated in place
 * @param {Set<string>|undefined} sources Values of `cdx:gem:namesFrom`
 */
export declare function recordGemNamesFrom(component: Object, sources: Set<string> | undefined): void;
//# sourceMappingURL=rubyNames.d.ts.map