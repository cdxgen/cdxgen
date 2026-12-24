/**
 * The spelling PHP names are compared in: lower case, without a leading
 * namespace separator.
 *
 * @param {string} name class, function or namespace name
 * @returns {string} comparable name
 */
export declare function phpName(name: string): string;
/**
 * Index the declared names of one component under an imports map. Class and
 * function names are matched whole. Entries ending in a backslash are namespace
 * prefixes and join the component's PSR prefixes in the imports map. Names
 * guessed from file names are kept apart and are only ever class names.
 *
 * @param {Object<string, string[]>} purlImportsMap imports by purl, extended in place
 * @param {Object} component CycloneDX component with a purl
 */
export declare function addPhpDeclaredNames(purlImportsMap: Record<string, string[]>, component: Object): void;
/**
 * The declared names indexed under an imports map.
 *
 * @param {Object} purlImportsMap imports by purl
 * @returns {Object|undefined} `{classes, functions, guesses, packages}` maps
 */
export declare function phpDeclaredNames(purlImportsMap: Object): Object | undefined;
/**
 * The purls declaring the whole name of a type from a slice: its class, or,
 * for a namespaced name without a member, a function.
 *
 * @param {Object} names index from `phpDeclaredNames`
 * @param {string} typeName type, possibly followed by a member
 * @returns {string[]|undefined} purls, empty when two packages declare the
 *   name, undefined when none does
 */
export declare function phpDeclaredTypePurls(names: Object, typeName: string): string[] | undefined;
/**
 * The purls a callsites record is credited to by the names of the BOM. The
 * installed class file decides first, then an exact declared name, then the
 * namespace prefixes, and a guess only when nothing else covers a class. A
 * function without a namespace is only matched by a declared function.
 *
 * @param {Object} record callsites record
 * @param {Object} lookup
 * @param {Object} [lookup.names] index from `phpDeclaredNames`
 * @param {Function} [lookup.classResolver] composer class file lookup
 * @param {Map<string, Set<string>>} lookup.purlsByComposerName purls by `vendor/name`
 * @param {Function} lookup.prefixClaim purls of the longest prefix covering a
 *   name: empty when packages share it, undefined when none covers it
 * @returns {string[]} purls
 */
export declare function phpRecordPurls(record: Object, { names, classResolver, purlsByComposerName, prefixClaim }: {
    names?: Object;
    classResolver?: Function;
    purlsByComposerName: Map<string, Set<string>>;
    prefixClaim: Function;
}): string[];
/**
 * Whether a type is one the scanned code defines, in any letter case.
 *
 * @param {Object<string, boolean>} userDefinedTypesMap the application's types
 * @param {string} typeName type name
 * @returns {boolean} true when the application defines it
 */
export declare function isPhpUserType(userDefinedTypesMap: Record<string, boolean>, typeName: string): boolean;
/**
 * The purls of a class without a namespace. Only a declared class counts:
 * guesses, functions and prefixes do not, since a slice does not say which
 * names are PHP's own.
 *
 * @param {string} className class name
 * @param {Object} purlImportsMap imports by purl
 * @param {Object<string, boolean>} userDefinedTypesMap the application's types
 * @param {Function} [classResolver] composer class file lookup
 * @returns {string[]} purls
 */
export declare function phpGlobalClassPurls(className: string, purlImportsMap: Object, userDefinedTypesMap: Record<string, boolean>, classResolver?: Function): string[];
/**
 * The uses of classes without a namespace in the usages of one slice, which
 * `isFilterableType` drops: types of values and parameters, and the class part
 * of method calls. Entries the scanned code defines are skipped.
 *
 * @param {Object[]} usages usages of an object slice
 * @param {string} fileName file of the slice
 * @returns {Map<string, Set<string>>} class name -> occurrence keys
 */
export declare function phpGlobalClassUses(usages: Object[], fileName: string): Map<string, Set<string>>;
//# sourceMappingURL=phpNames.d.ts.map