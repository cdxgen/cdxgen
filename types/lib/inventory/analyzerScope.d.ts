export declare const getStaticNumberValue: (astNode: any) => any;
/**
 * Flatten a scalar or nested-array value into a single-level array of
 * individual resolved values.
 *
 * @param {*} value Scalar, array, or nested array of values.
 * @returns {Array} Flat array of individual values (empty for undefined).
 */
export declare const toResolvedValueArray: (value: any) => any[];
/**
 * Build a stable dedup key for a resolved value. Primitives and small objects
 * are keyed by a string that is prefixed with the type so that distinct types
 * never collide. Larger objects are their own key, because the size of their
 * serialized form is not bounded by the size of the source.
 *
 * @param {*} value Resolved value to key.
 * @returns {string|object} Stable dedup key (e.g. "string:abc", "object:{...}", or the object itself).
 */
export declare const resolvedValueKey: (value: any) => string | object;
/**
 * Merge one or more scalar/array resolved values into a single deduplicated
 * value, returning a scalar when only one unique value remains.
 *
 * @param {...*} values Resolved values to merge.
 * @returns {*} Merged scalar, deduplicated array, or undefined when empty.
 */
export declare const mergeResolvedValues: (...values: any[]) => any;
/**
 * Filter the resolved values within a scalar/array by a predicate and re-merge
 * the surviving values.
 *
 * @param {*} value Scalar or array of resolved values.
 * @param {(candidate: *) => boolean} predicate Predicate function to retain values.
 * @returns {*} Re-merged filtered result.
 */
export declare const filterResolvedValues: (value: any, predicate: (candidate: any) => boolean) => any;
/**
 * Determine whether every resolved value within a scalar/array satisfies the
 * given predicate.
 *
 * @param {*} value Scalar or array of resolved values.
 * @param {(candidate: *) => boolean} predicate Predicate function to test.
 * @returns {boolean} True when there is at least one value and all satisfy the predicate.
 */
export declare const hasOnlyResolvedValues: (value: any, predicate: (candidate: any) => boolean) => boolean;
/**
 * Read a named property from a statically-resolved object or array value,
 * mapping across array elements when the value is an array.
 *
 * @param {object|Array} objectValue Resolved object or array value.
 * @param {string} propertyName Property name to read.
 * @returns {*} The property value, a merged array of results, or undefined.
 */
export declare const getStaticObjectProperty: (objectValue: object | any[], propertyName: string) => any;
/**
 * Derive narrowed identifier-to-value bindings from a conditional AST node,
 * given whether the branch was taken.
 *
 * Handles parenthesized/type-cast wrappers, logical (&&, ||) and unary (!)
 * expressions, and equality (==, ===, !=, !==) comparisons between an
 * identifier and a literal.
 *
 * @param {object} astNode The conditional AST node to analyze.
 * @param {boolean} branchTaken Whether the consequent (true) or alternate (false) branch applies.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @returns {Map<string, *>|undefined} Map of identifier name to narrowed value, or undefined.
 */
export declare const deriveStaticNarrowingsFromCondition: (astNode: object, branchTaken: boolean, getLiteralStringValue: (node: object) => (string | undefined)) => Map<string, any> | undefined;
/**
 * Collect the same-module helpers whose returned value a call site can read
 * conservatively: functions whose parameters are plain identifiers and whose
 * body binds nothing but plain constants before its return statements. The
 * helper map holds the parameter names, those constants and the return
 * expressions, so a call with constant arguments resolves the returns with
 * the arguments and the body's own constants bound.
 *
 * @param {object} programNode The Program node of the file
 * @returns {Map<string, {parameters: {name: string, defaultNode?: object}[], locals: {name: string, initNode: object}[], returns: object[]}>} Helper bodies by name
 */
export declare const collectStaticHelperBodies: (programNode: object) => Map<string, {
    parameters: {
        name: string;
        defaultNode?: object;
    }[];
    locals: {
        name: string;
        initNode: object;
    }[];
    returns: object[];
}>;
/**
 * Best-effort static resolution of an AST node to a concrete value.
 *
 * Resolves literals, identifiers (via the provided name→value map),
 * conditional and logical expressions, member expressions, array and object
 * expressions, template literals, and binary concatenation. Recursion is
 * bounded by a depth limit to avoid unbounded analysis.
 *
 * @param {object} astNode The AST node to resolve.
 * @param {Map<string, *>} staticValueByName Map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @param {number} [depth=0] Current recursion depth (capped internally).
 * @param {((memberNode: object) => boolean)|undefined} [memberReadGuard=undefined] Guard that refuses an unsound member read.
 * @param {((name: string) => boolean)|undefined} [bindingNameFollowable=undefined] When given, a literal position follows a bare identifier only for a name it accepts.
 * @param {{has: function(string): boolean, get: function(string): object}|undefined} [staticHelperReturns=undefined] Lookup of the same-module helper bodies whose returns a call with constant arguments resolves; `has` answers only for a name that means the helper at the call.
 * @returns {*} The resolved value, or undefined when it cannot be determined.
 */
export declare const resolveStaticValue: (astNode: object, staticValueByName: Map<string, any>, getLiteralStringValue: (node: object) => (string | undefined), getMemberExpressionPropertyName: (node: object) => (string | undefined), depth?: number, memberReadGuard?: ((memberNode: object) => boolean) | undefined, bindingNameFollowable?: ((name: string) => boolean) | undefined, staticHelperReturns?: {
    has: Function;
    (string: any): boolean;
    get: Function;
    (string: any): object;
} | undefined) => any;
/**
 * Derive narrowed identifier-to-value bindings from a switch-case node by
 * inspecting the switch discriminant and fall-through case chain.
 *
 * @param {object} switchCaseNode The `SwitchCase` AST node currently in scope.
 * @param {object} switchStatementNode The enclosing `SwitchStatement` AST node.
 * @param {Map<string, *>} staticValueByName Map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @returns {Map<string, *>|undefined} Map of discriminant identifier name to narrowed value, or undefined.
 */
export declare const deriveStaticNarrowingsFromSwitchCase: (switchCaseNode: object, switchStatementNode: object, staticValueByName: Map<string, any>, getLiteralStringValue: (node: object) => (string | undefined), getMemberExpressionPropertyName: (node: object) => (string | undefined), memberReadGuard?: undefined) => Map<string, any> | undefined;
/**
 * Map of identifier name to known static value that also remembers the scope
 * each value was bound in. A value bound in one function is not the value of
 * a parameter or local of the same name in another function, so a lookup
 * made through getScopedStaticValueByName sees a scoped value only where the
 * name resolves to the scope that bound it. Values set with plain `set`
 * carry no scope and stay visible everywhere.
 */
export declare class ScopedBindingValues extends Map {
    ownerByName: Map<any, any>;
    scopeOfNameAt: (name: string, path: object) => object;
    /**
     * @param {(name: string, path: object) => object} scopeOfNameAt Returns the scope node a name refers to as seen from a Babel path.
     */
    constructor(scopeOfNameAt: (name: string, path: object) => object);
    /**
     * @param {string} name Identifier name.
     * @param {*} value Static value.
     * @param {object} owner Scope node that declares the binding.
     * @returns {ScopedBindingValues} This map.
     */
    setScoped(name: string, value: any, owner: object): ScopedBindingValues;
    set(name: any, value: any): this;
    delete(name: any): boolean;
    /**
     * @param {string} name Identifier name.
     * @param {object} [path] Babel path of the read.
     * @returns {boolean} False when the name at the path refers to another binding than the one the value was recorded for.
     */
    isVisibleAt(name: string, path?: object): boolean;
}
/**
 * Name-to-value lookup that layers the narrowings of one Babel path over the
 * shared map of known static values. Reads fall through to the shared map, so
 * creating a scope costs only its own narrowings rather than a copy of every
 * known value. Offers the `has`/`get`/`set` subset of `Map` that static
 * resolution uses.
 */
declare class ScopedStaticValues {
    staticValueByName: Map<string, any>;
    narrowedValueByName: Map<any, any>;
    path: object | undefined;
    /**
     * @param {Map<string, *>} staticValueByName Shared map of identifier name to known static value. Never modified.
     * @param {object} [path] Babel path the lookup is made from. A shared value recorded with an owning scope is visible only where the name still refers to that scope's binding.
     */
    constructor(staticValueByName: Map<string, any>, path?: object);
    sharedVisible(identifierName: any): any;
    /**
     * @param {string} identifierName Identifier name to look up.
     * @returns {boolean} True when a narrowed or shared value is known.
     */
    has(identifierName: string): boolean;
    /**
     * @param {string} identifierName Identifier name to look up.
     * @returns {*} The narrowed value when one exists, otherwise the shared value.
     */
    get(identifierName: string): any;
    /**
     * @param {string} identifierName Identifier name to narrow.
     * @param {*} value Narrowed value, visible to this scope only.
     * @returns {ScopedStaticValues} This lookup.
     */
    set(identifierName: string, value: any): ScopedStaticValues;
}
/**
 * Build a name-to-value lookup for a Babel path by starting from the provided
 * static values and applying narrowing derived from ancestor if-statements
 * and switch-cases.
 *
 * @param {object} path Babel traversal path whose ancestors are inspected.
 * @param {Map<string, *>} staticValueByName Initial map of identifier name to known static value.
 * @param {(node: object) => (string|undefined)} getLiteralStringValue Function to extract a literal string from an AST node.
 * @param {(node: object) => (string|undefined)} getMemberExpressionPropertyName Function to extract the property name from a member-expression node.
 * @returns {ScopedStaticValues} Scoped name-to-value lookup including ancestor narrowings.
 */
export declare const getScopedStaticValueByName: (path: object, staticValueByName: Map<string, any>, getLiteralStringValue: (node: object) => (string | undefined), getMemberExpressionPropertyName: (node: object) => (string | undefined), memberReadGuard?: undefined) => ScopedStaticValues;
export {};
//# sourceMappingURL=analyzerScope.d.ts.map