/**
 * Identifies the call a flow node stands for, so the flow that names an
 * algorithm and the flow that carries data into the same call meet.
 *
 * @param {Object} node Flow node
 * @returns {string} Key of the call
 */
export declare function operationNodeKey(node: Object): string;
/**
 * Whether a flow node is a call tagged as cryptographic.
 *
 * @param {Object} node Flow node
 * @returns {boolean}
 */
export declare function isCryptoCallNode(node: Object): boolean;
/**
 * Indexes, for every cryptographic call an entry flow runs into, the shortest
 * call stack to it, the kinds of sensitive data carried there and the entry
 * functions it was carried from.
 *
 * @param {Object[]} reachables Flows of atom's reachables slice
 * @returns {Map<string, {frames: Object[], protects: Set<string>, entries: Map<string, Object>}>}
 *   Facts by `operationNodeKey`
 */
export declare function indexEntryFlows(reachables: Object[]): Map<string, {
    frames: Object[];
    protects: Set<string>;
    entries: Map<string, Object>;
}>;
/**
 * The facts of the entry flows that run into any of a component's calls.
 *
 * @param {Map} calls Result of `indexEntryFlows`
 * @param {Iterable<string>} keys Calls of the component
 * @param {Set<string>} operations What the component's calls do
 * @returns {{frames: (Object[]|undefined), protects: string[], entries: Object[]}}
 */
export declare function entryFlowFacts(calls: Map<any, any>, keys: Iterable<string>, operations: Set<string>): {
    frames: (Object[] | undefined);
    protects: string[];
    entries: Object[];
};
/**
 * The routes of JVM handler functions, from the annotations of atom's usages
 * slice: `POST /login`, with the class-level prefix when the file states one.
 *
 * A route is left out when it cannot be told apart, which is when a file that
 * holds several types also holds a class-level mapping.
 *
 * @param {Object} usageSlice atom usages slice
 * @returns {(entry: {file: string, className: string, method: string}) => string[]}
 */
export declare function annotatedRoutes(usageSlice: Object): (entry: {
    file: string;
    className: string;
    method: string;
}) => string[];
//# sourceMappingURL=atomReach.d.ts.map