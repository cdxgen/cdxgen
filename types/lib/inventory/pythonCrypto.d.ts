/**
 * Whether a flow node belongs to a Python file.
 *
 * @param {Object} fnode Flow node
 * @returns {boolean} True for a node of a `.py` file
 */
export declare function isPythonFlowNode(fnode: Object): boolean;
/**
 * The `cryptography`, PyNaCl or PyCryptodome modes a flow names, by the
 * file and line of the node that names each.
 *
 * @param {Object[]} flowNodes Nodes of one flow
 * @returns {Object} Context for pythonCryptoNode
 */
export declare function pythonFlowContext(flowNodes: Object[]): Object;
/**
 * What one Python flow node says about the algorithms it uses.
 *
 * @param {Object} fnode Flow node with `code` and `fullName`
 * @param {Object} context pythonFlowContext of the node's flow
 * @returns {{usages: Object[], exclusive: boolean, viaMethod: boolean,
 *   owner: string|undefined}} `usages` in the shape of
 *   algorithmUsagesFromFlowNode. With `exclusive` they are all the node says,
 *   so its text is not parsed again. `viaMethod` marks a call on an object,
 *   which repeats the algorithm its constructor names. `owner` names the class
 *   the node's call belongs to.
 */
export declare function pythonCryptoNode(fnode: Object, context: Object): {
    usages: Object[];
    exclusive: boolean;
    viaMethod: boolean;
    owner: string | undefined;
};
/**
 * The operations one Python node's call performs, read from the method its
 * fullName names and from the calls its text writes.
 *
 * @param {Object} fnode Flow node
 * @param {string|undefined} owner Owner from pythonCryptoNode
 * @returns {Set<string>} Operation names (a subset of cryptoFunctions)
 */
export declare function pythonOperationHints(fnode: Object, owner: string | undefined): Set<string>;
/**
 * The operations an algorithm can perform among those its flow shows: a MAC
 * authenticates what the cipher beside it encrypts, and a digest never
 * encrypts.
 *
 * @param {Set<string>} operations Operations of the flow
 * @param {string|undefined} primitive Primitive of the algorithm
 * @returns {Set<string>} The operations that fit
 */
export declare function operationsForPrimitive(operations: Set<string>, primitive: string | undefined): Set<string>;
//# sourceMappingURL=pythonCrypto.d.ts.map