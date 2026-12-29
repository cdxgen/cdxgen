/**
 * Lookups in a `romi/1` report: nodes by id and by parent, identities by node.
 */
/**
 * Index the nodes of a report by id and by parent, and the identities by node.
 *
 * @param {Object} report Valid romi report
 * @returns {{nodes: Map<string, Object>, children: Map<string, Object[]>,
 *   identities: Map<string, Object[]>}} The index
 */
export declare function indexFirmwareReport(report: Object): {
    nodes: Map<string, Object>;
    children: Map<string, Object[]>;
    identities: Map<string, Object[]>;
};
/**
 * The strongest identity of a node. A library inside the part is not what the
 * part itself is.
 *
 * @param {Object} index Index of the report
 * @param {string} id Node id
 * @returns {Object|undefined} Identity
 */
export declare function strongestIdentity(index: Object, id: string): Object | undefined;
/**
 * The nodes below a node in the order of the report, up to a limit.
 *
 * @param {Object} index Index of the report
 * @param {string} id Node id
 * @param {(node: Object) => boolean} [enter] Whether to look below a node
 * @param {number} [limit] Most nodes to visit
 * @returns {Generator<Object>} Nodes
 */
export declare function nodesBelow(index: Object, id: string, enter?: (node: Object) => boolean, limit?: number): Generator<Object>;
/**
 * The executable of a module: the node itself, or the first one in the
 * sections of a UEFI file.
 *
 * @param {Object} node Node of the module
 * @param {Object} index Index of the report
 * @returns {Object|undefined} Node of the executable
 */
export declare function moduleExecutable(node: Object, index: Object): Object | undefined;
//# sourceMappingURL=firmwareReportIndex.d.ts.map