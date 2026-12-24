export declare const MAX_CALL_FRAMES = 64;
/**
 * Indexes proven call edges by caller, in an order that makes ties between
 * equally short paths resolve the same way on every run.
 *
 * @param {Iterable<{sourceId: string, targetId: string, position: (Object|undefined)}>} edges
 *   Calls the program makes as written
 * @returns {Map<string, Object[]>} Edges by caller
 */
export declare function indexCallEdges(edges: Iterable<{
    sourceId: string;
    targetId: string;
    position: (Object | undefined);
}>): Map<string, Object[]>;
/**
 * Walks a call graph from its entry points.
 *
 * @param {Object} graph
 * @param {Map<string, Object[]>} graph.edges Proven calls, as `indexCallEdges` gives them
 * @param {Map<string, Set<string>>} graph.entries Functions that serve an
 *   entry point, each with the labels of what it serves
 * @param {string[]} [graph.roots] Functions that start the program but expose
 *   nothing, such as `main`
 * @returns {{pathTo: (id: string) => (Object[]|undefined), labelsAt: (id: string) => string[]}}
 *   `pathTo` gives the calls of one shortest path, none for a function that
 *   is itself a source, or undefined when no source reaches it
 */
export declare function walkCallGraph({ edges, entries, roots }: {
    edges: Map<string, Object[]>;
    entries: Map<string, Set<string>>;
    roots?: string[];
}): {
    pathTo: (id: string) => (Object[] | undefined);
    labelsAt: (id: string) => string[];
};
/**
 * Picks, among the sites of one component, the one with the shortest path from
 * an entry point, and collects the labels of every entry point that reaches
 * any of them. Among equally short paths the first site wins, so the caller
 * gives the sites in a fixed order.
 *
 * @param {Object} walk Result of `walkCallGraph`
 * @param {Array<{functionId: string}>} sites Places the component is used
 * @returns {{site: (Object|undefined), path: (Object[]|undefined), exposedBy: string[]}}
 */
export declare function reachOfSites(walk: Object, sites: Array<{
    functionId: string;
}>): {
    site: (Object | undefined);
    path: (Object[] | undefined);
    exposedBy: string[];
};
/**
 * The file of a frame as the BOM may hold it: relative to the analyzed
 * directory, or nothing when it lies outside it.
 *
 * @param {string} file File as the analyzer reports it
 * @param {string} [base] Analyzed directory
 * @returns {string|undefined}
 */
export declare function frameFile(file: string, base?: string): string | undefined;
/**
 * Builds one call stack frame. `module` is required by CycloneDX 1.5 and
 * later, so it is the empty string when the engine names none.
 *
 * @param {Object} parts
 * @returns {Object}
 */
export declare function callFrame({ module, package: packageName, function: functionName, fullFilename, line, column, }: Object): Object;
/**
 * Writes what a walk proved about one crypto component.
 *
 * @param {Object} component Crypto component
 * @param {Object} facts
 * @param {string} facts.tool Engine name used in the property namespace
 * @param {Object[]} [facts.frames] Call stack, entry point first
 * @param {string} [facts.engine] Which engine answered
 * @param {string} [facts.granularity] What one frame stands for
 * @param {string[]} [facts.exposedBy] Entry points reaching the use
 * @param {string[]} [facts.protects] Sensitive data the use handles
 * @returns {void}
 */
export declare function applyCryptoReach(component: Object, { tool, frames, engine, granularity, exposedBy, protects }: {
    tool: string;
    frames?: Object[];
    engine?: string;
    granularity?: string;
    exposedBy?: string[];
    protects?: string[];
}): void;
//# sourceMappingURL=cryptoReach.d.ts.map