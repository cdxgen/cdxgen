/**
 * Describes how the sites of one crypto component are reached.
 *
 * @param {Object} golemReport Parsed golem report
 * @param {(a: string) => string} fileName Names a file as the BOM keeps it
 * @param {(a: Object) => ({endpoint: string, method: (string|undefined)}|undefined)} routeOf
 *   The route a golem endpoint registers
 * @returns {(a: Object[]) => {callstack: (Object|undefined), exposedBy: string[], protects: string[], engine: (string|undefined)}}
 *   Takes the sites of a component, each `{functionId, range, symbol}`
 */
export declare function golemCryptoReach(golemReport: Object, fileName: (a: string) => string, routeOf: (a: Object) => ({
    endpoint: string;
    method: (string | undefined);
} | undefined)): (a: Object[]) => {
    callstack: (Object | undefined);
    exposedBy: string[];
    protects: string[];
    engine: (string | undefined);
};
//# sourceMappingURL=golemCryptoReach.d.ts.map