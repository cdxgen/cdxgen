/**
 * The fields kept of a golem report that is read in pieces. `true` keeps a
 * value whole, and the fields of a list are those of its entries. Everything
 * else is dropped, so a field that collectGolemEvidence, collectGolemServices
 * or mergeGolemReports starts to read has to be added here.
 * golemReport.poku.js fails when one of them reads a field that is missing.
 */
export declare const GOLEM_REPORT_FIELDS: {
    tool: boolean;
    runtime: boolean;
    options: boolean;
    rootModules: boolean;
    modules: boolean;
    diagnostics: boolean;
    stats: boolean;
    supplyChain: boolean;
    cgo: boolean;
    crypto: boolean;
    services: boolean;
    apiEndpoints: boolean;
    buildDirectives: boolean;
    nativeArtifacts: boolean;
    securitySignals: boolean;
    memorySafetyFindings: boolean;
    files: {
        generatedBy: boolean;
    };
    imports: {
        module: {
            purl: boolean;
            PURL: boolean;
            replace: {
                purl: boolean;
            };
        };
        range: {
            start: {
                filename: boolean;
                line: boolean;
            };
        };
        usageScope: boolean;
        direct: boolean;
        aliasKind: boolean;
    };
    usages: {
        id: boolean;
        kind: boolean;
        symbolKind: boolean;
        usageScope: boolean;
        call: boolean;
        module: {
            purl: boolean;
            PURL: boolean;
            replace: {
                purl: boolean;
            };
        };
        range: {
            start: {
                filename: boolean;
                line: boolean;
                column: boolean;
            };
        };
        enclosing: {
            id: boolean;
            kind: boolean;
            name: boolean;
        };
    };
    callGraph: {
        mode: boolean;
        algorithm: boolean;
        stats: boolean;
        roots: boolean;
        literalNodes: boolean;
        literalEdges: boolean;
        nodes: {
            id: boolean;
            name: boolean;
            label: boolean;
            kind: boolean;
            packagePath: boolean;
            purl: boolean;
            module: {
                path: boolean;
            };
            position: {
                filename: boolean;
                line: boolean;
                column: boolean;
            };
        };
        edges: {
            id: boolean;
            sourceId: boolean;
            targetId: boolean;
            sourceName: boolean;
            targetName: boolean;
            sourcePurl: boolean;
            sinkPurl: boolean;
            targetPurl: boolean;
            purls: boolean;
            callType: boolean;
            static: boolean;
            synthetic: boolean;
            collapsed: boolean;
            position: {
                filename: boolean;
                line: boolean;
                column: boolean;
            };
        };
    };
    dataFlow: {
        mode: boolean;
        stats: boolean;
        nodes: {
            id: boolean;
            name: boolean;
            symbol: boolean;
            kind: boolean;
            category: boolean;
            function: boolean;
            packagePath: boolean;
            purl: boolean;
            module: {
                purl: boolean;
                PURL: boolean;
                replace: {
                    purl: boolean;
                };
            };
            position: {
                filename: boolean;
                line: boolean;
                column: boolean;
            };
        };
        edges: {
            id: boolean;
        };
        summaries: {
            id: boolean;
        };
        slices: boolean;
    };
};
/**
 * Read a golem report in pieces, keeping the fields cdxgen uses.
 *
 * @param {string} jsonFile Report golem wrote
 * @param {Object} [options] Size overrides, for tests, as for readJsonFile
 * @returns {*} The narrowed report, or undefined when the heap of this process
 *   is too small for it
 * @throws {SyntaxError} When the file is malformed
 */
export declare function readLargeGolemReport(jsonFile: string, options?: Object): any;
//# sourceMappingURL=golemReport.d.ts.map