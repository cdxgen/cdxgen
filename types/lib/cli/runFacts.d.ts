/**
 * The facts of one cdxgen run, as the closing summary reports them. The figures
 * follow the kind of BOM that was asked for, so that `cdxgen -t ai` and `aibom`
 * count the same things.
 */
/**
 * Follow the progress events of a run and keep what the summary needs.
 *
 * @returns {{listen: (event: Object) => void, planned: Map<string, string>, failed: Map<string, {name: string, reason: string, count: number}>, found: Set<string>}}
 */
export declare function createRunCollector(): {
    listen: (event: Object) => void;
    planned: Map<string, string>;
    failed: Map<string, {
        name: string;
        reason: string;
        count: number;
    }>;
    found: Set<string>;
};
/**
 * The kind of BOM a run was asked for.
 *
 * @param {Object} facts
 * @param {Object} facts.options CLI options
 * @param {string} facts.command Invoked command name
 * @param {Set<string>} facts.formats Output formats
 * @param {Object} [facts.bomJson] Generated BOM
 * @returns {"spdx"|"obom"|"ai"|"cbom"|"saas"|"packages"} Kind
 */
export declare function bomKind({ options, command, formats, bomJson }: {
    options: Object;
    command: string;
    formats: Set<string>;
    bomJson?: Object;
}): "spdx" | "obom" | "ai" | "cbom" | "saas" | "packages";
/**
 * The one command suggested after a run.
 *
 * @param {Object} facts
 * @param {string} facts.command Invoked command name
 * @param {string} facts.path Scanned path as given
 * @param {Object} facts.options CLI options
 * @param {string[]} facts.failedSteps Ids of the failed steps
 * @param {string} [facts.bomFile] CycloneDX file written
 * @returns {string|undefined} Command line
 */
export declare function nextCommand({ command, path, options, failedSteps, bomFile }: {
    command: string;
    path: string;
    options: Object;
    failedSteps: string[];
    bomFile?: string;
}): string | undefined;
/**
 * Build the facts of the closing summary.
 *
 * @param {Object} run
 * @param {string} run.command Invoked command name
 * @param {string} run.path Scanned path as given
 * @param {Object} run.options CLI options
 * @param {Object} [run.bomJson] CycloneDX BOM
 * @param {Object} [run.spdxJson] SPDX document
 * @param {Set<string>} run.formats Output formats
 * @param {ReturnType<typeof createRunCollector>} run.collector Events of the run
 * @param {Object[]} run.noteGroups Notes from `getNoteGroups`
 * @param {{label: string, path?: string, detail?: string}[]} run.outputs Outputs written
 * @param {string} [run.bomFile] CycloneDX file written
 * @param {number} run.elapsedMs Time taken
 * @param {number} run.exitStatus Exit status of the process
 * @returns {Object} Facts for `reportRun`
 */
export declare function buildRunFacts(run: {
    command: string;
    path: string;
    options: Object;
    bomJson?: Object;
    spdxJson?: Object;
    formats: Set<string>;
    collector: ReturnType<typeof createRunCollector>;
    noteGroups: Object[];
    outputs: {
        label: string;
        path?: string;
        detail?: string;
    }[];
    bomFile?: string;
    elapsedMs: number;
    exitStatus: number;
}): Object;
//# sourceMappingURL=runFacts.d.ts.map