/**
 * golem analyzes one module per run when the analyzed directory holds a go.mod
 * or a go.work. These helpers find the modules of a project and fold the
 * reports of their runs into the single report the evidence code reads.
 */
/**
 * The module directories golem has to be run in, one run each, or an empty
 * list when a single run in the analyzed directory covers the project.
 *
 * A directory with a go.mod or a go.work is analyzed by golem as that module
 * alone, so nested modules need their own runs. A directory with neither makes
 * golem recurse by itself, which merges reports without keeping apart the
 * versions two modules select, so two or more modules are run here too.
 *
 * @param {string} analysisDir Directory golem would be run in
 * @param {object} [options={}] Evinse options; `exclude` applies
 * @returns {string[]} Module directories, the shallowest first
 */
export declare function findGolemModuleDirs(analysisDir: string, options?: object): string[];
/**
 * Whether the go command would read a go.work file for a module directory, so
 * that a module the file does not list cannot be loaded.
 *
 * @param {string} moduleDir Module directory
 * @returns {boolean} True when `GOWORK=off` would change the load
 */
export declare function goWorkApplies(moduleDir: string): boolean;
/**
 * Whether golem could not analyze the directory it was run in: there is no
 * report, or it has no main module and says why. A module without Go files, or
 * without any for this platform, has neither and is not a failure.
 *
 * @param {object|undefined} report Parsed golem report
 * @returns {boolean} True when the analysis failed
 */
export declare function isFailedGolemReport(report: object | undefined): boolean;
/**
 * Merge the golem reports of a project's modules into one report of the
 * analyzed directory, following golem's own merge of the modules it recurses
 * into. The reports are consumed.
 *
 * @param {Array<{dir: string, report: object}>} runs Module directory and
 *   report of every successful run, in module order
 * @param {string} scanDir Directory the analysis was asked for
 * @returns {object|undefined} The merged report, or undefined without runs
 */
export declare function mergeGolemReports(runs: Array<{
    dir: string;
    report: object;
}>, scanDir: string): object | undefined;
//# sourceMappingURL=golemModules.d.ts.map