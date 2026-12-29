/**
 * The closing summary of a run, as terminal lines, as plain lines and as a
 * record for the JSON log.
 *
 * Layer 0 and pure: the facts and the theme are arguments.
 */
/**
 * A path as the reader would type it: relative to the current directory when
 * the file is below it, and as given otherwise.
 *
 * @param {string} path Path
 * @param {string} [cwd] Current directory
 * @returns {string} Path to show
 */
export declare function displayPath(path: string, cwd?: string): string;
/**
 * Render the closing summary for a terminal.
 *
 * @param {Object} facts What happened in the run
 * @param {string} [facts.command] Command name
 * @param {"ok"|"partial"|"failed"|"empty"} facts.outcome Result of the run
 * @param {string} [facts.headline] First line, replacing the default sentence
 * @param {{label: string, value: number}[]} [facts.figures] Shares for the bar and legend
 * @param {number} facts.total Number of things found
 * @param {string} [facts.unit="components"] Plural name of those things
 * @param {number} [facts.ecosystems] Number of ecosystems with results
 * @param {number} facts.elapsedMs Time taken
 * @param {Object[]} [facts.notes] Note groups from `getNoteGroups`
 * @param {{label: string, path: string, detail: string}[]} [facts.outputs] Files written
 * @param {string} [facts.next] One suggested command
 * @param {string[]} [facts.gaps] What could not be found out
 * @param {string} [facts.searched] What was searched, shown when nothing was found
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} [view.columns=80] Terminal width
 * @param {Object} [view.features] Features from `detectTerminalFeatures`
 * @param {string} [view.cwd] Current directory, which paths below it are shown relative to
 * @param {boolean} [view.verbose] List every note and subject
 * @returns {string[]} Lines
 */
export declare function renderRunSummary(facts: {
    command?: string;
    outcome: "ok" | "partial" | "failed" | "empty";
    headline?: string;
    figures?: {
        label: string;
        value: number;
    }[];
    total: number;
    unit?: string;
    ecosystems?: number;
    elapsedMs: number;
    notes?: Object[];
    outputs?: {
        label: string;
        path: string;
        detail: string;
    }[];
    next?: string;
    gaps?: string[];
    searched?: string;
}, { theme, columns, features, verbose, cwd }: {
    theme: Object;
    columns?: number;
    features?: Object;
    cwd?: string;
    verbose?: boolean;
}): string[];
/**
 * Render the same facts as plain lines for a run without a terminal. The lines
 * hold no escape sequences and no drawing characters of their own.
 *
 * @param {Object} facts See {@link renderRunSummary}
 * @returns {string[]} Lines
 */
export declare function renderPlainSummary(facts: Object): string[];
/**
 * The facts of a run as one object for the JSON log. Every figure and note
 * group is included, and every string is sanitised.
 *
 * @param {Object} facts See {@link renderRunSummary}
 * @returns {Object} Record with only JSON values
 */
export declare function summaryRecord(facts: Object): Object;
//# sourceMappingURL=runSummary.d.ts.map