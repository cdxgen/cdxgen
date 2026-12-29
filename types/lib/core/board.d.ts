/**
 * The scan board: a plain data model built from progress events, and the
 * function that turns it into the rows drawn on a terminal.
 *
 * Layer 0 and pure. The model holds only structured-cloneable values, so it can
 * be handed to a worker thread.
 */
/**
 * Make untrusted text safe to place inside one terminal row: escape sequences
 * are removed and control characters become spaces.
 *
 * @param {unknown} value Text from a scanned project or another outside source
 * @returns {string} Text on one line without control characters
 */
export declare function cleanText(value: unknown): string;
/**
 * Create the empty board model.
 *
 * @returns {Object} A plain, structured-cloneable board model
 */
export declare function createBoardModel(): Object;
/**
 * Apply one progress event to a board model. The model passed in is not
 * changed. Events of other types leave the model as it is.
 *
 * A step id that appears again, as it does for every path of a container scan,
 * adds its components and time to the same row.
 *
 * @param {Object} model Board model from {@link createBoardModel}
 * @param {Object} event Progress event, with its `type` and `ts`
 * @returns {Object} The updated model
 */
export declare function reduceBoard(model: Object, event: Object): Object;
/**
 * Turn a board model into terminal rows: a header, the finished steps largest
 * first, the running step and a line of totals. There are at most eight rows,
 * fewer on a small terminal, and failed steps are the last to be left out.
 *
 * @param {Object} model Board model
 * @param {Object} view Drawing context
 * @param {Object} view.theme Theme from `resolveTheme`
 * @param {number} view.columns Terminal width
 * @param {number} view.rows Terminal height
 * @param {number} view.now Current time in milliseconds
 * @returns {string[]} Rows, none wider than the terminal
 */
export declare function renderBoard(model: Object, { theme, columns, rows, now }: {
    theme: Object;
    columns: number;
    rows: number;
    now: number;
}): string[];
//# sourceMappingURL=board.d.ts.map