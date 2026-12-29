/**
 * Name the stream that rendered tables are written to, when it is not the
 * stream of the UI. Its width decides how `table()` fits them.
 *
 * @param {Object|null} stream Writable stream, or null for the UI stream
 * @returns {void}
 */
export declare function setTableStream(stream: Object | null): void;
/**
 * Render rows as a bordered text table. For a terminal the columns are
 * narrowed to its width, and on a narrow one the table becomes a list of
 * labelled lines. Without a terminal the widths stay as configured.
 *
 * @param {Array[]} rows Table rows
 * @param {Object} [config={}] Table configuration (header, columns, border style,
 *   and `headerRow: false` when the first row does not name the columns)
 * @returns {string} Rendered table, or an empty string when there are no rows
 */
export declare function table(rows: any[][], config?: Object): string;
/**
 * Create a streaming table writer that renders rows incrementally.
 *
 * Rows go to the diagnostic stream: a rendered table is human-readable output,
 * and writing it to stdout corrupted the BOM document under `-o -`.
 *
 * @param {Object} [config={}] Table configuration (header, columns, border style)
 * @returns {{write(row: *): void, end(): void}} Writer whose `end()` emits the bottom border
 */
export declare function createStream(config?: Object): {
    write(row: any): void;
    end(): void;
};
//# sourceMappingURL=table.d.ts.map