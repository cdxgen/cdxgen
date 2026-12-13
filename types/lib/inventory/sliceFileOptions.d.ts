/**
 * The options naming a slices file that atom, dosai and the other analyzers
 * write, and that a later step of the same run, or of a later run, reads
 * back as the project's evidence.
 *
 * The list lives at this layer because two callers need it: the CLI option
 * handling, and the evidence phase, which redirects the slice files of a
 * temporary scan into a directory the run owns. Neither may reach the
 * other's layer, so the shared names live here.
 */
export declare const SLICES_FILE_OPTIONS: string[];
/**
 * Yargs defaults of the slice file options that carry one. A value equal to
 * its default need not have been passed by the operator, so only the other
 * values are named when the arguments of a container or OS scan are ignored.
 *
 * @type {Object<string, string>}
 */
export declare const SLICES_FILE_DEFAULTS: Record<string, string>;
/**
 * The file name each slice option takes when the evidence phase redirects
 * it into a directory the run owns, because the scanned directory was a
 * temporary clone or an extracted artifact. The names follow the yargs
 * defaults where those exist, and the shapes the analyzers write
 * otherwise.
 *
 * @type {Object<string, string>}
 */
export declare const SLICES_FILE_OWNED_NAMES: Record<string, string>;
/**
 * The slice file options the operator named explicitly. A value equal to a
 * yargs default need not have been passed by the operator, so options with
 * a default count as named only when their value differs from it.
 *
 * @param {Object|undefined} options CLI or request options
 * @returns {string[]} The named option names, in SLICES_FILE_OPTIONS order
 */
export declare function operatorNamedSliceFiles(options?: Object | undefined): string[];
//# sourceMappingURL=sliceFileOptions.d.ts.map