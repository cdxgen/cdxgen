/**
 * The output of an external tool that failed. The coded message of a failure
 * is always reported; the text of the tool is printed only when the reader
 * asked for detail.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */
/**
 * Whether the output of a failed tool is printed: in debug mode, with
 * `--verbose`, and in a `--fail-on-error` run, which ends at the failure.
 *
 * @param {Object} [options] CLI options
 * @returns {boolean} True when the output is wanted
 */
export declare function wantsToolOutput(options?: Object): boolean;
/**
 * Print the redacted output of a failed tool, when it is wanted.
 *
 * @param {Object|undefined} options CLI options
 * @param {...*} chunks Standard output, standard error or an error; empty ones
 *   are left out
 * @returns {void}
 */
export declare function printToolOutput(options: Object | undefined, ...chunks: any[]): void;
/**
 * Print the detail of a caught error when it is wanted: its message, and the
 * stack trace in debug mode only.
 *
 * @param {Error|string} error Caught value
 * @param {Object} [options] CLI options
 * @returns {void}
 */
export declare function printErrorDetail(error: Error | string, options?: Object): void;
//# sourceMappingURL=toolOutput.d.ts.map