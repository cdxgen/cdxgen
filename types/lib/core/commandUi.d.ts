/**
 * The start and the end of a command, shared by every command of the package:
 * how it sets up its console, and how it reports its result.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */
/**
 * Set up the console of a command from its parsed options. The environment
 * variables win over the options, and a missing option leaves the default.
 *
 * @param {Object} [args] Parsed options
 * @param {boolean} [args.quiet] Errors only
 * @param {number|boolean} [args.verbose] Once for more detail, twice for debug output
 * @param {boolean} [args.progress] False for no animation
 * @param {boolean} [args.plain] One line per event and nothing redrawn
 * @param {("always"|"never"|"auto")} [args.color] When to use colour
 * @param {("text"|"json")} [args.logFormat] Format of the diagnostic log
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {Object} The controller
 */
export declare function setupCommandUi(args?: {
    quiet?: boolean;
    verbose?: number | boolean;
    progress?: boolean;
    plain?: boolean;
    color?: ("always" | "never" | "auto");
    logFormat?: ("text" | "json");
}, controller?: Object): Object;
/**
 * Report the result of a command as its last lines on the diagnostic stream:
 * drawn on a terminal, plain lines elsewhere, one `run.summary` record in the
 * JSON log, and nothing in quiet mode.
 *
 * @param {Object} facts What happened, as `renderRunSummary` describes it
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {void}
 */
export declare function reportRun(facts: Object, controller?: Object): void;
//# sourceMappingURL=commandUi.d.ts.map