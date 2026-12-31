/**
 * Option groups that cdxgen reads without owning them.
 */
/**
 * The options of evinse that cdxgen hands to the evidence phase of its own
 * runs, such as those of golem and rusi.
 */
export declare const EVINSE_PASS_THROUGH: readonly string[];
/**
 * Copy option definitions without their defaults and choices, so that declaring
 * them changes neither a value nor what is accepted. The options in
 * CHECKED_PASS_THROUGH, which cdxgen reads too, keep their choices.
 *
 * @param {Record<string, object>} definitions Option definitions by name
 * @param {readonly string[]} names Options to copy
 * @returns {Record<string, object>} The copied definitions
 */
export declare function passThrough(definitions: Record<string, object>, names: readonly string[]): Record<string, object>;
/**
 * The tracing options that `cdxgen -t dynamic` reads. The tracebom command is
 * the documented interface for them.
 *
 * @returns {Record<string, object>} Option definitions by name
 */
export declare function traceOptions(): Record<string, object>;
/**
 * The options that every command has for what it shows while it runs.
 *
 * @returns {Record<string, object>} Option definitions by name
 */
export declare function consoleOptions(): Record<string, object>;
//# sourceMappingURL=shared.d.ts.map