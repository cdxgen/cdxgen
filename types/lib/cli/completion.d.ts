/**
 * Offer project types after an option that takes one, and what yargs offers
 * elsewhere (option names and choices). The signature is the one yargs calls a
 * custom completion function with.
 *
 * @param {string} current Word being completed
 * @param {object} _argv Parsed arguments
 * @param {() => void} completionFilter Offer the default completions
 * @param {(completions: string[]) => void} done Offer the given completions
 */
export declare function completeArguments(current: string, _argv: object, completionFilter: () => void, done: (completions: string[]) => void): void;
//# sourceMappingURL=completion.d.ts.map