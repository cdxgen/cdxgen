/**
 * Find the known name a mistyped one most likely stands for.
 *
 * @param {string} name Name as typed
 * @param {Iterable<string>} candidates Known names
 * @returns {string|undefined} The closest name, or undefined when none is close
 */
export declare function suggestName(name: string, candidates: Iterable<string>): string | undefined;
/**
 * Collect the options on a command line that cdxgen does not declare.
 *
 * Only the names are returned. The value of a mistyped option can be a secret,
 * so it must not reach a message.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @param {Set<string>} knownOptions Declared names and aliases, without dashes
 * @returns {string[]} Undeclared options as typed, without their values
 */
export declare function findUnknownOptions(argv: string[], knownOptions: Set<string>): string[];
/**
 * Describe the arguments that will not do what the operator most likely
 * expects: options and project types cdxgen does not know, and paths after the
 * first.
 *
 * @param {Object} input Command line facts
 * @param {string[]} input.argv Arguments as typed, without the runtime and the script
 * @param {Object} input.args Parsed arguments
 * @param {Iterable<string>} input.optionNames Declared option names and aliases
 * @param {Iterable<string>} input.projectTypeNames Known project type names
 * @returns {string[]} One message per problem
 */
export declare function describeArgumentProblems({ argv, args, optionNames, projectTypeNames, }: {
    argv: string[];
    args: Object;
    optionNames: Iterable<string>;
    projectTypeNames: Iterable<string>;
}): string[];
//# sourceMappingURL=argumentWarnings.d.ts.map