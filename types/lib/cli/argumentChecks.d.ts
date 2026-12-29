/**
 * Find the known name a mistyped one most likely stands for.
 *
 * @param {string} name Name as typed
 * @param {Iterable<string>} candidates Known names
 * @returns {string|undefined} The closest name, or undefined when none is close
 */
export declare function suggestName(name: string, candidates: Iterable<string>): string | undefined;
/**
 * Collect the options on a command line that a command does not declare.
 *
 * Only the names are returned. The value of a mistyped option can be a secret,
 * so it must not reach a message.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @param {Set<string>} knownOptions Declared names and aliases, without dashes
 * @returns {{option: string, glued?: boolean}[]} Undeclared options as typed,
 *   without their values; `glued` marks a short option written with its value
 */
export declare function findUnknownOptions(argv: string[], knownOptions: Set<string>): {
    option: string;
    glued?: boolean;
}[];
/**
 * Describe the arguments that cannot be honoured: options and project types
 * the command does not know, and paths it has no use for.
 *
 * @param {Object} input Command line facts
 * @param {string} input.command Command name
 * @param {string[]} input.argv Arguments as typed, without the runtime and the script
 * @param {Object} input.args Parsed arguments
 * @param {Iterable<string>} input.optionNames Declared option names and aliases
 * @param {{max: number, commands?: string[]}} input.positionals Paths the command takes
 * @param {unknown[]} [input.given] Positional arguments, when not `args._`
 * @param {string} [input.helpHint] Command line that lists the options
 * @returns {string[]} One message per problem
 */
export declare function describeArgumentProblems({ command, argv, args, optionNames, positionals, given, helpHint, }: {
    command: string;
    argv: string[];
    args: Object;
    optionNames: Iterable<string>;
    positionals: {
        max: number;
        commands?: string[];
    };
    given?: unknown[];
    helpHint?: string;
}): string[];
/**
 * The option names and aliases a yargs parser declares.
 *
 * @param {object} parser yargs instance
 * @returns {string[]} Names without dashes
 */
export declare function declaredOptionNames(parser: object): string[];
/**
 * End the process with status 1 when a command line has a mistake, naming each
 * one. Call this after parsing and before anything is read or written.
 *
 * @param {object} input Command line facts
 * @param {string} input.command Command name
 * @param {object} input.parser yargs instance that parsed the arguments
 * @param {Object} input.args Parsed arguments
 * @param {{max: number, commands?: string[]}} input.positionals Paths the command takes
 * @param {unknown[]} [input.given] Positional arguments, when not `args._`
 */
export declare function exitOnArgumentProblems({ command, parser, args, positionals, given, }: {
    command: string;
    parser: object;
    args: Object;
    positionals: {
        max: number;
        commands?: string[];
    };
    given?: unknown[];
}): void;
//# sourceMappingURL=argumentChecks.d.ts.map