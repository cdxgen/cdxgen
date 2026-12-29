/**
 * Find a request for help on a command line.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @returns {{term?: string, path?: string}|null} null when no help is asked;
 *   `term` is the topic or word after the flag, `path` a path given there
 */
export declare function parseHelpRequest(argv: string[]): {
    term?: string;
    path?: string;
} | null;
/**
 * The way an option is typed, such as `-t, --type <value>`.
 *
 * @param {string} name Option name
 * @param {object} definition yargs definition
 * @returns {string} The flag text
 */
export declare function formatFlags(name: string, definition: object): string;
/**
 * Describe an option in full: its text, choices and default.
 *
 * @param {object} definition yargs definition
 * @returns {string} The description
 */
export declare function formatDescription(definition: object): string;
/**
 * The topics a command has options in, with their entries.
 *
 * @param {Record<string, object>} options Option definitions
 * @returns {Array<{id: string, title: string, aliases?: string[], entries: Array<[string, object]>}>} Topics in listing order
 */
export declare function topicsOf(options: Record<string, object>): Array<{
    id: string;
    title: string;
    aliases?: string[];
    entries: Array<[string, object]>;
}>;
/**
 * Render the help that was asked for.
 *
 * @param {string} commandName Command, such as cdxgen or cdx-audit
 * @param {{term?: string, path?: string}} request What followed --help
 * @param {object} [settings]
 * @param {number} [settings.columns] Terminal width
 * @param {object} [settings.context] Runtime facts that change option defaults
 * @param {string} [settings.name] Name the command was invoked as, shown in the
 *   usage line and the hints
 * @returns {{text: string, found: boolean}} The text; `found` is false when the
 *   word matched neither a topic nor an option
 */
export declare function renderHelp(commandName: string, request: {
    term?: string;
    path?: string;
}, settings?: {
    columns?: number;
    context?: object;
    name?: string;
}): {
    text: string;
    found: boolean;
};
/**
 * Print help and end the process when the command line asks for it. Call this
 * before the arguments are parsed, so that nothing else runs.
 *
 * @param {string} commandName Command, such as cdxgen or cdx-audit
 * @param {object} [context] Runtime facts that change option defaults
 * @param {string} [name] Name the command was invoked as
 */
export declare function exitOnHelpRequest(commandName: string, context?: object, name?: string): void;
//# sourceMappingURL=help.d.ts.map