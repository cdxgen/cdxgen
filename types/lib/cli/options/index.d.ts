/** Commands the help and the documentation know, in documentation order. */
export declare const COMMAND_NAMES: readonly string[];
/**
 * Describe a command.
 *
 * @param {string} command Command name, such as cdxgen, obom or cdx-audit
 * @param {object} [context] Runtime facts that change option defaults
 * @returns {{name: string, summary: string, usage: string, options: Record<string, object>, common: string[][], examples: string[], epilogue: string[], positionals: {max: number, commands?: string[]}}} The description; an unknown name is described as cdxgen
 */
export declare function describeCommand(command: string, context?: object): {
    name: string;
    summary: string;
    usage: string;
    options: Record<string, object>;
    common: string[][];
    examples: string[];
    epilogue: string[];
    positionals: {
        max: number;
        commands?: string[];
    };
};
//# sourceMappingURL=index.d.ts.map