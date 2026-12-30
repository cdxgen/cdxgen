/**
 * Config file names cdxgen reads from the directory it is invoked in.
 */
export declare const PROJECT_CONFIG_FILENAMES: string[];
/**
 * Options a config file may set, by their kebab-case name. A config file may
 * also use the camelCase spelling of each, or one of the aliases in
 * PROJECT_CONFIG_OPTION_ALIASES. Every other key is ignored: options that
 * only library callers pass (such as `dosaiCommand` or `traceCmd`), yargs'
 * own `extends`, and anything cdxgen does not know.
 *
 * Every option bin/cdxgen.js declares is either here or in
 * OPERATOR_ONLY_OPTIONS, which projectConfig.poku.js checks.
 */
export declare const PROJECT_CONFIG_OPTIONS: Set<string>;
/**
 * Options only the operator may set, on the command line or through a
 * CDXGEN_* environment variable. They choose an executable, start a listener,
 * turn off certificate checks on the operator's own upload, opt into
 * experimental tool installation, hand the terminal to the interactive
 * interface, sign the BOM with a generated key in place
 * of the operator's, or end the run without a BOM. Evidence collection hands
 * project-named values to atom and its helpers, and a slices file is read
 * back as the project's evidence, so neither is the scanned project's to
 * choose either. A directory of BOM audit rules is operator-only too: its
 * JSONata conditions run synchronously, so a project that names one could keep
 * the scan busy. The golem options name the build of a Go project, which
 * decides the components its BOM lists. A config file that sets one is told so
 * and ignored.
 */
export declare const OPERATOR_ONLY_OPTIONS: Set<string>;
/**
 * Alternate option names a config file may use, with the option each one
 * stands for. yargs applies its aliases to config keys too, so each is
 * checked as the option it names.
 */
export declare const PROJECT_CONFIG_OPTION_ALIASES: Map<string, string>;
/**
 * Split a config-supplied project type value into the individual types.
 *
 * @param {unknown} value `type` value from a config file or the command line
 * @returns {string[]} trimmed, non-empty project types
 */
export declare function projectTypeList(value: unknown): string[];
/**
 * List the project type names cdxgen dispatches on, without the versioned forms
 * such as ruby3.4.1 or gradle8.14.
 *
 * @returns {Set<string>} known names
 */
export declare function knownProjectTypeNames(): Set<string>;
/**
 * Determine whether cdxgen knows a project type by the exact name given.
 * cdxgen matches project types case-sensitively, and a name it does not know
 * makes it scan for every ecosystem while later stages still see the name.
 *
 * @param {string} type project type from a config file or the command line
 * @returns {boolean} true for a project type cdxgen dispatches on
 */
export declare function isKnownProjectType(type: string): boolean;
/**
 * Apply the trust boundary between cdxgen and the directory it is scanning.
 *
 * A config file lives in the tree under analysis, so it is attacker-controlled
 * whenever that tree is. It may therefore only set the options listed in
 * PROJECT_CONFIG_OPTIONS: options that choose an executable, start a listener
 * or weaken the operator's own checks, and every key cdxgen does not declare
 * as an option, are dropped. Path options are confined to the config's own
 * directory - a scanned project may choose where in itself the BOM lands, but
 * not write outside it - and project types that inventory the host rather
 * than the scan path, or that cdxgen does not know by the name given, are
 * dropped. Exclude and include patterns are kept
 * within the bounds of boundUntrustedGlobPatterns, so a project cannot make
 * every file match against thousands of brace-expanded patterns, and filter
 * and only lists to UNTRUSTED_FILTER_TERM_LIMIT terms, since every term is
 * searched for in every component. Options that
 * redirect data off the host or widen what cdxgen does are announced on the
 * console. A project may describe itself with custom metadata properties, but
 * not in the namespaces cdxgen reserves for the facts it establishes, so a
 * scanned tree cannot pass its own claims off as cdxgen's.
 *
 * @param {Object} config parsed config file contents
 * @param {string} configDir directory the config file was read from
 * @returns {{config: Object, rejected: string[], announced: string[], reservedProperties: string[], ignored: string[], operatorOnly: string[], hostScopeTypes: string[], unknownTypes: string[], refusedPatterns: {key: string, pattern: string, reason: string}[]}} sanitized config and what it did
 */
export declare function sanitizeProjectConfig(config: Object, configDir: string): {
    config: Object;
    rejected: string[];
    announced: string[];
    reservedProperties: string[];
    ignored: string[];
    operatorOnly: string[];
    hostScopeTypes: string[];
    unknownTypes: string[];
    refusedPatterns: {
        key: string;
        pattern: string;
        reason: string;
    }[];
};
//# sourceMappingURL=projectConfig.d.ts.map