/**
 * Helpers of the JavaScript and Python pre-flight checks: reading the
 * configuration files a tool reads, its flags and variables, and deciding
 * whether a configured location is trusted.
 */
import "../../core/directoryOrder.js";
/** A configuration that cannot be shown safe. The message is printed. */
export declare class Unverified extends Error {
}
/**
 * Stop the check.
 *
 * @param {string} reason Words that name no pattern, host or package
 * @returns {never}
 */
export declare function unverified(reason: string): never;
/**
 * Turn a check that throws `Unverified` into a pre-flight.
 *
 * @param {(context: Object) => Object} check
 * @returns {(context: Object) => Object}
 */
export declare function asPreflight(check: (context: Object) => Object): (context: Object) => Object;
/**
 * Read a file a tool would read.
 *
 * @param {string} path File path
 * @returns {string|undefined} The text, or undefined when there is no file
 * @throws {Unverified} When the file exists and cannot be read
 */
export declare function readText(path: string): string | undefined;
/** Whether a regular file or a directory is there. */
export declare function pathExists(path: any): boolean;
export declare const readToml: (path: any) => any;
export declare const readYaml: (path: any) => any;
export declare const readJson: (path: any) => any;
/**
 * A variable of the child's environment. Windows ignores the case of names.
 *
 * @param {Object} env Environment of the child
 * @param {string} name Variable name
 * @returns {string|undefined} Undefined also for an empty value
 */
export declare function envValue(env: Object, name: string): string | undefined;
/** The environment the child is given. */
export declare function childEnvironment(context: any): any;
/** The home directory the child reads its user files from. */
export declare function homeDirectory(env: any): any;
/** `$XDG_CONFIG_HOME`, or its default. */
export declare function xdgConfigHome(env: any): any;
/** The first file of a name on the child's PATH. */
export declare function findExecutable(env: any, name: any): any;
/**
 * The directory itself and every directory above it.
 *
 * @param {string} start Directory
 * @returns {string[]} Nearest first
 */
export declare function ancestors(start: string): string[];
/** The nearest directory, from `start` up, that holds one of the names. */
export declare function findUp(start: any, names: any): string | undefined;
/**
 * The files of a name in a project, outside installed dependencies.
 *
 * @param {string} root Project directory
 * @param {string} name File name
 * @returns {string[]} Paths
 * @throws {Unverified} When the project is too large or cannot be listed
 */
export declare function findFiles(root: string, name: string): string[];
/**
 * Whether a value is a place on this machine, which sends no name anywhere.
 */
export declare function isLocalLocation(value: any): boolean;
/**
 * Whether internal names may be sent to a configured URL. Anything that is not
 * a URL, such as an unexpanded variable, is not trusted.
 *
 * @param {Object} policy The run's package policy
 * @param {unknown} url Configured URL
 * @returns {boolean}
 */
export declare function isTrusted(policy: Object, url: unknown): boolean;
/** Require a configured URL to be trusted. */
export declare function requireTrusted(policy: any, url: any, what: any): void;
/** Require a configured URL to be trusted or to be on this machine. */
export declare function requireTrustedOrLocal(policy: any, url: any, what: any): void;
/**
 * Read the flags of a command line.
 *
 * @param {string[]} args Arguments of the tool
 * @param {Object} [spec]
 * @param {(name: string) => boolean} [spec.takesValue] Whether a flag, given
 *   without `=`, consumes the next word
 * @param {Object} [spec.short] Short flag to long name
 * @returns {{flags: Map<string, string[]>, words: string[], rest: string[]}}
 *   `flags` holds the values of each flag by its long name without dashes, a
 *   flag without a value having `"true"`. `rest` is what follows `--`.
 */
export declare function readFlags(args: string[], { takesValue, short }?: {
    takesValue?: (name: string) => boolean;
    short?: Object;
}): {
    flags: Map<string, string[]>;
    words: string[];
    rest: string[];
};
/** The last value given for a flag. */
export declare function flagValue(flags: any, ...names: any[]): any;
/** Every value given for some flags. */
export declare function flagValues(flags: any, ...names: any[]): any[];
/**
 * What a command line that goes through a shell changes about the check. A
 * line that moves to another directory or sets configuration variables is not
 * followed. An interactive or login shell reads start-up files that may set
 * them too, so it is started without.
 *
 * @param {Object} context Pre-flight context
 * @returns {{args?: string[], env?: Object}} Changes to the spawn
 */
export declare function shellChanges(context: Object): {
    args?: string[];
    env?: Object;
};
/**
 * The result of a check that passed.
 *
 * @param {Object} [env] Variables to set, or unset with undefined
 * @param {Object} [shell] Changes from `shellChanges`
 * @returns {Object} `safe`, or `made-safe` when something has to change
 */
export declare function passed(env?: Object, shell?: Object): Object;
/**
 * The variables that set one value, removing other spellings of the name that
 * the tool would read too.
 *
 * @param {Object} env Environment of the child
 * @param {string} name Variable to set
 * @param {string} value Its value
 * @returns {Object}
 */
export declare function pinned(env: Object, name: string, value: string): Object;
/**
 * Require a direct reference to an internal package, such as a git or archive
 * URL, to point at a trusted host.
 *
 * @param {Object} policy The run's package policy
 * @param {string} type purl type of the name
 * @param {{namespace?: string, name?: string}} name Package name, if known
 * @param {string} url Referenced URL
 * @returns {void}
 */
export declare function checkDirectReference(policy: Object, type: string, name: {
    namespace?: string;
    name?: string;
}, url: string): void;
//# sourceMappingURL=shared-js-python.d.ts.map