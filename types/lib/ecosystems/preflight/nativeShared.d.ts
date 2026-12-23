/**
 * What the pre-flight checks of the Go, Rust, .NET, Ruby, PHP, Swift,
 * CocoaPods, container and other tools share: verdicts, the child
 * environment, and reading configuration files.
 *
 * A file that is absent is nothing. A file that is there and cannot be read or
 * parsed raises `Unshowable`, which makes the check answer `unsafe`.
 */
import "../../core/directoryOrder.js";
/** Configuration that cannot be shown. The message is printed as the reason. */
export declare class Unshowable extends Error {
}
export declare const safe: () => {
    verdict: string;
};
export declare const unsafe: (reason: any) => {
    verdict: string;
    reason: any;
};
export declare const madeSafe: (changes: any) => any;
/**
 * Wrap a check, so that configuration it cannot show is an `unsafe` verdict
 * that says so.
 *
 * @param {Function} check The check
 * @returns {Function} The check as registered
 */
export declare function settle(check: Function): Function;
/**
 * Whether the tool's arguments are the last of the spawn's arguments, so that
 * changing the spawn's arguments changes what the tool is given. It is not so
 * for a shell line.
 */
export declare function endsWithToolArgs(args: any, toolArgs: any): any;
/** The environment the child would get. It is only read. */
export declare function childBase(options: any): any;
export declare function homeDir(env: any): any;
/**
 * @param {string} path File to read
 * @returns {string|undefined} Its text, or undefined when there is no file
 * @throws {Unshowable} When it cannot be read
 */
export declare function readConfig(path: string): string | undefined;
export declare const readTomlConfig: (path: any) => any;
export declare const readJsonConfig: (path: any) => any;
export declare function isFile(path: any): any;
export declare function isDirectory(path: any): any;
/** Names in a directory, or none when there is no directory. */
export declare function listDirectory(path: any): any;
/** A directory and its parents, nearest first. */
export declare function ancestors(dir: any): any[];
/** The nearest directory from `dir` upwards that holds one of `names`. */
export declare function findUp(dir: any, names: any): any;
/**
 * The value of a command line flag, written as `--flag value` or
 * `--flag=value`.
 *
 * @returns {string[]} Every value given
 */
export declare function flagValues(args: any, ...names: any[]): string[];
/**
 * Whether what a configuration names as a registry may be told internal
 * names: a place on this machine, or a trusted host.
 *
 * @param {Object} policy Package policy
 * @param {string} location URL or path
 * @returns {boolean}
 */
export declare function isTrustedLocation(policy: Object, location: string): boolean;
/** Whether a git address is one of the organization's repositories. */
export declare function isOrganizationRepository(policy: any, git: any): boolean;
/**
 * Whether some name that starts with the text of a pattern could also start
 * with `prefix`.
 */
export declare function overlapsPrefix(descriptor: any, prefix: any): any;
//# sourceMappingURL=nativeShared.d.ts.map