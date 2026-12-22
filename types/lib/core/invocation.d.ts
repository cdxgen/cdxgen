/**
 * How cdxgen was started, and how to start it or a script again.
 *
 * In a Bun standalone executable `process.argv[1]` is a path inside the
 * executable and `process.execPath` is the executable itself, so neither means
 * what it does under Node.js, Deno or an unbundled Bun.
 */
/**
 * Name the command for an entry point of its own, such as `aibom`. Such an
 * entry point calls this before it loads the CLI.
 *
 * @param {string} name Command name
 * @returns {void}
 */
export declare function setCommandName(name: string): void;
/**
 * The path or name the command was invoked as, whose file name selects the
 * defaults of aliases such as `aibom`, `obom` and `cbom`.
 *
 * An entry point that names itself wins. Otherwise an executable takes the
 * name of the file that was run: the caxa binary when caxa started it, since
 * the executable inside has a fixed name, else `argv0`.
 *
 * @param {Object} [facts] What is known about this process, for tests
 * @returns {string|undefined} Invoked command path or name
 */
export declare function invokedCommandPath(facts?: Object): string | undefined;
/**
 * The command that starts this executable again. A symbolic link that selects
 * an alias is kept, and `execPath` is used otherwise, because `argv0` may be a
 * bare name.
 *
 * @param {string} [argv0] Name this process was run as
 * @param {string} [execPath] Resolved path of this executable
 * @returns {string} Path of the program to start
 */
export declare function selfExecutablePath(argv0?: string, execPath?: string): string;
/**
 * Find a program on PATH without ever looking in the current directory: PATH
 * entries that are empty or relative are skipped.
 *
 * @param {string} name Program name, with or without an extension
 * @param {string} [searchPath] PATH value
 * @param {boolean} [isWindows] Whether to add the Windows extensions
 * @returns {string|undefined} Absolute path, or undefined when absent
 */
export declare function findOnPath(name: string, searchPath?: string, isWindows?: boolean): string | undefined;
/**
 * The JavaScript runtime that runs a script, such as scalasem. It is the
 * running one, except in a standalone executable, which would start cdxgen
 * again: there `NODE_CMD`, then `node`, then `bun` from PATH is used.
 *
 * @param {boolean} [isStandalone] Whether this is a standalone executable
 * @returns {string|undefined} Runtime to start, or undefined when there is none
 */
export declare function scriptRuntime(isStandalone?: boolean): string | undefined;
/**
 * The value of `BUN_OPTIONS` for a script that runs in a scanned project. Bun
 * runs the `preload` files that a `bunfig.toml` in its working directory names,
 * loads a `.env` from there and installs packages that are missing. The project
 * is not trusted, so all three are turned off. Node.js ignores the variable,
 * and processes the script starts inherit it.
 *
 * @param {string} [existing] Value the user set
 * @param {boolean} [isWindows] Whether the platform is Windows
 * @returns {string} Value to pass on
 */
export declare function untrustedDirectoryBunOptions(existing?: string, isWindows?: boolean): string;
//# sourceMappingURL=invocation.d.ts.map