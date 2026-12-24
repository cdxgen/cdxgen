/**
 * The pre-flight of package tools: before cdxgen runs a program that can
 * resolve or download packages, a check for that tool shows that internal
 * names cannot reach an untrusted registry, makes it so for that run, or has
 * it skipped.
 *
 * `fs.js` calls this module on every spawn, so it imports neither `fs.js` nor
 * the build ledger. The ledger hands in its recorder with
 * `setToolSkipRecorder`. The checks themselves live in
 * `lib/ecosystems/preflight/` and register here.
 */
/** Error code of the result of a tool that was not run. */
export declare const TOOL_SKIPPED_ERROR_CODE = "CDXGEN_TOOL_SKIPPED";
/**
 * The package tools of each family, by the name a pre-flight registers for.
 * Helpers that run a package manager belong to its family.
 */
export declare const PACKAGE_TOOL_FAMILIES: Readonly<{
    [k: string]: readonly string[];
}>;
/** The remediation of a skipped tool, by family. */
export declare const TOOL_REMEDIATION_IDS: Readonly<{
    [k: string]: string;
}>;
/** The jar cdxgen starts with `java -jar` where sbt's own script cannot be. */
export declare const SBT_LAUNCHER: RegExp;
/**
 * Register the pre-flight of one or more tools.
 *
 * `fn({ command, args, options, cwd, policy, tool, toolArgs })` is synchronous
 * and returns `{ verdict: "safe"|"made-safe"|"unsafe", env?, args?, cleanup?,
 * reason?, remediationId? }`. `env` is merged over the child's environment,
 * where `undefined` removes a variable. `args` replaces the `args` the check was
 * given. `cleanup` runs after the command ends. `reason` is printed, so it
 * must not name a pattern, a host or a package.
 *
 * @param {string|string[]} toolNames Names from `PACKAGE_TOOL_FAMILIES`
 * @param {Function} fn The check
 * @returns {void}
 */
export declare function registerPreflight(toolNames: string | string[], fn: Function): void;
/**
 * Forget every registered check. Tests only.
 *
 * @returns {void}
 */
export declare function resetPreflights(): void;
/**
 * Have skipped tools recorded as degradations.
 *
 * @param {(remediationId: string, fields: Object) => void} recorder
 * @returns {void}
 */
export declare function setToolSkipRecorder(recorder: (remediationId: string, fields: Object) => void): void;
/**
 * The package tools a spawn runs, through wrappers and shell strings.
 *
 * @param {string} command The executable or shell line
 * @param {string[]} [args] Its arguments
 * @param {Object} [options] Spawn options; `shell` is read
 * @returns {{tool: string, args: string[], assigned?: boolean}[]}
 */
export declare function findInvocations(command: string, args?: string[], options?: Object): {
    tool: string;
    args: string[];
    assigned?: boolean;
}[];
/**
 * Whether one tool invocation could ask a registry about a package.
 *
 * @param {string} tool Name from `PACKAGE_TOOL_FAMILIES`
 * @param {string[]} args Arguments of the tool
 * @param {Object} [env] Environment of the child
 * @returns {boolean}
 */
export declare function isNetworkCapable(tool: string, args: string[], env?: Object): boolean;
/**
 * Whether a command could ask a registry about a package. Version probes,
 * configuration reads, offline runs and other local uses are not.
 *
 * @param {string} command The executable or shell line
 * @param {string[]} [args] Its arguments
 * @param {Object} [options] Spawn options; `shell` and `env` are read
 * @returns {boolean}
 */
export declare function isNetworkCapableInvocation(command: string, args?: string[], options?: Object): boolean;
/**
 * Whether a command must not run with the network open, for a runner that does
 * not pass on the settings a pre-flight reads or returns. An answer other than
 * undefined is recorded in the policy.
 *
 * @param {string} command The executable
 * @param {string[]} [args] Its arguments
 * @returns {string|undefined} The package tool that is in the way
 */
export declare function refuseUncheckedTool(command: string, args?: string[]): string | undefined;
/**
 * Whether a command that cdxgen suggests could send an internal name to a
 * public registry when the user runs it: it resolves packages of a type that
 * some pattern or mark could name, with the user's own configuration and
 * without the checks and settings cdxgen applies to its own runs.
 *
 * @param {string} line Shell line, or prose that quotes one command
 * @param {Set<string>} [markedTypes] Purl types of components marked internal
 * @returns {boolean}
 */
export declare function suggestsUncheckedResolve(line: string, markedTypes?: Set<string>): boolean;
/**
 * Skip a tool that `--internal-registry-only` cannot confine, and record why.
 *
 * @param {string} tool Tool name
 * @param {string} remediationId Entry of the remediation catalog
 * @param {string} reason A fixed text that names no host or package
 * @returns {Object} The result to give in place of the spawn
 */
export declare function skipTool(tool: string, remediationId: string, reason: string): Object;
/**
 * Check a spawn under the run's package policy.
 *
 * @param {string} command The executable or shell line
 * @param {string[]|undefined} args Its arguments
 * @param {Object|undefined} options Spawn options
 * @returns {{result: Object}|{args?: string[], env?: Object, cleanup?: Function}|undefined}
 *   Undefined to spawn as asked, `result` to return in place of spawning, or
 *   what to change about the spawn
 */
export declare function preflightCommand(command: string, args: string[] | undefined, options: Object | undefined): {
    result: Object;
} | {
    args?: string[];
    env?: Object;
    cleanup?: Function;
} | undefined;
//# sourceMappingURL=packageTools.d.ts.map