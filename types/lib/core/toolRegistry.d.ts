/**
 * Strip a trailing Windows executable suffix from a binary name.
 *
 * @param {string} name Binary name
 * @returns {string} Name without a trailing `.exe`, `.bat`, or `.cmd`
 */
export declare function trimWindowsSuffix(name: string): string;
/**
 * Name a tool the way the registry keys it: the basename without a Windows
 * executable suffix, and without the `-cdxgen-<os>-<arch>` suffix of a
 * bundled cdxgen-plugins-bin helper, so `trivy-cdxgen-linux-amd64` is `trivy`
 * on every platform and matches its plugin manifest entry.
 *
 * @param {string} name Tool name as invoked (a bare name or a path)
 * @returns {string} Tool name
 */
export declare function toolNameOf(name: string): string;
/**
 * Record an external tool cdxgen executed. The first version seen wins unless
 * it was unknown, so an enriched probe never overwrites a concrete version
 * with `undefined` and a later concrete version fills an earlier gap.
 *
 * @param {string} name Tool name as invoked (a bare name or a path)
 * @param {string|undefined} version Version when cheaply known
 * @param {{cwd: (string|undefined)}} [invocation] Where it was run, kept so a
 *   later stage can find a version from the executable or its wrapper
 */
export declare function recordExecutedTool(name: string, version: string | undefined, invocation?: {
    cwd: (string | undefined);
}): void;
/**
 * Remember the version a stage already resolved for a tool, such as the JVM
 * build tool pregen provisioned. The version shows in `metadata.tools` only if
 * the tool is executed; the first version recorded wins.
 *
 * @param {string} name Tool name as it will be invoked (a bare name or a path)
 * @param {string} version Resolved version
 */
export declare function recordToolVersion(name: string, version: string): void;
/**
 * How a recorded tool was first invoked: the command as written and the
 * directory it ran in.
 *
 * @param {string} name Tool name as recorded
 * @returns {{command: string, cwd: (string|undefined)}|undefined}
 */
export declare function getExecutedToolInvocation(name: string): {
    command: string;
    cwd: (string | undefined);
} | undefined;
/**
 * Snapshot of the tools recorded so far, sorted by name so the assembled
 * `metadata.tools` diff stays stable between runs.
 *
 * @returns {Array<{name: string, version: (string|undefined)}>} Sorted tool records
 */
export declare function getExecutedTools(): Array<{
    name: string;
    version: (string | undefined);
}>;
/**
 * Clear the registry. The server calls it between scans through the run-state
 * reset; tests call it directly.
 *
 * @returns {void}
 */
export declare function resetExecutedTools(): void;
//# sourceMappingURL=toolRegistry.d.ts.map