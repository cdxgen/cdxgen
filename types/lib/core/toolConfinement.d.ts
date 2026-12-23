/**
 * `--internal-registry-only`: package tools run under safer-exec, with all
 * egress forced through a proxy that admits only the operator's trusted hosts
 * and loopback. A tool that cannot be held to that is not run.
 *
 * `fs.js` calls this module on every spawn, so it imports neither `fs.js` nor
 * the build ledger.
 */
/** Why a tool cannot be confined. The texts go into the reports. */
export declare const CONFINEMENT_REASONS: Readonly<{
    noHosts: "no trusted registry is named with --internal-registry";
    platform: "confinement is not supported on this operating system";
    runtime: "confinement needs the Node.js runtime";
    ports: "a trusted registry uses a port other than 80 or 443, which Linux cannot enforce";
    notInstalled: "@cdxgen/safer-exec is not installed";
    unenforceable: "this host cannot enforce proxy-only egress";
    background: "it hands work to a background process or daemon that cannot be confined";
    proxy: "it reads no proxy setting from the environment, so it could reach no registry";
    input: "it reads input, which the sandbox cannot pass on";
}>;
/**
 * Forget the result of the enforcement probe. Tests only.
 *
 * @param {Object} [result] Answer to give instead of probing
 * @returns {void}
 */
export declare function resetConfinementProbe(result?: Object): void;
/**
 * Put a spawn under confinement.
 *
 * @param {Object} invoked The command, arguments and options as the caller
 *   gave them, which say what runs
 * @param {string} invoked.command
 * @param {string[]} [invoked.args]
 * @param {Object} spawned The same after a shell line was joined
 * @param {string} spawned.command
 * @param {string[]} [spawned.args]
 * @param {Object} spawned.options Spawn options with their environment
 * @returns {undefined|{result: Object}|{command: string, args: string[], options: Object, finish: Function}}
 *   Undefined to spawn as asked, `result` to return instead of spawning, or
 *   the spawn to make in its place with the function that reads its result
 */
export declare function confineSpawn(invoked: {
    command: string;
    args?: string[];
}, spawned: {
    command: string;
    args?: string[];
    options: Object;
}): undefined | {
    result: Object;
} | {
    command: string;
    args: string[];
    options: Object;
    finish: Function;
};
//# sourceMappingURL=toolConfinement.d.ts.map