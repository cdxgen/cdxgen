/**
 * The pre-flight checks of sbt, Mill, Leiningen, the Clojure CLI, Bazel and
 * scala-cli. None of them can be told from outside which groups a repository
 * may be asked for.
 *
 * sbt is safe when a repositories file lists only trusted hosts and replaces
 * the repositories of the build (`sbt.override.build.repos`), which cdxgen can
 * switch on. The others add repositories from the project's build files, which
 * are programs or cannot be overridden as a whole, so they are not run.
 *
 * What this cannot cover for sbt: the build definition is a program, and it
 * can open its own connections or replace the resolvers after the override.
 */
import "../../core/directoryOrder.js";
/**
 * The pre-flight check of `sbt`.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, args?: string[], reason?: string}}
 */
export declare function sbtPreflight({ args, options, cwd, policy, toolArgs }: Object): {
    verdict: string;
    args?: string[];
    reason?: string;
};
/**
 * The check of the tools whose resolution cannot be restricted from outside.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, reason?: string}}
 */
export declare function unroutablePreflight({ tool, toolArgs }: Object): {
    verdict: string;
    reason?: string;
};
//# sourceMappingURL=jvmOther.d.ts.map