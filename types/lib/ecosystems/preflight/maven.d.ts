/**
 * The pre-flight check of Maven, its wrapper and the Maven daemon.
 *
 * Maven asks every repository it knows about an artifact: the ones of the
 * settings, of the POM, of its parents, of active profiles and of the POMs of
 * dependencies. Only a mirror in the settings reaches all of them, so a run is
 * safe when the effective settings send every repository to a trusted host and
 * no mirror sends any to another one. When they do not, and
 * `MAVEN_CENTRAL_MIRROR` or `MAVEN_CENTRAL_URL` names a repository on a
 * trusted host, the run gets a temporary copy of the user's settings with a
 * mirror of everything added. Anything else is unsafe.
 *
 * Remote repository filtering of Maven Resolver is not used. Its group filter
 * compares group ids case-sensitively and by whole segments, while a pattern
 * ignores case and may end inside a segment, and it takes one file per
 * repository id, so a repository that only a dependency's POM declares would
 * not be filtered.
 *
 * What this cannot cover: build extensions, plugins and the wrapper script are
 * programs, and one that opens its own connections is not bound by the
 * settings.
 */
import "../../core/directoryOrder.js";
/**
 * Read a variable of the child process a check is for.
 *
 * @param {Object} [options] Spawn options
 * @returns {(name: string) => string|undefined}
 */
export declare function childVariables(options?: Object): (name: string) => string | undefined;
/**
 * The home directory Java reports as `user.home`, which on Unix comes from the
 * password database rather than from `HOME`.
 *
 * @param {(name: string) => string|undefined} variable Child environment
 * @param {Map<string, string>} [properties] System properties of the operator
 * @returns {string}
 */
export declare function javaUserHome(variable: (name: string) => string | undefined, properties?: Map<string, string>): string;
/**
 * The `-D` system properties among some arguments; the last value wins.
 *
 * @param {string[]} args Arguments
 * @returns {Map<string, string>}
 */
export declare function systemProperties(args: string[]): Map<string, string>;
/**
 * Whether JVM options that a scanned project supplies only size or tune the
 * JVM. Agents, class paths, argument files and route properties are not.
 *
 * @param {string[]} tokens Options
 * @param {(key: string) => boolean} forbidden Property names that are refused
 * @returns {boolean}
 */
export declare function isHarmlessJvmOptions(tokens: string[], forbidden: (key: string) => boolean): boolean;
/** Read a file that may be absent; an unreadable one throws. */
export declare function readOptionalFile(path: any): any;
/** Whether a `file:` URL stays on this disk; with a host it is a share. */
export declare function isLocalFileUrl(url: any): boolean;
/**
 * The pre-flight check of `mvn`, `mvnw` and `mvnd`.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, args?: string[], cleanup?: Function, reason?: string}}
 */
export declare function mavenPreflight({ command, args, options, cwd, policy, toolArgs, }: Object): {
    verdict: string;
    args?: string[];
    cleanup?: Function;
    reason?: string;
};
//# sourceMappingURL=maven.d.ts.map