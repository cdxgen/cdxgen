/**
 * Remote repository filtering of Maven Resolver 2, for runs that have no mirror
 * on a trusted host.
 *
 * The group filter of the resolver reads one rule file per repository, and can
 * be told to ask nothing of a repository without one. A run therefore gets a
 * temporary directory in which every repository of the settings and of the
 * project's POMs has a file, keyed by id and URL: a trusted repository takes
 * every group, any other one every group but the internal ones. A repository
 * that only a dependency's POM declares has no file and is not asked, even when
 * it borrows the id of a trusted one.
 *
 * The rules compare group ids case-sensitively and by whole segments, so each
 * spelling of an internal group is listed, and only patterns that end at a
 * segment can be written at all.
 *
 * Only versions in which this was seen to hold are accepted. Maven 3.8 ignores
 * the properties, and the filter of Maven 3.9 has no deny rules and asks every
 * repository without a file about everything.
 */
import "../../core/directoryOrder.js";
/** Properties that can switch the filter off or change the names of its files. */
export declare const FILTER_PROPERTY: RegExp;
/**
 * The version of the Maven a launcher script belongs to, read from its
 * libraries.
 *
 * @param {string} bin Directory of the `mvn` script, symlinks resolved
 * @returns {string|undefined}
 */
export declare function mavenVersion(bin: string): string | undefined;
export declare function isSupportedMaven(version: any): boolean;
/**
 * Whether a file or variable could turn the filter off. Text that is rewritten
 * before Maven reads it counts when it comes from the scanned project.
 *
 * @param {string|undefined} text Content to look at
 * @param {boolean} [fromProject] Whether the scanned project supplied it
 * @returns {boolean}
 */
export declare function touchesFilter(text: string | undefined, fromProject?: boolean): boolean;
/**
 * Deny rules that leave out at least every group the patterns name.
 *
 * @param {Array<{literalPrefix: string}>} descriptors Maven pattern descriptors
 * @returns {string[]|undefined} Undefined when a pattern does not end at a
 *   segment of the group, or has too many spellings
 */
export declare function internalGroupRules(descriptors: Array<{
    literalPrefix: string;
}>): string[] | undefined;
/** The central repository that Maven's own POM declares. */
export declare function centralRepository(version: any, variable: any): {
    id: string;
    url: any;
};
/**
 * The rule files of a run, by file name.
 *
 * @param {Object} input
 * @param {Array<{id: string, url: string}>} input.repositories Every repository
 *   and mirror that is declared
 * @param {string[]} input.rules Deny rules of the internal groups
 * @param {(url: string) => boolean} input.isTrusted
 * @returns {Map<string, string>}
 */
export declare function filterFiles({ repositories, rules, isTrusted }: {
    repositories: Array<{
        id: string;
        url: string;
    }>;
    rules: string[];
    isTrusted: (url: string) => boolean;
}): Map<string, string>;
/** The arguments that turn the filter on over a directory of rule files. */
export declare function filterArgs(directory: any): string[];
/** Whether a local repository holds group filter files of the user's own. */
export declare function hasOwnFilterFiles(localRepository: any): any;
//# sourceMappingURL=mavenRepositoryFilter.d.ts.map