/**
 * The globs of `GOPRIVATE`, `GONOPROXY` and `GONOSUMDB`, matched the way the
 * go command does.
 */
/**
 * Whether one glob covers a module. Like Go's `module.MatchPrefixPatterns`, a
 * glob with N path elements is matched against the first N elements of the
 * module path, so `example.com/org` covers `example.com/org/tool` and not
 * `example.com/orgs`.
 *
 * @param {string} glob One entry of the comma-separated list
 * @param {string} modulePath Full module path
 * @returns {boolean}
 */
export declare function matchesGoPrivateGlob(glob: string, modulePath: string): boolean;
//# sourceMappingURL=goGlobs.d.ts.map