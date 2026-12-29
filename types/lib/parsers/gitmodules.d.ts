/**
 * Pure parser for `.gitmodules` (git config INI) and a URL→purl coordinate helper.
 *
 * The file format is git-config INI:
 *
 * ```
 * [submodule "name"]
 *     path = third_party/foo
 *     url = https://github.com/org/foo.git
 *     branch = main
 * ```
 *
 * Submodule URLs are frequently *relative* (`../dep`, `../../org/dep`). Such a
 * URL is meaningless until resolved against the origin remote. The
 * {@link resolveSubmoduleUrl} helper takes the origin URL as an argument
 * (rather than discovering it) so this module stays layer 1 — no git, no fs.
 *
 * Purl coordinates are produced here as plain data; the purl *string* is built
 * by the layer-3 resolver via `tryBuildPurl`, because cdx-purl lives in layer 2
 * and a layer-1 parser may not reach it.
 */
/**
 * Parse `.gitmodules` text into an ordered list of submodule descriptors.
 *
 * @param {string} text Raw `.gitmodules` contents
 * @returns {{ name: string, path?: string, url?: string, branch?: string }[]} Submodules in file order
 */
export declare function parseGitmodules(text: string): {
    name: string;
    path?: string;
    url?: string;
    branch?: string;
}[];
/**
 * Parse a git remote URL into an origin descriptor.
 *
 * Supports https, the `git@host:owner/repo` SSH shorthand, and
 * `ssh://git@host/owner/repo` URLs.
 *
 * @param {string} url Origin remote URL
 * @returns {{ scheme: string, host?: string, owner?: string, name?: string, baseUrl?: string } | null}
 */
export declare function parseGitRemoteUrl(url: string): {
    scheme: string;
    host?: string;
    owner?: string;
    name?: string;
    baseUrl?: string;
} | null;
/**
 * The address of the repository a git remote names, fit to publish: no user
 * name, password, query or fragment, and no `.git` suffix on a web URL.
 *
 * `http` and `https` remotes keep their scheme and port. The
 * `git@host:owner/repo` shorthand and `ssh://` remotes on the default port are
 * given as `https`. An `ssh://` remote on another port stays an `ssh` URL,
 * since its port says nothing about where the host serves `https`.
 *
 * @param {string} url Remote URL as git config holds it
 * @returns {string|undefined} The repository URL, or undefined for a local
 *   path, a `file:` URL and any other form
 */
export declare function gitRemoteRepositoryUrl(url: string): string | undefined;
/**
 * Resolve a submodule URL that may be relative against the origin remote.
 *
 * Git treats the superproject URL as a *directory* rather than a file, so
 * `../bar` against `https://example.com/repositories/foo` resolves to
 * `https://example.com/repositories/bar`, and `./inner` resolves to
 * `https://example.com/repositories/foo/inner`. RFC 3986 would strip the last
 * segment first and land a level higher, so the base carries an explicit
 * trailing slash before resolution. SSH shorthand origins (`git@host:o/root`)
 * are normalised to `https://host/o/root` first.
 *
 * @param {string} submoduleUrl URL from `.gitmodules` (absolute or relative)
 * @param {string} originUrl Origin remote URL of the containing repo
 * @returns {string|null} Absolute URL, or null when it cannot be resolved
 */
export declare function resolveSubmoduleUrl(submoduleUrl: string, originUrl: string): string | null;
/**
 * Build purl coordinates from a resolved submodule URL.
 *
 * GitHub remotes become `pkg:github/<owner>/<name>@<version>`; every other
 * host becomes `pkg:generic` coordinates with a `vcs_url` qualifier, because
 * only GitHub has a registered purl type that cdx-purl recognises.
 *
 * The caller (layer 3) turns these into a purl string via `tryBuildPurl`.
 *
 * @param {string} resolvedUrl Absolute git URL
 * @param {string} [version] Resolved version (tag or commit SHA)
 * @returns {{ type: string, namespace: string|null, name: string, version: string|null, qualifiers?: { vcs_url: string } } | null}
 */
export declare function submodulePurlCoordinates(resolvedUrl: string, version?: string): {
    type: string;
    namespace: string | null;
    name: string;
    version: string | null;
    qualifiers?: {
        vcs_url: string;
    };
} | null;
//# sourceMappingURL=gitmodules.d.ts.map