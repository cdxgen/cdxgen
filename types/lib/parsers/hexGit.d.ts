/**
 * The address of a git repository in a form that is fit to publish. On top of
 * what `gitRemoteRepositoryUrl` accepts, this keeps `git://` addresses, which
 * older lock files hold.
 *
 * @param {*} url Repository URL as the lock file states it
 * @returns {string|undefined} URL without credentials, or undefined for a local
 *   path and any other form
 */
export declare function lockedRepositoryUrl(url: any): string | undefined;
/**
 * The identity of a dependency that a Hex-based build tool (Mix, rebar3 or
 * Gleam) fetches from a git repository instead of from a Hex registry.
 *
 * The commit is the version, and the `vcs_url` qualifier names the repository,
 * which tells the checkout apart from the Hex package of the same name. When
 * the repository cannot be published, nothing would tell them apart, so the
 * purl is a `pkg:generic` one. A manifest that has not been locked names no
 * commit, so the component then has no version.
 *
 * @param {Object} checkout Git checkout
 * @param {string} checkout.name Package or application name
 * @param {string} [checkout.commit] Locked commit
 * @param {*} [checkout.url] Repository URL as the lock file states it
 * @param {*} [checkout.subpath] Directory of the package in the repository
 * @returns {Object} Component with `name`, `purl`, `bom-ref`, `version` when the
 *   commit is known, and `externalReferences` when the repository URL is fit to
 *   publish
 */
export declare function hexGitComponent({ name, commit, url, subpath }: {
    name: string;
    commit?: string;
    url?: any;
    subpath?: any;
}): Object;
//# sourceMappingURL=hexGit.d.ts.map