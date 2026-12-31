import { build } from "@cdxgen/cdx-purl";

import { gitRemoteRepositoryUrl } from "./gitmodules.js";

/**
 * The address of a git repository in a form that is fit to publish. On top of
 * what `gitRemoteRepositoryUrl` accepts, this keeps `git://` addresses, which
 * older lock files hold.
 *
 * @param {*} url Repository URL as the lock file states it
 * @returns {string|undefined} URL without credentials, or undefined for a local
 *   path and any other form
 */
export function lockedRepositoryUrl(url) {
  if (typeof url === "string" && url.startsWith("git://")) {
    return gitRemoteRepositoryUrl(url.replace("git:", "https:"))?.replace(
      "https:",
      "git:",
    );
  }
  return gitRemoteRepositoryUrl(url);
}

/**
 * The directory of a package inside its repository, as a purl subpath.
 *
 * @param {*} directory Directory as the lock file states it
 * @returns {string|undefined} Relative path, or undefined for the root of the
 *   repository, an absolute path and a path that leaves the repository
 */
function repositorySubpath(directory) {
  if (typeof directory !== "string") {
    return undefined;
  }
  const segments = directory.trim().replaceAll("\\", "/").split("/");
  if (
    !segments[0] ||
    segments.includes("..") ||
    /^[a-z]:$/i.test(segments[0])
  ) {
    return undefined;
  }
  return (
    segments.filter((segment) => segment && segment !== ".").join("/") ||
    undefined
  );
}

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
export function hexGitComponent({ name, commit, url, subpath }) {
  const repository = lockedRepositoryUrl(url);
  const purl = build({
    type: repository ? "hex" : "generic",
    name,
    version: commit || undefined,
    qualifiers: repository
      ? { vcs_url: `git+${repository}${commit ? `@${commit}` : ""}` }
      : undefined,
    subpath: repository ? repositorySubpath(subpath) : undefined,
  });
  return {
    name,
    ...(commit ? { version: commit } : {}),
    purl,
    "bom-ref": decodeURIComponent(purl),
    ...(repository
      ? { externalReferences: [{ type: "vcs", url: repository }] }
      : {}),
  };
}
