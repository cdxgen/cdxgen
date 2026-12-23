/**
 * What every way of generating a BOM does for the internal package policy
 * before the first lookup: read the exclusive routes of the project, and note
 * what the operator asked to have scanned.
 */

import { realpathSync, statSync } from "node:fs";
import { resolve } from "node:path";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { getGitRemoteHost, maybeRemotePath } from "../inventory/source.js";
import { addImageScanTarget } from "../managers/docker.js";
import { detectInternalRoutes } from "../parsers/internalRoutes.js";
import {
  getDirectHuggingFaceSource,
  isContainerImageInput,
} from "./inputReference.js";

/** The paths each policy has had its routes read from. */
const detected = new WeakMap();

/** The key of the operator's own configuration, which every run reads once. */
const OPERATOR = "";

function directoryOf(path) {
  try {
    const real = realpathSync(resolve(String(path)));
    return statSync(real).isDirectory() ? real : undefined;
  } catch {
    return undefined;
  }
}

/** A view of a policy that does not trust the hosts a project names. */
function withoutProjectTrust(policy) {
  return {
    detect: policy.detect,
    addDetected: (patterns, sourceKind, details = {}) =>
      policy.addDetected(patterns, sourceKind, {
        ...details,
        trustedHosts: details.fromProject ? [] : details.trustedHosts,
      }),
  };
}

/**
 * Add the exclusive routes of the operator and of the scan roots to the policy
 * of the run. Each path is read once per policy, and a failure leaves the run
 * to go on with what it has.
 *
 * @param {string|string[]} [paths] Scan roots; anything else is left out
 * @param {Object} [details]
 * @param {boolean} [details.untrustedProject] The roots hold third-party code,
 *   so no host they name is trusted
 * @param {Object} [details.policy] The policy of the run
 * @returns {void}
 */
export function detectRoutesForRun(
  paths,
  { untrustedProject = false, policy = currentPackagePolicy() } = {},
) {
  if (!policy.detect) {
    return;
  }
  const seen = detected.get(policy) || new Set();
  const roots = [paths]
    .flat()
    .filter(Boolean)
    .map(directoryOf)
    .filter((root) => root && !seen.has(root));
  if (!roots.length && seen.has(OPERATOR)) {
    return;
  }
  detected.set(policy, seen);
  for (const root of [OPERATOR, ...roots]) {
    seen.add(root);
  }
  try {
    detectInternalRoutes({
      projectPath: roots,
      policy: untrustedProject ? withoutProjectTrust(policy) : policy,
    });
  } catch (err) {
    // The message of a parser error can quote the file it read.
    console.warn(
      "Unable to read the package routes of this scan. Names that only they route to a private registry are not treated as internal.",
    );
    if (DEBUG_MODE) {
      console.log("Route detection failed.", err?.code || err?.name);
    }
  }
}

/** The repository path and hosts of a git URL. */
function gitTarget(url) {
  const host = getGitRemoteHost(url);
  if (!host) {
    return undefined;
  }
  let path;
  try {
    path = url.includes("://")
      ? decodeURIComponent(new URL(url).pathname)
      : url.slice(url.indexOf(":") + 1);
  } catch {
    return undefined;
  }
  const name = stripTrailingSlashes(
    stripTrailingSlashes(path)
      .replace(/^\/+/, "")
      .replace(/\.git$/, ""),
  );
  if (!name) {
    return undefined;
  }
  const hosts = [host];
  if (host === "github.com") {
    hosts.push(
      "api.github.com",
      "codeload.github.com",
      "raw.githubusercontent.com",
    );
  } else if (host === "bitbucket.org") {
    hosts.push("api.bitbucket.org");
  }
  return { name, hosts };
}

/**
 * The repository a package URL addresses by itself. A registry type names no
 * repository, so its registry is not part of what the operator typed.
 */
function purlAddressTarget(purl) {
  const match = purl.match(
    /^pkg:(github|bitbucket|golang|generic)\/([^@?#]*)(?:@[^?#]*)?(?:\?([^#]*))?/,
  );
  if (!match) {
    return undefined;
  }
  const [, type, path, qualifiers] = match;
  if (type === "generic") {
    const vcsUrl = new URLSearchParams(qualifiers).get("vcs_url");
    return vcsUrl
      ? gitTarget(vcsUrl.replace(/^git\+/, "").replace(/(?<!^git)@[^/]*$/, ""))
      : undefined;
  }
  let name;
  try {
    name = path.split("/").map(decodeURIComponent).join("/");
  } catch {
    return undefined;
  }
  if (type === "golang") {
    return gitTarget(`https://${name}`);
  }
  return gitTarget(
    `https://${type}.${type === "github" ? "com" : "org"}/${name}`,
  );
}

/**
 * Tell the policy what the operator asked to have scanned, so that its own host
 * may be asked about it. Call it only with what the operator typed: a
 * container image, a Hugging Face model or dataset, a git URL or a package
 * URL. Names found in project files are not scan targets.
 *
 * @param {string|string[]} input The source as typed
 * @param {Object} [options] Generation options
 * @param {Object} [policy] The policy of the run
 * @returns {void}
 */
export function registerScanTargets(
  input,
  options = {},
  policy = currentPackagePolicy(),
) {
  if (typeof input !== "string" || !input) {
    return;
  }
  const huggingFace = getDirectHuggingFaceSource(input, options);
  if (huggingFace?.repoId) {
    const endpoint = readEnvironmentVariable("HF_ENDPOINT");
    policy.addScanTarget(huggingFace.repoId, [
      "huggingface.co",
      ...(endpoint ? [endpoint] : []),
    ]);
    return;
  }
  const git = input.startsWith("pkg:")
    ? purlAddressTarget(input)
    : maybeRemotePath(input)
      ? gitTarget(input)
      : undefined;
  if (git) {
    policy.addScanTarget(git.name, git.hosts);
    return;
  }
  if (
    !input.startsWith("pkg:") &&
    !maybeRemotePath(input) &&
    !input.endsWith(".tar") &&
    !input.endsWith(".tar.gz") &&
    isContainerImageInput(input, options)
  ) {
    addImageScanTarget(input, policy);
  }
}
