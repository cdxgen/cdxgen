import {
  accessSync,
  constants,
  lstatSync,
  realpathSync,
  statSync,
} from "node:fs";
import { sep } from "node:path";

import {
  areAllProjectTypesPathless,
  hasAnyProjectType,
  splitProjectTypes,
} from "../core/env.js";
import { safeExistsSync } from "../core/fs.js";
import { maybePurlSource, maybeRemotePath } from "../inventory/source.js";
import { isImageReference } from "../managers/docker.js";
import { normalizeHuggingFaceReference } from "../parsers/huggingfaceUtils.js";
import { getExactAiInventoryType } from "./bomAssembly.js";

/**
 * The one place that decides whether the input given to a scan names
 * something to fetch or pull, or a path on this machine. The command line,
 * the library entry point and the builders all ask here, so they cannot
 * disagree about what a remote input looks like.
 */

// Registry hosts whose references are always container images, compared in
// lower case. Hosts that come in many forms are matched by their ending below.
export const WELL_KNOWN_REGISTRIES = new Set([
  "docker.io",
  "index.docker.io",
  "registry-1.docker.io",
  "quay.io",
  "ghcr.io",
  "mcr.microsoft.com",
  "gcr.io",
  "k8s.gcr.io",
  "registry.k8s.io",
  "public.ecr.aws",
  "registry.gitlab.com",
  "registry.access.redhat.com",
  "registry.redhat.io",
  "docker.elastic.co",
  "nvcr.io",
  "cgr.dev",
  "lscr.io",
  "registry.suse.com",
]);

// Endings of registry hosts that exist in regional or per-account forms:
// eu.gcr.io, europe-docker.pkg.dev, 123456789012.dkr.ecr.us-east-1.amazonaws.com
// and myregistry.azurecr.io.
const WELL_KNOWN_REGISTRY_SUFFIXES = [
  ".gcr.io",
  ".pkg.dev",
  ".azurecr.io",
  ".amazonaws.com",
];

/**
 * Tell whether the first part of an image reference is the host of a
 * well-known registry. Host names are not case sensitive.
 *
 * @param {string} input Candidate image reference
 * @returns {boolean} true when the reference starts with such a host
 */
function startsWithWellKnownRegistry(input) {
  if (!input.includes("/")) {
    return false;
  }
  const host = input.split("/")[0].split(":")[0].toLowerCase();
  if (WELL_KNOWN_REGISTRIES.has(host)) {
    return true;
  }
  return WELL_KNOWN_REGISTRY_SUFFIXES.some(
    (suffix) =>
      host.endsWith(suffix) &&
      // Only the elastic container registry of Amazon, not every service host
      (suffix !== ".amazonaws.com" ||
        /\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com$/u.test(host)),
  );
}

/**
 * Resolve an input that names a Hugging Face asset.
 *
 * A `pkg:huggingface` purl and a huggingface.co URL always name one. A bare
 * `owner/repo` does so only when the exact `ai` project type is selected and
 * no such path exists, because every other `owner/repo` value is an ordinary
 * relative path.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @returns {Object|undefined} The normalized reference, or undefined
 */
export function getDirectHuggingFaceSource(input, options) {
  if (typeof input !== "string" || !input) {
    return undefined;
  }
  if (getExactAiInventoryType(options) === "ai" && !safeExistsSync(input)) {
    return normalizeHuggingFaceReference(input);
  }
  return normalizeHuggingFaceReference(input, { explicitOnly: true });
}

/**
 * Tell whether the input is written as a path: it starts with `./`, `../`,
 * `/`, `~/`, or a drive letter (`C:\\` or `C:/`), or with `.\\` or `..\\` on
 * Windows. Such a name cannot be an image, whatever it ends with.
 *
 * @param {string} input Source given to the scan
 * @returns {boolean} true for an explicit path
 */
function isExplicitPath(input) {
  return (
    /^(?:\.{1,2}\/|\/|~\/|[A-Za-z]:[\\/])/u.test(input) ||
    (sep === "\\" && /^(?:\.{1,2}\\|\\)/u.test(input))
  );
}

/**
 * Tell whether an input names a container image rather than a local path.
 * Explicit container types accept every documented image reference style
 * (postgres:15-alpine, shiftleft/scan-slim, registry:5000/ns/img) for inputs
 * that cannot be a local path; any type accepts a well-known registry, a
 * digest or a `:latest` tag. A path that exists on this machine is a path and
 * never an image, whatever it is called, so a directory named `app:latest`
 * is scanned as a directory.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @param {boolean} [isManifestImage] The input is an image named in a manifest
 * @returns {boolean} true when the input is an image reference
 */
export function isContainerImageInput(input, options, isManifestImage = false) {
  if (isManifestImage) {
    return true;
  }
  if (safeExistsSync(input) || isExplicitPath(input)) {
    return false;
  }
  return Boolean(
    (options.projectType &&
      !options.projectType?.includes("universal") &&
      hasAnyProjectType(["oci"], options, false) &&
      isImageReference(input)) ||
      startsWithWellKnownRegistry(input) ||
      input.includes("@sha256") ||
      input.includes(":latest"),
  );
}

// The tag or digest of an image reference: `name:tag` after the last slash,
// or `@algorithm:hex`.
const IMAGE_TAG_OR_DIGEST = /(?:^|\/)[^/:@]+:[^/:@]+$|@[a-z0-9]+:[a-f0-9]+$/iu;

/**
 * Describe how to scan an input that looks like a container image when no
 * container project type was given, for the message about a missing path.
 * The hint is for inputs that are written like an image with a tag or a
 * digest (`ubuntu:22.04`, `localhost:5000/img:1`, `name@sha256:...`), and
 * only when no project type was chosen or the universal type could take it:
 * under `-t go` a missing name is a typing mistake.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @returns {string|undefined} The hint, or undefined when the input does not
 *   look like an image or another project type is selected
 */
export function getImageHint(input, options) {
  if (
    typeof input !== "string" ||
    !isImageReference(input) ||
    !IMAGE_TAG_OR_DIGEST.test(input)
  ) {
    return undefined;
  }
  const types = splitProjectTypes(options?.projectType) || [];
  if (types.length && !types.some((type) => type === "universal")) {
    return undefined;
  }
  return `if ${input} names a container image, pass -t docker to pull it`;
}

/**
 * Tell whether an input names something to fetch, so no local path is
 * expected to exist: a package URL, a git or other URL, `git@` form, a
 * Hugging Face asset or a container image.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @param {boolean} [isManifestImage] The input is an image named in a manifest
 * @returns {boolean} true when the input is a remote reference
 */
export function isRemoteReference(input, options, isManifestImage = false) {
  if (typeof input !== "string") {
    return false;
  }
  return Boolean(
    maybePurlSource(input) ||
      maybeRemotePath(input) ||
      getDirectHuggingFaceSource(input, options) ||
      isContainerImageInput(input, options, isManifestImage),
  );
}

/**
 * Resolve a link to a directory given as the scan root to the directory it
 * points to. The file walk does not step through a link at the root, so a scan
 * of the link itself would find nothing. A trailing separator or `.` segment
 * (`link/`, `link/.`) is ignored when deciding. Other inputs are returned as
 * given: a link to a file keeps its own name, because the extension and the
 * file name decide what kind of input it is.
 *
 * @param {string} path Scanned path, already checked
 * @returns {string} The real path for a link to a directory, otherwise the path
 */
export function resolveScanRoot(path) {
  if (typeof path !== "string" || !path) {
    return path;
  }
  // Remove trailing separators and "." segments, but keep a lone root such
  // as "/" or "C:\\". A backslash separates only on Windows; on other systems
  // it is a character of the name.
  const isSeparator = sep === "\\" ? isAnySeparator : isSlash;
  // Walk back from the end instead of using a regular expression anchored at
  // the end, which takes quadratic time on a long run of separators.
  let end = path.length;
  for (;;) {
    let next = end;
    while (next > 0 && isSeparator(path[next - 1])) {
      next--;
    }
    if (
      next > 0 &&
      path[next - 1] === "." &&
      (next === 1 || isSeparator(path[next - 2]))
    ) {
      next--;
    }
    if (
      next === end ||
      next === 0 ||
      /^[A-Za-z]:$/u.test(path.slice(0, next))
    ) {
      break;
    }
    end = next;
  }
  const bare = path.slice(0, end);
  try {
    if (lstatSync(bare).isSymbolicLink() && statSync(bare).isDirectory()) {
      return realpathSync(bare);
    }
  } catch {
    // The input check has already reported a missing or unreadable path.
  }
  return path;
}

const isSlash = (character) => character === "/";
const isAnySeparator = (character) => character === "/" || character === "\\";

/**
 * Find the first component of a path that is a link that cannot be resolved,
 * so the message names that link and not the whole argument.
 *
 * @param {string} path Path whose resolution failed with ELOOP
 * @returns {string} The leading part of the path that loops, or the path
 */
function findLoopingLink(path) {
  const parts = path.split(sep === "\\" ? /(?<=[\\/])/u : /(?<=\/)/u);
  let prefix = "";
  for (const part of parts) {
    prefix += part;
    try {
      statSync(prefix);
    } catch (err) {
      if (err.code === "ELOOP") {
        let end = prefix.length;
        while (end > 1 && isAnySeparator(prefix[end - 1])) {
          end--;
        }
        return prefix.slice(0, end);
      }
    }
  }
  return path;
}

/**
 * Check that a local path to scan exists and can be read, for a directory as
 * for a file. A link is followed before the decision, so a link to a directory
 * is a directory and a broken link is missing.
 *
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @param {string|string[]} projectType Project types
 * @param {{isManifestImage?: boolean, localOnly?: boolean}} [state]
 *   `isManifestImage`: the input names an image found in a manifest, which is
 *   no path. `localOnly`: the input is known to be a local path, as an entry of
 *   a list of paths, so nothing is taken for something to fetch.
 * @returns {string|undefined} The failure to report, or undefined when the
 *   input is fine or is not a local path
 */
export function checkLocalInput(path, options, projectType, state = {}) {
  // The types that ignore the path or fall back to a default location are
  // listed with the type registry.
  if (areAllProjectTypesPathless(projectType)) {
    return undefined;
  }
  if (
    !state.localOnly &&
    isRemoteReference(path, options, state.isManifestImage)
  ) {
    return undefined;
  }
  if (!safeExistsSync(path)) {
    // A directory that cannot be entered hides what is below it, and the
    // error says so.
    try {
      statSync(path);
    } catch (err) {
      if (err.code === "EACCES" || err.code === "EPERM") {
        return `the path ${path} cannot be read (${err.code})`;
      }
      if (err.code === "ELOOP") {
        return `the link ${findLoopingLink(path)} cannot be resolved (ELOOP)`;
      }
    }
    const imageHint = state.localOnly ? undefined : getImageHint(path, options);
    return `the path ${path} does not exist${imageHint ? ` (${imageHint})` : ""}`;
  }
  try {
    const isDirectory = statSync(path).isDirectory();
    accessSync(
      path,
      isDirectory ? constants.R_OK | constants.X_OK : constants.R_OK,
    );
  } catch (err) {
    return `the path ${path} cannot be read (${err.code || err.message})`;
  }
  return undefined;
}

/**
 * Check every entry of a list of local paths, as the command line and the
 * library entry point both receive them.
 *
 * @param {string[]} entries Local paths
 * @param {Object} options Generation options
 * @param {string|string[]} projectType Project types
 * @returns {string|undefined} The first failure, or undefined
 */
export function checkLocalInputList(entries, options, projectType) {
  for (const entry of entries) {
    const failure = checkLocalInput(entry, options, projectType, {
      localOnly: true,
    });
    if (failure) {
      return failure;
    }
  }
  return undefined;
}
