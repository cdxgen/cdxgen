import "../core/directoryOrder.js";

import fs from "node:fs";
import { isIP } from "node:net";
import path from "node:path";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

import { Purl } from "@cdxgen/cdx-purl";
import { coerce, diff, prerelease } from "semver";

import {
  createDryRunError,
  DEBUG_MODE,
  hasDangerousUnicode,
  isDryRun,
  isSecureMode,
  readEnvironmentVariable,
  recordActivity,
} from "../core/activity.js";
import { realPathWithin } from "../core/boundedFile.js";
import {
  getTmpDir,
  readScanFile,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawn,
  safeSpawnSync,
  safeStatSync,
  safeWriteSync,
  TIMEOUT_MS,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { isValidDriveRoot, isWin } from "../core/paths.js";
import { registerRunReset } from "../core/runState.js";
import { ui } from "../core/ui.js";
import { isOwnGitRepository } from "./envcontext.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
} from "./fetchBatch.js";
import { mayRequest } from "./lookupGate.js";
import { mavenCentralFetchUrl } from "./mavenCentralMirror.js";
import {
  canonicalPurlFromLooseString,
  hasExcessiveSlashRun,
  remoteSourceSubjectPurl,
} from "./purl.js";
import {
  isComposerPackageName,
  isCrateName,
  isGemSegment,
  isNpmRegistryKey,
  isPlainPathSegment,
  isPubPackageName,
  isPypiProjectName,
  isPypiReleaseVersion,
} from "./registrySegments.js";

/** Raised when a caller omits a registry helper that the purl type requires. */
class MissingRegistryHelperError extends Error {}

/** Warning emitted for repository URLs resolved from untrusted package registry metadata. */
export const PURL_REGISTRY_LOOKUP_WARNING =
  "Resolved repository URL from package registry metadata. This source can be inaccurate or malicious; review before trusting results.";

/** Purl types supported for source repository resolution. */
export const SUPPORTED_PURL_SOURCE_TYPES = [
  "npm",
  "pypi",
  "gem",
  "cargo",
  "pub",
  "golang",
  "github",
  "bitbucket",
  "maven",
  "composer",
  "generic",
];

// Ceilings on what a clone may check out, overridable with
// CDXGEN_GIT_MAX_CHECKOUT_BYTES and CDXGEN_GIT_MAX_CHECKOUT_FILES.
const DEFAULT_GIT_MAX_CHECKOUT_BYTES = 1024 * 1024 * 1024;
const DEFAULT_GIT_MAX_CHECKOUT_FILES = 200000;
// Attributes for a clone's info/attributes file, which outranks every
// .gitattributes file of the repository. They switch off the conversions that
// make git write more bytes than a blob holds.
const GIT_CHECKOUT_ATTRIBUTES = "* -text -ident -working-tree-encoding\n";
// Git operations that wait on a remote. Git itself waits for as long as the
// remote keeps the connection open, so they get a time limit of their own,
// overridable with CDXGEN_GIT_TIMEOUT_MS, instead of the one for build tools.
const GIT_REMOTE_OPERATIONS = new Set(["clone", "ls-remote"]);
const DEFAULT_GIT_REMOTE_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_MONOREPO_MANIFEST_FILES = 2000;
const MAX_MONOREPO_DIRECTORIES = 5000;
const MAX_RELEASE_NOTE_RESOLVES = 50;

/**
 * Build a scoped npm package name.
 *
 * @param {string|undefined} namespace package namespace
 * @param {string|undefined} name package name
 * @returns {string|undefined} scoped package name
 */
function buildScopedNpmPackageName(namespace, name) {
  if (!name) {
    return undefined;
  }
  if (!namespace) {
    return name;
  }
  return `${namespace.startsWith("@") ? namespace : `@${namespace}`}/${name}`;
}

/**
 * Validate git ref names used as branch/tag values.
 *
 * @param {string|undefined} refName branch or tag name
 * @returns {boolean} true if safe
 */
export function isSafeGitRefName(refName) {
  if (!refName || typeof refName !== "string") {
    return false;
  }
  if (refName.startsWith("-")) {
    return false;
  }
  return /^[A-Za-z0-9._/@+-]+$/.test(refName);
}

function inferGitOperation(args = []) {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === "-c" || arg === "--config-env") {
      index += 1;
      continue;
    }
    if (typeof arg === "string" && arg.startsWith("-")) {
      continue;
    }
    return arg || "command";
  }
  return "command";
}

let gitRedirectRefusalReported = false;

registerRunReset("source:git-redirect-refusal", () => {
  gitRedirectRefusalReported = false;
});

/**
 * Determine whether git must refuse HTTP redirects. A git host allowlist is
 * checked against the URL cdxgen is given, and git would otherwise follow
 * the server's redirect on its first request to a host the allowlist never
 * saw. Secure mode refuses redirects in the HTTP client too.
 *
 * @returns {boolean} true when a git host allowlist or secure mode applies
 */
export function gitRedirectsRefused() {
  return isSecureMode || getAllowedHosts().length > 0;
}

/**
 * Determine whether a failed git command stopped at an HTTP redirect.
 *
 * @param {string|undefined} stderr git error output
 * @returns {boolean} true when git reports a 3xx response
 */
function isGitRedirectRefusal(stderr) {
  if (typeof stderr !== "string") {
    return false;
  }
  const marker = "The requested URL returned error: 30";
  const index = stderr.indexOf(marker);
  return index !== -1 && "12378".includes(stderr[index + marker.length]);
}

/**
 * Determine whether a git argument is a URL that carries its own password.
 * git reads the part of the authority before an "@" as user name and
 * password, and a password may be empty, as in https://token:@host/.
 *
 * @param {string} arg git argument
 * @returns {boolean} true if the argument is a URL with a password
 */
function hasUrlPassword(arg) {
  if (typeof arg !== "string") {
    return false;
  }
  const schemeEnd = arg.indexOf("://");
  if (schemeEnd < 1) {
    return false;
  }
  const authority = arg.slice(schemeEnd + 3).split(/[/?#]/u, 1)[0];
  const at = authority.lastIndexOf("@");
  return at !== -1 && authority.lastIndexOf(":", at) !== -1;
}

/**
 * Execute git with hardened defaults.
 *
 * Every call runs with command-scope settings that keep the repository from
 * running fsmonitor hooks, being opened as a bare repository or having its
 * commit signatures verified by a program it names. While a git
 * host allowlist or secure mode applies, git also refuses HTTP redirects, so
 * an allowed host cannot send a clone or ls-remote to a host the allowlist
 * does not name. A remote that carries its own password is used without the
 * account's credential helpers: git hands a URL password that worked to the
 * helpers, which would save it and offer it to every later command for that
 * host, such as the clone for another client of the server.
 *
 * @param {string[]} args git arguments
 * @param {Object} options command options
 * @param {string|undefined} options.cwd working directory
 * @param {boolean|undefined} options.noRepository run outside any repository,
 *   so the config of a repository in the working directory, such as url.*.insteadOf
 *   or core.sshCommand, cannot change where a remote command connects
 * @returns {Object} spawn result
 */
export function hardenedGitCommand(args, options = {}) {
  return runHardenedGit(args, options, safeSpawnSync, false);
}

/**
 * Execute git with the hardened defaults of hardenedGitCommand without
 * blocking the event loop. A long-running process such as the server uses this
 * for the operations that wait on a remote, which would otherwise stop it from
 * answering anyone until the remote is done.
 *
 * @param {string[]} args git arguments
 * @param {Object} options command options, as for hardenedGitCommand
 * @param {string|undefined} options.cwd working directory
 * @param {boolean|undefined} options.noRepository run outside any repository
 * @returns {Promise<Object>} spawn result
 */
export async function hardenedGitCommandAsync(args, options = {}) {
  return runHardenedGit(args, options, safeSpawn, true);
}

/**
 * Time limit for a git operation that waits on a remote.
 *
 * CDXGEN_GIT_TIMEOUT_MS applies everywhere. Without it, only the server (which
 * runs git for requests of unknown clients) limits the operation, to 5 minutes
 * or CDXGEN_TIMEOUT_MS when that is shorter; the command line keeps the
 * build-tool timeout.
 *
 * @param {boolean} forServer true for the calls the server makes
 * @returns {number|undefined} the limit in milliseconds, or undefined for the default
 */
function gitRemoteTimeoutMs(forServer) {
  const value = Number.parseInt(
    readEnvironmentVariable("CDXGEN_GIT_TIMEOUT_MS") || "",
    10,
  );
  if (value > 0) {
    return value;
  }
  return forServer
    ? Math.min(TIMEOUT_MS, DEFAULT_GIT_REMOTE_TIMEOUT_MS)
    : undefined;
}

function runHardenedGit(args, options, spawner, forServer) {
  const gitOperation = inferGitOperation(args);
  const isRemoteOperation = GIT_REMOTE_OPERATIONS.has(gitOperation);
  const timeout = isRemoteOperation ? gitRemoteTimeoutMs(forServer) : undefined;
  const gitAllowProtocol = getGitAllowProtocol();
  const refuseRedirects = gitRedirectsRefused();
  const commandConfig = [
    ["core.fsmonitor", "false"],
    ["safe.bareRepository", "explicit"],
    // A multi-pack-index names its packs by path, so a crafted one would read
    // objects from a pack of another repository.
    ["core.multiPackIndex", "false"],
    // log.showSignature in a repository's config makes every git log verify
    // commit signatures by running gpg.program, whatever the format asks
    // for. Turn the verification off and pin the verifiers to the tools on
    // PATH, as execGitCommand does.
    ["log.showSignature", "false"],
    ["gpg.program", "gpg"],
    ["gpg.ssh.program", "ssh-keygen"],
    ["gpg.x509.program", "/dev/null"],
  ];
  if (refuseRedirects) {
    commandConfig.push(["http.followRedirects", "false"]);
  }
  if (isRemoteOperation) {
    // An HTTP peer that sends under 1000 bytes a second for a minute is
    // dropped, while a large clone that keeps making progress is not.
    commandConfig.push(["http.lowSpeedLimit", "1000"]);
    commandConfig.push(["http.lowSpeedTime", "60"]);
  }
  const envConfigs = {
    GIT_CONFIG_COUNT: String(commandConfig.length),
    GIT_NO_LAZY_FETCH: "1",
    GIT_TERMINAL_PROMPT: "0",
  };
  commandConfig.forEach(([key, value], index) => {
    envConfigs[`GIT_CONFIG_KEY_${index}`] = key;
    envConfigs[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  if (options.noRepository) {
    // ls-remote works without a repository. Pointing GIT_DIR at a path that
    // does not exist stops git from discovering one in the working directory.
    envConfigs.GIT_DIR = path.join(getTmpDir(), "cdxgen-no-repository.invalid");
  }
  const env = isSecureMode
    ? {
        ...process.env,
        ...envConfigs,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_ALLOW_PROTOCOL: gitAllowProtocol,
      }
    : {
        ...process.env,
        ...envConfigs,
        GIT_ALLOW_PROTOCOL: gitAllowProtocol,
      };
  // An empty value clears the helpers that were configured before it. git
  // reads -c after the configuration files and the environment, so no helper
  // is left.
  const gitArgs = args.some(hasUrlPassword)
    ? ["-c", "credential.helper=", ...args]
    : args;
  const report = (result) => {
    if (
      refuseRedirects &&
      !gitRedirectRefusalReported &&
      result?.status !== 0 &&
      isGitRedirectRefusal(result?.stderr)
    ) {
      gitRedirectRefusalReported = true;
      reportMessage("CDX1818");
    }
    if (timeout && result?.error?.code === "ETIMEDOUT") {
      reportMessage("CDX1817", {}, { subject: gitOperation });
    }
    return result;
  };
  const result = spawner("git", gitArgs, {
    cdxgenActivity: {
      blockedReason: `Dry run mode blocks git ${gitOperation} operations.`,
      gitOperation,
      kind: `git-${gitOperation}`,
      metadata: {
        capability: "git-operation",
      },
    },
    shell: false,
    cwd: options.cwd,
    env,
    timeout,
  });
  return result instanceof Promise ? result.then(report) : report(result);
}

function normalizeTagName(tagName) {
  if (!tagName || typeof tagName !== "string") {
    return undefined;
  }
  return tagName
    .trim()
    .replace(/^refs\/tags\//, "")
    .replace(/\^\{\}$/, "");
}

function releaseTypeFromTags(currentTag, previousTag) {
  const currentVersion = coerce(currentTag || "");
  const previousVersion = coerce(previousTag || "");
  if (!currentVersion || !previousVersion) {
    return "internal";
  }
  if (prerelease(currentVersion.version)?.length) {
    return "pre-release";
  }
  const versionDiff = diff(previousVersion.version, currentVersion.version);
  if (versionDiff === "major") {
    return "major";
  }
  if (versionDiff === "minor") {
    return "minor";
  }
  if (versionDiff === "patch") {
    return "patch";
  }
  return "internal";
}

function parseTagList(output) {
  return (output || "")
    .split("\n")
    .map((line) => normalizeTagName(line))
    .filter((tagName) => isSafeGitRefName(tagName))
    .filter(Boolean);
}

function parseLsRemoteTags(output) {
  const tags = [];
  for (const line of (output || "").split("\n")) {
    const ref = normalizeTagName(line.trim().split(/\s+/)[1]);
    if (ref && isSafeGitRefName(ref)) {
      tags.push(ref);
    }
  }
  return Array.from(new Set(tags)).sort((a, b) => {
    const av = coerce(a || "");
    const bv = coerce(b || "");
    if (av && bv) {
      return bv.compare(av);
    }
    return b.localeCompare(a);
  });
}

function issueTypeFromCommitMessage(message) {
  const normalized = (message || "").toLowerCase();
  if (
    normalized.includes("security") ||
    normalized.includes("cve-") ||
    normalized.includes("vuln")
  ) {
    return "security";
  }
  if (
    normalized.startsWith("fix") ||
    normalized.includes(" bug") ||
    normalized.includes("defect")
  ) {
    return "defect";
  }
  return "enhancement";
}

/**
 * The owner and the name of the repository that a remote on github.com names.
 * The caller has checked the host. The path is read as git and curl send it:
 * after the authority with its port, decoded, and without dot segments.
 *
 * @param {string} remoteUrl Remote of a repository on github.com
 * @returns {string[]|undefined} Undefined for any other path than owner/name
 */
function gitHubRepositoryOf(remoteUrl) {
  const schemeEnd = remoteUrl.indexOf("://");
  const pathStart =
    schemeEnd > -1
      ? remoteUrl.indexOf("/", schemeEnd + 3)
      : remoteUrl.indexOf(":");
  if (pathStart < 0) {
    return undefined;
  }
  let segments;
  try {
    const { pathname } = new URL(
      `https://github.com/${remoteUrl.slice(pathStart + 1)}`,
    );
    segments = decodeURIComponent(pathname).split("/").filter(Boolean);
  } catch {
    return undefined;
  }
  if (segments.length !== 2) {
    return undefined;
  }
  return [segments[0], segments[1].replace(/\.git$/i, "")];
}

/**
 * Whether the tags of a GitHub remote may be listed. A remote that does not
 * name a repository by its owner and name cannot be judged, and GitHub has no
 * repository at such an address, so it is not asked.
 *
 * @param {string} remoteUrl Remote of a repository on github.com
 * @returns {boolean}
 */
function mayListRemote(remoteUrl) {
  const [namespace, name] = gitHubRepositoryOf(remoteUrl) ?? [];
  return (
    !!name &&
    mayRequest(
      [`https://github.com/${namespace}/${name}`],
      [{ type: "github", namespace, name }],
    )
  );
}

/**
 * Build CycloneDX release notes from git tags and commits.
 *
 * @param {string|undefined} repoPath local repository path
 * @param {Object} options options carrying release notes hints
 * @returns {Object|undefined} releaseNotes object
 */
export function buildReleaseNotesFromGit(repoPath, options = {}) {
  let currentTag = normalizeTagName(options.releaseNotesCurrentTag);
  let previousTag = normalizeTagName(options.releaseNotesPreviousTag);
  let remoteUrl;
  let localRepoAvailable = false;
  if (repoPath && !maybeRemotePath(repoPath)) {
    const repoCheck = hardenedGitCommand(
      ["rev-parse", "--is-inside-work-tree"],
      {
        cwd: repoPath,
      },
    );
    // The tree decides which repository git finds from it, so take the notes
    // only from one that is the tree's own.
    localRepoAvailable = repoCheck.status === 0 && isOwnGitRepository(repoPath);
    if (localRepoAvailable) {
      const localTagsResult = hardenedGitCommand(
        ["tag", "--sort=-creatordate", "--merged", "HEAD"],
        { cwd: repoPath },
      );
      const localTags = parseTagList(localTagsResult.stdout);
      if (!currentTag && localTags.length) {
        currentTag = localTags[0];
      }
      if (!previousTag && localTags.length > 1) {
        previousTag = localTags.find((t) => t !== currentTag);
      }
      const remoteResult = hardenedGitCommand(
        ["config", "--no-includes", "--get", "remote.origin.url"],
        { cwd: repoPath },
      );
      if (remoteResult.status === 0 && remoteResult.stdout) {
        remoteUrl = remoteResult.stdout.toString().trim();
      }
    }
  }
  // The origin of a scanned repository is project data. The URL the operator
  // typed as the scan target is not.
  const fromProject = remoteUrl && remoteUrl !== options.releaseNotesGitUrl;
  remoteUrl = remoteUrl || options.releaseNotesGitUrl;
  const remoteUrlValidationError =
    typeof remoteUrl === "string"
      ? validateAndRejectGitSource(remoteUrl)
      : null;
  // remote.origin.url comes from the scanned repository. Only a remote that
  // validateAndRejectGitSource recognises and checks may reach ls-remote; git
  // also treats forms such as host:path as remotes, which skip that check.
  const canDiscoverRemoteTags =
    (!currentTag || !previousTag) &&
    typeof remoteUrl === "string" &&
    !remoteUrl.startsWith("-") &&
    maybeRemotePath(remoteUrl) &&
    !remoteUrlValidationError &&
    getGitRemoteHost(remoteUrl) === "github.com" &&
    (!fromProject || mayListRemote(remoteUrl));
  if (canDiscoverRemoteTags) {
    const remoteTagsResult = hardenedGitCommand(
      [
        "-c",
        "alias.ls-remote=",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "safe.bareRepository=explicit",
        "-c",
        "core.hooksPath=/dev/null",
        "ls-remote",
        "--refs",
        "--tags",
        "--",
        remoteUrl,
      ],
      { noRepository: true },
    );
    const remoteTags = parseLsRemoteTags(remoteTagsResult.stdout);
    if (!currentTag && remoteTags.length) {
      currentTag = remoteTags[0];
    }
    if (!previousTag && remoteTags.length > 1) {
      previousTag = remoteTags.find((t) => t !== currentTag);
    }
  }
  if (!currentTag) {
    return undefined;
  }
  if (!isSafeGitRefName(currentTag)) {
    return undefined;
  }
  if (previousTag && !isSafeGitRefName(previousTag)) {
    previousTag = undefined;
  }
  let timestamp;
  if (localRepoAvailable) {
    const tsResult = hardenedGitCommand(
      ["log", "-1", "--format=%cI", currentTag],
      {
        cwd: repoPath,
      },
    );
    if (tsResult.status === 0 && tsResult.stdout) {
      timestamp = tsResult.stdout.toString().trim();
    }
  }
  if (!timestamp) {
    timestamp = new Date().toISOString();
  }
  const resolves = [];
  if (localRepoAvailable && previousTag) {
    const logResult = hardenedGitCommand(
      ["log", "--pretty=format:%H%x09%s", `${previousTag}..${currentTag}`],
      { cwd: repoPath },
    );
    if (logResult.status === 0 && logResult.stdout) {
      // Keep the resolves list bounded to avoid excessive metadata growth.
      for (const line of logResult.stdout
        .toString()
        .split("\n")
        .filter(Boolean)) {
        const [sha, ...rest] = line.split("\t");
        const message = rest.join("\t").trim();
        if (!sha || !message) {
          continue;
        }
        resolves.push({
          type: issueTypeFromCommitMessage(message),
          id: sha.substring(0, 12),
          name: message,
          description: message,
        });
      }
      if (resolves.length > MAX_RELEASE_NOTE_RESOLVES) {
        resolves.length = MAX_RELEASE_NOTE_RESOLVES;
      }
    }
  }
  const tags = [currentTag];
  if (previousTag && previousTag !== currentTag) {
    tags.push(previousTag);
  }
  return {
    type: releaseTypeFromTags(currentTag, previousTag),
    title: `Release notes for ${currentTag}`,
    description: previousTag
      ? `Changes between ${previousTag} and ${currentTag}.`
      : `Release notes for ${currentTag}.`,
    timestamp,
    tags,
    resolves,
  };
}

/**
 * Return git allow protocol string from the environment variables.
 *
 * @returns {string} git allow protocol string
 */
export function getGitAllowProtocol() {
  return (
    readEnvironmentVariable("GIT_ALLOW_PROTOCOL") ||
    readEnvironmentVariable("CDXGEN_GIT_ALLOW_PROTOCOL") ||
    readEnvironmentVariable("CDXGEN_SERVER_GIT_ALLOW_PROTOCOL") ||
    (isSecureMode ? "https:ssh" : "https:git:ssh")
  );
}

/**
 * Return configured allowed git hosts.
 *
 * @returns {string[]} list of configured hosts
 */
function getAllowedHosts() {
  const configuredHosts =
    readEnvironmentVariable("CDXGEN_GIT_ALLOWED_HOSTS") ||
    readEnvironmentVariable("CDXGEN_SERVER_ALLOWED_HOSTS") ||
    "";
  return configuredHosts
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean);
}

/**
 * Checks the given hostname against the allowed list.
 *
 * @param {string} hostname Host name to check
 * @returns {boolean} true if the hostname in its entirety is allowed. false otherwise.
 */
export function isAllowedHost(hostname) {
  const allowedHosts = getAllowedHosts();
  if (!allowedHosts.length) {
    return true;
  }
  if (hasDangerousUnicode(hostname)) {
    return false;
  }
  return allowedHosts.includes(hostname);
}

/**
 * Return configured allowed paths.
 *
 * @returns {string[]} list of configured paths
 */
function getAllowedPaths() {
  const configuredPaths =
    readEnvironmentVariable("CDXGEN_ALLOWED_PATHS") ||
    readEnvironmentVariable("CDXGEN_SERVER_ALLOWED_PATHS") ||
    "";
  return configuredPaths
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
}

/**
 * Checks the given path string to belong to a drive in Windows.
 *
 * @param {string} p Path string to check
 * @returns {boolean} true if the windows path belongs to a drive. false otherwise (device names)
 */
export function isAllowedWinPath(p) {
  if (typeof p !== "string") {
    return false;
  }
  if (p === "") {
    return true;
  }
  if (hasDangerousUnicode(p)) {
    return false;
  }
  if (!isWin) {
    return true;
  }
  try {
    const normalized = path.normalize(p);
    if (hasDangerousUnicode(normalized)) {
      return false;
    }
    const { root } = path.parse(normalized);
    if (root === "\\") {
      return true;
    }
    if (root.startsWith("\\\\")) {
      return false;
    }
    return isValidDriveRoot(root);
  } catch (_err) {
    return false;
  }
}

/**
 * Checks the given path against the allowed list.
 *
 * @param {string} p Path string to check
 * @returns {boolean} true if the path is present in the allowed paths. false otherwise.
 */
export function isAllowedPath(p) {
  if (typeof p !== "string") {
    return false;
  }
  if (hasDangerousUnicode(p)) {
    return false;
  }
  const allowedPaths = getAllowedPaths();
  if (!allowedPaths.length) {
    return true;
  }
  if (isWin && !isAllowedWinPath(p)) {
    return false;
  }
  return allowedPaths.some((ap) => {
    const resolvedP = path.resolve(p);
    const resolvedAp = path.resolve(ap);
    const relativePath = path.relative(resolvedAp, resolvedP);
    return (
      relativePath === "" ||
      (!relativePath.startsWith("..") && !path.isAbsolute(relativePath))
    );
  });
}

/**
 * Resolve symlinks in a path. When the path does not exist yet, the nearest
 * existing parent is resolved and the remaining segments are appended, so
 * /tmp/new on macOS still becomes /private/tmp/new.
 *
 * The operating system does the resolving, because it is what opens the path
 * later: fs.realpathSync() follows the links in JavaScript and ends up
 * somewhere else at a link target that is not valid UTF-8 or at a ".." behind
 * a link. A segment counts as not existing yet only when nothing is there. A
 * dangling or looping link, or a directory that cannot be searched, leads
 * somewhere unknown instead.
 *
 * @param {string} p Path string
 * @returns {string|undefined} real path, or undefined when something is at the
 *   path but where it leads cannot be determined
 */
function realPathOrResolved(p) {
  const isMissing = (err) => ["ENOENT", "ENOTDIR"].includes(err?.code);
  let current = path.resolve(p);
  const missing = [];
  while (true) {
    try {
      return path.join(fs.realpathSync.native(current), ...missing);
    } catch (err) {
      if (!isMissing(err)) {
        return undefined;
      }
      try {
        fs.lstatSync(current);
        // A link whose target is missing
        return undefined;
      } catch (lstatErr) {
        if (!isMissing(lstatErr)) {
          return undefined;
        }
      }
      const parent = path.dirname(current);
      if (parent === current) {
        return path.resolve(p);
      }
      missing.unshift(path.basename(current));
      current = parent;
    }
  }
}

/**
 * Checks where the given path really points, after following symlinks, against
 * where the allowed paths really point. Both sides are resolved, so an allowed
 * directory that is itself reached through a link (such as /tmp on macOS) still
 * matches, while a link inside an allowed directory that leads outside it does
 * not.
 *
 * @param {string} p Path string to check
 * @returns {boolean} true if the real path is inside a real allowed path
 */
export function isAllowedRealPath(p) {
  if (typeof p !== "string" || hasDangerousUnicode(p)) {
    return false;
  }
  const allowedPaths = getAllowedPaths();
  if (!allowedPaths.length) {
    return true;
  }
  const realP = realPathOrResolved(p);
  if (realP === undefined) {
    return false;
  }
  return allowedPaths.some((ap) => {
    const realAp = realPathOrResolved(ap);
    if (realAp === undefined) {
      return false;
    }
    const relativePath = path.relative(realAp, realP);
    return (
      relativePath === "" ||
      (!relativePath.startsWith("..") && !path.isAbsolute(relativePath))
    );
  });
}

/**
 * Determine if the path could be a package URL.
 *
 * @param {string} filePath Path or URL
 * @returns {boolean} true if the file path looks like a purl
 */
export function maybePurlSource(filePath) {
  return typeof filePath === "string" && filePath.startsWith("pkg:");
}

/**
 * Determine if the file path could be a remote URL.
 *
 * @param {string} filePath The Git URL or local path
 * @returns {boolean} true if the file path is a remote URL. false otherwise.
 */
export function maybeRemotePath(filePath) {
  return /^[a-zA-Z0-9+.-]+:\/\//.test(filePath) || filePath.startsWith("git@");
}

/** The forges whose tree URLs name a ref, and how each spells the marker. */
const GIT_TREE_FORGE_MARKERS = {
  "github.com": ["tree"],
  "gitlab.com": ["-", "tree"],
  "bitbucket.org": ["src"],
};

/**
 * Parse a forge tree URL into a repository URL, a ref and a subdirectory.
 *
 * `https://github.com/<owner>/<repo>/tree/<ref>/<subdir>`,
 * `https://gitlab.com/<group>/<repo>/-/tree/<ref>/<subdir>` and
 * `https://bitbucket.org/<owner>/<repo>/src/<ref>/<subdir>` are accepted.
 * The parsing walks the URL's segments with the string helpers, never a
 * regex over the whole address: the marker that names the ref is the
 * first one after the owner and repository segments, the ref is the next
 * segment, and every segment after the ref is the subdirectory.
 *
 * The ref must pass {@link isSafeGitRefName}, and the subdirectory must
 * stay inside the clone: no `..` or `.` segment, no backslash, no
 * percent escape (a traversal spelled `%2e%2e` decodes nowhere), no
 * Windows drive form, and no dangerous Unicode. `--git-branch` keeps
 * priority over a ref spelled in the URL. A query string or fragment on the
 * URL is ignored. The ref is one path segment, because the URL alone cannot
 * say where a ref that contains slashes ends and the subdirectory begins;
 * for such a ref, `--git-branch` names it in full.
 *
 * @param {string} sourcePath Source the caller was given
 * @param {Object} [options={}] Caller options with `gitBranch`
 * @returns {Object|undefined} `{ repoUrl, ref, subdirectory }` for a tree URL, `{ error: {status, error, details} }` for one that names an unsafe ref or subdirectory, and undefined for any other source, which the caller treats as before
 */
export function parseGitTreeUrl(sourcePath, options = {}) {
  if (typeof sourcePath !== "string") {
    return undefined;
  }
  const schemeEnd = sourcePath.indexOf("://");
  if (
    schemeEnd === -1 ||
    (sourcePath.slice(0, schemeEnd) !== "https" &&
      sourcePath.slice(0, schemeEnd) !== "http")
  ) {
    return undefined;
  }
  // A query or a fragment belongs to the page, not to the ref or the path.
  let afterScheme = sourcePath.slice(schemeEnd + 3);
  for (const delimiter of ["#", "?"]) {
    const at = afterScheme.indexOf(delimiter);
    if (at !== -1) {
      afterScheme = afterScheme.slice(0, at);
    }
  }
  const firstSlashAt = afterScheme.indexOf("/");
  if (firstSlashAt === -1) {
    return undefined;
  }
  const host = afterScheme.slice(0, firstSlashAt).toLowerCase();
  const markers = GIT_TREE_FORGE_MARKERS[host];
  if (!markers) {
    return undefined;
  }
  const segments = afterScheme
    .slice(firstSlashAt + 1)
    .split("/")
    .filter((segment) => segment.length > 0);
  // The marker follows the owner and repository segments; a repository
  // named like the marker is left alone rather than guessed at.
  let markerIndex = -1;
  for (let index = 2; index <= segments.length - markers.length; index += 1) {
    if (markers.every((marker, at) => segments[index + at] === marker)) {
      markerIndex = index;
      break;
    }
  }
  if (markerIndex === -1) {
    return undefined;
  }
  const repositoryEnd = markerIndex + markers.length;
  const ref = segments[repositoryEnd];
  if (!ref) {
    return undefined;
  }
  // isSafeGitRefName accepts a lone dot, so the traversal segment is
  // refused by name before the ref ever reaches a git command.
  if (ref === ".." || ref === ".") {
    return gitTreeUrlError(
      "Invalid git ref in URL",
      "The ref spelled in the tree URL must not be a traversal segment.",
    );
  }
  if (!isSafeGitRefName(ref)) {
    return gitTreeUrlError(
      "Invalid git ref in URL",
      `The ref '${ref}' spelled in the tree URL is not a safe git ref name.`,
    );
  }
  const subdirectorySegments = segments.slice(repositoryEnd + 1);
  let subdirectory;
  if (subdirectorySegments.length) {
    subdirectory = subdirectorySegments.join("/");
    const subdirectoryProblem = gitTreeSubdirectoryProblem(
      subdirectory,
      subdirectorySegments,
    );
    if (subdirectoryProblem) {
      return gitTreeUrlError(
        "Invalid subdirectory in URL",
        subdirectoryProblem,
      );
    }
  }
  const repositorySegments = segments.slice(0, markerIndex);
  const repoUrl = `${sourcePath.slice(0, schemeEnd)}://${host}/${repositorySegments.join("/")}`;
  return {
    repoUrl,
    ref: options.gitBranch || ref,
    ...(subdirectory ? { subdirectory } : {}),
  };
}

/**
 * The refusal {@link parseGitTreeUrl} returns for an unsafe ref or subdirectory.
 *
 * @param {string} error Short error title
 * @param {string} details What the URL got wrong
 * @returns {{error: {status: number, error: string, details: string}}} The refusal
 */
function gitTreeUrlError(error, details) {
  return { error: { status: 400, error, details } };
}

/**
 * What is wrong with the subdirectory a tree URL names, if anything.
 *
 * @param {string} subdirectory The subdirectory path
 * @param {string[]} segments Its segments
 * @returns {string|undefined} Description of the problem, or undefined when it stays inside the clone
 */
function gitTreeSubdirectoryProblem(subdirectory, segments) {
  if (hasDangerousUnicode(subdirectory)) {
    return "The subdirectory spelled in the tree URL carries dangerous Unicode characters.";
  }
  if (subdirectory.includes("\\") || subdirectory.includes("%")) {
    return "The subdirectory spelled in the tree URL carries a backslash or a percent escape.";
  }
  if (segments.some((segment) => segment === ".." || segment === ".")) {
    return "The subdirectory spelled in the tree URL must not contain traversal segments.";
  }
  // A Windows drive root spelled as a segment ("C:/repo") would point the
  // checkout outside the clone.
  if (
    segments.some(
      (segment) => segment.length <= 3 && isValidDriveRoot(`${segment}\\`),
    )
  ) {
    return "The subdirectory spelled in the tree URL must not name a Windows drive.";
  }
  return undefined;
}

/**
 * Validates a given Git URL/Path against dangerous protocols and allowed hosts.
 *
 * @param {string} filePath The Git URL or local path
 * @returns {Object|null} Error object if invalid, or null if valid
 */
export function validateAndRejectGitSource(filePath) {
  if (/^(ext|fd)::/i.test(filePath)) {
    return {
      status: 400,
      error: "Invalid Protocol",
      details: "The provided protocol is not allowed.",
    };
  }
  if (maybeRemotePath(filePath)) {
    let gitUrlObj;
    try {
      let urlToParse = filePath;
      if (filePath.startsWith("git@") && !filePath.includes("://")) {
        urlToParse = `ssh://${filePath.replace(":", "/")}`;
      }
      gitUrlObj = new URL(urlToParse);
    } catch (_err) {
      return {
        status: 400,
        error: "Invalid URL Format",
        details: "The provided Git URL is malformed.",
      };
    }
    const gitAllowProtocol = getGitAllowProtocol();
    const allowedSchemes = gitAllowProtocol
      .split(":")
      .filter(Boolean)
      .map((p) => `${p.toLowerCase()}:`);

    if (
      allowedSchemes.includes("ssh:") &&
      !allowedSchemes.includes("git+ssh:")
    ) {
      allowedSchemes.push("git+ssh:");
    }

    if (!allowedSchemes.includes(gitUrlObj.protocol)) {
      return {
        status: 400,
        error: "Protocol Not Allowed",
        details: `The protocol '${gitUrlObj.protocol}' is not permitted by GIT_ALLOW_PROTOCOL.`,
      };
    }

    if (gitUrlObj.href.includes("::")) {
      return {
        status: 400,
        error: "Invalid URL Syntax",
        details: "Git remote helper syntax (::) is not allowed.",
      };
    }

    if (hasAmbiguousRemoteCharacters(filePath)) {
      return {
        status: 400,
        error: "Invalid URL Format",
        details:
          "The provided Git URL contains backslashes, whitespace or control characters.",
      };
    }

    // git reads file:// URLs from the local disk, so they get the path
    // allowlist rather than the host allowlist, checked against every
    // location git opens for the path once symbolic links are followed. git
    // treats "?" and "#" as part of the path while new URL() ends the path
    // there, so a URL holding either is refused.
    if (gitUrlObj.protocol === "file:") {
      let localPath;
      try {
        localPath = fileURLToPath(gitUrlObj);
      } catch (_err) {
        localPath = undefined;
      }
      if (
        gitUrlObj.hostname ||
        filePath.includes("?") ||
        filePath.includes("#") ||
        !localPath ||
        !isAllowedPath(localPath) ||
        (isWin && !isAllowedWinPath(localPath)) ||
        !isAllowedLocalGitRepository(localPath)
      ) {
        return {
          status: 403,
          error: "Path Not Allowed",
          details: "Path is not allowed as per the allowlist.",
        };
      }
      return null;
    }

    // git, libcurl and OpenSSH must connect to the host that was checked.
    const gitRemoteHost = getGitRemoteHost(filePath);
    if (!gitRemoteHost || gitUrlObj.hostname.toLowerCase() !== gitRemoteHost) {
      return {
        status: 400,
        error: "Invalid URL Format",
        details: "The host of the provided Git URL is ambiguous.",
      };
    }

    if (!isAllowedHost(gitUrlObj.hostname)) {
      return {
        status: 403,
        error: "Host Not Allowed",
        details: "The Git URL host is not allowed as per the allowlist.",
      };
    }
  }

  return null;
}

/**
 * Read the repository a gitfile (a regular file holding "gitdir: <path>")
 * points to. A relative target is resolved against the gitfile's directory,
 * as git resolves it.
 *
 * @param {string} gitFile Path of the gitfile
 * @returns {string|undefined} Absolute target path, or undefined when the file
 *   is not a gitfile
 */
function readGitFileTarget(gitFile) {
  let content;
  try {
    const stats = fs.statSync(gitFile);
    if (!stats.isFile() || stats.size > 4096) {
      return undefined;
    }
    content = fs.readFileSync(gitFile, "utf-8");
  } catch (_err) {
    return undefined;
  }
  const firstLine = content.split("\n", 1)[0].trim();
  if (!firstLine.startsWith("gitdir: ")) {
    return undefined;
  }
  const target = firstLine.slice("gitdir: ".length).trim();
  return target ? path.resolve(path.dirname(gitFile), target) : undefined;
}

/**
 * Check every location git may open for a local repository path against the
 * path allowlist. For a path P, git tries P/.git, P, P.git/.git and P.git,
 * follows symbolic links, and reads a regular file among them as a gitfile
 * that names the repository elsewhere. Each location that exists must
 * really lie inside an allowed path, and so must the target of a gitfile.
 * Links inside the repository's own git directory (alternates, commondir)
 * are not followed here, so enabling the file protocol means trusting the
 * contents of the allowed directories.
 *
 * @param {string} localPath Path named by a file:// remote
 * @returns {boolean} true when every location git may open is allowed
 */
function isAllowedLocalGitRepository(localPath) {
  if (!getAllowedPaths().length) {
    return true;
  }
  const base = path.resolve(localPath);
  const candidates = [
    path.join(base, ".git"),
    base,
    path.join(`${base}.git`, ".git"),
    `${base}.git`,
  ];
  for (const candidate of candidates) {
    let stat;
    try {
      stat = fs.statSync(candidate);
    } catch (_err) {
      continue;
    }
    if (!isAllowedRealPath(candidate)) {
      return false;
    }
    if (stat.isFile()) {
      const target = readGitFileTarget(candidate);
      if (!target || !isAllowedRealPath(target)) {
        return false;
      }
    }
  }
  return isAllowedRealPath(base);
}

/**
 * Detect characters that git, libcurl or OpenSSH read differently from the
 * WHATWG URL parser. A backslash ends the host for new URL() but is part of
 * the user name for git, and new URL() silently drops tabs and newlines.
 *
 * @param {string} remote Git URL or SCP-like address
 * @returns {boolean} true if the remote contains such characters
 */
function hasAmbiguousRemoteCharacters(remote) {
  if (hasDangerousUnicode(remote)) {
    return true;
  }
  for (const ch of remote) {
    const code = ch.codePointAt(0);
    if (ch === "\\" || code <= 0x20 || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

/**
 * Return the host a git client connects to for a remote, read the way git,
 * libcurl and OpenSSH read it rather than the way new URL() does. git ends the
 * authority of ssh:// and git:// URLs only at the first slash, percent-decodes
 * it before splitting off the host, and reads a leading "[...]" as the host.
 * OpenSSH takes the host after the last "@". So a "?" or "#" before the first
 * slash, a second "@", brackets in the user name, or a percent sign in an
 * ssh:// or git:// authority make the host ambiguous. git also searches the
 * whole remote, path included, for "@[" and then takes the bracketed text as
 * the host, so "@[" after the authority makes it ambiguous too.
 *
 * @param {string} remote Git URL or SCP-like address
 * @returns {string|undefined} lower-cased host, or undefined when it is ambiguous
 */
export function getGitRemoteHost(remote) {
  if (typeof remote !== "string") {
    return undefined;
  }
  let authority;
  let afterAuthority = "";
  const schemeEnd = remote.indexOf("://");
  if (schemeEnd > -1) {
    const scheme = remote.slice(0, schemeEnd).toLowerCase();
    const rest = remote.slice(schemeEnd + 3);
    const slash = rest.indexOf("/");
    authority = slash > -1 ? rest.slice(0, slash) : rest;
    // libcurl reads the http(s) authority as written. git decodes the others.
    if (!["http", "https"].includes(scheme)) {
      if (authority.includes("%")) {
        return undefined;
      }
      afterAuthority = rest.slice(authority.length);
    }
  } else {
    // git reads user@host:path as SCP-like only when the colon comes before
    // any slash. Otherwise it is a local path.
    const colon = remote.indexOf(":");
    const slash = remote.indexOf("/");
    if (colon < 0 || (slash > -1 && slash < colon)) {
      return undefined;
    }
    authority = remote.slice(0, colon);
    afterAuthority = remote.slice(colon);
  }
  // git's host_end() looks for "@[" anywhere in the (decoded) remote and reads
  // the bracketed text as the host: ssh://allowed/x@[other]/repo goes to other.
  if (/(?:@|%40)(?:\[|%5b)/i.test(afterAuthority)) {
    return undefined;
  }
  if (authority.includes("?") || authority.includes("#")) {
    return undefined;
  }
  const at = authority.indexOf("@");
  if (at !== authority.lastIndexOf("@")) {
    return undefined;
  }
  const userInfo = at > -1 ? authority.slice(0, at) : "";
  if (userInfo.includes("[") || userInfo.includes("]")) {
    return undefined;
  }
  let host = authority.slice(at + 1);
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close < 0) {
      return undefined;
    }
    host = host.slice(0, close + 1);
  } else {
    const portSep = host.indexOf(":");
    if (portSep > -1) {
      host = host.slice(0, portSep);
    }
  }
  if (!host || host.startsWith("-")) {
    return undefined;
  }
  return host.toLowerCase();
}

/**
 * Remove credentials from git output before it is logged or reported. Every
 * URL in the text loses its user name and password, which git copies into its
 * error messages from the remote it was given, and its query string and
 * fragment, which can hold access tokens and signatures.
 *
 * @param {string|undefined} text Output of a git command
 * @param {string|undefined} repoUrl Remote the command was given
 * @returns {string|undefined} Output with credentials replaced by ***
 */
export function redactGitOutput(text, repoUrl) {
  if (!text || typeof text !== "string") {
    return text;
  }
  let redacted = text;
  if (repoUrl && typeof repoUrl === "string") {
    redacted = redacted.split(repoUrl).join(sanitizeRemoteUrlForLogs(repoUrl));
  }
  // The text is read once and the parts to keep are joined at the end, so
  // the time taken grows with its length and not with the number of URLs.
  const kept = [];
  let keptUntil = 0;
  let from = 0;
  while (from < redacted.length) {
    const schemeEnd = redacted.indexOf("://", from);
    if (schemeEnd === -1) {
      break;
    }
    const authorityStart = schemeEnd + 3;
    let authorityEnd = authorityStart;
    let at = -1;
    while (
      authorityEnd < redacted.length &&
      !"/?#'\"<> \t\r\n".includes(redacted[authorityEnd]) &&
      !redacted.startsWith("://", authorityEnd)
    ) {
      if (redacted[authorityEnd] === "@") {
        at = authorityEnd;
      }
      authorityEnd++;
    }
    if (at !== -1) {
      kept.push(redacted.slice(keptUntil, authorityStart), "***:***");
      keptUntil = at;
    }
    // The URL ends at a quote, an angle bracket or white space. A URL inside
    // its path is left to the next round.
    let urlEnd = authorityEnd;
    let queryStart = -1;
    while (
      urlEnd < redacted.length &&
      !"'\"<> \t\r\n".includes(redacted[urlEnd])
    ) {
      if (queryStart === -1) {
        if (redacted[urlEnd] === "?" || redacted[urlEnd] === "#") {
          queryStart = urlEnd;
        } else if (redacted.startsWith("://", urlEnd)) {
          break;
        }
      }
      urlEnd++;
    }
    if (queryStart !== -1) {
      kept.push(redacted.slice(keptUntil, queryStart));
      keptUntil = urlEnd;
    }
    from = urlEnd;
  }
  kept.push(redacted.slice(keptUntil));
  return kept.join("");
}

export { redactPackageManagerOutput } from "../core/outputRedaction.js";

/**
 * Read one of the checkout ceilings. The variable sets it everywhere. Without
 * it, only the server, which clones for clients it does not know, has a
 * ceiling; the command line clones what the operator names, however large.
 *
 * @param {string} varName environment variable name
 * @param {number} defaultValue ceiling of the server when the variable is unset or not a positive number
 * @param {boolean} forServer true for a clone made for a server request
 * @returns {number} the ceiling, Infinity for none
 */
function gitCheckoutLimit(varName, defaultValue, forServer) {
  const value = Number.parseInt(readEnvironmentVariable(varName) || "", 10);
  if (value > 0) {
    return value;
  }
  return forServer ? defaultValue : Number.POSITIVE_INFINITY;
}

/**
 * Check out the files of a repository that was cloned with --no-checkout,
 * unless the checkout is larger than cdxgen accepts.
 *
 * git stores a blob or a tree once however often a tree names it, so the
 * size of the pack a remote sends says nothing about the size of the
 * checkout: a pack of 2 kB can stand for terabytes of files. The tree is
 * therefore measured before any of it is written. The listing has one line
 * for every file and every directory the tree names, so a tree that is
 * costly to walk is also long to list, and one whose listing outgrows the
 * spawn buffer is refused as well, which bounds the measuring. The files are
 * then written as the blobs hold them, because keyword expansion, re-encoding
 * and end-of-line conversion asked for by the repository's .gitattributes
 * would make them many times larger than what was measured.
 *
 * @param {string} cloneDir directory of a clone made with --no-checkout
 * @param {Object} [options]
 * @param {boolean} [options.forServer] apply the default ceilings, as for a request to the server
 * @returns {Object} spawn-like result; status is 0 when the files are checked
 *   out or the repository has no commit, otherwise stderr says why not
 */
export function checkoutClonedRepository(cloneDir, options = {}) {
  // Name the repository, so that git never goes looking for one in a parent
  // directory and resets that instead.
  const repoDir = path.resolve(cloneDir);
  const repoArgs = [
    `--git-dir=${path.join(repoDir, ".git")}`,
    `--work-tree=${repoDir}`,
  ];
  const headResult = hardenedGitCommand(
    [...repoArgs, "rev-parse", "--quiet", "--verify", "HEAD^{tree}"],
    { cwd: repoDir },
  );
  if (headResult.status === 1 && !headResult.error) {
    // An empty repository, or a remote HEAD that names no branch: the clone
    // succeeded and there is nothing to check out.
    return { status: 0, stdout: "", stderr: "" };
  }
  if (headResult.status !== 0 || headResult.error) {
    return headResult;
  }
  const treeResult = hardenedGitCommand(
    [...repoArgs, "ls-tree", "--full-tree", "-r", "-t", "-l", "HEAD"],
    { cwd: repoDir },
  );
  if (treeResult.error?.code === "ENOBUFS") {
    return {
      status: 1,
      stdout: undefined,
      stderr:
        "The repository lists more files than cdxgen is able to measure, so it was not checked out.",
    };
  }
  if (treeResult.status !== 0 || treeResult.error) {
    return treeResult;
  }
  const maxBytes = gitCheckoutLimit(
    "CDXGEN_GIT_MAX_CHECKOUT_BYTES",
    DEFAULT_GIT_MAX_CHECKOUT_BYTES,
    options.forServer === true,
  );
  const maxFiles = gitCheckoutLimit(
    "CDXGEN_GIT_MAX_CHECKOUT_FILES",
    DEFAULT_GIT_MAX_CHECKOUT_FILES,
    options.forServer === true,
  );
  let checkoutBytes = 0;
  let checkoutFiles = 0;
  // Each line is <mode> SP <type> SP <object> SP+ <size> TAB <path>. The size
  // is "-" for a directory and for a submodule, which is checked out as a
  // directory. The listing can be as large as the spawn buffer, so it is
  // walked in place rather than split into lines.
  const listing = `${treeResult.stdout || ""}`;
  let lineStart = 0;
  while (lineStart < listing.length) {
    const sizeEnd = listing.indexOf("\t", lineStart);
    if (sizeEnd === -1) {
      break;
    }
    checkoutFiles += 1;
    const size = Number.parseInt(
      listing.slice(listing.lastIndexOf(" ", sizeEnd) + 1, sizeEnd),
      10,
    );
    if (size > 0) {
      checkoutBytes += size;
    }
    const lineEnd = listing.indexOf("\n", sizeEnd);
    lineStart = lineEnd === -1 ? listing.length : lineEnd + 1;
  }
  if (checkoutBytes > maxBytes || checkoutFiles > maxFiles) {
    return {
      status: 1,
      stdout: undefined,
      stderr: `The repository checks out to ${checkoutFiles} files and directories holding ${checkoutBytes} bytes, and cdxgen accepts up to ${maxFiles} and ${maxBytes}, so it was not checked out. Set CDXGEN_GIT_MAX_CHECKOUT_FILES or CDXGEN_GIT_MAX_CHECKOUT_BYTES to clone a larger repository.`,
    };
  }
  try {
    const infoDir = path.join(repoDir, ".git", "info");
    safeMkdirSync(infoDir, { recursive: true });
    safeWriteSync(path.join(infoDir, "attributes"), GIT_CHECKOUT_ATTRIBUTES);
  } catch (err) {
    return {
      status: 1,
      stdout: undefined,
      stderr: `Unable to prepare the repository for checkout: ${err.message}`,
    };
  }
  return hardenedGitCommand(
    [
      ...repoArgs,
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "core.symlinks=false",
      "reset",
      "--hard",
      "--quiet",
    ],
    { cwd: repoDir },
  );
}

/**
 * Clone a git repository into a temporary directory.
 *
 * @param {string} repoUrl Repository URL
 * @param {string|string[]|null} branch Branch name
 * @returns {string} cloned directory path
 */
export function gitClone(repoUrl, branch = null) {
  return runGitClone(repoUrl, branch, hardenedGitCommand);
}

/**
 * Clone a git repository into a temporary directory without blocking the
 * event loop while the remote is answering.
 *
 * @param {string} repoUrl Repository URL
 * @param {string|string[]|null} branch Branch name
 * @returns {Promise<string>} cloned directory path
 */
export async function gitCloneAsync(repoUrl, branch = null) {
  return runGitClone(repoUrl, branch, hardenedGitCommandAsync);
}

function runGitClone(repoUrl, branch, gitCommand) {
  // Callers validate first, but git must never see a remote that fails it.
  const validationError = validateAndRejectGitSource(repoUrl);
  if (validationError) {
    throw new Error(`${validationError.error}: ${validationError.details}`);
  }
  let baseDirName = path.basename(repoUrl);
  if (!/^[a-zA-Z0-9_-]+$/.test(baseDirName)) {
    baseDirName = "repo-";
  }
  if (isDryRun) {
    const error = createDryRunError(
      "clone",
      repoUrl,
      "Dry run mode blocks repository cloning.",
    );
    recordActivity({
      kind: "clone",
      reason: error.message,
      status: "blocked",
      target: repoUrl,
    });
    return path.join(getTmpDir(), `${baseDirName}${path.sep}dry-run-clone`);
  }
  const tempDir = safeMkdtempSync(path.join(getTmpDir(), baseDirName));

  const gitArgs = [
    "-c",
    "alias.clone=",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "safe.bareRepository=explicit",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "clone",
    "--template=",
    "--no-checkout",
    repoUrl,
    "--depth",
    "1",
    tempDir,
  ];
  if (branch) {
    const firstBranchStr = Array.isArray(branch) ? branch[0] : String(branch);
    if (!isSafeGitRefName(firstBranchStr)) {
      console.warn("Skipping branch clone: invalid branch name");
    } else {
      const cloneIndex = gitArgs.indexOf("clone");
      gitArgs.splice(cloneIndex + 1, 0, "--branch", firstBranchStr);
    }
  }
  thoughtLog(
    `Cloning Repo${branch ? ` with branch ${branch}` : ""} to ${tempDir}`,
  );
  const finish = (cloned) => {
    let result = cloned;
    if (result.status === 0 && !result.error) {
      result = checkoutClonedRepository(tempDir, {
        forServer: gitCommand === hardenedGitCommandAsync,
      });
    }
    if (result.status !== 0 || result.error) {
      const repoLabel = sanitizeRemoteUrlForLogs(repoUrl);
      reportMessage(
        "CDX1012",
        { name: repoLabel, reason: redactGitOutput(result.stderr, repoUrl) },
        { subject: repoLabel },
      );
      // The directory was created by this call, so it is always safe to remove.
      safeRmSync(tempDir, { recursive: true, force: true });
      throw new Error("Git clone failed.");
    }

    return tempDir;
  };
  const result = gitCommand(gitArgs);
  return result instanceof Promise ? result.then(finish) : finish(result);
}

/**
 * Sanitize remote URL for logs, audit reports and BOM annotations. The user
 * name and password are masked, and the query string and fragment, which can
 * hold access tokens and signatures, are dropped.
 *
 * @param {string|undefined} remoteUrl Repository URL
 * @returns {string|undefined} sanitized URL
 */
export function sanitizeRemoteUrlForLogs(remoteUrl) {
  if (!remoteUrl || typeof remoteUrl !== "string") {
    return remoteUrl;
  }
  try {
    const parsed = new URL(remoteUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "***";
      parsed.password = "***";
    }
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch (_err) {
    // Not a URL new URL() can read, such as an SCP-like address or a URL with
    // a placeholder port. The same parts are removed from the text, where
    // everything up to the last "@" before the path counts as userinfo.
    return remoteUrl
      .replace(/^([^/?#]*:\/\/)[^/]*@/u, "$1***:***@")
      .replace(/[?#].*$/su, "");
  }
}

/**
 * Split a comma-separated list of local scan paths into its entries. A string
 * that names an existing path is one path, whatever characters it holds.
 *
 * @param {string} sourcePath Path or comma-separated paths
 * @returns {string[]} The entries, never empty
 */
export function splitSourcePaths(sourcePath) {
  if (
    typeof sourcePath !== "string" ||
    !sourcePath.includes(",") ||
    fs.existsSync(sourcePath)
  ) {
    return [sourcePath];
  }
  const entries = sourcePath
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  return entries.length ? entries : [sourcePath];
}

/**
 * Name a source for logs, activity records and default names. A git URL or
 * purl can hold a credential in its user info, query string or fragment (in a
 * purl, the qualifiers such as a percent-encoded `vcs_url`, and the subpath),
 * so those parts are left out. A local path is returned unchanged.
 *
 * @param {string} source Local path, git URL or purl
 * @returns {string} The source without user info, query string and fragment
 */
export function getSourceLabel(source) {
  if (typeof source !== "string") {
    return source;
  }
  const isPurl = maybePurlSource(source);
  if (!isPurl && !maybeRemotePath(source)) {
    return source;
  }
  const label = isPurl ? source : sanitizeRemoteUrlForLogs(source);
  const cut = label.search(/[?#]/u);
  return cut === -1 ? label : label.slice(0, cut);
}

/**
 * The repository URL of a purl whose `vcs_url` qualifier is written without
 * percent-encoding, as in `pkg:npm/foo@1.0?vcs_url=git+https://host/org/foo.git`.
 * The value ends at the next `&`, `?` or `#`, so its own query string and
 * fragment are not part of it. A percent-encoded value holds no `/` and is not
 * returned.
 *
 * @param {string} purl Package URL
 * @returns {string|undefined} The `vcs_url` value, user info included
 */
function unencodedPurlVcsUrl(purl) {
  const queryStart = purl.indexOf("?");
  if (queryStart === -1) {
    return undefined;
  }
  const qualifiers = purl.slice(queryStart + 1);
  const match = /(?:^|&)vcs_url=([^&?#]*)/u.exec(qualifiers);
  return match?.[1]?.includes("/") ? match[1] : undefined;
}

/**
 * Name a source after its last path segment, for the default project name and
 * for files named after the source. The name is written to the BOM and sent to
 * Dependency-Track, so it comes from the source without credentials.
 *
 * A purl with an unencoded `vcs_url` is named after the repository, as the
 * last segment of the whole argument is. The URL is taken without its user
 * info, query string and fragment.
 *
 * @param {string} source Local path, git URL or purl
 * @returns {string} Last path segment of the source
 */
export function getSourceBaseName(source) {
  const vcsUrl = maybePurlSource(source)
    ? unencodedPurlVcsUrl(source)
    : undefined;
  // The label of a URL without a path still has its masked user info in the
  // last segment.
  return path.basename(
    getSourceLabel(vcsUrl ?? source).replace(
      /^([a-zA-Z0-9+.-]+:\/\/)[^/]*@/u,
      "$1",
    ),
  );
}

/**
 * The git refs a package version may be tagged as, best candidate first.
 *
 * Projects tag their releases in every shape: the bare version, its `v`
 * prefixed form, the package name joined with the version, a `release` or
 * `rel` prefix, and for a maven project that numbers its tags after the
 * major and minor version alone, the `r<major>rv<minor>` form Bouncy
 * Castle publishes (version 1.80 is tagged r1rv80). A golang module inside
 * another repository tags its modules under their subdirectory, as
 * `subdir/v<version>`. Candidates that would not survive
 * {@link isSafeGitRefName}, and duplicates, are dropped.
 *
 * @param {Object|undefined} purlResolution purl resolution metadata with the type, version, namespace and name, and the golang `subdirectory` when one was resolved
 * @returns {string[]} Reference candidates, best first
 */
export function gitRefCandidatesForPurlVersion(purlResolution) {
  const packageVersion = purlResolution?.version;
  if (!packageVersion) {
    return [];
  }
  const purlType = purlResolution?.type;
  const purlNamespace = purlResolution?.namespace;
  const purlName = purlResolution?.name;
  // Go versions and some other ecosystems ship their `v` in the version
  // string, so the prefixed candidate is built only when it is missing.
  const versionCandidate = packageVersion.startsWith("v")
    ? packageVersion
    : `v${packageVersion}`;
  const refCandidates = [packageVersion, versionCandidate];
  if (purlType === "npm" && purlName) {
    const scopedName = buildScopedNpmPackageName(purlNamespace, purlName);
    refCandidates.push(
      `${purlName}@${packageVersion}`,
      `${scopedName}@${packageVersion}`,
      `${purlName}-v${packageVersion}`,
      `${scopedName}-v${packageVersion}`,
    );
  }
  if (purlName) {
    refCandidates.push(
      `${purlName}-${packageVersion}`,
      `${purlName}_${packageVersion}`,
      `release-${packageVersion}`,
      `rel/${packageVersion}`,
    );
  }
  if (purlType === "golang" && purlResolution?.subdirectory) {
    refCandidates.push(`${purlResolution.subdirectory}/${versionCandidate}`);
  }
  if (purlType === "maven") {
    // The narrow, explicit form Bouncy Castle numbers its tags with: a
    // version of exactly <major>.<minor> is also tagged r<major>rv<minor>.
    const parts = `${packageVersion}`.split(".");
    if (
      parts.length === 2 &&
      /^\d+$/u.test(parts[0]) &&
      /^\d+$/u.test(parts[1])
    ) {
      refCandidates.push(`r${parts[0]}rv${parts[1]}`);
    }
  }
  return [...new Set(refCandidates)].filter((candidate) =>
    isSafeGitRefName(candidate),
  );
}

/**
 * Build the metadata.component a repository-mode purl source describes.
 *
 * The identity comes from the purl, never from the manifests the clone
 * happens to carry or from the name of the temporary directory it was
 * cloned into: a scan of a repository the purl resolved to must keep
 * describing the package the user named. Where the scan was checked out
 * is recorded in the `cdx:purl:repository`, `cdx:purl:ref` and
 * `cdx:purl:directory` properties: the repository URL sanitized of its
 * credentials, query string and fragment, the git ref the clone checked
 * out, and the directory of the package inside the clone with the
 * separators of every platform.
 *
 * A purl without a version answers undefined, so the scan keeps the
 * identity its manifests describe: the version a versionless purl names
 * is the one the repository published, which only the manifests know,
 * and a component with a null version would fail the schema.
 *
 * @param {string} purlString The purl as supplied
 * @param {Object} [resolution={}] Resolved checkout details with `repoUrl`, `ref` and `directory`
 * @returns {Object|undefined} Component for `options.parentComponent`, or undefined when the purl carries no version or no usable identity
 */
export function buildPurlSourceParentComponent(purlString, resolution = {}) {
  const purlObj = parsePurlSourceInput(purlString);
  if (!purlObj?.type || !purlObj?.name || !purlObj?.version) {
    return undefined;
  }
  // The subject keeps the input purl's coordinates. The purl itself is
  // rebuilt rather than copied, so a local locator the input carried as a
  // vcs_url qualifier cannot reach the BOM (a host path, and a value purl
  // validation rejects).
  const subjectPurl = remoteSourceSubjectPurl(purlObj);
  if (!subjectPurl) {
    return undefined;
  }
  const component = {
    type: "application",
    group: purlObj.namespace || "",
    name: purlObj.name,
    version: purlObj.version,
    purl: subjectPurl,
    "bom-ref": decodeURIComponent(subjectPurl),
  };
  const properties = [];
  const repositoryUrl = sanitizeRemoteUrlForLogs(resolution.repoUrl);
  if (repositoryUrl) {
    properties.push({
      name: "cdx:purl:repository",
      value: repositoryUrl,
    });
  }
  if (isSafeGitRefName(resolution.ref)) {
    properties.push({ name: "cdx:purl:ref", value: resolution.ref });
  }
  if (resolution.directory) {
    properties.push({
      name: "cdx:purl:directory",
      value: `${resolution.directory}`.split(path.sep).join("/"),
    });
  }
  if (properties.length) {
    component.properties = properties;
  }
  return component;
}

/**
 * Find a matching git ref for a package version.
 *
 * @param {string} repoUrl Repository URL
 * @param {Object|undefined} purlResolution purl resolution metadata
 * @returns {string|undefined} matching tag or branch reference
 */
export function findGitRefForPurlVersion(repoUrl, purlResolution) {
  return runFindGitRef(repoUrl, purlResolution, hardenedGitCommand);
}

/**
 * Find a matching git ref for a package version without blocking the event
 * loop while the remote is answering.
 *
 * @param {string} repoUrl Repository URL
 * @param {Object|undefined} purlResolution purl resolution metadata
 * @returns {Promise<string|undefined>} matching tag or branch reference
 */
export async function findGitRefForPurlVersionAsync(repoUrl, purlResolution) {
  return runFindGitRef(repoUrl, purlResolution, hardenedGitCommandAsync);
}

function runFindGitRef(repoUrl, purlResolution, gitCommand) {
  const filteredCandidates = gitRefCandidatesForPurlVersion(purlResolution);
  if (!filteredCandidates.length) {
    return undefined;
  }
  if (!repoUrl || repoUrl.startsWith("-")) {
    return undefined;
  }
  if (validateAndRejectGitSource(repoUrl)) {
    return undefined;
  }
  const matchRef = (result) => {
    if (result.status !== 0 || !result.stdout) {
      return undefined;
    }
    const availableRefs = result.stdout
      .split("\n")
      .map((line) => line.trim().split(/\s+/)[1])
      .filter(Boolean)
      .map((ref) => ref.replace(/^refs\/(?:tags|heads)\//, ""));
    for (const candidate of filteredCandidates) {
      if (availableRefs.includes(candidate)) {
        return candidate;
      }
    }
    return undefined;
  };
  const result = gitCommand(
    [
      "-c",
      "alias.ls-remote=",
      "-c",
      "core.fsmonitor=false",
      "-c",
      "safe.bareRepository=explicit",
      "-c",
      "core.hooksPath=/dev/null",
      "ls-remote",
      "--refs",
      "--tags",
      "--heads",
      "--",
      repoUrl,
    ],
    { noRepository: true },
  );
  return result instanceof Promise ? result.then(matchRef) : matchRef(result);
}

// Manifest file names the multi-module narrowing of
// resolvePurlSourceDirectory reads, with the bound on how many of each it
// will open in one clone.
const MONOREPO_MANIFEST_FILES = new Set([
  "package.json",
  "pom.xml",
  "pyproject.toml",
  "setup.cfg",
  "Cargo.toml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
]);

/**
 * Walk a cloned tree in breadth-first order and collect the directories
 * whose manifest names the package the purl resolves to.
 *
 * The walk shares the npm narrowing's safety rules: build, dependency and
 * output directories are skipped, the number of visited directories and
 * read manifests is bounded, and among the matches the shortest path wins,
 * so a nested directory never beats the module root that also matches.
 *
 * @param {string} srcDir cloned source directory
 * @param {(dir: string, entries: Object[]) => boolean} matchesDirectory called once per visited directory, true when the directory is a match
 * @returns {string[]} The matching directories, shortest first
 */
function findSourceDirectoriesByManifest(srcDir, matchesDirectory) {
  const skipDirectories = new Set([
    ".git",
    ".idea",
    ".vscode",
    "build",
    "dist",
    "node_modules",
    "out",
    "target",
    "vendor",
  ]);
  const queue = [srcDir];
  const matches = new Set();
  let manifestCount = 0;
  let currentIndex = 0;
  while (currentIndex < queue.length) {
    if (
      currentIndex >= MAX_MONOREPO_DIRECTORIES ||
      manifestCount >= MAX_MONOREPO_MANIFEST_FILES
    ) {
      break;
    }
    const currentDir = queue[currentIndex];
    currentIndex += 1;
    if (!currentDir) {
      continue;
    }
    let entries = [];
    try {
      entries = fs.readdirSync(currentDir, {
        withFileTypes: true,
      });
    } catch (_err) {
      continue;
    }
    const manifestEntries = [];
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (skipDirectories.has(entry.name)) {
          continue;
        }
        queue.push(path.join(currentDir, entry.name));
        continue;
      }
      if (entry.isFile() && MONOREPO_MANIFEST_FILES.has(entry.name)) {
        manifestEntries.push(entry.name);
        manifestCount += 1;
      }
    }
    if (matchesDirectory(currentDir, manifestEntries)) {
      matches.add(currentDir);
    }
  }
  const dedupedMatches = [...matches];
  dedupedMatches.sort((a, b) => a.length - b.length);
  return dedupedMatches;
}

/**
 * Read the text of one tag's content in a block of XML, without parsing the
 * document. The first occurrence wins.
 *
 * @param {string} block Text to read from
 * @param {string} tag Tag name without brackets
 * @returns {string|undefined} trimmed tag content
 */
export function xmlTagText(block, tag) {
  const openTag = `<${tag}>`;
  const closeTag = `</${tag}>`;
  const start = block.indexOf(openTag);
  if (start === -1) {
    return undefined;
  }
  const valueStart = start + openTag.length;
  const end = block.indexOf(closeTag, valueStart);
  if (end === -1) {
    return undefined;
  }
  const value = block.slice(valueStart, end).trim();
  return value || undefined;
}

/**
 * Read the project coordinates a pom.xml declares. A module pom usually
 * inherits its groupId from the `<parent>` block, so the parent's groupId
 * stands in when the project declares none of its own. Only the head of
 * the document, ahead of its dependency and module lists, is read, so a
 * dependency's coordinates can never be mistaken for the project's.
 *
 * @param {string} pomText pom.xml contents
 * @returns {{groupId: string|undefined, artifactId: string|undefined}} project coordinates
 */
function pomProjectCoordinates(pomText) {
  let head = pomText;
  for (const marker of [
    "<dependencies>",
    "<dependencyManagement>",
    "<modules>",
  ]) {
    const at = head.indexOf(marker);
    if (at !== -1) {
      head = head.slice(0, at);
    }
  }
  const parentStart = head.indexOf("<parent>");
  const parentEnd = head.indexOf("</parent>");
  const parentBlock =
    parentStart !== -1 && parentEnd !== -1
      ? head.slice(parentStart, parentEnd + "</parent>".length)
      : "";
  const own =
    parentEnd !== -1 ? head.slice(parentEnd + "</parent>".length) : head;
  return {
    groupId: xmlTagText(own, "groupId") ?? xmlTagText(parentBlock, "groupId"),
    artifactId: xmlTagText(own, "artifactId"),
  };
}

/**
 * Normalize a Python project name the way PEP 503 defines it, so
 * `PyJWT`, `pyjwt` and `PyJWT_auth` spellings compare equal.
 *
 * @param {string} name project name from a manifest
 * @returns {string} normalized name
 */
function normalizePypiProjectName(name) {
  return `${name}`
    .trim()
    .toLowerCase()
    .replace(/[-_.]+/gu, "-");
}

/**
 * Read a `key = "value"` assignment from one section of a TOML or cfg
 * file, without parsing the document. The search stops at the next
 * section header, so a name in a later section cannot be mistaken for
 * this one.
 *
 * @param {string} text manifest contents
 * @param {string} sectionHeader header of the section, with its brackets
 * @param {string} key assignment key to read
 * @returns {string|undefined} unquoted value
 */
function manifestSectionValue(text, sectionHeader, key) {
  const sectionStart = text.indexOf(sectionHeader);
  if (sectionStart === -1) {
    return undefined;
  }
  let section = text.slice(sectionStart + sectionHeader.length);
  const nextHeaderAt = section.indexOf("\n[");
  if (nextHeaderAt !== -1) {
    section = section.slice(0, nextHeaderAt);
  }
  for (const line of section.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const equalsAt = trimmed.indexOf("=");
    if (equalsAt <= 0) {
      continue;
    }
    const name = trimmed
      .slice(0, equalsAt)
      .trim()
      .replace(/^["']|["']$/gu, "");
    if (name !== key) {
      continue;
    }
    const value = trimmed.slice(equalsAt + 1).trim();
    return value.replace(/^["']|["']$/gu, "") || undefined;
  }
  return undefined;
}

/**
 * Read one `key = 'value'` or `key = "value"` assignment from a Gradle
 * build or settings file. Only whole-line assignments are read, so a
 * string that mentions the key elsewhere is ignored.
 *
 * @param {string} text Gradle file contents
 * @param {string} key assignment key to read
 * @returns {string|undefined} unquoted value
 */
function gradleAssignmentValue(text, key) {
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//")) {
      continue;
    }
    const equalsAt = trimmed.indexOf("=");
    if (equalsAt <= 0) {
      continue;
    }
    const name = trimmed.slice(0, equalsAt).trim();
    if (name !== key) {
      continue;
    }
    const value = trimmed.slice(equalsAt + 1).trim();
    return value.replace(/^["']|["']$/gu, "") || undefined;
  }
  return undefined;
}

// The largest Gradle root build file read to match a purl.
const MAX_BUILD_FILE_BYTES = 8 * 1024 * 1024;

/**
 * The path of a subdirectory of a cloned repository to scan. A repository can
 * hold a symbolic link of that name to any path of the host, and a scan started
 * there would take the link's target as its root, so the subdirectory must
 * really lie inside the clone.
 *
 * @param {string} cloneDir Directory the repository was cloned into
 * @param {string} subdirectory Path below it, separated by `/`
 * @returns {string|undefined} The path, or undefined when it does not exist or
 *   leads out of the clone
 */
export function resolveCloneSubdirectory(cloneDir, subdirectory) {
  const subDir = path.join(cloneDir, ...subdirectory.split("/"));
  return realPathWithin(subDir, cloneDir) ? subDir : undefined;
}

/**
 * Find the best source directory for purl-based monorepo scans.
 *
 * Beyond npm's package.json walk, the narrowing reads the manifests of
 * the other repository-mode ecosystems: a Maven module is the directory
 * whose pom.xml declares the purl's groupId and artifactId, or whose
 * Gradle subproject publishes those coordinates; a PyPI project is the
 * directory whose pyproject.toml or setup.cfg names it; a Rust crate is
 * the workspace member whose package name matches. A golang module is
 * narrowed to the subdirectory its resolution reported, which must exist
 * inside the clone.
 *
 * @param {string} srcDir cloned source directory
 * @param {Object|undefined} purlResolution purl resolution metadata
 * @returns {string|undefined} preferred source directory
 */
export function resolvePurlSourceDirectory(srcDir, purlResolution) {
  if (!srcDir || !purlResolution?.name) {
    return undefined;
  }
  const purlName = purlResolution.name;
  const purlNamespace = purlResolution?.namespace;
  switch (purlResolution?.type) {
    case "npm": {
      const packageNameCandidates = [purlName];
      if (purlNamespace) {
        packageNameCandidates.push(
          `${purlNamespace}/${purlName}`,
          buildScopedNpmPackageName(purlNamespace, purlName),
        );
      }
      const uniquePackageNameCandidates = [
        ...new Set(packageNameCandidates.filter(Boolean)),
      ];
      return findSourceDirectoriesByManifest(srcDir, (dir, manifestEntries) => {
        if (!manifestEntries.includes("package.json")) {
          return false;
        }
        try {
          const pkgJson = JSON.parse(
            fs.readFileSync(path.join(dir, "package.json"), "utf-8"),
          );
          return uniquePackageNameCandidates.includes(pkgJson?.name);
        } catch (_err) {
          // Ignore invalid package.json files in monorepos.
          return false;
        }
      })[0];
    }
    case "maven": {
      const mavenMatches = findSourceDirectoriesByManifest(
        srcDir,
        (dir, manifestEntries) => {
          if (manifestEntries.includes("pom.xml")) {
            let pomText;
            try {
              pomText = fs.readFileSync(path.join(dir, "pom.xml"), "utf-8");
            } catch (_err) {
              pomText = undefined;
            }
            if (pomText) {
              const { groupId, artifactId } = pomProjectCoordinates(pomText);
              if (groupId === purlNamespace && artifactId === purlName) {
                return true;
              }
            }
          }
          // The Gradle subproject the build publishes under the same
          // coordinates. A subproject's group comes from its own build file
          // or the root one, and its published name is its directory name
          // unless archivesBaseName renames it.
          for (const buildFile of ["build.gradle", "build.gradle.kts"]) {
            if (!manifestEntries.includes(buildFile)) {
              continue;
            }
            let gradleText;
            try {
              gradleText = fs.readFileSync(path.join(dir, buildFile), "utf-8");
            } catch (_err) {
              continue;
            }
            const rootBuildFile = ["build.gradle", "build.gradle.kts"]
              .map((name) => path.join(srcDir, name))
              .find((candidate) => safeExistsSync(candidate));
            const rootBuildText = rootBuildFile
              ? readScanFile(
                  rootBuildFile,
                  MAX_BUILD_FILE_BYTES,
                  srcDir,
                )?.toString("utf-8")
              : undefined;
            const rootGroup = rootBuildText
              ? gradleAssignmentValue(rootBuildText, "group")
              : undefined;
            const group =
              gradleAssignmentValue(gradleText, "group") ||
              gradleAssignmentValue(gradleText, "groupId") ||
              rootGroup;
            const archiveName =
              gradleAssignmentValue(gradleText, "archivesBaseName") ||
              gradleAssignmentValue(gradleText, "archivesName");
            const directoryName = path.basename(dir);
            // The published artifactId of a build like Bouncy Castle's is a
            // literal with a Gradle variable for the JDK range, as in
            // `artifactId = "bcprov-$vmrange"`. The part ahead of the
            // variable is the artifact's fixed name, so the purl matches
            // when its name extends that literal.
            const publishedArtifactId = gradleAssignmentValue(
              gradleText,
              "artifactId",
            );
            const literalArtifactId = publishedArtifactId
              ? publishedArtifactId.split("$")[0].replace(/-$/u, "")
              : undefined;
            const nameMatches =
              archiveName === purlName ||
              directoryName === purlName ||
              (literalArtifactId &&
                (purlName === literalArtifactId ||
                  purlName.startsWith(`${literalArtifactId}-`)));
            if (group === purlNamespace && nameMatches) {
              return true;
            }
          }
          return false;
        },
      );
      // The Gradle artifactId literal can name several siblings at once,
      // as when two modules publish the same `artifactId = "bcprov-$vmrange"`
      // literal, so an ambiguous match narrows to nothing: scanning the
      // whole clone describes more than one module, while the wrong one
      // describes a different project entirely. One match whose directory
      // carries the artifact's own name is unambiguous.
      if (mavenMatches.length <= 1) {
        return mavenMatches[0];
      }
      const byDirectoryName = mavenMatches.filter(
        (match) => path.basename(match) === purlName,
      );
      if (byDirectoryName.length === 1) {
        return byDirectoryName[0];
      }
      console.warn(
        `The repository carries ${mavenMatches.length} modules matching the coordinates of '${purlNamespace ? `${purlNamespace}/` : ""}${purlName}', so the scan stays at the clone root.`,
      );
      return undefined;
    }
    case "pypi": {
      return findSourceDirectoriesByManifest(srcDir, (dir, manifestEntries) => {
        const wantedName = normalizePypiProjectName(purlName);
        if (manifestEntries.includes("pyproject.toml")) {
          let text;
          try {
            text = fs.readFileSync(path.join(dir, "pyproject.toml"), "utf-8");
          } catch (_err) {
            text = undefined;
          }
          const projectName = text
            ? manifestSectionValue(text, "[project]", "name")
            : undefined;
          if (
            projectName &&
            normalizePypiProjectName(projectName) === wantedName
          ) {
            return true;
          }
        }
        if (manifestEntries.includes("setup.cfg")) {
          let text;
          try {
            text = fs.readFileSync(path.join(dir, "setup.cfg"), "utf-8");
          } catch (_err) {
            text = undefined;
          }
          const projectName = text
            ? manifestSectionValue(text, "[metadata]", "name")
            : undefined;
          if (
            projectName &&
            normalizePypiProjectName(projectName) === wantedName
          ) {
            return true;
          }
        }
        return false;
      })[0];
    }
    case "cargo": {
      return findSourceDirectoriesByManifest(srcDir, (dir, manifestEntries) => {
        if (!manifestEntries.includes("Cargo.toml")) {
          return false;
        }
        let text;
        try {
          text = fs.readFileSync(path.join(dir, "Cargo.toml"), "utf-8");
        } catch (_err) {
          return false;
        }
        const packageName = manifestSectionValue(text, "[package]", "name");
        return packageName === purlName;
      })[0];
    }
    case "golang": {
      const subdirectory = purlResolution?.subdirectory;
      if (!subdirectory) {
        return undefined;
      }
      const moduleDir = resolveCloneSubdirectory(srcDir, subdirectory);
      return moduleDir && safeStatSync(moduleDir)?.isDirectory()
        ? moduleDir
        : undefined;
    }
    default:
      return undefined;
  }
}

/**
 * Keys of the PyPI `project_urls` map a repository URL may hide behind, in
 * the order they are preferred. Projects spell the same key in several
 * ways, so the keys are read case-insensitively.
 */
const PYPI_PROJECT_URL_KEYS = [
  "source",
  "repository",
  "source code",
  "code",
  "homepage",
  "github",
];

/** Forge hosts a PyPI project URL is preferred for. */
const PYPI_FORGE_HOSTS = new Set([
  "github.com",
  "gitlab.com",
  "bitbucket.org",
  "gitee.com",
  "codeberg.org",
  "sr.ht",
]);

/**
 * Read the repository URL a PyPI registry document carries.
 *
 * The `project_urls` map is free-form: the same project spells the same
 * key `Source`, `Source code` or `source`, and projects that publish no
 * source key at all put the repository under `Homepage` or `GitHub`. The
 * keys are therefore read case-insensitively over a fixed priority list,
 * with `info.home_page` as the last candidate. Among equally keyed
 * candidates, a URL on a known forge names the repository and wins over
 * one on any other host, so a documentation site under the first key does
 * not beat a GitHub URL under `Homepage`.
 *
 * @param {Object|undefined} info The `info` object of the PyPI JSON API
 * @returns {string|undefined} normalized repository URL
 */
function repositoryUrlFromPypiInfo(info) {
  const projectUrls =
    info?.project_urls && typeof info.project_urls === "object"
      ? info.project_urls
      : {};
  const candidates = [];
  for (const wantedKey of PYPI_PROJECT_URL_KEYS) {
    for (const [key, value] of Object.entries(projectUrls)) {
      if (`${key}`.trim().toLowerCase() !== wantedKey) {
        continue;
      }
      const normalizedUrl = normalizeRepositoryUrl(value);
      if (normalizedUrl) {
        candidates.push(normalizedUrl);
      }
    }
  }
  const homePageUrl = normalizeRepositoryUrl(info?.home_page);
  if (homePageUrl) {
    candidates.push(homePageUrl);
  }
  if (!candidates.length) {
    return undefined;
  }
  const forgeCandidate = candidates.find((url) => hostIsKnownForge(url));
  return forgeCandidate || candidates[0];
}

/**
 * Determine whether a URL points at a forge whose project URLs routinely
 * name repositories rather than documentation.
 *
 * @param {string} url normalized candidate URL
 * @returns {boolean} true when the URL host is a known forge
 */
function hostIsKnownForge(url) {
  if (!url.includes("://")) {
    return false;
  }
  try {
    const parsed = new URL(url);
    return PYPI_FORGE_HOSTS.has(parsed.hostname.toLowerCase());
  } catch (_err) {
    return false;
  }
}

/**
 * Normalize repository URL values from registry metadata to a cloneable URL.
 *
 * @param {string|undefined} candidateUrl raw URL candidate
 * @returns {string|undefined} normalized URL
 */
function normalizeRepositoryUrl(candidateUrl) {
  if (!candidateUrl || typeof candidateUrl !== "string") {
    return undefined;
  }
  let repoUrl = candidateUrl.trim();
  if (!repoUrl) {
    return undefined;
  }
  if (/^git\s+/.test(repoUrl)) {
    repoUrl = repoUrl.replace(/^git\s+/, "git+");
  }
  if (repoUrl.startsWith("git+")) {
    repoUrl = repoUrl.slice(4);
  }
  if (repoUrl.startsWith("scm:git:")) {
    repoUrl = repoUrl.slice(8);
  }
  if (repoUrl.startsWith("github:")) {
    repoUrl = `https://github.com/${repoUrl.slice("github:".length)}`;
  }
  if (repoUrl.startsWith("gitlab:")) {
    repoUrl = `https://gitlab.com/${repoUrl.slice("gitlab:".length)}`;
  }
  if (repoUrl.startsWith("bitbucket:")) {
    repoUrl = `https://bitbucket.org/${repoUrl.slice("bitbucket:".length)}`;
  }
  if (
    !repoUrl.includes("://") &&
    /^(?:[^/]+\.)?github\.com\/.+/.test(repoUrl)
  ) {
    repoUrl = `https://${repoUrl}`;
  }
  if (!repoUrl.includes("://") && repoUrl.startsWith("www.")) {
    repoUrl = `https://${repoUrl}`;
  }
  const hashIndex = repoUrl.indexOf("#");
  if (hashIndex > -1) {
    repoUrl = repoUrl.slice(0, hashIndex);
  }
  return repoUrl;
}

/**
 * Normalize repository URL values represented as string/object metadata fields.
 *
 * @param {string|Object|undefined} candidate repository field value
 * @returns {string|undefined} normalized URL
 */
function normalizeRepositoryObject(candidate) {
  if (!candidate) {
    return undefined;
  }
  if (typeof candidate === "string") {
    return normalizeRepositoryUrl(candidate);
  }
  if (typeof candidate === "object") {
    return normalizeRepositoryUrl(candidate.url);
  }
  return undefined;
}

/**
 * Build a cloneable repository URL from known download URL patterns.
 *
 * @param {string|undefined} candidateUrl raw download URL
 * @returns {string|undefined} normalized repository URL
 */
function normalizeDownloadRepositoryUrl(candidateUrl) {
  const normalized = normalizeRepositoryUrl(candidateUrl);
  if (!normalized) {
    return undefined;
  }
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (_err) {
    return undefined;
  }
  const segments = parsed.pathname.split("/").filter(Boolean);
  if (parsed.hostname === "github.com" && segments.length >= 2) {
    return `https://github.com/${segments[0]}/${segments[1]}`;
  }
  if (parsed.hostname === "codeload.github.com" && segments.length >= 2) {
    return `https://github.com/${segments[0]}/${segments[1]}`;
  }
  if (parsed.hostname === "gitlab.com" && segments.length >= 2) {
    return `https://gitlab.com/${segments[0]}/${segments[1]}`;
  }
  if (normalized.endsWith(".git")) {
    return normalized;
  }
  return undefined;
}

/**
 * The module proxy golang repository resolution asks when the vanity host
 * answered no usable go-import meta tag and the purl carries a version.
 * The first `https://` entry of the Go toolchain's `GOPROXY` variable is
 * honoured; `direct` and empty entries are skipped. The variable is an
 * operator setting documented in docs/ENV.md, and `off` keeps the proxy
 * from being asked at all. Without the variable the public proxy of the
 * Go project is used.
 *
 * @returns {string|undefined} proxy base URL without a trailing slash, or undefined for `off`
 */
function goModuleProxy() {
  const defaultValue = "https://proxy.golang.org";
  const configured = readEnvironmentVariable("GOPROXY");
  if (!configured) {
    return defaultValue;
  }
  for (const entry of configured.split(/[|,]/u)) {
    const candidate = entry.trim();
    if (candidate === "off") {
      return undefined;
    }
    if (candidate.startsWith("https://")) {
      return candidate.replace(/\/+$/u, "");
    }
  }
  return defaultValue;
}

/**
 * Determine whether one segment of a Go module path is safe to put in a
 * request URL or a repository path. Go module paths are lower-case, and a
 * segment that carries an escape, a traversal or a separator would address
 * another path on the module host or the proxy.
 *
 * @param {string} segment one slash-free segment of the module path
 * @returns {boolean} true when the segment is a plain lower-case name
 */
function isGoModulePathSegment(segment) {
  if (!segment || segment.startsWith(".") || segment.endsWith(".")) {
    return false;
  }
  if (segment !== segment.toLowerCase()) {
    return false;
  }
  return /^[a-z0-9][a-z0-9._-]*$/u.test(segment);
}

/**
 * Whether the first segment of a Go module path names a host the module can
 * be requested from. The module host is asked for its go-import tag over
 * https, so a path that begins with an IP literal, `localhost` or a
 * single-label name would point the request at an address of the machine or
 * its network instead of a public host. The segment is read the way a URL
 * reads a host, so the shortened and numeric IPv4 spellings that resolve to
 * an address are refused too.
 *
 * @param {string} host first segment of the module path
 * @returns {boolean} true when the segment is a multi-label domain name
 */
function isPublicGoModuleHost(host) {
  let hostname;
  try {
    hostname = new URL(`https://${host}/`).hostname;
  } catch {
    return false;
  }
  return (
    !hostname.startsWith("[") &&
    isIP(hostname) === 0 &&
    hostname.includes(".") &&
    !hostname.endsWith(".") &&
    hostname !== "localhost" &&
    !hostname.endsWith(".localhost")
  );
}

/**
 * Read one quoted attribute value out of an HTML tag's text. Attribute
 * names are matched case-insensitively; the value must be quoted with a
 * double or single quote, the way the go-import tags of a vanity host are
 * written. An unquoted or unterminated value is refused rather than
 * guessed at.
 *
 * @param {string} tagText Text between the angle brackets of one tag
 * @param {string} attribute Attribute name to read
 * @returns {string|undefined} The attribute value, or undefined
 */
function htmlAttributeValue(tagText, attribute) {
  const lowered = tagText.toLowerCase();
  const attributeLowered = attribute.toLowerCase();
  let from = 0;
  while (from < lowered.length) {
    const at = lowered.indexOf(attributeLowered, from);
    if (at === -1) {
      return undefined;
    }
    from = at + attributeLowered.length;
    // A longer attribute name that merely contains this one, such as
    // content within contenteditable, does not match.
    const before = at > 0 ? lowered[at - 1] : "";
    if (/[a-z0-9_-]/u.test(before)) {
      continue;
    }
    let cursor = from;
    while (cursor < tagText.length && /\s/u.test(tagText[cursor])) {
      cursor += 1;
    }
    if (tagText[cursor] !== "=") {
      continue;
    }
    cursor += 1;
    while (cursor < tagText.length && /\s/u.test(tagText[cursor])) {
      cursor += 1;
    }
    const quote = tagText[cursor];
    if (quote !== '"' && quote !== "'") {
      return undefined;
    }
    const end = tagText.indexOf(quote, cursor + 1);
    if (end === -1) {
      return undefined;
    }
    return tagText.slice(cursor + 1, end);
  }
  return undefined;
}

// A page can carry several go-import tags, one per module it serves. A
// bound keeps a crafted page from making the scan walk without end.
const MAX_GO_IMPORT_TAGS = 64;

/**
 * Read the go-import meta tags of a vanity host page.
 *
 * Each tag holds `content="<module prefix> <vcs> <repository URL>"`. The
 * tags are found by walking the occurrences of the go-import marker and
 * reading the attributes of the tag each occurrence closes, which keeps
 * the parsing free of a regex over untrusted HTML.
 *
 * @param {string} html Body of the `?go-get=1` response
 * @returns {{prefix: string, vcs: string, repoUrl: string}[]} The well-formed tags, possibly empty
 */
function parseGoImportMetaTags(html) {
  const tags = [];
  const lowered = html.toLowerCase();
  let from = 0;
  while (tags.length < MAX_GO_IMPORT_TAGS) {
    const marker = lowered.indexOf("go-import", from);
    if (marker === -1) {
      break;
    }
    from = marker + "go-import".length;
    const tagStart = lowered.lastIndexOf("<", marker);
    const tagEnd = lowered.indexOf(">", marker);
    if (tagStart === -1 || tagEnd === -1 || tagEnd < tagStart) {
      continue;
    }
    const tagText = html.slice(tagStart + 1, tagEnd);
    const nameValue = htmlAttributeValue(tagText, "name");
    if (nameValue?.trim().toLowerCase() !== "go-import") {
      continue;
    }
    const contentValue = htmlAttributeValue(tagText, "content");
    if (!contentValue) {
      continue;
    }
    const parts = contentValue.trim().split(/\s+/u);
    if (parts.length !== 3 || parts.some((part) => !part)) {
      continue;
    }
    tags.push({ prefix: parts[0], vcs: parts[1], repoUrl: parts[2] });
  }
  return tags;
}

/**
 * Pick the go-import tag that serves a module path: the one whose prefix
 * equals the module path or is a path prefix of it, longest prefix first.
 * A tag served for another module on the same page, or for a version
 * control system the clone helpers do not speak, is ignored.
 *
 * @param {{prefix: string, vcs: string, repoUrl: string}[]} tags Parsed go-import tags
 * @param {string} modulePath The purl's module path
 * @returns {{prefix: string, vcs: string, repoUrl: string}|undefined} The matching tag
 */
function goImportTagForModulePath(tags, modulePath) {
  let best;
  for (const tag of tags) {
    if (tag.vcs !== "git") {
      continue;
    }
    const matches =
      tag.prefix === modulePath || modulePath.startsWith(`${tag.prefix}/`);
    if (matches && (!best || tag.prefix.length > best.prefix.length)) {
      best = tag;
    }
  }
  return best;
}

/**
 * The module hosts whose repository is the first two path segments after
 * the host, the way the go command resolves them without a meta tag. A
 * module below the repository keeps the remaining segments as its
 * subdirectory.
 */
const GO_STRUCTURAL_HOSTS = new Set(["github.com", "bitbucket.org"]);

/**
 * Resolve a module path on a structural host to its repository without a
 * request. github.com and bitbucket.org name the repository as
 * `<host>/<org>/<repo>` in every module path, so `github.com/org/repo/sub`
 * maps to the repository `github.com/org/repo` with the subdirectory
 * `sub`, exactly as the go command reads it.
 *
 * @param {string} modulePath The purl's module path
 * @returns {{repoUrl: string, subdirectory: string|undefined}|undefined} repository and the module's subdirectory inside it
 */
function golangRepoFromStructuralHost(modulePath) {
  const segments = modulePath.split("/");
  if (!GO_STRUCTURAL_HOSTS.has(segments[0]) || segments.length < 3) {
    return undefined;
  }
  return {
    repoUrl: `https://${segments[0]}/${segments[1]}/${segments[2]}`,
    subdirectory: segments.length > 3 ? segments.slice(3).join("/") : undefined,
  };
}

/**
 * Resolve a Go module path to its repository through the `?go-get=1` meta
 * tag the module's host serves. The host must answer the request itself:
 * redirects are not followed, so a redirect cannot send the lookup to an
 * address the host allowlist does not cover. The caller checks the module
 * host against the git host allowlist before calling this.
 *
 * @param {string} modulePath The purl's module path
 * @param {Object} identifier Package the request is about
 * @returns {Promise<{repoUrl: string, subdirectory: string|undefined}|undefined>} repository and the module's subdirectory inside it
 */
async function golangRepoFromGoImport(modulePath, identifier) {
  // The lookup address is the module path with a scheme, the way the go
  // command asks a vanity host about a module: https://golang.org/x/crypto
  // ?go-get=1 for the module golang.org/x/crypto.
  const lookupUrl = `https://${modulePath}?go-get=1`;
  const res = await gatedGet(lookupUrl, {
    responseType: "text",
    followRedirect: false,
    identifier,
  });
  const body = typeof res.body === "string" ? res.body : `${res.body ?? ""}`;
  const tag = goImportTagForModulePath(parseGoImportMetaTags(body), modulePath);
  if (!tag) {
    return undefined;
  }
  const repoUrl = normalizeRepositoryUrl(tag.repoUrl);
  if (!repoUrl) {
    return undefined;
  }
  const extraSegments = modulePath.slice(tag.prefix.length);
  const subdirectory = extraSegments.startsWith("/")
    ? extraSegments.slice(1)
    : undefined;
  return { repoUrl, subdirectory };
}

/**
 * Resolve a Go module version to its repository through the module proxy
 * `.info` record's `Origin` field, the fallback for modules whose host
 * answered no usable go-import meta tag.
 *
 * @param {string} modulePath The purl's module path
 * @param {string} version Version the purl names
 * @param {string} proxy Module proxy base URL
 * @param {Object} identifier Package the request is about
 * @returns {Promise<{repoUrl: string, subdirectory: string|undefined}|undefined>} repository and the module's subdirectory inside it
 */
async function golangRepoFromProxy(modulePath, version, proxy, identifier) {
  const infoUrl = `${proxy}/${modulePath}/@v/${version}.info`;
  const res = await gatedGet(infoUrl, { responseType: "json", identifier });
  const origin = res.body?.Origin;
  const originUrl = normalizeRepositoryUrl(origin?.URL);
  if (!originUrl || (origin?.VCS && origin.VCS !== "git")) {
    return undefined;
  }
  // The proxy record names the repository of the module root, so a module
  // inside another repository keeps its subdirectory: the path of the
  // module that outlasts the repository's own path. The paths line up only
  // when the module host and the repository host are the same, as for
  // github.com modules; for a vanity host the module path is no guide to
  // the repository's layout, so no subdirectory is claimed.
  let subdirectory;
  try {
    const repoUrlObj = new URL(originUrl);
    const moduleSegments = modulePath.split("/");
    const repoSegments = repoUrlObj.pathname
      .replace(/\.git$/u, "")
      .split("/")
      .filter(Boolean);
    if (
      moduleSegments[0] === repoUrlObj.hostname &&
      moduleSegments.length > repoSegments.length + 1
    ) {
      // The first module segment is the host, so the repository's own
      // segments are dropped before the remainder becomes the subdirectory.
      subdirectory = moduleSegments.slice(1 + repoSegments.length).join("/");
    }
  } catch (_err) {
    // A repository URL new URL() cannot read keeps no subdirectory.
  }
  return { repoUrl: originUrl, subdirectory };
}

/**
 * Build package name key for registry lookup from a parsed package URL.
 *
 * @param {PackageURL} purlObj parsed package URL object
 * @returns {string} package name suitable for registry API lookup
 */
function packageNameForLookup(purlObj) {
  const namespace = purlObj.namespace;
  if (!namespace) {
    return purlObj.name;
  }
  return `${namespace}/${purlObj.name}`;
}

/**
 * A registry base URL that ends in a slash, so a package name can be appended
 * to it.
 *
 * The names appended come from purls, which scanned projects and BOMs
 * supply. Appended to a host-only override written without its final slash
 * (`https://user:token@npm.example.com`), a name such as `@other.example/x`
 * would move the request, and the credentials in the override, to the host the
 * name spells. After the slash a name can only ever be part of the path.
 *
 * @param {string} url Registry base URL.
 * @returns {string} The URL with a trailing slash.
 */
function withTrailingSlash(url) {
  return url.endsWith("/") ? url : `${url}/`;
}

/**
 * Read a purl supplied as a scan source.
 *
 * People type purls the way their package manager prints versions and URLs:
 * `pkg:cargo/wasi@0.11.0+wasi-snapshot-preview1` or
 * `pkg:npm/foo?vcs_url=git+https://...`. cdx-purl requires those `+` to be
 * escaped, so a purl that does not parse strictly is split on its separators
 * and rebuilt with every component escaped once. The rebuilt purl is then
 * parsed strictly, so validation always inspects cdx-purl's reading of it.
 *
 * @param {string} purlString Package URL as supplied
 * @returns {Purl|undefined} Parsed purl, or undefined when none can be recovered
 */
export function parsePurlSourceInput(purlString) {
  if (hasExcessiveSlashRun(purlString)) {
    return undefined;
  }
  try {
    return Purl.parse(purlString);
  } catch {
    // Fall through to the structural rebuild.
  }
  const canonical = canonicalPurlFromLooseString(purlString);
  if (!canonical) {
    return undefined;
  }
  try {
    return Purl.parse(canonical);
  } catch {
    return undefined;
  }
}

/** Purl types that name a repository address rather than a registry entry. */
const ADDRESS_PURL_TYPES = new Set(["bitbucket", "generic", "github"]);

/**
 * The hosts a purl would be looked up at, as URLs.
 *
 * @param {Object} purlObj Parsed purl
 * @returns {string[]}
 */
function purlLookupUrls(purlObj) {
  switch (purlObj.type) {
    case "bitbucket":
      return ["https://bitbucket.org"];
    case "github":
      return ["https://github.com"];
    case "golang":
      return [
        `https://${`${purlObj.namespace}`.split("/")[0]}`,
        goModuleProxy(),
      ].filter(Boolean);
    case "maven":
      return [mavenRegistryBase()];
    default: {
      const lookup = registryLookupForPurl(purlObj);
      return lookup ? [lookup.registry] : [];
    }
  }
}

/** The repository base URL the POM of a maven purl is read from. */
function mavenRegistryBase() {
  return (
    mavenCentralFetchUrl() ||
    readEnvironmentVariable("MAVEN_CENTRAL_URL") ||
    "https://repo1.maven.org/maven2/"
  );
}

/**
 * The identifier of the package a purl names.
 *
 * @param {Object} purlObj Parsed purl
 * @param {Object} [component] Component the purl was read from
 * @returns {Object}
 */
function purlIdentifier(purlObj, component) {
  return {
    type: purlObj.type,
    namespace: purlObj.namespace || "",
    name: purlObj.name,
    properties: component?.properties,
  };
}

/**
 * Whether a purl names an internal package and none of the hosts it would be
 * looked up at is trusted.
 *
 * @param {Object} purlObj Parsed purl
 * @param {Object} [component] Component the purl was read from, whose
 *   `cdx:pkg:internal` mark counts
 * @returns {boolean}
 */
export function isUntrustedInternalPurl(purlObj, component) {
  const policy = currentPackagePolicy();
  return (
    Boolean(policy.isInternal(purlIdentifier(purlObj, component))) &&
    !purlLookupUrls(purlObj).some((url) => policy.isTrustedHost(url))
  );
}

/**
 * Whether the repository a purl lookup named may be contacted. For an internal
 * package its host has to be trusted; for any other, its address must not
 * hold an internal name.
 *
 * @param {Object} purlObj Parsed purl
 * @param {string} repoUrl Repository URL from the package metadata
 * @returns {boolean}
 */
function mayContactRepository(purlObj, repoUrl) {
  const policy = currentPackagePolicy();
  const host = repoUrl.includes("://") ? undefined : getGitRemoteHost(repoUrl);
  const url = host ? `https://${host}` : repoUrl;
  if (policy.isInternal(purlIdentifier(purlObj))) {
    if (policy.isTrustedHost(url)) {
      return true;
    }
    policy.recordSuppressed(purlObj.type, "untrusted-registry");
    return false;
  }
  return mayRequest([url]);
}

/**
 * Validate package URL source input and return an error object when invalid.
 *
 * @param {string} purlString package URL string
 * @param {{allowMissingVersion?: boolean}} [options] `allowMissingVersion` accepts a maven purl without a version, which artifact mode resolves from the repository's metadata
 * @returns {{status:number,error:string,details:string}|null} validation error or null
 */
export function validatePurlSource(purlString, options = {}) {
  if (!maybePurlSource(purlString)) {
    return null;
  }
  const purlObj = parsePurlSourceInput(purlString);
  if (!purlObj) {
    return {
      status: 400,
      error: "Invalid purl source",
      details: "The provided package URL is malformed.",
    };
  }
  const purlType = purlObj?.type;
  if (!SUPPORTED_PURL_SOURCE_TYPES.includes(purlType)) {
    return {
      status: 400,
      error: "Unsupported purl source type",
      details: `Supported purl types for automatic git URL detection: ${SUPPORTED_PURL_SOURCE_TYPES.join(", ")}.`,
    };
  }
  if (!purlObj?.name) {
    return {
      status: 400,
      error: "Invalid purl source",
      details: "The provided package URL does not include a package name.",
    };
  }
  const purlQualifiers = purlObj?.qualifiers || {};
  if (
    ["github", "bitbucket", "maven", "composer", "golang"].includes(purlType) &&
    !purlObj?.namespace
  ) {
    return {
      status: 400,
      error: "Invalid purl source",
      details: `The provided ${purlType} package URL must include a namespace.`,
    };
  }
  if (
    purlType === "maven" &&
    !purlObj?.version &&
    !options.allowMissingVersion
  ) {
    return {
      status: 400,
      error: "Invalid purl source",
      details: "The provided maven package URL must include a version.",
    };
  }
  if (
    purlType === "generic" &&
    !purlQualifiers.vcs_url &&
    !purlQualifiers.download_url
  ) {
    return {
      status: 400,
      error: "Unsupported generic purl source",
      details:
        "generic purl sources must include a vcs_url or download_url qualifier.",
    };
  }
  // A repository address the operator typed is the scan target, and its host
  // may be told about it. A registry was not typed, so it has to be trusted.
  if (!ADDRESS_PURL_TYPES.has(purlType) && isUntrustedInternalPurl(purlObj)) {
    return {
      status: 400,
      error: "Internal package purl",
      details:
        "This package URL names an internal package and its registry is not a trusted host. Name the host of your registry with --internal-registry or CDXGEN_INTERNAL_REGISTRY.",
    };
  }
  return null;
}

/**
 * Resolve a git repository URL from a package URL by querying package registries.
 *
 * Supported purl types:
 * - npm    -> registry.npmjs.org
 * - pypi   -> pypi.org
 * - gem    -> rubygems.org
 * - cargo  -> crates.io
 * - pub    -> pub.dev
 * - golang -> the module host's `?go-get=1` meta tag, or the module
 *   proxy's `.info` `Origin` field for a versioned purl
 * - github -> github.com/{namespace}/{name}
 * - bitbucket -> bitbucket.org/{namespace}/{name}
 * - maven  -> repo1.maven.org POM scm metadata
 * - composer -> repo.packagist.org p2 metadata
 * - generic -> qualifiers: vcs_url, download_url
 *
 * `fetchPomXmlAsJson` is injected rather than imported because it is
 * maven-specific and lives a layer above this module. Every maven resolution
 * needs it, so it is required rather than optional: omitting it would silently
 * turn every maven purl into an unresolvable one.
 *
 * @param {string} purlString package URL string
 * @param {{ fetchPomXmlAsJson?: Function }} [helpers] injected registry fetchers
 * @returns {Promise<{repoUrl:string|undefined, registry:string|undefined, type:string}|undefined>} resolution result
 */
/**
 * Whether the name and version of a purl can be appended to the URL of the
 * registry for its type. Types that make no registry request pass.
 *
 * @param {Object} purlObj Parsed purl.
 * @param {string} packageName Name with its namespace, as the lookup spells it.
 * @returns {boolean}
 */
function isRegistryNameSafe(purlObj, packageName) {
  const version = purlObj.version;
  switch (purlObj.type) {
    case "npm":
      return isNpmRegistryKey(packageName);
    case "pypi":
      return (
        isPypiProjectName(purlObj.name) &&
        (!version || isPypiReleaseVersion(version))
      );
    case "gem":
      return isGemSegment(purlObj.name) && (!version || isGemSegment(version));
    case "cargo":
      return isCrateName(purlObj.name);
    case "pub":
      return (
        isPubPackageName(purlObj.name) &&
        (!version || isPlainPathSegment(version))
      );
    case "composer":
      return isComposerPackageName(packageName);
    case "golang":
      // The module path is requested from its host and the proxy, so both
      // parts must be plain lower-case path segments, and the module path
      // must begin with a public host name.
      return (
        isGoModulePathSegment(purlObj.name) &&
        `${purlObj.namespace || ""}`
          .split("/")
          .every((segment) => isGoModulePathSegment(segment)) &&
        isPublicGoModuleHost(`${purlObj.namespace}`.split("/")[0])
      );
    default:
      return true;
  }
}

/**
 * The registry document `resolveGitUrlFromPurl` reads for a purl.
 *
 * Extracted so the batch round and the resolution switch cannot drift apart: a
 * prefetch that spelled a URL even slightly differently would fetch documents
 * nobody reads and leave the switch making its own serial request. Types that
 * need no network (`github`, `bitbucket`, `generic`) and `maven`, whose POM is
 * fetched through an injected helper with its own prefetch, return undefined.
 *
 * @param {Object} purlObj Parsed purl.
 * @returns {{registry: string, url: string, accept?: string}|undefined}
 */
export function registryLookupForPurl(purlObj) {
  const packageName = packageNameForLookup(purlObj);
  const packageVersion = purlObj.version;
  // The purl is a server request, an audit target or a component of the
  // scanned project. A name or version that is not one path segment would
  // address another path on the registry host, so it is not looked up.
  if (!isRegistryNameSafe(purlObj, packageName)) {
    return undefined;
  }
  switch (purlObj.type) {
    case "npm": {
      const registry = withTrailingSlash(
        readEnvironmentVariable("NPM_URL") || "https://registry.npmjs.org/",
      );
      return { registry, url: `${registry}${packageName}` };
    }
    case "pypi": {
      const registry = withTrailingSlash(
        readEnvironmentVariable("PYPI_URL") || "https://pypi.org/pypi/",
      );
      const suffix = packageVersion
        ? `${purlObj.name}/${packageVersion}/json`
        : `${purlObj.name}/json`;
      return { registry, url: `${registry}${suffix}` };
    }
    case "gem": {
      const v1Url = withTrailingSlash(
        readEnvironmentVariable("RUBYGEMS_V1_URL") ||
          "https://rubygems.org/api/v1/gems/",
      );
      const v2Url = withTrailingSlash(
        readEnvironmentVariable("RUBYGEMS_V2_URL") ||
          "https://rubygems.org/api/v2/rubygems/",
      );
      return {
        registry: packageVersion ? v2Url : v1Url,
        url: packageVersion
          ? `${v2Url}${purlObj.name}/versions/${packageVersion}.json`
          : `${v1Url}${purlObj.name}.json`,
      };
    }
    case "cargo": {
      const registry = withTrailingSlash(
        readEnvironmentVariable("RUST_CRATES_URL") ||
          "https://crates.io/api/v1/crates/",
      );
      return { registry, url: `${registry}${purlObj.name}` };
    }
    case "pub": {
      const registry =
        readEnvironmentVariable("PUB_DEV_URL") || "https://pub.dev";
      return {
        accept: "application/vnd.pub.v2+json",
        registry,
        url: packageVersion
          ? `${registry}/api/packages/${purlObj.name}/versions/${packageVersion}`
          : `${registry}/api/packages/${purlObj.name}`,
      };
    }
    case "composer": {
      const registry = withTrailingSlash(
        readEnvironmentVariable("PACKAGIST_URL") ||
          "https://repo.packagist.org/p2/",
      );
      return { registry, url: `${registry}${packageName}.json` };
    }
    default:
      return undefined;
  }
}

/**
 * Registry documents, prefetched by {@link prefetchGitUrlSources}.
 *
 * Module state rather than a parameter because `resolveGitUrlFromPurl` takes
 * one purl and is called from three places; threading a map through them would
 * be a wide change for no gain. A miss means the lookup issues its own request.
 */
let gitUrlSourcePrefetch = new Map();

/**
 * Discard prefetched registry documents. Tests only.
 */
export function resetGitUrlSourcePrefetch() {
  gitUrlSourcePrefetch = new Map();
}

registerRunReset("source:registry-documents", resetGitUrlSourcePrefetch);

/**
 * Prefetch the registry documents a list of purls will be resolved from.
 *
 * `resolveGitUrlFromPurl` takes a single purl, so on its own it can only ever
 * make one request at a time. Callers that know the whole list up front — the
 * predictive audit knows every target before it starts — can hand it over here
 * and have the documents fetched in one round instead.
 *
 * @param {Array<string>} purlStrings Purls about to be resolved. Duplicates,
 *   empties and unparseable entries are fine.
 * @returns {Promise<void>}
 */
export async function prefetchGitUrlSources(purlStrings) {
  if (!prefetchEnabled() || !Array.isArray(purlStrings)) {
    return;
  }
  const requests = [];
  const seen = new Set();
  for (const purlString of purlStrings) {
    const purlObj = parsePurlForSourceResolution(purlString);
    if (!purlObj) {
      continue;
    }
    const lookup = registryLookupForPurl(purlObj);
    if (!lookup || seen.has(lookup.url)) {
      continue;
    }
    seen.add(lookup.url);
    requests.push({
      ...(lookup.accept ? { accept: lookup.accept } : {}),
      ...(currentPackagePolicy().active
        ? { identifier: purlIdentifier(purlObj) }
        : {}),
      url: lookup.url,
    });
  }
  if (!requests.length) {
    return;
  }
  for (const [key, value] of await prefetchJson(requests)) {
    gitUrlSourcePrefetch.set(key, value);
  }
}

/**
 * Read a registry document, from the batch round when it ran.
 *
 * @param {{url: string, accept?: string}} lookup
 * @returns {Promise<Object>} A response-shaped object with a `body`.
 */
export async function fetchRegistryDocument(lookup, identifier) {
  // A prefetch miss issues the request here instead, so it goes through the
  // same per-host gate the batch pool uses. That matters most for crates.io,
  // whose policy is one request per second however the request was reached.
  return (
    prefetchedResponse(gitUrlSourcePrefetch, lookup.url) ||
    (await gatedGet(lookup.url, {
      ...(lookup.accept ? { headers: { Accept: lookup.accept } } : {}),
      identifier,
      responseType: "json",
    }))
  );
}

/**
 * Parse a purl for source resolution, applying the same guards and qualifier
 * normalization {@link resolveGitUrlFromPurl} applies.
 *
 * @param {string} purlString
 * @returns {Object|undefined} Parsed purl, or undefined when unusable.
 */
function parsePurlForSourceResolution(purlString) {
  if (!maybePurlSource(purlString) || validatePurlSource(purlString)) {
    return undefined;
  }
  // Purls in the wild leave `+` unescaped in versions and in qualifier values
  // such as `vcs_url=git+https://`; the shared reader rebuilds them.
  const purlObj = parsePurlSourceInput(purlString);
  if (!purlObj) {
    if (DEBUG_MODE) {
      thoughtLog("Unable to resolve repository URL for purl.", {
        purlString,
      });
    }
    return undefined;
  }
  if (!purlObj?.type || !purlObj?.name) {
    return undefined;
  }
  return purlObj;
}

/**
 * Resolve source repository details for a package from its purl.
 *
 * Queries the package registry (or constructs the URL directly for VCS-hosted
 * purl types) and normalizes the repository or homepage URL found in registry
 * metadata. Network and lookup failures are logged and yield `undefined`.
 *
 * @param {string} purlString Package URL string
 * @param {Object} [helpers={}] Injected registry helpers (e.g. `fetchPomXmlAsJson` required for maven)
 * @returns {Promise<{type: string, registry: string, repoUrl: string, version: string, namespace: string, name: string, subdirectory?: string}|undefined>} Resolved source details, or `undefined` when no remote repository URL could be resolved. A golang module that lives inside another repository also carries the `subdirectory` of the module inside it
 */
export async function resolveGitUrlFromPurl(purlString, helpers = {}) {
  const purlObj = parsePurlForSourceResolution(purlString);
  if (!purlObj) {
    return undefined;
  }

  const packageName = packageNameForLookup(purlObj);
  const packageVersion = purlObj.version;
  if (!isRegistryNameSafe(purlObj, packageName)) {
    return undefined;
  }
  let repoUrl;
  let registry;
  // Subdirectory of the resolved repository a module inside another
  // repository lives in. Set only by the golang resolution today.
  let golangSubdirectory;
  const logPurlResolutionError = (err) => {
    const errorMessage = err?.message || String(err);
    const errorDetails = [];
    if (err?.code) {
      errorDetails.push(`code=${err.code}`);
    }
    if (typeof err?.statusCode === "number") {
      errorDetails.push(`status=${err.statusCode}`);
    }
    if (err?.hostname) {
      errorDetails.push(`host=${err.hostname}`);
    }
    const sanitizedRegistry = sanitizeRemoteUrlForLogs(registry);
    reportMessage("CDX1011", { name: purlString }, { subject: purlString });
    if (DEBUG_MODE || ui.level >= 2) {
      ui.log.info(
        `${purlString}${sanitizedRegistry ? ` using registry '${sanitizedRegistry}'` : ""}: ${errorMessage}${errorDetails.length ? ` (${errorDetails.join(", ")})` : ""}`,
      );
    }
    if (DEBUG_MODE) {
      thoughtLog("Unable to resolve repository URL for purl.", {
        purlString,
        errorMessage,
        errorDetails,
        registry: sanitizedRegistry,
      });
    }
  };

  try {
    switch (purlObj.type) {
      case "npm": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        const body = res.body;
        const versionBody = packageVersion
          ? body.versions?.[packageVersion]
          : undefined;
        repoUrl =
          normalizeRepositoryObject(versionBody?.repository) ||
          normalizeRepositoryObject(body.repository) ||
          normalizeRepositoryUrl(versionBody?.homepage) ||
          normalizeRepositoryUrl(body.homepage);
        break;
      }
      case "pypi": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        const info = res.body?.info || {};
        repoUrl = repositoryUrlFromPypiInfo(info);
        break;
      }
      case "gem": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        const body = Array.isArray(res.body) ? res.body[0] : res.body;
        repoUrl =
          normalizeRepositoryUrl(body?.metadata?.source_code_uri) ||
          normalizeRepositoryUrl(body?.source_code_uri) ||
          normalizeRepositoryUrl(body?.homepage_uri);
        break;
      }
      case "cargo": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        repoUrl = normalizeRepositoryUrl(res.body?.crate?.repository);
        break;
      }
      case "pub": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        const pubspec = res.body?.pubspec || res.body?.latest?.pubspec || {};
        repoUrl =
          normalizeRepositoryUrl(pubspec.repository) ||
          normalizeRepositoryUrl(pubspec.homepage);
        break;
      }
      case "golang": {
        // The module path is the namespace plus the name of the purl. Its
        // segments were validated by isRegistryNameSafe, so the requests
        // below address plain paths on the module host or the proxy.
        const modulePath = `${purlObj.namespace}/${purlObj.name}`;
        let resolution = golangRepoFromStructuralHost(modulePath);
        if (!resolution) {
          // The vanity lookup is a request to the module host, so it is made
          // only for a host the git host allowlist admits. Other modules are
          // resolved through the module proxy alone.
          const moduleHost = `${purlObj.namespace}`.split("/")[0];
          try {
            if (isAllowedHost(moduleHost)) {
              resolution = await golangRepoFromGoImport(
                modulePath,
                purlIdentifier(purlObj),
              );
            } else {
              thoughtLog(
                "The module host is not an allowed host, so its go-import tag is not requested.",
                { moduleHost },
              );
            }
          } catch (err) {
            // The vanity host may be down, answer another status, or serve
            // no meta tag at all. The proxy record of the version is the
            // fallback, so only its answer decides the scan.
            if (DEBUG_MODE) {
              thoughtLog("The module host answered no go-import meta tag.", {
                modulePath,
                errorMessage: err?.message || String(err),
              });
            }
          }
          if (!resolution && packageVersion) {
            const proxy = goModuleProxy();
            if (proxy) {
              registry = proxy;
              resolution = await golangRepoFromProxy(
                modulePath,
                packageVersion,
                proxy,
                purlIdentifier(purlObj),
              );
            }
          }
        }
        if (!resolution?.repoUrl) {
          break;
        }
        if (!registry) {
          registry = `https://${modulePath.split("/")[0]}`;
        }
        repoUrl = resolution.repoUrl;
        golangSubdirectory = resolution.subdirectory;
        break;
      }
      case "github": {
        registry = "https://github.com";
        if (purlObj.namespace) {
          repoUrl = normalizeRepositoryUrl(
            `${registry}/${purlObj.namespace}/${purlObj.name}`,
          );
        }
        break;
      }
      case "bitbucket": {
        registry = "https://bitbucket.org";
        if (purlObj.namespace) {
          repoUrl = normalizeRepositoryUrl(
            `${registry}/${purlObj.namespace}/${purlObj.name}`,
          );
        }
        break;
      }
      case "maven": {
        if (!purlObj.namespace || !packageVersion) {
          break;
        }
        const mavenCentralUrl = mavenRegistryBase();
        registry = mavenCentralUrl.endsWith("/")
          ? mavenCentralUrl
          : `${mavenCentralUrl}/`;
        if (typeof helpers.fetchPomXmlAsJson !== "function") {
          throw new MissingRegistryHelperError(
            "resolveGitUrlFromPurl cannot resolve a maven purl without an injected fetchPomXmlAsJson.",
          );
        }
        const pomJson = await helpers.fetchPomXmlAsJson({
          urlPrefix: registry,
          group: purlObj.namespace,
          name: purlObj.name,
          version: packageVersion,
        });
        repoUrl =
          normalizeRepositoryUrl(pomJson?.scm?.url?._) ||
          normalizeRepositoryUrl(pomJson?.scm?.connection?._) ||
          normalizeRepositoryUrl(pomJson?.scm?.developerConnection?._);
        break;
      }
      case "composer": {
        const lookup = registryLookupForPurl(purlObj);
        registry = lookup.registry;
        const res = await fetchRegistryDocument(
          lookup,
          purlIdentifier(purlObj),
        );
        const packageVersions = res.body?.packages?.[packageName];
        if (!Array.isArray(packageVersions) || !packageVersions.length) {
          break;
        }
        const selectedVersion = packageVersion
          ? packageVersions.find(
              (v) =>
                v?.version === packageVersion ||
                v?.version_normalized === packageVersion,
            )
          : packageVersions[0];
        repoUrl =
          normalizeRepositoryUrl(selectedVersion?.source?.url) ||
          normalizeRepositoryUrl(selectedVersion?.homepage);
        break;
      }
      case "generic": {
        const genericVcsUrl = purlObj.qualifiers?.vcs_url;
        const genericDownloadUrl = purlObj.qualifiers?.download_url;
        repoUrl =
          normalizeRepositoryUrl(genericVcsUrl) ||
          normalizeDownloadRepositoryUrl(genericDownloadUrl);
        break;
      }
      default:
        return undefined;
    }
  } catch (err) {
    // Network and registry failures are expected and non-fatal. A missing
    // injected helper is a wiring bug in the caller, so it must not be
    // swallowed by the same handler.
    if (err instanceof MissingRegistryHelperError) {
      throw err;
    }
    logPurlResolutionError(err);
    return undefined;
  }

  if (!repoUrl) {
    return undefined;
  }
  if (!maybeRemotePath(repoUrl)) {
    if (DEBUG_MODE) {
      console.log(
        `Ignoring non-remote repository URL '${repoUrl}' from purl lookup.`,
      );
    }
    return undefined;
  }
  // A clone or ls-remote of an address from package metadata is a request too.
  if (
    !ADDRESS_PURL_TYPES.has(purlObj.type) &&
    !mayContactRepository(purlObj, repoUrl)
  ) {
    console.warn(
      "The repository of this package is not contacted, since its address would name an internal package to a host that is not trusted. Name the host with --internal-registry or CDXGEN_INTERNAL_REGISTRY.",
    );
    return undefined;
  }

  return {
    type: purlObj.type,
    registry,
    repoUrl,
    version: purlObj.version,
    namespace: purlObj.namespace,
    name: purlObj.name,
    ...(golangSubdirectory ? { subdirectory: golangSubdirectory } : {}),
  };
}

/**
 * Clean up cloned source directories.
 *
 * @param {string} srcDir directory path to remove
 */
export function cleanupSourceDir(srcDir) {
  const normalizePath = (candidatePath) => {
    if (!candidatePath) {
      return undefined;
    }
    try {
      return fs.realpathSync.native
        ? fs.realpathSync.native(candidatePath)
        : fs.realpathSync(candidatePath);
    } catch {
      return path.resolve(candidatePath);
    }
  };
  const normalizedSrcDir = normalizePath(srcDir);
  const tempRoots = [getTmpDir()];
  if (process.platform !== "win32") {
    tempRoots.push("/tmp");
    tempRoots.push("/private/tmp");
  }
  const normalizedTmpDirs = tempRoots
    .map((candidatePath) => normalizePath(candidatePath))
    .filter(Boolean);
  if (
    normalizedSrcDir &&
    normalizedTmpDirs.some(
      (normalizedTmpDir) =>
        normalizedSrcDir === normalizedTmpDir ||
        normalizedSrcDir.startsWith(`${normalizedTmpDir}${path.sep}`),
    ) &&
    fs.rmSync
  ) {
    thoughtLog(`Cleaning up ${srcDir}`);
    // A tree that late writers still touch, such as a tool flushing a
    // cache into the scanned directory, can make a recursive removal see
    // a directory it thought empty, so the removal retries before it
    // gives up.
    safeRmSync(srcDir, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  }
}
