import "../core/directoryOrder.js";

import { Buffer } from "node:buffer";
import {
  closeSync,
  constants,
  copyFileSync,
  createReadStream,
  linkSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  rmdirSync,
  statSync,
  unlinkSync,
} from "node:fs";
import { platform as _platform, userInfo as _userInfo, homedir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";
import { pipeline, Transform } from "node:stream";
import { URL } from "node:url";
import { createGunzip } from "node:zlib";

import { t as listTar, x } from "tar";

import {
  DEBUG_MODE,
  isAllowedHttpHost,
  isDryRun,
  readEnvironmentVariable,
  recordActivity,
  recordDecisionActivity,
  recordSensitiveFileRead,
} from "../core/activity.js";
import { deferFailOnError } from "../core/deferredExit.js";
import { extractPathEnv } from "../core/env.js";
import {
  getAllFiles,
  getTmpDir,
  multiChecksumFile,
  safeExistsSync,
  safeExtractArchive,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeStatSync,
  safeWriteSync,
} from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import {
  currentPackagePolicy,
  findPublicRegistry,
} from "../core/packagePolicy.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { registerRunReset } from "../core/runState.js";
import { formatBytes, startWait } from "../inventory/waitProgress.js";
import { getDirs, getOnlyDirs, getOnlyDirsMulti } from "./containerutils.js";
import { createDaemonConnection } from "./dockerConnection.js";
import {
  digestEntry,
  foldFileName,
  isMediaFile,
  isSecretImageFile,
  LayerFiles,
} from "./imageFiles.js";
import {
  commonImagePlatforms,
  compareImagePlatforms,
  formatImagePlatform,
  hostImageArchitecture,
  imagePlatformQuery,
  isRequestedPlatform,
  listImagePlatforms,
  parseImagePlatform,
  pickImagePlatform,
  toImagePlatform,
} from "./imagePlatform.js";
import { showImagePull } from "./pullProgress.js";

/** True when the current operating system is Windows. */
export const isWin = _platform() === "win32";
/**
 * Canonical Docker Hub registry hostname used as the default registry when
 * parsing image names.
 *
 * @type {string}
 */
export const DOCKER_HUB_REGISTRY = "docker.io";
// Docker commonly stores Hub credentials under index.docker.io or
// registry-1.docker.io while pulls target docker.io.
const DOCKER_HUB_REGISTRY_ALIASES = new Set([
  DOCKER_HUB_REGISTRY,
  "index.docker.io",
  "registry-1.docker.io",
]);

/**
 * Encode a value as base64url (RFC 4648 §5) with padding.
 * Docker Engine decodes X-Registry-Auth with Go's base64.URLEncoding,
 * which uses the URL-safe alphabet (-_ instead of +/) and expects = padding.
 * Node's "base64url" omits padding, so we convert from standard base64.
 */
const toBase64Url = (value) =>
  Buffer.from(value).toString("base64").replace(/\+/g, "-").replace(/\//g, "_");

const normalizeRegistryPath = (registryPath) => {
  if (!registryPath || registryPath === "/") {
    return "";
  }
  let normalizedPath = registryPath.trim();
  if (!normalizedPath.startsWith("/")) {
    normalizedPath = `/${normalizedPath}`;
  }
  while (normalizedPath.endsWith("/")) {
    normalizedPath = normalizedPath.slice(0, -1);
  }
  const lowerCasePath = normalizedPath.toLowerCase();
  if (lowerCasePath.endsWith("/v1") || lowerCasePath.endsWith("/v2")) {
    normalizedPath = normalizedPath.slice(0, -3);
  }
  return normalizedPath === "/" ? "" : normalizedPath;
};

const buildRegistryAuthority = (hostname, port) => {
  if (!hostname) {
    return undefined;
  }
  hostname = hostname.toLowerCase();
  if (hostname.includes(":") && !hostname.startsWith("[")) {
    hostname = `[${hostname}]`;
  }
  if (port) {
    return `${hostname}:${port}`;
  }
  return hostname;
};

const parseRawRegistryAuthority = (authority) => {
  if (!authority?.trim()) {
    return undefined;
  }
  authority = authority.trim();
  if (authority.startsWith("[")) {
    const closingBracketIndex = authority.indexOf("]");
    if (closingBracketIndex === -1) {
      return undefined;
    }
    const hostname = authority.slice(0, closingBracketIndex + 1);
    const portSuffix = authority.slice(closingBracketIndex + 1);
    if (!portSuffix) {
      return buildRegistryAuthority(hostname);
    }
    if (!/^:\d+$/.test(portSuffix)) {
      return undefined;
    }
    return buildRegistryAuthority(hostname, portSuffix.slice(1));
  }
  const colonIndex = authority.lastIndexOf(":");
  if (colonIndex > -1 && authority.indexOf(":") === colonIndex) {
    const portCandidate = authority.slice(colonIndex + 1);
    if (/^\d+$/.test(portCandidate)) {
      return buildRegistryAuthority(
        authority.slice(0, colonIndex),
        portCandidate,
      );
    }
  }
  return buildRegistryAuthority(authority);
};

const parseRegistryReference = (registry) => {
  if (!registry?.trim()) {
    return undefined;
  }
  registry = registry.trim();
  if (registry.includes("://")) {
    if (!URL.canParse(registry)) {
      return undefined;
    }
    const registryUrl = new URL(registry);
    const authoritySource = registry
      .slice(registry.indexOf("://") + 3)
      .split("/")[0];
    return {
      authority: parseRawRegistryAuthority(authoritySource),
      path: normalizeRegistryPath(registryUrl.pathname),
    };
  }
  const slashIndex = registry.indexOf("/");
  const authority =
    slashIndex === -1 ? registry : registry.slice(0, slashIndex);
  const registryPath = slashIndex === -1 ? "" : registry.slice(slashIndex);
  if (!authority) {
    return undefined;
  }
  try {
    // Raw registry references such as host:port are not absolute URLs, so we
    // add an https scheme only to parse the authority and optional port.
    return {
      authority: parseRawRegistryAuthority(authority),
      path: normalizeRegistryPath(registryPath),
    };
  } catch (_err) {
    return undefined;
  }
};

/**
 * Whether the first path component of an image reference names a registry,
 * read the way the distribution reference grammar (splitDockerDomain) does and
 * therefore the way the daemon and the docker CLI resolve a pull: the
 * component is the registry when it carries a dot or a colon, is exactly
 * localhost, or is not all lower-case. Repository components must be
 * lower-case, so an upper-case letter can only belong to a host. Anything
 * else is a namespace on Docker Hub.
 *
 * @param {string} component First path component of an image reference
 * @returns {boolean} true when the component is the registry
 */
const isImageRegistryComponent = (component) =>
  component.includes(".") ||
  component.includes(":") ||
  component === "localhost" ||
  component !== component.toLowerCase();

/**
 * The registry reference that decides which login a daemon request may carry
 * when the request pulls an image or asks the registry about it. The daemon reads the registry from the
 * image reference and uses Docker Hub when the reference names none, whatever
 * DOCKER_SERVER_ADDRESS says. The tag and the digest are left out, so that the
 * repository path can be compared with a login limited to a path.
 *
 * @param {string} path Daemon API path including the query string
 * @returns {string|undefined} Registry host with the repository path, or
 *   `undefined` when the request reaches no registry
 */
const getPullRegistryRef = (path) => {
  let imageRef;
  if (path?.startsWith("images/create?")) {
    imageRef = new URLSearchParams(path.slice(path.indexOf("?") + 1))
      .get("fromImage")
      ?.trim();
  } else {
    imageRef = /^distribution\/(.+)\/json$/.exec(path ?? "")?.[1];
  }
  if (!imageRef) {
    return undefined;
  }
  const slashIndex = imageRef.indexOf("/");
  let nameWithTag = imageRef.split("@")[0];
  if (slashIndex === -1) {
    nameWithTag = `${DOCKER_HUB_REGISTRY}/library/${nameWithTag}`;
  } else if (!isImageRegistryComponent(imageRef.slice(0, slashIndex))) {
    nameWithTag = `${DOCKER_HUB_REGISTRY}/${nameWithTag}`;
  }
  const tagIndex = nameWithTag.lastIndexOf(":");
  return tagIndex > nameWithTag.lastIndexOf("/")
    ? nameWithTag.slice(0, tagIndex)
    : nameWithTag;
};

const normalizeRegistryReference = (registry) => {
  const parsedRegistry = parseRegistryReference(registry);
  if (!parsedRegistry?.authority) {
    return undefined;
  }
  return parsedRegistry.path
    ? `${parsedRegistry.authority}${parsedRegistry.path}`
    : parsedRegistry.authority;
};

const registriesMatch = (configuredRegistry, requestedRegistry) => {
  if (!requestedRegistry) {
    return false;
  }
  const normalizedConfiguredRegistry =
    parseRegistryReference(configuredRegistry);
  const normalizedRequestedRegistry = parseRegistryReference(requestedRegistry);
  if (
    !normalizedConfiguredRegistry?.authority ||
    !normalizedRequestedRegistry?.authority
  ) {
    return false;
  }
  const hostMatches =
    normalizedConfiguredRegistry.authority ===
      normalizedRequestedRegistry.authority ||
    (DOCKER_HUB_REGISTRY_ALIASES.has(normalizedConfiguredRegistry.authority) &&
      DOCKER_HUB_REGISTRY_ALIASES.has(normalizedRequestedRegistry.authority));
  if (!hostMatches) {
    return false;
  }
  if (!normalizedConfiguredRegistry.path) {
    return true;
  }
  return (
    normalizedConfiguredRegistry.path === normalizedRequestedRegistry.path ||
    normalizedRequestedRegistry.path.startsWith(
      `${normalizedConfiguredRegistry.path}/`,
    )
  );
};

/**
 * The registry named inside a DOCKER_AUTH_CONFIG value, which is a base64url
 * encoded JSON object. Docker Engine matches the JSON keys without regard to
 * case and uses the last match, so the key is looked up the same way.
 *
 * @param {string} authConfig Value of DOCKER_AUTH_CONFIG
 * @returns {string|undefined} The `serveraddress` of the login, or `undefined`
 *   when the value names none or cannot be decoded
 */
const getAuthConfigRegistry = (authConfig) => {
  try {
    const authPayload = JSON.parse(
      Buffer.from(authConfig, "base64").toString("utf-8"),
    );
    const serverAddress = Object.entries(authPayload).findLast(
      ([key]) => key.toLowerCase() === "serveraddress",
    )?.[1];
    return typeof serverAddress === "string" && serverAddress.trim()
      ? serverAddress
      : undefined;
  } catch (_err) {
    return undefined;
  }
};

// Environment logins already reported as withheld in this run
const reportedWithheldLogins = new Set();
registerRunReset("docker:withheld-logins", () => {
  reportedWithheldLogins.clear();
});

/**
 * Report, once for each environment login in a run, that the login was not
 * sent with a pull because it belongs to another registry.
 *
 * @param {string} source Environment variables that hold the login
 * @param {string} targetRegistry Registry reference of the pull
 */
const reportWithheldLogin = (source, targetRegistry) => {
  if (reportedWithheldLogins.has(source)) {
    return;
  }
  reportedWithheldLogins.add(source);
  reportMessage(
    "CDX1711",
    {
      name: source,
      host:
        parseRegistryReference(targetRegistry)?.authority ??
        "the image registry",
    },
    { ecosystem: "container" },
  );
};

// Should we extract the tar image in non-strict mode
const NON_STRICT_TAR_EXTRACT = ["true", "1"].includes(
  readEnvironmentVariable("NON_STRICT_TAR_EXTRACT"),
);
if (NON_STRICT_TAR_EXTRACT) {
  console.log(
    "Warning: Extracting container images and tar files in non-strict mode could lead to security risks!",
  );
}

let dockerConn;
let isPodman = false;
let isPodmanRootless = true;
let isDockerRootless = false;
// https://github.com/containerd/containerd
let isContainerd = !!readEnvironmentVariable("CONTAINERD_ADDRESS");
const WIN_LOCAL_TLS = "http://localhost:2375";
let isWinLocalTLS = false;
let isNerdctl;
let isColima;

/**
 * WSL Containers CLI (`wslc`), generally available with WSL 3.x. wslc accepts
 * the exact docker CLI invocations cdxgen makes on Windows (`images
 * --format=json`, `pull`, `inspect`, `save -o`), so it serves as a drop-in
 * container CLI on Windows hosts that have WSL but no Docker installation.
 *
 * @see https://learn.microsoft.com/en-us/windows/wsl/wsl-container
 */
const WSLC_CLI = "wslc";
let dockerCliInstalled;
let wslcInstalled;
// wslc reports container session startup failures (missing Virtual Machine
// Platform feature, no nested virtualization when Windows itself is a VM)
// with these markers on stderr.
const WSLC_SESSION_FAILURE_RE =
  /HCS_E_HYPERV_NOT_INSTALLED|Virtual Machine Platform|WSL2 is unable to start/i;
const WSLC_SESSION_FAILURE_HINT =
  "The wslc container session could not start. Ensure the 'Virtual Machine Platform' optional component is enabled by running 'wsl --install --no-distribution' with a subsequent reboot, and that virtualization is enabled in the firmware settings. Nested virtualization is required when Windows itself runs inside a VM.";
const WSLC_ALTERNATIVE_HINT =
  "wslc (WSL Containers) is installed on this host. Set the environment variable DOCKER_CMD=wslc to pull and export Linux images through WSL, for example when Docker Desktop is not running or is switched to Windows containers.";
// Container spec files (compose, Kubernetes manifests) make cdxgen export one
// image after another in the same process, and every image fails the same way
// on a host with a broken container setup. Print each hint and log the CLI
// selection only once per process.
let wslcSessionFailureHintShown = false;
let wslcAlternativeHintShown = false;
let wslcSelectionRecorded = false;

if (
  !readEnvironmentVariable("DOCKER_HOST") &&
  (readEnvironmentVariable("CONTAINERD_ADDRESS") ||
    (readEnvironmentVariable("XDG_RUNTIME_DIR") &&
      safeExistsSync(
        join(
          readEnvironmentVariable("XDG_RUNTIME_DIR"),
          "containerd-rootless",
          "api.sock",
        ),
      )))
) {
  isContainerd = true;
}

// win32.parse() walks the whole string to find the base name, and
// stripAbsolutePath parses once per stripped root, so parsing the full path
// each time is quadratic on names such as "////..." or "/c:c:c:...". The root
// is decided by the leading characters alone and no Windows root is longer
// than MAX_PATH, so only that much of the path needs to be parsed.
const PATH_HEAD_LENGTH = 260;
const parsePathHead = (path) => win32.parse(path.slice(0, PATH_HEAD_LENGTH));

/**
 * Strip absolute path prefixes from a path string, handling both Unix and
 * Windows paths (including UNC and extended-length paths such as //?/C:/).
 * Taken from https://github.com/isaacs/node-tar/blob/main/src/strip-absolute-path.ts
 *
 * @param {string} path The path to strip
 * @returns {string} The path with its absolute root removed
 */
export const stripAbsolutePath = (path) => {
  // This appears to be a most frequent case, so let's return quickly.
  if (path === "/") {
    return "";
  }
  let parsed = parsePathHead(path);
  while (win32.isAbsolute(path) || parsed.root) {
    // windows will think that //x/y/z has a "root" of //x/y/
    // but strip the //?/C:/ off of //?/C:/path
    const root =
      path.charAt(0) === "/" && path.slice(0, 4) !== "//?/" ? "/" : parsed.root;
    path = path.slice(root.length);
    parsed = parsePathHead(path);
  }
  return path;
};

/**
 * Detect colima
 */
export function detectColima() {
  if (isColima) {
    return true;
  }
  if (_platform() === "darwin") {
    const result = safeSpawnSync("colima", ["version"]);
    if (result.status !== 0 || result.error) {
      return false;
    }
    if (result?.stdout?.includes("colima version")) {
      isColima = true;
      console.log(
        "Colima is known to have issues with volume mounts, which might result in incomplete BOM. Use it with caution!",
      );
      if (result?.stdout?.includes("runtime: containerd")) {
        isNerdctl = true;
      }
    }
  }
  return isColima;
}

/**
 * Detect if Rancher desktop is running on a mac.
 */
export function detectRancherDesktop() {
  // Detect Rancher desktop and nerdctl on a mac
  if (_platform() === "darwin") {
    const limaHome = join(
      homedir(),
      "Library",
      "Application Support",
      "rancher-desktop",
      "lima",
    );
    const limactl = join(
      "/Applications",
      "Rancher Desktop.app",
      "Contents",
      "Resources",
      "resources",
      "darwin",
      "lima",
      "bin",
      "limactl",
    );
    // Is Rancher Desktop running
    if (safeExistsSync(limactl) || safeExistsSync(limaHome)) {
      const result = safeSpawnSync("rdctl", ["list-settings"]);
      if (result.status !== 0 || result.error) {
        if (
          isNerdctl === undefined &&
          result.stderr?.includes("connection refused")
        ) {
          reportMessage("CDX1701", {}, { ecosystem: "container" });
          isNerdctl = false;
        }
      } else {
        if (DEBUG_MODE) {
          console.log("Rancher Desktop found!");
        }
        isNerdctl = true;
      }
    }
  }
  return isNerdctl;
}

// Cache the registry auth keys
const registry_auth_keys = {};
const REQUEST_TIMEOUT_SECS = 60000;

// Overall deadlines for container daemon requests. An image pull may take a
// long time for a large image, so it has its own, configurable limit; every
// other daemon request is a lookup or a small change.
const DEFAULT_DOCKER_PULL_TIMEOUT_MS = 30 * 60 * 1000;
const DAEMON_REQUEST_TIMEOUT_MS = 5 * 60 * 1000;

/**
 * The overall deadline for a container daemon image pull, from
 * `CDXGEN_DOCKER_PULL_TIMEOUT_MS`, in milliseconds. Defaults to 30 minutes.
 *
 * @returns {number} Deadline in milliseconds
 */
export function dockerPullTimeoutMs() {
  const configured = Number.parseInt(
    readEnvironmentVariable("CDXGEN_DOCKER_PULL_TIMEOUT_MS") || "",
    10,
  );
  return Number.isFinite(configured) && configured > 0
    ? configured
    : DEFAULT_DOCKER_PULL_TIMEOUT_MS;
}
/**
 * Build a `got` options object for Docker / registry API requests. Resolves
 * authentication headers by consulting (in order) the DOCKER_AUTH_CONFIG
 * environment variable, DOCKER_USER/DOCKER_PASSWORD/DOCKER_EMAIL environment
 * variables, hardcoded tokens in ~/.docker/config.json, credential helpers
 * listed in credHelpers/credsStore, and finally TLS certificate files pointed
 * to by DOCKER_CERT_PATH.
 *
 * Every login is limited to its own registry. A login from the environment
 * belongs to the registry in DOCKER_SERVER_ADDRESS, or to Docker Hub when that
 * is unset; a `serveraddress` inside DOCKER_AUTH_CONFIG takes precedence. A
 * login whose registry is not the requested one is skipped and the next source
 * is consulted.
 *
 * @param {string} [forRegistry] Registry hostname (e.g. "registry-1.docker.io").
 *   Defaults to DOCKER_SERVER_ADDRESS env var or "docker.io".
 * @param {string} [pullRegistryRef] Registry reference of the image being
 *   pulled, from `getPullRegistryRef`. Left out for requests that pull nothing,
 *   which are matched against `forRegistry` and never warn about a skipped login.
 * @returns {Object} Options object suitable for passing to `got`
 */
const getDefaultOptions = (forRegistry, pullRegistryRef) => {
  let authTokenSet = false;
  const credentialSourceEvaluations = [];
  let selectedCredentialSource;
  const noteCredentialSource = (source, outcome, detail = undefined) => {
    credentialSourceEvaluations.push({
      detail,
      outcome,
      source,
    });
    if (outcome === "selected") {
      selectedCredentialSource = source;
    }
  };
  const dockerServerAddress = readEnvironmentVariable("DOCKER_SERVER_ADDRESS");
  const dockerConfig = readEnvironmentVariable("DOCKER_CONFIG");
  const dockerAuthConfig = readEnvironmentVariable("DOCKER_AUTH_CONFIG", {
    sensitive: true,
  });
  const dockerUser = readEnvironmentVariable("DOCKER_USER", {
    sensitive: true,
  });
  const dockerPassword = readEnvironmentVariable("DOCKER_PASSWORD", {
    sensitive: true,
  });
  const dockerEmail = readEnvironmentVariable("DOCKER_EMAIL", {
    sensitive: true,
  });
  const envLoginRegistry = dockerServerAddress || DOCKER_HUB_REGISTRY;
  const requestedRegistryRef =
    pullRegistryRef || forRegistry || envLoginRegistry;
  const requestedHost =
    parseRegistryReference(requestedRegistryRef)?.authority ??
    requestedRegistryRef;
  const opts = {
    enableUnixSockets: true,
    throwHttpErrors: true,
    method: "GET",
    timeout: {
      request: REQUEST_TIMEOUT_SECS,
      socket: REQUEST_TIMEOUT_SECS,
    },
    retry: {
      limit: 3,
      methods: ["GET", "POST", "HEAD"],
      statusCodes: [408, 413, 429, 500, 502, 503, 504, 521, 522, 524],
    },
    hooks: { beforeError: [] },
    mutableDefaults: true,
  };
  const DOCKER_CONFIG = dockerConfig || join(homedir(), ".docker");
  const dockerConfigFile = join(DOCKER_CONFIG, "config.json");
  // Support for private registry
  if (dockerAuthConfig) {
    const authConfigRegistry = getAuthConfigRegistry(dockerAuthConfig);
    if (
      registriesMatch(
        authConfigRegistry ?? envLoginRegistry,
        requestedRegistryRef,
      )
    ) {
      opts.headers = {
        "X-Registry-Auth": dockerAuthConfig,
      };
      authTokenSet = true;
      noteCredentialSource("DOCKER_AUTH_CONFIG", "selected");
    } else {
      noteCredentialSource(
        "DOCKER_AUTH_CONFIG",
        "skipped",
        "login belongs to another registry",
      );
      if (pullRegistryRef) {
        reportWithheldLogin("DOCKER_AUTH_CONFIG", pullRegistryRef);
      }
    }
  } else {
    noteCredentialSource("DOCKER_AUTH_CONFIG", "skipped", "not set");
  }
  if (!authTokenSet) {
    const envLoginSource = "DOCKER_USER/DOCKER_PASSWORD/DOCKER_EMAIL";
    if (!dockerUser || !dockerPassword || !dockerEmail) {
      noteCredentialSource(
        envLoginSource,
        "skipped",
        dockerUser || dockerPassword || dockerEmail
          ? "incomplete environment credentials"
          : "not set",
      );
    } else if (registriesMatch(envLoginRegistry, requestedRegistryRef)) {
      const authPayload = {
        username: dockerUser,
        email: dockerEmail,
        serveraddress: requestedHost,
      };
      if (dockerUser === "<token>") {
        authPayload.IdentityToken = dockerPassword;
      } else {
        authPayload.password = dockerPassword;
      }
      opts.headers = {
        "X-Registry-Auth": toBase64Url(JSON.stringify(authPayload)),
      };
      authTokenSet = true;
      noteCredentialSource(envLoginSource, "selected");
    } else {
      noteCredentialSource(
        envLoginSource,
        "skipped",
        "login belongs to another registry",
      );
      if (pullRegistryRef) {
        reportWithheldLogin(envLoginSource, pullRegistryRef);
      }
    }
  }
  if (!authTokenSet && safeExistsSync(dockerConfigFile)) {
    const configData = readFileSync(dockerConfigFile, "utf-8");
    recordSensitiveFileRead(dockerConfigFile, {
      label: "Docker credential file",
    });
    if (configData) {
      try {
        const configJson = JSON.parse(configData);
        if (configJson.auths) {
          // Check if there are hardcoded tokens
          for (const serverAddress of Object.keys(configJson.auths)) {
            if (!registriesMatch(serverAddress, requestedRegistryRef)) {
              continue;
            }
            if (configJson.auths[serverAddress].auth) {
              // The Docker config stores auth as base64("user:pass").
              // The X-Registry-Auth header expects base64-encoded JSON.
              const decoded = Buffer.from(
                configJson.auths[serverAddress].auth,
                "base64",
              ).toString();
              const sepIdx = decoded.indexOf(":");
              const authPayload = {
                username: decoded.substring(0, sepIdx),
                password: decoded.substring(sepIdx + 1),
                serveraddress: serverAddress,
              };
              opts.headers = {
                "X-Registry-Auth": toBase64Url(JSON.stringify(authPayload)),
              };
              authTokenSet = true;
              noteCredentialSource(
                "docker-config-auth",
                "selected",
                serverAddress,
              );
              break;
            }
            if (configJson.credsStore) {
              const helperAuthToken = getCredsFromHelper(
                configJson.credsStore,
                serverAddress,
              );
              if (helperAuthToken) {
                opts.headers = {
                  "X-Registry-Auth": helperAuthToken,
                };
                authTokenSet = true;
                noteCredentialSource(
                  `docker-credential-helper:${configJson.credsStore}`,
                  "selected",
                  serverAddress,
                );
                break;
              }
            }
          }
        } else if (configJson.credHelpers) {
          // Support for credential helpers
          for (const serverAddress of Object.keys(configJson.credHelpers)) {
            if (!registriesMatch(serverAddress, requestedRegistryRef)) {
              continue;
            }
            if (configJson.credHelpers[serverAddress]) {
              const helperAuthToken = getCredsFromHelper(
                configJson.credHelpers[serverAddress],
                serverAddress,
              );
              if (helperAuthToken) {
                opts.headers = {
                  "X-Registry-Auth": helperAuthToken,
                };
                authTokenSet = true;
                noteCredentialSource(
                  `docker-credential-helper:${configJson.credHelpers[serverAddress]}`,
                  "selected",
                  serverAddress,
                );
                break;
              }
            }
          }
        }
        if (!authTokenSet) {
          noteCredentialSource(
            "docker-config",
            "skipped",
            "no matching config.json auth entry",
          );
        }
      } catch (_err) {
        // pass
        noteCredentialSource("docker-config", "skipped", "config parse failed");
      }
    }
  } else if (!authTokenSet) {
    noteCredentialSource("docker-config", "skipped", "config.json not found");
  }
  const userInfo = _userInfo();
  opts.podmanPrefixUrl = isWin ? "" : "http://unix:/run/podman/podman.sock:";
  opts.podmanRootlessPrefixUrl = isWin
    ? ""
    : `http://unix:/run/user/${userInfo.uid}/podman/podman.sock:`;
  const dockerHost = readEnvironmentVariable("DOCKER_HOST");
  const dockerCertPath = readEnvironmentVariable("DOCKER_CERT_PATH");
  const dockerTlsVerify = readEnvironmentVariable("DOCKER_TLS_VERIFY");
  if (!dockerHost) {
    if (isPodman) {
      opts.prefixUrl = isPodmanRootless
        ? opts.podmanRootlessPrefixUrl
        : opts.podmanPrefixUrl;
    } else {
      if (isWinLocalTLS) {
        opts.prefixUrl = WIN_LOCAL_TLS;
      } else {
        // Named pipes syntax for Windows doesn't work with got
        // See: https://github.com/sindresorhus/got/issues/2178
        /*
        opts.prefixUrl = isWin
          ? "npipe//./pipe/docker_engine:"
          : "unix:/var/run/docker.sock:";
        */
        opts.prefixUrl = isWin
          ? WIN_LOCAL_TLS
          : isDockerRootless
            ? `http://unix:${homedir()}/.docker/run/docker.sock:`
            : "http://unix:/var/run/docker.sock:";
      }
    }
  } else {
    let hostStr = dockerHost;
    if (hostStr.startsWith("unix:///")) {
      hostStr = hostStr.replace("unix:///", "http://unix:/");
      if (hostStr.includes("docker.sock")) {
        hostStr = hostStr.replace("docker.sock", "docker.sock:");
        isDockerRootless = true;
      }
    }
    opts.prefixUrl = hostStr;
    if (dockerCertPath) {
      const dockerCertFile = join(dockerCertPath, "cert.pem");
      const dockerKeyFile = join(dockerCertPath, "key.pem");
      const dockerCertificate = readFileSync(dockerCertFile, "utf8");
      recordSensitiveFileRead(dockerCertFile, {
        label: "Docker client certificate",
      });
      const dockerKey = readFileSync(dockerKeyFile, "utf8");
      recordSensitiveFileRead(dockerKeyFile, {
        label: "Docker client private key",
      });
      opts.https = {
        certificate: dockerCertificate,
        key: dockerKey,
      };
      // Disable tls on empty values
      // From the docker docs: Setting the DOCKER_TLS_VERIFY environment variable to any value other than the empty string is equivalent to setting the --tlsverify flag
      if (dockerTlsVerify === "") {
        opts.https.rejectUnauthorized = false;
        console.log("TLS Verification disabled for", hostStr);
      }
    }
  }

  if (!selectedCredentialSource) {
    noteCredentialSource(
      "anonymous",
      "selected",
      "no credential source resolved",
    );
  }
  const skippedSources = credentialSourceEvaluations
    .filter((entry) => entry.outcome !== "selected")
    .map((entry) =>
      entry.detail ? `${entry.source} (${entry.detail})` : entry.source,
    );
  recordDecisionActivity(`docker-auth:${requestedRegistryRef}`, {
    metadata: {
      decisionType: "credential-source-selection",
      evaluatedSources: credentialSourceEvaluations.map(
        ({ detail, outcome, source }) =>
          detail ? `${source}:${outcome}:${detail}` : `${source}:${outcome}`,
      ),
      selectedSource: selectedCredentialSource,
    },
    reason: `Selected Docker auth source '${selectedCredentialSource}' for ${requestedRegistryRef}. Skipped: ${skippedSources.length ? skippedSources.join(", ") : "none"}.`,
  });

  return opts;
};

/**
 * Establish (or reuse) a `got` client connected to the local Docker or Podman
 * daemon. Tries multiple socket / URL candidates in order: the default Docker
 * socket, the rootless Docker socket, the Windows TCP endpoint, the rootless
 * Podman socket, and the root Podman socket. Sets the module-level flags
 * `isPodman`, `isPodmanRootless`, `isDockerRootless`, and `isWinLocalTLS` as a
 * side-effect. Returns `undefined` when containerd / nerdctl is in use or no
 * daemon could be reached.
 *
 * @param {Object} _options Additional options (currently unused; retained for
 *   backwards compatibility with existing callers)
 * @param {string} [forRegistry] Registry hostname forwarded to `getDefaultOptions`
 * @returns {Promise<Object|undefined>} A daemon connection object bound to the
 *   daemon base URL, or `undefined`
 */
export const getConnection = async (_options, forRegistry) => {
  if (isContainerd || isNerdctl) {
    return undefined;
  }
  if (isDryRun) {
    try {
      getDefaultOptions(forRegistry);
    } catch (error) {
      recordActivity({
        kind: "read",
        reason: `Dry run mode failed while tracing Docker credential inputs: ${error.message}`,
        status: "failed",
        target: error?.path || forRegistry || "container-daemon",
      });
    }
    recordActivity({
      kind: "network",
      reason:
        "Dry run mode blocks container daemon and registry HTTP requests.",
      status: "blocked",
      target: forRegistry || "container-daemon",
    });
    return undefined;
  }
  if (!dockerConn) {
    const defaultOptions = getDefaultOptions(forRegistry);
    const podmanRootlessUrl = defaultOptions.podmanRootlessPrefixUrl;
    const podmanRootUrl = defaultOptions.podmanPrefixUrl;
    // Probe a candidate daemon endpoint. Returns a live connection on success
    // and closes/discards the connection (throwing) on failure so callers can
    // try the next candidate.
    // The connection is shared by every later request, whichever registry it
    // is for, so it carries no registry login of its own: makeRequest()
    // resolves the X-Registry-Auth header for each request.
    const tryConnect = async (prefixUrl, pingPath) => {
      const conn = createDaemonConnection(
        prefixUrl,
        undefined,
        defaultOptions.https,
      );
      try {
        await conn.request(pingPath, { method: "GET" });
        return conn;
      } catch (err) {
        await conn.close();
        throw err;
      }
    };
    try {
      dockerConn = await tryConnect(defaultOptions.prefixUrl, "_ping");
      if (DEBUG_MODE) {
        if (isDockerRootless) {
          console.log("Docker service in rootless mode detected.");
        } else {
          console.log(
            "Docker service in root mode detected. Consider switching to rootless mode to improve security. See https://docs.docker.com/engine/security/rootless/",
          );
        }
      }
    } catch (_err) {
      try {
        dockerConn = await tryConnect(
          `http://unix:${homedir()}/.docker/run/docker.sock:`,
          "_ping",
        );
        isDockerRootless = true;
        if (DEBUG_MODE) {
          console.log("Docker service in rootless mode detected.");
        }
        return dockerConn;
      } catch (_err) {
        // ignore
      }
      try {
        if (isWin) {
          dockerConn = await tryConnect(WIN_LOCAL_TLS, "_ping");
          isWinLocalTLS = true;
          if (DEBUG_MODE) {
            console.log("Docker desktop on Windows detected.");
          }
        } else {
          dockerConn = await tryConnect(podmanRootlessUrl, "libpod/_ping");
          isPodman = true;
          isPodmanRootless = true;
          if (DEBUG_MODE) {
            console.log(
              "Podman in rootless mode detected. Thank you for using podman!",
            );
          }
        }
      } catch (_err) {
        try {
          dockerConn = await tryConnect(podmanRootUrl, "libpod/_ping");
          isPodman = true;
          isPodmanRootless = false;
          console.log(
            "Podman in root mode detected. Consider switching to rootless mode to improve security. See https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md",
          );
        } catch (_err) {
          if (_platform() === "darwin" && !isNerdctl) {
            if (detectRancherDesktop() || detectColima()) {
              return undefined;
            }
            if (isNerdctl === undefined) {
              reportMessage("CDX1701", {}, { ecosystem: "container" });
            }
          } else {
            reportMessage("CDX1701", {}, { ecosystem: "container" });
          }
        }
      }
    }
  }
  return dockerConn;
};

/**
 * Send a single HTTP request to the Docker / Podman daemon via the connection
 * returned by {@link getConnection}. GET requests are parsed as JSON; all other
 * methods receive a Buffer response body.
 *
 * @param {string} path API path relative to the daemon base URL (e.g. "images/ubuntu:latest/json")
 * @param {string} method HTTP method (e.g. "GET", "POST", "DELETE")
 * @param {string} [forRegistry] Registry hostname forwarded to `getDefaultOptions` for auth headers
 * @param {(chunk: Buffer) => void} [onData] Called with the response body as it arrives
 * @returns {Promise<Object|Buffer|undefined>} Parsed JSON object for GET
 *   requests, raw Buffer for other methods, or `undefined` if no client is available
 */
export const makeRequest = async (path, method, forRegistry, onData) => {
  if (isDryRun) {
    recordActivity({
      kind: "network",
      reason:
        "Dry run mode blocks container daemon and registry HTTP requests.",
      status: "blocked",
      target: `${method} ${forRegistry || "container-daemon"}/${path}`,
    });
    return undefined;
  }
  const client = await getConnection({}, forRegistry);
  if (!client) {
    return undefined;
  }
  // The connection is already bound to the correct daemon base URL. Only pass
  // per-request auth headers and the method.
  const defaultOptions = getDefaultOptions(
    forRegistry,
    getPullRegistryRef(path),
  );
  const opts = {
    responseType: method === "GET" ? "json" : "buffer",
    method,
    timeoutMs: String(path).startsWith("images/create")
      ? dockerPullTimeoutMs()
      : DAEMON_REQUEST_TIMEOUT_MS,
    ...(onData ? { onData } : {}),
  };
  if (defaultOptions.headers) {
    opts.headers = defaultOptions.headers;
  }
  return await client.request(path, opts);
};

const IMAGE_TAG_RE = /^[\w][\w.-]{0,127}$/;
const IMAGE_DIGEST_ALGO_RE = /^[a-z0-9]+(?:[.+_-][a-z0-9]+)*$/;
const IMAGE_DIGEST_HEX_RE = /^[a-f0-9]{32,}$/;
const IMAGE_COMPONENT_RE = /^[a-z0-9]+(?:[._-]+[a-z0-9]+)*$/;
const IMAGE_HOST_PORT_RE = /^\d{1,5}$/;
// A single label with a bounded quantifier and no alternation: checking hosts
// label by label keeps the cost linear on hostile inputs, which the equivalent
// whole-host pattern cannot promise (its nested quantifiers backtrack
// exponentially on strings such as "0.0" followed by many repetitions of "0").
const IMAGE_HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Whether the first component of a multi-component image name is read as the
 * registry host rather than as part of the repository path. Container engines
 * decide this from the component alone: a dot, a port, or exactly localhost.
 *
 * @param {string} component First "/"-separated component of an image name
 * @returns {boolean} true when the component names a registry host
 */
const isImageHostComponent = (component) =>
  component.includes(".") ||
  component.includes(":") ||
  component === "localhost";

/**
 * Validate the registry host of an image reference: a dotted name, `localhost`,
 * or a bare name with a numeric port, each label 1-63 characters of letters,
 * digits and inner hyphens.
 *
 * @param {string} host Host component without the trailing slash.
 * @returns {boolean} true when the host is well-formed.
 */
const isValidImageHost = (host) => {
  let name = host;
  let hasPort = false;
  const colonIndex = name.lastIndexOf(":");
  if (colonIndex !== -1) {
    const port = name.slice(colonIndex + 1);
    if (!IMAGE_HOST_PORT_RE.test(port)) {
      return false;
    }
    name = name.slice(0, colonIndex);
    hasPort = true;
  }
  if (name === "localhost") {
    return true;
  }
  if (!name.length || name.length > 253) {
    return false;
  }
  const labels = name.split(".");
  if (labels.length < 2 && !hasPort) {
    return false;
  }
  return labels.every((label) => IMAGE_HOST_LABEL_RE.test(label));
};

/**
 * Decide whether a CLI path argument is a container image reference in the
 * styles the container pipeline documents: name, name:tag, namespace/name,
 * registry/namespace/name:tag, registry:port/..., and any of those with a
 * @digest. Everything that smells like a filesystem path, a URL or a CLI
 * option never matches, so strings such as "c:\Users", "c:/tmp" or
 * "file:///etc" can never reach the container clients: backslashes and
 * schemes are rejected outright, and a drive-letter prefix fails because a
 * lone letter is neither a dotted host nor a host:port, and a tag may not
 * begin with the "/" that follows the colon in "c:/tmp".
 *
 * The check mirrors how the distribution reference grammar detects a registry
 * host: the first component counts as a host only when it carries a dot, a
 * numeric port, or is exactly localhost. Each piece is validated by a linear
 * regex or plain string splitting, and the input is length-capped, so hostile
 * inputs cannot backtrack expensively.
 *
 * @param {string} fullImageName Candidate image reference
 * @returns {boolean} true when the string is a plausible image reference
 */
export const isImageReference = (fullImageName) => {
  if (typeof fullImageName !== "string") {
    return false;
  }
  const ref = fullImageName.trim().toLowerCase();
  if (!ref.length || ref.length > 1024) {
    return false;
  }
  if (
    ref.includes("\\") ||
    ref.includes("://") ||
    ref.startsWith("/") ||
    ref.startsWith("./") ||
    ref.startsWith("../") ||
    ref.startsWith("-") ||
    ref.includes(" ") ||
    /^[a-z]:/.test(ref)
  ) {
    return false;
  }
  let remainder = ref;
  const atIndex = remainder.lastIndexOf("@");
  if (atIndex !== -1) {
    const digest = remainder.slice(atIndex + 1);
    remainder = remainder.slice(0, atIndex);
    if (remainder.includes("@") || !remainder.length) {
      return false;
    }
    const digestColonIndex = digest.indexOf(":");
    if (
      digestColonIndex <= 0 ||
      digestColonIndex === digest.length - 1 ||
      !IMAGE_DIGEST_ALGO_RE.test(digest.slice(0, digestColonIndex)) ||
      !IMAGE_DIGEST_HEX_RE.test(digest.slice(digestColonIndex + 1))
    ) {
      return false;
    }
  }
  const slashIndex = remainder.lastIndexOf("/");
  const colonIndex = remainder.lastIndexOf(":");
  if (colonIndex > slashIndex) {
    const tag = remainder.slice(colonIndex + 1);
    remainder = remainder.slice(0, colonIndex);
    if (!IMAGE_TAG_RE.test(tag)) {
      return false;
    }
  }
  if (!remainder.length) {
    return false;
  }
  const components = remainder.split("/");
  if (components.length > 1) {
    const host = components[0];
    if (isImageHostComponent(host)) {
      if (!isValidImageHost(host)) {
        return false;
      }
      components.shift();
    }
  }
  return components.every(
    (component) =>
      component.length > 0 &&
      component.length <= 255 &&
      IMAGE_COMPONENT_RE.test(component),
  );
};

/**
 * Whether a string can be handed to the container CLI or the daemon API as an
 * image reference. The exact string is checked, not a trimmed copy, so what
 * reaches `pull`, `save` or `inspect` is a well-formed reference and never an
 * option (such as `-o file`), a path or a URL.
 *
 * @param {string} fullImageName Image reference as received
 * @returns {boolean} true when the string is safe to use as an image argument
 */
const isSafeImageReference = (fullImageName) =>
  typeof fullImageName === "string" &&
  fullImageName === fullImageName.trim() &&
  isImageReference(fullImageName);

/** The hosts that serve Docker Hub images, its token service included. */
const DOCKER_HUB_HOSTS = [
  "docker.io",
  "index.docker.io",
  "registry-1.docker.io",
  "registry.hub.docker.com",
  "hub.docker.com",
  "auth.docker.io",
];

/**
 * Tell the policy that the operator asked to have this image scanned, so that
 * its own registry may be asked about it. Not for an image named in a scanned
 * manifest.
 *
 * @param {string} fullImageName Image reference as the operator typed it
 * @param {Object} [policy] The policy of the run
 * @returns {void}
 */
export function addImageScanTarget(
  fullImageName,
  policy = currentPackagePolicy(),
) {
  if (!isSafeImageReference(fullImageName)) {
    return;
  }
  const { registry, repo } = parseImageName(fullImageName);
  if (registry && !DOCKER_HUB_REGISTRY_ALIASES.has(registry)) {
    policy.addScanTarget(repo, registry);
    return;
  }
  // Docker Hub answers for `app` and `library/app` alike.
  const names = repo.includes("/")
    ? [repo, ...(repo.startsWith("library/") ? [repo.slice(8)] : [])]
    : [repo, `library/${repo}`];
  for (const name of names) {
    policy.addScanTarget(name, DOCKER_HUB_HOSTS);
  }
}

/**
 * Whether an image named in a scanned manifest may be asked for at its
 * registry. An internal image that would be pulled from a public registry, or
 * that names no registry, is not followed unless that registry is trusted. On
 * any other registry the name is the address of the image.
 *
 * @param {string} fullImageName Image name from the manifest
 * @returns {boolean}
 */
const mayFollowInternalImage = (fullImageName) => {
  const { registry, repo } = parseImageName(fullImageName);
  const host = registry || DOCKER_HUB_REGISTRY;
  if (registry && !findPublicRegistry(registry.split(":")[0])) {
    return true;
  }
  const parts = repo.split("/");
  const name = parts.pop();
  const namespace = parts.join("/");
  const policy = currentPackagePolicy();
  const identifier = ["docker", "oci"]
    .map((type) => ({ type, namespace, name }))
    .find((candidate) => policy.isInternal(candidate));
  return !identifier || policy.mayLookup(identifier, `https://${host}`);
};

/**
 * Whether an image named in a scanned manifest, such as a docker-compose file
 * or a Kubernetes spec, may be pulled and inventoried. The name comes from the
 * scanned project, so a local archive path would read files outside the
 * allowed paths and a registry outside CDXGEN_ALLOWED_HOSTS would bypass the
 * host allowlist. A well-formed reference such as "opt/app", "backend" or
 * "backup.tar" is also a path relative to the working directory, and createBom
 * looks at the filesystem before it treats its argument as an image, so a name
 * that exists locally is not followed either.
 *
 * @param {string} fullImageName Image name from the manifest
 * @returns {boolean} true when the image may be followed
 */
export const isFollowableManifestImage = (fullImageName) => {
  if (!isSafeImageReference(fullImageName)) {
    return false;
  }
  // The same probe as exportImage: an existing entry below the working
  // directory is a local path, never an image to pull.
  if (safeExistsSync(resolve(fullImageName))) {
    return false;
  }
  if (!mayFollowInternalImage(fullImageName)) {
    return false;
  }
  const allowedHostsEnv = readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS");
  if (!allowedHostsEnv) {
    return true;
  }
  // The registry is read from the exact string the daemon is given, with the
  // daemon's own grammar, so the host checked here is the host pulled from.
  const registry =
    parseImageName(fullImageName).registry || DOCKER_HUB_REGISTRY;
  let registryHost;
  try {
    registryHost = new URL(`https://${registry}`).hostname;
  } catch (_err) {
    return false;
  }
  return isAllowedHttpHost(registryHost, allowedHostsEnv);
};

/**
 * Parse image name
 *
 * docker pull debian
 * docker pull debian:jessie
 * docker pull ubuntu@sha256:45b23dee08af5e43a7fea6c4cf9c25ccf269ee113168c19722f87876677c5cb2
 * docker pull myregistry.local:5000/testing/test-image
 */
export const parseImageName = (fullImageName) => {
  const nameObj = {
    registry: "",
    repo: "",
    tag: "",
    digest: "",
    platform: "",
    group: "",
    name: "",
  };
  if (!fullImageName) {
    return nameObj;
  }
  fullImageName = fullImageName.trim();

  // Extract platform
  if (fullImageName.toLowerCase().startsWith("--platform=")) {
    const tmpName = fullImageName.slice("--platform=".length).split(" ");
    nameObj.platform = tmpName[0].toLowerCase();
    fullImageName = tmpName[1];
  }

  // Extract registry name. The daemon decides which registry a pull reaches,
  // so the first component is read with its grammar before the name is
  // lower-cased: an upper-case letter there marks a host, never a namespace.
  const slashIndex = fullImageName.indexOf("/");
  if (slashIndex !== -1) {
    const firstComponent = fullImageName.slice(0, slashIndex);
    if (isImageRegistryComponent(firstComponent)) {
      nameObj.registry = firstComponent.toLowerCase();
      fullImageName = fullImageName.slice(slashIndex + 1);
    }
  }

  // ensure it's lowercased
  fullImageName = fullImageName.toLowerCase();

  // Extract digest name
  if (fullImageName.includes("@sha256:")) {
    const tmpA = fullImageName.split("@sha256:");
    if (tmpA.length > 1) {
      nameObj.digest = tmpA[tmpA.length - 1];
      fullImageName = fullImageName.replace(`@sha256:${nameObj.digest}`, "");
    }
  }

  // Extract tag name
  if (fullImageName.includes(":")) {
    const tmpA = fullImageName.split(":");
    if (tmpA.length > 1) {
      nameObj.tag = tmpA[tmpA.length - 1];
      fullImageName = fullImageName.replace(`:${nameObj.tag}`, "");
    }
  }

  // The left over string is the repo name
  nameObj.repo = fullImageName;
  nameObj.name = fullImageName;

  // extract group name
  if (fullImageName.includes("/")) {
    const tmpA = fullImageName.split("/");
    if (tmpA.length > 1) {
      nameObj.name = tmpA[tmpA.length - 1];
      nameObj.group = fullImageName.replace(`/${tmpA[tmpA.length - 1]}`, "");
    }
  }

  return nameObj;
};

/**
 * Detect whether the docker CLI binary is installed. `--version` runs without
 * a daemon, so the probe is safe on hosts where Docker is installed but not
 * running. The result is cached for the lifetime of the process.
 *
 * @returns {boolean} true when the docker CLI can be invoked
 */
const isDockerCliInstalled = () => {
  if (dockerCliInstalled === undefined) {
    const result = safeSpawnSync("docker", ["--version"]);
    dockerCliInstalled = !result.error && result.status === 0;
  }
  return dockerCliInstalled;
};

/**
 * Detect whether the WSL Containers CLI (`wslc`) is installed. `wslc version`
 * is answered by the CLI itself without starting a WSL container session, so
 * it succeeds even on hosts where nested virtualization is unavailable.
 * The result is cached for the lifetime of the process.
 *
 * @returns {boolean} true when the wslc CLI can be invoked
 */
const isWslcInstalled = () => {
  if (wslcInstalled === undefined) {
    const result = safeSpawnSync(WSLC_CLI, ["version"]);
    wslcInstalled = !result.error && result.status === 0;
  }
  return wslcInstalled;
};

/**
 * Recognise wslc failures caused by the WSL container session being unable to
 * start, as opposed to image-specific errors such as an unknown repository.
 *
 * @param {string|Buffer} [stderr] wslc command output to inspect
 * @returns {boolean} true when the output points to a session startup failure
 */
const isWslcSessionFailure = (stderr) =>
  !!stderr && WSLC_SESSION_FAILURE_RE.test(Buffer.from(stderr).toString());

/**
 * Recognise the wslc CLI however it is named, since `DOCKER_CMD` may hold
 * `wslc`, `wslc.exe`, or a full path such as `C:\Program Files\WSL\wslc.exe`.
 *
 * @param {string} [cmd] Container CLI command
 * @returns {boolean} true when the command invokes wslc
 */
const isWslcCmd = (cmd) => {
  const cmdName = win32.basename(`${cmd || ""}`).toLowerCase();
  return cmdName === WSLC_CLI || cmdName === `${WSLC_CLI}.exe`;
};

/**
 * Print the wslc session-failure hint once per process. Every wslc invocation
 * fails the same way when the WSL container session cannot start, so repeating
 * the hint for each image would only add noise.
 */
const printWslcSessionFailureHint = () => {
  if (!wslcSessionFailureHintShown) {
    wslcSessionFailureHintShown = true;
    console.log(WSLC_SESSION_FAILURE_HINT);
  }
};

/**
 * Point at wslc when the auto-selected docker CLI could not provide an image on
 * a Windows host that also has wslc. cdxgen never switches to wslc on its own
 * here: wslc keeps its own image store, so a silent switch could scan a
 * registry image instead of a locally built image with the same name.
 *
 * @param {string} dockerCmd Container CLI that failed
 */
const suggestWslcAlternative = (dockerCmd) => {
  if (
    wslcAlternativeHintShown ||
    !isWin ||
    dockerCmd !== "docker" ||
    readEnvironmentVariable("DOCKER_CMD")?.trim() ||
    !isWslcInstalled()
  ) {
    return;
  }
  wslcAlternativeHintShown = true;
  console.log(WSLC_ALTERNATIVE_HINT);
};

/**
 * Prefer cli on windows, nerdctl on mac, or when using tcp/ssh based host.
 * On Windows, fall back to wslc (WSL Containers) when the docker CLI is not
 * installed, so OCI image scans work on hosts that only have WSL.
 *
 * @returns {string} Container CLI command to invoke
 */
export const getContainerCliCmd = () => {
  const configuredCli = readEnvironmentVariable("DOCKER_CMD")?.trim();
  if (configuredCli) {
    return configuredCli;
  }
  detectRancherDesktop() || detectColima();
  if (isNerdctl) {
    return "nerdctl";
  }
  if (isWin && !isDockerCliInstalled() && isWslcInstalled()) {
    if (!wslcSelectionRecorded) {
      wslcSelectionRecorded = true;
      recordDecisionActivity(`container-cli:${WSLC_CLI}`, {
        metadata: {
          decisionType: "container-cli-selection",
          evaluatedClis: ["docker:not-installed", `${WSLC_CLI}:installed`],
          selectedCli: WSLC_CLI,
        },
        reason:
          "Selected wslc (WSL Containers) for image operations because the docker CLI is not installed.",
      });
      if (DEBUG_MODE) {
        console.log(
          "Using wslc (WSL Containers) as the container CLI since docker was not found.",
        );
      }
    }
    return WSLC_CLI;
  }
  return "docker";
};

const needsCliFallback = () => {
  if (
    ["true", "1"].includes(readEnvironmentVariable("DOCKER_USE_CLI")) ||
    readEnvironmentVariable("DOCKER_CMD")?.trim() ||
    (_platform() === "darwin" && (detectRancherDesktop() || detectColima()))
  ) {
    return true;
  }
  return (
    isWin ||
    (readEnvironmentVariable("DOCKER_HOST") &&
      (readEnvironmentVariable("DOCKER_HOST").startsWith("tcp://") ||
        readEnvironmentVariable("DOCKER_HOST").startsWith("ssh://")))
  );
};

/** The ID of an image, or the start of one, as `docker images` prints it. */
const IMAGE_ID_RE = /^[a-f0-9]{4,64}$/;
const FULL_IMAGE_ID_RE = /^(?:sha256:)?[a-f0-9]{64}$/;

/**
 * Whether a name without a tag is the ID of the image it was resolved to, and
 * not a repository whose name happens to be hexadecimal.
 *
 * @param {string} imageName Image name as given
 * @param {Object} [localData] Inspect data the name was resolved to
 * @returns {boolean} true when the name is an image ID
 */
const isIdOfImage = (imageName, localData) =>
  IMAGE_ID_RE.test(imageName) &&
  typeof localData?.Id === "string" &&
  localData.Id.replace("sha256:", "").startsWith(imageName);

const isFailedCommand = (result) => result.status !== 0 || !!result.error;

/**
 * Read the output of `image inspect`.
 *
 * @param {Object} result Result of the command
 * @returns {{data: Object|undefined}|undefined} The first image, which is
 *   undefined when the list is empty, or undefined without readable output
 */
const readCliInspect = (result) => {
  if (isFailedCommand(result) || !result.stdout) {
    return undefined;
  }
  try {
    const data = JSON.parse(Buffer.from(result.stdout).toString());
    return { data: Array.isArray(data) ? data[0] : data };
  } catch (_err) {
    return undefined;
  }
};

/**
 * Ask the daemon about an image under each of its names, until one is found.
 *
 * @param {string[]} imageNames Names to try in order
 * @param {string} registry Registry of the image
 * @returns {Promise<{data: Object|undefined}|undefined>} The inspect data, which
 *   is undefined when no daemon answers, or undefined when no name is known
 */
const inspectDaemonImage = async (imageNames, registry) => {
  for (const imageName of new Set(imageNames)) {
    if (DEBUG_MODE) {
      console.log(`Looking for the local image ${imageName}`);
    }
    try {
      return {
        data: await makeRequest(`images/${imageName}/json`, "GET", registry),
      };
    } catch (_err) {
      // try the next name
    }
  }
  return undefined;
};

/**
 * The daemon API path that pulls an image.
 *
 * @param {string} imageName Image reference
 * @param {string} [platform] Platform to pull instead of the daemon's own
 * @returns {string} Path with its query
 */
const pullPath = (imageName, platform) =>
  `images/create?fromImage=${imageName}${platform ? `&platform=${encodeURIComponent(platform)}` : ""}`;

const isPlatformMissingInRegistry = (text) =>
  !!text &&
  (text.includes("no match for platform in manifest") ||
    text.includes("Error choosing an image from manifest list"));

/**
 * The platforms a registry offers for an image, as the daemon reports them.
 *
 * @param {string} imageName Image reference
 * @param {string} registry Registry of the image
 * @returns {Promise<Object[]>} Platforms, or an empty list when they cannot be
 *   looked up
 */
const listRegistryPlatforms = async (imageName, registry) => {
  try {
    const data = await makeRequest(
      `distribution/${imageName}/json`,
      "GET",
      registry,
    );
    return (Array.isArray(data?.Platforms) ? data.Platforms : [])
      .map((entry) =>
        toImagePlatform(entry?.os, entry?.architecture, entry?.variant),
      )
      .filter(Boolean);
  } catch (_err) {
    return [];
  }
};

/**
 * Report that an image does not exist for the platform it was wanted for.
 *
 * @param {string} imageName Image reference or archive path
 * @param {string} platform Platform that was wanted
 * @param {string} command Command that works instead
 */
const reportPlatformUnavailable = (imageName, platform, command) => {
  reportMessage(
    "CDX1713",
    { name: imageName, platform, command },
    { ecosystem: "container", subject: imageName },
  );
};

/**
 * Report that the local copy of an image cannot be used for any platform.
 *
 * @param {string} imageName Image reference or archive path
 * @param {string} command Command that gets a usable copy
 */
const reportNoCompletePlatform = (imageName, command) => {
  reportMessage(
    "CDX1712",
    { name: imageName, command },
    { ecosystem: "container", subject: imageName },
  );
};

const pullCommand = (imageName, platform, containerCmd = "docker") =>
  `${containerCmd} pull --platform ${formatImagePlatform(platform)} ${imageName}`;

const scanCommand = (imageName, platform) =>
  `cdxgen -t docker --platform ${formatImagePlatform(platform)} ${imageName}`;

/**
 * Explain a pull that failed because the image does not exist for a platform,
 * with one that the registry offers.
 *
 * @param {string} imageName Image reference
 * @param {string} registry Registry of the image
 * @param {string} [platform] Platform of the pull, this host's when left out
 * @returns {Promise<boolean>} false when the offered platforms are unknown
 */
const reportOfferedPlatform = async (imageName, registry, platform) => {
  const offered = pickImagePlatform(
    await listRegistryPlatforms(imageName, registry),
  );
  if (!offered) {
    return false;
  }
  reportPlatformUnavailable(
    imageName,
    platform || `linux/${hostImageArchitecture()}`,
    scanCommand(imageName, offered),
  );
  return true;
};

/**
 * Read the platform option of a scan. An unusable value is reported.
 *
 * @param {Object} [options] CLI options
 * @returns {{platform: Object|undefined}|undefined} The platform the user asked
 *   for, if any, or undefined when the value is not a platform
 */
const readPlatformOption = (options) => {
  const value = options?.platform;
  if (value === undefined || value === null || value === "") {
    return { platform: undefined };
  }
  const platform = parseImagePlatform(value);
  if (platform) {
    return { platform };
  }
  reportMessage(
    "CDX1714",
    { name: `${value}` },
    { ecosystem: "container", subject: `${value}` },
  );
  return undefined;
};

/**
 * Method to get image to the local registry by pulling from the remote if required
 *
 * @param {string} fullImageName Image reference
 * @param {string} [platform] Platform to pull when the image is not there yet,
 *   such as `linux/amd64`. Defaults to the one the container engine chooses
 * @returns {Promise<Object|undefined>} Inspect data of the image
 */
export const getImage = async (fullImageName, platform) => {
  if (!isSafeImageReference(fullImageName)) {
    reportMessage(
      "CDX1704",
      { name: fullImageName },
      { ecosystem: "container", subject: fullImageName },
    );
    return undefined;
  }
  const platformOption = readPlatformOption({ platform });
  if (!platformOption) {
    return undefined;
  }
  platform = platformOption.platform
    ? formatImagePlatform(platformOption.platform)
    : undefined;
  let pullData;
  const givenName = fullImageName;
  const { registry, repo, tag, digest } = parseImageName(fullImageName);
  // The Docker Hub prefix may only be dropped while the rest is still a Docker
  // Hub name. docker.io/registry.example/app without its prefix is an image on
  // registry.example, a host that no check of the given name has seen.
  const repoNamesRegistry =
    repo.includes("/") && isImageHostComponent(repo.split("/")[0]);
  const isHubName =
    !registry || (registry === DOCKER_HUB_REGISTRY && !repoNamesRegistry);
  // A digest is never replaced with a tag, which may have moved since.
  const repoWithTag =
    !isHubName || digest !== "" ? fullImageName : `${repo}:${tag || "latest"}`;
  // Fetch only the latest tag if none is specified
  if (tag === "" && digest === "") {
    fullImageName = `${fullImageName}:latest`;
  }
  // A name alone is the latest tag or an image ID. With another tag, a digest
  // or a registry, the repository alone would name a different image.
  const localNames = [
    repoWithTag,
    ...(isHubName && digest === "" && (tag === "" || tag === "latest")
      ? [repo]
      : []),
    fullImageName,
  ];
  if (isContainerd && !needsCliFallback()) {
    reportMessage("CDX1710", {}, { ecosystem: "container" });
    return undefined;
  }
  let dockerCmd;
  if (needsCliFallback()) {
    dockerCmd = getContainerCliCmd();
    // The local image is checked with the reference itself. `image inspect`
    // resolves the reference exactly as the pull below would, so a fully
    // qualified docker.io/library/... name and a digest reference both find
    // a local image. The `images` listing compared Repository:Tag strings
    // and missed both. docker, podman, nerdctl and wslc all implement
    // `image inspect`.
    if (IMAGE_ID_RE.test(givenName)) {
      const found = readCliInspect(
        safeSpawnSync(dockerCmd, ["image", "inspect", givenName]),
      );
      if (isIdOfImage(givenName, found?.data)) {
        return found.data;
      }
    }
    let inspectResult = safeSpawnSync(dockerCmd, [
      "image",
      "inspect",
      fullImageName,
    ]);
    if (inspectResult.status !== 0 || inspectResult.error) {
      const pull = startWait({
        id: "container-image-pull",
        label: `Pulling ${fullImageName} with ${basename(dockerCmd)}`,
        hint: `Still pulling. Run ${basename(dockerCmd)} pull yourself to watch its progress, or scan a saved image archive.`,
      });
      const pullResult = safeSpawnSync(dockerCmd, [
        "pull",
        ...(platform ? ["--platform", platform] : []),
        fullImageName,
      ]);
      pull.finish();
      if (pullResult.status !== 0 || pullResult.error) {
        if (isWslcCmd(dockerCmd) && isWslcSessionFailure(pullResult.stderr)) {
          // wslc runs Docker Engine inside its own VM, so its errors may
          // mention a docker daemon; the hints for Docker Desktop do not apply.
          printWslcSessionFailureHint();
        } else if ((isWslcCmd(dockerCmd) || DEBUG_MODE) && pullResult.stderr) {
          // wslc has no daemon to fall back on, so its error is the only
          // explanation there is.
          console.log(redactPackageManagerOutput(pullResult.stderr));
        }
      }
      inspectResult = safeSpawnSync(dockerCmd, [
        "image",
        "inspect",
        fullImageName,
      ]);
    }
    if (inspectResult.status !== 0 || inspectResult.error) {
      if (DEBUG_MODE && inspectResult.stderr) {
        console.log(redactPackageManagerOutput(inspectResult.stderr));
      }
      suggestWslcAlternative(dockerCmd);
      // Continue with the daemon client when the CLI fallback is unavailable
      // or unable to inspect the image.
    } else {
      const found = readCliInspect(inspectResult);
      if (found) {
        return found.data ?? inspectOtherPlatforms(dockerCmd, fullImageName);
      }
    }
    // wslc has no daemon API, and exportImage saves the image through wslc
    // again. A Docker daemon could only offer an image that wslc cannot
    // export, and probing it warns about Docker Desktop on hosts without it.
    if (isWslcCmd(dockerCmd)) {
      reportImagePullFailure(fullImageName, dockerCmd);
      return undefined;
    }
  }
  let inspected = await inspectDaemonImage(localNames, registry);
  if (!inspected) {
    if (DEBUG_MODE) {
      console.log(
        `Trying to pull the image ${fullImageName} from registry. This might take a while ...`,
      );
    }
    // If the data is not available locally
    const pull = showImagePull(fullImageName);
    try {
      pullData = await makeRequest(
        pullPath(fullImageName, platform),
        "POST",
        registry,
        pull.push,
      );
      if (isPlatformMissingInRegistry(pullData)) {
        pull.finish();
        if (await reportOfferedPlatform(fullImageName, registry, platform)) {
          return undefined;
        }
        reportMessage(
          "CDX1710",
          {},
          { ecosystem: "container", subject: fullImageName },
        );
        return undefined;
      }
    } catch (err) {
      if (
        isPlatformMissingInRegistry(err?.reason) &&
        (await reportOfferedPlatform(fullImageName, registry, platform))
      ) {
        pull.finish();
        return undefined;
      }
      if (err?.name === "TimeoutError") {
        pull.finish();
        reportMessage(
          "CDX1703",
          { name: fullImageName },
          { ecosystem: "container", subject: fullImageName },
        );
        return undefined;
      }
      try {
        if (DEBUG_MODE) {
          console.log(`Re-trying the pull with the name ${repoWithTag}.`);
        }
        await makeRequest(
          pullPath(repoWithTag, platform),
          "POST",
          registry,
          pull.push,
        );
      } catch (_err) {
        // continue regardless of error
      }
    }
    pull.finish();
    inspected = await inspectDaemonImage(localNames, registry);
  }
  const localData = inspected?.data;
  if (!localData) {
    reportImagePullFailure(fullImageName, dockerCmd);
  }
  return localData;
};

/**
 * Pull one platform of an image that is there for another one. The caller looks
 * at the image store afterwards, so a failed pull needs no answer here.
 *
 * @param {string} imageName Image reference
 * @param {Object} platform Platform to pull
 * @param {string} registry Registry of the image
 */
const pullImagePlatform = async (imageName, platform, registry) => {
  const pull = showImagePull(imageName);
  try {
    await makeRequest(
      pullPath(imageName, formatImagePlatform(platform)),
      "POST",
      registry,
      pull.push,
    );
  } catch (err) {
    if (DEBUG_MODE) {
      console.log(`The pull of ${imageName} failed: ${err.message}`);
    }
  }
  pull.finish();
};

/**
 * Explain that an image could not be pulled and how to pull it manually.
 *
 * @param {string} fullImageName Image that could not be pulled
 * @param {string} [dockerCmd] Container CLI used for the attempt, if any
 */
const reportImagePullFailure = (fullImageName, dockerCmd) => {
  reportMessage(
    "CDX1702",
    { name: fullImageName },
    { ecosystem: "container", subject: fullImageName },
  );
  console.log(
    `Try manually pulling this image using ${dockerCmd || (isPodman ? "podman" : "docker")} pull ${fullImageName}`,
  );
};

/**
 * Look for an image that `image inspect` lists nothing for, as nerdctl does
 * when the content for the host's platform is missing.
 *
 * @param {string} dockerCmd Container CLI
 * @param {string} imageName Image reference
 * @returns {Object|undefined} Inspect data of the first platform found
 */
const inspectOtherPlatforms = (dockerCmd, imageName) => {
  for (const platform of commonImagePlatforms()) {
    const result = safeSpawnSync(dockerCmd, [
      "image",
      "inspect",
      "--platform",
      formatImagePlatform(platform),
      imageName,
    ]);
    const data = readCliInspect(result)?.data;
    if (data) {
      return data;
    }
    if (isPlatformOptionUnsupported(result)) {
      break;
    }
  }
  return undefined;
};

/**
 * @typedef {{ path: string }} TarReadEntryLike
 */

/**
 * Warnings such as TAR_ENTRY_INFO are treated as errors in strict mode. While this is mostly desired, we can relax this
 * requirement for one particular warning related to absolute paths.
 * This callback function checks for absolute paths in the entry read from the archive and strips them using a custom
 * method.
 *
 * @param {TarReadEntryLike} entry ReadEntry object from node-tar
 */
function handleAbsolutePath(entry) {
  if (entry.path === "/" || win32.isAbsolute(entry.path)) {
    entry.path = stripAbsolutePath(entry.path);
  }
}

// No file system accepts a longer path (PATH_MAX is 4096 on Linux), while a pax
// header or GNU long name can carry a 1 MiB entry name. node-tar strips roots
// with the same loop as stripAbsolutePath, so such names are dropped before
// either of them runs.
const MAX_TAR_ENTRY_PATH_LENGTH = 4096;

/**
 * Filter out problematic files, paths, and devices during tar extraction.
 * Hard-link entries are not extracted either, but a caller that passes
 * `hardLinks` has them recorded there, so that materializeHardLinks can create
 * them once the files they name are out.
 *
 * @param {string} path Entry path as it is extracted
 * @param {Object} entry ReadEntry object from node-tar
 * @param {Map<string, string>} [hardLinks] Collector for the hard-link
 *   entries of the archive being extracted, keyed by normalised entry path
 *   with the link target as value. A later entry for the same path replaces
 *   the recorded link, as it would on disk.
 * @returns {boolean} false when the entry must not be extracted
 */
function tarFilter(path, entry, hardLinks) {
  if (path.length > MAX_TAR_ENTRY_PATH_LENGTH) {
    return false;
  }
  const name = basename(path);
  if (name.startsWith(".wh.")) {
    return false;
  }
  if (isMediaFile(name)) {
    return false;
  }
  // A path that climbs out of the directory goes to node-tar, which refuses it
  // and stops.
  const parts = safeEntrySegments(path);
  if (parts && isExcludedImagePath(parts)) {
    return false;
  }
  if (hardLinks && parts) {
    const entryPath = parts.join("/");
    if (entry.type === "Link") {
      hardLinks.set(entryPath, String(entry.linkpath ?? ""));
    } else {
      hardLinks.delete(entryPath);
    }
  }
  return !EXTRACT_EXCLUDE_TYPES.has(entry.type);
}

/**
 * Suppress low-signal tar warnings (TAR_ENTRY_INFO, TAR_LONGLINK) that are
 * expected when extracting container image layers. All other warning codes are
 * logged when DEBUG_MODE is enabled.
 *
 * @param {string} code Tar warning code (e.g. "TAR_ENTRY_INFO")
 * @param {string} message Human-readable warning message
 */
function handleTarWarning(code, message) {
  if (code === "TAR_ENTRY_INFO" || code === "TAR_LONGLINK") {
    return;
  }
  if (DEBUG_MODE) {
    console.log(code, message);
  }
}

/**
 * Create the recorded hard links of one extracted layer.
 *
 * node-tar is not left to do it, because it would follow what the archive says.
 * Here both names are resolved below the extraction root, through real
 * directories only, and the target has to be a regular file that was extracted
 * there. A target that was left out, such as etc/shadow, therefore stays out
 * under its other name too. This runs when the whole layer is out, so a target
 * that comes later in the archive is found as well.
 *
 * The result is a hard link, as in the image, so the many links of a pnpm store
 * take no space. Where the file system has none, the content is copied and
 * charged to the budget.
 *
 * @param {Map<string, string>} hardLinks Link entries recorded by tarFilter,
 *   entry path to link target
 * @param {string} rootDir Directory the layer was extracted into
 * @param {ExtractBudget} budget Budget the copied bytes are charged to
 */
const materializeHardLinks = (hardLinks, rootDir, budget) => {
  // No link is created below by anything but this loop, and it creates no
  // symbolic ones, so a directory that was real once stays real.
  const realDirs = new Map();
  const realDir = (parts) => {
    const key = parts.join("/");
    if (!realDirs.get(key)) {
      realDirs.set(key, resolveRealDir(rootDir, parts));
    }
    return realDirs.get(key);
  };
  for (const [linkPath, linkTarget] of hardLinks) {
    const linkParts = safeEntrySegments(linkPath);
    const targetParts = safeEntrySegments(linkTarget);
    if (!linkParts?.length) {
      continue;
    }
    try {
      const targetDir = targetParts?.length
        ? realDir(targetParts.slice(0, -1))
        : undefined;
      const sourcePath = targetDir && join(targetDir, targetParts.at(-1));
      const source =
        sourcePath && lstatSync(sourcePath, { throwIfNoEntry: false });
      const destPath = join(rootDir, ...linkParts);
      let destDir = realDir(linkParts.slice(0, -1));
      const existing =
        destDir && lstatSync(destPath, { throwIfNoEntry: false });
      if (existing) {
        if (source && sameFile(source, existing)) {
          continue;
        }
        // The layer replaces what an earlier one has at this path, also when
        // the new content is not available.
        if (existing.isDirectory()) {
          rmdirSync(destPath);
        } else {
          unlinkSync(destPath);
        }
      }
      if (!source?.isFile()) {
        continue;
      }
      destDir ??= makeRealDir(rootDir, linkParts.slice(0, -1));
      if (!destDir) {
        continue;
      }
      try {
        linkSync(sourcePath, destPath);
      } catch (_err) {
        budget.usedBytes += source.size;
        if (budget.usedBytes > budget.maxBytes) {
          return;
        }
        copyFileSync(sourcePath, destPath, constants.COPYFILE_EXCL);
      }
    } catch (err) {
      if (DEBUG_MODE) {
        console.log(
          `Could not reconstruct the hard link ${linkPath}: ${err.message}`,
        );
      }
    }
  }
};

const sameFile = (a, b) => a.ino !== 0 && a.ino === b.ino && a.dev === b.dev;

/**
 * Create a directory below rootDir, going through real directories only.
 *
 * @param {string} rootDir Extraction root
 * @param {string[]} parts Directory segments below the root
 * @returns {string|undefined} The directory path, or undefined when a link or
 *   a file is in the way
 */
const makeRealDir = (rootDir, parts) => {
  let existing = parts.length;
  while (
    existing > 0 &&
    !lstatSync(join(rootDir, ...parts.slice(0, existing)), {
      throwIfNoEntry: false,
    })
  ) {
    existing -= 1;
  }
  if (!resolveRealDir(rootDir, parts.slice(0, existing))) {
    return undefined;
  }
  const dir = join(rootDir, ...parts);
  safeMkdirSync(dir, { recursive: true });
  return dir;
};

// Directories of an image that are left out, from the root of the image. The
// runtime mounts its own dev, proc and sys there, and the others hold nothing a
// scan reads. A directory of the same name anywhere else, such as
// golang.org/x/sys, belongs to an application and is extracted. CA-store
// directories are not listed, because a CBOM inventories the certificate files
// in them.
const EXTRACT_EXCLUDE_ROOT_DIRS = new Set(["dev", "proc", "sys", "logs"]);
const EXTRACT_EXCLUDE_DIRS = [
  "root/.dotnet",
  "root/.gnupg",
  "usr/share/i18n",
  "usr/share/icons",
  "usr/share/licenses/device-mapper-libs",
  "usr/share/man",
  "usr/share/zoneinfo",
];
// Accounts and machine identity are never needed. Below another directory, such
// as the usr/etc of an ostree image or an unpacked root filesystem, only the
// exact files and their backups are meant.
const EXTRACT_EXCLUDE_FILES =
  /^(?:etc\/(?:g?shadow|passwd|machine-id)|usr\/lib64\/libdevmapper\.so)|\/etc\/(?:g?shadow|passwd|machine-id)[-~]?$/;
const DOC_DIR = "usr/share/doc";

/**
 * Whether a path of an image is one that is never extracted.
 *
 * Of the documentation only the copyright file of each package is taken, which
 * states the licences of a Debian package.
 *
 * @param {string[]} parts Path segments below the root of the image
 * @returns {boolean} true when the path must not be extracted
 */
const isExcludedImagePath = (parts) => {
  const path = parts.join("/");
  if (path === DOC_DIR || path.startsWith(`${DOC_DIR}/`)) {
    return parts.length !== 5 || parts[4] !== "copyright";
  }
  return (
    EXTRACT_EXCLUDE_ROOT_DIRS.has(parts[0]) ||
    EXTRACT_EXCLUDE_DIRS.some(
      (dir) => path === dir || path.startsWith(`${dir}/`),
    ) ||
    EXTRACT_EXCLUDE_FILES.test(path)
  );
};

/**
 * Whether a file of an image is left out of the extraction but hashed, so that
 * the SBOM can list it.
 *
 * @param {string[]} parts Path segments below the root of the image
 * @returns {boolean} true for media files and for the excluded ones below /usr
 */
const isHashedInLayer = (parts) => {
  const excluded = isExcludedImagePath(parts);
  return (
    (excluded ? parts[0] === "usr" : isMediaFile(parts.at(-1))) &&
    !parts.at(-1).startsWith(WHITEOUT_PREFIX) &&
    !isSecretImageFile(parts.join("/"), true)
  );
};

// These entry types are known to cause extract errors. The names are the
// ones node-tar's header parser assigns (types.js in the tar package):
// symlinks ("SymbolicLink") are how CA-store hash-named entries appear. Hard
// links ("Link") are created by materializeHardLinks instead.
const EXTRACT_EXCLUDE_TYPES = new Set([
  "BlockDevice",
  "CharacterDevice",
  "FIFO",
  "ContinuationFile",
  "TapeVolumeHeader",
  "SymbolicLink",
  "Link",
]);

// node-tar stops an archive that unpacks to more than 1000 times its packed
// size. A layer that holds a large file of zeros goes past that, so the image
// extraction budget is what bounds the unpacked size instead.
const IMAGE_DECOMPRESSION_RATIO = Number.POSITIVE_INFINITY;

// An image may unpack to this many times the size cdxgen was given it in, and
// a small image to this many bytes whatever its size. Ordinary images unpack
// to a few times their size.
const MAX_IMAGE_EXPAND_RATIO = 100;
const MIN_IMAGE_EXPAND_BYTES = 1024 ** 3;

// What a tar entry counts for on top of its content, so that an archive of
// nothing but empty files and directories runs out as well.
const TAR_ENTRY_OVERHEAD_BYTES = 4096;

/**
 * @typedef {{ maxBytes: number, usedBytes: number }} ExtractBudget
 */

/**
 * Create the budget that every tar extraction belonging to one image draws
 * on. node-tar stops a compressed stream that inflates to more than 1000
 * times its size, but an image is untrusted input made of compressed streams
 * within compressed streams (the archive, then its layers), whose ratios
 * multiply. CDXGEN_MAX_IMAGE_EXTRACT_BYTES replaces the computed limit.
 *
 * @param {number} sourceBytes Size of the image as cdxgen was given it
 * @returns {ExtractBudget} Budget to pass to `extractTar` and `extractFromManifest`
 */
const createExtractBudget = (sourceBytes) => {
  const configuredBytes = Number.parseInt(
    readEnvironmentVariable("CDXGEN_MAX_IMAGE_EXTRACT_BYTES"),
    10,
  );
  return {
    maxBytes:
      configuredBytes > 0
        ? configuredBytes
        : Math.max(
            MIN_IMAGE_EXPAND_BYTES,
            MAX_IMAGE_EXPAND_RATIO * sourceBytes,
          ),
    usedBytes: 0,
  };
};

/**
 * Charge a tar entry to an extraction budget before any of it is written. An
 * entry takes up its content in whole 512 byte blocks of the tar stream.
 *
 * @param {ExtractBudget} budget Budget of the image the entry belongs to
 * @param {{ size: number }} entry ReadEntry object from node-tar
 * @throws {Error} With the code `TAR_ABORT` once the image has used its budget
 *   up, which stops the extraction or listing the entry belongs to
 */
const chargeExtractBudget = (budget, entry) => {
  budget.usedBytes +=
    TAR_ENTRY_OVERHEAD_BYTES + 512 * Math.ceil(entry.size / 512);
  if (budget.usedBytes > budget.maxBytes) {
    throw Object.assign(
      new Error(
        `the image unpacks to more than ${budget.maxBytes} bytes. Set CDXGEN_MAX_IMAGE_EXTRACT_BYTES to raise this limit.`,
      ),
      { code: "TAR_ABORT", tarCode: "TAR_ABORT" },
    );
  }
};

// The daemon does not say how large an exported image is, so only the bytes
// received and the rate are shown.
function countImageBytes(source, imageName) {
  const startedAt = Date.now();
  let received = 0;
  let wait;
  const counter = new Transform({
    transform(chunk, _encoding, callback) {
      received += chunk.length;
      wait ??= startWait({
        id: "container-image-export",
        label: `Exporting ${imageName}`,
      });
      const seconds = Math.max(1, (Date.now() - startedAt) / 1000);
      wait.update({
        done: received,
        unit: "bytes",
        countText: `${formatBytes(received)}, ${formatBytes(received / seconds)}/s`,
      });
      callback(null, chunk);
    },
  });
  pipeline(source, counter, () => {
    wait?.finish(received ? formatBytes(received) : undefined);
  });
  return counter;
}

/**
 * Extract the image tar stream of the container daemon into a directory, and
 * close the stream whether or not the extraction succeeds.
 *
 * @param {import("node:stream").Readable} source Image tar stream
 * @param {string} dir Destination directory to extract into
 * @param {Object} [extraOptions] Options for node-tar on top of the defaults
 */
const extractImageStream = async (source, dir, extraOptions) => {
  try {
    await x({
      input: source,
      maxDecompressionRatio: IMAGE_DECOMPRESSION_RATIO,
      preserveOwner: false,
      noMtime: true,
      strict: !NON_STRICT_TAR_EXTRACT,
      cwd: dir,
      onwarn: handleTarWarning,
      onEntry: handleAbsolutePath,
      filter: tarFilter,
      ...extraOptions,
    });
  } finally {
    source.destroy();
  }
};

/**
 * Extract a container image tar archive into a destination directory.
 * Applies path sanitisation, ownership/permission preservation settings, and
 * an entry filter to skip problematic files and device nodes. Handles common
 * tar errors gracefully, logging only unexpected ones.
 *
 * @param {string} fullImageName Path to the source tar archive
 * @param {string} dir Destination directory to extract into
 * @param {Object} options CLI options (uses `options.failOnError`)
 * @param {ExtractBudget} [budget] Budget of the image the archive belongs to.
 *   Defaults to one derived from the size of the archive
 * @returns {Promise<boolean>} `true` on success, `false` when the archive is
 *   empty or a non-fatal error was encountered
 */
export const extractTar = async (fullImageName, dir, options, budget) => {
  // An earlier archive of the image used the budget up. Nothing more is written.
  if (budget && budget.usedBytes > budget.maxBytes) {
    return false;
  }
  try {
    return await safeExtractArchive(
      fullImageName,
      dir,
      async () => {
        const extractBudget =
          budget ?? createExtractBudget(statSync(fullImageName).size);
        // Link entries the filter drops are recorded here and rebuilt once
        // the whole layer is out.
        const hardLinks = new Map();
        await x({
          input: createReadStream(fullImageName),
          maxDecompressionRatio: IMAGE_DECOMPRESSION_RATIO,
          preserveOwner: false,
          noMtime: true,
          strict: !NON_STRICT_TAR_EXTRACT,
          cwd: dir,
          unlink: true,
          onwarn: handleTarWarning,
          onEntry: handleAbsolutePath,
          // Entries that tarFilter skips are charged too, since they are
          // inflated all the same.
          filter: (path, entry) => {
            chargeExtractBudget(extractBudget, entry);
            return tarFilter(path, entry, hardLinks);
          },
        });
        materializeHardLinks(hardLinks, dir, extractBudget);
      },
      "untar",
      {
        blockedReason:
          "Dry run mode blocks untar and layer extraction operations because they create files on disk.",
        metadata: {
          archiveFormat: "tar",
        },
      },
    );
  } catch (err) {
    // A system error keeps its own code, and tarCode is the code of tar.
    const code = err.tarCode ?? err.code;
    if (err.code === "EPERM" && err.syscall === "symlink") {
      console.log(
        "Please run cdxgen from a powershell terminal with admin privileges to create symlinks.",
      );
      console.log(err);
    } else if (
      ![
        "TAR_BAD_ARCHIVE",
        "TAR_ENTRY_INFO",
        "TAR_ENTRY_INVALID",
        "TAR_ENTRY_ERROR",
        "TAR_ENTRY_UNSUPPORTED",
        "TAR_ABORT",
        "EACCES",
      ].includes(code)
    ) {
      reportMessage(
        "CDX1705",
        { name: fullImageName },
        { ecosystem: "container", subject: fullImageName },
      );
      if (DEBUG_MODE) {
        console.log(err);
      }
    } else if (code === "TAR_BAD_ARCHIVE") {
      if (DEBUG_MODE) {
        console.log(`Archive ${fullImageName} is empty. Skipping.`);
      }
      return false;
    } else if (["EACCES"].includes(code) || code === "TAR_ABORT") {
      reportMessage(
        "CDX1705",
        { name: fullImageName },
        { ecosystem: "container", subject: `${fullImageName}: ${err.message}` },
      );
    } else if (["TAR_ENTRY_INFO", "TAR_ENTRY_INVALID"].includes(code)) {
      if (
        err?.header?.path?.includes("{") ||
        err?.message?.includes("linkpath required") ||
        err?.message?.includes("linkpath forbidden")
      ) {
        return false;
      }
      if (DEBUG_MODE) {
        console.log(err);
      }
    } else if (DEBUG_MODE) {
      console.log(code, "is not handled yet in extractTar method.");
    }
    deferFailOnError(options, {
      ecosystem: "container",
      tool: "docker",
      detail: "extracting the image archive failed",
    });
    return false;
  }
};

const readArchiveJson = (jsonFile) => {
  if (!jsonFile || !safeExistsSync(jsonFile)) {
    return undefined;
  }
  return JSON.parse(
    readFileSync(jsonFile, {
      encoding: "utf-8",
    }),
  );
};

const tryReadArchiveJson = (jsonFile) => {
  try {
    return readArchiveJson(jsonFile);
  } catch (_err) {
    return undefined;
  }
};

// The digest comes from the untrusted archive and becomes a file name, so accept
// only the characters the OCI digest grammar allows. That leaves no room for a
// path separator or a `..` segment.
const OCI_SHA256_DIGEST_PATTERN = /^sha256:[a-zA-Z0-9=_-]+$/;

const digestToBlobPath = (digest) => {
  if (typeof digest !== "string" || !OCI_SHA256_DIGEST_PATTERN.test(digest)) {
    return undefined;
  }
  return join("blobs", "sha256", digest.replace("sha256:", ""));
};

const archiveBlobPath = (tempDir, digest) => {
  const blobPath = digestToBlobPath(digest);
  return blobPath
    ? resolveContainedArchivePath(tempDir, blobPath, "manifest")
    : undefined;
};

const toManifestEntry = (manifestBlob) => {
  const configBlob = digestToBlobPath(manifestBlob?.config?.digest);
  const layers =
    manifestBlob?.layers
      ?.map((layer) => digestToBlobPath(layer?.digest))
      .filter(Boolean) || [];
  if (!configBlob && !layers.length) {
    return undefined;
  }
  return {
    Config: configBlob,
    Layers: layers,
  };
};

const ATTESTATION_TYPE = "attestation-manifest";
const MANIFEST_LIST_MEDIA_TYPES = new Set([
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.oci.image.index.v1+json",
]);
// Registries accept no manifest above 4 MiB, and a layer needs no parsing.
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
// An archive can nest indexes and list descriptors without end.
const MAX_INDEX_DEPTH = 4;
const MAX_INDEX_MANIFESTS = 1000;

/**
 * Raised when an archive holds images, but none for the platform asked for, or
 * when its index names only images the archive does not hold.
 */
class ImagePlatformError extends Error {
  /**
   * @param {Object|undefined} requested Platform the user asked for
   * @param {Object[]} available Platforms of the images in the archive
   */
  constructor(requested, available) {
    super("The archive holds no image for the platform.");
    this.name = "ImagePlatformError";
    this.requested = requested;
    this.available = available;
  }
}

// Build attestations and other documents about an image sit next to it in an
// index, in the form of an image without a file system.
const isImageDescriptor = (descriptor) =>
  typeof descriptor === "object" &&
  descriptor.annotations?.["vnd.docker.reference.type"] !== ATTESTATION_TYPE &&
  !descriptor.annotations?.["io.containerd.manifest.subject"] &&
  descriptor.platform?.os !== "unknown" &&
  descriptor.platform?.architecture !== "unknown";

const isAttestationManifest = (manifestBlob) =>
  Array.isArray(manifestBlob?.layers) &&
  manifestBlob.layers.length > 0 &&
  manifestBlob.layers.every((layer) =>
    `${layer?.mediaType}`.startsWith("application/vnd.in-toto"),
  );

const readManifestBlob = (blobPath) => {
  const stats = blobPath ? safeStatSync(blobPath) : undefined;
  return stats?.isFile() && stats.size <= MAX_MANIFEST_BYTES
    ? tryReadArchiveJson(blobPath)
    : undefined;
};

const isArchiveFile = (tempDir, archiveRef) =>
  isPathWithinDir(tempDir, archiveRef) &&
  !!safeStatSync(join(tempDir, archiveRef))?.isFile();

/**
 * The platform in the config of an archived image.
 *
 * @param {Object} entry Manifest entry with a `Config` reference
 * @param {string} tempDir Extraction directory holding the archive contents
 * @returns {Object|undefined} The platform, or undefined when none is recorded
 */
const archivedImagePlatform = (entry, tempDir) => {
  const config = isArchiveFile(tempDir, entry?.Config)
    ? readManifestBlob(join(tempDir, entry.Config))
    : undefined;
  return toImagePlatform(config?.os, config?.architecture, config?.variant);
};

/**
 * Choose one of several archived images. Images that say nothing about their
 * platform come last, and of equal ones the last in the archive is taken.
 *
 * @param {{platform: Object|undefined}[]} images Images in archive order
 * @param {Object} [requested] Platform the user asked for
 * @returns {Object[]} The images that fit, the preferred one first
 */
const rankArchivedImages = (images, requested) => {
  const matching = requested
    ? images.filter(({ platform }) => isRequestedPlatform(platform, requested))
    : images;
  const fitting =
    requested && !matching.length
      ? images.filter(({ platform }) => !platform)
      : matching;
  return fitting
    .toReversed()
    .sort((left, right) =>
      compareImagePlatforms(left.platform, right.platform),
    );
};

/**
 * Collect the image manifests below the descriptors of an index, following
 * nested indexes, whose manifests are in the archive.
 *
 * @param {Object[]} descriptors Descriptors of an index
 * @param {string} tempDir Extraction directory holding the archive contents
 * @param {Object} [requested] Platform the user asked for
 * @returns {{descriptor: Object, platform: Object|undefined, entry: Object}[]}
 *   Images in the order of the index
 */
const collectIndexedImages = (descriptors, tempDir, requested) => {
  const images = [];
  const blobs = new Map();
  const followed = new Set();
  let remaining = MAX_INDEX_MANIFESTS;
  const collect = (entries, depth) => {
    // From the end, since the last image is the one a tie is settled for
    for (const descriptor of entries.toReversed()) {
      if (remaining <= 0) {
        return;
      }
      if (!descriptor || !isImageDescriptor(descriptor)) {
        continue;
      }
      remaining -= 1;
      const { digest } = descriptor;
      let blob = blobs.get(digest);
      if (!blobs.has(digest)) {
        blob = readManifestBlob(archiveBlobPath(tempDir, digest));
        blobs.set(digest, blob);
      }
      if (Array.isArray(blob?.manifests)) {
        // An index that several descriptors name is followed once
        if (depth < MAX_INDEX_DEPTH && !followed.has(digest)) {
          followed.add(digest);
          collect(blob.manifests, depth + 1);
        }
        continue;
      }
      const inline = descriptor.Config || descriptor.Layers?.length;
      const entry = inline ? descriptor : toManifestEntry(blob);
      if (!entry || isAttestationManifest(blob)) {
        continue;
      }
      const { os, architecture, variant } = descriptor.platform ?? {};
      let platform = toImagePlatform(os, architecture, variant);
      if (!platform && (requested || depth > 0)) {
        platform = archivedImagePlatform(entry, tempDir);
      }
      images.push({ descriptor, platform, entry });
      // Without a platform to compare there is nothing to choose between
      if (depth === 0 && !requested && !platform) {
        return;
      }
    }
  };
  collect(descriptors, 0);
  return images.reverse();
};

const indexImageName = (descriptor) =>
  descriptor?.annotations?.["io.containerd.image.name"] ??
  descriptor?.annotations?.["org.opencontainers.image.ref.name"];

/**
 * Choose the image to scan from the descriptors of an index. When the index
 * names several images, the last one counts, in the best platform that the
 * archive holds completely.
 *
 * @param {Object[]} descriptors Descriptors of the index
 * @param {string} tempDir Extraction directory holding the archive contents
 * @param {Object} [requested] Platform the user asked for
 * @returns {{descriptor: Object, entry: Object}|undefined} The chosen image, or
 *   undefined when the archive has manifests in a form that is not understood
 * @throws {ImagePlatformError} When the archive has no image that fits
 */
const selectIndexedImage = (descriptors, tempDir, requested) => {
  const named = descriptors.filter(isImageDescriptor);
  const available = [];
  for (const name of new Set(named.map(indexImageName).reverse())) {
    const images = collectIndexedImages(
      named.filter((descriptor) => indexImageName(descriptor) === name),
      tempDir,
      requested,
    );
    available.push(...images.map(({ platform }) => platform).filter(Boolean));
    const ranked = rankArchivedImages(images, requested);
    const selected =
      ranked.find(({ entry }) =>
        [entry.Config, ...(entry.Layers ?? [])]
          .filter(Boolean)
          .every((archiveRef) => isArchiveFile(tempDir, archiveRef)),
      ) ?? ranked[0];
    if (selected) {
      return selected;
    }
  }
  // A digest of another form may still name a blob that is there
  const hasManifest = named.some(({ digest }) => {
    const blobPath = digestToBlobPath(digest);
    return !blobPath || isArchiveFile(tempDir, blobPath);
  });
  if (requested || !hasManifest) {
    throw new ImagePlatformError(requested, available);
  }
  return undefined;
};

/**
 * Choose the image to scan from a docker archive, whose manifest.json lists
 * images. The last one counts, and when it is listed for several platforms, the
 * preferred platform. `docker save` lists one platform of an image only, and
 * the others are found through index.json.
 *
 * @param {Object[]} entries Content of manifest.json
 * @param {string} tempDir Extraction directory holding the archive contents
 * @param {Object} [requested] Platform the user asked for
 * @returns {Object[]} The entries, with the chosen one last
 * @throws {ImagePlatformError} When no image is for the platform asked for
 */
const selectArchivedImage = (entries, tempDir, requested) => {
  const last = entries.at(-1);
  const tagsOf = (entry) => JSON.stringify(entry?.RepoTags ?? []);
  const images = entries
    .slice(-MAX_INDEX_MANIFESTS)
    .filter((entry) => tagsOf(entry) === tagsOf(last));
  const isNamed = Array.isArray(last?.RepoTags) && last.RepoTags.length > 0;
  if (!requested && (images.length < 2 || !isNamed)) {
    return entries;
  }
  const candidates = images.map((entry) => ({
    entry,
    platform: archivedImagePlatform(entry, tempDir),
  }));
  const selected = rankArchivedImages(candidates, requested)[0]?.entry;
  if (selected) {
    return selected === last ? entries : [selected];
  }
  const available = candidates.map(({ platform }) => platform).filter(Boolean);
  const index = readManifestBlob(join(tempDir, "index.json"));
  if (Array.isArray(index?.manifests)) {
    try {
      const indexed = selectIndexedImage(
        index.manifests.filter(Boolean),
        tempDir,
        requested,
      );
      return [{ RepoTags: last?.RepoTags, ...indexed.entry }];
    } catch (err) {
      if (!(err instanceof ImagePlatformError)) {
        throw err;
      }
      available.push(...err.available);
    }
  }
  throw new ImagePlatformError(requested, available);
};

const resolveArchiveManifest = (manifestData, tempDir, requested) => {
  if (Array.isArray(manifestData)) {
    return selectArchivedImage(manifestData, tempDir, requested);
  }
  if (!manifestData || typeof manifestData !== "object") {
    return [];
  }
  if (Array.isArray(manifestData.manifests)) {
    const resolvedManifests = manifestData.manifests.filter(Boolean);
    if (!resolvedManifests.length) {
      return manifestData.manifests;
    }
    const selected = selectIndexedImage(resolvedManifests, tempDir, requested);
    const isPlainList = resolvedManifests.every(
      (descriptor) =>
        isImageDescriptor(descriptor) &&
        !descriptor.platform &&
        !MANIFEST_LIST_MEDIA_TYPES.has(descriptor.mediaType),
    );
    if (
      selected &&
      !(isPlainList && selected.descriptor === resolvedManifests.at(-1))
    ) {
      return [{ ...selected.descriptor, ...selected.entry }];
    }
    const resolveEntry = (manifestEntry) => {
      if (manifestEntry?.Layers?.length || manifestEntry?.Config) {
        return manifestEntry;
      }
      const manifestBlob = tryReadArchiveJson(
        archiveBlobPath(tempDir, manifestEntry?.digest),
      );
      const resolvedEntry = toManifestEntry(manifestBlob);
      return resolvedEntry
        ? {
            ...manifestEntry,
            ...resolvedEntry,
          }
        : manifestEntry;
    };
    // Callers read only the first entry (image metadata) and the last one
    // (the image that is extracted), so only those two are resolved. The
    // archive decides how many descriptors there are, and resolving one reads
    // its manifest blob and builds a layer list of its own.
    const lastIndex = resolvedManifests.length - 1;
    resolvedManifests[0] = resolveEntry(resolvedManifests[0]);
    if (lastIndex > 0) {
      resolvedManifests[lastIndex] = resolveEntry(resolvedManifests[lastIndex]);
    }
    return resolvedManifests;
  }
  const manifestEntry = toManifestEntry(manifestData);
  return manifestEntry ? [manifestEntry] : [];
};

const discoverManifestFromBlobs = (tempDir, requested) => {
  const blobsDir = join(tempDir, "blobs", "sha256");
  if (!safeExistsSync(blobsDir)) {
    return undefined;
  }
  const images = [];
  for (const blobFile of readdirSync(blobsDir).sort()) {
    const manifestBlob = readManifestBlob(join(blobsDir, blobFile));
    const entry = toManifestEntry(manifestBlob);
    if (entry && !isAttestationManifest(manifestBlob)) {
      images.push({ entry, platform: archivedImagePlatform(entry, tempDir) });
    }
  }
  const selected = rankArchivedImages(images, requested)[0];
  if (selected) {
    return [selected.entry];
  }
  if (requested) {
    throw new ImagePlatformError(
      requested,
      images.map(({ platform }) => platform).filter(Boolean),
    );
  }
  return undefined;
};

/**
 * Remove the temporary directory of an export that produced nothing for a scan
 * to use, and so nothing for the caller to clean up. Debug mode keeps it for
 * inspection.
 *
 * @param {string} tempDir Directory the export extracted into
 */
function removeUnusedExportDir(tempDir) {
  if (!DEBUG_MODE) {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Report why no image of an archive can be scanned.
 *
 * @param {ImagePlatformError} err Error of the selection
 * @param {string} archive Archive path or image reference
 */
const reportArchivePlatform = (err, archive) => {
  const available = pickImagePlatform(err.available);
  if (err.requested && available) {
    reportPlatformUnavailable(
      archive,
      formatImagePlatform(err.requested),
      scanCommand(archive, available),
    );
    return;
  }
  reportNoCompletePlatform(
    archive,
    `docker save ${err.requested ? `--platform ${formatImagePlatform(err.requested)} ` : ""}-o image.tar with the name of the image`,
  );
};

/**
 * Method to export a container image archive.
 * Returns the location of the layers with additional packages related metadata
 */
export const exportArchive = async (fullImageName, options = {}) => {
  if (isDryRun) {
    recordActivity({
      kind: "container",
      reason:
        "Dry run mode blocks container archive expansion and layer materialization.",
      status: "blocked",
      target: fullImageName,
    });
    return undefined;
  }
  const platformOption = readPlatformOption(options);
  if (!platformOption) {
    return undefined;
  }
  const { platform } = platformOption;
  // Reading a FIFO never ends, so an archive that is not a regular file counts as
  // missing.
  if (!safeStatSync(fullImageName)?.isFile()) {
    reportMessage(
      "CDX1706",
      { path: fullImageName },
      { ecosystem: "container", subject: fullImageName },
    );
    return undefined;
  }
  const manifest = {};
  const tempDir = safeMkdtempSync(join(getTmpDir(), "docker-images-"));
  const allLayersExplodedDir = join(tempDir, "all-layers");
  const blobsDir = join(tempDir, "blobs", "sha256");
  safeMkdirSync(allLayersExplodedDir);
  const manifestFile = join(tempDir, "manifest.json");
  const manifestIndexFile = join(tempDir, "index.json");
  const synthesizedManifestFile = join(tempDir, "synthetic-manifest.json");
  try {
    // The archive and the layers inside it share one budget
    const budget = createExtractBudget(statSync(fullImageName).size);
    await extractTar(fullImageName, tempDir, options, budget);
    if (safeExistsSync(manifestFile)) {
      // docker archive manifest file
      return await extractFromManifest(
        manifestFile,
        {},
        tempDir,
        allLayersExplodedDir,
        options,
        budget,
        platform,
      );
    }
    if (safeExistsSync(manifestIndexFile)) {
      return await extractFromManifest(
        manifestIndexFile,
        {},
        tempDir,
        allLayersExplodedDir,
        options,
        budget,
        platform,
      );
    }
    // podman use blobs dir
    if (safeExistsSync(blobsDir)) {
      const discoveredManifest = discoverManifestFromBlobs(tempDir, platform);
      if (discoveredManifest?.length) {
        safeWriteSync(
          synthesizedManifestFile,
          JSON.stringify(discoveredManifest),
          "utf-8",
        );
        return await extractFromManifest(
          synthesizedManifestFile,
          {},
          tempDir,
          allLayersExplodedDir,
          options,
          budget,
          platform,
        );
      }
      if (DEBUG_MODE) {
        console.log(
          `Image archive ${fullImageName} successfully exported to directory ${tempDir}`,
        );
      }
      const allBlobs = getAllFiles(blobsDir, "*");
      for (const ablob of allBlobs) {
        if (DEBUG_MODE) {
          console.log(`Extracting ${ablob} to ${allLayersExplodedDir}`);
        }
        await extractTar(ablob, allLayersExplodedDir, options, budget);
      }
      const lastLayerConfig = {};
      // Bug #3565. We may not know the work directory, so we have to try and detect them.
      const lastWorkingDir = "/";
      const exportData = {
        manifest,
        allLayersDir: tempDir,
        allLayersExplodedDir,
        lastLayerConfig,
        lastWorkingDir,
        fileCapabilities: new Map(),
        fileModes: new Map(),
      };
      exportData.pkgPathList = getPkgPathList(exportData, lastWorkingDir);
      return exportData;
    }
    reportMessage(
      "CDX1705",
      { name: fullImageName },
      { ecosystem: "container", subject: fullImageName },
    );
    removeUnusedExportDir(tempDir);
    deferFailOnError(options, {
      ecosystem: "container",
      tool: "docker",
      detail: "the image archive could not be extracted",
    });
  } catch (err) {
    if (err instanceof ImagePlatformError) {
      reportArchivePlatform(err, fullImageName);
    }
    // Nothing is returned for the caller to scan or to clean up
    removeUnusedExportDir(tempDir);
    deferFailOnError(options, {
      ecosystem: "container",
      tool: "docker",
      detail: "the image archive could not be extracted",
    });
  }
  return undefined;
};

/**
 * Check that a path taken from an untrusted image archive (manifest layer or
 * config reference, or a config WorkingDir) stays inside the directory it is
 * resolved against. Values straight out of manifest.json otherwise traverse
 * out of the extraction temp dir and read host files into the SBOM.
 *
 * @param {string} baseDir Directory the value must resolve within
 * @param {string} candidatePath Raw value from the archive
 * @returns {boolean} true when the resolved path is inside (or equal to) baseDir
 */
const isPathWithinDir = (baseDir, candidatePath) => {
  if (typeof candidatePath !== "string" || !candidatePath) {
    return false;
  }
  const relativePath = relative(
    resolve(baseDir),
    resolve(baseDir, candidatePath),
  ).replaceAll("\\", "/");
  return (
    relativePath === "" ||
    (!relativePath.startsWith("..") && !relativePath.split("/").includes(".."))
  );
};

// PATH_MAX on Linux. A longer path cannot name anything in the extracted
// layers, yet searching it costs memory quadratic in its number of segments.
const MAX_IMAGE_PATH_BYTES = 4096;

/**
 * Check that a directory named by the untrusted image config (WorkingDir,
 * GEM_HOME and the like) is, once joined onto the extracted layers, short
 * enough to exist there. An image can otherwise name a directory of tens of
 * thousands of segments that is in none of its layers and have it searched.
 *
 * @param {string} hostPath In-image directory joined onto the extracted layers
 * @returns {boolean} true when the path is too long to be scanned
 */
const isImagePathTooLong = (hostPath) =>
  Buffer.byteLength(hostPath) >= MAX_IMAGE_PATH_BYTES;

/**
 * Resolve an untrusted archive reference (manifest Layers/Config entry) against
 * the extraction directory, rejecting anything that escapes it.
 *
 * @param {string} tempDir Extraction directory holding the archive contents
 * @param {string} archiveRef Raw reference string from the archive manifest
 * @param {string} kind Label used in the skip message
 * @returns {string|undefined} Contained joined path, or undefined when the
 *   reference escapes tempDir
 */
const resolveContainedArchivePath = (tempDir, archiveRef, kind) => {
  if (
    typeof archiveRef !== "string" ||
    !archiveRef ||
    isAbsolute(archiveRef) ||
    !isPathWithinDir(tempDir, archiveRef)
  ) {
    reportMessage(
      "CDX1709",
      { name: `${kind} ${archiveRef}` },
      { ecosystem: "container", subject: archiveRef },
    );
    return undefined;
  }
  return join(tempDir, archiveRef);
};

/**
 * Add up the layer files an image manifest names, as they are on disk.
 * References that escape the extraction directory, or that are not regular
 * files, count for nothing.
 *
 * @param {string} tempDir Extraction directory holding the archive contents
 * @param {string[]} layers Raw `Layers` references from the archive manifest
 * @returns {number} Total size of the layer files in bytes
 */
const getLayersByteSize = (tempDir, layers) => {
  let layersBytes = 0;
  for (const layer of layers) {
    if (!isPathWithinDir(tempDir, layer)) {
      continue;
    }
    try {
      const layerStats = lstatSync(join(tempDir, layer));
      if (layerStats.isFile()) {
        layersBytes += layerStats.size;
      }
    } catch (_err) {
      // extractFromManifest reports unreadable layers
    }
  }
  return layersBytes;
};

const WHITEOUT_PREFIX = ".wh.";
const WHITEOUT_OPAQUE = ".wh..wh..opq";

/**
 * Split an untrusted tar entry path into safe segments. Returns undefined when
 * the path contains a parent-directory segment.
 *
 * @param {string} entryPath Raw entry path from a layer
 * @returns {string[]|undefined} Path segments, or undefined when unsafe
 */
const safeEntrySegments = (entryPath) => {
  const stripped = stripAbsolutePath(String(entryPath).replaceAll("\\", "/"));
  const parts = stripped.split("/").filter((p) => p && p !== ".");
  return parts.includes("..") ? undefined : parts;
};

/**
 * Walk down from rootDir through real directories only. A symlink or a
 * missing component stops the walk, so removals never leave rootDir.
 *
 * @param {string} rootDir Extraction root
 * @param {string[]} parts Directory segments below the root
 * @returns {string|undefined} The directory path, or undefined
 */
const resolveRealDir = (rootDir, parts) => {
  let current = rootDir;
  for (const part of parts) {
    current = join(current, part);
    let st;
    try {
      st = lstatSync(current);
    } catch (_err) {
      return undefined;
    }
    if (!st.isDirectory()) {
      return undefined;
    }
  }
  return current;
};

/**
 * Apply the OCI/Docker whiteouts of one layer to the merged extraction
 * directory. `.wh.<name>` removes <name>, and `.wh..wh..opq` empties the
 * directory it sits in, both only for content from earlier layers, so call
 * this before extracting the layer itself. Matches
 * ci/reconstruct-staged-rootfs.py.
 * https://github.com/opencontainers/image-spec/blob/v1.1.0/layer.md#whiteouts
 *
 * @param {string} layerPath Layer tar (optionally compressed)
 * @param {string} rootDir Merged extraction directory
 * @param {ExtractBudget} budget Budget of the image the layer belongs to
 */
// Applies one whiteout entry of a layer to the merged root.
const applyWhiteout = (entryPath, rootDir) => {
  const parts = safeEntrySegments(entryPath);
  if (!parts?.length) {
    return;
  }
  const name = parts[parts.length - 1];
  const parentParts = parts.slice(0, -1);
  if (name === WHITEOUT_OPAQUE) {
    const dir = resolveRealDir(rootDir, parentParts);
    if (!dir) {
      return;
    }
    for (const child of readdirSync(dir)) {
      safeRmSync(join(dir, child), { recursive: true, force: true });
    }
    return;
  }
  // Other .wh..wh.* names are AUFS metadata, not deletions.
  if (name.startsWith(".wh..wh.")) {
    return;
  }
  const target = name.slice(WHITEOUT_PREFIX.length);
  if (!target || target === "." || target === "..") {
    return;
  }
  const dir = resolveRealDir(rootDir, parentParts);
  if (dir) {
    safeRmSync(join(dir, target), { recursive: true, force: true });
  }
};

/** Capability names for Linux capability bits 0 to 40, in bit order. */
export const FILE_CAPABILITY_NAMES = [
  "CHOWN",
  "DAC_OVERRIDE",
  "DAC_READ_SEARCH",
  "FOWNER",
  "FSETID",
  "KILL",
  "SETGID",
  "SETUID",
  "SETPCAP",
  "LINUX_IMMUTABLE",
  "NET_BIND_SERVICE",
  "NET_BROADCAST",
  "NET_ADMIN",
  "NET_RAW",
  "IPC_LOCK",
  "IPC_OWNER",
  "SYS_MODULE",
  "SYS_RAWIO",
  "SYS_CHROOT",
  "SYS_PTRACE",
  "SYS_PACCT",
  "SYS_ADMIN",
  "SYS_BOOT",
  "SYS_NICE",
  "SYS_RESOURCE",
  "SYS_TIME",
  "SYS_TTY_CONFIG",
  "MKNOD",
  "LEASE",
  "AUDIT_WRITE",
  "AUDIT_CONTROL",
  "SETFCAP",
  "MAC_OVERRIDE",
  "MAC_ADMIN",
  "SYSLOG",
  "WAKE_ALARM",
  "BLOCK_SUSPEND",
  "AUDIT_READ",
  "PERFMON",
  "BPF",
  "CHECKPOINT_RESTORE",
];

const CAPABILITY_XATTR_NAME = "SCHILY.xattr.security.capability";
// Same bound node-tar applies to a PAX meta entry. A larger body is skipped
// without being captured, so a layer cannot make the scanner allocate it.
const MAX_PAX_BODY_BYTES = 1024 * 1024;
const ZSTD_MAGIC_BYTES = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
const XZ_MAGIC_BYTES = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
const BZIP2_MAGIC_BYTES = Buffer.from([0x42, 0x5a, 0x68]);
const FILE_CAPABILITY_SIZES = { 1: 12, 2: 20, 3: 24 };

/**
 * Decode a `security.capability` extended attribute value. The value is a
 * little-endian `struct vfs_cap_data`: a magic word whose top byte is the
 * revision (1, 2 or 3) and whose low bit is the effective flag, followed by
 * permitted and inheritable words for capability bits 0-31 and, in revisions
 * 2 and 3, bits 32-63. Revision 3 appends a root id that has no bearing here.
 * Revision 1 carries a single pair of words, for bits 0-31. Any other magic
 * or size is rejected with undefined rather than decoded by guesswork. When
 * the effective flag is set the effective set equals the permitted set.
 *
 * @param {Buffer|Uint8Array} value Raw extended attribute value
 * @returns {{permitted: string[], inheritable: string[], effective: string[]}|undefined}
 *   Sorted capability names, or undefined for a value that is not a
 *   recognised capability structure
 */
export const decodeFileCapabilities = (value) => {
  if (!value || typeof value.length !== "number") {
    return undefined;
  }
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  const revision = bytes.length >= 4 ? bytes.readUInt32LE(0) >>> 24 : 0;
  if (FILE_CAPABILITY_SIZES[revision] !== bytes.length) {
    return undefined;
  }
  const magic = bytes.readUInt32LE(0);
  const wordAt = (index) => bytes.readUInt32LE(index * 4);
  const permittedWords = revision === 1 ? [wordAt(1)] : [wordAt(1), wordAt(3)];
  const inheritableWords =
    revision === 1 ? [wordAt(2)] : [wordAt(2), wordAt(4)];
  const namesFor = (words) => {
    const names = [];
    for (let bit = 0; bit < FILE_CAPABILITY_NAMES.length; bit++) {
      const word = words[bit >> 5] || 0;
      if (word & (1 << (bit & 31))) {
        names.push(FILE_CAPABILITY_NAMES[bit]);
      }
    }
    return names.sort();
  };
  const permitted = namesFor(permittedWords);
  return {
    permitted,
    inheritable: namesFor(inheritableWords),
    effective: magic & 1 ? [...permitted] : [],
  };
};

const readTarField = (block, start, length) => {
  const field = block.subarray(start, start + length);
  const end = field.indexOf(0);
  return field.subarray(0, end === -1 ? field.length : end).toString("utf8");
};

const parseTarSize = (block) => {
  const field = block.subarray(124, 136);
  if (field[0] & 0x80) {
    // Base-256 encoding, used by GNU tar for sizes out of octal range. The
    // high bit of the first byte is a marker and is not part of the value.
    let size = 0n;
    for (let i = 0; i < field.length; i++) {
      size = (size << 8n) | BigInt(i === 0 ? field[i] & 0x7f : field[i]);
    }
    return size > BigInt(Number.MAX_SAFE_INTEGER)
      ? Number.MAX_SAFE_INTEGER
      : Number(size);
  }
  const text = field.toString("ascii").split("\0")[0].trim();
  if (!text) {
    return 0;
  }
  const size = Number.parseInt(text, 8);
  return Number.isNaN(size) ? undefined : size;
};

/**
 * Parse the records of one PAX header body by their declared byte lengths.
 * Each record is `<length> <key>=<value>\n`, and the value may hold any byte,
 * so records are read by length and never by splitting on newlines.
 *
 * @param {Buffer} body PAX header body
 * @returns {{path: string|undefined, capabilities: Object|undefined, size: number|undefined, mode: number|undefined, invalidSize: boolean}} Parsed records, with `invalidSize` set when a size record is present but is not a plain decimal integer. node-tar rejects such a record and stops reading the archive, so the caller ends the scan there rather than guessing where the next header starts.
 */
const parsePaxBody = (body) => {
  let path;
  let linkPath;
  let capabilities;
  let size;
  let mode;
  let invalidSize = false;
  let offset = 0;
  while (offset < body.length) {
    const space = body.indexOf(0x20, offset);
    if (space === -1) {
      break;
    }
    const lengthText = body.subarray(offset, space).toString("ascii");
    if (!/^\d+$/.test(lengthText)) {
      break;
    }
    const recordLength = Number(lengthText);
    if (
      recordLength <= 0 ||
      offset + recordLength > body.length ||
      recordLength < space - offset + 2
    ) {
      break;
    }
    const recordEnd = offset + recordLength;
    const equals = body.indexOf(0x3d, space + 1);
    if (equals !== -1 && equals < recordEnd) {
      const key = body.subarray(space + 1, equals).toString("utf8");
      let valueEnd = recordEnd;
      if (body[valueEnd - 1] === 0x0a) {
        valueEnd--;
      }
      const value = body.subarray(equals + 1, valueEnd);
      if (key === "path") {
        path = value.toString("utf8");
      } else if (key === "linkpath") {
        linkPath = value.toString("utf8");
      } else if (key === CAPABILITY_XATTR_NAME) {
        capabilities = decodeFileCapabilities(value);
      } else if (key === "size") {
        const text = value.toString("utf8");
        if (/^\d+$/.test(text) && Number.isSafeInteger(Number(text))) {
          size = Number(text);
        } else {
          invalidSize = true;
        }
      } else if (key === "mode") {
        // The mode record value is a decimal integer. node-tar parses it
        // that way but does not carry it onto the entry it builds, and
        // extraction strips the special bits in any case, so the scanner
        // keeps the stated value for the mode facts it records.
        const text = value.toString("utf8").trim();
        if (/^\d+$/.test(text) && Number.isSafeInteger(Number(text))) {
          mode = Number(text);
        }
      }
    }
    offset = recordEnd;
  }
  return { path, linkPath, capabilities, size, mode, invalidSize };
};

/**
 * Scan one layer tar for file capability records. node-tar drops
 * `SCHILY.xattr.*` PAX records and decodes bodies as text, so the capability
 * bytes need a reader of their own: the layer is streamed through gzip when
 * it is compressed that way, walked in 512-byte blocks, and only PAX and GNU
 * long-name bodies are held in memory, capped at 1 MiB each. Every header is
 * charged to a copy of the image extract budget, as the whiteout listing is,
 * so a hostile layer stops the scan where extraction would stop. The charge
 * uses the entry size the extraction will read, which is the PAX size record
 * when the preceding extended header states one, and the 4096 byte per-entry
 * overhead covers the header block itself, so the decompressed bytes of the
 * stream are charged as they are walked. A PAX size record in an extended
 * header sets where the next header starts, exactly as node-tar reads it,
 * and a PAX mode record in an extended header applies to the next file
 * entry only, never to an intervening extended header, while a mode record
 * in a global header applies to every following entry until it is replaced.
 * A zstd, xz, or bzip2 layer is reported as unknown with no entries,
 * since no decoder for those formats is depended on here. Any other
 * layer that does not reach a clean tar end - two consecutive zero
 * blocks, or a stop at the extract budget, where extraction stops as
 * well - is likewise unknown: a decompression error, an EOF part-way
 * through an entry or before the end blocks, or a garbled header means
 * the unread remainder may have overwritten files the readable prefix
 * described, so the facts gathered from it cannot stand alone.
 *
 * @param {string} layerPath Layer tar on disk, optionally gzip compressed
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @returns {Promise<{entries: Object[], unknown: boolean}>} Entries in tar
 *   order, each `path`, `typeFlag` and decoded `capabilities` (or undefined),
 *   and whether the layer format is one the scanner cannot read
 */
const scanLayerEntries = async (layerPath, budget) => {
  const entries = [];
  let head = Buffer.alloc(0);
  let fd;
  try {
    fd = openSync(layerPath, "r");
    head = Buffer.alloc(6);
    const bytesRead = readSync(fd, head, 0, 6, 0);
    head = head.subarray(0, bytesRead);
  } catch (_err) {
    return { entries, unknown: true };
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
  if (
    ZSTD_MAGIC_BYTES.equals(head.subarray(0, 4)) ||
    XZ_MAGIC_BYTES.equals(head) ||
    BZIP2_MAGIC_BYTES.equals(head.subarray(0, 3))
  ) {
    return { entries, unknown: true };
  }
  const rawStream = createReadStream(layerPath);
  const source =
    head[0] === 0x1f && head[1] === 0x8b
      ? rawStream.pipe(createGunzip())
      : rawStream;
  const listBudget = budget ? { ...budget } : undefined;
  let buffer = Buffer.alloc(0);
  let header = null;
  let pendingPath;
  let pendingCapabilities;
  let pendingLongName;
  let pendingLinkPath;
  let pendingPaxSize;
  let pendingPaxMode;
  let pendingGlobalMode;
  let finished = false;
  let cleanEnd = false;
  let budgetStopped = false;
  let streamFailed = false;
  let zeroBlocks = 0;
  const completeEntry = (doneHeader) => {
    const chunks = doneHeader.capturedChunks || [];
    const body = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
    if (doneHeader.typeFlag === "x") {
      const parsed = parsePaxBody(body);
      if (parsed.invalidSize) {
        finished = true;
        return;
      }
      pendingPath = parsed.path;
      pendingLinkPath = parsed.linkPath ?? pendingLinkPath;
      pendingCapabilities = parsed.capabilities;
      if (parsed.size !== undefined) {
        pendingPaxSize = parsed.size;
      }
      if (parsed.mode !== undefined) {
        pendingPaxMode = parsed.mode;
      }
      return;
    }
    if (doneHeader.typeFlag === "g") {
      const parsed = parsePaxBody(body);
      if (
        parsed.invalidSize ||
        parsed.size !== undefined ||
        parsed.path !== undefined
      ) {
        // node-tar rejects a size or path record in a global header and
        // stops reading the archive.
        finished = true;
        return;
      }
      pendingGlobalMode = parsed.mode;
      return;
    }
    if (doneHeader.typeFlag === "K") {
      pendingLinkPath = body.toString("utf8").split("\0")[0] || undefined;
      return;
    }
    if (doneHeader.typeFlag === "L") {
      pendingLongName = body.toString("utf8").split("\0")[0] || undefined;
      return;
    }
    entries.push({
      path: pendingPath || pendingLongName || doneHeader.path,
      typeFlag: doneHeader.typeFlag,
      linkPath: pendingLinkPath || doneHeader.linkPath,
      mode: doneHeader.mode,
      capabilities: pendingCapabilities,
    });
    pendingPath = undefined;
    pendingCapabilities = undefined;
    pendingLongName = undefined;
    pendingLinkPath = undefined;
    pendingPaxSize = undefined;
    pendingPaxMode = undefined;
  };
  try {
    for await (const chunk of source) {
      buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
      while (!finished) {
        if (!header) {
          if (buffer.length < 512) {
            break;
          }
          const block = buffer.subarray(0, 512);
          buffer = buffer.subarray(512);
          if (block.every((byte) => byte === 0)) {
            zeroBlocks += 1;
            if (zeroBlocks >= 2) {
              cleanEnd = true;
              finished = true;
            }
            // Keep consuming this buffer so a second zero block that
            // arrived in the same chunk as the first still counts; with
            // less than a block buffered the check below waits for more.
            continue;
          }
          zeroBlocks = 0;
          const typeFlag = String.fromCharCode(block[156]) || "0";
          // A PAX size or mode record describes the next file entry, not
          // an extended header that sits between it and that entry, so
          // meta headers keep their own header size and mode.
          const isMetaHeader =
            typeFlag === "x" ||
            typeFlag === "g" ||
            typeFlag === "X" ||
            typeFlag === "L" ||
            typeFlag === "K";
          const size =
            !isMetaHeader && pendingPaxSize !== undefined
              ? pendingPaxSize
              : parseTarSize(block);
          if (size === undefined) {
            // A garbled header: the scan stops here without a clean end,
            // so the layer is reported unknown below.
            finished = true;
            break;
          }
          if (listBudget) {
            try {
              chargeExtractBudget(listBudget, { size });
            } catch (_err) {
              // Extraction stops at the same budget, so the entries seen
              // so far are the ones extraction would also have applied.
              budgetStopped = true;
              finished = true;
              break;
            }
          }
          const isMeta =
            typeFlag === "x" ||
            typeFlag === "g" ||
            typeFlag === "L" ||
            typeFlag === "K";
          let headerPath = readTarField(block, 0, 100);
          if (block.subarray(257, 262).toString("ascii").startsWith("ustar")) {
            const prefix = readTarField(block, 345, 155);
            if (prefix) {
              headerPath = `${prefix}/${headerPath}`;
            }
          }
          const modeField = block.subarray(100, 108).toString("ascii");
          const parsedMode = Number.parseInt(modeField, 8);
          const headerMode = Number.isNaN(parsedMode) ? 0 : parsedMode & 0o7777;
          header = {
            path: headerPath,
            typeFlag,
            linkPath:
              typeFlag === "1" ? readTarField(block, 157, 100) : undefined,
            mode:
              !isMetaHeader && pendingPaxMode !== undefined
                ? pendingPaxMode & 0o7777
                : !isMetaHeader && pendingGlobalMode !== undefined
                  ? pendingGlobalMode & 0o7777
                  : headerMode,
            remaining: size,
            padding: Math.ceil(size / 512) * 512 - size,
            capturedChunks: isMeta && size <= MAX_PAX_BODY_BYTES ? [] : null,
          };
          if (!header.capturedChunks && isMeta) {
            header.capturedChunks = [];
            header.captureDropped = true;
          }
          continue;
        }
        if (header.remaining > 0) {
          const taken = Math.min(buffer.length, header.remaining);
          if (taken > 0) {
            if (header.capturedChunks && !header.captureDropped) {
              header.capturedChunks.push(buffer.subarray(0, taken));
            }
            buffer = buffer.subarray(taken);
            header.remaining -= taken;
          }
          if (header.remaining > 0) {
            break;
          }
        }
        if (header.padding > 0) {
          const taken = Math.min(buffer.length, header.padding);
          buffer = buffer.subarray(taken);
          header.padding -= taken;
          if (header.padding > 0) {
            break;
          }
        }
        const doneHeader = header;
        header = null;
        if (doneHeader.captureDropped) {
          doneHeader.capturedChunks = [];
        }
        completeEntry(doneHeader);
      }
      if (finished) {
        break;
      }
    }
  } catch (_err) {
    // Extraction reports unreadable layers. A stream that dies before
    // the clean end leaves the layer unknown, so partial facts from the
    // readable prefix do not stand.
    streamFailed = true;
  } finally {
    source.destroy();
  }
  return {
    entries,
    unknown: streamFailed || !(cleanEnd || budgetStopped),
  };
};

const deleteCapabilitySubtree = (capabilitiesByPath, key) => {
  for (const candidate of [...capabilitiesByPath.keys()]) {
    if (candidate === key || candidate.startsWith(`${key}/`)) {
      capabilitiesByPath.delete(candidate);
    }
  }
};

// Apply one scanned layer to the capability and mode maps, whiteouts first
// as prepareForLayer does to the merged directory. A plain entry without
// a capability record clears the path, since the layer replaced what was
// there. The mode map holds only the setuid, setgid and sticky bits of the
// tar header, because node-tar strips those bits when it extracts, so the
// extracted tree cannot report them.
const applyScannedLayer = (capabilitiesByPath, entries, modesByPath) => {
  for (const entry of entries) {
    const parts = safeEntrySegments(entry.path);
    if (!parts?.length) {
      continue;
    }
    const name = parts[parts.length - 1];
    const parentParts = parts.slice(0, -1);
    if (name === WHITEOUT_OPAQUE) {
      const prefix = parentParts.length ? `/${parentParts.join("/")}` : "";
      for (const candidate of [...capabilitiesByPath.keys()]) {
        if (!prefix || candidate.startsWith(`${prefix}/`)) {
          capabilitiesByPath.delete(candidate);
        }
      }
      if (modesByPath) {
        for (const candidate of [...modesByPath.keys()]) {
          if (!prefix || candidate.startsWith(`${prefix}/`)) {
            modesByPath.delete(candidate);
          }
        }
      }
      continue;
    }
    if (!name.startsWith(WHITEOUT_PREFIX) || name.startsWith(".wh..wh.")) {
      continue;
    }
    const target = name.slice(WHITEOUT_PREFIX.length);
    if (!target || target === "." || target === "..") {
      continue;
    }
    const targetKey = `/${[...parentParts, target].join("/")}`;
    deleteCapabilitySubtree(capabilitiesByPath, targetKey);
    if (modesByPath) {
      deleteCapabilitySubtree(modesByPath, targetKey);
    }
  }
  for (const entry of entries) {
    if (String(entry.path).length > MAX_TAR_ENTRY_PATH_LENGTH) {
      continue;
    }
    const parts = safeEntrySegments(entry.path);
    if (!parts?.length) {
      continue;
    }
    const baseName = parts[parts.length - 1];
    if (baseName.startsWith(WHITEOUT_PREFIX)) {
      continue;
    }
    const key = `/${parts.join("/")}`;
    if (entry.typeFlag === "1" || entry.typeFlag === "2") {
      // What the header of a link says about modes and capabilities is not a
      // fact about the file. A hard link is another name of its target and
      // shares the facts of it, while a symbolic link has none. Either one
      // replaces whatever stood at the path in an earlier layer.
      const targetParts =
        entry.typeFlag === "1" ? safeEntrySegments(entry.linkPath || "") : [];
      const targetKey = `/${(targetParts || []).join("/")}`;
      for (const facts of [capabilitiesByPath, modesByPath]) {
        const shared = facts?.get(targetKey);
        facts?.delete(key);
        if (shared) {
          facts.set(key, shared);
        }
      }
      continue;
    }
    const caps = entry.capabilities;
    if (
      caps &&
      (caps.permitted.length ||
        caps.inheritable.length ||
        caps.effective.length)
    ) {
      capabilitiesByPath.set(key, caps);
    } else {
      capabilitiesByPath.delete(key);
    }
    if (modesByPath) {
      const specialBits = (entry.mode || 0) & 0o7000;
      if (specialBits) {
        modesByPath.set(key, specialBits);
      } else {
        modesByPath.delete(key);
      }
    }
  }
};

/**
 * Scan one layer tar and return the capability map for that layer alone,
 * keyed by normalised in-image path such as `/usr/bin/demo`.
 *
 * @param {string} layerPath Layer tar on disk, optionally gzip compressed
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @returns {Promise<Map<string, Object>>} Capability map for the layer
 */
export const scanLayerFileCapabilities = async (layerPath, budget) => {
  const capabilitiesByPath = new Map();
  const scanned = await scanLayerEntries(layerPath, budget);
  if (scanned.unknown) {
    return capabilitiesByPath;
  }
  applyScannedLayer(capabilitiesByPath, scanned.entries);
  return capabilitiesByPath;
};

/**
 * Scan layer tars in order and replay them into one capability map, so a
 * whiteout in a later layer removes an entry from an earlier one and a later
 * entry replaces the capabilities of the path it overwrites. A layer the
 * scanner cannot read, such as a zstd layer, suppresses the whole map: a
 * later layer that could not be read may have overwritten any earlier file,
 * so facts replayed from the layers around it cannot be trusted, and an
 * empty map records that unknown rather than a claim that no file carries
 * capabilities.
 *
 * @param {string[]} layerPaths Layer tars in manifest order
 * @param {ExtractBudget} [budget] Budget of the image the layers belong to
 * @returns {Promise<Map<string, Object>>} Capability map keyed by in-image path, empty when any layer is unreadable to the scanner
 */
export const collectLayerFileCapabilities = async (layerPaths, budget) => {
  const capabilitiesByPath = new Map();
  for (const layerPath of layerPaths || []) {
    if (!layerPath) {
      continue;
    }
    const scanned = await scanLayerEntries(layerPath, budget);
    if (scanned.unknown) {
      return new Map();
    }
    applyScannedLayer(capabilitiesByPath, scanned.entries);
  }
  return capabilitiesByPath;
};

/**
 * Scan one layer tar and return the setuid, setgid and sticky bits recorded
 * in its headers, keyed by normalised in-image path. Only paths carrying at
 * least one of those bits appear in the map.
 *
 * @param {string} layerPath Layer tar on disk, optionally gzip compressed
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @returns {Promise<Map<string, number>>} Special mode bits by in-image path
 */
export const scanLayerFileModes = async (layerPath, budget) => {
  const modesByPath = new Map();
  const scanned = await scanLayerEntries(layerPath, budget);
  if (scanned.unknown) {
    return modesByPath;
  }
  applyScannedLayer(new Map(), scanned.entries, modesByPath);
  return modesByPath;
};

/**
 * Replay layer tars in order into one special-mode-bits map, with the same
 * whiteout and overwrite rules as the capability map. A layer the scanner
 * cannot read suppresses the whole map, for the same reason as in
 * `collectLayerFileCapabilities`.
 *
 * @param {string[]} layerPaths Layer tars in manifest order
 * @param {ExtractBudget} [budget] Budget of the image the layers belong to
 * @returns {Promise<Map<string, number>>} Special mode bits by in-image path, empty when any layer is unreadable to the scanner
 */
export const collectLayerFileModes = async (layerPaths, budget) => {
  const modesByPath = new Map();
  for (const layerPath of layerPaths || []) {
    if (!layerPath) {
      continue;
    }
    const scanned = await scanLayerEntries(layerPath, budget);
    if (scanned.unknown) {
      return new Map();
    }
    applyScannedLayer(new Map(), scanned.entries, modesByPath);
  }
  return modesByPath;
};

/**
 * What the layers say about the merged directory that it cannot show by itself.
 *
 * @typedef {Object} LayerTreeFacts
 * @property {Map<string, string>} docLinks Symbolic links among the
 *   documentation directories and copyright files, link path to target
 * @property {Map<string, string>|undefined} pathsByFoldedName On a file system
 *   that ignores case, the path of every file by its case-folded form
 * @property {Map<string, {md5: string, sha1: string, sha256: string}|undefined>} fileDigests
 *   Digests of the files that share one place on such a file system, keyed by
 *   in-image path such as `/usr/bin/demo`. Undefined means not known.
 * @property {LayerFiles} layerFiles Files that are not extracted
 */

const DOC_LINK_PATH = /^usr\/share\/doc\/[^/]+(?:\/copyright)?$/;
const TAR_FILE_TYPES = new Set(["File", "OldFile", "ContiguousFile", "Link"]);

/**
 * Create the facts for an image that is about to be extracted.
 *
 * @param {string} rootDir Merged extraction directory, which must exist
 * @returns {LayerTreeFacts} Facts without any entry
 */
const createLayerTreeFacts = (rootDir) => {
  const name = basename(rootDir);
  const other =
    name === name.toUpperCase() ? name.toLowerCase() : name.toUpperCase();
  const ignoresCase =
    other !== name && safeExistsSync(join(dirname(rootDir), other));
  return {
    docLinks: new Map(),
    pathsByFoldedName: ignoresCase ? new Map() : undefined,
    fileDigests: new Map(),
    layerFiles: new LayerFiles(),
  };
};

/**
 * Forget the documentation links a whiteout removes.
 *
 * @param {Map<string, string>} docLinks Links of earlier layers
 * @param {string} removed Path the whiteout removes or empties
 */
const deleteDocLinks = (docLinks, removed) => {
  if (!removed || `${DOC_DIR}/`.startsWith(`${removed}/`)) {
    docLinks.clear();
  }
  docLinks.delete(removed);
  docLinks.delete(`${removed}/copyright`);
};

/**
 * Remove what an earlier layer has where the current one puts a symbolic link.
 * The link itself is not extracted, and the old file would otherwise pass for
 * the content of the path.
 *
 * @param {string} rootDir Merged extraction directory
 * @param {string[]} parts Path segments of the link
 */
const removeReplacedByLink = (rootDir, parts) => {
  const dir = resolveRealDir(rootDir, parts.slice(0, -1));
  const path = dir && join(dir, parts.at(-1));
  const stats = path && lstatSync(path, { throwIfNoEntry: false });
  // On a disk that ignores case, /usr/bin/HEAD finds /usr/bin/head.
  if (stats && basename(realpathSync.native(path)) !== parts.at(-1)) {
    return;
  }
  if (stats?.isFile()) {
    unlinkSync(path);
  } else if (stats?.isDirectory() && DOC_LINK_PATH.test(parts.join("/"))) {
    safeRmSync(path, { recursive: true, force: true });
  }
};

/**
 * Hash files of a layer that cannot all be on a disk that ignores case, such
 * as xt_MARK.h and xt_mark.h, where the second replaces the first.
 *
 * @param {string} layerPath Layer tar (optionally compressed)
 * @param {string} rootDir Merged directory, without the files of this layer
 * @param {Set<string>} paths Paths to hash
 * @param {LayerTreeFacts} tree Facts to add the digests to
 * @param {ExtractBudget} [budget] Budget of the image, which is not charged
 */
const hashCollidingFiles = async (layerPath, rootDir, paths, tree, budget) => {
  for (const path of paths) {
    // A path known from an earlier collision has its digest. Any other one is
    // on the disk as an earlier layer left it, or only in this layer.
    if (!tree.fileDigests.has(`/${path}`)) {
      const parts = path.split("/");
      const dir = resolveRealDir(rootDir, parts.slice(0, -1));
      const file = dir && join(dir, parts.at(-1));
      tree.fileDigests.set(
        `/${path}`,
        file && lstatSync(file, { throwIfNoEntry: false })?.isFile()
          ? await multiChecksumFile(["md5", "sha1", "sha256"], file)
          : undefined,
      );
    }
  }
  const listBudget = budget ? { ...budget } : undefined;
  await listTar({
    input: createReadStream(layerPath),
    maxDecompressionRatio: IMAGE_DECOMPRESSION_RATIO,
    strict: false,
    onwarn: () => {
      // extractTar reports damaged layers
    },
    onEntry: async (entry) => {
      if (listBudget) {
        chargeExtractBudget(listBudget, entry);
      }
      const path = safeEntrySegments(entry.path)?.join("/");
      if (!paths.has(path) || !TAR_FILE_TYPES.has(entry.type)) {
        return;
      }
      tree.fileDigests.set(`/${path}`, undefined);
      if (entry.type === "Link") {
        return;
      }
      tree.fileDigests.set(`/${path}`, await digestEntry(entry));
    },
  });
};

/**
 * Give each Debian package whose documentation directory is a link to that of
 * another package a copy of the copyright file the link leads to. Symbolic
 * links are not extracted, so the package would have no licence otherwise.
 * Only links from one documentation directory to another count.
 *
 * @param {Map<string, string>} docLinks Links that stand in the merged image
 * @param {string} rootDir Merged extraction directory
 * @param {ExtractBudget} budget Budget the copies are charged to
 */
const materializeDocLinks = (docLinks, rootDir, budget) => {
  for (const link of docLinks.keys()) {
    const wanted = link.endsWith("/copyright") ? link : `${link}/copyright`;
    let path = wanted;
    for (let followed = 0; followed < MAX_DOC_LINKS_FOLLOWED; followed++) {
      const key = docLinks.has(path) ? path : posix.dirname(path);
      const target = docLinks.get(key);
      if (!target) {
        break;
      }
      path = posix
        .resolve("/", posix.dirname(key), target, posix.relative(key, path))
        .slice(1);
      if (!path.startsWith(`${DOC_DIR}/`) || !DOC_LINK_PATH.test(path)) {
        break;
      }
    }
    const parts = path.split("/");
    if (parts.length !== 5 || parts[4] !== "copyright" || path === wanted) {
      continue;
    }
    try {
      const sourceDir = resolveRealDir(rootDir, parts.slice(0, -1));
      const source =
        sourceDir &&
        lstatSync(join(sourceDir, "copyright"), { throwIfNoEntry: false });
      const destDir =
        source?.isFile() &&
        makeRealDir(rootDir, posix.dirname(wanted).split("/"));
      if (!destDir) {
        continue;
      }
      budget.usedBytes += TAR_ENTRY_OVERHEAD_BYTES + source.size;
      if (budget.usedBytes > budget.maxBytes) {
        return;
      }
      copyFileSync(
        join(sourceDir, "copyright"),
        join(destDir, "copyright"),
        constants.COPYFILE_EXCL,
      );
    } catch (_err) {
      // The package has no licence then, as without the link
    }
  }
};

const MAX_DOC_LINKS_FOLLOWED = 8;

/**
 * Prepare the merged directory for the next layer: apply the whiteouts of the
 * layer, remove what it replaces with a symbolic link, and note the facts that
 * extraction loses. The files that are not extracted are hashed here, so that
 * the layer is not read once more for them.
 *
 * @param {string} layerPath Layer tar (optionally compressed)
 * @param {string} rootDir Merged extraction directory
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @param {LayerTreeFacts} tree Facts of the layers so far, updated here
 */
const prepareForLayer = async (layerPath, rootDir, budget, tree) => {
  // Whiteouts concern earlier layers only, so the links of this one are kept
  // apart until the whole layer is read.
  const docLinks = new Map();
  const colliding = new Set();
  const { layerFiles } = tree;
  // Returns a promise for an entry whose content is read, which node-tar awaits
  const prepareForEntry = (entry) => {
    const parts = safeEntrySegments(entry.path);
    if (!parts?.length) {
      return;
    }
    const path = parts.join("/");
    const name = parts.at(-1);
    if (name.startsWith(WHITEOUT_PREFIX)) {
      applyWhiteout(path, rootDir);
      if (name === WHITEOUT_OPAQUE) {
        deleteDocLinks(tree.docLinks, parts.slice(0, -1).join("/"));
        layerFiles.empty(parts.slice(0, -1));
      } else {
        parts[parts.length - 1] = name.slice(WHITEOUT_PREFIX.length);
        layerFiles.remove(parts);
        deleteDocLinks(tree.docLinks, parts.join("/"));
      }
      return;
    }
    layerFiles.replace(parts, entry.type === "Directory");
    if (entry.type === "SymbolicLink") {
      if (DOC_LINK_PATH.test(path)) {
        docLinks.set(path, String(entry.linkpath ?? ""));
      }
      removeReplacedByLink(rootDir, parts);
      return;
    }
    tree.docLinks.delete(path);
    docLinks.delete(path);
    if (tree.pathsByFoldedName && TAR_FILE_TYPES.has(entry.type)) {
      const foldedName = foldFileName(path);
      const earlier = tree.pathsByFoldedName.get(foldedName) ?? path;
      tree.pathsByFoldedName.set(foldedName, path);
      if (earlier !== path) {
        colliding.add(earlier);
      }
      if (earlier !== path || tree.fileDigests.has(`/${path}`)) {
        colliding.add(path);
      }
    }
    if (entry.type === "Link") {
      // A link is created on the disk when both names are extracted
      const target = safeEntrySegments(String(entry.linkpath ?? ""));
      if (
        target?.length &&
        (isHashedInLayer(parts) ||
          (isHashedInLayer(target) &&
            !isExcludedImagePath(parts) &&
            !isSecretImageFile(path, true)))
      ) {
        layerFiles.link(parts, target);
      }
    } else if (TAR_FILE_TYPES.has(entry.type) && isHashedInLayer(parts)) {
      return layerFiles.add(parts, entry);
    }
  };
  // Listing inflates the layer just as extracting it does, so it stops where
  // the extraction will. Only extractTar charges the image's budget.
  const listBudget = budget ? { ...budget } : undefined;
  try {
    // Passing the layer in as `input`, rather than naming the file, keeps
    // node-tar from trying brotli on a name the manifest chose, so listing and
    // extraction decode a layer the same way.
    await listTar({
      input: createReadStream(layerPath),
      maxDecompressionRatio: IMAGE_DECOMPRESSION_RATIO,
      strict: false,
      onwarn: () => {
        // extractTar reports damaged layers
      },
      // A layer can list any number of whiteouts, each with a long name, so
      // each one is applied as it is listed and none is kept.
      onEntry: async (entry) => {
        if (listBudget) {
          chargeExtractBudget(listBudget, entry);
        }
        // This listing does not go through tarFilter(), so it applies the
        // same name length limit itself.
        if (String(entry.path).length > MAX_TAR_ENTRY_PATH_LENGTH) {
          return;
        }
        // One whiteout that cannot be applied (name too long, EACCES) must not
        // abort the layer's extraction, which would hide everything it adds.
        try {
          await prepareForEntry(entry);
        } catch (err) {
          if (DEBUG_MODE) {
            console.log(`Skipping ${entry.path}: ${err.message}`);
          }
        }
      },
    });
  } catch (_err) {
    // extractTar reports unreadable layers
  }
  if (colliding.size) {
    try {
      await hashCollidingFiles(layerPath, rootDir, colliding, tree, budget);
    } catch (_err) {
      // A file whose digest was not reached was not extracted either
    }
  }
  for (const [path, target] of docLinks) {
    tree.docLinks.set(path, target);
  }
};

/**
 * Digests of a regular file that the merged directory holds.
 *
 * @param {string} rootDir Merged extraction directory
 * @param {string[]} parts Path segments of the file
 * @param {LayerTreeFacts} tree Facts of the layers so far
 * @returns {Promise<Object|undefined>} Digests and mode, or undefined when
 *   there is no such file
 */
const digestExtractedFile = async (rootDir, parts, tree) => {
  const path = `/${parts.join("/")}`;
  if (isSecretImageFile(path, true)) {
    return undefined;
  }
  const dir = resolveRealDir(rootDir, parts.slice(0, -1));
  const file = dir && join(dir, parts.at(-1));
  const stats = file && lstatSync(file, { throwIfNoEntry: false });
  if (!stats?.isFile()) {
    return undefined;
  }
  const digests = tree.fileDigests.has(path)
    ? tree.fileDigests.get(path)
    : await multiChecksumFile(["md5", "sha1", "sha256"], file);
  return digests && { ...digests, mode: stats.mode };
};

function reportUnreadableLayer(layer) {
  reportMessage(
    "CDX1708",
    { name: layer },
    { ecosystem: "container", subject: layer },
  );
}

/**
 * Complete inspect data with what the image config says about the platform. The
 * inspect data of an archive has none, nor has that of an image whose platform
 * was chosen here.
 *
 * @param {Object|undefined} inspectData Inspect data, possibly incomplete
 * @param {Object} imageConfig Image config from the archive
 * @returns {Object|undefined} Inspect data with the missing facts
 */
const withConfigFacts = (inspectData, imageConfig) => {
  const platform = toImagePlatform(imageConfig?.os, imageConfig?.architecture);
  if (!inspectData || !platform) {
    return inspectData;
  }
  const facts = {};
  if (!inspectData.Architecture) {
    facts.Architecture = platform.architecture;
  }
  if (!inspectData.Os) {
    facts.Os = platform.os;
  }
  if (
    !inspectData.Created &&
    typeof imageConfig.created === "string" &&
    !Number.isNaN(Date.parse(imageConfig.created))
  ) {
    facts.Created = imageConfig.created;
  }
  return { ...inspectData, ...facts };
};

/**
 * Parse a Docker/containerd manifest file and extract all image layers into a
 * single merged directory. Resolves the last layer's config to determine the
 * container's working directory, and builds the package path list for
 * subsequent analysis.
 *
 * @param {string} manifestFile Path to the manifest.json (or index.json) file
 * @param {Object} localData Local image inspect data (e.g. from `docker inspect`)
 * @param {string} tempDir Temporary directory that holds the unpacked image
 * @param {string} allLayersExplodedDir Directory where all layers are merged
 * @param {Object} options CLI options (uses `options.failOnError`)
 * @param {ExtractBudget} [budget] Budget of the archive the image was
 *   unpacked from, shared by its layers. Defaults to one derived from the
 *   size of the layers in `tempDir`
 * @param {Object} [platform] Platform to take from an archive that holds several
 * @returns {Promise<Object>} Export data object containing `manifest`,
 *   `allLayersDir`, `allLayersExplodedDir`, `lastLayerConfig`,
 *   `lastWorkingDir`, `binPaths`, `fileCapabilities`, `fileModes`, and
 *   `pkgPathList`
 */
export const extractFromManifest = async (
  manifestFile,
  localData,
  tempDir,
  allLayersExplodedDir,
  options,
  budget,
  platform,
) => {
  // Example of manifests
  // [{"Config":"blobs/sha256/dedc100afa8d6718f5ac537730dd4a5ceea3563e695c90f1a8ac6df32c4cb291","RepoTags":["shiftleft/core:latest"],"Layers":["blobs/sha256/eaead16dc43bb8811d4ff450935d607f9ba4baffda4fc110cc402fa43f601d83","blobs/sha256/2039af03c0e17a3025b989335e9414149577fa09e7d0dcbee80155333639d11f"]}]
  // {"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","digest":"sha256:7706ac20c7587081dc7a00e0ec65a6633b0bb3788e0048a3e971d3eae492db63","size":318,"annotations":{"io.containerd.image.name":"docker.io/shiftleft/scan-slim:latest","org.opencontainers.image.ref.name":"latest"}}]}
  let manifest = readArchiveJson(manifestFile);
  let fileCapabilities = new Map();
  let fileModes = new Map();
  let hasUnknownLayer = false;
  let layerTree;
  let lastLayerConfig = {};
  let lastLayerConfigFile = "";
  let selectedManifest;
  let lastWorkingDir = "";
  manifest = resolveArchiveManifest(manifest, tempDir, platform);
  if (Array.isArray(manifest)) {
    selectedManifest = manifest[manifest.length - 1];
    if (manifest.length !== 1) {
      if (DEBUG_MODE) {
        console.log(
          "Multiple image tags was downloaded. Only the last one would be used",
        );
        console.log(selectedManifest);
      }
    }
    const layers = selectedManifest?.Layers || [];
    if (!layers.length && safeExistsSync(tempDir)) {
      const blobFiles = readdirSync(join(tempDir, "blobs", "sha256"));
      if (blobFiles?.length) {
        for (const blobf of blobFiles) {
          layers.push(join("blobs", "sha256", blobf));
        }
      }
    }
    const lastLayer = layers[layers.length - 1];
    // An image that was not unpacked from an archive is as large as its layers
    const imageBudget =
      budget ?? createExtractBudget(getLayersByteSize(tempDir, layers));
    const layerWait = startWait({
      id: "container-image-layers",
      label: "Extracting image layers",
      always: true,
    });
    // The manifest is untrusted and may list one layer file any number of
    // times. Extracting a layer again rewrites everything its earlier
    // extraction wrote, so each file is extracted once, where it is listed
    // last. Files are told apart by device and inode, because several
    // spellings can name one file on a case-insensitive file system.
    const layersToExtract = new Map();
    for (const layer of layers) {
      const containedLayerPath = resolveContainedArchivePath(
        tempDir,
        layer,
        "layer",
      );
      if (!containedLayerPath) {
        continue;
      }
      let layerStat;
      try {
        layerStat = lstatSync(containedLayerPath, { bigint: true });
        if (!layerStat.isFile()) {
          reportUnreadableLayer(layer);
          continue;
        }
      } catch (_e) {
        reportUnreadableLayer(layer);
        continue;
      }
      const layerKey = layerStat.ino
        ? `${layerStat.dev}:${layerStat.ino}`
        : containedLayerPath;
      layersToExtract.delete(layerKey);
      layersToExtract.set(layerKey, { containedLayerPath, layer });
    }
    layerTree = createLayerTreeFacts(allLayersExplodedDir);
    let extractedLayers = 0;
    for (const { containedLayerPath, layer } of layersToExtract.values()) {
      layerWait.update({
        done: extractedLayers,
        total: layersToExtract.size,
        unit: "layers",
        detail: basename(layer),
      });
      extractedLayers += 1;
      if (DEBUG_MODE) {
        console.log(`Extracting layer ${layer} to ${allLayersExplodedDir}`);
      }
      try {
        await prepareForLayer(
          containedLayerPath,
          allLayersExplodedDir,
          imageBudget,
          layerTree,
        );
        const scannedLayer = await scanLayerEntries(
          containedLayerPath,
          imageBudget,
        );
        if (scannedLayer.unknown) {
          hasUnknownLayer = true;
        }
        applyScannedLayer(fileCapabilities, scannedLayer.entries, fileModes);
        await extractTar(
          containedLayerPath,
          allLayersExplodedDir,
          options,
          imageBudget,
        );
        await layerTree.layerFiles.finishLayer((parts) =>
          digestExtractedFile(allLayersExplodedDir, parts, layerTree),
        );
      } catch (err) {
        if (err.code === "TAR_BAD_ARCHIVE") {
          if (DEBUG_MODE) {
            console.log(`Layer ${layer} is empty.`);
          }
        } else {
          console.log(err);
          deferFailOnError(options, {
            ecosystem: "container",
            tool: "docker",
            detail: "reading the image manifest failed",
          });
        }
      }
    }
    materializeDocLinks(layerTree.docLinks, allLayersExplodedDir, imageBudget);
    layerWait.finish(`${layers.length} layer${layers.length === 1 ? "" : "s"}`);
    if (selectedManifest?.Config) {
      lastLayerConfigFile =
        resolveContainedArchivePath(
          tempDir,
          selectedManifest.Config,
          "config",
        ) || "";
    }
    if (!lastLayerConfigFile && lastLayer?.includes("layer.tar")) {
      const lastLayerPath = resolveContainedArchivePath(
        tempDir,
        lastLayer,
        "layer",
      );
      if (lastLayerPath) {
        lastLayerConfigFile = lastLayerPath.replace("layer.tar", "json");
      }
    }
    if (lastLayerConfigFile && safeExistsSync(lastLayerConfigFile)) {
      try {
        lastLayerConfig = JSON.parse(
          readFileSync(lastLayerConfigFile, {
            encoding: "utf-8",
          }),
        );
        const workingDir = lastLayerConfig.config?.WorkingDir;
        // WorkingDir is an in-image path (usually absolute such as /app), so
        // join first to mirror the extraction layout, then keep it only when
        // the result stays inside the merged layers directory.
        const candidateWorkingDir = workingDir
          ? join(allLayersExplodedDir, workingDir)
          : "";
        const workingDirRelative = candidateWorkingDir
          ? relative(
              resolve(allLayersExplodedDir),
              resolve(candidateWorkingDir),
            ).replaceAll("\\", "/")
          : "..";
        const workingDirTooLong = isImagePathTooLong(candidateWorkingDir);
        lastWorkingDir =
          candidateWorkingDir &&
          !workingDirTooLong &&
          (workingDirRelative === "" ||
            (!workingDirRelative.startsWith("..") &&
              !workingDirRelative.split("/").includes("..")))
            ? candidateWorkingDir
            : "";
        if (workingDirTooLong) {
          console.warn(
            `Ignoring image WorkingDir '${workingDir.slice(0, 64)}...': it is too long to exist in the extracted layers.`,
          );
        } else if (candidateWorkingDir && !lastWorkingDir) {
          reportMessage(
            "CDX1709",
            { name: workingDir },
            { ecosystem: "container", subject: workingDir },
          );
        }
      } catch (_err) {
        deferFailOnError(options, {
          ecosystem: "container",
          tool: "docker",
          detail: "reading the image manifest failed",
        });
      }
    }
  }
  let inspectData = localData?.Config
    ? localData
    : lastLayerConfig?.config
      ? {
          ...localData,
          Config: lastLayerConfig.config,
        }
      : localData;
  inspectData = withConfigFacts(inspectData, lastLayerConfig);
  // An image archive names its tags in the manifest, and a reader of the BOM
  // (the migration view's base-image step) wants the image's own name rather
  // than the name of the directory the archive sat in.
  const manifestRepoTags = (selectedManifest?.RepoTags || []).filter(
    (tag) => typeof tag === "string" && tag,
  );
  if (manifestRepoTags.length && !inspectData?.RepoTags?.length) {
    inspectData = { ...inspectData, RepoTags: manifestRepoTags };
  }
  // A Windows image has no POSIX capability or mode facts to record. An
  // image with a layer the scanner could not read records none either,
  // since that layer may have overwritten any file the readable layers
  // described.
  const imageOs =
    `${localData?.Os || lastLayerConfig?.os || lastLayerConfig?.Os || ""}`
      .trim()
      .toLowerCase();
  if (imageOs === "windows" || hasUnknownLayer) {
    fileCapabilities = new Map();
    fileModes = new Map();
  }
  const binPaths = extractPathEnv(inspectData?.Config?.Env);
  const exportData = {
    inspectData,
    manifest,
    allLayersDir: tempDir,
    allLayersExplodedDir,
    lastLayerConfig,
    lastWorkingDir,
    binPaths,
    fileCapabilities,
    fileModes,
    fileDigests: layerTree?.fileDigests,
    layerFiles: layerTree?.layerFiles.toMap(),
    pathsByFoldedName: layerTree?.pathsByFoldedName,
  };
  exportData.pkgPathList = getPkgPathList(exportData, lastWorkingDir);
  return exportData;
};

/**
 * A hint for an image the engine could not export: an image pulled for
 * another platform than the host's, such as `docker pull --platform
 * linux/amd64` on an arm64 Mac, has its layers only for that platform, and
 * the export of the host's platform finds no manifest.
 *
 * @param {Object|undefined} localData inspect data of the image
 * @param {string} imageName image reference as given
 * @returns {string} the hint, or an empty string when the image is for the
 *   host's platform or the platform is unknown
 */
export function containerExportHint(localData, imageName) {
  const hostArch = hostImageArchitecture();
  const platform = inspectedPlatform(localData);
  if (!localData || platform?.architecture === hostArch) {
    return "";
  }
  const hostPlatform = { os: platform?.os || "linux", architecture: hostArch };
  const advice = `Pull the image for the host platform (${pullCommand(imageName, hostPlatform)}). Docker 28 and later can also export an image of another platform.`;
  if (platform) {
    return `The image ${imageName} is built for ${formatImagePlatform(platform)}, but this host runs ${formatImagePlatform(hostPlatform)}, which is the most likely reason the engine could not export it. ${advice}`;
  }
  // A containerd image store leaves the field empty when the content for its
  // own platform is missing.
  return localData.Architecture === ""
    ? `The local copy of the image ${imageName} has no content for the platform of this host, ${formatImagePlatform(hostPlatform)}. ${advice}`
    : "";
}

/**
 * The platform that inspect data names.
 *
 * @param {Object} [localData] Inspect data
 * @returns {Object|undefined} The platform, or undefined when it names none
 */
function inspectedPlatform(localData) {
  return toImagePlatform(
    localData?.Os || "linux",
    localData?.Architecture,
    localData?.Variant,
  );
}

// The facts in inspect data that differ between the platforms of an image. The
// config in the exported archive has those of the platform that is scanned.
const withoutPlatformFacts = ({
  Architecture: _architecture,
  Config: _config,
  Created: _created,
  Os: _os,
  OsVersion: _osVersion,
  RootFS: _rootFs,
  Size: _size,
  Variant: _variant,
  ...localData
}) => localData;

/**
 * Say which platform is scanned when it is not the one the engine would use.
 *
 * @param {string} imageName Image reference
 * @param {Object} platform Platform that is scanned
 * @param {Object} [requested] Platform the user asked for
 * @param {Object[]} [available] Platforms in the local store
 */
const logScannedPlatform = (imageName, platform, requested, available = []) => {
  const name = formatImagePlatform(platform);
  if (!requested && platform.architecture === hostImageArchitecture()) {
    return;
  }
  const others = available
    .map(formatImagePlatform)
    .filter((other) => other !== name);
  const reason = requested
    ? "as requested."
    : `because it is not available locally for the platform of this host.${others.length ? ` Pass --platform to scan ${others.join(" or ")} instead.` : ""}`;
  console.log(`Scanning the image ${imageName} for ${name}, ${reason}`);
};

/**
 * Find the platform to export from the daemon.
 *
 * The list of local platforms and the export of one of them both came with API
 * version 1.48, so a daemon that answers with the list understands the
 * `platform` parameter of the export as well. Other daemons export the one
 * platform they have or consider their own.
 *
 * @param {string} imageName Image reference
 * @param {Object} localData Inspect data of the image
 * @param {Object|undefined} requested Platform the user asked for
 * @param {string} registry Registry of the image
 * @returns {Promise<{platform?: Object, listed?: Object, isDefault?: boolean}>}
 *   The platform to ask for, or `isDefault` when the export without one gives
 *   the right platform. Neither is set when the image store has nothing that fits
 */
const findDaemonPlatform = async (
  imageName,
  localData,
  requested,
  registry,
) => {
  let listed;
  try {
    listed = listImagePlatforms(
      await makeRequest(
        `images/${imageName}/json?manifests=true`,
        "GET",
        registry,
      ),
    );
  } catch (_err) {
    // the daemon is treated as one that cannot list platforms
  }
  if (listed) {
    return {
      platform: pickImagePlatform(listed.available, requested),
      listed,
    };
  }
  return {
    isDefault:
      !requested ||
      isRequestedPlatform(inspectedPlatform(localData), requested),
  };
};

/**
 * Report that the local image store has no content to scan, with a command
 * that gets some.
 *
 * @param {string} imageName Image reference
 * @param {Object|undefined} requested Platform the user asked for
 * @param {Object} [listed] Platforms the daemon listed
 * @param {Object} [localData] Inspect data of the image
 * @param {string} [containerCmd] Container CLI to name in the command
 */
const reportUnusableImage = (
  imageName,
  requested,
  listed,
  localData,
  containerCmd = isPodman ? "podman" : "docker",
) => {
  const known = listed?.known ?? [];
  const local =
    pickImagePlatform(listed?.available ?? []) ?? inspectedPlatform(localData);
  const obtainable = pickImagePlatform(known, requested);
  if (!requested) {
    reportNoCompletePlatform(
      imageName,
      pullCommand(
        imageName,
        obtainable ?? { os: "linux", architecture: hostImageArchitecture() },
        containerCmd,
      ),
    );
    return;
  }
  const alternative = pickImagePlatform(known);
  reportPlatformUnavailable(
    imageName,
    formatImagePlatform(requested),
    obtainable || (!local && !alternative)
      ? pullCommand(imageName, obtainable ?? requested, containerCmd)
      : local
        ? scanCommand(imageName, local)
        : pullCommand(imageName, alternative, containerCmd),
  );
};

const isPlatformOptionUnsupported = (result) => {
  const output = `${result.stderr || ""}`;
  return (
    !!result.error ||
    /unknown flag|unknown option|requires API version/i.test(output)
  );
};

/**
 * Save an image with the container CLI. A CLI cannot list the platforms of a
 * local image, so when the plain command fails for want of one, the usual
 * platforms are tried in the order of preference.
 *
 * @param {string} dockerCmd Container CLI
 * @param {string} imageName Image reference
 * @param {string} imageTarFile Archive to write
 * @param {Object} localData Inspect data of the image
 * @param {Object} [requested] Platform the user asked for
 * @param {boolean} [canPull] Whether the reference can be pulled
 * @returns {{result: Object, localData: Object, platform?: Object, isPlatformProblem?: boolean}}
 *   Result of the last command, and the platform when one was named
 */
const saveImageWithCli = (
  dockerCmd,
  imageName,
  imageTarFile,
  localData,
  requested,
  canPull,
) => {
  const save = (platform) =>
    safeSpawnSync(dockerCmd, [
      "save",
      ...(platform ? ["--platform", formatImagePlatform(platform)] : []),
      "-o",
      imageTarFile,
      imageName,
    ]);
  const isSessionFailure = ({ stderr }) =>
    isWslcCmd(dockerCmd) && isWslcSessionFailure(stderr);
  const hasRequested = (data) =>
    isRequestedPlatform(inspectedPlatform(data), requested);
  if (requested && !hasRequested(localData)) {
    let result = save(requested);
    if (isFailedCommand(result) && canPull) {
      safeSpawnSync(dockerCmd, [
        "pull",
        "--platform",
        formatImagePlatform(requested),
        imageName,
      ]);
      const pulled = readCliInspect(
        safeSpawnSync(dockerCmd, ["image", "inspect", imageName]),
      )?.data;
      localData = pulled ?? localData;
      result = save(hasRequested(pulled) ? undefined : requested);
    }
    return {
      result,
      localData,
      platform: requested,
      isPlatformProblem: isFailedCommand(result) && !isSessionFailure(result),
    };
  }
  const result = save();
  const isPlatformProblem =
    isFailedCommand(result) &&
    !isSessionFailure(result) &&
    (localData.Architecture === "" ||
      /content digest .*not found|platform/i.test(`${result.stderr || ""}`));
  if (!isPlatformProblem) {
    return { result, localData };
  }
  const localPlatform = inspectedPlatform(localData);
  const candidates = [localPlatform, ...commonImagePlatforms()].filter(
    (platform) =>
      platform && (!requested || isRequestedPlatform(platform, requested)),
  );
  for (const platform of candidates) {
    const attempt = save(platform);
    if (!isFailedCommand(attempt)) {
      return { result: attempt, localData, platform };
    }
    if (isPlatformOptionUnsupported(attempt)) {
      break;
    }
  }
  return { result, localData, isPlatformProblem };
};

/**
 * Method to export a container image by using the export feature in docker or podman service.
 * Returns the location of the layers with additional packages related metadata
 */
export const exportImage = async (fullImageName, options) => {
  // Safely ignore local directories
  if (
    !fullImageName ||
    fullImageName === "." ||
    safeExistsSync(resolve(fullImageName))
  ) {
    return undefined;
  }
  if (!isSafeImageReference(fullImageName)) {
    reportMessage(
      "CDX1704",
      { name: fullImageName },
      { ecosystem: "container", subject: fullImageName },
    );
    return undefined;
  }
  if (isDryRun) {
    const imageDetails = parseImageName(fullImageName);
    const requestedRegistryRef = imageDetails.registry
      ? imageDetails.repo
        ? `${imageDetails.registry}/${imageDetails.repo}`
        : imageDetails.registry
      : DOCKER_HUB_REGISTRY;
    await getConnection({}, requestedRegistryRef);
    recordActivity({
      kind: "container",
      reason:
        "Dry run mode blocks container image pull, save, and export operations.",
      status: "blocked",
      target: fullImageName,
    });
    return undefined;
  }
  const platformOption = readPlatformOption(options);
  if (!platformOption) {
    return undefined;
  }
  const requested = platformOption.platform;
  // Try to get the data locally first
  let localData = await getImage(
    fullImageName,
    requested ? formatImagePlatform(requested) : undefined,
  );
  if (!localData) {
    return undefined;
  }
  const { registry, tag, digest } = parseImageName(fullImageName);
  const isImageId =
    isIdOfImage(fullImageName, localData) ||
    FULL_IMAGE_ID_RE.test(fullImageName);
  // Fetch only the latest tag if none is specified
  if (tag === "" && digest === "" && !isImageId) {
    fullImageName = `${fullImageName}:latest`;
  }
  const useCli = needsCliFallback();
  let platform;
  if (!useCli && (requested || !localData.Architecture)) {
    let found = await findDaemonPlatform(
      fullImageName,
      localData,
      requested,
      registry,
    );
    if (requested && !found.platform && !found.isDefault && !isImageId) {
      await pullImagePlatform(fullImageName, requested, registry);
      localData =
        (await inspectDaemonImage([fullImageName], registry))?.data ||
        localData;
      found = await findDaemonPlatform(
        fullImageName,
        localData,
        requested,
        registry,
      );
    }
    if (!found.platform && !found.isDefault) {
      reportUnusableImage(fullImageName, requested, found.listed, localData);
      return undefined;
    }
    platform = found.platform;
    if (platform) {
      logScannedPlatform(
        fullImageName,
        platform,
        requested,
        found.listed.available,
      );
    }
  }
  const tempDir = safeMkdtempSync(join(getTmpDir(), "docker-images-"));
  const allLayersExplodedDir = join(tempDir, "all-layers");
  let manifestFile = join(tempDir, "manifest.json");
  // Windows containers use index.json
  const manifestIndexFile = join(tempDir, "index.json");
  // On Windows or on mac with Rancher Desktop, fallback to invoking cli
  if (useCli) {
    const imageTarFile = join(tempDir, "image.tar");
    const dockerCmd = getContainerCliCmd();
    console.log(
      `About to export image ${fullImageName} to ${imageTarFile} using ${dockerCmd} cli`,
    );
    const saving = startWait({
      id: "container-image-export",
      label: `Saving ${fullImageName} with ${basename(dockerCmd)}`,
      hint: "Still saving. A large image takes long; an archive saved beforehand can be scanned instead.",
    });
    const saved = saveImageWithCli(
      dockerCmd,
      fullImageName,
      imageTarFile,
      localData,
      requested,
      !isImageId,
    );
    const { result } = saved;
    saving.finish();
    if (result.status !== 0 || result.error) {
      if (isWslcCmd(dockerCmd) && isWslcSessionFailure(result.stderr)) {
        printWslcSessionFailureHint();
      }
      if (result.stdout || result.stderr) {
        console.log(
          redactPackageManagerOutput(result.stdout),
          redactPackageManagerOutput(result.stderr),
        );
      }
      removeUnusedExportDir(tempDir);
      if (saved.isPlatformProblem) {
        reportUnusableImage(
          fullImageName,
          requested,
          undefined,
          requested ? saved.localData : undefined,
          basename(dockerCmd),
        );
        return undefined;
      }
      return localData;
    }
    localData = saved.localData;
    platform = saved.platform;
    if (platform) {
      logScannedPlatform(fullImageName, platform, requested);
    }
    await extractTar(imageTarFile, tempDir, options);
    if (DEBUG_MODE) {
      console.log(`Cleaning up ${imageTarFile}`);
    }
    safeRmSync(imageTarFile, { force: true });
  } else {
    const client = await getConnection({}, registry);
    const exportFromDaemon = async (imageName, extraOptions) => {
      const path = `images/${imageName}/get${platform ? `?${imagePlatformQuery(platform)}` : ""}`;
      await extractImageStream(
        countImageBytes(client.stream(path), fullImageName),
        tempDir,
        extraOptions,
      );
    };
    try {
      if (DEBUG_MODE) {
        if (registry?.trim().length) {
          console.log(
            `About to export image ${fullImageName} from ${registry} to ${tempDir}`,
          );
        } else {
          console.log(`About to export image ${fullImageName} to ${tempDir}`);
        }
      }
      await exportFromDaemon(fullImageName, { unlink: true });
    } catch (_err) {
      // A daemon can name a platform in its inspect data and still fail to
      // export it without being asked for it.
      let isExported = false;
      if (!platform) {
        const found = await findDaemonPlatform(
          fullImageName,
          localData,
          requested,
          registry,
        );
        if (found.platform) {
          platform = found.platform;
          logScannedPlatform(
            fullImageName,
            platform,
            requested,
            found.listed.available,
          );
          try {
            await exportFromDaemon(fullImageName, { unlink: true });
            isExported = true;
          } catch (_err) {
            // the image ID is tried next
          }
        } else if (found.listed) {
          removeUnusedExportDir(tempDir);
          reportUnusableImage(fullImageName, requested, found.listed);
          return undefined;
        }
      }
      if (!isExported && localData?.Id && FULL_IMAGE_ID_RE.test(localData.Id)) {
        console.log(`Retrying with ${localData.Id}`);
        try {
          await exportFromDaemon(localData.Id);
        } catch (_err) {
          // ignore
        }
      }
    }
  }
  // Continue with extracting the layers
  if (safeExistsSync(tempDir)) {
    if (safeExistsSync(manifestFile)) {
      // This is fine
    } else if (safeExistsSync(manifestIndexFile)) {
      manifestFile = manifestIndexFile;
    } else {
      reportMessage(
        "CDX1705",
        { name: fullImageName },
        { ecosystem: "container", subject: fullImageName },
      );
      const hint = containerExportHint(localData, fullImageName);
      if (hint) {
        console.log(hint);
      }
      // Nothing was exported, so nothing is left for a scan to remove
      if (!DEBUG_MODE) {
        safeRmSync(tempDir, { recursive: true, force: true });
      }
      return undefined;
    }
    if (DEBUG_MODE) {
      console.log(
        `Image ${fullImageName} successfully exported to directory ${tempDir}`,
      );
    }
    safeMkdirSync(allLayersExplodedDir);
    try {
      return await extractFromManifest(
        manifestFile,
        platform ? withoutPlatformFacts(localData) : localData,
        tempDir,
        allLayersExplodedDir,
        options,
        undefined,
        platform ?? requested,
      );
    } catch (err) {
      removeUnusedExportDir(tempDir);
      if (err instanceof ImagePlatformError) {
        reportArchivePlatform(err, fullImageName);
        return undefined;
      }
      throw err;
    }
  }
  reportMessage(
    "CDX1705",
    { name: fullImageName },
    { ecosystem: "container", subject: fullImageName },
  );
  return undefined;
};

// Directories that hold far more than gems. An image that names one as its gem
// directory would turn the gem scan into a scan of the whole tree.
const BROAD_IMAGE_DIRS = new Set([
  "/bin",
  "/boot",
  "/dev",
  "/etc",
  "/home",
  "/lib",
  "/lib64",
  "/opt",
  "/proc",
  "/root",
  "/run",
  "/sbin",
  "/srv",
  "/sys",
  "/tmp",
  "/usr",
  "/usr/bin",
  "/usr/lib",
  "/usr/lib64",
  "/usr/local",
  "/usr/local/lib",
  "/usr/share",
  "/var",
  "/var/lib",
]);
const MAX_IMAGE_GEM_DIRS = 16;

/**
 * The gem directories an image's environment names in GEM_HOME, GEM_PATH and
 * BUNDLE_PATH. Only absolute paths without `..` segments are kept, so an image
 * cannot steer the scan outside its own root, and each is normalized; the root
 * and broad system directories such as /usr or /var are refused, so an image
 * cannot turn the gem scan into a scan of the whole tree.
 *
 * @param {string[]|undefined} env image config Env entries, `NAME=value`
 * @returns {string[]} absolute in-image directories, deduplicated, at most
 *   MAX_IMAGE_GEM_DIRS
 */
export function imageGemDirs(env) {
  const dirs = new Set();
  if (!Array.isArray(env)) {
    return [];
  }
  for (const entry of env) {
    if (typeof entry !== "string") {
      continue;
    }
    const separator = entry.indexOf("=");
    if (separator <= 0) {
      continue;
    }
    const name = entry.slice(0, separator);
    if (!["GEM_HOME", "GEM_PATH", "BUNDLE_PATH"].includes(name)) {
      continue;
    }
    for (const value of entry.slice(separator + 1).split(":")) {
      // The result is joined with the platform's join(), and on Windows that
      // treats a backslash as a separator too.
      if (!value.startsWith("/") || value.split(/[\\/]/).includes("..")) {
        continue;
      }
      const dir = stripTrailingSlashes(posix.normalize(value));
      if (dir && !BROAD_IMAGE_DIRS.has(dir)) {
        dirs.add(dir);
      }
    }
  }
  return Array.from(dirs).sort().slice(0, MAX_IMAGE_GEM_DIRS);
}

/**
 * The python directories an image's environment names in PYTHONPATH and
 * PYTHONUSERBASE. pip installs into directories outside a site-packages
 * directory through both variables, `pip install --target` being the common
 * layout for distroless images. The same rules as imageGemDirs apply, so an
 * image can neither steer the scan outside its own root nor turn it into a
 * scan of the whole tree.
 *
 * @param {string[]|undefined} env image config Env entries, `NAME=value`
 * @returns {string[]} absolute in-image directories, deduplicated, at most
 *   MAX_IMAGE_GEM_DIRS
 */
export function imagePythonDirs(env) {
  const dirs = new Set();
  if (!Array.isArray(env)) {
    return [];
  }
  for (const entry of env) {
    if (typeof entry !== "string") {
      continue;
    }
    const separator = entry.indexOf("=");
    if (separator <= 0) {
      continue;
    }
    const name = entry.slice(0, separator);
    if (!["PYTHONPATH", "PYTHONUSERBASE"].includes(name)) {
      continue;
    }
    for (const value of entry.slice(separator + 1).split(":")) {
      if (!value.startsWith("/") || value.split(/[\\/]/).includes("..")) {
        continue;
      }
      const dir = stripTrailingSlashes(posix.normalize(value));
      if (dir && !BROAD_IMAGE_DIRS.has(dir)) {
        dirs.add(dir);
      }
    }
  }
  return Array.from(dirs).sort().slice(0, MAX_IMAGE_GEM_DIRS);
}

/**
 * Whether a path still lies inside a directory once symbolic links are
 * resolved. A root filesystem unpacked by other tools keeps the links of the
 * image, and one such as opt -> /opt points at the scanning machine. A path
 * that does not exist is kept, as there is nothing to follow.
 *
 * @param {string} baseDir Directory the path must stay in
 * @param {string} candidatePath Path to check
 * @returns {boolean} true when the real path is inside (or equal to) baseDir
 */
const isRealPathWithinDir = (baseDir, candidatePath) => {
  let inside;
  try {
    inside = relative(realpathSync(baseDir), realpathSync(candidatePath));
  } catch (err) {
    return err?.code === "ENOENT";
  }
  return !isAbsolute(inside) && !inside.split(sep).includes("..");
};

// An image decides how many directories /var/www holds. Above this number the
// directory is scanned once instead of one path per child.
const MAX_WEB_APP_DIRECTORIES = 64;

// What shows that a project or a WordPress site is the web root itself.
const WEB_ROOT_PROJECT_ENTRIES = new Set([
  "composer.json",
  "composer.lock",
  "package.json",
  "wp-content",
  "wp-includes",
]);

/**
 * Paths below a web root such as /var/www to scan: each real directory
 * directly under it, where applications are unpacked, and the web root itself
 * when it directly holds a manifest, a WordPress site, installed Composer
 * packages or an index.php file. A project without packages is only kept when
 * its manifest is at the top of the scanned path, so the web root alone would
 * not do. An application unpacked into the web root is identified by paths
 * relative to it, and many such releases ship an index.php there and no
 * manifest.
 *
 * @param {string} webRoot Directory holding the applications
 * @returns {string[]} Paths to scan
 */
const webAppDirectories = (webRoot) => {
  let entries;
  try {
    entries = readdirSync(webRoot, { withFileTypes: true });
  } catch (_err) {
    return [];
  }
  const directories = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => join(webRoot, entry.name))
    .sort();
  if (directories.length > MAX_WEB_APP_DIRECTORIES) {
    return [webRoot];
  }
  const holdsProject = entries.some(
    (entry) =>
      WEB_ROOT_PROJECT_ENTRIES.has(entry.name) &&
      entry.isDirectory() === entry.name.startsWith("wp-"),
  );
  // A project installed at the web root may ship only its vendor directory.
  const holdsVendor = safeExistsSync(
    join(webRoot, "vendor", "composer", "installed.json"),
  );
  const holdsIndex = entries.some(
    (entry) => entry.name === "index.php" && entry.isFile(),
  );
  return holdsProject || holdsVendor || holdsIndex
    ? [webRoot, ...directories]
    : directories;
};

/**
 * Method to retrieve path list for system-level packages
 */
export const getPkgPathList = (exportData, lastWorkingDir) => {
  const allLayersExplodedDir = exportData.allLayersExplodedDir;
  const allLayersDir = exportData.allLayersDir;
  // The directories below are looked up by name in an untrusted root
  // filesystem, so each must really be inside it. The root is empty when the
  // live system is inventoried, and there is nothing to stay in.
  const rootDir = allLayersDir || allLayersExplodedDir;
  const staysInRoot = (apath) => {
    if (!rootDir || isRealPathWithinDir(rootDir, apath)) {
      return true;
    }
    reportMessage(
      "CDX1709",
      { name: apath },
      { ecosystem: "container", subject: apath },
    );
    return false;
  };
  let pathList = [];
  let knownSysPaths = [];
  // Bug #3565. Try and detect the working directory
  if (lastWorkingDir === "/" || lastWorkingDir === "") {
    if (DEBUG_MODE) {
      console.log("Attempting to detect the work directories ...");
    }
    const possibleWorkDirs = getDirs(allLayersExplodedDir, "*", true, false);
    for (const adir of possibleWorkDirs) {
      if (safeExistsSync(adir) && !lstatSync(adir).isDirectory()) {
        break;
      }
      let ignoreDir = false;
      for (const nonWorkDirs of [
        "/var",
        "/usr",
        "/mnt",
        "/opt",
        "/root",
        "/home",
      ]) {
        if (adir.endsWith(nonWorkDirs)) {
          ignoreDir = true;
          break;
        }
      }
      if (!ignoreDir) {
        knownSysPaths.push(adir);
      }
    }
    if (DEBUG_MODE) {
      console.log("Possible work directories", knownSysPaths);
    }
  }
  if (allLayersExplodedDir && allLayersExplodedDir !== "") {
    knownSysPaths = knownSysPaths.concat([
      join(allLayersExplodedDir, "/usr/local/go"),
      join(allLayersExplodedDir, "/usr/local/bundle"),
      join(allLayersExplodedDir, "/usr/local/lib"),
      join(allLayersExplodedDir, "/usr/local/lib64"),
      join(allLayersExplodedDir, "/opt"),
      join(allLayersExplodedDir, "/root"),
      join(allLayersExplodedDir, "/home"),
      join(allLayersExplodedDir, "/usr/share"),
      join(allLayersExplodedDir, "/usr/src"),
      join(allLayersExplodedDir, "/var/www/html"),
      join(allLayersExplodedDir, "/var/lib"),
      join(allLayersExplodedDir, "/mnt"),
    ]);
  } else if (allLayersExplodedDir === "") {
    knownSysPaths = knownSysPaths.concat([
      join(allLayersExplodedDir, "/usr/local/go"),
      join(allLayersExplodedDir, "/usr/local/bundle"),
      join(allLayersExplodedDir, "/usr/local/lib"),
      join(allLayersExplodedDir, "/usr/local/lib64"),
      join(allLayersExplodedDir, "/opt"),
      join(allLayersExplodedDir, "/root"),
      join(allLayersExplodedDir, "/usr/share"),
      join(allLayersExplodedDir, "/usr/src"),
      join(allLayersExplodedDir, "/var/www/html"),
      join(allLayersExplodedDir, "/var/lib"),
    ]);
  }
  if (allLayersExplodedDir !== undefined) {
    const webRoot = join(allLayersExplodedDir, "/var/www");
    if (staysInRoot(webRoot)) {
      knownSysPaths = knownSysPaths.concat(webAppDirectories(webRoot));
    }
  }
  // The official Ruby images install gems into GEM_HOME=/usr/local/bundle, and
  // an image can point GEM_HOME, GEM_PATH or BUNDLE_PATH anywhere else.
  // As with WorkingDir, a gem directory is kept only when the joined path
  // stays inside the merged layers directory.
  for (const gemDir of imageGemDirs(exportData?.inspectData?.Config?.Env)) {
    const gemScanRoot = join(allLayersExplodedDir || "", gemDir);
    if (
      allLayersExplodedDir &&
      !isPathWithinDir(allLayersExplodedDir, gemScanRoot)
    ) {
      reportMessage(
        "CDX1709",
        { name: gemDir },
        { ecosystem: "container", subject: gemDir },
      );
      continue;
    }
    if (isImagePathTooLong(gemScanRoot)) {
      continue;
    }
    knownSysPaths.push(gemScanRoot);
  }
  // The python directories PYTHONPATH and PYTHONUSERBASE name are scanned
  // with the same bounds as the gem ones.
  for (const pyDir of imagePythonDirs(exportData?.inspectData?.Config?.Env)) {
    const pyScanRoot = join(allLayersExplodedDir || "", pyDir);
    if (
      allLayersExplodedDir &&
      !isPathWithinDir(allLayersExplodedDir, pyScanRoot)
    ) {
      reportMessage(
        "CDX1709",
        { name: pyDir },
        { ecosystem: "container", subject: pyDir },
      );
      continue;
    }
    if (isImagePathTooLong(pyScanRoot)) {
      continue;
    }
    knownSysPaths.push(pyScanRoot);
  }
  if (safeExistsSync(join(allLayersDir, "Files"))) {
    knownSysPaths.push(join(allLayersDir, "Files"));
  }
  /*
  // Too slow
  if (safeExistsSync(path.join(allLayersDir, "Users"))) {
    knownSysPaths.push(path.join(allLayersDir, "Users"));
  }
  */
  if (safeExistsSync(join(allLayersDir, "ProgramData"))) {
    knownSysPaths.push(join(allLayersDir, "ProgramData"));
  }
  const pyInstalls = getDirs(allLayersDir, "Python*/", false, false).filter(
    staysInRoot,
  );
  if (pyInstalls?.length) {
    for (const pyiPath of pyInstalls) {
      const pyDirs = getOnlyDirs(pyiPath, "site-packages");
      if (pyDirs?.length) {
        pathList = pathList.concat(pyDirs);
      }
    }
  }
  if (lastWorkingDir && lastWorkingDir !== "") {
    if (
      lastWorkingDir !== "/" &&
      !lastWorkingDir.includes("/opt/") &&
      !lastWorkingDir.includes("/home/") &&
      !lastWorkingDir.includes("/root/")
    ) {
      // Without trailing separators, so that a WorkingDir naming a directory
      // listed above is not scanned twice.
      let workDir = lastWorkingDir;
      while (
        workDir.length > 1 &&
        (workDir.endsWith("/") || workDir.endsWith(sep))
      ) {
        workDir = workDir.slice(0, -1);
      }
      knownSysPaths.push(workDir);
    }
    // Some more common app dirs
    if (!lastWorkingDir.includes("/app/")) {
      knownSysPaths.push(join(allLayersExplodedDir, "/app"));
    }
    if (!lastWorkingDir.includes("/layers/")) {
      knownSysPaths.push(join(allLayersExplodedDir, "/layers"));
    }
    if (!lastWorkingDir.includes("/data/")) {
      knownSysPaths.push(join(allLayersExplodedDir, "/data"));
    }
    if (!lastWorkingDir.includes("/srv/")) {
      knownSysPaths.push(join(allLayersExplodedDir, "/srv"));
    }
  } else {
    // Bug #3426
    knownSysPaths.push(join(allLayersExplodedDir, "/app"));
    // An unpacked root filesystem comes without a working directory
    knownSysPaths.push(join(allLayersExplodedDir, "/srv"));
  }
  // Known to cause EACCESS error
  knownSysPaths.push(join(allLayersExplodedDir, "/usr/lib"));
  knownSysPaths.push(join(allLayersExplodedDir, "/usr/lib64"));
  // Build path list
  const ecoDirNames = [
    "node_modules",
    "site-packages",
    "gems",
    ".cargo",
    ".composer",
  ];
  for (const wpath of knownSysPaths) {
    if (!staysInRoot(wpath)) {
      continue;
    }
    pathList = pathList.concat(wpath);
    const ecoDirs = getOnlyDirsMulti(wpath, ecoDirNames);
    if (ecoDirs.node_modules.length) {
      pathList.push(ecoDirs.node_modules[0]);
    }
    if (ecoDirs["site-packages"].length) {
      pathList = pathList.concat(ecoDirs["site-packages"]);
    }
    if (ecoDirs.gems.length) {
      pathList.push(ecoDirs.gems[0]);
    }
    if (ecoDirs[".cargo"].length) {
      pathList = pathList.concat(ecoDirs[".cargo"]);
    }
    if (ecoDirs[".composer"].length) {
      pathList = pathList.concat(ecoDirs[".composer"]);
    }
  }
  pathList = Array.from(new Set(pathList)).sort();
  if (DEBUG_MODE) {
    console.log("pathList", pathList);
  }
  return pathList;
};

/**
 * Remove a container image from the local Docker / Podman daemon.
 *
 * @param {string} fullImageName Full image name including tag or digest (e.g. "ubuntu:22.04")
 * @param {boolean} [force=false] When `true`, force-remove the image even if it is in use
 * @returns {Promise<Buffer|undefined>} Raw response buffer from the daemon, or
 *   `undefined` if no daemon connection is available
 */
export const removeImage = async (fullImageName, force = false) => {
  return await makeRequest(`images/${fullImageName}?force=${force}`, "DELETE");
};

/**
 * Retrieve a base64url-encoded authentication token for a registry server by
 * invoking the `docker-credential-<exeSuffix>` credential helper binary.
 * Results are cached in `registry_auth_keys` to avoid redundant subprocess
 * calls.
 *
 * @param {string} exeSuffix Credential helper name suffix (e.g. "osxkeychain", "wincred", "pass")
 * @param {string} serverAddress Registry server address (e.g. "https://index.docker.io/v1/")
 * @returns {string|undefined} Base64url-encoded JSON auth token, or `undefined`
 *   if the helper is unavailable, returns an error, or gives no username or
 *   no secret
 */
export const getCredsFromHelper = (exeSuffix, serverAddress) => {
  const cacheKey = `${exeSuffix}:${normalizeRegistryReference(serverAddress) ?? serverAddress}`;
  if (registry_auth_keys[cacheKey]) {
    return registry_auth_keys[cacheKey];
  }
  let credHelperExe = `docker-credential-${exeSuffix}`;
  if (isWin) {
    credHelperExe = `${credHelperExe}.exe`;
  }
  const result = safeSpawnSync(credHelperExe, ["get"], {
    input: serverAddress,
  });
  if (result.status !== 0 || result.error) {
    if (result.stdout || result.stderr) {
      console.log(
        redactPackageManagerOutput(result.stdout),
        redactPackageManagerOutput(result.stderr),
      );
    }
  } else if (result.stdout) {
    const cmdOutput = Buffer.from(result.stdout).toString();
    try {
      const authPayload = JSON.parse(cmdOutput);
      const username = authPayload.username || authPayload.Username;
      const password = authPayload.password || authPayload.Secret;
      if (!username || !password) {
        return undefined;
      }
      const fixedAuthPayload = {
        username,
        password,
        email: authPayload.email || authPayload.username,
        serveraddress: serverAddress,
      };
      const authKey = toBase64Url(JSON.stringify(fixedAuthPayload));
      registry_auth_keys[cacheKey] = authKey;
      return authKey;
    } catch (_err) {
      return undefined;
    }
  }
  return undefined;
};

/**
 * Append skipped source-file entries to the `internal:SrcFile` properties of matching
 * components. A component matches when its `oci:SrcImage` property value
 * equals the skipped image's `image` field and the source file path is not
 * already listed.
 *
 * @param {Array<{image: string, src: string}>} skippedImageSrcs List of skipped image/source pairs
 * @param {Array<Object>} components CycloneDX component objects to update in place
 */
export const addSkippedSrcFiles = (skippedImageSrcs, components) => {
  if (!skippedImageSrcs?.length) {
    return;
  }
  // Index the components by their oci:SrcImage value once. Both lists grow
  // with the scanned manifests, so walking every component for every skipped
  // entry is quadratic in the number of images.
  const componentsByImage = new Map();
  for (const co of components) {
    let srcImageValue;
    for (const property of co.properties || []) {
      if (property.name === "oci:SrcImage") {
        srcImageValue = property.value;
      }
    }
    if (srcImageValue === undefined) {
      continue;
    }
    if (!componentsByImage.has(srcImageValue)) {
      componentsByImage.set(srcImageValue, []);
    }
    componentsByImage.get(srcImageValue).push(co);
  }
  // Components can share one properties array, so each gets a new array with
  // all of its added source files at the end instead of a push per entry.
  const pendingByComponent = new Map();
  for (const skippedImage of skippedImageSrcs) {
    for (const co of componentsByImage.get(skippedImage.image) || []) {
      let pending = pendingByComponent.get(co);
      if (!pending) {
        pending = {
          added: [],
          known: new Set(
            co.properties
              .filter((property) => property.name === "internal:SrcFile")
              .map((property) => property.value),
          ),
        };
        pendingByComponent.set(co, pending);
      }
      if (!pending.known.has(skippedImage.src)) {
        pending.known.add(skippedImage.src);
        pending.added.push({
          name: "internal:SrcFile",
          value: skippedImage.src,
        });
      }
    }
  }
  for (const [co, pending] of pendingByComponent) {
    if (pending.added.length) {
      co.properties = co.properties.concat(pending.added);
    }
  }
};
