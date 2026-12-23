import http from "node:http";
import path from "node:path";
import process from "node:process";
import { URL } from "node:url";

import bodyParser from "body-parser";
import compression from "compression";
import connect from "connect";

import { validateSpecVersion } from "../cli/cliOptions.js";
import { strictMessage, strictViolation } from "../cli/egressReport.js";
import { createBom, submitBom } from "../cli/index.js";
import { detectRoutesForRun, registerScanTargets } from "../cli/packageRun.js";
import {
  isAllowedHttpHost,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { HOST_SCOPE_PROJECT_TYPES, PROJECT_TYPE_ALIASES } from "../core/env.js";
import { safeExistsSync } from "../core/fs.js";
import {
  boundUntrustedGlobPatterns,
  UNTRUSTED_FILTER_TERM_LIMIT,
  UNTRUSTED_GLOB_EXPANSION_BUDGET,
  UNTRUSTED_GLOB_PATTERN_MAX_LENGTH,
} from "../core/globPatterns.js";
import {
  currentPackagePolicy,
  withPackagePolicy,
} from "../core/packagePolicy.js";
import { isWin } from "../core/paths.js";
import { isSecureModeActive } from "../core/projectTooling.js";
import { resetRunState } from "../core/runState.js";
import { CDXGEN_VERSION } from "../core/state.js";
import { installConsoleShim, ui } from "../core/ui.js";
import { fetchPomXmlAsJson } from "../ecosystems/ecosystems.js";
import { runEvidenceAnalysisPhase } from "../evinser/evinser.js";
import { normalizeOutputFormats } from "../helpers/exportUtils.js";
import {
  buildDependencyTrackBomPayload,
  getDependencyTrackBomUrl,
} from "../helpers/remote/dependency-track.js";
import {
  isCycloneDx20SpecVersion,
  isCycloneDxBom,
} from "../inventory/bomUtils.js";
import { runWithBuildToolRateLimits } from "../inventory/buildToolRateLimit.js";
import {
  DEPENDENCY_TRACK_CDX20_ERROR,
  refreshRenderedBom,
} from "../inventory/cyclonedx20.js";
import { runsEvidenceAnalysis } from "../inventory/dosai.js";
import { SLICES_FILE_OPTIONS } from "../inventory/sliceFileOptions.js";
import {
  buildPurlSourceParentComponent,
  cleanupSourceDir,
  findGitRefForPurlVersionAsync,
  getGitAllowProtocol,
  gitCloneAsync,
  isAllowedPath,
  isAllowedRealPath,
  isAllowedWinPath,
  maybePurlSource,
  maybeRemotePath,
  PURL_REGISTRY_LOOKUP_WARNING,
  parseGitTreeUrl,
  resolveGitUrlFromPurl,
  resolvePurlSourceDirectory,
  sanitizeRemoteUrlForLogs,
  splitSourcePaths,
  validateAndRejectGitSource,
  validatePurlSource,
} from "../inventory/source.js";
import { executeOsQuery } from "../managers/binary.js";
import { applyInternalPackageProperties } from "../stages/postgen/internalPackages.js";
import { postProcess } from "../stages/postgen/postgen.js";
import { convertCycloneDxToSpdx } from "../stages/postgen/spdxConverter.js";
import {
  createRequestPolicy,
  createServerEgressReport,
  operatorPolicyInput,
} from "./packageRequest.js";

// Timeout milliseconds. Default 10 mins
const TIMEOUT_MS =
  Number.parseInt(readEnvironmentVariable("CDXGEN_SERVER_TIMEOUT_MS"), 10) ||
  10 * 60 * 1000;

// Longest local path a request may name. Linux allows 4096 bytes.
const MAX_LOCAL_PATH_LENGTH = 4096;

const ALLOWED_PARAMS = [
  "type",
  "excludeType",
  "multiProject",
  "requiredOnly",
  "noBabel",
  "installDeps",
  "projectId",
  "projectName",
  "projectGroup",
  "projectTag",
  "projectVersion",
  "autoCreate",
  "isLatest",
  "parentUUID",
  "parentProjectName",
  "parentProjectVersion",
  "serverUrl",
  "apiKey",
  "specVersion",
  "format",
  "filter",
  "only",
  "autoCompositions",
  "gitBranch",
  "lifecycle",
  "deep",
  "profile",
  "exclude",
  "includeCrypto",
  "standard",
  "minConfidence",
  "technique",
  "tlpClassification",
  "purlSource",
];

// Options that install packages or run the scanned project's own build tools
// (for example `cargo check`, which runs build.rs), and so execute code from
// the scanned repository.
const CODE_EXECUTION_PARAMS = ["installDeps", "deep"];

// cdxgen has under 300 names for its project types, so no request has a use for
// a longer type or excludeType list than this.
const MAX_REQUEST_PROJECT_TYPES = 1024;

const app = connect();

export { isAllowedHttpHost };

app.use(
  bodyParser.json({
    deflate: true,
    limit: "1mb",
  }),
);
app.use(compression());

function sanitizeStr(s) {
  return s ? s.replace(/[\r\n]/g, "") : s;
}

/**
 * Method to safely parse value passed via the query string or body.
 *
 * @param {string|number|Array<string|number>} raw
 * @returns {string|number|boolean|Array<string|number|boolean>}
 * @throws {TypeError} if raw (or any array element) isn’t string or number
 */
export function parseValue(raw) {
  // handle arrays
  if (Array.isArray(raw)) {
    return raw.map((item) => {
      const t = typeof item;
      if (t === "string") {
        if (item === "true") return true;
        if (item === "false") return false;
        return sanitizeStr(item);
      }
      if (t === "number") {
        return item;
      }
      if (item === null || item === undefined) {
        return item;
      }
      throw new TypeError(`Invalid array element type: ${t}.`);
    });
  }

  // handle single values
  const t = typeof raw;
  if (t === "string") {
    if (raw === "true") return true;
    if (raw === "false") return false;
    return sanitizeStr(raw);
  }
  if (t === "number") {
    return raw;
  }
  if (t === "boolean") {
    return raw;
  }
  if (raw === null || raw === undefined) {
    return raw;
  }
  throw new TypeError(`Invalid value type: ${t}.`);
}

/**
 * Parses allowed query/body parameters into a typed options object.
 * Query parameters take priority over body parameters. Handles the
 * `type` → `projectType` rename, lifecycle-based `installDeps` defaulting,
 * and profile option expansion.
 *
 * @param {Object} q Parsed query string key/value map
 * @param {Object} [body={}] Parsed request body key/value map
 * @param {Object} [options={}] Seed options object to merge results into
 * @returns {Object} Populated options object
 */
export function parseQueryString(q, body = {}, options = {}) {
  const operatorOptions = { ...options };
  // The seed carries the CLI defaults for the slices files, which resolve to
  // one path for every request. A scan must neither start from the slices an
  // earlier request left there nor leave its own behind for the next one, so
  // each scan slices into a temporary directory of its own.
  for (const param of SLICES_FILE_OPTIONS) {
    delete options[param];
  }
  // Priority is query params followed by body
  for (const param of ALLOWED_PARAMS) {
    const raw = q[param] ?? body[param];
    if (raw !== undefined && raw !== null) {
      options[param] = parseValue(raw);
    }
  }
  options.projectType = toProjectTypeList(options.type);
  delete options.type;
  // excludeType is a list of project types too. Left as the string of a query
  // parameter, it would be read one character at a time.
  if (options.excludeType !== undefined) {
    options.excludeType = toProjectTypeList(options.excludeType);
  }
  if (options.lifecycle === "pre-build") {
    options.installDeps = false;
  }
  if (options.profile) {
    applyProfileOptions(options);
  }
  // failOnError ends the process, so one failing request would stop the server
  // for every client.
  options.failOnError = false;
  // With formulation on, includeCrypto also inventories the crypto packages,
  // certificates and keys of the host the server runs on. Like the host-scope
  // project types, that ignores the scan path, so only the operator's own
  // --include-crypto asks for it.
  options.hostCryptoInventory = operatorOptions.includeCrypto === true;
  restrictRequestOptions(options, operatorOptions);
  // A C/C++ scan maps the headers it finds to the development packages
  // installed on this host, which describes the server rather than the scan
  // path, so like the host-scope types it needs a C/C++ start-up type.
  options.hostDevPackages = (
    toProjectTypeList(operatorOptions.type ?? operatorOptions.projectType) || []
  ).some((t) => PROJECT_TYPE_ALIASES.c.includes(t));
  return options;
}

/**
 * Normalise a `type` value from the request or the start-up options, which may
 * be a comma separated string or an array, into a list of project types.
 * Types are lower-cased so that the host-scope refusal below, the operator's
 * own type list and the BOM builders (some of which lower-case the type before
 * matching it, such as the HBOM dispatch) all see the same spelling.
 *
 * @param {string|string[]|undefined} type Project type value
 * @returns {string[]|undefined} Project types, or undefined when none are given
 */
function toProjectTypeList(type) {
  if (type === undefined || type === null || type === "") {
    return undefined;
  }
  const types = (Array.isArray(type) ? type : [type])
    .flatMap((t) => String(t).split(","))
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  return types.length ? types : undefined;
}

/**
 * Stop a request from turning on options that execute code from the scanned
 * repository when the operator has not. In secure mode, or when the server was
 * started with --no-install-deps, a request may turn these options off but
 * never on.
 *
 * @param {Object} options Options parsed from the request
 * @param {Object} operatorOptions Options the server was started with
 * @returns {void}
 */
function restrictRequestOptions(options, operatorOptions) {
  if (!isSecureModeActive() && operatorOptions.installDeps !== false) {
    return;
  }
  for (const param of CODE_EXECUTION_PARAMS) {
    // Only an explicit false from the request changes the operator's choice.
    // Values such as "" or 0 would otherwise pass gates that test `!== false`.
    options[param] =
      operatorOptions[param] === true && options[param] !== false;
  }
}

/**
 * Check request options that the server must refuse outright.
 *
 * @param {Object} reqOptions Options parsed from the request
 * @param {Object} operatorOptions Options the server was started with
 * @returns {Object|null} Error object with status, error and details, or null
 */
export function validateRequestOptions(reqOptions, operatorOptions = {}) {
  const operatorTypes = new Set(
    toProjectTypeList(operatorOptions.type ?? operatorOptions.projectType) ||
      [],
  );
  const hostScopeType = (reqOptions.projectType || []).find(
    (t) => HOST_SCOPE_PROJECT_TYPES.has(t) && !operatorTypes.has(t),
  );
  if (hostScopeType) {
    return {
      status: 403,
      error: "Project Type Not Allowed",
      details: `The '${hostScopeType}' project type scans the server host. Start the server with this type to allow it.`,
    };
  }
  // The purl source mode mirrors the CLI's --purl-source choices; a request
  // that names anything else would otherwise scan in artifact mode silently.
  if (
    reqOptions.purlSource !== undefined &&
    !["artifact", "repo"].includes(reqOptions.purlSource)
  ) {
    return {
      status: 400,
      error: "Unsupported purl source",
      details:
        'The purlSource option of a request must be "artifact" or "repo".',
    };
  }
  // Both type lists are read for every ecosystem of every scanned path, so a
  // list far longer than any real one multiplies the work of a scan. The lists
  // the server was started with are not the request's to bound.
  const countTypes = (type) => toProjectTypeList(type)?.length || 0;
  const tooManyTypes = (requested, operator) =>
    countTypes(requested) >
    Math.max(MAX_REQUEST_PROJECT_TYPES, countTypes(operator));
  if (
    tooManyTypes(
      reqOptions.projectType,
      operatorOptions.type ?? operatorOptions.projectType,
    ) ||
    tooManyTypes(reqOptions.excludeType, operatorOptions.excludeType)
  ) {
    return {
      status: 400,
      error: "Too Many Project Types",
      details: `A request can name at most ${MAX_REQUEST_PROJECT_TYPES} project types in each of type and excludeType.`,
    };
  }
  // Every exclude pattern is matched against every file the scan walks, and
  // brace patterns expand before matching, so one short pattern such as
  // {1..100000}, or a long enough list, can keep the server busy for minutes.
  // A comma separated pattern is a list to the evidence filters, and counts
  // once for each entry. glob also splits a pattern in two for a '..' segment
  // after a '**'.
  if (
    reqOptions.exclude !== operatorOptions.exclude &&
    boundUntrustedGlobPatterns(reqOptions.exclude, { allowBraces: false })
      .refused.length
  ) {
    return {
      status: 400,
      error: "Invalid Exclude Pattern",
      details: `Exclude patterns sent to the server cannot use braces, exceed ${UNTRUSTED_GLOB_PATTERN_MAX_LENGTH} characters, or number more than ${UNTRUSTED_GLOB_EXPANSION_BUDGET}, counting every entry of a comma separated pattern. A pattern with '..' segments after '**' counts as the most patterns glob can split it into.`,
    };
  }
  // The filter and only lists are searched for in every component.
  for (const param of ["filter", "only"]) {
    if (
      reqOptions[param] !== operatorOptions[param] &&
      Array.isArray(reqOptions[param]) &&
      reqOptions[param].length > UNTRUSTED_FILTER_TERM_LIMIT
    ) {
      return {
        status: 400,
        error: "Too Many Filter Terms",
        details: `The '${param}' list sent to the server cannot hold more than ${UNTRUSTED_FILTER_TERM_LIMIT} terms.`,
      };
    }
  }
  if (
    reqOptions.serverUrl &&
    reqOptions.serverUrl !== operatorOptions.serverUrl
  ) {
    const requestedOrigin = urlOrigin(reqOptions.serverUrl);
    if (!requestedOrigin) {
      return {
        status: 400,
        error: "Invalid Server URL",
        details: "The Dependency-Track server URL is invalid.",
      };
    }
    // The operator's API key only ever goes to the operator's server. Other
    // applications can share its origin under another path, so the URL the
    // key would be posted to, path included, has to be the operator's.
    const operatorBomUrl = getDependencyTrackBomUrl(operatorOptions.serverUrl);
    if (
      operatorOptions.apiKey &&
      reqOptions.apiKey === operatorOptions.apiKey &&
      (!operatorBomUrl ||
        getDependencyTrackBomUrl(reqOptions.serverUrl) !== operatorBomUrl)
    ) {
      return {
        status: 400,
        error: "API Key Required",
        details:
          "A request that names its own Dependency-Track server must send its own API key.",
      };
    }
    // CDXGEN_SERVER_ALLOWED_HOSTS only covers git hosts, so in secure mode a
    // server the operator did not configure must be on CDXGEN_ALLOWED_HOSTS.
    if (
      isSecureMode &&
      requestedOrigin !== urlOrigin(operatorOptions.serverUrl) &&
      !readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS")
    ) {
      return {
        status: 403,
        error: "Host Not Allowed",
        details:
          "Set CDXGEN_ALLOWED_HOSTS to let requests choose a Dependency-Track server.",
      };
    }
  }
  if (isSecureMode && reqOptions.includeFormulation && reqOptions.serverUrl) {
    return {
      status: 400,
      error: "Formulation Not Allowed",
      details:
        "Formulation data may contain secrets and is not submitted to Dependency-Track in secure mode.",
    };
  }
  // Dependency-Track ingests CycloneDX 1.x only, so a request that would
  // upload (server URL plus API key) cannot ask for the 2.0 draft.
  if (
    reqOptions.serverUrl &&
    reqOptions.apiKey &&
    isCycloneDx20SpecVersion(reqOptions.specVersion)
  ) {
    return {
      status: 400,
      error: "Unsupported Spec Version For Dependency-Track",
      details: DEPENDENCY_TRACK_CDX20_ERROR,
    };
  }
  return null;
}

/**
 * Check, before the scan, that a request that names a Dependency-Track server
 * gives arguments that can be submitted, so it fails without the work of
 * generating the BOM.
 *
 * @param {Object} reqOptions Options of the request
 * @returns {Object|null} Error object with status, error and details, or null
 */
function validateSubmissionArguments(reqOptions) {
  if (
    reqOptions.serverUrl &&
    reqOptions.apiKey &&
    !buildDependencyTrackBomPayload(reqOptions)
  ) {
    return {
      status: 400,
      error: "Invalid Dependency-Track Submission Arguments",
      details:
        "Provide projectId or projectName (projectVersion defaults to main) and specify the parent project either by UUID or by parent project name and version.",
    };
  }
  return null;
}

function urlOrigin(value) {
  try {
    return new URL(value).origin;
  } catch (_err) {
    return undefined;
  }
}

/**
 * Extracts query parameters from an incoming HTTP request object.
 * Handles repeated keys by collecting their values into an array.
 * Returns an empty object if the URL cannot be parsed.
 *
 * @param {Object} req Node.js/connect HTTP request object
 * @returns {Object} Key/value map of query parameters from the request URL
 */
export function getQueryParams(req) {
  try {
    if (!req?.url) {
      return {};
    }

    const protocol = req.protocol || "http";
    const host = req.headers?.host || "localhost";
    const baseUrl = `${protocol}://${host}`;

    const fullUrl = new URL(req.url, baseUrl);
    const params = Object.create(null);

    // Convert multiple values to an array
    for (const [key, value] of fullUrl.searchParams) {
      if (params[key]) {
        if (Array.isArray(params[key])) {
          params[key].push(value);
        } else {
          params[key] = [params[key], value];
        }
      } else {
        params[key] = value;
      }
    }

    return params;
  } catch (error) {
    // The error carries the request URL it could not parse (Node.js in its
    // input property, other runtimes in its message), and clients send git
    // tokens and Dependency-Track keys in the query string.
    console.error("Error parsing URL:", error?.code || error?.name);
    return {};
  }
}

/**
 * Serialize the BOM response body before any status line is written, so a
 * failure (for example a BOM larger than the maximum string length) can still
 * be answered with an error status.
 *
 * @param {Object|string|undefined} responseBomJson BOM object or pre-rendered string
 * @returns {string|undefined} Serialized body, an empty string when there is no
 *   BOM, or undefined when serialization fails
 */
export function serializeBomResponse(responseBomJson) {
  if (!responseBomJson) {
    return "";
  }
  if (
    typeof responseBomJson === "string" ||
    responseBomJson instanceof String
  ) {
    return String(responseBomJson);
  }
  try {
    return JSON.stringify(responseBomJson, null, null);
  } catch (err) {
    console.log("Unable to serialize the SBOM response", err?.message);
    return undefined;
  }
}

const applyProfileOptions = (options) => {
  switch (options.profile) {
    case "appsec":
      options.deep = true;
      break;
    case "research":
      options.deep = true;
      options.evidence = true;
      options.includeCrypto = true;
      break;
    default:
      break;
  }
};

/**
 * Configure timeout and keepAlive values on the cdxgen HTTP server.
 *
 * @param {import("node:http").Server} cdxgenServer HTTP server instance to configure
 * @returns {void}
 */
const configureServer = (cdxgenServer) => {
  cdxgenServer.headersTimeout = TIMEOUT_MS;
  cdxgenServer.requestTimeout = TIMEOUT_MS;
  cdxgenServer.timeout = 0;
  cdxgenServer.keepAliveTimeout = 0;
};

const ALL_INTERFACES = new Set(["0.0.0.0", "::", "::/128", "::/0"]);

// Registry answers, recorded misses and local cache lookups last for one scan.
// They are emptied whenever no scan is running, so a scan neither starts from
// an earlier scan's answers, which would hide new releases and new downloads,
// nor has its own emptied by a scan running alongside it. That shares them
// between the scans of one busy period, which suits answers that are the same
// for every client. What a scan found out about its own project's
// repositories, the build tools they rate limited, is kept per request
// instead: see runWithBuildToolRateLimits. The build ledger
// behind the introspection verdict is emptied with the shared answers, so a
// BOM is not judged by the build events of an earlier scan.
let activeScans = 0;

function beginScan() {
  if (activeScans === 0) {
    resetRunState();
  }
  activeScans++;
}

function endScan() {
  activeScans--;
  if (activeScans === 0) {
    resetRunState();
  }
}

/**
 * Boot the cdxgen HTTP server.
 *
 * Performs startup security checks (secure mode, host exposure, privileged
 * ports), validates the configured port, registers routes, and begins
 * listening for BOM generation requests.
 *
 * @param {object} options CLI options including `serverHost` and `serverPort`
 * @returns {void}
 */
const start = (options) => {
  // Server mode forces non-interactive NDJSON diagnostics process-wide: a
  // daemon started from a terminal has a TTY stderr, but concurrent requests
  // must never each animate a spinner, and stdout must carry only HTTP bodies.
  ui.configure({ interactive: false, color: false, format: "json" });
  installConsoleShim(ui);
  if (isSecureMode && !process.permission) {
    console.error(
      "SECURE MODE: Node.js permission model not enabled. Use --permission flag.",
    );
    process.exit(1);
  }
  console.log(`cdxgen server version ${CDXGEN_VERSION}`);
  if (ALL_INTERFACES.has(options.serverHost)) {
    console.log("Exposing cdxgen server on all IP address is a security risk!");
    if (isSecureMode) {
      process.exit(1);
    }
  }
  const serverPort = Number(options.serverPort);
  if (!Number.isInteger(serverPort) || serverPort <= 0 || serverPort > 65535) {
    console.log("Invalid server port specified.");
    process.exit(1);
  }
  if (serverPort < 1024) {
    console.log(
      "Running cdxgen server with a privileged port is a security risk!",
    );
    if (isSecureMode) {
      process.exit(1);
    }
  }
  if (
    process.getuid &&
    process.getuid() === 0 &&
    readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true"
  ) {
    console.log("Running cdxgen server as root is a security risk!");
    if (isSecureMode) {
      process.exit(1);
    }
  }
  if (
    !readEnvironmentVariable("CDXGEN_GIT_ALLOWED_HOSTS") &&
    !readEnvironmentVariable("CDXGEN_SERVER_ALLOWED_HOSTS")
  ) {
    console.log(
      "No allowlist for git hosts has been specified. This is a security risk that could expose the system to SSRF vulnerabilities!",
    );
    if (isSecureMode) {
      process.exit(1);
    }
  }
  if (
    isSecureMode &&
    !readEnvironmentVariable("CDXGEN_ALLOWED_PATHS") &&
    !readEnvironmentVariable("CDXGEN_SERVER_ALLOWED_PATHS")
  ) {
    console.log(
      "No allowlist for paths has been specified. This is a security risk that could expose the filesystem and internal secrets!",
    );
    process.exit(1);
  }
  if (/(ext|fd):/i.test(getGitAllowProtocol())) {
    console.log(
      "The Git protocols 'ext' and 'fd' are known to be problematic. Allowing those is a security risk that could expose the system to RCE vulnerabilities!",
    );
    if (isSecureMode) {
      process.exit(1);
    }
  }
  console.log(
    "Listening on",
    options.serverHost,
    serverPort,
    "without authentication!",
  );
  const cdxgenServer = http
    .createServer(app)
    .listen(serverPort, options.serverHost);
  configureServer(cdxgenServer);

  app.use("/health", (_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ status: "OK" }, null, 2));
  });

  const generateSbom = async (req, res) => {
    // Limit to only GET and POST requests
    if (req.method && !["GET", "POST"].includes(req.method.toUpperCase())) {
      res.writeHead(405, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({
          error: "Method Not Allowed",
        }),
      );
    }
    const q = getQueryParams(req);
    let cleanup = false;
    let reqOptions = Object.create(null);
    try {
      reqOptions = parseQueryString(
        q,
        req.body,
        Object.assign(Object.create(null), options),
      );
    } catch (e) {
      res.writeHead(500, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({
          error: e.toString(),
          details:
            "Options can only be of string, number, and array type. No object values are allowed.",
        }),
      );
    }
    const optionsError =
      validateRequestOptions(reqOptions, options) ||
      validateSubmissionArguments(reqOptions);
    if (optionsError) {
      res.writeHead(optionsError.status, {
        "Content-Type": "application/json",
      });
      return res.end(
        JSON.stringify({
          error: optionsError.error,
          details: optionsError.details,
        }),
      );
    }
    // Enforce the v13 CycloneDX spec floor on the HTTP entry point too, so the
    // server cannot be used to request a generation target the CLI rejects.
    if (reqOptions.specVersion !== undefined) {
      const specVersionError = validateSpecVersion(
        reqOptions.specVersion,
        "cdxgen server",
      );
      if (specVersionError) {
        res.writeHead(400, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ error: specVersionError }));
      }
    }
    const filePath = q?.path || q?.url || req?.body?.path || req?.body?.url;
    if (!filePath) {
      res.writeHead(500, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({
          error: "Path or URL is required.",
        }),
      );
    }
    let cloneDir;
    let purlArtifact;
    let srcDir;
    const scanPaths = [];
    beginScan();
    try {
      let sourcePath = filePath;
      let purlResolution;
      // A forge tree URL names a repository, a ref and a subdirectory; the
      // repository is cloned and the scan runs inside the subdirectory.
      // --git-branch (gitBranch of a request) keeps priority over a ref
      // spelled in the URL.
      const gitTreeSource = parseGitTreeUrl(sourcePath, {
        gitBranch: reqOptions.gitBranch,
      });
      if (gitTreeSource?.error) {
        res.writeHead(gitTreeSource.error.status, {
          "Content-Type": "application/json",
        });
        return res.end(
          JSON.stringify({
            error: gitTreeSource.error.error,
            details: gitTreeSource.error.details,
          }),
        );
      }
      if (gitTreeSource?.repoUrl) {
        sourcePath = gitTreeSource.repoUrl;
      }
      // The operator's own configuration applies to the lookups of a purl
      // source, and the host of what was asked for may be asked about it.
      detectRoutesForRun();
      if (maybeRemotePath(sourcePath) || maybePurlSource(sourcePath)) {
        registerScanTargets(sourcePath, reqOptions);
      }
      if (maybePurlSource(sourcePath)) {
        const { prepareArtifactScan } = await import(
          "../inventory/purlArtifacts.js"
        );
        try {
          purlArtifact = await prepareArtifactScan(sourcePath, reqOptions);
        } catch (err) {
          res.writeHead(400, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Unsupported purl source",
              details:
                err instanceof Error
                  ? err.message
                  : "The purl could not be scanned as an artifact.",
            }),
          );
        }
        if (purlArtifact) {
          sourcePath = purlArtifact.dirPath;
          cleanup = true;
        } else {
          const purlValidationError = validatePurlSource(sourcePath);
          if (purlValidationError) {
            res.writeHead(purlValidationError.status, {
              "Content-Type": "application/json",
            });
            return res.end(
              JSON.stringify({
                error: purlValidationError.error,
                details: purlValidationError.details,
              }),
            );
          }
          purlResolution = await resolveGitUrlFromPurl(sourcePath, {
            fetchPomXmlAsJson,
          });
          if (!purlResolution?.repoUrl) {
            res.writeHead(400, { "Content-Type": "application/json" });
            return res.end(
              JSON.stringify({
                error: "Unsupported purl source",
                details:
                  "Unable to resolve the provided package URL to a repository URL.",
              }),
            );
          }
          if (purlResolution.registry) {
            console.warn(
              `${PURL_REGISTRY_LOOKUP_WARNING} Registry: ${sanitizeRemoteUrlForLogs(purlResolution.registry)}, purl type: ${purlResolution.type}, resolved URL: ${sanitizeRemoteUrlForLogs(purlResolution.repoUrl)}`,
            );
          } else {
            console.warn(
              `Resolved repository URL from purl metadata. purl type: ${purlResolution.type}, resolved URL: ${sanitizeRemoteUrlForLogs(purlResolution.repoUrl)}`,
            );
          }
          sourcePath = purlResolution.repoUrl;
        }
      }
      const validationError = validateAndRejectGitSource(sourcePath);
      if (validationError) {
        res.writeHead(validationError.status, {
          "Content-Type": "application/json",
        });
        return res.end(
          JSON.stringify({
            error: validationError.error,
            details: validationError.details,
          }),
        );
      }
      if (maybeRemotePath(sourcePath)) {
        let gitRef = reqOptions.gitBranch;
        if (!gitRef && gitTreeSource?.ref) {
          gitRef = gitTreeSource.ref;
        }
        if (!gitRef && purlResolution?.version) {
          gitRef = await findGitRefForPurlVersionAsync(
            sourcePath,
            purlResolution,
          );
          if (!gitRef) {
            console.warn(
              `Unable to find a matching git tag for version '${purlResolution.version}'. Falling back to repository default branch.`,
            );
          }
        }
        try {
          cloneDir = await gitCloneAsync(sourcePath, gitRef);
        } catch (_err) {
          console.log("Unable to clone repository. See the server log.");
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Unable to clone repository",
              details: "Cloning the repository failed. See the server log.",
            }),
          );
        }
        srcDir = cloneDir;
        if (purlResolution) {
          const cloneRootDir = cloneDir;
          let purlSourceRelativeDir;
          const purlSourceDir = resolvePurlSourceDirectory(
            srcDir,
            purlResolution,
          );
          if (purlSourceDir && purlSourceDir !== cloneRootDir) {
            const relativeDir = path.relative(cloneRootDir, purlSourceDir);
            if (relativeDir.startsWith("..") || path.isAbsolute(relativeDir)) {
              console.warn(
                `Ignoring detected package directory outside clone root: ${purlSourceDir}`,
              );
            } else {
              console.warn(
                `Using package directory '${purlSourceDir}' for purl '${purlResolution.namespace ? `${purlResolution.namespace}/` : ""}${purlResolution.name}'.`,
              );
              srcDir = purlSourceDir;
              purlSourceRelativeDir = relativeDir;
            }
          }
          // The BOM describes the package the purl names, whatever the
          // clone's manifests say, and records the repository, ref and
          // directory the scan was checked out from. The name of the
          // temporary clone directory must never become a component name.
          // A purl without a version keeps the detected identity, which
          // knows the version the repository published.
          const purlParentComponent = buildPurlSourceParentComponent(filePath, {
            repoUrl: purlResolution.repoUrl,
            ref: gitRef,
            directory: purlSourceRelativeDir,
          });
          if (purlParentComponent) {
            reqOptions.parentComponent = purlParentComponent;
          }
        }
        if (gitTreeSource?.subdirectory) {
          const treeSubDir = path.join(
            srcDir,
            ...gitTreeSource.subdirectory.split("/"),
          );
          const relativeDir = path.relative(
            path.resolve(srcDir),
            path.resolve(treeSubDir),
          );
          if (
            relativeDir.startsWith("..") ||
            path.isAbsolute(relativeDir) ||
            !safeExistsSync(treeSubDir)
          ) {
            cleanupSourceDir(cloneDir);
            res.writeHead(400, { "Content-Type": "application/json" });
            return res.end(
              JSON.stringify({
                error: "Subdirectory Not Found",
                details: `The subdirectory '${gitTreeSource.subdirectory}' of the cloned repository does not exist.`,
              }),
            );
          }
          console.warn(
            `Using the subdirectory '${gitTreeSource.subdirectory}' of the cloned repository${gitRef ? ` at ref ${gitRef}` : ""}.`,
          );
          srcDir = treeSubDir;
        }
        // The scan directory is a temporary clone the run removes, so
        // downstream phases keep their own artefacts out of it (see the
        // evidence phase's owned directory).
        reqOptions.scanPathIsTemporary = true;
        cleanup = true;
      } else if (purlArtifact) {
        // The artifact scan reads the temporary directory the module
        // extracted, the way a clone scan reads its checkout, so the local
        // path checks below do not apply.
        srcDir = sourcePath;
      } else {
        srcDir = sourcePath;
        // The allowlist checks and the file discovery of the scan cost time
        // and memory that grow faster than the number of path segments, so a
        // path longer than any the platform accepts is refused first.
        if (
          typeof srcDir === "string" &&
          srcDir.length > MAX_LOCAL_PATH_LENGTH
        ) {
          res.writeHead(400, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Path Too Long",
              details: `The path is longer than ${MAX_LOCAL_PATH_LENGTH} characters.`,
            }),
          );
        }
        // Check where a symlinked path really points as well, so a link inside
        // an allowed directory cannot open a scan of a directory outside it.
        // A comma-separated path names several directories, and every one of
        // them has to pass.
        const requestedPaths = splitSourcePaths(srcDir);
        if (requestedPaths.length <= 1) {
          // One directory: the checks run on srcDir itself.
          srcDir = requestedPaths[0] ?? srcDir;
          if (
            !isAllowedPath(path.resolve(srcDir)) ||
            !isAllowedRealPath(srcDir) ||
            (isWin && !isAllowedWinPath(srcDir))
          ) {
            res.writeHead(403, { "Content-Type": "application/json" });
            return res.end(
              JSON.stringify({
                error: "Path Not Allowed",
                details: "Path is not allowed as per the allowlist.",
              }),
            );
          }
          // Checked after the allowlist, so the answer says nothing about
          // paths outside it.
          if (!safeExistsSync(srcDir)) {
            res.writeHead(404, { "Content-Type": "application/json" });
            return res.end(
              JSON.stringify({
                error: "Path Not Found",
                details: "The path does not exist on the server.",
              }),
            );
          }
        } else {
          // A comma-separated path names several directories, and every one
          // of them has to pass. Only an entry that passed is kept in
          // scanPaths.
          for (const entry of requestedPaths) {
            if (
              !isAllowedPath(path.resolve(entry)) ||
              !isAllowedRealPath(entry) ||
              (isWin && !isAllowedWinPath(entry))
            ) {
              res.writeHead(403, { "Content-Type": "application/json" });
              return res.end(
                JSON.stringify({
                  error: "Path Not Allowed",
                  details: "Path is not allowed as per the allowlist.",
                }),
              );
            }
            scanPaths.push(entry);
          }
          for (const entry of scanPaths) {
            if (!safeExistsSync(entry)) {
              res.writeHead(404, { "Content-Type": "application/json" });
              return res.end(
                JSON.stringify({
                  error: "Path Not Found",
                  details: "The path does not exist on the server.",
                }),
              );
            }
          }
        }
      }
      // An absolute path with a trailing separator names the same directory
      // as without one.
      if (typeof srcDir === "string" && path.isAbsolute(srcDir)) {
        srcDir = path.resolve(srcDir);
      }
      for (const [index, entry] of scanPaths.entries()) {
        if (path.isAbsolute(entry)) {
          scanPaths[index] = path.resolve(entry);
        }
      }
      for (const entry of scanPaths.length ? scanPaths : [srcDir]) {
        if (!path.isAbsolute(entry)) {
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Absolute path needed",
              details: "Relative paths are not supported in server mode.",
            }),
          );
        }
      }
      console.log("Generating SBOM for", srcDir);
      let bomNSData =
        (await createBom(
          scanPaths.length > 1 ? scanPaths : srcDir,
          reqOptions,
        )) || {};
      // A scan that could not start, such as an image archive that cannot be
      // exported, or that produced no BOM must not answer 200 with an empty body.
      if (bomNSData.exportFailure || !bomNSData.bomJson) {
        res.writeHead(422, { "Content-Type": "application/json" });
        return res.end(
          JSON.stringify({
            error: "Unable to generate SBOM",
            details:
              bomNSData.exportFailure ||
              "The scan did not produce an SBOM for the requested path and type.",
          }),
        );
      }
      // AI provenance/oversight detection is opt-in via `-t ai-provenance`; the
      // detected properties are written to the BOM document root BEFORE
      // post-processing so the annotation summary can reference them.
      const isAiProvenanceGeneration =
        Array.isArray(reqOptions.projectType) &&
        reqOptions.projectType.some((t) =>
          ["ai-provenance", "ai-authorship", "aicode", "ai-codegen"].includes(
            t,
          ),
        );
      if (isAiProvenanceGeneration && bomNSData?.bomJson) {
        const { ensureAiProvenanceProperties, ensureAiOversightProperties } =
          await import("../stages/postgen/auditBom.js");
        // Name the scanned directory: without it both collectors fall back to
        // process.cwd(), the server's own directory, which the path allowlist
        // has not checked and which is not what the client asked about.
        const aiProvenanceOptions = { ...reqOptions, path: srcDir };
        ensureAiProvenanceProperties(bomNSData.bomJson, aiProvenanceOptions);
        await ensureAiOversightProperties(
          bomNSData.bomJson,
          aiProvenanceOptions,
        );
      }
      bomNSData = await postProcess(
        bomNSData,
        {
          ...reqOptions,
          executeOsQuery,
          scanRoots: scanPaths.length > 1 ? scanPaths : undefined,
        },
        srcDir,
      );
      // A request with includeCrypto, or the research profile that turns it
      // on, asks for the crypto evidence the CLI collects with atom and the
      // analyzers. Run the same evidence phase the CLI runs, so the response
      // carries it; the response contract (a BOM document) is unchanged. The
      // phase works on one directory, so a request naming several paths keeps
      // the inventory-only BOM, and a spec version the analyzers cannot read
      // keeps it too, since prepareDB would otherwise stop the server for it.
      if (
        runsEvidenceAnalysis(reqOptions) &&
        bomNSData?.bomJson &&
        scanPaths.length <= 1
      ) {
        const requestSpecVersion = Number(reqOptions.specVersion);
        if (reqOptions.specVersion && requestSpecVersion < 1.5) {
          console.log(
            "Skipping the evidence analysis: it requires the input SBOM in CycloneDX 1.5 format or above.",
          );
        } else {
          bomNSData = await runEvidenceAnalysisPhase(
            bomNSData,
            reqOptions,
            { _: [srcDir] },
            srcDir,
          );
          applyInternalPackageProperties(
            bomNSData.internalBomJson ?? bomNSData.bomJson,
          );
          // The evidence phase mutates the 1.x model; the rendered 2.0
          // document is refreshed once here, before formats and the response
          // are built.
          refreshRenderedBom(bomNSData, reqOptions);
        }
      }
      const requestedFormats = normalizeOutputFormats(reqOptions.format);
      let responseBomJson = bomNSData.bomJson;
      if (
        requestedFormats.includes("spdx") &&
        isCycloneDxBom(bomNSData?.bomJson)
      ) {
        // The SPDX converter reads the 1.x shape; at 2.0 that is the
        // internal model rather than the rendered document.
        responseBomJson = convertCycloneDxToSpdx(
          bomNSData.internalBomJson ?? bomNSData.bomJson,
          reqOptions,
        );
      }
      if (reqOptions.serverUrl && reqOptions.apiKey) {
        let serverHostname;
        try {
          serverHostname = new URL(reqOptions.serverUrl).hostname;
        } catch (err) {
          // The error carries the URL it could not parse, credentials included.
          console.log("Invalid Dependency-Track server URL", err.message);
          res.writeHead(400, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Invalid Server URL",
              details: "The Dependency-Track server URL is invalid.",
            }),
          );
        }
        if (!isAllowedHttpHost(serverHostname)) {
          res.writeHead(403, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Host Not Allowed",
              details: "The URL host is not allowed as per the allowlist.",
            }),
          );
        }
        if (isSecureMode && !reqOptions.serverUrl?.startsWith("https://")) {
          console.log(
            "Dependency Track API server is used with a non-https url, which poses a security risk.",
          );
        }
        // Log the URL the upload goes to. The URL as given may carry a user
        // name, a password or a query-string token, none of which is sent.
        console.log(
          "Publishing SBOM %s to Dependency Track",
          reqOptions.projectName,
          getDependencyTrackBomUrl(reqOptions.serverUrl),
        );
        try {
          await submitBom(reqOptions, bomNSData.bomJson);
        } catch (error) {
          // Any failed submission is an error for the client, with one body
          // shape. The client gets the error list only when Dependency-Track
          // itself sent one; every other failure, a refused connection, a
          // 401, a redirect or an unreadable answer, gets the same text, so
          // the answer does not tell an open port from a closed one. The
          // reason goes to the log, without the URL, the key or the token.
          const errorMessages = error.response?.body?.errors;
          const status = error.response?.statusCode;
          console.log(
            "Dependency-Track submission failed:",
            status ? `HTTP ${status}` : error.code || error.name || "error",
          );
          let details = "The Dependency-Track submission failed.";
          if (errorMessages) {
            details = (
              Array.isArray(errorMessages) ? errorMessages : [errorMessages]
            )
              .map((message) =>
                typeof message === "string" ? message : JSON.stringify(message),
              )
              .join("; ");
          } else if (status === 200 && error.name === "ParseError") {
            // The server accepted the request and answered with a body that is
            // not the JSON of Dependency-Track, such as a page of a proxy. The
            // upload may have been taken, so a retry could upload twice.
            details =
              "The Dependency-Track server answered 200 with a body that is not JSON, so the upload may have been accepted.";
          }
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(
            JSON.stringify({
              error: "Unable to submit the SBOM to the Dependency-Track server",
              details,
            }),
          );
        }
      }
      const responseBody = serializeBomResponse(responseBomJson);
      if (responseBody === undefined) {
        res.writeHead(500, { "Content-Type": "application/json" });
        return res.end(
          JSON.stringify({
            error: "Unable to serialize SBOM",
            details: "The generated SBOM could not be serialized.",
          }),
        );
      }
      // Under strict the SBOM is still produced, and uploaded when asked, but
      // the request fails, since a tool or a request was withheld.
      const violation = strictViolation(currentPackagePolicy().summary());
      if (violation) {
        res.writeHead(422, { "Content-Type": "application/json" });
        return res.end(
          `${JSON.stringify({
            error: "Internal Package Policy Not Met",
            details: strictMessage(violation),
          }).slice(0, -1)},"bom":${responseBody || "null"}}\n`,
        );
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(`${responseBody}\n`);
    } catch (err) {
      if (!res.headersSent) {
        console.log("Unable to generate SBOM", err);
        res.writeHead(500, { "Content-Type": "application/json" });
        return res.end(
          JSON.stringify({
            error: "Unable to generate SBOM",
            details: "Unexpected server error while generating SBOM.",
          }),
        );
      }
      console.log("Error while generating SBOM response", err);
      res.destroy();
    } finally {
      endScan();
      if (cleanup && purlArtifact) {
        purlArtifact.cleanup();
      } else if (cleanup && cloneDir) {
        cleanupSourceDir(cloneDir);
      }
    }
  };

  const egressReport = createServerEgressReport(options);
  const policyInput = operatorPolicyInput(options);
  // Each request has its own policy, so concurrent scans never see each
  // other's patterns, routes or scan targets.
  const generateUnderPolicy = (req, res) => {
    const request = createRequestPolicy(
      policyInput,
      getQueryParams(req),
      req.body,
    );
    if (!request.policy) {
      res.writeHead(request.status, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({ error: request.error, details: request.details }),
      );
    }
    return withPackagePolicy(request.policy, async () => {
      try {
        return await generateSbom(req, res);
      } finally {
        egressReport.add(request.policy);
      }
    });
  };

  // Requests overlap, and a rate limit one scan's build tool met stops that
  // tool for that scan only.
  app.use("/sbom", (req, res) =>
    runWithBuildToolRateLimits(() => generateUnderPolicy(req, res)),
  );
};

export { configureServer, start };
