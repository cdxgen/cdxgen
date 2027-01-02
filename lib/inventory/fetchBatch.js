/**
 * Batched registry HTTP, via `cdxrs fetch` when it is available and a JS pool
 * otherwise.
 *
 * The registry metadata functions in `lib/ecosystems/ecosystems.js` know every
 * URL they are going to need before they need any of them, but fetch them one
 * at a time with an `await` in a `for` body. That is the cost this module
 * removes: the URLs are handed off in a single batch, fetched concurrently with
 * a shared per-host rate policy, and returned as a map that the existing loops
 * read instead of the network.
 *
 * There is one policy layer (`fetchRate.js`, mirrored by the Rust `rate.rs`)
 * and two transports. When the `cdxrs` binary is available it is preferred for
 * the JSON it can carry. When it is absent, disabled, or unusable, and whenever
 * a dry run, secure mode or a host allowlist is in force, the JS pool runs
 * every request through `cdxgenAgent` so those policies, the activity recorder
 * and the test cassette interceptor all still apply. The JS pool keeps the same
 * on-disk conditional cache as cdxrs (`fetchDiskCache.js`), in the same
 * directory and layout. A fetch override (`CDXGEN_FETCH_CONCURRENCY`,
 * `CDXGEN_FETCH_HOST_CONCURRENCY` or `CDXGEN_FETCH_HOST_INTERVAL_MS`) keeps
 * every batch on the JS pool as well, because cdxrs accepts no interval flag
 * and its per-host flag would replace the cap for every host, published
 * policies included.
 *
 * Two properties are deliberate and load-bearing:
 *
 * 1. **No field derivation happens here or in Rust.** Both transports return
 *    registry documents verbatim; every `p.description`, `p.license`,
 *    provenance property and SPDX lookup is still computed by the same
 *    JavaScript that computes it on the serial path. Neither transport can
 *    therefore produce a different SBOM — both can only produce the same one
 *    sooner. An earlier design derived fields in Rust and diverged from the
 *    JS on all three registries it covered.
 *
 * 2. **Fallback is per URL, not per run.** A URL that the batch could not
 *    resolve for a transport reason is left to the caller, whose own request
 *    goes through {@link gatedGet} and the same per-host gate. A URL the server
 *    answered with an error status, after the batch's retries, is recorded as
 *    such, so the caller does not ask again only to get the same answer, and a
 *    404 or 410 is remembered for the rest of the run.
 */

import { createHash } from "node:crypto";

import {
  BLOCKED_HOST_ERROR_CODE,
  cdxgenAgent,
  DEBUG_MODE,
  DRY_RUN_ERROR_CODE,
  isDryRun,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { isLedgerEnabled, recordDegradation } from "../core/buildLedger.js";
import { reportMessage } from "../core/messages.js";
import {
  createInternalPackageError,
  currentPackagePolicy,
  INTERNAL_PACKAGE_ERROR_CODE,
} from "../core/packagePolicy.js";
import {
  decodeRegistryUrl,
  findInternalRequest,
} from "../core/registryUrlDecoders.js";
import { registerRunReset } from "../core/runState.js";
import { resolveCacheDir } from "./cacheDir.js";
import {
  cdxrsAvailable,
  cdxrsCapabilities,
  cdxrsSupportsFetchPolicy,
  runCdxrs,
} from "./cdxrs.js";
import {
  diskCacheable,
  diskCacheGet,
  diskCacheNoteWritten,
  diskCachePut,
  diskCachePutMiss,
  diskCacheRefresh,
  isCacheHostDirName,
} from "./fetchDiskCache.js";
import {
  credentialsFor,
  fetchOverrides,
  GLOBAL_CONCURRENCY,
  makeSemaphore,
  policyFor,
  RateLimiter,
} from "./fetchRate.js";
import { trackLookups } from "./lookupProgress.js";

/** Envelope version understood by this bridge; must match Rust's. */
const BATCH_SCHEMA_VERSION = 1;

/**
 * Timeout for one batch. Registry I/O for a large project legitimately takes
 * minutes on a cold cache, so this is far longer than the bridge default; both
 * the Rust subprocess and each JS request bound themselves on their own.
 */
const DEFAULT_BATCH_TIMEOUT_MS = 600_000;

/**
 * Maximum retry attempts for a transient failure (5xx, 429, transport errors).
 * Matches the Rust client's `MAX_RETRIES` so the two transports have the same
 * retry budget.
 */
const MAX_RETRIES = 3;

/**
 * Cap for exponential backoff, including jitter. Matches `rate.rs`/`client.rs`.
 */
const BACKOFF_CAP_MS = 30_000;

/**
 * Ceiling on the whole retry sequence of one request, back-off sleeps included.
 * A request keeps a global and a per-host permit while it sleeps, so how long
 * it may do so is not left to the server. Matches the Rust client's
 * `--request-deadline` default.
 */
const REQUEST_DEADLINE_MS = 120_000;

let _availabilityChecked = false;
let _available = false;

// ---------------------------------------------------------------------------
// JS batcher state.
//
// The in-flight map deduplicates concurrent requests for the same URL *across*
// batches: two `prefetchJson` calls that overlap in time and share a URL share
// a single HTTP request. The per-batch deduplication (identical URLs in the
// same request list) is handled by the `seen` Set before dispatch. Together
// these guarantee one request per unique URL under concurrency, which the
// serial path got for free from `await`-in-a-loop and which the in-memory
// `responseCache` cannot provide because it is populated only after a response
// arrives.
// ---------------------------------------------------------------------------

/** @type {Map<string, Promise<BatchEntry>>} Keyed by `${url}|${accept}|${authRealm}`. */
const _inFlight = new Map();

/** @type {Map<string, {sem: ReturnType<typeof makeSemaphore>, limiter: RateLimiter}>} */
const _hostSemaphores = new Map();

/** @type {Map<string, RateLimiter>} Kept for the external-delay count; cleared on reset. */
const _hostLimiters = new Map();

/**
 * The longest name DNS can carry, in octets (RFC 1035). A URL names whatever
 * host the scanned content does, at any length; a longer one cannot exist, so
 * it is refused before it becomes a cache path, a gate or a request.
 */
const MAX_HOST_NAME_LENGTH = 255;

const _globalSemaphore = makeSemaphore(GLOBAL_CONCURRENCY);

/**
 * Hosts that rate-limit by client IP and escalate the block when it keeps
 * receiving requests. Maven Central's documented blocks grow to as long as 30
 * days for sustained over-use, so a 429 from any of these pauses every further
 * request to that host instead of being retried.
 */
const CIRCUIT_BREAKER_HOSTS = new Map([
  ["repo1.maven.org", "maven-central"],
  ["repo.maven.apache.org", "maven-central"],
  ["search.maven.org", "maven-search"],
  ["central.sonatype.com", "maven-search"],
]);

/** How long a paused host stays paused when the server sends no Retry-After. */
const DEFAULT_CIRCUIT_OPEN_MS = 10 * 60 * 1000;

/** Host to the time its pause ends. */
const _openCircuits = new Map();

/**
 * Requests a host may answer with HTTP 429, after their retries, before it is
 * paused. Maven Central and its search are paused on the first.
 */
const RATE_LIMITED_REQUESTS_BEFORE_PAUSE = 3;

/** Host to the number of its requests that ended in HTTP 429 this run. */
const _rateLimitedRequests = new Map();

/**
 * The longest pause that count leads to, whatever Retry-After asks. The answer
 * that asks may come from wherever the scanned project sent the request, and a
 * server that is never idle does not reset its run state.
 */
const RATE_LIMITED_PAUSE_MAX_MS = 60 * 60 * 1000;

/**
 * Requests that answered 404 or 410, so that no later pass of the same run asks
 * again. Keyed by {@link missKey}, with the time the entry lapses, so that a
 * process that never resets its run state still sees new releases.
 */
const _definiteMisses = new Map();
const DEFINITE_MISS_TTL_MS = 60 * 60 * 1000;

registerRunReset("fetch:misses-and-rate-limits", () => {
  _definiteMisses.clear();
  _rateLimitedRequests.clear();
  // The pause that count leads to ends with the run as well: the scanned
  // project named the requests behind it, so it says nothing to the next scan.
  // Maven Central and the GitHub API limit this machine whichever run asked,
  // so their pauses last until they lapse.
  for (const host of _openCircuits.keys()) {
    if (!CIRCUIT_BREAKER_HOSTS.has(host) && !isGitHubApiHost(host)) {
      _openCircuits.delete(host);
    }
  }
});

// The scanned content names the hosts, so the gates of one run are not left to
// the next for nothing. Between runs no request holds a permit, and a gate that
// has opened behaves as a new one would, so it is forgotten. One that is still
// closed is kept: the host is owed the rest of its interval, or the delay it
// asked for.
registerRunReset("fetch:host-gates", () => {
  for (const [host, { limiter }] of _hostSemaphores) {
    if (limiter.isOpen) {
      _hostSemaphores.delete(host);
      _hostLimiters.delete(host);
    }
  }
});

/**
 * How long requests to a host are still paused.
 *
 * @param {string} host Hostname.
 * @returns {number} Milliseconds, 0 for a host that may be asked.
 */
export function hostPauseMs(host) {
  const until = _openCircuits.get(host.toLowerCase()) ?? 0;
  return Math.max(0, until - Date.now());
}

/**
 * Whether requests to a host are paused.
 *
 * @param {string|null} host Hostname.
 * @returns {boolean}
 */
export function isHostCircuitOpen(host) {
  if (!host) {
    return false;
  }
  const until = _openCircuits.get(host.toLowerCase());
  if (until === undefined) {
    return false;
  }
  if (until > Date.now()) {
    return true;
  }
  _openCircuits.delete(host.toLowerCase());
  return false;
}

/**
 * Pause requests to a host, for at least {@link DEFAULT_CIRCUIT_OPEN_MS} or for
 * as long as the server asked. Warns once per pause.
 *
 * @param {string} host Hostname.
 * @param {{delayMs?: number|null, cause?: string, quiet?: boolean, minimumMs?: number}} [details]
 *   Server-supplied delay, a short description of what happened, whether to
 *   pause without a warning or a degradation record (for failures that are not
 *   the host's doing, such as a dry run or an allowlist block), and the
 *   shortest pause, which a host that says exactly when it recovers sets to 0.
 * @returns {void}
 */
export function openHostCircuit(
  host,
  { delayMs, cause, quiet, minimumMs = DEFAULT_CIRCUIT_OPEN_MS } = {},
) {
  if (!host) {
    return;
  }
  const key = host.toLowerCase();
  const wasOpen = isHostCircuitOpen(key);
  // A host that said how long to wait is paused that long, but not for less
  // than `minimumMs`. One that did not is paused for the default.
  const pauseMs = delayMs
    ? Math.max(delayMs, minimumMs)
    : DEFAULT_CIRCUIT_OPEN_MS;
  const until = Date.now() + pauseMs;
  _openCircuits.set(key, Math.max(until, _openCircuits.get(key) || 0));
  if (wasOpen || quiet) {
    return;
  }
  const minutes = Math.ceil((_openCircuits.get(key) - Date.now()) / 60000);
  const what = cause || "rate limited this machine";
  const breaker = CIRCUIT_BREAKER_HOSTS.get(key);
  let advice =
    "The components it would describe keep the metadata found locally.";
  if (breaker === "maven-search") {
    advice =
      "Archives that state no Maven coordinates are named from their content with a low confidence, or listed as files. Set SEARCH_MAVEN_ORG=false to turn these lookups off.";
  } else if (isGitHubApiHost(key)) {
    advice = readEnvironmentVariable("GITHUB_TOKEN")
      ? ""
      : "Set GITHUB_TOKEN to raise the limit.";
  } else if (breaker === "maven-central") {
    advice =
      "Only local caches are read; set MAVEN_CENTRAL_MIRROR=true or MAVEN_CENTRAL_URL.";
  }
  reportMessage(
    "CDX1801",
    { host },
    {
      subject:
        `${host} ${what} and is skipped for ${minutes} minute(s). ${advice}`.trim(),
    },
  );
  recordPolicyDegradationOnce("policy.rate-limited", {
    ecosystem: "generic",
    impact: "licenses",
    detail: `${host} ${what}, so further requests to it were skipped.`,
  });
}

/**
 * Clear every paused host. Tests only.
 *
 * @returns {void}
 */
export function resetHostCircuits() {
  _openCircuits.clear();
  _rateLimitedRequests.clear();
}

/**
 * The error a request to a paused host fails with, shaped like an HTTP 429 so
 * callers treat it the way they treat the response that opened the circuit.
 *
 * @param {string} host Hostname.
 * @returns {Error}
 */
function hostCircuitOpenError(host) {
  const err = new Error(
    `Response code 429 (requests to ${host} are paused after it rate limited this run)`,
  );
  err.name = "HTTPError";
  err.code = "CDXGEN_HOST_CIRCUIT_OPEN";
  err.statusCode = 429;
  err.response = { statusCode: 429, headers: {} };
  return err;
}

/**
 * Open the circuit for a breaker host that answered 429.
 *
 * @param {string|null} host Hostname.
 * @param {number|undefined} status HTTP status.
 * @param {Object} [headers] Response headers.
 * @returns {boolean} True when the circuit was opened.
 */
function tripOnRateLimit(host, status, headers) {
  if (
    status !== 429 ||
    !host ||
    !CIRCUIT_BREAKER_HOSTS.has(host.toLowerCase())
  ) {
    return false;
  }
  openHostCircuit(host, {
    delayMs: parseRetryAfter({ headers }),
    cause: "answered HTTP 429 (rate limited)",
  });
  return true;
}

/**
 * The pause a 429 from a host may lead to. Maven Central and the GitHub API
 * limit this machine and say when it recovers, so their wait is kept. Any other
 * host may be one the scanned project named, so its wait is capped at
 * {@link RATE_LIMITED_PAUSE_MAX_MS}.
 *
 * @param {string} host Hostname.
 * @param {number} delayMs Back-off the server asked for.
 * @returns {number}
 */
function boundedPauseMs(host, delayMs) {
  if (CIRCUIT_BREAKER_HOSTS.has(host.toLowerCase()) || isGitHubApiHost(host)) {
    return delayMs;
  }
  return Math.min(delayMs, RATE_LIMITED_PAUSE_MAX_MS);
}

/**
 * Whether a host is GitHub's REST API, or the GitHub Enterprise API that
 * `GITHUB_API_URL` names. It reports its quota in response headers rather than
 * with a 429.
 *
 * @param {string|null} host Hostname.
 * @returns {boolean}
 */
function isGitHubApiHost(host) {
  const lower = host?.toLowerCase();
  if (!lower) {
    return false;
  }
  if (lower === "api.github.com") {
    return true;
  }
  const configured = readEnvironmentVariable("GITHUB_API_URL");
  return !!configured && extractHost(configured)?.toLowerCase() === lower;
}

/**
 * Pause the GitHub API when it says the quota is used up: a 403 or 429 with no
 * requests remaining, or a secondary limit that sends Retry-After. GitHub says
 * when the quota resets, so the pause lasts exactly that long.
 *
 * @param {string|null} host Hostname.
 * @param {number|undefined} status HTTP status.
 * @param {Object} [headers] Response headers.
 * @returns {boolean} True when the API was paused.
 */
function tripOnGitHubQuota(host, status, headers) {
  if (!isGitHubApiHost(host) || (status !== 403 && status !== 429)) {
    return false;
  }
  const remaining = headers?.["x-ratelimit-remaining"];
  if (String(remaining) !== "0" && headers?.["retry-after"] === undefined) {
    return false;
  }
  openHostCircuit(host, {
    delayMs: parseRetryAfter({ headers }),
    cause: "reports that its API rate limit is used up",
    minimumMs: 0,
  });
  return true;
}

/**
 * Count a request to a host that ended in HTTP 429 once its retries ran out,
 * and pause the host once it has refused several. Breaker hosts are paused on
 * the first by {@link tripOnRateLimit}.
 *
 * @param {string|null} host Hostname.
 * @param {Object} [headers] Response headers, for the server's back-off.
 * @returns {void}
 */
function noteRateLimited(host, headers) {
  if (!host || CIRCUIT_BREAKER_HOSTS.has(host.toLowerCase())) {
    return;
  }
  const key = host.toLowerCase();
  const count = (_rateLimitedRequests.get(key) || 0) + 1;
  _rateLimitedRequests.set(key, count);
  if (count >= RATE_LIMITED_REQUESTS_BEFORE_PAUSE) {
    const delayMs = parseRetryAfter({ headers });
    openHostCircuit(host, {
      delayMs: delayMs && boundedPauseMs(host, delayMs),
      cause: `answered HTTP 429 (rate limited) to ${count} requests`,
    });
  }
}

/**
 * The key a definite miss is remembered under: the URL, and the credential it
 * was asked with, since a private document can be missing to an anonymous
 * request only. A credential enters the key as a digest, never as itself.
 *
 * @param {string} url Request URL.
 * @param {{authRealm?: string, headers?: Object}} [request] Request details.
 * @returns {string}
 */
function missKey(url, { authRealm, headers } = {}) {
  const authorization = headers?.Authorization || headers?.authorization;
  const credential = authorization
    ? createHash("sha256").update(String(authorization)).digest("hex")
    : "";
  return `${url}|${authRealm || ""}|${credential}`;
}

/**
 * The status a request answered with when it was last asked this run, if that
 * was 404 or 410.
 *
 * @param {string} key Key from {@link missKey}.
 * @returns {number|undefined}
 */
function rememberedMiss(key) {
  const miss = _definiteMisses.get(key);
  if (!miss) {
    return undefined;
  }
  if (miss.until > Date.now()) {
    return miss.status;
  }
  _definiteMisses.delete(key);
  return undefined;
}

/**
 * Remember a 404 or 410 for the rest of the run.
 *
 * @param {string} key Key from {@link missKey}.
 * @param {number|undefined} status HTTP status.
 * @returns {void}
 */
function rememberIfMissing(key, status) {
  if (status === 404 || status === 410) {
    _definiteMisses.set(key, {
      status,
      until: Date.now() + DEFINITE_MISS_TTL_MS,
    });
  }
}

/**
 * Statistics from the most recent batch, or null when no batch has run.
 *
 * Exposed so a test can assert that the Rust path was *used*, not merely
 * available: a silent fallback to the JS agent would otherwise make a parity
 * comparison compare the JS path with itself and pass.
 */
let _lastStats = null;

/**
 * @returns {Object|null} Stats from the last batch (requests, unique, ok,
 *   failures, cacheHits, elapsedMs, peakConcurrency), or null.
 */
export function lastBatchStats() {
  return _lastStats;
}

/**
 * Whether batched fetching through cdxrs is available.
 *
 * Memoized because the probe spawns the binary, and this is consulted once per
 * metadata function rather than once per run.
 *
 * @returns {boolean} True when `cdxrs fetch` can be used.
 */
export function batchFetchAvailable() {
  if (_availabilityChecked) {
    return _available;
  }
  _availabilityChecked = true;
  _available = cdxrsAvailable("fetch").available === true;
  return _available;
}

/** @type {boolean|undefined} Memoized result of the token capability probe. */
let _githubTokenCapable;

/**
 * Whether the cdxrs binary accepts a per-request `githubToken`, which it sends
 * only over https to github.com and api.github.com. Older builds ignore the
 * field, so GitHub requests stay on the JS pool for them.
 *
 * @returns {boolean}
 */
function cdxrsTakesGitHubToken() {
  if (_githubTokenCapable === undefined) {
    _githubTokenCapable =
      batchFetchAvailable() &&
      cdxrsCapabilities("fetch").has(CDXRS_GITHUB_TOKEN_CAPABILITY);
  }
  return _githubTokenCapable;
}

/** The capability a cdxrs build lists when it accepts `githubToken`. */
const CDXRS_GITHUB_TOKEN_CAPABILITY = "fetch-github-token";

/** The capability a cdxrs build lists when its rate table has deps.dev. */
const CDXRS_DEPS_DEV_CAPABILITY = "fetch-deps-dev";

/**
 * A plain owner or repository name, the only kind of segment a composed
 * GitHub API path may contain.
 */
const GITHUB_PATH_SEGMENT = /^[A-Za-z0-9._-]+$/;

/**
 * Whether a request is a GitHub API lookup cdxgen composed itself: it opted
 * in with `ambientGitHubAuth`, and its URL is
 * `https://api.github.com/repos/<owner>/<repo>` or that path followed by
 * `/license`, with plain owner and repository names, the default port, and
 * no userinfo, query or fragment, written exactly as the URL parser would
 * write it. Only such a request is handed to cdxrs with
 * a token, so a URL taken from the scanned project never carries one.
 *
 * @param {{url?: string, ambientGitHubAuth?: boolean}} request
 * @returns {boolean}
 */
export function isComposedGitHubApiRequest(request) {
  if (request?.ambientGitHubAuth !== true || typeof request.url !== "string") {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(request.url);
  } catch {
    return false;
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname.toLowerCase() !== "api.github.com" ||
    parsed.port !== "" ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    request.url.includes("?") ||
    request.url.includes("#") ||
    parsed.href !== request.url
  ) {
    return false;
  }
  const segments = parsed.pathname.split("/");
  if (segments[0] !== "" || segments[1] !== "repos") {
    return false;
  }
  const names = segments.slice(2, 4);
  const rest = segments.slice(4);
  if (
    names.length !== 2 ||
    !names.every(
      (name) => GITHUB_PATH_SEGMENT.test(name) && name !== "." && name !== "..",
    )
  ) {
    return false;
  }
  return rest.length === 0 || (rest.length === 1 && rest[0] === "license");
}

/**
 * Reset the memoized availability probe and the JS batcher's in-flight map.
 * Tests only.
 */
export function resetBatchFetchAvailability() {
  _availabilityChecked = false;
  _available = false;
  _githubTokenCapable = undefined;
  _lastStats = null;
  _inFlight.clear();
  _hostSemaphores.clear();
  _hostLimiters.clear();
}

/**
 * The outcome recorded for a single URL in a batch.
 *
 * @typedef {Object} BatchEntry
 * @property {boolean} ok Whether a body was obtained.
 * @property {*} [body] Parsed response body when `ok`.
 * @property {number} [status] HTTP status, when the server produced one.
 * @property {boolean} [definite] True when the status is a final answer (a 4xx
 *   other than 429), or the body was refused, and re-requesting it in JS would
 *   be pointless.
 * @property {boolean} [refused] True when cdxrs refused the body for its size,
 *   its gzip expansion ratio or the batch-wide byte budget.
 * @property {Object} [headers] Response headers of a failed request, when the
 *   JS pool made it. cdxrs reports no headers.
 */

/**
 * Build the cdxrs fetch arguments for cache control.
 *
 * JS is the authority for the cache directory, so `--cache-dir` is always
 * passed when a directory resolves. `--no-cache` and `--cache-ttl` are passed
 * only when the user opts in.
 *
 * @returns {string[]} Extra args for `cdxrs fetch`.
 */
function buildCacheArgs() {
  const args = [];
  if (
    readEnvironmentVariable("CDXGEN_NO_CACHE") === "true" ||
    readEnvironmentVariable("CDXGEN_NO_CACHE") === "1"
  ) {
    args.push("--no-cache");
    return args;
  }
  const dir = resolveCacheDir();
  if (dir) {
    args.push("--cache-dir", dir);
  }
  if (readEnvironmentVariable("CDXGEN_CACHE_TTL") != null) {
    const ttl = Number.parseInt(
      readEnvironmentVariable("CDXGEN_CACHE_TTL"),
      10,
    );
    if (Number.isFinite(ttl) && ttl >= 0) {
      args.push("--cache-ttl", String(ttl));
    }
  }
  return args;
}

/**
 * Fetch a batch of registry URLs concurrently.
 *
 * Dispatches to the Rust subprocess when it is available (it brings the D26
 * on-disk cache), and to the JS pool otherwise. Both transports return a map
 * keyed by URL with the same entry shape, so callers do not know — and do not
 * need to know — which one ran.
 *
 * @param {Array<{url: string, accept?: string, authRealm?: string, responseType?: ("json"|"text"|"buffer"), headers?: Object, ambientGitHubAuth?: boolean, deadlineMs?: number, identifier?: {type: string, namespace?: string, name: string}}>} requests
 *   URLs to fetch. `identifier` names the package the URL asks about. A request
 *   that would tell an untrusted host an internal name is answered
 *   `{ok: false, status: 451, definite: true, internal: true}` without
 *   reaching the network or the disk cache. Duplicates are fine; they are coalesced. Set
 *   `ambientGitHubAuth` only on a URL cdxgen composed itself from the GitHub
 *   API base, never on one taken from the scanned project: it lets the
 *   request carry `GITHUB_TOKEN`. `deadlineMs` shortens the time that the JS
 *   pool gives the request and its retries.
 * @param {Object} [options]
 * @param {number} [options.timeoutMs] Override the Rust batch timeout.
 * @returns {Promise<Map<string, BatchEntry>>} Map keyed by URL. Empty when
 *   prefetching is disabled (cassette replay) or the request list is empty;
 *   never empty for "no binary", which is the whole point of the JS pool.
 */
export async function prefetchJson(requests, options = {}) {
  const empty = new Map();
  if (!Array.isArray(requests) || !requests.length) {
    return empty;
  }
  if (!prefetchEnabled()) {
    return empty;
  }

  // The URL is the correlation id: callers look results up by the URL they
  // were going to request anyway, so there is no separate id to keep in sync.
  // Internal names are dropped before anything else, so they reach neither a
  // cache nor a transport. A URL asked about twice is dropped if either
  // request says it names one.
  const policy = currentPackagePolicy();
  const answered = new Map();
  for (const request of requests) {
    if (!request?.url || answered.has(request.url)) {
      continue;
    }
    const internal = findInternalRequest(
      policy,
      request.url,
      request.identifier,
    );
    if (internal) {
      policy.recordSuppressed(internal.ecosystem, "internal-name");
      answered.set(request.url, internalEntry());
    }
  }
  const seen = new Set(answered.keys());
  const unique = [];
  for (const request of requests) {
    if (!request?.url || seen.has(request.url)) {
      continue;
    }
    seen.add(request.url);
    const { identifier, ...rest } = request;
    // Both transports key their caches on the realm, so it is settled here.
    unique.push({
      ...rest,
      authRealm: credentialRealm(request),
      ...(identifier && policy.active ? { identifier } : {}),
    });
  }
  if (!unique.length) {
    return answered.size ? answered : empty;
  }

  // A paused host is not asked again, and neither is a document that answered
  // 404 or 410 earlier in the run. Those URLs fail at once and definitely, so
  // callers do not retry them on their own either.
  const runnable = [];
  for (const request of unique) {
    const missing = rememberedMiss(missKey(request.url, request));
    if (missing) {
      answered.set(request.url, { ok: false, status: missing, definite: true });
    } else if (isHostCircuitOpen(extractHost(request.url))) {
      answered.set(request.url, { ok: false, status: 429, definite: true });
    } else {
      runnable.push(request);
    }
  }
  if (!runnable.length) {
    return answered;
  }
  const lookups = trackLookups(runnable.length);
  let results;
  try {
    results =
      cdxrsMayFetch() &&
      batchFetchAvailable() &&
      runnable.every(cdxrsCanServe) &&
      cdxrsMayApplyPolicy(policy, runnable)
        ? await rustBatchFetch(runnable, options, lookups.done)
        : await jsBatchFetch(runnable, lookups.done);
  } finally {
    lookups.close();
  }
  for (const request of runnable) {
    rememberIfMissing(
      missKey(request.url, request),
      results.get(request.url)?.status,
    );
  }
  for (const [url, entry] of answered) {
    results.set(url, entry);
  }
  return results;
}

/** The answer to a request refused because it names an internal package. */
function internalEntry() {
  return { ok: false, status: 451, definite: true, internal: true };
}

/**
 * Whether cdxrs can keep internal names in for these requests. It follows
 * redirects on its own, so it needs to apply the policy itself. A request
 * about an internal package, which can only be one to a trusted host, stays on
 * the JS pool when some pattern cannot be handed to cdxrs.
 *
 * @param {Object} policy The run's package policy
 * @param {Array<{url: string, identifier?: Object}>} requests
 * @returns {boolean}
 */
function cdxrsMayApplyPolicy(policy, requests) {
  if (!policy.active) {
    return true;
  }
  if (!cdxrsSupportsFetchPolicy()) {
    return false;
  }
  return (
    policy.fetchPolicy().complete ||
    !requests.some(
      (request) =>
        (request.identifier && policy.isInternal(request.identifier)) ||
        decodeRegistryUrl(request.url).identifiers.some((identifier) =>
          policy.isInternal(identifier),
        ),
    )
  );
}

/**
 * Whether cdxrs may make this run's requests at all.
 *
 * cdxrs opens its own connections, so the rules cdxgenAgent applies to every
 * request would not reach them: a dry run makes no request, secure mode allows
 * only HTTPS and follows no redirect, and `CDXGEN_ALLOWED_HOSTS` names the only
 * hosts that may be contacted. While any of them is in force the JS pool makes
 * every request, through cdxgenAgent. A fetch override
 * (`CDXGEN_FETCH_CONCURRENCY`, `CDXGEN_FETCH_HOST_CONCURRENCY` or
 * `CDXGEN_FETCH_HOST_INTERVAL_MS`) keeps every request on the pool too,
 * because cdxrs has no interval flag and its per-host concurrency flag would
 * replace the cap for every host, published policies included.
 *
 * @returns {boolean}
 */
function cdxrsMayFetch() {
  return (
    !fetchOverrides.overridden &&
    !isDryRun &&
    !isSecureMode &&
    !readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS")
  );
}

/**
 * Whether cdxrs can serve a request without losing part of it.
 *
 * The protocol carries a URL, an `accept` value and an opaque `authRealm`, and
 * types a result body as JSON. Two kinds of request therefore have no faithful
 * representation in it and run on the JS pool instead:
 *
 * - a non-JSON `responseType`, since the envelope has nowhere to put HTML;
 * - request-specific `headers`, since the envelope has no field for them and
 *   cdxrs would silently drop the credential, turning an authenticated lookup
 *   into an anonymous one;
 * - any GitHub host, except a GitHub API lookup cdxgen composed itself (see
 *   {@link isComposedGitHubApiRequest}) when the cdxrs build accepts a
 *   per-request `githubToken` and reports a spent quota. cdxrs is started
 *   without `GITHUB_TOKEN` in its environment, and a request that is not a
 *   composed lookup never carries the token, on either transport. Older
 *   builds neither take the token nor report the quota, so every GitHub
 *   request stays on the pool for them;
 * - anything addressed to a host whose rate policy only one transport knows.
 *   crates.io's crawler policy allows one request per second with no
 *   parallelism, and package.elm-lang.org has a JS-only allowance because
 *   rate.rs carries no row for it. Both transports keep separate gates, so a
 *   batch split across the two would issue twice the agreed rate; the JS pool
 *   owns these hosts so there is one gate to reason about;
 * - a request to deps.dev, when the cdxrs build has no row for it in its rate
 *   table. It would send as many at once as to a registry on a CDN;
 * - a URL whose host cannot name a directory of its own, or that has no host
 *   to check. cdxrs is started with `--cache-dir` and keeps each host's
 *   entries in a directory named after it, which it sweeps for expired files
 *   before the first read. `.` and `..` are valid URL hosts, and the URL is
 *   often the scanned project's to choose (a lockfile's registry, an `.npmrc`
 *   scope), so cdxrs would sweep the fetch directory or the cache root above
 *   it. The JS cache writes nothing for such a host.
 *
 * The pool applies the same global and per-host concurrency and rate policy, so
 * the batching win is unaffected; only the on-disk cache is skipped.
 *
 * @param {{url?: string, responseType?: string, headers?: Object}} request
 * @returns {boolean}
 */
function cdxrsCanServe(request) {
  if (request.responseType && request.responseType !== "json") {
    return false;
  }
  if (request.headers && Object.keys(request.headers).length) {
    return false;
  }
  const host = extractHost(request.url);
  if (!isCacheHostDirName(host)) {
    return false;
  }
  if (isSingleGateHost(host)) {
    return false;
  }
  if (isGitHubApiHost(host) || isGitHubHost(host)) {
    return isComposedGitHubApiRequest(request) && cdxrsTakesGitHubToken();
  }
  if (host === "api.deps.dev") {
    return cdxrsCapabilities("fetch").has(CDXRS_DEPS_DEV_CAPABILITY);
  }
  return true;
}

/**
 * Whether a hostname belongs to crates.io, including its index and CDN hosts.
 *
 * @param {string|null} host Hostname, or null when the URL did not parse.
 * @returns {boolean}
 */
export function isCratesHost(host) {
  if (!host) {
    return false;
  }
  const lower = host.toLowerCase();
  return lower === "crates.io" || lower.endsWith(".crates.io");
}

/**
 * Whether a host's rate policy lives in the JS table alone and therefore needs
 * every request to pass through the one gate the JS pool holds.
 *
 * @param {string|null} host Hostname, or null when the URL did not parse.
 * @returns {boolean}
 */
export function isSingleGateHost(host) {
  if (!host) {
    return false;
  }
  return isCratesHost(host) || host.toLowerCase() === "package.elm-lang.org";
}

/**
 * Most URLs sent to one `cdxrs fetch` run. The envelope comes back as a single
 * JSON string and V8 caps strings at ~512 MB, while a full npm packument is a
 * few hundred KB on average and tens of MB for the largest packages. One run
 * per workspace therefore outgrew the limit on large pnpm workspaces (issue
 * 4393); runs of this size stay far below it for any realistic mix.
 */
const RUST_FETCH_CHUNK_SIZE = 250;

/**
 * Run the batch through the `cdxrs fetch` subprocess and translate its
 * envelope into the shared result shape.
 *
 * The URLs go out in chunks of {@link RUST_FETCH_CHUNK_SIZE}, one run at a time
 * so each host still sees a single rate gate. A chunk whose envelope is still
 * too large to deliver is split in half and retried, which is cheap because
 * the first attempt filled the cdxrs disk cache. A chunk that fails for any
 * other reason falls back to the JS pool on its own, so one bad run never
 * costs the rest of the batch its Rust fetch.
 *
 * @param {Array<{url: string, accept?: string, authRealm?: string}>} unique
 *   Already deduplicated by URL.
 * @param {Object} options Options with `timeoutMs`.
 * @returns {Promise<Map<string, BatchEntry>>}
 */
async function rustBatchFetch(unique, options, onDone) {
  const pending = [];
  for (let i = 0; i < unique.length; i += RUST_FETCH_CHUNK_SIZE) {
    pending.push(unique.slice(i, i + RUST_FETCH_CHUNK_SIZE));
  }
  const results = new Map();
  const chunkStats = [];
  while (pending.length) {
    const chunk = pending.shift();
    const outcome = await rustFetchChunk(chunk, options);
    if (outcome.reason === "stdout-too-large" && chunk.length > 1) {
      const middle = Math.ceil(chunk.length / 2);
      pending.unshift(chunk.slice(0, middle), chunk.slice(middle));
      continue;
    }
    if (!outcome.results) {
      // Not "binary absent" (that never reaches here), so fall through to the
      // JS pool rather than returning nothing: a transient cdxrs crash must
      // not take this chunk's concurrency with it.
      for (const [url, entry] of await jsBatchFetch(chunk, onDone)) {
        results.set(url, entry);
      }
      chunkStats.push(_lastStats);
      continue;
    }
    for (const [url, entry] of outcome.results) {
      results.set(url, entry);
    }
    onDone?.(chunk.length);
    chunkStats.push(outcome.stats);
  }
  _lastStats = combineBatchStats(chunkStats);
  if (DEBUG_MODE && _lastStats) {
    const s = _lastStats;
    console.log(
      `cdxrs fetch: ${s.requests} url(s), ${s.unique} unique, ${s.ok} ok, ${s.failures} failed, ${s.cacheHits} cached, peak concurrency ${s.peakConcurrency}, ${s.elapsedMs} ms`,
    );
  }
  return results;
}

/**
 * Add up the stats of the runs that served one batch. Numeric fields sum
 * because the runs are sequential, except peak concurrency, which is the
 * widest run. Per-host entries under `hosts` are combined the same way.
 *
 * @param {Array<Object|null|undefined>} parts Stats from each run.
 * @returns {Object|null} Combined stats, or null when no run reported any.
 */
function combineBatchStats(parts) {
  const reported = parts.filter(Boolean);
  if (!reported.length) {
    return null;
  }
  if (reported.length === 1) {
    return reported[0];
  }
  const combined = addStats({}, reported);
  // Host names come from the requested URLs, so they are keyed in a Map:
  // `__proto__` is a valid host name and must not reach Object.prototype.
  const hosts = new Map();
  for (const part of reported) {
    for (const [host, entry] of Object.entries(part.hosts || {})) {
      hosts.set(host, addStats(hosts.get(host) || {}, [entry]));
    }
  }
  if (hosts.size) {
    combined.hosts = Object.fromEntries(hosts);
  }
  return combined;
}

function addStats(target, parts) {
  for (const part of parts) {
    for (const [key, value] of Object.entries(part)) {
      if (typeof value !== "number") {
        continue;
      }
      target[key] =
        key === "peakConcurrency"
          ? Math.max(target[key] || 0, value)
          : (target[key] || 0) + value;
    }
  }
  return target;
}

/**
 * Run one chunk through `cdxrs fetch`.
 *
 * @param {Array<{url: string, accept?: string, authRealm?: string}>} chunk
 * @param {Object} options Options with `timeoutMs`.
 * @returns {Promise<{results?: Map<string, BatchEntry>, stats?: Object, reason?: string}>}
 *   `results` when the run succeeded; otherwise the reason it did not.
 */
async function rustFetchChunk(chunk, options) {
  const payload = { requests: [] };
  let carriesToken = false;
  for (const request of chunk) {
    currentPackagePolicy().recordRequest(extractHost(request.url));
    const githubToken = rustRequestToken(request);
    carriesToken ||= !!githubToken;
    payload.requests.push({
      id: request.url,
      url: request.url,
      ...(request.accept ? { accept: request.accept } : {}),
      ...(request.authRealm
        ? { authRealm: request.authRealm }
        : githubToken
          ? { authRealm: "github-auth" }
          : {}),
      ...(githubToken ? { githubToken } : {}),
    });
  }

  // Present only when there are patterns. It holds pattern text, so the
  // payload is treated as a secret and never spilled to a file.
  const fetchPolicy = currentPackagePolicy().fetchPolicy();
  if (fetchPolicy) {
    const { trustedHosts, internalTokens } = fetchPolicy;
    payload.policy = { trustedHosts, internalTokens };
  }

  const cacheArgs = buildCacheArgs();
  const { ok, stdout, reason } = await runCdxrs("fetch", {
    content: JSON.stringify(payload),
    timeoutMs: options.timeoutMs || DEFAULT_BATCH_TIMEOUT_MS,
    args: cacheArgs,
    secretContent: carriesToken || !!fetchPolicy,
  });
  if (!ok) {
    if (DEBUG_MODE && reason !== "disabled" && reason !== "binary-not-found") {
      console.log(
        reason === "stdout-too-large" && chunk.length > 1
          ? `cdxrs fetch output for ${chunk.length} url(s) is too large; retrying in two halves.`
          : `cdxrs fetch unavailable (${reason}); falling back to the JS batch pool.`,
      );
    }
    return { reason };
  }
  // A run paces its byte-ceiling passes by its own writes alone, so this
  // process keeps the count for all of them. Every body the run stored is in
  // the envelope, so its size stands for what the run added.
  if (cacheArgs.includes("--cache-dir")) {
    diskCacheNoteWritten(stdout.length);
  }

  let envelope;
  try {
    envelope = JSON.parse(stdout);
  } catch (_err) {
    return { reason: "malformed-envelope" };
  }
  if (envelope?.schemaVersion !== BATCH_SCHEMA_VERSION) {
    // A binary from a different generation of this protocol is not something
    // to guess at. Fall back rather than misread its output.
    if (DEBUG_MODE) {
      console.log(
        `cdxrs fetch envelope version ${envelope?.schemaVersion} != ${BATCH_SCHEMA_VERSION}; falling back to the JS batch pool.`,
      );
    }
    return { reason: "version-mismatch" };
  }

  const results = new Map();
  let refusedResults = 0;
  for (const result of envelope.results || []) {
    if (!result?.id) {
      continue;
    }
    if (result.ok) {
      results.set(result.id, { ok: true, body: result.body });
      continue;
    }
    // cdxrs refused it under the policy, which the JS pool must not retry.
    if (result.status === "refused-internal") {
      const host = extractHost(result.id);
      currentPackagePolicy().recordRefused(
        host,
        decodeRegistryUrl(result.id).ecosystem,
      );
      results.set(result.id, internalEntry());
      refusedResults++;
      continue;
    }
    // 4xx other than 429 is the registry's final answer. Anything else — a
    // timeout, a connection reset, an offline cache miss — is worth one more
    // try through the JS agent, which has its own proxy and auth handling.
    const status =
      typeof result.status === "number" ? result.status : undefined;
    // cdxrs has already honoured Retry-After. A breaker host that still says
    // 429 is paused, and the caller must not ask it again, and so is the
    // GitHub API once cdxrs reports its quota used up.
    const quotaHeaders = result.quotaExhausted
      ? {
          "x-ratelimit-remaining": "0",
          ...(Number.isInteger(result.retryAfterSecs)
            ? { "retry-after": String(result.retryAfterSecs) }
            : {}),
        }
      : {};
    const tripped =
      tripOnGitHubQuota(extractHost(result.id), status, quotaHeaders) ||
      tripOnRateLimit(extractHost(result.id), status, {});
    if (status === 429 && !tripped) {
      noteRateLimited(extractHost(result.id), {});
    }
    // A body refused by a size limit (its own size, its gzip expansion
    // ratio, or the run's total budget) is the same body wherever it is
    // fetched, so the JS agent is not asked for it. Older cdxrs builds never
    // set the field.
    if (result.refused === true) {
      results.set(result.id, {
        ok: false,
        status,
        definite: true,
        refused: true,
      });
      continue;
    }
    const definite =
      tripped || (status >= 400 && status < 500 && status !== 429);
    results.set(result.id, { ok: false, status, definite });
  }
  // cdxrs may count refusals that no result stands for.
  for (
    let i = refusedResults;
    i < (envelope.stats?.refusedInternal || 0);
    i++
  ) {
    currentPackagePolicy().recordRefused("unknown", "unknown");
  }
  return { results, stats: envelope.stats || null };
}

/**
 * The token a request hands to cdxrs: `GITHUB_TOKEN`, only for a GitHub API
 * lookup cdxgen composed itself and only when the build takes the field.
 *
 * @param {Object} request The batch request.
 * @returns {string|undefined}
 */
function rustRequestToken(request) {
  if (!isComposedGitHubApiRequest(request) || !cdxrsTakesGitHubToken()) {
    return undefined;
  }
  return readEnvironmentVariable("GITHUB_TOKEN") || undefined;
}

/**
 * Resolve or create the per-host semaphore and rate limiter.
 *
 * @param {string} host Lowercased hostname.
 * @returns {{sem: ReturnType<typeof makeSemaphore>, limiter: RateLimiter}}
 */
function getHostControls(host) {
  let entry = _hostSemaphores.get(host);
  if (!entry) {
    const policy = policyFor(host, credentialsFor(host));
    entry = {
      sem: makeSemaphore(policy.maxConcurrency),
      limiter: new RateLimiter(policy.minInterval),
    };
    _hostSemaphores.set(host, entry);
    _hostLimiters.set(host, entry.limiter);
  }
  return entry;
}

/**
 * Extract the hostname from a URL, returning null when the URL cannot be
 * parsed. Matching `client.rs::extract_host`.
 *
 * @param {string} url
 * @returns {string|null}
 */
function extractHost(url) {
  try {
    return new URL(url).hostname;
  } catch (_err) {
    return null;
  }
}

/**
 * Whether a hostname is one of GitHub's, the hosts the ambient `GITHUB_TOKEN`
 * may be sent to.
 *
 * @param {string|null} host Hostname, or null when the URL did not parse.
 * @returns {boolean}
 */
function isGitHubHost(host) {
  if (!host) {
    return false;
  }
  const lower = host.toLowerCase();
  return (
    lower === "api.github.com" ||
    lower === "github.com" ||
    lower.endsWith(".github.com")
  );
}

/**
 * Resolve an Authorization header to attach for this URL's host, if any.
 *
 * Only GitHub hosts get the token, and only when `GITHUB_TOKEN` is set. The
 * caller decides whether a request may have it at all. The value is never
 * logged.
 *
 * @param {string} host
 * @returns {{Authorization: string}|undefined}
 */
function resolveAuthHeader(host) {
  if (isGitHubHost(host) && readEnvironmentVariable("GITHUB_TOKEN")) {
    return {
      Authorization: `Bearer ${readEnvironmentVariable("GITHUB_TOKEN")}`,
    };
  }
  return undefined;
}

/**
 * The auth realm a request is cached under.
 *
 * The ambient token is attached by the transport, after the caller has built
 * the request, and only to a request that opted in with `ambientGitHubAuth`,
 * so the caller's realm and headers say nothing about it. It joins
 * the realm here, as a digest and never as itself: what one token was allowed
 * to read is not served to a run without a token or with another one, and what
 * an anonymous run was refused is not held against a run that has one.
 *
 * @param {{url: string, authRealm?: string, headers?: Object}} request
 * @returns {string|undefined}
 */
function credentialRealm(request) {
  const auth =
    request.headers?.Authorization || request.ambientGitHubAuth !== true
      ? undefined
      : resolveAuthHeader(extractHost(request.url));
  if (!auth) {
    return request.authRealm;
  }
  const digest = createHash("sha256").update(auth.Authorization).digest("hex");
  return `${request.authRealm || ""}|${digest}`;
}

/**
 * Build the `cdxgenAgent.get` options for one request.
 *
 * @param {Object} request The batch request.
 * @param {string} host The request host, for auth resolution.
 * @returns {Object} Options for `cdxgenAgent.get`.
 */
function buildAgentOptions(request, host) {
  const options = {
    responseType: request.responseType || "json",
  };
  const headers = { ...(request.headers || {}) };
  if (request.accept) {
    headers.Accept = request.accept;
  }
  // A credential the caller attached to this request is the specific one; the
  // ambient GITHUB_TOKEN is the fallback. Letting the fallback win would send a
  // token the caller did not choose, silently ignoring an explicitly supplied
  // one such as `--forge-token`. The fallback is also something a request opts
  // into, not a property of the host: many batch URLs come from the scanned
  // project (a lockfile's registry, an .npmrc scope, a podspec location), and
  // a project must not be able to read a GitHub document with the operator's
  // token by naming a GitHub host.
  const auth =
    headers.Authorization || request.ambientGitHubAuth !== true
      ? undefined
      : resolveAuthHeader(host);
  if (auth) {
    headers.Authorization = auth.Authorization;
  }
  if (Object.keys(headers).length) {
    options.headers = headers;
  }
  if (request.deadlineMs) {
    options.timeout = { request: request.deadlineMs };
  }
  return options;
}

/**
 * Parse a server-supplied back-off, in milliseconds.
 *
 * `Retry-After` may be seconds or an HTTP-date; `X-RateLimit-Reset` /
 * `RateLimit-Reset` is a Unix timestamp. Returns null when no recognised
 * header is present, so the caller can fall back to exponential backoff.
 * Ported from `client.rs::parse_retry_after`.
 *
 * @param {Object} response The `cdxgenAgent` response or HTTPError response.
 * @returns {number|null} Delay in milliseconds, or null.
 */
export function parseRetryAfter(response) {
  const headers = response?.headers || {};
  const retryAfter = headers["retry-after"] || headers["Retry-After"];
  if (retryAfter) {
    const trimmed = String(retryAfter).trim();
    const seconds = Number.parseInt(trimmed, 10);
    if (Number.isFinite(seconds) && trimmed === String(seconds)) {
      return seconds * 1000;
    }
    // HTTP-date form.
    const target = Date.parse(trimmed);
    if (Number.isFinite(target)) {
      const delay = target - Date.now();
      return Math.max(delay, 0);
    }
  }
  // GitHub sends the reset timestamp rather than Retry-After.
  for (const name of ["x-ratelimit-reset", "ratelimit-reset"]) {
    const value = headers[name];
    if (value === undefined) {
      continue;
    }
    const ts = Number.parseInt(String(value).trim(), 10);
    if (!Number.isFinite(ts)) {
      continue;
    }
    const now = Math.floor(Date.now() / 1000);
    if (ts > now) {
      return (ts - now) * 1000;
    }
    // A small value (< 1h) is a delta, a large one is an absolute timestamp.
    if (ts < 3600) {
      return ts * 1000;
    }
  }
  return null;
}

/**
 * Exponential backoff with full jitter, capped at {@link BACKOFF_CAP_MS}.
 * Matches `client.rs::exponential_backoff`.
 *
 * @param {number} attempt 1-based attempt number.
 * @returns {number} Delay in milliseconds.
 */
function exponentialBackoffMs(attempt) {
  const shift = Math.min(attempt, 8);
  const baseMs = 100 * (1 << shift);
  const jitter = Math.floor(Math.random() * (baseMs + 1));
  return Math.min(baseMs + jitter, BACKOFF_CAP_MS);
}

/**
 * Issue one request through `cdxgenAgent`, with bounded retries for transient
 * failures and server-supplied back-offs.
 *
 * The caller already holds the global and per-host permits; this function
 * consults the per-host rate limiter on every attempt (including retries) and
 * pushes the gate out when the server asks us to slow down, matching the
 * Rust client's retry loop. A back-off that would end after
 * {@link REQUEST_DEADLINE_MS} is not slept: the request ends with the answer
 * it has, and a host that asked for such a wait is paused instead.
 *
 * @param {Object} request The batch request.
 * @param {RateLimiter} limiter The per-host rate limiter.
 * @returns {Promise<BatchEntry>}
 */
async function issueWithRetries(request, limiter, disk = undefined) {
  const host = extractHost(request.url);
  const options = {
    ...buildAgentOptions(request, host),
    // The limiter is consulted only when the request is about to reach the
    // network; a response already in the cache does not wait for a slot.
    hooks: { beforeNetwork: [() => limiter.wait()] },
  };
  // A stale disk entry with validators is revalidated, and a 304 keeps it.
  const stale = disk?.stale;
  if (stale) {
    options.headers = {
      ...options.headers,
      ...(stale.etag ? { "If-None-Match": stale.etag } : {}),
      ...(stale.last_modified
        ? { "If-Modified-Since": stale.last_modified }
        : {}),
    };
    options.cache = false;
  }
  const deadline = Date.now() + (request.deadlineMs ?? REQUEST_DEADLINE_MS);
  let attempt = 0;
  while (true) {
    attempt++;
    if (isHostCircuitOpen(host)) {
      return { ok: false, status: 429, definite: true };
    }
    let result;
    try {
      const res = await cdxgenAgent.get(request.url, options);
      if (res.statusCode === 304 && stale) {
        diskCacheRefresh(disk.key, stale, res.headers);
        return { ok: true, body: stale.body, status: stale.status };
      }
      if (disk && res.statusCode === 200) {
        diskCachePut(disk.key, res);
      }
      result = {
        retryable: false,
        delay: null,
        entry: { ok: true, body: res.body, status: res.statusCode },
      };
    } catch (err) {
      result = classifyAgentError(err);
      const status = err?.response?.statusCode;
      const headers = err?.response?.headers;
      if (tripOnRateLimit(host, status, headers)) {
        return { ok: false, status: 429, definite: true };
      }
      if (tripOnGitHubQuota(host, status, headers)) {
        return { ok: false, status, definite: true, headers };
      }
    }
    if (result.retryable && attempt <= MAX_RETRIES) {
      const delay =
        result.delay !== null && result.delay !== undefined
          ? result.delay
          : exponentialBackoffMs(attempt);
      if (Date.now() + delay <= deadline) {
        // A server-supplied delay wins over our own backoff and is recorded
        // against the host bucket so the next attempt respects it too.
        if (result.delay !== null && result.delay !== undefined) {
          limiter.externalDelay(delay);
        }
        if (delay > 0) {
          await new Promise((resolve) => setTimeout(resolve, delay));
        }
        continue;
      }
      // The server asked for a longer wait than a request may hold its permits
      // for. The wait is honoured by pausing the host, not by sleeping.
      if (result.delay !== null && result.delay !== undefined) {
        openHostCircuit(host, {
          delayMs: boundedPauseMs(host, delay),
          cause: "answered HTTP 429 (rate limited)",
        });
        return { ...result.entry, definite: true };
      }
    }
    if (result.entry.status === 429) {
      noteRateLimited(host, result.headers);
    }
    const status = result.entry.status;
    if (disk && (status === 404 || status === 410)) {
      diskCachePutMiss(disk.key, status);
    } else if (stale && !result.entry.ok && (!status || status >= 500)) {
      // A stale copy is better than none while the server is failing, as in
      // cdxrs, but a 404 means the document is gone.
      return { ok: true, body: stale.body, status: stale.status };
    }
    return result.entry;
  }
}

/** Policy and connectivity degradations already recorded this run; these describe the run, not one URL. */
const recordedPolicyDegradations = new Set();
registerRunReset("fetch:policy-records", () =>
  recordedPolicyDegradations.clear(),
);

/**
 * Record a run-level policy or connectivity degradation once per process. A
 * batch touches many URLs, but "dry-run blocked the network", "a host was not
 * permitted" and "the network is unreachable" are properties of the run, so
 * only the first occurrence is recorded and the report reads one line, not
 * one per URL.
 *
 * @param {string} remediationId Remediation id from data/remediations.json
 * @param {Object} fields Ledger event fields
 * @returns {void}
 */
function recordPolicyDegradationOnce(remediationId, fields) {
  if (!isLedgerEnabled() || recordedPolicyDegradations.has(remediationId)) {
    return;
  }
  recordedPolicyDegradations.add(remediationId);
  recordDegradation(remediationId, fields);
}

/**
 * Record the run-level policy or connectivity condition carried by a caught
 * fetch error, if it names one. Shared by the batch retry loop and by the
 * serial enrichment paths that catch and swallow the same typed errors.
 *
 * @param {Error} err Error caught from a `cdxgenAgent` request.
 * @returns {void}
 */
export function recordPolicyDegradationFromError(err) {
  if (err?.code === DRY_RUN_ERROR_CODE) {
    recordPolicyDegradationOnce("policy.dry-run", {
      ecosystem: "generic",
      impact: "none",
      detail: `Dry-run mode blocked a registry request: ${err.message}`,
    });
  } else if (err?.code === BLOCKED_HOST_ERROR_CODE) {
    recordPolicyDegradationOnce("policy.host-blocked", {
      ecosystem: "generic",
      impact: "licenses",
      detail: `A registry request was blocked by policy: ${err.message}`,
    });
  } else if (err?.name === "RequestError") {
    recordPolicyDegradationOnce("policy.offline", {
      ecosystem: "generic",
      impact: "licenses",
      detail:
        "A registry request failed with a transport error, so registry metadata and license enrichment may be missing.",
    });
  }
}

/**
 * Classify an error thrown by `cdxgenAgent.get` into a retry decision and the
 * batch entry to record when retries are exhausted.
 *
 * @param {Error} err
 * @returns {{retryable: boolean, delay: number|null, entry: BatchEntry}}
 */
function classifyAgentError(err) {
  // A redirect led to an untrusted host that would learn an internal name.
  if (err?.code === INTERNAL_PACKAGE_ERROR_CODE) {
    return { retryable: false, delay: null, entry: internalEntry() };
  }
  recordPolicyDegradationFromError(err);
  // Secure-mode and dry-run blocks must not be retried, and the caller's own
  // fallback `cdxgenAgent.get` will surface the same error. Recording this as
  // non-definite lets the caller's catch run exactly as it would on the serial
  // path.
  if (err?.options?.context?.activityBlocked) {
    return {
      retryable: false,
      delay: null,
      entry: { ok: false, status: undefined, definite: false },
    };
  }
  const status = err?.response?.statusCode;
  const headers = err?.response?.headers;
  // The response headers travel with the entry, so a caller can read what
  // the server said about its limits, as it could from its own request.
  if (status === 429) {
    return {
      retryable: true,
      delay: parseRetryAfter({ headers }),
      headers,
      entry: { ok: false, status, definite: false, headers },
    };
  }
  if (status >= 500 && status < 600) {
    return {
      retryable: true,
      delay: null,
      entry: { ok: false, status, definite: false, headers },
    };
  }
  if (status >= 400 && status < 500) {
    return {
      retryable: false,
      delay: null,
      entry: { ok: false, status, definite: true, headers },
    };
  }
  // Transport error (timeout, connection reset). The name check mirrors how
  // httpClient.js distinguishes its two error classes.
  if (err?.name === "RequestError") {
    return {
      retryable: true,
      delay: null,
      entry: { ok: false, status: undefined, definite: false },
    };
  }
  // Unknown error shape: do not retry, let the caller's fallback decide.
  return {
    retryable: false,
    delay: null,
    entry: { ok: false, status, definite: false },
  };
}

/**
 * Fetch one URL with global + per-host concurrency control.
 *
 * Permits are held for the whole retry sequence, including back-off sleeps, so
 * a host that is asking us to slow down does not get four more slots opened
 * against it in the meantime. No back-off runs past
 * {@link REQUEST_DEADLINE_MS}, so no host can keep the permits by asking for a
 * long wait. The in-flight counter is incremented after both
 * permits are acquired, so the peak it records is real HTTP concurrency rather
 * than tasks queued behind the semaphores; it matches the Rust client's
 * `InFlightGuard`.
 *
 * @param {Object} request
 * @param {{inFlight: number, peak: number}} gauge Batch-scoped concurrency
 *   gauge. Scoped to one batch rather than to the module so that the peak a
 *   batch reports describes that batch: a process-wide high-water mark would
 *   report the widest batch so far for every batch after it, including a
 *   single-URL one, and so could not evidence that any given batch fanned out.
 * @returns {Promise<BatchEntry>}
 */
async function fetchOne(request, gauge) {
  const host = extractHost(request.url);
  if (!host || host.length > MAX_HOST_NAME_LENGTH) {
    return { ok: false, status: undefined, definite: false };
  }
  // The disk cache answers before any permit is taken, so a cached document
  // never waits for the host's gate.
  const diskKey = diskCacheable(request)
    ? {
        url: request.url,
        accept: request.accept,
        authRealm: request.authRealm,
        responseType: request.responseType || "json",
      }
    : undefined;
  const cached = diskKey ? diskCacheGet(diskKey) : undefined;
  if (cached?.state === "fresh") {
    gauge.cacheHits += 1;
    return { ok: true, body: cached.entry.body, status: cached.entry.status };
  }
  if (cached?.state === "miss") {
    gauge.cacheHits += 1;
    return { ok: false, status: cached.entry.status, definite: true };
  }
  const controls = getHostControls(host);
  // The host's permit comes first. A request queued behind a serial host
  // would otherwise hold a global permit while it waits, and a batch for one
  // such host would take all of them with a single request on the wire.
  const releaseHost = await controls.sem.acquire();
  const releaseGlobal = await _globalSemaphore.acquire();
  gauge.inFlight += 1;
  if (gauge.inFlight > gauge.peak) {
    gauge.peak = gauge.inFlight;
  }
  try {
    return await issueWithRetries(
      request,
      controls.limiter,
      diskKey && {
        key: diskKey,
        stale: cached?.state === "stale" ? cached.entry : undefined,
      },
    );
  } finally {
    gauge.inFlight -= 1;
    releaseGlobal();
    releaseHost();
  }
}

/**
 * Run a caller's own request under the same per-host gate the batch pool uses.
 *
 * Not every registry lookup goes through the pool: a caller that misses the
 * prefetch, or runs with prefetching disabled, issues `cdxgenAgent.get`
 * directly. Those requests reach the same host and count against the same
 * published budget, so they have to queue behind the same limiter rather than
 * a second one — crates.io's one-request-per-second policy is not honoured by
 * two independent gates that each allow one per second.
 *
 * The per-host semaphore and limiter are module state, so this shares one gate
 * per host for the life of the process. Between runs a gate that has opened is
 * forgotten, and the host's next request makes a new one.
 *
 * A host paused by its circuit breaker fails at once with a 429-shaped error,
 * and a 429 from a breaker host pauses it. A host name longer than DNS allows
 * fails at once too, and no request is made.
 *
 * With `deferGate`, `issue` receives request options carrying a
 * `beforeNetwork` hook and must pass them to `cdxgenAgent`. The rate limiter
 * then runs only when the request misses the response cache, so a cached
 * answer does not wait for a slot. Without it, the limiter runs before
 * `issue`, as before.
 *
 * @template T
 * @param {string} url The URL about to be requested.
 * @param {(gate: Object) => Promise<T>} issue Issues the request and resolves its result.
 * @param {{deferGate?: boolean}} [opts]
 * @returns {Promise<T>} Whatever `issue` resolves to.
 */
export async function withHostRateLimit(url, issue, { deferGate } = {}) {
  const host = extractHost(url);
  if (!host) {
    return await issue({});
  }
  if (host.length > MAX_HOST_NAME_LENGTH) {
    throw new Error("The host name of the URL is longer than DNS allows");
  }
  if (isHostCircuitOpen(host)) {
    throw hostCircuitOpenError(host);
  }
  const controls = getHostControls(host);
  // Host permit first, as in `fetchOne`: waiting for a serial host must not
  // cost the other hosts a global permit.
  const releaseHost = await controls.sem.acquire();
  const releaseGlobal = await _globalSemaphore.acquire();
  try {
    let gate = {};
    if (deferGate) {
      gate = { hooks: { beforeNetwork: [() => controls.limiter.wait()] } };
    } else {
      await controls.limiter.wait();
    }
    return await issue(gate);
  } catch (err) {
    const status = err?.response?.statusCode;
    const headers = err?.response?.headers;
    if (
      !tripOnRateLimit(host, status, headers) &&
      !tripOnGitHubQuota(host, status, headers) &&
      status === 429
    ) {
      noteRateLimited(host, headers);
    }
    throw err;
  } finally {
    releaseGlobal();
    releaseHost();
  }
}

/**
 * Request a URL the batch did not answer, the way the pool would have: behind
 * the per-host gate, failing at once for a document that already answered 404
 * or 410 this run, and remembering such an answer for the next pass.
 *
 * This is the fallback every metadata function uses after a prefetch. Without
 * it, a URL the batch left open went straight to the network with no rate gate,
 * and the same miss was asked again on every pass.
 *
 * @param {string} url URL to request.
 * @param {Object} [options] `cdxgenAgent.get` options, and `identifier`, the
 *   package the URL asks about.
 * @returns {Promise<Object>} The response.
 * @throws {Error} The request's own error, or a 404-shaped error for a
 *   remembered miss, so the caller's `catch` runs as it would for the network.
 */
export async function gatedGet(url, { identifier, ...options } = {}) {
  const policy = currentPackagePolicy();
  const internal = findInternalRequest(policy, url, identifier);
  if (internal) {
    policy.recordSuppressed(internal.ecosystem, "internal-name");
    throw createInternalPackageError(internal.host, internal.ecosystem);
  }
  const key = missKey(url, options);
  const missing = rememberedMiss(key);
  if (missing) {
    throw httpStatusError(url, missing, {}, "already answered this run");
  }
  try {
    return await withHostRateLimit(
      url,
      (gate) =>
        cdxgenAgent.get(url, {
          ...options,
          hooks: {
            ...options.hooks,
            beforeNetwork: [
              ...(options.hooks?.beforeNetwork || []),
              ...(gate.hooks?.beforeNetwork || []),
            ],
          },
        }),
      { deferGate: true },
    );
  } catch (err) {
    rememberIfMissing(key, err?.response?.statusCode ?? err?.statusCode);
    throw err;
  }
}

/**
 * Dedupe key for an in-flight request: the URL, plus everything that changes
 * which response the caller gets back. That is the headers which change what
 * the server returns, and the decode mode, which changes how the same bytes are
 * handed over — two callers wanting one URL as JSON and as text cannot share a
 * promise. Raw credential values are never part of the key; `authRealm` is an
 * opaque label the caller chooses.
 *
 * @param {Object} request
 * @returns {string}
 */
function inFlightKey(request) {
  return [
    request.url,
    request.accept || "",
    request.authRealm || "",
    request.responseType || "json",
  ].join("|");
}

/**
 * Run the batch through the JS pool: every request goes through
 * `cdxgenAgent`, so the secure-mode host allowlist, the activity recorder and
 * the test cassette interceptor all still apply.
 *
 * @param {Array<{url: string, accept?: string, authRealm?: string, responseType?: ("json"|"text"|"buffer"), headers?: Object}>} unique
 *   Already deduplicated by URL.
 * @param {(count: number) => void} [onDone] Counts each answered request
 * @returns {Promise<Map<string, BatchEntry>>}
 */
async function jsBatchFetch(unique, onDone) {
  const started = Date.now();
  let ok = 0;
  let failures = 0;
  const results = new Map();
  // Concurrency is counted per batch. A request served from another batch's
  // in-flight promise is counted against that batch, not this one.
  const gauge = { inFlight: 0, peak: 0, cacheHits: 0 };
  const tasks = unique.map(async (request) => {
    const key = inFlightKey(request);
    // Cross-batch in-flight dedupe. If another batch already has this URL in
    // flight, await its promise rather than issuing a second request. The
    // entry is removed when the promise settles, so a later request for the
    // same URL (after completion) goes through `responseCache`, which is
    // correct.
    let promise = _inFlight.get(key);
    if (!promise) {
      promise = fetchOne(request, gauge);
      _inFlight.set(key, promise);
      // Remove on settle so the map does not grow unbounded and a later,
      // non-overlapping request for the same URL is not served a stale
      // in-flight promise.
      const clear = () => {
        const current = _inFlight.get(key);
        if (current === promise) {
          _inFlight.delete(key);
        }
      };
      promise.then(clear, clear);
    }
    const entry = await promise;
    if (entry.ok) {
      ok += 1;
    } else {
      failures += 1;
    }
    results.set(request.url, entry);
    onDone?.(1);
  });
  await Promise.all(tasks);

  _lastStats = {
    requests: unique.length,
    unique: unique.length,
    ok,
    failures,
    cacheHits: gauge.cacheHits,
    elapsedMs: Date.now() - started,
    peakConcurrency: gauge.peak,
  };
  if (DEBUG_MODE) {
    const s = _lastStats;
    console.log(
      `js batch: ${s.requests} url(s), ${s.ok} ok, ${s.failures} failed, peak concurrency ${s.peakConcurrency}, ${s.elapsedMs} ms`,
    );
  }
  return results;
}

/**
 * An error shaped like the agent's `HTTPError`, for an HTTP answer the batch
 * or the miss memo already holds.
 *
 * @param {string} url Request URL.
 * @param {number} status HTTP status.
 * @param {Object} [headers] Response headers.
 * @param {string} [detail] Why no request was made.
 * @returns {Error}
 */
function httpStatusError(url, status, headers = {}, detail = undefined) {
  const err = new Error(
    `Request failed with status code ${status}${detail ? ` (${detail})` : ""}`,
  );
  err.name = "HTTPError";
  err.statusCode = status;
  err.response = { statusCode: status, headers, url };
  return err;
}

/**
 * Build the error a caller sees for a body cdxrs refused for its size, shaped
 * like the one `cdxgenAgent` throws for an oversized body.
 *
 * @param {string} url Request URL.
 * @returns {Error}
 */
function responseRefusedError(url) {
  const err = new Error(
    `Response body for ${url} was refused by a cdxrs fetch size limit`,
  );
  err.code = "ERR_RESPONSE_BODY_TOO_LARGE";
  return err;
}

/**
 * Read a prefetched response, or signal that the caller should fetch it itself.
 *
 * @param {Map<string, BatchEntry>} prefetched Result of {@link prefetchJson}.
 * @param {string} url The URL the caller is about to request.
 * @returns {{body: *}|undefined} A response-shaped object when the body is
 *   available, or `undefined` when the caller should issue its own request.
 * @throws {Error} When the server answered with an error status, so that the
 *   caller's existing `catch` treats it exactly as it treats a failed
 *   `cdxgenAgent.get`. A 5xx or a 429 is the answer after the batch's own
 *   retries, and asking once more at once would only add to the load. A body
 *   cdxrs refused for its size throws too, with the code the JS agent gives
 *   an oversized body. Only a transport failure, with no status, is left to
 *   the caller to retry.
 */
export function prefetchedResponse(prefetched, url) {
  const entry = prefetched?.get(url);
  if (!entry) {
    return undefined;
  }
  if (entry.ok) {
    return { body: entry.body };
  }
  if (entry.refused) {
    throw responseRefusedError(url);
  }
  if (entry.status !== undefined) {
    throw httpStatusError(url, entry.status, entry.headers);
  }
  return undefined;
}

/**
 * Whether batched prefetching should be attempted at all.
 *
 * The JS pool is always available (it is plain JavaScript through
 * `cdxgenAgent`), so this is true for every real run. The single exception is
 * cassette replay: the cassette interceptor lives inside undici inside this
 * process, and the golden harness asserts exact request ordering and counts.
 * The batch pool reorders requests by design, so it is disabled under replay
 * to keep the golden cassettes stable. `CDXGEN_RS_DISABLE=fetch` and
 * `--no-rust` disable only the Rust subprocess; the JS pool still runs, which
 * is the point of this round.
 *
 * @returns {boolean} True when prefetching is allowed.
 */
export function prefetchEnabled() {
  if (readEnvironmentVariable("CDXGEN_CASSETTE_REPLAY") === "true") {
    return false;
  }
  return true;
}
