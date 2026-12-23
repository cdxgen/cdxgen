import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import process from "node:process";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";

import { Agent, EnvHttpProxyAgent, request as undiciRequest } from "undici";

import { readBrotliDecoder } from "./brotliProbe.js";
import { registerRunReset } from "./runState.js";
import { readRuntimeReport } from "./runtimeReport.js";

// Environment variables here are read with raw `process.env` rather than
// `readEnvironmentVariable`: that helper lives in activity.js, which imports
// this module, so routing these through it would form an import cycle.

/**
 * A tiny, `got`-compatible HTTP client built on top of undici.
 *
 * cdxgen historically relied on the `got` library. `got` keeps a per-request
 * HTTP cache backed by an EventEmitter which, during large `--deep` scans that
 * issue thousands of parallel license/metadata lookups, leaks "error" listeners
 * and floods the console with `MaxListenersExceededWarning` messages. undici
 * uses a pooled dispatcher and does not exhibit this behaviour.
 *
 * This module intentionally implements only the subset of the `got` surface
 * that cdxgen consumes:
 *
 * - Callable form: `client(url, options)` and the verb helpers `client.get`,
 *   `client.post`, `client.put` and `client.head`.
 * - `client.extend(defaults)` to derive a new client with merged defaults.
 * - Request options: `method`, `headers`, `body`, `json`, `responseType`
 *   (`"json"` | `"buffer"` | `"text"`), `throwHttpErrors`, `followRedirect`,
 *   `timeout` (number of milliseconds or a `got`-style phase object), `retry`
 *   (accepted for API compatibility; no automatic retries are performed),
 *   `https.rejectUnauthorized`, `context` and `maxBytes` (a streaming cap on
 *   the body: a response that sends more fails with the code
 *   `ERR_RESPONSE_BODY_TOO_LARGE`, whether or not it declared a length).
 * - `beforeRequest`, `afterResponse` and `beforeError` hooks with the same
 *   calling conventions cdxgen uses today. These hooks continue to power
 *   cdxgen's dry-run enforcement, host allow-listing, network-activity
 *   recording and HTTP trace logging.
 * - Automatic response decompression (`gzip`, `deflate`, `br`) driven by the
 *   `Content-Encoding` header, matching `got`'s transparent decoding.
 * - Proxy support via the standard `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`
 *   environment variables (through undici's `EnvHttpProxyAgent`).
 * - An in-memory GET response cache that replaces the got + Keyv cache cdxgen
 *   previously relied on. A request opts out with `cache: false`.
 * - Response objects exposing `statusCode`, `headers`, `body`, `rawBody`,
 *   `url` and `request.options`.
 * - A lazily-resolved `.json()` method on the returned promise, mirroring
 *   `got`'s `client(url).json()` usage.
 *
 * @module httpClient
 */

/**
 * Error thrown when the server responds with a non 2xx/3xx status code and
 * `throwHttpErrors` has not been disabled. Shaped like `got`'s `HTTPError` so
 * that existing `error.response.statusCode` and `error.options.context` checks
 * keep working.
 */
export class HTTPError extends Error {
  /**
   * @param {Object} response Response object produced by this client.
   * @param {Object} options Merged request options for the failed request.
   */
  constructor(response, options) {
    super(
      `Response code ${response.statusCode} (${response.statusMessage || "Request failed"})`,
    );
    this.name = "HTTPError";
    this.response = response;
    this.options = options;
    hideRequestProperty(this, "options");
    this.code = "ERR_NON_2XX_3XX_RESPONSE";
  }
}

/**
 * Error thrown for transport-level failures (DNS, connection reset, timeouts).
 * Carries the merged request `options` so `beforeError` hooks can inspect the
 * request context.
 */
export class RequestError extends Error {
  /**
   * @param {Error} cause Underlying error thrown by undici.
   * @param {Object} options Merged request options for the failed request.
   */
  constructor(cause, options) {
    super(cause.message);
    this.name = "RequestError";
    this.options = options;
    hideRequestProperty(this, "options");
    this.code = cause.code;
    this.cause = cause;
  }
}

/**
 * Make the property that links an error or a response back to its request
 * non-enumerable, as `got` does. The merged request options hold the request
 * headers and body, so credentials such as `X-Api-Key` or `Authorization` stay
 * readable by hooks and callers but are left out when the error or the
 * response is logged, inspected or serialised.
 *
 * @param {Object} target Error or response object that carries the property.
 * @param {string} name Name of the property to hide.
 * @returns {void}
 */
function hideRequestProperty(target, name) {
  Object.defineProperty(target, name, { enumerable: false });
}

/**
 * Merge two option objects one level deep. `headers`, `hooks` and `context`
 * are merged recursively so per-call overrides do not discard the client
 * defaults.
 *
 * @param {Object} base Base (default) options.
 * @param {Object} override Per-call options.
 * @returns {Object} Merged options object.
 */
function mergeOptions(base = {}, override = {}) {
  const merged = { ...base, ...override };
  merged.headers = mergeHeaders(base.headers, override.headers);
  merged.context = { ...(base.context || {}), ...(override.context || {}) };
  merged.hooks = mergeHooks(base.hooks, override.hooks);
  return merged;
}

/**
 * Merge two header objects, skipping `undefined` values so callers can pass
 * `headers: undefined` without clobbering the client defaults.
 *
 * @param {Object} [base] Default headers.
 * @param {Object} [override] Per-call headers.
 * @returns {Object} Merged headers.
 */
function mergeHeaders(base = {}, override = {}) {
  const headers = { ...(base || {}) };
  for (const [key, value] of Object.entries(override || {})) {
    if (value !== undefined) {
      headers[key] = value;
    }
  }
  return headers;
}

/**
 * Concatenate hook arrays from the defaults and per-call options so both run.
 *
 * @param {Object} [base] Default hooks.
 * @param {Object} [override] Per-call hooks.
 * @returns {Object} Merged hooks with `beforeRequest`, `afterResponse` and
 *   `beforeError` arrays.
 */
function mergeHooks(base = {}, override = {}) {
  const hookNames = [
    "beforeRequest",
    "beforeNetwork",
    "afterResponse",
    "beforeError",
  ];
  const merged = {};
  for (const name of hookNames) {
    merged[name] = [...(base?.[name] || []), ...(override?.[name] || [])];
  }
  return merged;
}

// Default per-request timeout (ms). undici (unlike got) applies no request
// timeout by default, so an unresponsive host would hang a scan indefinitely.
// 15s is generous for metadata/registry lookups; raise it for slow networks or
// large downloads via CDXGEN_HTTP_TIMEOUT_MS. Capped at 1h so a typo cannot
// effectively disable the timeout.
const DEFAULT_HTTP_TIMEOUT_MS = 15000;
const MAX_HTTP_TIMEOUT_MS = 3600000;

/**
 * Resolve the default HTTP request timeout, honoring the validated
 * CDXGEN_HTTP_TIMEOUT_MS environment variable when set to a positive integer.
 *
 * @returns {number} Timeout in milliseconds
 */
export function getDefaultHttpTimeoutMs() {
  const raw = process.env.CDXGEN_HTTP_TIMEOUT_MS;
  if (raw === undefined || raw === "") {
    return DEFAULT_HTTP_TIMEOUT_MS;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    return DEFAULT_HTTP_TIMEOUT_MS;
  }
  return Math.min(parsed, MAX_HTTP_TIMEOUT_MS);
}

/**
 * Translate a `got`-style timeout option into a single total-request timeout in
 * milliseconds suitable for `AbortSignal.timeout`. A plain number is used
 * verbatim. A phase object (e.g. `{ connect, send, response }`, or `{ request }`)
 * is reduced to the sum of its numeric phases, which provides a sensible upper
 * bound for the whole request.
 *
 * @param {number|Object} [timeout] `got`-style timeout option.
 * @returns {number|undefined} Total timeout in milliseconds, or `undefined`.
 */
export function resolveTimeout(timeout) {
  if (timeout === undefined || timeout === null) {
    return undefined;
  }
  if (typeof timeout === "number") {
    return timeout;
  }
  if (typeof timeout === "object") {
    if (typeof timeout.request === "number") {
      return timeout.request;
    }
    const phases = [
      timeout.connect,
      timeout.secureConnect,
      timeout.send,
      timeout.response,
      timeout.socket,
    ].filter((value) => typeof value === "number");
    if (phases.length) {
      return phases.reduce((total, value) => total + value, 0);
    }
  }
  return undefined;
}

let runtimeBrotliVerdict;

/**
 * Set or clear the cached runtime Brotli verdict. Exported for unit tests only.
 *
 * @param {boolean|undefined} verdict verdict to use, or undefined to re-check
 */
export function _setRuntimeBrotliVerdict(verdict) {
  runtimeBrotliVerdict = verdict;
}

/**
 * Whether the Brotli decoder of the runtime cdxgen runs on carries the
 * CVE-2026-111497 fix, read once from the decoder itself: the node binary, or
 * the shared libbrotlidec a `--shared-brotli` build (Homebrew, distro
 * packages) loads; under Bun, the bun binary, which carries its own copy.
 * process.versions.brotli cannot answer this, since Node.js backports the fix
 * without changing it. Deno decodes Brotli in Rust, which was never affected.
 *
 * On Node.js cdxgen never asks for `br`, so a Brotli response comes only from
 * a server that sends it unasked. When the decoder cannot be shown to be
 * patched, such a body is left undecoded rather than handed to a decoder an
 * attacker can write past. Bun decodes in its transport, so there the client
 * stops asking for `br` instead.
 *
 * @param {Object} [runtime] the runtime to judge, for tests
 * @returns {boolean} true when Brotli bodies may be decoded
 */
export function runtimeBrotliDecoderIsPatched(runtime = undefined) {
  if (!runtime && runtimeBrotliVerdict !== undefined) {
    return runtimeBrotliVerdict;
  }
  const subject = runtime || {
    isDeno: globalThis.Deno?.version?.deno !== undefined,
    execPath: process.execPath,
    sharedBrotli: [true, "true"].includes(
      process.config?.variables?.node_shared_brotli,
    ),
    sharedObjects: () => readRuntimeReport()?.sharedObjects || [],
  };
  let verdict = false;
  if (subject.isDeno) {
    verdict = true;
  } else {
    const decoderFile = subject.sharedBrotli
      ? subject
          .sharedObjects()
          .find((path) =>
            `${path}`.split(/[\\/]/).pop().startsWith("libbrotlidec"),
          )
      : subject.execPath;
    verdict = Boolean(
      decoderFile &&
        readBrotliDecoder(decoderFile)?.c?.blockSwitchFix === "true",
    );
  }
  if (!runtime) {
    runtimeBrotliVerdict = verdict;
    if (!verdict) {
      console.warn(
        isBun
          ? "The Brotli decoder in this Bun is not patched for CVE-2026-111497, or could not be checked, so cdxgen no longer asks servers for Brotli-encoded responses. Bun still decodes one a server sends unasked; upgrade Bun to a release with a patched Brotli."
          : "The Brotli decoder of this runtime is not patched for CVE-2026-111497, or could not be checked, so Brotli-encoded responses are left undecoded. Upgrade Node.js to 22.23.4, 24.22.1 or 26.12.1 or later (and the shared brotli library on Homebrew or distro builds).",
      );
    }
  }
  return verdict;
}

/**
 * Ceiling on the decoded size of one compressed response body. It is the limit
 * `cdxrs fetch` applies to a body by default (`--max-body-bytes`), so both
 * transports refuse the same documents; the largest npm packuments, tens of
 * MB, fit.
 */
export const MAX_DECODED_BODY_BYTES = 50 * 1024 * 1024;

/**
 * Most bytes a compressed body may decode to for each byte received. Registry
 * documents compress 5 to 40 times; gzip reaches about 1000, which is how 50 KB
 * on the wire become a 50 MB document. Below the floor the ratio is not
 * applied, since a small answer of repeated text can pass it and costs little.
 */
const MAX_DECOMPRESSION_RATIO = 100;
const MIN_DECODED_ALLOWANCE_BYTES = 1024 * 1024;

/**
 * Most bytes a compressed body of `receivedBytes` may decode to, so that the
 * memory a response costs follows its size on the wire.
 *
 * @param {number} receivedBytes Size of the body as received.
 * @returns {number} Decoded bytes allowed.
 */
function decodedAllowance(receivedBytes) {
  return Math.min(
    MAX_DECODED_BODY_BYTES,
    Math.max(
      MIN_DECODED_ALLOWANCE_BYTES,
      receivedBytes * MAX_DECOMPRESSION_RATIO,
    ),
  );
}

/**
 * Decompress a response body buffer according to its `Content-Encoding`. undici
 * performs no automatic decompression, so we replicate the behaviour `got` gave
 * us for `gzip`, `deflate` and `br` encoded responses. Multiple, comma-separated
 * encodings are applied in reverse order. Unknown encodings and decompression
 * failures fall back to returning the buffer untouched.
 *
 * Decoding is bounded by {@link decodedAllowance}. How far a compressed body
 * expands is the server's choice, so one that would pass its allowance is
 * refused rather than held.
 *
 * @param {Buffer} rawBody Raw response bytes.
 * @param {string} [contentEncoding] Value of the Content-Encoding header.
 * @returns {Buffer} Decompressed (or original) buffer.
 * @throws {Error} With code `ERR_RESPONSE_BODY_TOO_LARGE` when the decoded
 *   body would pass its allowance.
 */
function decompressBody(rawBody, contentEncoding) {
  if (!contentEncoding || rawBody.length === 0) {
    return rawBody;
  }
  const encodings = contentEncoding
    .split(",")
    .map((encoding) => encoding.trim().toLowerCase())
    .filter(Boolean);
  // One allowance for the whole body, taken from the bytes received rather
  // than from the output of the layer before, so stacked encodings cannot
  // multiply it.
  const maxOutputLength = decodedAllowance(rawBody.length);
  let buffer = rawBody;
  for (const encoding of encodings.reverse()) {
    try {
      if (encoding === "gzip" || encoding === "x-gzip") {
        buffer = gunzipSync(buffer, { maxOutputLength });
      } else if (encoding === "deflate") {
        buffer = inflateSync(buffer, { maxOutputLength });
      } else if (encoding === "br") {
        if (!runtimeBrotliDecoderIsPatched()) {
          return buffer;
        }
        buffer = brotliDecompressSync(buffer, { maxOutputLength });
      } else if (encoding === "identity") {
        // no-op
      } else {
        // Unknown encoding; leave the buffer as-is.
        return buffer;
      }
    } catch (err) {
      if (err?.code === "ERR_BUFFER_TOO_LARGE") {
        const tooLarge = new Error(
          `Response body of ${rawBody.length} bytes (${contentEncoding}) decodes to more than the ${maxOutputLength} bytes allowed`,
        );
        tooLarge.code = "ERR_RESPONSE_BODY_TOO_LARGE";
        throw tooLarge;
      }
      // Decompression failed (e.g. body was not actually encoded); return what
      // we have so callers can attempt to parse it.
      return buffer;
    }
  }
  return buffer;
}

/**
 * @param {number} maxBytes The cap that was passed
 * @returns {Error} The error for a body that passed its cap
 */
function bodyTooLargeError(maxBytes) {
  const tooLarge = new Error(
    `Response body is more than the ${maxBytes} bytes allowed`,
  );
  tooLarge.code = "ERR_RESPONSE_BODY_TOO_LARGE";
  return tooLarge;
}

/**
 * Collect a response body stream, destroying it once more than `maxBytes`
 * have arrived.
 *
 * @param {import("node:stream").Readable} stream Body of the undici response
 * @param {number} maxBytes Most bytes to accept
 * @returns {Promise<Uint8Array>} The received bytes
 */
async function readBoundedBody(stream, maxBytes) {
  const chunks = [];
  let received = 0;
  for await (const chunk of stream) {
    received += chunk.length;
    if (received > maxBytes) {
      stream.destroy();
      throw bodyTooLargeError(maxBytes);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/**
 * Read and decode an undici response body according to the requested
 * `responseType`.
 *
 * An error response often carries a body in another format than the one asked
 * for, such as the HTML page a CDN sends with a 429. Its JSON body is decoded
 * when it parses and kept as text otherwise, so the caller sees the status
 * rather than a parse error.
 *
 * With `maxBytes` the body is read as a stream and abandoned as soon as the
 * bytes received pass the cap, whether or not the server declared a length;
 * the decoded body is held to the cap as well.
 *
 * @param {Object} undiciResponse Response returned by `undici.request`.
 * @param {string} [responseType] One of `"json"`, `"buffer"` or `"text"`.
 * @param {number} [maxBytes] Most bytes the body may hold, as received and as decoded.
 * @returns {Promise<{body: any, rawBody: Buffer}>} Decoded body and raw bytes.
 * @throws {Error} With code `ERR_RESPONSE_BODY_TOO_LARGE` when the body passes `maxBytes`.
 */
async function readBody(undiciResponse, responseType, maxBytes) {
  const arrayBuffer = maxBytes
    ? await readBoundedBody(undiciResponse.body, maxBytes)
    : await undiciResponse.body.arrayBuffer();
  // Bun's fetch decodes a gzip or deflate body before cdxgen sees any byte of
  // it, so the allowance measured against the bytes received cannot be applied
  // and the wire size is not known. The ceiling for any decoded body still holds.
  if (
    isBun &&
    undiciResponse.headers?.["content-encoding"] &&
    arrayBuffer.byteLength > MAX_DECODED_BODY_BYTES
  ) {
    const tooLarge = new Error(
      `Response body of ${arrayBuffer.byteLength} bytes (${undiciResponse.headers["content-encoding"]}) is more than the ${MAX_DECODED_BODY_BYTES} bytes allowed`,
    );
    tooLarge.code = "ERR_RESPONSE_BODY_TOO_LARGE";
    throw tooLarge;
  }
  let rawBody = Buffer.from(arrayBuffer);
  // undici (unlike got) does not transparently decompress response bodies, so
  // honor the Content-Encoding header ourselves. Some registries (e.g. the
  // nuget registration5-gz-semver2 endpoint) always return gzip-encoded JSON.
  rawBody = decompressBody(
    rawBody,
    undiciResponse.headers?.["content-encoding"],
  );
  if (maxBytes && rawBody.length > maxBytes) {
    throw bodyTooLargeError(maxBytes);
  }
  let body;
  if (responseType === "buffer") {
    body = rawBody;
  } else if (responseType === "json") {
    const text = rawBody.toString("utf-8");
    if (!text.length) {
      body = undefined;
    } else if (undiciResponse.statusCode >= 400) {
      try {
        body = JSON.parse(text);
      } catch (_err) {
        body = text;
      }
    } else {
      body = JSON.parse(text);
    }
  } else {
    body = rawBody.toString("utf-8");
  }
  return { body, rawBody };
}

/**
 * The headers to put on the wire. Bun's bundled undici asks for br by default
 * and decodes it with Bun's own decoder before this client sees the body, so
 * the check in decompressBody never runs there. Where that decoder is not
 * patched, ask only for the encodings this client decodes itself. A server
 * that sends br unasked is still decoded by Bun; only upgrading Bun closes
 * that. The cache key is built from the caller's headers, not these.
 *
 * @param {Object} headers Request headers.
 * @returns {Object} Headers to send.
 */
function transportHeaders(headers) {
  if (
    !isBun ||
    Object.keys(headers).some(
      (key) => key.toLowerCase() === "accept-encoding",
    ) ||
    runtimeBrotliDecoderIsPatched()
  ) {
    return headers;
  }
  return { ...headers, "accept-encoding": "gzip, deflate" };
}

/**
 * Convert a body into the `[body, headers]` pair to hand to undici. When the
 * `json` option is present it is serialized and a JSON `content-type` is added
 * unless the caller already set one.
 *
 * @param {Object} options Merged request options.
 * @returns {{body: (string|Buffer|undefined), headers: Object}} Request body
 *   and (possibly augmented) headers.
 */
function resolveRequestBody(options) {
  const headers = { ...(options.headers || {}) };
  if (options.json !== undefined) {
    const hasContentType = Object.keys(headers).some(
      (key) => key.toLowerCase() === "content-type",
    );
    if (!hasContentType) {
      headers["content-type"] = "application/json";
    }
    return { body: JSON.stringify(options.json), headers };
  }
  return { body: options.body, headers };
}

// In-memory cache of successful GET responses, mirroring the HTTP cache cdxgen
// historically kept via got + Keyv. Repeated metadata/license lookups during a
// scan are served from here instead of hitting the network again. It lasts for
// one run; `CDXGEN_NO_CACHE` and `--no-cache` turn off only the on-disk caches,
// because nothing gains from asking a registry the same question twice in one
// scan.
//
// Entries expire after an hour and the cache is bounded in size, least
// recently used first, so a long-running server neither serves stale registry
// documents nor grows without limit.
const responseCache = new Map();
const RESPONSE_CACHE_TTL_MS = 60 * 60 * 1000;
const RESPONSE_CACHE_MAX_BYTES = 512 * 1024 * 1024;
let responseCacheLimits = {
  ttlMs: RESPONSE_CACHE_TTL_MS,
  maxBytes: RESPONSE_CACHE_MAX_BYTES,
};
let responseCacheBytes = 0;

/**
 * Approximate the memory a cached response holds. The raw bytes are kept,
 * plus the decoded body for text and JSON responses.
 *
 * @param {Object} response Response object.
 * @returns {number} Size in bytes.
 */
function cachedResponseBytes(response) {
  const raw = response?.rawBody?.length || 0;
  return response?.body === response?.rawBody ? raw : raw * 3;
}

/**
 * Read a cached response, dropping it when it has expired and marking it as
 * recently used otherwise.
 *
 * @param {string} key Cache key.
 * @returns {Object|undefined} The cached response.
 */
function cacheGet(key) {
  const entry = responseCache.get(key);
  if (!entry) {
    return undefined;
  }
  responseCache.delete(key);
  if (entry.expiresAt <= Date.now()) {
    responseCacheBytes -= entry.bytes;
    return undefined;
  }
  responseCache.set(key, entry);
  return entry.response;
}

/**
 * Store a response, evicting the least recently used entries beyond the size
 * bound.
 *
 * @param {string} key Cache key.
 * @param {Object} response Response object.
 * @returns {void}
 */
function cacheSet(key, response) {
  const bytes = cachedResponseBytes(response);
  if (bytes > responseCacheLimits.maxBytes) {
    return;
  }
  const previous = responseCache.get(key);
  if (previous) {
    responseCache.delete(key);
    responseCacheBytes -= previous.bytes;
  }
  responseCache.set(key, {
    response,
    bytes,
    expiresAt: Date.now() + responseCacheLimits.ttlMs,
  });
  responseCacheBytes += bytes;
  for (const [oldestKey, oldest] of responseCache) {
    if (responseCacheBytes <= responseCacheLimits.maxBytes) {
      break;
    }
    responseCache.delete(oldestKey);
    responseCacheBytes -= oldest.bytes;
  }
}

/**
 * Override the response cache bounds. Returns the previous bounds so tests can
 * restore them. Not part of the public API.
 *
 * @param {{ttlMs?: number, maxBytes?: number}} limits New bounds.
 * @returns {{ttlMs: number, maxBytes: number}} Previous bounds.
 */
export function _setHttpCacheLimits(limits) {
  const previous = responseCacheLimits;
  responseCacheLimits = { ...responseCacheLimits, ...limits };
  return previous;
}

/**
 * Clear the in-memory HTTP response cache. Primarily useful for tests.
 *
 * @returns {void}
 */
export function clearHttpCache() {
  responseCache.clear();
  responseCacheBytes = 0;
}

registerRunReset("http:responses", clearHttpCache);

// ---------------------------------------------------------------------------
// Test cassette interceptor — the single network seam.
//
// `createHttpClient()` is the only factory that produces HTTP clients in the
// entire cdxgen codebase (confirmed by grep).  By intercepting inside
// `doRequest`, every outbound request — whether from `cdxgenAgent` in utils.js,
// the OCI image manager, or the source analyzer — flows through one choke
// point.  The golden test harness installs an interceptor that either replays
// a recorded response (cassette) or throws a loud `CassetteMissError` so an
// unmatched request can never silently reach the live network in CI.
//
// In record mode the interceptor returns `null`, letting the real request
// proceed; a wrapper around the returned promise captures the response for
// later commit to the cassette file.
// ---------------------------------------------------------------------------

/**
 * Error thrown when a cassette replay session encounters a request with no
 * matching recorded interaction.  This is loud-by-design: a silent fall-
 * through to the live network would make offline golden tests meaningless.
 */
export class CassetteMissError extends Error {
  /**
   * @param {string} method HTTP method.
   * @param {string} url Request URL.
   */
  constructor(method, url) {
    super(
      `Cassette miss: no recorded response for ${method} ${url}. Record with UPDATE_GOLDEN=1 or CDXGEN_CASSETTE_MODE=record.`,
    );
    this.name = "CassetteMissError";
    this.method = method;
    this.url = url;
  }
}

/**
 * Currently-installed interceptor function, or null when no interceptor is
 * active (normal cdxgen operation).
 * @type {((req: Object) => Promise<Object|null>) | null}
 */
let httpInterceptor = null;

/**
 * Install an HTTP interceptor that acts as the single network seam for test
 * cassettes.  The interceptor receives a request descriptor and must return
 * either a `got`-like response object (replay hit) or `null` (pass-through /
 * record mode).
 *
 * @param {(req: { method: string, url: URL, headers: Object, body: *, responseType?: string, options: Object }) => Promise<Object|null>} fn
 *   Interceptor function.
 * @returns {void}
 */
export function setHttpInterceptor(fn) {
  httpInterceptor = fn;
}

/**
 * Remove the currently-installed HTTP interceptor, restoring normal network
 * behaviour.
 *
 * @returns {void}
 */
export function clearHttpInterceptor() {
  httpInterceptor = null;
}

/**
 * Build the cache key for a request.
 *
 * Besides the method and URL, the key carries the response type, which
 * changes how the same bytes are decoded, and a digest of every request
 * header. A response fetched with one credential is therefore never served to
 * a request made with another credential or with none, and a JSON request
 * never receives a text body. Header values only enter the key as a SHA-256
 * digest, so no credential is held in it.
 *
 * @param {string} method Uppercased HTTP method.
 * @param {URL} url Request URL.
 * @param {Object} [headers] Request headers as sent.
 * @param {string} [responseType] Requested body decoding.
 * @returns {string} Cache key.
 */
function cacheKeyFor(method, url, headers = {}, responseType = undefined) {
  const headerEntries = Object.entries(headers || {})
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([name, value]) => [
      name.toLowerCase(),
      Array.isArray(value) ? value.join(", ") : String(value),
    ])
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const headerDigest = headerEntries.length
    ? createHash("sha256").update(JSON.stringify(headerEntries)).digest("hex")
    : "";
  return `${method}:${responseType || "text"}:${url.toString()}:${headerDigest}`;
}

// The maximum number of redirects to follow when `followRedirect` is enabled.
const MAX_REDIRECTIONS = 10;

// Bun ships its own bundled implementation of the `undici` module, which lacks
// `EnvHttpProxyAgent` (see cdxgen issue #4245).
const isBun = typeof globalThis.Bun !== "undefined";

// Reusable pooled dispatchers, one per TLS verification setting, so requests
// share connections instead of allocating a fresh Agent each time. Redirects
// are followed in `requestWithRedirects` below on every runtime.
// Whether standard proxy environment variables are set. When they are, requests
// must be routed through the proxy. Because this client always passes an
// explicit per-request `dispatcher`, it overrides Node's global (potentially
// proxy-aware) dispatcher, so we have to build proxy-aware dispatchers here or
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY (documented in docs/ENV.md) are silently
// ignored. `EnvHttpProxyAgent` reads those variables itself, including NO_PROXY
// bypass handling, per request.
function hasProxyEnv() {
  return Boolean(
    process.env.HTTP_PROXY ||
      process.env.http_proxy ||
      process.env.HTTPS_PROXY ||
      process.env.https_proxy ||
      process.env.ALL_PROXY ||
      process.env.all_proxy,
  );
}

// Build a base dispatcher, honoring proxy environment variables when present.
// `EnvHttpProxyAgent` is unavailable in Bun's bundled undici, so fall back to a
// plain Agent there (matching pre-existing behaviour: no proxy support on Bun).
function createBaseAgent(agentOptions = {}) {
  if (hasProxyEnv() && typeof EnvHttpProxyAgent === "function" && !isBun) {
    try {
      return new EnvHttpProxyAgent(agentOptions);
    } catch {
      // Fall through to a plain Agent if the proxy agent cannot be constructed.
    }
  }
  return new Agent(agentOptions);
}

const defaultAgent = createBaseAgent();
const insecureAgent = createBaseAgent({
  connect: { rejectUnauthorized: false },
});

/**
 * Pick the undici dispatcher matching the request's TLS verification
 * preference. Redirects are followed by `requestWithRedirects`, not by the
 * dispatcher.
 *
 * @param {boolean} insecure Whether TLS certificate verification is disabled.
 * @returns {import("undici").Dispatcher} The dispatcher to use for the request.
 */
function selectDispatcher(insecure) {
  return insecure ? insecureAgent : defaultAgent;
}

// HTTP status codes that represent a redirect with a `location` header.
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

// Request headers that may follow a redirect to a different origin. Everything
// else, such as Authorization, cookies and registry API keys like X-Api-Key or
// PRIVATE-TOKEN, stays with the origin the caller addressed.
const CROSS_ORIGIN_REDIRECT_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "user-agent",
]);

/**
 * Keep only the request headers that may be sent to a different origin.
 *
 * @param {Object} headers Request headers.
 * @returns {Object} Headers safe to send cross-origin.
 */
function crossOriginRedirectHeaders(headers = {}) {
  const kept = {};
  for (const [name, value] of Object.entries(headers)) {
    if (CROSS_ORIGIN_REDIRECT_HEADERS.has(name.toLowerCase())) {
      kept[name] = value;
    }
  }
  return kept;
}

/**
 * Issue an undici request and follow redirects one hop at a time.
 *
 * Redirects are followed here rather than by undici's redirect interceptor so
 * that every hop goes through `beforeRedirect`, which runs the same host
 * allowlist, protocol and dry-run checks as the first request, and so that
 * credentials are not forwarded to another origin. Each intermediate body is
 * drained and relative `location` headers are resolved, up to
 * `MAX_REDIRECTIONS` hops.
 *
 * @param {URL} url Request URL.
 * @param {Object} requestOptions Options passed to `undiciRequest`.
 * @param {boolean} followRedirect Whether redirects should be followed.
 * @param {(a: URL) => Promise<void>} beforeRedirect Called with the next URL
 *   before each hop; throws to stop the request.
 * @returns {Promise<Object>} The final undici response.
 */
async function requestWithRedirects(
  url,
  requestOptions,
  followRedirect,
  beforeRedirect,
) {
  if (!followRedirect) {
    return await undiciRequest(url, requestOptions);
  }
  let currentUrl = url;
  let redirections = 0;
  while (true) {
    const response = await undiciRequest(currentUrl, requestOptions);
    const location = response.headers?.location;
    if (
      !REDIRECT_STATUS_CODES.has(response.statusCode) ||
      !location ||
      redirections >= MAX_REDIRECTIONS
    ) {
      return response;
    }
    // Drain the intermediate response body so the connection can be reused.
    try {
      await response.body.dump();
    } catch {
      // Ignore drain failures; the socket will be discarded.
    }
    const nextUrl = new URL(location, currentUrl);
    await beforeRedirect(nextUrl);
    if (nextUrl.origin !== currentUrl.origin) {
      requestOptions.headers = crossOriginRedirectHeaders(
        requestOptions.headers,
      );
    }
    currentUrl = nextUrl;
    redirections += 1;
    // 303, and 301/302 for anything other than GET/HEAD, must switch to GET
    // without a body, matching how undici's redirect interceptor behaves.
    const method = (requestOptions.method || "GET").toUpperCase();
    if (
      response.statusCode === 303 ||
      ((response.statusCode === 301 || response.statusCode === 302) &&
        method !== "GET" &&
        method !== "HEAD")
    ) {
      requestOptions.method = "GET";
      requestOptions.body = undefined;
    }
  }
}

/**
 * Perform a single HTTP request and return a `got`-like response object,
 * running the configured hooks along the way.
 *
 * @param {Object} mergedOptions Fully merged request options including `url`.
 * @returns {Promise<Object>} Response object with `statusCode`, `headers`,
 *   `body`, `rawBody`, `url` and `request.options`.
 */
async function doRequest(mergedOptions) {
  const options = mergedOptions;
  const url =
    options.url instanceof URL ? options.url : new URL(String(options.url));
  options.url = url;

  // --- Test cassette layer (single network seam) ---
  // When an interceptor is installed (see setHttpInterceptor), it is the
  // authority for every request: a replay hit short-circuits the network
  // call; an unmatched request throws a loud CassetteMissError so offline
  // tests never silently reach the live network.  Returns null in
  // pass-through (record) mode to let the real request proceed.
  if (httpInterceptor) {
    const cassetteResponse = await httpInterceptor({
      method: (options.method || "GET").toUpperCase(),
      url,
      headers: options.headers || {},
      body: options.body,
      responseType: options.responseType,
      options,
    });
    if (cassetteResponse) {
      return cassetteResponse;
    }
  }

  // beforeRequest hooks may mutate options (e.g. set context) or throw to abort
  // the request (dry-run mode). Return values are ignored, matching how cdxgen
  // uses these hooks with got.
  for (const hook of options.hooks?.beforeRequest || []) {
    await hook(options);
  }

  const { body, headers } = resolveRequestBody(options);
  const method = (options.method || "GET").toUpperCase();

  // Serve cacheable GET requests from the in-memory cache when enabled. A
  // request opts out with `cache: false`, as token exchanges do.
  const cacheable = method === "GET" && options.cache !== false;
  const cacheKey = cacheable
    ? cacheKeyFor(method, url, headers, options.responseType)
    : undefined;
  if (cacheable) {
    const cached = cacheGet(cacheKey);
    if (cached) {
      return cached;
    }
  }

  // Runs only when the request is about to reach the network, so a caller
  // that rate-limits a host does not wait for a response already cached.
  for (const hook of options.hooks?.beforeNetwork || []) {
    await hook(options);
  }

  const timeoutMs = resolveTimeout(options.timeout);
  const signal = timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined;

  const followRedirect = options.followRedirect !== false;
  const insecure = options.https?.rejectUnauthorized === false;
  const requestOptions = {
    method,
    headers: transportHeaders(headers),
    body: method === "GET" || method === "HEAD" ? undefined : body,
    dispatcher: selectDispatcher(insecure),
    signal,
  };
  // A redirect target must pass the same beforeRequest checks, such as the
  // host allowlist, as the URL the caller asked for.
  const beforeRedirect = async (nextUrl) => {
    const hopOptions = {
      ...options,
      url: nextUrl,
      redirectHop: true,
      context: { ...options.context },
    };
    for (const hook of options.hooks?.beforeRequest || []) {
      await hook(hopOptions);
    }
  };

  let undiciResponse;
  try {
    undiciResponse = await requestWithRedirects(
      url,
      requestOptions,
      followRedirect,
      beforeRedirect,
    );
  } catch (err) {
    const requestError = new RequestError(err, options);
    for (const hook of options.hooks?.beforeError || []) {
      await hook(requestError);
    }
    throw requestError;
  }

  const { body: decodedBody, rawBody } = await readBody(
    undiciResponse,
    options.responseType,
    options.maxBytes,
  );

  const response = {
    statusCode: undiciResponse.statusCode,
    headers: undiciResponse.headers,
    body: decodedBody,
    rawBody,
    url: url.toString(),
    request: { options },
  };
  hideRequestProperty(response, "request");

  const throwHttpErrors = options.throwHttpErrors !== false;
  if (throwHttpErrors && response.statusCode >= 400) {
    const httpError = new HTTPError(response, options);
    for (const hook of options.hooks?.beforeError || []) {
      await hook(httpError);
    }
    throw httpError;
  }

  let finalResponse = response;
  for (const hook of options.hooks?.afterResponse || []) {
    finalResponse = (await hook(finalResponse)) || finalResponse;
  }

  // Only successful responses are cached, matching HTTP cache semantics.
  if (cacheable && finalResponse.statusCode < 400) {
    cacheSet(cacheKey, finalResponse);
  }
  return finalResponse;
}

/**
 * Kick off a request and return a promise augmented with a lazy `.json()`
 * helper, mirroring `got`'s `client(url).json()` convenience.
 *
 * @param {Object} mergedOptions Fully merged request options including `url`.
 * @returns {Promise<Object> & {json: function(): Promise<any>}} Response promise.
 */
function requestWithHelpers(mergedOptions) {
  const promise = doRequest(mergedOptions);
  promise.json = () =>
    promise.then((response) => {
      if (typeof response.body === "string") {
        return response.body.length ? JSON.parse(response.body) : undefined;
      }
      if (Buffer.isBuffer(response.body)) {
        const text = response.body.toString("utf-8");
        return text.length ? JSON.parse(text) : undefined;
      }
      return response.body;
    });
  return promise;
}

/**
 * Create a `got`-compatible HTTP client bound to the supplied defaults.
 *
 * @param {Object} [defaults] Default request options merged into every call.
 * @returns {Function} Callable client exposing `get`/`post`/`put`/`head`,
 *   `extend`, `defaults` and `hooks`.
 */
export function createHttpClient(defaults = {}) {
  const clientDefaults = {
    ...defaults,
    headers: { ...(defaults.headers || {}) },
    hooks: mergeHooks(defaults.hooks),
    context: { ...(defaults.context || {}) },
  };

  const client = (url, options = {}) =>
    requestWithHelpers(mergeOptions(clientDefaults, { ...options, url }));

  const verb =
    (method) =>
    (url, options = {}) =>
      requestWithHelpers(
        mergeOptions(clientDefaults, { ...options, method, url }),
      );

  client.get = verb("GET");
  client.post = verb("POST");
  client.put = verb("PUT");
  client.head = verb("HEAD");
  client.delete = verb("DELETE");

  /**
   * Derive a new client whose defaults are this client's defaults merged with
   * the supplied options.
   *
   * @param {Object} [moreDefaults] Additional defaults to merge.
   * @returns {Function} A new client instance.
   */
  client.extend = (moreDefaults = {}) =>
    createHttpClient(mergeOptions(clientDefaults, moreDefaults));

  // Expose the resolved defaults and hooks the same way got does, so existing
  // code and tests can reach `client.defaults.options.hooks` and `client.hooks`.
  client.defaults = { options: clientDefaults };
  client.hooks = clientDefaults.hooks;

  return client;
}
