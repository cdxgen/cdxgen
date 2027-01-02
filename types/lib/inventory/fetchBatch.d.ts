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
/**
 * How long requests to a host are still paused.
 *
 * @param {string} host Hostname.
 * @returns {number} Milliseconds, 0 for a host that may be asked.
 */
export declare function hostPauseMs(host: string): number;
/**
 * Whether requests to a host are paused.
 *
 * @param {string|null} host Hostname.
 * @returns {boolean}
 */
export declare function isHostCircuitOpen(host: string | null): boolean;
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
export declare function openHostCircuit(host: string, { delayMs, cause, quiet, minimumMs }?: {
    delayMs?: number | null;
    cause?: string;
    quiet?: boolean;
    minimumMs?: number;
}): void;
/**
 * Clear every paused host. Tests only.
 *
 * @returns {void}
 */
export declare function resetHostCircuits(): void;
/**
 * @returns {Object|null} Stats from the last batch (requests, unique, ok,
 *   failures, cacheHits, elapsedMs, peakConcurrency), or null.
 */
export declare function lastBatchStats(): Object | null;
/**
 * Whether batched fetching through cdxrs is available.
 *
 * Memoized because the probe spawns the binary, and this is consulted once per
 * metadata function rather than once per run.
 *
 * @returns {boolean} True when `cdxrs fetch` can be used.
 */
export declare function batchFetchAvailable(): boolean;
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
export declare function isComposedGitHubApiRequest(request: {
    url?: string;
    ambientGitHubAuth?: boolean;
}): boolean;
/**
 * Reset the memoized availability probe and the JS batcher's in-flight map.
 * Tests only.
 */
export declare function resetBatchFetchAvailability(): void;
export type BatchEntry = {
    /**
     * Whether a body was obtained.
     */
    ok: boolean;
    /**
     * Parsed response body when `ok`.
     */
    body?: any;
    /**
     * HTTP status, when the server produced one.
     */
    status?: number;
    /**
     * True when the status is a final answer (a 4xx
     * other than 429), or the body was refused, and re-requesting it in JS would
     * be pointless.
     */
    definite?: boolean;
    /**
     * True when cdxrs refused the body for its size,
     * its gzip expansion ratio or the batch-wide byte budget.
     */
    refused?: boolean;
    /**
     * Response headers of a failed request, when the
     * JS pool made it. cdxrs reports no headers.
     */
    headers?: Object;
};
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
export declare function prefetchJson(requests: Array<{
    url: string;
    accept?: string;
    authRealm?: string;
    responseType?: ("json" | "text" | "buffer");
    headers?: Object;
    ambientGitHubAuth?: boolean;
    deadlineMs?: number;
    identifier?: {
        type: string;
        namespace?: string;
        name: string;
    };
}>, options?: {
    timeoutMs?: number;
}): Promise<Map<string, BatchEntry>>;
/**
 * Whether a hostname belongs to crates.io, including its index and CDN hosts.
 *
 * @param {string|null} host Hostname, or null when the URL did not parse.
 * @returns {boolean}
 */
export declare function isCratesHost(host: string | null): boolean;
/**
 * Whether a host's rate policy lives in the JS table alone and therefore needs
 * every request to pass through the one gate the JS pool holds.
 *
 * @param {string|null} host Hostname, or null when the URL did not parse.
 * @returns {boolean}
 */
export declare function isSingleGateHost(host: string | null): boolean;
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
export declare function parseRetryAfter(response: Object): number | null;
/**
 * Record the run-level policy or connectivity condition carried by a caught
 * fetch error, if it names one. Shared by the batch retry loop and by the
 * serial enrichment paths that catch and swallow the same typed errors.
 *
 * @param {Error} err Error caught from a `cdxgenAgent` request.
 * @returns {void}
 */
export declare function recordPolicyDegradationFromError(err: Error): void;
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
export declare function withHostRateLimit<T>(url: string, issue: (gate: Object) => Promise<T>, { deferGate }?: {
    deferGate?: boolean;
}): Promise<T>;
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
export declare function gatedGet(url: string, { identifier, ...options }?: Object): Promise<Object>;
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
export declare function prefetchedResponse(prefetched: Map<string, BatchEntry>, url: string): {
    body: any;
} | undefined;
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
export declare function prefetchEnabled(): boolean;
//# sourceMappingURL=fetchBatch.d.ts.map