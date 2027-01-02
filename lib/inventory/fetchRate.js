/**
 * Per-host rate policy for batched registry fetches.
 *
 * This is the single source of truth for the JS transport's concurrency and
 * minimum-interval decisions. Every number is shared with the Rust transport
 * (`cdxgen-plugins-bin/thirdparty/cdxrs/src/fetch/rate.rs`); a change to one
 * side must be reflected in the other, and `fetchRate.poku.js` pins them so a
 * drift is visible. crates.io and package.elm-lang.org are routed so that their
 * requests never reach the Rust transport, which makes this table the one that
 * governs them in practice — their rows are mirrored there regardless, because
 * two tables that disagree are a bug waiting for the routing to change.
 *
 * Why a per-host table rather than a single global interval: a single-registry
 * project — which is to say, almost every npm project — has exactly one host,
 * so a conservative per-host cap *is* the global cap. Applying crates.io's
 * one-per-second policy to every host would cap an npm run at one request a
 * second, orders of magnitude slower than that registry asks for. Hosts that
 * publish a limit get an interval; hosts that do not are bounded by the
 * per-host concurrency cap alone, and by whatever `Retry-After` they send.
 *
 * Operators can lower the global cap with `CDXGEN_FETCH_CONCURRENCY`, and
 * tighten the allowance for the hosts that publish nothing with
 * `CDXGEN_FETCH_HOST_CONCURRENCY` and `CDXGEN_FETCH_HOST_INTERVAL_MS`. None of
 * them can raise a limit. They are applied by the JS pool alone: cdxrs accepts
 * no minimum-interval flag, and its per-host concurrency flag would replace
 * the cap for every host, published policies included. A run that tightens
 * any of them therefore keeps every request on the JS pool, and the table
 * stays the one shared with Rust.
 */

import { readEnvironmentVariable } from "../core/activity.js";
import { thoughtLog } from "../core/logger.js";

/**
 * Whether a credential will be sent to the host.
 *
 * GitHub is the reason this exists: 60 requests an hour anonymously against
 * 5000 with a token is not a difference of degree. Applying the anonymous
 * budget to a token-bearing client throws away the point of having set
 * `GITHUB_TOKEN`.
 *
 * @typedef {("anonymous"|"authenticated")} Credentials
 */

/**
 * The policy for one host: the minimum gap between two requests and the
 * maximum number in flight.
 *
 * @typedef {Object} HostPolicy
 * @property {number} minInterval Minimum gap between requests, in milliseconds.
 * @property {number} maxConcurrency Maximum requests in flight to this host.
 */

/**
 * Hosts that publish a rate limit, and what they publish.
 *
 * Columns: host, anonymous interval (ms), anonymous concurrency, authenticated
 * interval (ms), authenticated concurrency. A host whose limit does not change
 * with a credential repeats the same pair.
 *
 * Suffix match is used so `index.crates.io` inherits `crates.io`.
 */
const HOST_POLICIES = [
  // crates.io's crawler policy asks for at most one request per second, made
  // serially. It is a condition of use rather than a throughput hint, so the
  // interval is a full second and the concurrency is 1: with more than one
  // request in flight the gate would still average a second apiece but would
  // deliver them in bursts, which is the thing the policy rules out. The
  // budget is per IP and does not improve with a token.
  {
    host: "crates.io",
    anonInterval: 1000,
    anonConcurrency: 1,
    authInterval: 1000,
    authConcurrency: 1,
  },
  // GitHub: 60 req/h anonymous, 5000 req/h authenticated. The limit is an
  // hourly budget rather than a rate, so a batch of a few hundred lookups is
  // well inside it once a token is present.
  {
    host: "api.github.com",
    anonInterval: 250,
    anonConcurrency: 4,
    authInterval: 0,
    authConcurrency: 8,
  },
  {
    host: "github.com",
    anonInterval: 250,
    anonConcurrency: 4,
    authInterval: 0,
    authConcurrency: 8,
  },
  // GitLab: 2000 req/min authenticated against 500 unauthenticated.
  {
    host: "gitlab.com",
    anonInterval: 250,
    anonConcurrency: 4,
    authInterval: 0,
    authConcurrency: 8,
  },
  {
    host: "pkg.go.dev",
    anonInterval: 250,
    anonConcurrency: 4,
    authInterval: 250,
    authConcurrency: 4,
  },
  // package.elm-lang.org publishes no limit: its robots.txt carries no
  // `Crawl-delay` and the registry has no terms of use or documented API. What
  // it does have is a single community-run origin rather than a CDN, so it is
  // held to the same gentle allowance as the other unpublished host in this
  // table instead of the CDN default. Like crates.io, its requests are kept off
  // the Rust transport to leave one gate in charge; rate.rs still carries the
  // same row so the two tables state one policy.
  // Maven Central publishes no numeric limit. What it publishes instead is a
  // policy: consumption limits are enforced against aggregate traffic, the
  // thresholds are unpublished and moving downward, and the named offenders are
  // "CI/CD platforms, security scanners, and other services that generate
  // outsized traffic" — which is cdxgen's exact job description. A block is an
  // escalating ban of up to 30 days, not a per-request 429, so the cost of
  // being slightly too fast is losing Maven resolution for a month rather than
  // retrying a second later. That asymmetry, not a published number, is what
  // sets these rows.
  //
  // repo1 is the artifact store: Cloudflare-fronted (`cf-cache-status` on every
  // response), and a POM fetch that hits the edge cache never reaches Sonatype.
  // It gets a real allowance — 100 ms and 8 in flight, so ~10 req/s sustained —
  // which is half the CDN default and orders of magnitude below anything that
  // would show up in the top few percent of Central's traffic.
  {
    host: "repo1.maven.org",
    anonInterval: 100,
    anonConcurrency: 8,
    authInterval: 100,
    authConcurrency: 8,
  },
  // The search API is the opposite: a Solr query against the origin, one
  // request per unknown jar hash, cacheable by nobody. cdxgen already treats it
  // as fragile — a single timeout or 429 disables jar search for the rest of
  // the run — so the gate is a serial 500 ms (~2 req/s). A jar sweep stays
  // usable while staying far below anything worth throttling.
  {
    host: "search.maven.org",
    anonInterval: 500,
    anonConcurrency: 1,
    authInterval: 500,
    authConcurrency: 1,
  },
  {
    host: "central.sonatype.com",
    anonInterval: 500,
    anonConcurrency: 1,
    authInterval: 500,
    authConcurrency: 1,
  },
  // deps.dev documents no limit for its API. Each lookup of a checksum is a
  // query of its own, so it gets less than a CDN: 100 ms and 4 in flight.
  {
    host: "api.deps.dev",
    anonInterval: 100,
    anonConcurrency: 4,
    authInterval: 100,
    authConcurrency: 4,
  },
  {
    host: "package.elm-lang.org",
    anonInterval: 250,
    anonConcurrency: 4,
    authInterval: 250,
    authConcurrency: 4,
  },
];

/**
 * Concurrency allowed for a host with no published limit. Registries that are
 * CDN-fronted document store fronts (npm, PyPI, RubyGems, NuGet, pub.dev) sit
 * here; the global cap is what bounds them.
 *
 * This is the fallback value, also the default of
 * `CDXGEN_FETCH_HOST_CONCURRENCY`. The value this process actually applies to
 * unlisted hosts is {@link HOST_CONCURRENCY}.
 */
export const DEFAULT_HOST_CONCURRENCY = 16;

/**
 * Global cap on in-flight requests across every host. Per-host caps cannot
 * sum past this; a 16-way global batch saturates a large npm run without
 * putting any single host above its published allowance.
 *
 * This is the fallback value, also the default of
 * `CDXGEN_FETCH_CONCURRENCY`. The value this process actually applies is
 * {@link GLOBAL_CONCURRENCY}.
 */
export const DEFAULT_GLOBAL_CONCURRENCY = 16;

/**
 * Lowest value accepted for the two concurrency overrides,
 * `CDXGEN_FETCH_CONCURRENCY` and `CDXGEN_FETCH_HOST_CONCURRENCY`. The highest
 * is each one's default: the overrides only slow cdxgen down, because the
 * unlisted hosts include public registries such as registry.npmjs.org.
 */
const CONCURRENCY_MIN = 1;

/**
 * Lowest and highest value accepted for `CDXGEN_FETCH_HOST_INTERVAL_MS`, an
 * interval in milliseconds rather than a count.
 */
const INTERVAL_MIN = 0;
const INTERVAL_MAX = 60_000;

/** Longest environment value echoed verbatim in a warning about an override. */
const MAX_ECHOED_LENGTH = 32;

/**
 * Shorten an environment value for a warning, so a long or hostile value is
 * not echoed in full.
 *
 * @param {string|undefined} raw The value as it was set.
 * @returns {string} The value, truncated with an ellipsis when long.
 */
function echoOverrideValue(raw) {
  const value = String(raw);
  return value.length > MAX_ECHOED_LENGTH
    ? `${value.slice(0, MAX_ECHOED_LENGTH)}...`
    : value;
}

/**
 * Read one integer override strictly, without a regex.
 *
 * The whole value must be a base-10 integer: it is trimmed, and the parsed
 * number must write back to exactly the trimmed string, which rejects `2x`,
 * `1e3`, `0x10`, a `+` sign and a float without any pattern to review. An
 * unset or empty value is the default, silently. Anything else that does not
 * parse, or lands outside the bounds, warns and falls back to the default.
 *
 * @param {(name: string) => string|undefined} reader Environment reader.
 * @param {string} name Variable name.
 * @param {number} min Smallest accepted value.
 * @param {number} max Largest accepted value.
 * @param {number} fallback Value used when the variable is unset, empty or
 *   invalid.
 * @returns {{value: number, set: boolean}} The effective value, and whether
 *   the variable was set to a valid value other than the default.
 */
function readIntegerOverride(reader, name, min, max, fallback) {
  const raw = reader(name);
  const trimmed = raw === undefined || raw === null ? "" : String(raw).trim();
  if (trimmed.length) {
    const parsed = Number.parseInt(trimmed, 10);
    const inRange = parsed >= min && parsed <= max;
    if (Number.isInteger(parsed) && String(parsed) === trimmed && inRange) {
      return { value: parsed, set: parsed !== fallback };
    }
    const range = min === max ? String(min) : `${min} to ${max}`;
    console.warn(
      `Ignoring ${name}="${echoOverrideValue(raw)}": expected an integer from ${range}, using the default ${fallback}.`,
    );
  }
  return { value: fallback, set: false };
}

/**
 * Read the three fetch override variables for this process.
 *
 * `CDXGEN_FETCH_CONCURRENCY` lowers the cap on requests in flight across
 * every host, `CDXGEN_FETCH_HOST_CONCURRENCY` the cap on requests in flight to
 * one host with no entry in the published table, and
 * `CDXGEN_FETCH_HOST_INTERVAL_MS` sets the gap between two requests to such a
 * host. The concurrency caps accept nothing above their defaults. Hosts in
 * the table keep their published allowance whatever the overrides say.
 *
 * @param {(name: string) => string|undefined} [reader] Environment reader;
 *   defaults to `readEnvironmentVariable` so dry-run mode can report the
 *   reads.
 * @returns {{globalConcurrency: number, hostConcurrency: number, hostInterval: number, overridden: boolean}}
 *   The effective values, and `overridden` set when any of the three
 *   variables tightens its default, which is what routes a run to the JS
 *   pool. A value equal to the default changes nothing, so it leaves the
 *   transport choice alone.
 */
export function readFetchOverrides(reader = readEnvironmentVariable) {
  const global = readIntegerOverride(
    reader,
    "CDXGEN_FETCH_CONCURRENCY",
    CONCURRENCY_MIN,
    DEFAULT_GLOBAL_CONCURRENCY,
    DEFAULT_GLOBAL_CONCURRENCY,
  );
  const host = readIntegerOverride(
    reader,
    "CDXGEN_FETCH_HOST_CONCURRENCY",
    CONCURRENCY_MIN,
    DEFAULT_HOST_CONCURRENCY,
    DEFAULT_HOST_CONCURRENCY,
  );
  const interval = readIntegerOverride(
    reader,
    "CDXGEN_FETCH_HOST_INTERVAL_MS",
    INTERVAL_MIN,
    INTERVAL_MAX,
    0,
  );
  return {
    globalConcurrency: global.value,
    hostConcurrency: host.value,
    hostInterval: interval.value,
    overridden: global.set || host.set || interval.set,
  };
}

/**
 * The overrides for this process, read once at import.
 *
 * @type {{globalConcurrency: number, hostConcurrency: number, hostInterval: number, overridden: boolean}}
 */
const FETCH_OVERRIDES = readFetchOverrides();

/**
 * Effective global cap on in-flight requests for this process: the default,
 * or the `CDXGEN_FETCH_CONCURRENCY` override.
 */
export const GLOBAL_CONCURRENCY = FETCH_OVERRIDES.globalConcurrency;

/**
 * Effective per-host cap for a host with no entry in the table: the default,
 * or the `CDXGEN_FETCH_HOST_CONCURRENCY` override.
 */
export const HOST_CONCURRENCY = FETCH_OVERRIDES.hostConcurrency;

/**
 * Effective minimum gap between two requests to such a host, in
 * milliseconds: 0, or the `CDXGEN_FETCH_HOST_INTERVAL_MS` override.
 */
export const HOST_INTERVAL_MS = FETCH_OVERRIDES.hostInterval;

/**
 * The overrides themselves, so the transport layer can see `overridden` and
 * keep every batch on the JS pool when any variable tightens its default.
 */
export const fetchOverrides = Object.freeze(FETCH_OVERRIDES);

if (FETCH_OVERRIDES.overridden) {
  thoughtLog(
    `Registry fetch overrides applied: global concurrency ${GLOBAL_CONCURRENCY}, per-host concurrency ${HOST_CONCURRENCY} and a ${HOST_INTERVAL_MS} ms interval for hosts without a published policy. Published per-host policies are unchanged, and every batch runs on the JS pool, the only transport that applies these values.`,
  );
}

/**
 * Resolve the credential class for a host based on the environment.
 *
 * Only token presence is considered, never its value. A host we hold no token
 * for keeps the anonymous budget even if some other host has one. Today only
 * GitHub tokens are honoured, matching the Rust client.
 *
 * @param {string} host The hostname to classify.
 * @returns {Credentials}
 */
export function credentialsFor(host) {
  const lower = host.toLowerCase();
  const isGitHub =
    lower === "api.github.com" ||
    lower === "github.com" ||
    lower.endsWith(".github.com");
  if (isGitHub && readEnvironmentVariable("GITHUB_TOKEN")) {
    return "authenticated";
  }
  return "anonymous";
}

/**
 * Resolve the published policy for a host, or the allowance for a host with
 * none, which the `CDXGEN_FETCH_HOST_*` overrides may have tightened.
 *
 * @param {string} host The hostname.
 * @param {Credentials} [credentials] Credential class; defaults to what the
 *   environment would actually send to this host.
 * @returns {HostPolicy}
 */
export function policyFor(host, credentials) {
  const lower = (host || "").toLowerCase();
  const cred = credentials || credentialsFor(host);
  for (const candidate of HOST_POLICIES) {
    const matches =
      lower === candidate.host || lower.endsWith(`.${candidate.host}`);
    if (!matches) {
      continue;
    }
    if (cred === "authenticated") {
      return {
        minInterval: candidate.authInterval,
        maxConcurrency: candidate.authConcurrency,
      };
    }
    return {
      minInterval: candidate.anonInterval,
      maxConcurrency: candidate.anonConcurrency,
    };
  }
  // An unlisted host takes the operator's override, when one was set, rather
  // than the defaults. Hosts matched above always keep their published row.
  return { minInterval: HOST_INTERVAL_MS, maxConcurrency: HOST_CONCURRENCY };
}

/**
 * The table of published policies, exposed for the parity test. The shape is
 * stable: changing an entry is a policy change that must be mirrored in
 * `rate.rs`.
 */
export const PUBLISHED_HOST_POLICIES = HOST_POLICIES.map((entry) => ({
  ...entry,
}));

/**
 * Create a minimum-interval gate for one host.
 *
 * `wait()` queues the caller so that successive calls are at least
 * `minInterval` apart. `externalDelay()` pushes the gate out by a server-side
 * back-off (`Retry-After`, `X-RateLimit-Reset`) and is counted.
 */
export class RateLimiter {
  /**
   * @param {number} minInterval Minimum gap between requests, in milliseconds.
   */
  constructor(minInterval) {
    this._minInterval = minInterval;
    this._nextAvailable = 0;
    this._externalDelays = 0;
  }

  /**
   * Wait until this host's gate opens, then reserve the next slot. Callers
   * that arrive while the gate is closed queue up rather than all being
   * released together.
   *
   * @returns {Promise<void>}
   */
  async wait() {
    const now = Date.now();
    // The slot is reserved synchronously, before any await, so concurrent
    // callers each take a distinct slot instead of all reading the same gate.
    const slot = Math.max(this._nextAvailable, now);
    this._nextAvailable = slot + this._minInterval;
    const delay = slot - now;
    if (delay > 0) {
      await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }

  /**
   * Record a server-imposed delay and push the gate out to at least now plus
   * the delay. The caller is still responsible for actually waiting before it
   * retries; recording alone does not sleep.
   *
   * @param {number} delayMs Delay in milliseconds.
   */
  externalDelay(delayMs) {
    this._externalDelays += 1;
    const target = Date.now() + delayMs;
    if (target > this._nextAvailable) {
      this._nextAvailable = target;
    }
  }

  /** @returns {number} How many times this host asked us to slow down. */
  get externalDelayCount() {
    return this._externalDelays;
  }

  /** @returns {boolean} Whether the gate is open, so the next caller would not wait. */
  get isOpen() {
    return this._nextAvailable <= Date.now();
  }
}

/**
 * Create a counting semaphore with a FIFO wait queue. Used both for the global
 * concurrency cap and the per-host cap.
 *
 * @param {number} limit Maximum simultaneous holders.
 * @returns {{acquire: () => Promise<() => void>}} An `acquire` function that
 *   resolves once a slot is free, with a `release` function as its value.
 */
export function makeSemaphore(limit) {
  let available = Math.max(1, limit);
  const waiters = [];
  return {
    async acquire() {
      if (available > 0) {
        available -= 1;
        return release;
      }
      await new Promise((resolve) => waiters.push(resolve));
      return release;
    },
  };
  function release() {
    const next = waiters.shift();
    if (next) {
      next();
    } else {
      available += 1;
    }
  }
}
