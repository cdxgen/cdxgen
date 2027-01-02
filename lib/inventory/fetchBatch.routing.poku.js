/**
 * Which transport a batch is dispatched to.
 *
 * The cdxrs envelope types a result body as JSON, so a batch asking for text
 * or bytes has to run on the JS pool even when the binary is available. These
 * tests stub the bridge so both branches can be observed without a real
 * binary on disk.
 *
 * They live in their own file, and inside an awaited `describe`, because they
 * mutate CDXGEN_RS_DISABLE and GITHUB_TOKEN and reset the memoized availability
 * probe. poku fires `it` calls as fire-and-forget promises, so without both
 * they would leak into each other and into the other fetchBatch suites.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { strict as assert, beforeEach, describe, it } from "poku";

// A new cache directory for every test: answers stored by an earlier run, by
// another test or by cdxgen itself would replace the stubbed responses.
const cacheRoot = mkdtempSync(join(tmpdir(), "cdxgen-fetch-cache-"));
let cacheCount = 0;
beforeEach(() => {
  process.env.CDXGEN_CACHE_DIR = join(cacheRoot, String(cacheCount++));
});
process.on("exit", () => rmSync(cacheRoot, { recursive: true, force: true }));

async function startServer(handler) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

/**
 * Load fetchBatch with the cdxrs bridge stubbed out as available, recording
 * every subprocess invocation it would make.
 */
async function loadWithStubbedCdxrs(calls) {
  return await esmock("./fetchBatch.js", {
    "./cdxrs.js": {
      cdxrsAvailable: () => ({ available: true }),
      cdxrsDisabled: () => false,
      runCdxrs: async (subcommand, opts) => {
        calls.push({ subcommand, opts });
        return { ok: true, stdout: JSON.stringify({ results: [] }) };
      },
    },
  });
}

describe("batch transport selection", async () => {
  await it("a text batch bypasses cdxrs and is served by the JS pool", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const { server, base } = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html>hello</html>");
    });
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      assert.equal(mod.batchFetchAvailable(), true);
      const fetched = await mod.prefetchJson([
        { responseType: "text", url: `${base}/page` },
      ]);
      // The subprocess was never asked, and the body arrived unparsed.
      assert.equal(calls.length, 0);
      assert.equal(fetched.get(`${base}/page`).body, "<html>hello</html>");
    } finally {
      server.close();
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("a JSON batch still goes to cdxrs when the binary is available", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      await mod.prefetchJson([{ url: "https://registry.invalid/left-pad" }]);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].subcommand, "fetch");
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("a crates.io batch bypasses cdxrs so one gate owns its rate limit", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      assert.equal(mod.batchFetchAvailable(), true);
      // The request is plain JSON with no custom header, so only the host
      // keeps it off the Rust transport. It fails to connect, which is fine:
      // what is asserted is that the subprocess was never asked.
      await mod.prefetchJson([
        { url: "https://crates.io/api/v1/crates/serde" },
      ]);
      assert.equal(calls.length, 0);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("an elm registry batch bypasses cdxrs, which has no policy for it", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      assert.equal(mod.batchFetchAvailable(), true);
      await mod.prefetchJson([
        {
          url: "https://package.elm-lang.org/packages/elm/http/2.0.0/elm.json",
        },
      ]);
      assert.equal(calls.length, 0);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("a host that cannot name a cache directory bypasses cdxrs", async () => {
    // cdxrs keeps a host's entries in `<cacheDir>/cdxrs-fetch/<host>/` and
    // sweeps that directory, so the host `..` would have it sweep the cache
    // root. Each request is plain JSON with no custom header, so only its
    // host keeps it off the Rust transport. The agent is stubbed: these hosts
    // do not resolve, and what is asserted is who was asked.
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const calls = [];
    const served = [];
    try {
      const mod = await esmock("./fetchBatch.js", {
        "../core/activity.js": {
          cdxgenAgent: {
            get: async (url) => {
              served.push(url);
              return { statusCode: 200, headers: {}, body: {} };
            },
          },
        },
        "./cdxrs.js": {
          cdxrsAvailable: () => ({ available: true }),
          cdxrsDisabled: () => false,
          runCdxrs: async (subcommand, opts) => {
            calls.push({ subcommand, opts });
            return { ok: true, stdout: JSON.stringify({ results: [] }) };
          },
        },
      });
      mod.resetBatchFetchAvailability();
      assert.equal(mod.batchFetchAvailable(), true);
      const urls = [
        "http://../api/packages/tracker",
        "http://%2e%2e/api/packages/tracker",
        "https://user@..:8443/api/packages/tracker",
        "http://./api/packages/tracker",
      ];
      for (const url of urls) {
        await mod.prefetchJson([{ url }]);
      }
      // A URL with no host to check is not handed over either.
      await mod.prefetchJson([{ url: "http://..%2f/api/packages/tracker" }]);
      assert.equal(calls.length, 0);
      assert.deepEqual(served, urls);
      // One such URL keeps its whole batch on the JS pool.
      await mod.prefetchJson([
        { url: "https://registry.invalid/left-pad" },
        { url: "http://../left-pad" },
      ]);
      assert.equal(calls.length, 0);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("one non-crates URL in a batch still reaches cdxrs", async () => {
    // The guard is per request; a batch with no crates.io URL is unaffected.
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      await mod.prefetchJson([{ url: "https://registry.invalid/serde" }]);
      assert.equal(calls.length, 1);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("a batch carrying its own credential bypasses cdxrs and keeps that credential", async () => {
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    const previousToken = process.env.GITHUB_TOKEN;
    delete process.env.CDXGEN_RS_DISABLE;
    process.env.GITHUB_TOKEN = "ambient-token-that-must-not-win";
    const seen = [];
    const { server, base } = await startServer((req, res) => {
      seen.push(req.headers.authorization);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    const calls = [];
    try {
      const mod = await loadWithStubbedCdxrs(calls);
      mod.resetBatchFetchAvailability();
      await mod.prefetchJson([
        { headers: { Authorization: "Bearer caller-token" }, url: `${base}/x` },
      ]);
      // cdxrs has no field for a caller-supplied credential and derives its own
      // from GITHUB_TOKEN, so it must not be handed this request at all.
      assert.equal(calls.length, 0);
      assert.deepEqual(seen, ["Bearer caller-token"]);
    } finally {
      server.close();
      for (const [name, value] of [
        ["CDXGEN_RS_DISABLE", previousDisable],
        ["GITHUB_TOKEN", previousToken],
      ]) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });

  await it("the ambient GITHUB_TOKEN goes only to a request that opted into it", async () => {
    // A batch URL may come from the scanned project, such as a lockfile's
    // registry or an .npmrc scope, and naming a GitHub host must not let it
    // borrow the operator's token on either transport. The rule keys on
    // GitHub's real hostnames, so the agent is stubbed rather than a server.
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    const previousToken = process.env.GITHUB_TOKEN;
    delete process.env.CDXGEN_RS_DISABLE;
    process.env.GITHUB_TOKEN = "ambient-token";
    const seen = new Map();
    const calls = [];
    try {
      const mod = await esmock(
        "./fetchBatch.js",
        {
          "./cdxrs.js": {
            cdxrsAvailable: () => ({ available: true }),
            cdxrsDisabled: () => false,
            runCdxrs: async (subcommand, opts) => {
              calls.push({ subcommand, opts });
              return { ok: true, stdout: JSON.stringify({ results: [] }) };
            },
          },
        },
        {
          "../core/httpClient.js": {
            createHttpClient: () => ({
              get: async (url, options) => {
                seen.set(url, options?.headers?.Authorization);
                return { statusCode: 200, body: {} };
              },
            }),
          },
        },
      );
      mod.resetBatchFetchAvailability();
      const fromLockfile =
        "https://api.github.com/repos/acme/private?registry=/@scope/name";
      const fromProject =
        "https://codeload.github.com/acme/private/tar.gz/main";
      const composed = "https://api.github.com/repos/acme/public/license";
      await mod.prefetchJson([
        { url: fromLockfile },
        { url: fromProject },
        { ambientGitHubAuth: true, url: composed },
      ]);
      assert.equal(calls.length, 0);
      assert.equal(seen.get(fromLockfile), undefined);
      assert.equal(seen.get(fromProject), undefined);
      assert.equal(seen.get(composed), "Bearer ambient-token");
      // A batch of GitHub URLs that are not API calls stays off cdxrs too, so
      // the JS pool alone decides whether the token goes out.
      const fromNpmrc =
        "https://github.com/acme/private/raw/main/package.json?x=/@scope/name";
      await mod.prefetchJson([{ url: fromNpmrc }]);
      assert.equal(calls.length, 0);
      assert.ok(seen.has(fromNpmrc));
      assert.equal(seen.get(fromNpmrc), undefined);
    } finally {
      for (const [name, value] of [
        ["CDXGEN_RS_DISABLE", previousDisable],
        ["GITHUB_TOKEN", previousToken],
      ]) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });

  await it("sends deps.dev to a cdxrs that knows its limits, and to the JS pool otherwise", async () => {
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const url =
      "https://api.deps.dev/v3/query?hash.type=SHA1&hash.value=AAAA%3D";
    try {
      for (const [capabilities, isHealthy, expected] of [
        [["fetch-deps-dev"], true, ["cdxrs"]],
        [[], true, ["js 1500"]],
        [["fetch-deps-dev"], false, ["cdxrs", "js 1500"]],
      ]) {
        const asked = [];
        const mod = await esmock(
          "./fetchBatch.js",
          {
            "./cdxrs.js": {
              cdxrsAvailable: () => ({ available: true }),
              cdxrsCapabilities: () => new Set(capabilities),
              cdxrsDisabled: () => false,
              runCdxrs: async (_subcommand, { content }) => {
                asked.push("cdxrs");
                return isHealthy
                  ? {
                      ok: true,
                      stdout: JSON.stringify({
                        schemaVersion: 1,
                        results: JSON.parse(content).requests.map(({ id }) => ({
                          id,
                          ok: true,
                          body: { results: [] },
                        })),
                      }),
                    }
                  : { ok: false, reason: "failed" };
              },
            },
          },
          {
            "../core/httpClient.js": {
              createHttpClient: () => ({
                get: async (_url, options) => {
                  asked.push(`js ${options.timeout.request}`);
                  return { statusCode: 200, body: { results: [] } };
                },
              }),
            },
          },
        );
        mod.resetBatchFetchAvailability();
        const answers = await mod.prefetchJson([{ url, deadlineMs: 1500 }]);
        assert.deepEqual(answers.get(url).body, { results: [] });
        assert.deepEqual(asked, expected);
      }
    } finally {
      if (previousDisable !== undefined) {
        process.env.CDXGEN_RS_DISABLE = previousDisable;
      }
    }
  });

  await it("hands GITHUB_TOKEN to a cdxrs that takes it, for composed lookups only", async () => {
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    const previousToken = process.env.GITHUB_TOKEN;
    delete process.env.CDXGEN_RS_DISABLE;
    process.env.GITHUB_TOKEN = "ambient-token";
    const seen = new Map();
    const calls = [];
    try {
      const mod = await esmock(
        "./fetchBatch.js",
        {
          "./cdxrs.js": {
            cdxrsAvailable: () => ({ available: true }),
            cdxrsCapabilities: () => new Set(["fetch-github-token"]),
            cdxrsDisabled: () => false,
            runCdxrs: async (subcommand, opts) => {
              calls.push({ subcommand, opts });
              const { requests } = JSON.parse(opts.content);
              return {
                ok: true,
                stdout: JSON.stringify({
                  schemaVersion: 1,
                  results: requests.map((r) => ({
                    id: r.id,
                    ok: true,
                    body: {},
                  })),
                }),
              };
            },
          },
        },
        {
          "../core/httpClient.js": {
            createHttpClient: () => ({
              get: async (url, options) => {
                seen.set(url, options?.headers?.Authorization);
                return { statusCode: 200, body: {} };
              },
            }),
          },
        },
      );
      mod.resetBatchFetchAvailability();
      const composed = "https://api.github.com/repos/acme/public/license";
      await mod.prefetchJson([
        {
          ambientGitHubAuth: true,
          authRealm: "github-auth:acme/public",
          url: composed,
        },
      ]);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].opts.secretContent, true);
      const sent = JSON.parse(calls[0].opts.content).requests;
      // The realm carries a digest of the token, never the token.
      assert.match(
        sent[0].authRealm,
        /^github-auth:acme\/public\|[0-9a-f]{64}$/,
      );
      assert.deepEqual(sent, [
        {
          authRealm: sent[0].authRealm,
          githubToken: "ambient-token",
          id: composed,
          url: composed,
        },
      ]);

      // A GitHub URL that did not opt in, or that opted in but is not a plain
      // owner/repo API path, never reaches cdxrs and never carries the token.
      const notComposed = [
        { url: "https://api.github.com/repos/acme/private" },
        {
          ambientGitHubAuth: true,
          url: "https://api.github.com/repos/acme/private?registry=/@scope/name",
        },
        {
          ambientGitHubAuth: true,
          url: "https://api.github.com/repos/acme/private#/@scope/name",
        },
        {
          ambientGitHubAuth: true,
          url: "http://api.github.com/repos/acme/private/license",
        },
        {
          ambientGitHubAuth: true,
          url: "https://api.github.com/repos/acme/private/contents/.npmrc",
        },
        {
          ambientGitHubAuth: true,
          url: "https://github.com/acme/private/raw/main/package.json",
        },
      ];
      for (const request of notComposed) {
        await mod.prefetchJson([request]);
        assert.equal(calls.length, 1, request.url);
        const fetchedAs = [...seen.keys()].find((url) =>
          request.url.startsWith(url.split(/[?#]/)[0]),
        );
        assert.ok(fetchedAs, request.url);
      }
      for (const request of notComposed.filter((r) => !r.ambientGitHubAuth)) {
        assert.equal(seen.get(request.url), undefined, request.url);
      }
      assert.equal(
        mod.isComposedGitHubApiRequest({ url: composed }),
        false,
        "a URL is composed only when the caller says so",
      );
    } finally {
      for (const [name, value] of [
        ["CDXGEN_RS_DISABLE", previousDisable],
        ["GITHUB_TOKEN", previousToken],
      ]) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });

  await it("keeps composed GitHub lookups on the JS pool for a cdxrs without the capability", async () => {
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    const previousToken = process.env.GITHUB_TOKEN;
    delete process.env.CDXGEN_RS_DISABLE;
    process.env.GITHUB_TOKEN = "ambient-token";
    const seen = new Map();
    const calls = [];
    try {
      const mod = await esmock(
        "./fetchBatch.js",
        {
          "./cdxrs.js": {
            cdxrsAvailable: () => ({ available: true }),
            cdxrsCapabilities: () => new Set(),
            cdxrsDisabled: () => false,
            runCdxrs: async (subcommand, opts) => {
              calls.push({ subcommand, opts });
              return { ok: true, stdout: JSON.stringify({ results: [] }) };
            },
          },
        },
        {
          "../core/httpClient.js": {
            createHttpClient: () => ({
              get: async (url, options) => {
                seen.set(url, options?.headers?.Authorization);
                return { statusCode: 200, body: {} };
              },
            }),
          },
        },
      );
      mod.resetBatchFetchAvailability();
      const composed = "https://api.github.com/repos/acme/public/license";
      await mod.prefetchJson([{ ambientGitHubAuth: true, url: composed }]);
      assert.equal(calls.length, 0);
      assert.equal(seen.get(composed), "Bearer ambient-token");
    } finally {
      for (const [name, value] of [
        ["CDXGEN_RS_DISABLE", previousDisable],
        ["GITHUB_TOKEN", previousToken],
      ]) {
        if (value === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = value;
        }
      }
    }
  });

  await it("pauses the GitHub API when cdxrs reports its quota used up", async () => {
    const previousDisable = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    try {
      const mod = await esmock("./fetchBatch.js", {
        "./cdxrs.js": {
          cdxrsAvailable: () => ({ available: true }),
          cdxrsCapabilities: () => new Set(["fetch-github-token"]),
          cdxrsDisabled: () => false,
          runCdxrs: async (_subcommand, opts) => {
            const { requests } = JSON.parse(opts.content);
            return {
              ok: true,
              stdout: JSON.stringify({
                schemaVersion: 1,
                results: requests.map((r) => ({
                  id: r.id,
                  ok: false,
                  status: 403,
                  quotaExhausted: true,
                  retryAfterSecs: 60,
                })),
              }),
            };
          },
        },
      });
      mod.resetBatchFetchAvailability();
      mod.resetHostCircuits();
      const composed = "https://api.github.com/repos/acme/public/license";
      const fetched = await mod.prefetchJson([
        { ambientGitHubAuth: true, url: composed },
      ]);
      assert.equal(fetched.get(composed).definite, true);
      assert.equal(mod.isHostCircuitOpen("api.github.com"), true);
      mod.resetHostCircuits();
    } finally {
      if (previousDisable === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previousDisable;
      }
    }
  });
});

/**
 * Load fetchBatch with a cdxrs bridge whose fetch answers are decided by
 * `respond`, recording the ids each run was asked for.
 */
async function loadWithScriptedCdxrs(runs, respond) {
  return await esmock("./fetchBatch.js", {
    "./cdxrs.js": {
      cdxrsAvailable: () => ({ available: true }),
      cdxrsDisabled: () => false,
      runCdxrs: async (_subcommand, opts) => {
        const ids = JSON.parse(opts.content).requests.map((r) => r.id);
        runs.push(ids);
        return respond(ids, runs.length);
      },
    },
  });
}

function envelopeFor(ids) {
  return {
    ok: true,
    stdout: JSON.stringify({
      schemaVersion: 1,
      results: ids.map((id) => ({ id, ok: true, body: { id } })),
      stats: {
        requests: ids.length,
        unique: ids.length,
        ok: ids.length,
        failures: 0,
        cacheHits: 1,
        revalidated: 0,
        elapsedMs: 10,
        peakConcurrency: Math.min(ids.length, 16),
        hosts: {
          "registry.invalid": {
            requests: ids.length,
            failures: 0,
            cacheHits: 1,
            rateLimited: 0,
          },
        },
      },
    }),
  };
}

describe("cdxrs fetch chunking (issue 4393)", async () => {
  const urls = (n, base = "https://registry.invalid") =>
    Array.from({ length: n }, (_, i) => ({ url: `${base}/pkg-${i}` }));

  await it("splits a workspace-sized batch into bounded cdxrs runs", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const runs = [];
    try {
      const mod = await loadWithScriptedCdxrs(runs, envelopeFor);
      mod.resetBatchFetchAvailability();
      const fetched = await mod.prefetchJson(urls(600));
      assert.deepEqual(
        runs.map((ids) => ids.length),
        [250, 250, 100],
      );
      assert.equal(fetched.size, 600);
      assert.deepEqual(fetched.get("https://registry.invalid/pkg-599"), {
        ok: true,
        body: { id: "https://registry.invalid/pkg-599" },
      });
      // Sequential runs: counts and time add up, concurrency is the widest run.
      assert.deepEqual(mod.lastBatchStats(), {
        requests: 600,
        unique: 600,
        ok: 600,
        failures: 0,
        cacheHits: 3,
        revalidated: 0,
        elapsedMs: 30,
        peakConcurrency: 16,
        hosts: {
          "registry.invalid": {
            requests: 600,
            failures: 0,
            cacheHits: 3,
            rateLimited: 0,
          },
        },
      });
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("combines per-host stats for a host named __proto__ without touching Object.prototype", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const runs = [];
    try {
      // The host name comes from a scanned project's registry configuration.
      const mod = await loadWithScriptedCdxrs(runs, (ids) => {
        const envelope = envelopeFor(ids);
        envelope.stdout = envelope.stdout.replace(
          '"registry.invalid"',
          '"__proto__"',
        );
        return envelope;
      });
      mod.resetBatchFetchAvailability();
      await mod.prefetchJson(urls(300, "http://__proto__"));
      assert.equal(runs.length, 2);
      assert.equal(Object.hasOwn(Object.prototype, "requests"), false);
      const { hosts } = mod.lastBatchStats();
      assert.deepEqual(Object.keys(hosts), ["__proto__"]);
      assert.deepEqual(Object.getOwnPropertyDescriptor(hosts, "__proto__"), {
        value: { requests: 300, failures: 0, cacheHits: 2, rateLimited: 0 },
        writable: true,
        enumerable: true,
        configurable: true,
      });
    } finally {
      for (const key of ["requests", "failures", "cacheHits", "rateLimited"]) {
        delete Object.prototype[key];
      }
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("halves a chunk whose envelope is too large instead of leaving cdxrs", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const runs = [];
    try {
      // Any run of more than 60 URLs is "too large", so 250 → 125 → 63 → 32.
      const mod = await loadWithScriptedCdxrs(runs, (ids) =>
        ids.length > 60
          ? { ok: false, reason: "stdout-too-large" }
          : envelopeFor(ids),
      );
      mod.resetBatchFetchAvailability();
      const fetched = await mod.prefetchJson(urls(250));
      assert.equal(fetched.size, 250);
      for (const [, entry] of fetched) {
        assert.equal(entry.ok, true);
      }
      // Every URL was eventually served by exactly one successful cdxrs run.
      const served = runs.filter((ids) => ids.length <= 60).flat();
      assert.equal(served.length, 250);
      assert.equal(new Set(served).size, 250);
      assert.ok(runs.every((ids) => ids.length >= 31));
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("sends only a failed chunk to the JS pool", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const hits = [];
    const { server, base } = await startServer((req, res) => {
      hits.push(req.url);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ via: "js" }));
    });
    const runs = [];
    try {
      const mod = await loadWithScriptedCdxrs(runs, (ids, n) =>
        n === 2 ? { ok: false, reason: "timeout" } : envelopeFor(ids),
      );
      mod.resetBatchFetchAvailability();
      const fetched = await mod.prefetchJson(urls(300, base));
      assert.deepEqual(
        runs.map((ids) => ids.length),
        [250, 50],
      );
      assert.equal(fetched.size, 300);
      // The first 250 came from cdxrs; only the 50 in the timed-out run were
      // refetched by the JS pool.
      assert.equal(hits.length, 50);
      assert.deepEqual(fetched.get(`${base}/pkg-0`).body, {
        id: `${base}/pkg-0`,
      });
      assert.deepEqual(fetched.get(`${base}/pkg-299`).body, { via: "js" });
    } finally {
      server.close();
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });

  await it("gives a single oversized URL to the JS pool", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const { server, base } = await startServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ via: "js" }));
    });
    const runs = [];
    try {
      const mod = await loadWithScriptedCdxrs(runs, () => ({
        ok: false,
        reason: "stdout-too-large",
      }));
      mod.resetBatchFetchAvailability();
      const fetched = await mod.prefetchJson(urls(1, base));
      assert.equal(runs.length, 1);
      assert.deepEqual(fetched.get(`${base}/pkg-0`).body, { via: "js" });
    } finally {
      server.close();
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });
});

describe("cdxrs size refusals (cdxgen-plugins-bin issue 218)", async () => {
  await it("does not hand a body cdxrs refused for its size to the JS agent", async () => {
    const previous = process.env.CDXGEN_RS_DISABLE;
    delete process.env.CDXGEN_RS_DISABLE;
    const runs = [];
    const base = "https://registry.invalid";
    const big = `${base}/big`;
    const budget = `${base}/budget`;
    const flaky = `${base}/flaky`;
    const legacy = `${base}/legacy`;
    try {
      const mod = await loadWithScriptedCdxrs(runs, () => ({
        ok: true,
        stdout: JSON.stringify({
          schemaVersion: 1,
          results: [
            {
              id: big,
              ok: false,
              error: "decoded body exceeds 100x its wire size",
              refused: true,
            },
            {
              id: budget,
              ok: false,
              error: "batch decoded-body budget exhausted",
              refused: true,
            },
            // A transport failure, and one from a build that sends the field
            // as false: both stay worth one more try.
            { id: flaky, ok: false, error: "connection reset" },
            { id: legacy, ok: false, error: "timed out", refused: false },
          ],
        }),
      }));
      mod.resetBatchFetchAvailability();
      mod.resetHostCircuits();
      const fetched = await mod.prefetchJson([
        { url: big },
        { url: budget },
        { url: flaky },
        { url: legacy },
      ]);
      assert.equal(runs.length, 1);
      for (const url of [big, budget]) {
        assert.deepEqual(fetched.get(url), {
          ok: false,
          status: undefined,
          definite: true,
          refused: true,
        });
        assert.throws(
          () => mod.prefetchedResponse(fetched, url),
          (err) =>
            err.code === "ERR_RESPONSE_BODY_TOO_LARGE" &&
            err.statusCode === undefined,
        );
      }
      for (const url of [flaky, legacy]) {
        assert.deepEqual(fetched.get(url), {
          ok: false,
          status: undefined,
          definite: false,
        });
        assert.equal(mod.prefetchedResponse(fetched, url), undefined);
      }
      // A refusal is not a 404, so it is not remembered as a missing document.
      const again = await mod.prefetchJson([{ url: big }]);
      assert.equal(runs.length, 2);
      assert.equal(again.get(big).refused, true);
    } finally {
      if (previous === undefined) {
        delete process.env.CDXGEN_RS_DISABLE;
      } else {
        process.env.CDXGEN_RS_DISABLE = previous;
      }
    }
  });
});
