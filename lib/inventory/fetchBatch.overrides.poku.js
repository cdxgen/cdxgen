/**
 * Operator overrides of the fetch concurrency and interval.
 *
 * `CDXGEN_FETCH_CONCURRENCY`, `CDXGEN_FETCH_HOST_CONCURRENCY` and
 * `CDXGEN_FETCH_HOST_INTERVAL_MS` are read once, when `fetchRate.js` is
 * imported, and the JS pool's semaphore and per-host gates are built from
 * those values when `fetchBatch.js` is. So each test loads `fetchRate.js`
 * under the environment it wants (a cache-busting query re-evaluates the
 * module, since a plain import would return the first evaluation whatever
 * the environment says now) and hands that copy to `fetchBatch.js` through
 * esmock, with the agent stubbed. The values the stubbed client observes are
 * what the gates actually allowed. The routing tests stub the cdxrs bridge as
 * available to pin the other half of the contract: an overridden run never
 * hands a batch to the subprocess, because cdxrs cannot apply the interval
 * and would replace every per-host cap.
 *
 * The parser itself and the warning behaviour are covered by the pure
 * `readFetchOverrides` tests in `fetchRate.poku.js`; the published rows
 * (`HOST_POLICIES`) are pinned by the parity test there.
 *
 * poku fires `it()` calls inside a `describe` as fire-and-forget promises,
 * and these tests mutate the environment, so each `it` is awaited to keep
 * them sequential.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { strict as assert, beforeEach, describe, it } from "poku";
import sinon from "sinon";

// A new cache directory for every test: answers stored by an earlier run, by
// another test or by cdxgen itself would replace the stubbed responses.
const cacheRoot = mkdtempSync(join(tmpdir(), "cdxgen-fetch-cache-"));
let cacheCount = 0;
beforeEach(() => {
  process.env.CDXGEN_CACHE_DIR = join(cacheRoot, String(cacheCount++));
});
process.on("exit", () => rmSync(cacheRoot, { recursive: true, force: true }));

const OVERRIDE_VARS = [
  "CDXGEN_FETCH_CONCURRENCY",
  "CDXGEN_FETCH_HOST_CONCURRENCY",
  "CDXGEN_FETCH_HOST_INTERVAL_MS",
];

/**
 * Run `fn` with the three override variables set to `values`, restoring
 * whatever the environment held before, including their absence.
 */
async function withOverrides(values, fn) {
  const previous = {};
  for (const name of OVERRIDE_VARS) {
    previous[name] = process.env[name];
    if (values[name] === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = values[name];
    }
  }
  try {
    return await fn();
  } finally {
    for (const name of OVERRIDE_VARS) {
      if (previous[name] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = previous[name];
      }
    }
  }
}

/** A distinct cache-busting tag per load, so no copy is served from cache. */
let loadCounter = 0;

/**
 * Load `fetchRate.js` as a fresh module evaluated under `values`, so its
 * module-level caps and `policyFor` reflect the overrides.
 */
function loadFreshRate(values) {
  return withOverrides(
    values,
    () => import(`./fetchRate.js?overrides=${(loadCounter += 1)}`),
  );
}

/**
 * Load fetchBatch fresh with the agent stubbed and a fresh copy of
 * `fetchRate.js` evaluated under `values` wired in, so the gates the batch
 * goes through are the ones the overrides built. cdxrs reports itself
 * `cdxrsAvailable`, so the routing choice is the module's own.
 */
async function loadBatchWithRate(
  values,
  { cdxrsAvailable, runCdxrs, agentGet },
) {
  return await withOverrides(values, async () => {
    const freshRate = await import(
      `./fetchRate.js?batch=${(loadCounter += 1)}`
    );
    return await esmock("./fetchBatch.js", {
      "./fetchRate.js": { ...freshRate },
      "./cdxrs.js": {
        cdxrsAvailable: () => ({ available: cdxrsAvailable }),
        cdxrsCapabilities: () => new Set(),
        cdxrsDisabled: () => false,
        runCdxrs,
      },
      "../core/activity.js": { cdxgenAgent: { get: agentGet } },
    });
  });
}

/**
 * An agent double that holds each request for `delayMs` and counts how many
 * were in flight at once, so the assertions are about what the gates allowed,
 * not what the call site believes.
 */
function makeAgentStub(delayMs = 30) {
  const state = { inFlight: 0, peak: 0, served: [] };
  const get = async (url) => {
    state.served.push(url);
    state.inFlight += 1;
    state.peak = Math.max(state.peak, state.inFlight);
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    state.inFlight -= 1;
    return { statusCode: 200, headers: {}, body: { via: "js" } };
  };
  return { state, get };
}

await describe("fetch overrides and the policy table", async () => {
  await it("gives an unlisted host the override pair and the global cap", async () => {
    const mod = await loadFreshRate({
      CDXGEN_FETCH_CONCURRENCY: "5",
      CDXGEN_FETCH_HOST_CONCURRENCY: "2",
      CDXGEN_FETCH_HOST_INTERVAL_MS: "200",
    });
    assert.deepStrictEqual(mod.policyFor("nexus.example.com", "anonymous"), {
      minInterval: 200,
      maxConcurrency: 2,
    });
    assert.strictEqual(mod.GLOBAL_CONCURRENCY, 5);
    assert.strictEqual(mod.HOST_CONCURRENCY, 2);
    assert.strictEqual(mod.HOST_INTERVAL_MS, 200);
    assert.strictEqual(mod.fetchOverrides.overridden, true);
  });

  await it("keeps the published rows whatever the overrides say", async () => {
    const mod = await loadFreshRate({
      CDXGEN_FETCH_CONCURRENCY: "1",
      CDXGEN_FETCH_HOST_CONCURRENCY: "1",
      CDXGEN_FETCH_HOST_INTERVAL_MS: "60000",
    });
    assert.deepStrictEqual(mod.policyFor("crates.io", "anonymous"), {
      minInterval: 1000,
      maxConcurrency: 1,
    });
    assert.deepStrictEqual(mod.policyFor("index.crates.io", "anonymous"), {
      minInterval: 1000,
      maxConcurrency: 1,
    });
    assert.deepStrictEqual(mod.policyFor("repo1.maven.org", "anonymous"), {
      minInterval: 100,
      maxConcurrency: 8,
    });
    assert.deepStrictEqual(mod.policyFor("search.maven.org", "anonymous"), {
      minInterval: 500,
      maxConcurrency: 1,
    });
    for (const cred of ["anonymous", "authenticated"]) {
      assert.deepStrictEqual(mod.policyFor("api.github.com", cred), {
        minInterval: cred === "authenticated" ? 0 : 250,
        maxConcurrency: cred === "authenticated" ? 8 : 4,
      });
    }
  });

  await it("uses the defaults with the environment unset", async () => {
    const mod = await loadFreshRate({});
    assert.strictEqual(mod.GLOBAL_CONCURRENCY, mod.DEFAULT_GLOBAL_CONCURRENCY);
    assert.strictEqual(mod.HOST_CONCURRENCY, mod.DEFAULT_HOST_CONCURRENCY);
    assert.strictEqual(mod.HOST_INTERVAL_MS, 0);
    assert.strictEqual(mod.fetchOverrides.overridden, false);
  });

  await it("logs the effective values once when an override was set", async () => {
    const activity = await import("../core/activity.js");
    const logger = await import("../core/logger.js");
    const thoughtLog = sinon.stub();
    await esmock("./fetchRate.js", {
      "../core/activity.js": {
        ...activity,
        readEnvironmentVariable: (name) =>
          ({ CDXGEN_FETCH_HOST_CONCURRENCY: "2" })[name],
      },
      "../core/logger.js": { ...logger, thoughtLog },
    });
    assert.strictEqual(thoughtLog.callCount, 1);
    const message = String(thoughtLog.firstCall.args[0]);
    assert.ok(message.includes("global concurrency 16"), message);
    assert.ok(message.includes("per-host concurrency 2"), message);
    assert.ok(message.includes("a 0 ms interval"), message);
  });

  await it("does not log when nothing was overridden", async () => {
    const activity = await import("../core/activity.js");
    const logger = await import("../core/logger.js");
    const thoughtLog = sinon.stub();
    await esmock("./fetchRate.js", {
      "../core/activity.js": {
        ...activity,
        readEnvironmentVariable: () => undefined,
      },
      "../core/logger.js": { ...logger, thoughtLog },
    });
    assert.strictEqual(thoughtLog.callCount, 0);
  });
});

await describe("fetch overrides on the JS pool", async () => {
  await it("keeps one unlisted host at the overridden per-host concurrency", async () => {
    const { state, get } = makeAgentStub();
    const mod = await loadBatchWithRate(
      { CDXGEN_FETCH_HOST_CONCURRENCY: "2" },
      {
        cdxrsAvailable: false,
        runCdxrs: async () => {
          throw new Error("cdxrs must not run for a batch the JS pool owns");
        },
        agentGet: get,
      },
    );
    const urls = Array.from({ length: 10 }, (_, i) => ({
      url: `https://nexus.example.invalid/pkg-${i}`,
    }));
    const fetched = await mod.prefetchJson(urls);
    assert.strictEqual(fetched.size, 10);
    for (const entry of fetched.values()) {
      assert.strictEqual(entry.ok, true);
    }
    assert.ok(state.peak >= 2, `the batch did not fan out: peak ${state.peak}`);
    assert.ok(
      state.peak <= 2,
      `the per-host override was ignored: peak ${state.peak}`,
    );
  });

  await it("spaces requests to an unlisted host by the overridden interval", async () => {
    const arrived = [];
    const get = async (_url, options) => {
      // The real client runs the rate-limit gate in `beforeNetwork`, only
      // once the request misses the cache; the double does the same so the
      // arrival times measure the gate and not the semaphore queue.
      for (const hook of options?.hooks?.beforeNetwork || []) {
        await hook();
      }
      arrived.push(Date.now());
      return { statusCode: 200, headers: {}, body: { via: "js" } };
    };
    const mod = await loadBatchWithRate(
      { CDXGEN_FETCH_HOST_INTERVAL_MS: "200" },
      {
        cdxrsAvailable: false,
        runCdxrs: async () => {
          throw new Error("cdxrs must not run for a batch the JS pool owns");
        },
        agentGet: get,
      },
    );
    const urls = Array.from({ length: 4 }, (_, i) => ({
      url: `https://nexus.example.invalid/pkg-${i}`,
    }));
    const fetched = await mod.prefetchJson(urls);
    assert.strictEqual(fetched.size, 4);
    assert.strictEqual(arrived.length, 4);
    // Timers and Date.now() on Windows tick in steps of about 16 ms, so one
    // gap can read a little short of 200 ms. Without the interval every gap
    // would be close to 0, so a 150 ms floor per gap still catches an
    // ignored override, and the whole run must span about three intervals.
    for (let i = 1; i < arrived.length; i++) {
      const gap = arrived[i] - arrived[i - 1];
      assert.ok(
        gap >= 150,
        `requests ${i - 1} and ${i} started ${gap} ms apart`,
      );
    }
    const span = arrived[arrived.length - 1] - arrived[0];
    assert.ok(span >= 3 * 200 - 50, `four requests spanned ${span} ms`);
  });

  await it("caps a batch across several unlisted hosts at the overridden global concurrency", async () => {
    const { state, get } = makeAgentStub();
    const mod = await loadBatchWithRate(
      { CDXGEN_FETCH_CONCURRENCY: "3" },
      {
        cdxrsAvailable: false,
        runCdxrs: async () => {
          throw new Error("cdxrs must not run for a batch the JS pool owns");
        },
        agentGet: get,
      },
    );
    const hosts = [
      "artifactory.example.invalid",
      "nexus.example.invalid",
      "registry.example.invalid",
      "mirror.example.invalid",
    ];
    const urls = Array.from({ length: 12 }, (_, i) => ({
      url: `https://${hosts[i % hosts.length]}/pkg-${i}`,
    }));
    const fetched = await mod.prefetchJson(urls);
    assert.strictEqual(fetched.size, 12);
    assert.ok(state.peak >= 3, `the batch did not fan out: peak ${state.peak}`);
    assert.ok(
      state.peak <= 3,
      `the global override was ignored: peak ${state.peak}`,
    );
  });
});

await describe("fetch overrides and transport selection", async () => {
  await it("keeps every request on the JS pool when an override is set", async () => {
    const calls = [];
    const { state, get } = makeAgentStub(0);
    const mod = await loadBatchWithRate(
      { CDXGEN_FETCH_CONCURRENCY: "8" },
      {
        cdxrsAvailable: true,
        runCdxrs: async (subcommand, opts) => {
          calls.push({ subcommand, opts });
          return { ok: true, stdout: JSON.stringify({ results: [] }) };
        },
        agentGet: get,
      },
    );
    const urls = [
      "https://registry.invalid/left-pad",
      "https://nexus.example.invalid/right-pad",
    ];
    const fetched = await mod.prefetchJson(urls.map((url) => ({ url })));
    assert.deepEqual(calls, [], "an override still handed the batch to cdxrs");
    for (const url of urls) {
      assert.strictEqual(fetched.get(url).ok, true);
      assert.strictEqual(fetched.get(url).body.via, "js");
    }
    assert.deepEqual(state.served, urls);
  });

  await it("routes to cdxrs when every variable is set to its default", async () => {
    const calls = [];
    const mod = await loadBatchWithRate(
      {
        CDXGEN_FETCH_CONCURRENCY: "16",
        CDXGEN_FETCH_HOST_CONCURRENCY: "16",
        CDXGEN_FETCH_HOST_INTERVAL_MS: "0",
      },
      {
        cdxrsAvailable: true,
        runCdxrs: async (subcommand, opts) => {
          calls.push({ subcommand, opts });
          return { ok: true, stdout: JSON.stringify({ results: [] }) };
        },
        agentGet: async () => {
          throw new Error("the JS pool must not run for this batch");
        },
      },
    );
    await mod.prefetchJson([{ url: "https://registry.invalid/left-pad" }]);
    assert.strictEqual(calls.length, 1, "a default value moved the batch");
  });

  await it("routes to cdxrs as before when no override is set", async () => {
    const calls = [];
    const mod = await loadBatchWithRate(
      {},
      {
        cdxrsAvailable: true,
        runCdxrs: async (subcommand, opts) => {
          calls.push({ subcommand, opts });
          return { ok: true, stdout: JSON.stringify({ results: [] }) };
        },
        agentGet: async () => {
          throw new Error("the JS pool must not run for this batch");
        },
      },
    );
    await mod.prefetchJson([{ url: "https://registry.invalid/left-pad" }]);
    assert.strictEqual(
      calls.length,
      1,
      "without an override the batch belongs to cdxrs",
    );
    assert.strictEqual(calls[0].subcommand, "fetch");
  });
});
