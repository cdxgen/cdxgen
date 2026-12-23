/**
 * The fetch layer drops internal names. An interceptor stands for the network,
 * and a stub for the cdxrs helper.
 */
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  clearHttpCache,
  clearHttpInterceptor,
  setHttpInterceptor,
} from "../core/httpClient.js";
import {
  createPackagePolicy,
  INTERNAL_PACKAGE_ERROR_CODE,
  withPackagePolicy,
} from "../core/packagePolicy.js";
import { gatedGet, prefetchJson } from "./fetchBatch.js";

const INTERNAL = "https://registry.npmjs.org/@cdxcanary%2fbilling";
const PUBLIC = "https://registry.npmjs.org/lodash";

const active = (extra = {}) =>
  createPackagePolicy({
    options: { internalPackagePrefix: "@cdxcanary/", ...extra },
    env: {},
  });
const inactive = () => createPackagePolicy({ env: {} });

/** Every file below a directory. */
const filesIn = (dir) =>
  readdirSync(dir, { recursive: true, withFileTypes: true }).filter((entry) =>
    entry.isFile(),
  ).length;

async function withInterceptor(fn) {
  const seen = [];
  setHttpInterceptor(async ({ url }) => {
    seen.push(String(url));
    return { statusCode: 200, headers: {}, body: { name: "x" } };
  });
  const previous = {
    CDXGEN_RS_DISABLE: process.env.CDXGEN_RS_DISABLE,
    CDXGEN_NO_CACHE: process.env.CDXGEN_NO_CACHE,
    CDXGEN_CACHE_DIR: process.env.CDXGEN_CACHE_DIR,
  };
  const cache = mkdtempSync(join(tmpdir(), "cdxgen-internal-cache-"));
  process.env.CDXGEN_RS_DISABLE = "fetch";
  delete process.env.CDXGEN_NO_CACHE;
  process.env.CDXGEN_CACHE_DIR = cache;
  try {
    await fn(seen, cache);
  } finally {
    clearHttpInterceptor();
    clearHttpCache();
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
    rmSync(cache, { force: true, recursive: true });
  }
}

await describe("fetch layer", async () => {
  await it("drops internal requests before the network and the disk cache", async () => {
    await withInterceptor(async (seen, cache) => {
      // Control: without patterns the request is made and stored.
      const control = await withPackagePolicy(inactive(), () =>
        prefetchJson([{ url: INTERNAL }]),
      );
      assert.strictEqual(control.get(INTERNAL).ok, true);
      assert.deepStrictEqual(seen, [INTERNAL]);
      const stored = filesIn(cache);
      assert.ok(stored > 0, "the control run must write the disk cache");

      const policy = active();
      const results = await withPackagePolicy(policy, () =>
        prefetchJson([
          { url: INTERNAL },
          { url: PUBLIC },
          {
            url: "https://registry.npmjs.org/billing",
            identifier: { type: "npm", namespace: "@cdxcanary", name: "b" },
          },
        ]),
      );
      // The stored answer of the control run is not served.
      assert.deepStrictEqual(results.get(INTERNAL), {
        ok: false,
        status: 451,
        definite: true,
        internal: true,
      });
      assert.strictEqual(
        results.get("https://registry.npmjs.org/billing").status,
        451,
      );
      assert.strictEqual(results.get(PUBLIC).ok, true);
      assert.deepStrictEqual(seen, [INTERNAL, PUBLIC]);
      assert.strictEqual(filesIn(cache), stored + 1);
      assert.strictEqual(policy.summary().suppressed.total, 2);
      assert.strictEqual(policy.summary().refused.total, 0);
    });
  });

  await it("sends an internal name to a trusted host", async () => {
    await withInterceptor(async (seen) => {
      const url = "https://npm.corp.invalid/@cdxcanary%2fbilling";
      const results = await withPackagePolicy(
        active({ internalRegistry: "npm.corp.invalid" }),
        () =>
          prefetchJson([
            {
              url,
              identifier: {
                type: "npm",
                namespace: "@cdxcanary",
                name: "billing",
              },
            },
          ]),
      );
      assert.strictEqual(results.get(url).ok, true);
      assert.deepStrictEqual(seen, [url]);
    });
  });

  await it("rejects an internal gatedGet", async () => {
    await withInterceptor(async (seen) => {
      const identifier = { type: "npm", namespace: "@cdxcanary", name: "b" };
      const url = "https://registry.npmjs.org/b";
      await withPackagePolicy(inactive(), () =>
        gatedGet(url, { identifier, responseType: "json" }),
      );
      assert.deepStrictEqual(seen, [url]);
      await assert.rejects(
        withPackagePolicy(active(), () => gatedGet(url, { identifier })),
        { code: INTERNAL_PACKAGE_ERROR_CODE },
      );
      assert.strictEqual(seen.length, 1);
    });
  });
});

await describe("cdxrs batches", async () => {
  const load = async (supported, batches, result) =>
    await esmock("./fetchBatch.js", {
      "./cdxrs.js": {
        cdxrsAvailable: () => ({ available: true }),
        cdxrsCapabilities: () => new Set(),
        cdxrsSupportsFetchPolicy: () => supported,
        runCdxrs: async (_name, { content, args, secretContent }) => {
          const payload = JSON.parse(content);
          batches.push({ payload, args, secretContent });
          return {
            ok: true,
            stdout: JSON.stringify({
              schemaVersion: 1,
              results: payload.requests.map((each) => ({
                id: each.id,
                ...result(each),
              })),
            }),
          };
        },
      },
    });
  const ok = () => ({ ok: true, body: {} });

  await it("sends no policy without patterns, and none of the internal requests with them", async () => {
    const batches = [];
    const { prefetchJson: prefetch } = await load(true, batches, ok);
    await withPackagePolicy(inactive(), () =>
      prefetch([{ url: INTERNAL }, { url: PUBLIC }]),
    );
    assert.deepStrictEqual(Object.keys(batches[0].payload), ["requests"]);
    assert.strictEqual(batches[0].payload.requests.length, 2);
    assert.strictEqual(batches[0].secretContent, false);

    await withPackagePolicy(active(), () =>
      prefetch([{ url: INTERNAL }, { url: PUBLIC }]),
    );
    assert.deepStrictEqual(
      batches[1].payload.requests.map((each) => each.url),
      [PUBLIC],
    );
    assert.deepStrictEqual(batches[1].payload.policy.trustedHosts, []);
    assert.strictEqual(
      batches[1].payload.policy.internalTokens[0].text,
      "@cdxcanary/",
    );
    assert.strictEqual(batches[1].secretContent, true);
    assert.ok(!batches[1].args.join(" ").includes("cdxcanary"));
  });

  await it("stays on the JS pool when the helper cannot apply a policy", async () => {
    await withInterceptor(async (seen) => {
      delete process.env.CDXGEN_RS_DISABLE;
      const batches = [];
      const { prefetchJson: prefetch } = await load(false, batches, ok);
      await withPackagePolicy(active(), () => prefetch([{ url: PUBLIC }]));
      assert.strictEqual(batches.length, 0);
      assert.deepStrictEqual(seen, [PUBLIC]);
    });
  });

  await it("takes refused-internal as final and counts it", async () => {
    await withInterceptor(async (seen) => {
      delete process.env.CDXGEN_RS_DISABLE;
      const { prefetchJson: prefetch } = await load(true, [], () => ({
        ok: false,
        status: "refused-internal",
      }));
      const policy = active();
      const results = await withPackagePolicy(policy, () =>
        prefetch([{ url: PUBLIC }]),
      );
      assert.deepStrictEqual(results.get(PUBLIC), {
        ok: false,
        status: 451,
        definite: true,
        internal: true,
      });
      assert.strictEqual(policy.summary().refused.total, 1);
      assert.strictEqual(seen.length, 0);
    });
  });

  await it("falls back to the filtered JS pool when cdxrs rejects a batch", async () => {
    await withInterceptor(async (seen) => {
      delete process.env.CDXGEN_RS_DISABLE;
      const { prefetchJson: prefetch } = await esmock("./fetchBatch.js", {
        "./cdxrs.js": {
          cdxrsAvailable: () => ({ available: true }),
          cdxrsCapabilities: () => new Set(),
          cdxrsSupportsFetchPolicy: () => true,
          runCdxrs: async () => ({ ok: false, reason: "nonzero-exit" }),
        },
      });
      const results = await withPackagePolicy(active(), () =>
        prefetch([{ url: INTERNAL }, { url: PUBLIC }]),
      );
      assert.strictEqual(results.get(INTERNAL).status, 451);
      assert.deepStrictEqual(seen, [PUBLIC]);
    });
  });
});
