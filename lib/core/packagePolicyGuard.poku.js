/**
 * The guard of cdxgenAgent. No test here reaches the network: every control
 * run stops at the host allowlist, which is checked after the guard.
 */
import { createServer } from "node:http";
import process from "node:process";

import { assert, describe, it } from "poku";

import { BLOCKED_HOST_ERROR_CODE, cdxgenAgent } from "./activity.js";
import {
  createPackagePolicy,
  INTERNAL_PACKAGE_ERROR_CODE,
  withPackagePolicy,
} from "./packagePolicy.js";

const URL_WITH_NAME = "https://registry.npmjs.org/@cdxcanary%2fbilling";

const active = () =>
  createPackagePolicy({
    options: { internalPackagePrefix: "@cdxcanary/" },
    env: {},
  });
const inactive = () => createPackagePolicy({ env: {} });

async function request(policy, url) {
  const previous = process.env.CDXGEN_ALLOWED_HOSTS;
  process.env.CDXGEN_ALLOWED_HOSTS = "127.0.0.1";
  const original = [console.warn, console.log];
  console.warn = console.log = () => undefined;
  try {
    await withPackagePolicy(policy, () => cdxgenAgent.get(url));
    return undefined;
  } catch (err) {
    return err;
  } finally {
    [console.warn, console.log] = original;
    if (previous === undefined) {
      delete process.env.CDXGEN_ALLOWED_HOSTS;
    } else {
      process.env.CDXGEN_ALLOWED_HOSTS = previous;
    }
  }
}

await describe("HTTP guard", async () => {
  await it("refuses a public request that names an internal package", async () => {
    const policy = active();
    const error = await request(policy, URL_WITH_NAME);
    assert.strictEqual(error.code, INTERNAL_PACKAGE_ERROR_CODE);
    assert.ok(!`${error.message}${JSON.stringify(error)}`.includes("canary"));
    assert.deepStrictEqual(policy.summary().refused.byHost, {
      "registry.npmjs.org": 1,
    });
    assert.deepStrictEqual(policy.summary().requests, {});

    const control = await request(inactive(), URL_WITH_NAME);
    assert.strictEqual(control.code, BLOCKED_HOST_ERROR_CODE);
  });

  await it("refuses a redirect from another host to such a URL", async () => {
    const hits = [];
    const server = createServer((req, res) => {
      hits.push(req.url);
      res.writeHead(302, { location: URL_WITH_NAME }).end();
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${server.address().port}/start`;
    try {
      const policy = active();
      const error = await request(policy, url);
      assert.strictEqual(error.code, INTERNAL_PACKAGE_ERROR_CODE);
      assert.strictEqual(policy.summary().refused.total, 1);
      assert.deepStrictEqual(policy.summary().requests, { "127.0.0.1": 1 });

      const control = await request(inactive(), url);
      assert.strictEqual(control.code, BLOCKED_HOST_ERROR_CODE);
      assert.strictEqual(hits.length, 2);
    } finally {
      server.close();
    }
  });
});
