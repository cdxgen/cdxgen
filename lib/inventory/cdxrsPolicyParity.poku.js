/**
 * The JS check and cdxrs must refuse the same URLs. Skipped unless the cdxrs
 * that is found applies a fetch policy (set CDXRS_CMD to try a local build).
 *
 * A local proxy stands for the network: it sees every host cdxrs tries to
 * reach and lets none of them through.
 */
import { createServer } from "node:http";
import process from "node:process";

import { assert, describe, it } from "poku";

import { createPackagePolicy } from "../core/packagePolicy.js";
import { findInternalRequest } from "../core/registryUrlDecoders.js";
import { cdxrsAvailable, cdxrsSupportsFetchPolicy, runCdxrs } from "./cdxrs.js";

const REFUSED = [
  "https://registry.npmjs.org/@cdxcanary%2fbilling",
  "https://registry.npmjs.org/%40CdxCanary/billing",
  "https://pypi.org/pypi/cdxcanary-py-billing/json",
  "https://pypi.org/pypi/cdxcanary_py_billing/json",
  "https://pypi.org/simple/cdxcanary.py.billing/",
  "https://crates.io/api/v1/crates/cdxcanary_rs_core",
  "https://crates.io/api/v1/crates/cdxcanary-rs-core",
  "https://pub.dev/api/packages/cdxcanary_dart_ui",
  "https://rubygems.org/api/v1/gems/cdxcanaryany-gem.json",
  "https://pypi.org/pypi/cdxcanaryany_lib/json",
  "https://repo1.maven.org/maven2/io/cdxcanary/core/1.0/core-1.0.pom",
  "https://proxy.golang.org/git.cdxcanary.invalid/!billing/@latest",
];
const ALLOWED = [
  "https://registry.npmjs.org/lodash",
  "https://pypi.org/pypi/requests/json",
  "https://crates.io/api/v1/crates/serde",
  "https://pub.dev/api/packages/http",
];

const policy = createPackagePolicy({
  options: {
    internalPackagePrefix: [
      "pkg:npm/@cdxcanary/",
      "pkg:pypi/cdxcanary-py-",
      "pkg:cargo/cdxcanary-rs-",
      "pkg:pub/cdxcanary_dart_",
      "cdxcanaryany-",
      "pkg:maven/io.cdxcanary",
      "pkg:golang/git.cdxcanary.invalid/",
    ],
  },
  env: {},
});

const available =
  cdxrsAvailable("fetch").available && cdxrsSupportsFetchPolicy();

if (!available) {
  console.log("Skipped: no cdxrs that applies a fetch policy was found.");
} else {
  await describe("cdxrs and the JS check", async () => {
    await it("refuse the same URLs, and cdxrs sends none of them", async () => {
      const tried = [];
      const proxy = createServer();
      proxy.on("connect", (req, socket) => {
        tried.push(req.url);
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      });
      await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
      const names = ["HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"];
      const previous = names.map((name) => [name, process.env[name]]);
      for (const name of names) {
        delete process.env[name];
      }
      process.env.HTTPS_PROXY = `http://127.0.0.1:${proxy.address().port}`;
      const send = async (urls) => {
        const { trustedHosts, internalTokens, complete } = policy.fetchPolicy();
        assert.ok(complete);
        const { ok, stdout } = await runCdxrs("fetch", {
          content: JSON.stringify({
            requests: urls.map((url) => ({ id: url, url })),
            policy: { trustedHosts, internalTokens },
          }),
          args: ["--no-cache"],
          secretContent: true,
        });
        assert.ok(ok);
        return JSON.parse(stdout);
      };
      try {
        const refusals = await send(REFUSED);
        assert.deepStrictEqual(tried, []);
        assert.strictEqual(refusals.stats.refusedInternal, REFUSED.length);
        for (const result of refusals.results) {
          assert.strictEqual(result.status, "refused-internal", result.id);
          assert.ok(findInternalRequest(policy, result.id), result.id);
        }
        const others = await send(ALLOWED);
        assert.ok(tried.length > 0, "the control must reach the proxy");
        for (const result of others.results) {
          assert.notStrictEqual(result.status, "refused-internal", result.id);
          assert.ok(!findInternalRequest(policy, result.id), result.id);
        }
      } finally {
        proxy.close();
        for (const [name, value] of previous) {
          if (value === undefined) {
            delete process.env[name];
          } else {
            process.env[name] = value;
          }
        }
      }
    });

    await it("never writes a large batch with a policy to a file", async () => {
      const warn = console.warn;
      console.warn = () => undefined;
      try {
        const outcome = await runCdxrs("fetch", {
          content: "x".repeat(33 * 1024 * 1024),
          secretContent: true,
        });
        assert.strictEqual(outcome.reason, "stdin-too-large");
      } finally {
        console.warn = warn;
      }
    });
  });
}
