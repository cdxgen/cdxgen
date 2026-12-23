import { gzipSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { findCanaries, formatLeaks } from "./scanner.js";

const http = (path, extra) => ({
  transport: "http",
  host: "registry.npmjs.org",
  method: "GET",
  path,
  ...extra,
});
const base64 = (text) => Buffer.from(text).toString("base64");

/** Each leak, next to a harmless record of the same shape. */
const CASES = {
  "a percent escaped path": [
    http("/%40cdx%63anary%2fbilling"),
    http("/%40cdx%63anar%2fbilling"),
  ],
  "a doubly escaped path": [
    http("/%2540cdx%2563anary%252fbilling"),
    http("/%2540cdx%2563anar%252fbilling"),
  ],
  "another case": [http("/CdxCanary-Utils"), http("/CdxCanon-Utils")],
  "a PEP 503 spelling": [
    http("/pypi/Cdx_.Canary-billing/json"),
    http("/pypi/cdx-canon-billing/json"),
  ],
  "a Go case escape": [
    http("/git.corp.invalid/!cdx!canary/@v/list", { host: "proxy.golang.org" }),
    http("/git.corp.invalid/!cdx/!canary/@v/list", {
      host: "proxy.golang.org",
    }),
  ],
  "a Maven path": [
    http("/maven2/io/cdxcanary/internal/billing-core/1.0/x.pom", {
      host: "repo1.maven.org",
    }),
    http("/maven2/io/cdx/canary/internal/1.0/x.pom", {
      host: "repo1.maven.org",
    }),
  ],
  "a query": [
    http("/solrsearch/select?q=g%3A%22io.cdxcanary%22&rows=1"),
    http("/solrsearch/select?q=1%3Aabcdef&rows=1"),
  ],
  "a JSON body": [
    http("/query", { body: base64('{"name":"\\u0063dxcanary"}') }),
    http("/query", { body: base64('{"name":"canary"}') }),
  ],
  "a form body": [
    http("/search", { body: base64("name=%2563dxcanary+tool") }),
    http("/search", { body: base64("name=canary+tool") }),
  ],
  "a compressed body": [
    http("/query", {
      headers: { "Content-Encoding": "gzip" },
      body: gzipSync('["cdxcanary"]').toString("base64"),
    }),
    http("/query", {
      headers: { "Content-Encoding": "gzip" },
      body: gzipSync('["left-pad"]').toString("base64"),
    }),
  ],
  "a header": [
    http("/", { headers: { "x-package": "cdxcanary-tool" } }),
    http("/", { headers: { "x-package": "left-pad" } }),
  ],
  "basic credentials": [
    http("/", { headers: { authorization: `Basic ${base64("cdxcanary:x")}` } }),
    http("/", { headers: { authorization: `Basic ${base64("someone:x")}` } }),
  ],
  "a DNS query": [
    { transport: "dns", host: "cdxcanary.github.io." },
    { transport: "dns", host: "canary.github.io." },
  ],
  "a TLS server name": [
    { transport: "tls", host: "cdxcanary.example.com" },
    { transport: "tls", host: "git.corp.invalid" },
  ],
};

describe("canary scanner", () => {
  for (const [name, [leak, harmless]] of Object.entries(CASES)) {
    it(`finds the canary in ${name}`, () => {
      assert.strictEqual(findCanaries([leak]).length, 1);
      assert.deepStrictEqual(findCanaries([harmless]), []);
    });
  }

  it("trusts only hosts under the given suffixes", () => {
    const to = (host) => http("/@cdxcanary/billing", { host });
    for (const host of [
      "corp.invalid",
      "NPM.corp.invalid.",
      "a.corp.invalid",
    ]) {
      assert.deepStrictEqual(findCanaries([to(host)]), [], host);
    }
    for (const host of ["evilcorp.invalid", "corp.invalid.example.com"]) {
      assert.strictEqual(findCanaries([to(host)]).length, 1, host);
    }
    assert.strictEqual(
      findCanaries([to("npm.corp.invalid")], { trustedSuffixes: [] }).length,
      1,
    );
  });

  it("joins a path for a token that spans several parts", () => {
    const record = http("/io/cdxcanary/internal/billing-core/");
    const token = "io.cdxcanary.internal";
    assert.strictEqual(findCanaries([record], { token }).length, 1);
    assert.deepStrictEqual(
      findCanaries([http("/io/cdxcanary/other/")], { token }),
      [],
    );
  });

  it("names the host, ecosystem and place, and marks the canary", () => {
    const leaks = findCanaries([http("/%40Cdx_Canary%2Fbilling")]);
    assert.deepStrictEqual(leaks, [
      {
        host: "registry.npmjs.org",
        transport: "http",
        ecosystem: "npm",
        location: "path",
        decoded: "/@>>Cdx_Canary<</billing",
      },
    ]);
    assert.strictEqual(
      formatLeaks(leaks),
      "registry.npmjs.org (npm, http) path: /@>>Cdx_Canary<</billing",
    );
  });
});
