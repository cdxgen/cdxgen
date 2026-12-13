import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";
import { brotliCompressSync, gzipSync } from "node:zlib";

import { assert, it } from "poku";

import {
  _setHttpCacheLimits,
  _setRuntimeBrotliVerdict,
  clearHttpCache,
  createHttpClient,
  HTTPError,
  RequestError,
  resolveTimeout,
  runtimeBrotliDecoderIsPatched,
} from "./httpClient.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(__dirname, "..", "..", "test", "data", "httpclient");
const sampleJson = readFileSync(join(fixturesDir, "sample.json"), "utf-8");
const sampleText = readFileSync(join(fixturesDir, "sample.txt"), "utf-8");

/**
 * Start a throwaway HTTP server that serves the httpClient fixtures and a few
 * synthetic responses (redirect, 404, slow) so the client can be exercised
 * without any real network access.
 *
 * @returns {Promise<{baseUrl: string, close: function(): Promise<void>}>}
 */
function startFixtureServer() {
  let hits = 0;
  const server = createServer((req, res) => {
    if (req.url === "/sample.json") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(sampleJson);
      return;
    }
    if (req.url === "/sample.txt") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(sampleText);
      return;
    }
    if (req.url === "/echo") {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        res.writeHead(200, {
          "content-type": "application/json",
          "x-seen-content-type": req.headers["content-type"] || "",
          "x-seen-method": req.method,
        });
        res.end(
          JSON.stringify({ body: Buffer.concat(chunks).toString("utf-8") }),
        );
      });
      return;
    }
    if (req.url === "/accept-encoding") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(req.headers["accept-encoding"] || "");
      return;
    }
    if (req.url === "/brotli.json") {
      res.writeHead(200, {
        "content-type": "application/json",
        "content-encoding": "br",
      });
      res.end(brotliCompressSync(Buffer.from(sampleJson)));
      return;
    }
    if (req.url === "/gzip.json") {
      res.writeHead(200, {
        "content-type": "application/json",
        "content-encoding": "gzip",
      });
      res.end(gzipSync(Buffer.from(sampleJson)));
      return;
    }
    if (req.url === "/gzip-repetitive.json") {
      // 512 KiB that gzips to about 600 bytes: past the ratio, under the
      // size below which the ratio is not applied.
      res.writeHead(200, {
        "content-type": "application/json",
        "content-encoding": "gzip",
      });
      res.end(gzipSync(Buffer.from(JSON.stringify("A".repeat(512 * 1024)))));
      return;
    }
    if (req.url === "/gzip-bomb.json" || req.url === "/gzip-gzip-bomb.json") {
      // 4 MiB that gzips to about 4 KB, and to under 100 bytes when the
      // result is compressed once more.
      const twice = req.url === "/gzip-gzip-bomb.json";
      const once = gzipSync(
        Buffer.from(JSON.stringify("A".repeat(4 * 1024 * 1024))),
      );
      res.writeHead(200, {
        "content-type": "application/json",
        "content-encoding": twice ? "gzip, gzip" : "gzip",
      });
      res.end(twice ? gzipSync(once) : once);
      return;
    }
    if (req.url === "/chunked-1mib") {
      // No Content-Length: the body is sent in chunks until the client leaves.
      res.writeHead(200, { "content-type": "application/octet-stream" });
      const chunk = Buffer.alloc(64 * 1024, 1);
      let sent = 0;
      const send = () => {
        while (sent < 16 && !res.destroyed) {
          sent += 1;
          if (!res.write(chunk)) {
            res.once("drain", send);
            return;
          }
        }
        res.end();
      };
      send();
      return;
    }
    if (req.url === "/counter") {
      hits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ hits }));
      return;
    }
    if (req.url === "/redirect") {
      res.writeHead(302, { location: "/sample.json" });
      res.end();
      return;
    }
    if (req.url.startsWith("/redirect-to?")) {
      const target = new URL(req.url, "http://127.0.0.1").searchParams.get(
        "url",
      );
      res.writeHead(302, { location: target });
      res.end();
      return;
    }
    if (req.url === "/echo-headers") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(req.headers));
      return;
    }
    if (req.url === "/missing") {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
      return;
    }
    if (req.url === "/rate-limited-html") {
      // What a CDN sends: an HTML page, whatever the client asked for.
      res.writeHead(429, { "content-type": "text/html", "retry-after": "7" });
      res.end("<html><body>You are being rate limited</body></html>");
      return;
    }
    if (req.url === "/rate-limited-json") {
      res.writeHead(429, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "slow down" }));
      return;
    }
    if (req.url === "/broken.json") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("<html>not json</html>");
      return;
    }
    if (req.url === "/slow") {
      setTimeout(() => {
        res.writeHead(200);
        res.end("late");
      }, 500);
      return;
    }
    res.writeHead(200);
    res.end("ok");
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((res) => {
            server.close(() => res());
          }),
      });
    });
  });
}

it("resolveTimeout() maps got-style timeouts to milliseconds", () => {
  assert.strictEqual(resolveTimeout(undefined), undefined);
  assert.strictEqual(resolveTimeout(1500), 1500);
  assert.strictEqual(resolveTimeout({ request: 2000 }), 2000);
  // Phase objects are summed to a sensible upper bound.
  assert.strictEqual(resolveTimeout({ connect: 1000, response: 500 }), 1500);
});

it("createHttpClient() get() parses JSON responses", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/sample.json`, {
      responseType: "json",
    });
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.name, "cdxgen-httpclient-fixture");
    assert.strictEqual(res.headers["content-type"], "application/json");
  } finally {
    await server.close();
  }
});

it("createHttpClient() decompresses gzip-encoded responses", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/gzip.json`, {
      responseType: "json",
    });
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.name, "cdxgen-httpclient-fixture");
  } finally {
    await server.close();
  }
});

it("createHttpClient() decodes Brotli only on a runtime whose decoder is patched", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    _setRuntimeBrotliVerdict(true);
    const decoded = await client.get(`${server.baseUrl}/brotli.json`, {
      responseType: "json",
      cache: false,
    });
    assert.strictEqual(decoded.body.name, "cdxgen-httpclient-fixture");
    _setRuntimeBrotliVerdict(false);
    const asked = await client.get(`${server.baseUrl}/accept-encoding`, {
      cache: false,
    });
    assert.ok(
      !`${asked.body}`.includes("br"),
      `an unpatched runtime must not ask for br, asked for "${asked.body}"`,
    );
    if (typeof globalThis.Bun === "undefined") {
      // An unpatched decoder is never handed the body: it stays compressed,
      // so a JSON request fails to parse instead of reaching the decoder.
      // Bun decodes in its transport, before the client sees the body.
      const raw = await client.get(`${server.baseUrl}/brotli.json`, {
        responseType: "buffer",
        cache: false,
      });
      assert.deepStrictEqual(
        raw.body,
        brotliCompressSync(Buffer.from(sampleJson)),
      );
    }
  } finally {
    _setRuntimeBrotliVerdict(undefined);
    await server.close();
  }
});

it("runtimeBrotliDecoderIsPatched() reads the decoder the runtime uses", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-runtime-brotli-"));
  try {
    const unpatched = join(dir, "node-unpatched");
    const patched = join(dir, "libbrotlidec.so.1");
    writeFileSync(unpatched, "\0_ERROR_FORMAT_EXUBERANT_NIBBLE\0");
    writeFileSync(
      patched,
      "\0_ERROR_FORMAT_EXUBERANT_NIBBLE\0_ERROR_FORMAT_BLOCK_SWITCH\0",
    );
    assert.strictEqual(
      runtimeBrotliDecoderIsPatched({ execPath: unpatched }),
      false,
    );
    // A --shared-brotli build is judged by the library it loads.
    assert.strictEqual(
      runtimeBrotliDecoderIsPatched({
        execPath: unpatched,
        sharedBrotli: true,
        sharedObjects: () => ["/usr/lib/libc.so.6", patched],
      }),
      true,
    );
    assert.strictEqual(
      runtimeBrotliDecoderIsPatched({
        execPath: unpatched,
        sharedBrotli: true,
        sharedObjects: () => [],
      }),
      false,
      "a decoder that cannot be found is not trusted",
    );
    assert.strictEqual(runtimeBrotliDecoderIsPatched({ isDeno: true }), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("createHttpClient() decodes a small body whatever its compression ratio", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/gzip-repetitive.json`, {
      responseType: "json",
    });
    assert.strictEqual(res.body.length, 512 * 1024);
  } finally {
    await server.close();
  }
});

it("createHttpClient() refuses a body that decodes to far more than was received", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    // Bun decodes one layer of gzip inside fetch, so a body with a single
    // layer reaches cdxgen decoded and only its ceiling can apply there.
    const paths = globalThis.Bun
      ? ["/gzip-gzip-bomb.json"]
      : ["/gzip-bomb.json", "/gzip-gzip-bomb.json"];
    for (const path of paths) {
      await assert.rejects(
        client.get(`${server.baseUrl}${path}`, { responseType: "json" }),
        (err) => {
          assert.strictEqual(err.code, "ERR_RESPONSE_BODY_TOO_LARGE");
          return true;
        },
      );
    }
  } finally {
    await server.close();
  }
});

it("createHttpClient() defaults to text responses", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/sample.txt`);
    assert.strictEqual(typeof res.body, "string");
    assert.ok(res.body.includes("hello from the cdxgen httpClient fixture"));
  } finally {
    await server.close();
  }
});

it("createHttpClient() returns a Buffer for responseType buffer", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/sample.txt`, {
      responseType: "buffer",
    });
    assert.ok(Buffer.isBuffer(res.body));
  } finally {
    await server.close();
  }
});

it("createHttpClient() sends a merged user-agent header", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient({
      headers: { "user-agent": "cdxgen-test" },
    });
    const res = await client.post(`${server.baseUrl}/echo`, {
      json: { hello: "world" },
      responseType: "json",
    });
    assert.strictEqual(res.headers["x-seen-method"], "POST");
    assert.strictEqual(res.headers["x-seen-content-type"], "application/json");
    assert.deepStrictEqual(JSON.parse(res.body.body), { hello: "world" });
  } finally {
    await server.close();
  }
});

it("createHttpClient() follows redirects by default", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/redirect`, {
      responseType: "json",
    });
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.name, "cdxgen-httpclient-fixture");
  } finally {
    await server.close();
  }
});

it("createHttpClient() runs beforeRequest hooks again for each redirect hop", async () => {
  const origin = await startFixtureServer();
  const other = await startFixtureServer();
  try {
    const seen = [];
    const client = createHttpClient({
      hooks: {
        beforeRequest: [
          (options) => {
            seen.push(options.url.port);
            if (options.url.port === String(new URL(other.baseUrl).port)) {
              throw new Error("blocked redirect target");
            }
          },
        ],
      },
    });
    const target = encodeURIComponent(`${other.baseUrl}/sample.json`);
    await assert.rejects(
      client.get(`${origin.baseUrl}/redirect-to?url=${target}`),
      /blocked redirect target/,
    );
    assert.deepStrictEqual(seen, [
      new URL(origin.baseUrl).port,
      new URL(other.baseUrl).port,
    ]);
  } finally {
    await origin.close();
    await other.close();
  }
});

it("createHttpClient() drops credentials on a cross-origin redirect", async () => {
  const origin = await startFixtureServer();
  const other = await startFixtureServer();
  try {
    const client = createHttpClient();
    const headers = {
      accept: "application/json",
      authorization: "Bearer secret",
      "x-api-key": "secret",
      "private-token": "secret",
    };
    const target = encodeURIComponent(`${other.baseUrl}/echo-headers`);
    const crossOrigin = await client.get(
      `${origin.baseUrl}/redirect-to?url=${target}`,
      { headers, responseType: "json" },
    );
    assert.strictEqual(crossOrigin.body.accept, "application/json");
    assert.strictEqual(crossOrigin.body.authorization, undefined);
    assert.strictEqual(crossOrigin.body["x-api-key"], undefined);
    assert.strictEqual(crossOrigin.body["private-token"], undefined);
    const sameOrigin = await client.get(
      `${origin.baseUrl}/redirect-to?url=${encodeURIComponent("/echo-headers")}`,
      { headers, responseType: "json" },
    );
    assert.strictEqual(sameOrigin.body["x-api-key"], "secret");
  } finally {
    await origin.close();
    await other.close();
  }
});

it("createHttpClient() does not follow redirects when disabled", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/redirect`, {
      followRedirect: false,
      throwHttpErrors: false,
    });
    assert.strictEqual(res.statusCode, 302);
    assert.strictEqual(res.headers.location, "/sample.json");
  } finally {
    await server.close();
  }
});

it("createHttpClient() throws HTTPError on 4xx by default", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    await client.get(`${server.baseUrl}/missing`, {
      headers: { "X-Api-Key": "secret-api-key" },
    });
    assert.fail("expected an HTTPError to be thrown");
  } catch (err) {
    assert.ok(err instanceof HTTPError);
    assert.strictEqual(err.response.statusCode, 404);
    // The request options stay readable by hooks and callers, but a logged or
    // serialised error must not show the request headers.
    assert.strictEqual(err.options.headers["X-Api-Key"], "secret-api-key");
    assert.strictEqual(err.response.request.options, err.options);
    assert.ok(!Object.keys(err).includes("options"));
    assert.ok(!Object.keys(err.response).includes("request"));
    assert.ok(!inspect(err, { depth: null }).includes("secret-api-key"));
    assert.ok(!JSON.stringify(err).includes("secret-api-key"));
  } finally {
    await server.close();
  }
});

it("createHttpClient() reports the status of an error response whose body is not JSON", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    await assert.rejects(
      client.get(`${server.baseUrl}/rate-limited-html`, {
        responseType: "json",
      }),
      (err) => {
        assert.ok(err instanceof HTTPError, `got ${err?.name}`);
        assert.strictEqual(err.response.statusCode, 429);
        assert.strictEqual(err.response.headers["retry-after"], "7");
        assert.match(err.response.body, /rate limited/);
        return true;
      },
    );
    // A JSON error body is still decoded.
    await assert.rejects(
      client.get(`${server.baseUrl}/rate-limited-json`, {
        responseType: "json",
      }),
      (err) => {
        assert.deepStrictEqual(err.response.body, { error: "slow down" });
        return true;
      },
    );
    const res = await client.get(`${server.baseUrl}/rate-limited-html`, {
      responseType: "json",
      throwHttpErrors: false,
    });
    assert.strictEqual(res.statusCode, 429);
    // A successful response that is not JSON is still a parse error.
    await assert.rejects(
      client.get(`${server.baseUrl}/broken.json`, { responseType: "json" }),
      SyntaxError,
    );
  } finally {
    await server.close();
  }
});

it("createHttpClient() honours throwHttpErrors: false", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const res = await client.get(`${server.baseUrl}/missing`, {
      throwHttpErrors: false,
    });
    assert.strictEqual(res.statusCode, 404);
  } finally {
    await server.close();
  }
});

it("createHttpClient() exposes a lazy json() helper", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    const body = await client(`${server.baseUrl}/sample.json`, {
      responseType: "json",
    }).json();
    assert.strictEqual(body.version, "1.0.0");
  } finally {
    await server.close();
  }
});

it("createHttpClient() runs beforeRequest, afterResponse and beforeError hooks", async () => {
  const server = await startFixtureServer();
  const events = [];
  try {
    const client = createHttpClient({
      hooks: {
        beforeRequest: [
          (options) => {
            events.push(`before:${options.url.pathname}`);
          },
        ],
        afterResponse: [
          (response) => {
            events.push(`after:${response.statusCode}`);
            return response;
          },
        ],
        beforeError: [
          (error) => {
            events.push(`error:${error.response?.statusCode}`);
            return error;
          },
        ],
      },
    });
    await client.get(`${server.baseUrl}/sample.txt`);
    assert.deepStrictEqual(events, ["before:/sample.txt", "after:200"]);
    try {
      await client.get(`${server.baseUrl}/missing`);
    } catch {
      // expected
    }
    assert.ok(events.includes("error:404"));
  } finally {
    await server.close();
  }
});

it("createHttpClient() lets a beforeRequest hook abort by throwing", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient({
      hooks: {
        beforeRequest: [
          () => {
            throw new Error("blocked by policy");
          },
        ],
      },
    });
    await client.get(`${server.baseUrl}/sample.txt`);
    assert.fail("expected the aborting hook to reject the request");
  } catch (err) {
    assert.strictEqual(err.message, "blocked by policy");
  } finally {
    await server.close();
  }
});

it("createHttpClient() extend() merges defaults and hooks", () => {
  const parent = createHttpClient({
    headers: { "user-agent": "parent" },
    hooks: {
      beforeRequest: [
        () => {
          // no-op hook used to verify hook arrays survive extend()
        },
      ],
    },
  });
  const child = parent.extend({ headers: { accept: "application/json" } });
  assert.strictEqual(child.defaults.options.headers["user-agent"], "parent");
  assert.strictEqual(child.defaults.options.headers.accept, "application/json");
  assert.strictEqual(child.defaults.options.hooks.beforeRequest.length, 1);
  assert.strictEqual(typeof child.get, "function");
});

it("createHttpClient() wraps transport failures in RequestError", async () => {
  const client = createHttpClient();
  try {
    // Nothing is listening on this port, so the connection is refused.
    await client.get("http://127.0.0.1:1/never", {
      headers: { "X-Api-Key": "secret-api-key" },
      throwHttpErrors: false,
    });
    assert.fail("expected a RequestError to be thrown");
  } catch (err) {
    assert.ok(err instanceof RequestError);
    assert.strictEqual(err.options.headers["X-Api-Key"], "secret-api-key");
    assert.ok(!Object.keys(err).includes("options"));
    assert.ok(!inspect(err, { depth: null }).includes("secret-api-key"));
    assert.ok(!JSON.stringify(err).includes("secret-api-key"));
  }
});

it("createHttpClient() aborts slow requests via numeric timeout", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    await client.get(`${server.baseUrl}/slow`, { timeout: 100 });
    assert.fail("expected the request to time out");
  } catch (err) {
    assert.ok(err instanceof RequestError);
  } finally {
    await server.close();
  }
});

// The CDXGEN_NO_CACHE assertions all mutate the shared process environment, so
// they are kept in a single sequential test to avoid races with the other
// (concurrently executed) tests in this file.
it("createHttpClient() caches GET responses for the run, even under CDXGEN_NO_CACHE", async () => {
  const original = process.env.CDXGEN_NO_CACHE;
  try {
    // Caching enabled: the server increments on every hit, so a cached second
    // response proves the network was not touched again.
    delete process.env.CDXGEN_NO_CACHE;
    clearHttpCache();
    const cachedServer = await startFixtureServer();
    try {
      const client = createHttpClient();
      const first = await client.get(`${cachedServer.baseUrl}/counter`, {
        responseType: "json",
      });
      const second = await client.get(`${cachedServer.baseUrl}/counter`, {
        responseType: "json",
      });
      assert.strictEqual(first.body.hits, 1);
      assert.strictEqual(second.body.hits, 1);
    } finally {
      await cachedServer.close();
    }

    // CDXGEN_NO_CACHE turns off the on-disk caches only. The run still
    // remembers its answers, and a request opts out with `cache: false`.
    process.env.CDXGEN_NO_CACHE = "true";
    clearHttpCache();
    const uncachedServer = await startFixtureServer();
    try {
      const client = createHttpClient();
      const first = await client.get(`${uncachedServer.baseUrl}/counter`, {
        responseType: "json",
      });
      const second = await client.get(`${uncachedServer.baseUrl}/counter`, {
        responseType: "json",
      });
      const uncached = await client.get(`${uncachedServer.baseUrl}/counter`, {
        responseType: "json",
        cache: false,
      });
      assert.strictEqual(first.body.hits, 1);
      assert.strictEqual(
        second.body.hits,
        1,
        "CDXGEN_NO_CACHE made the run ask the same question twice",
      );
      assert.strictEqual(uncached.body.hits, 2);
    } finally {
      await uncachedServer.close();
    }

    // The key carries the request headers and the response type, so a
    // response fetched with one credential is never served to a request made
    // with another credential or with none.
    delete process.env.CDXGEN_NO_CACHE;
    clearHttpCache();
    const keyServer = await startFixtureServer();
    try {
      const client = createHttpClient();
      const url = `${keyServer.baseUrl}/counter`;
      const get = (headers, responseType = "json") =>
        client.get(url, { headers, responseType });
      assert.strictEqual(
        (await get({ Authorization: "Bearer one" })).body.hits,
        1,
      );
      assert.strictEqual(
        (await get({ Authorization: "Bearer two" })).body.hits,
        2,
      );
      assert.strictEqual((await get(undefined)).body.hits, 3);
      assert.strictEqual(
        (await get({ authorization: "Bearer one" })).body.hits,
        1,
      );
      const asText = await get({ Authorization: "Bearer one" }, "text");
      assert.strictEqual(typeof asText.body, "string");
      assert.strictEqual(JSON.parse(asText.body).hits, 4);
      // `cache: false` neither reads nor fills the cache.
      const uncached = await client.get(url, {
        cache: false,
        responseType: "json",
      });
      assert.strictEqual(uncached.body.hits, 5);
      assert.strictEqual((await get(undefined)).body.hits, 3);
    } finally {
      await keyServer.close();
    }

    // beforeNetwork hooks run only when the network is about to be used.
    clearHttpCache();
    const hookServer = await startFixtureServer();
    try {
      let networkCalls = 0;
      const client = createHttpClient({
        hooks: { beforeNetwork: [() => networkCalls++] },
      });
      await client.get(`${hookServer.baseUrl}/counter`, {
        responseType: "json",
      });
      await client.get(`${hookServer.baseUrl}/counter`, {
        responseType: "json",
      });
      assert.strictEqual(networkCalls, 1);
    } finally {
      await hookServer.close();
    }

    // Expired entries are not served, and the size bound evicts the least
    // recently used entry.
    clearHttpCache();
    const previousLimits = _setHttpCacheLimits({ ttlMs: 0 });
    const ttlServer = await startFixtureServer();
    try {
      const client = createHttpClient();
      await client.get(`${ttlServer.baseUrl}/counter`, {
        responseType: "json",
      });
      const again = await client.get(`${ttlServer.baseUrl}/counter`, {
        responseType: "json",
      });
      assert.strictEqual(again.body.hits, 2);
    } finally {
      _setHttpCacheLimits(previousLimits);
      await ttlServer.close();
    }
    clearHttpCache();
    // A counter body is ten bytes, held as about thirty. One fits; a second
    // evicts the least recently used.
    _setHttpCacheLimits({ maxBytes: 45 });
    const lruA = await startFixtureServer();
    const lruB = await startFixtureServer();
    try {
      const client = createHttpClient();
      await client.get(`${lruA.baseUrl}/counter`, { responseType: "json" });
      await client.get(`${lruB.baseUrl}/counter`, { responseType: "json" });
      const reread = await client.get(`${lruA.baseUrl}/counter`, {
        responseType: "json",
      });
      assert.strictEqual(reread.body.hits, 2);
      // Re-reading A evicted B in turn.
      const rereadB = await client.get(`${lruB.baseUrl}/counter`, {
        responseType: "json",
      });
      assert.strictEqual(rereadB.body.hits, 2);
    } finally {
      _setHttpCacheLimits(previousLimits);
      await lruA.close();
      await lruB.close();
    }
  } finally {
    clearHttpCache();
    if (original === undefined) {
      delete process.env.CDXGEN_NO_CACHE;
    } else {
      process.env.CDXGEN_NO_CACHE = original;
    }
  }
});

it("createHttpClient() stops reading a body that passes maxBytes, with or without a length", async () => {
  const server = await startFixtureServer();
  try {
    const client = createHttpClient();
    // The chunked response declares no Content-Length.
    await assert.rejects(
      () =>
        client.get(`${server.baseUrl}/chunked-1mib`, {
          responseType: "buffer",
          maxBytes: 256 * 1024,
          cache: false,
        }),
      (err) => err.code === "ERR_RESPONSE_BODY_TOO_LARGE",
    );
    // A response that declares its length is cut off the same way.
    await assert.rejects(
      () =>
        client.get(`${server.baseUrl}/sample.json`, {
          responseType: "buffer",
          maxBytes: 4,
          cache: false,
        }),
      (err) => err.code === "ERR_RESPONSE_BODY_TOO_LARGE",
    );
    const within = await client.get(`${server.baseUrl}/chunked-1mib`, {
      responseType: "buffer",
      maxBytes: 2 * 1024 * 1024,
      cache: false,
    });
    assert.strictEqual(within.body.length, 16 * 64 * 1024);
  } finally {
    await server.close();
  }
});
