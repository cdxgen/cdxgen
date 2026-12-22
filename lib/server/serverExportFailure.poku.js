// A scan the server cannot carry out must answer with an error status and a
// message. A corrupt image archive used to give "200" and an empty body, which
// a client reads as a BOM with nothing in it.

import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";

import Ajv from "ajv";
import { assert, it } from "poku";

import { parse as parseYaml } from "../core/yaml.js";

const BIN = resolve("bin", "cdxgen.js");

function freePort() {
  return new Promise((resolvePort, reject) => {
    const probe = createServer();
    probe.on("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close(() => resolvePort(port));
    });
  });
}

// GET without a body, or POST the body as JSON.
function send(url, body) {
  return new Promise((resolveResponse, reject) => {
    const req = request(
      url,
      body
        ? { method: "POST", headers: { "Content-Type": "application/json" } }
        : {},
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("error", reject);
        res.on("end", () =>
          resolveResponse({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf-8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(body && JSON.stringify(body));
  });
}

/**
 * Start one cdxgen server. Between choosing a free port and listening on it
 * another process can take the port, so a server that ends because of that is
 * started again on another one.
 */
async function startServer(allowedPath) {
  const env = { ...process.env, CDXGEN_SERVER_ALLOWED_PATHS: allowedPath };
  delete env.CDXGEN_SECURE_MODE;
  delete env.NODE_PATH;
  let output = "";
  for (let start = 0; start < 5; start++) {
    const port = await freePort();
    output = "";
    let ended;
    const child = spawn(
      process.execPath,
      [
        BIN,
        "--server",
        "--server-host",
        "127.0.0.1",
        "--server-port",
        `${port}`,
      ],
      { env, stdio: ["ignore", "pipe", "pipe"] },
    );
    const collect = (chunk) => {
      output = `${output}${chunk}`.slice(-4000);
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);
    const exited = new Promise((r) => {
      child.on("exit", (code, signal) => {
        ended = `exit code ${code}, signal ${signal}`;
        r();
      });
    });
    const base = `http://127.0.0.1:${port}`;
    const server = {
      // A request the server does not answer says what became of the server.
      async send(path, body) {
        try {
          return await send(`${base}${path}`, body);
        } catch (err) {
          await new Promise((r) => setTimeout(r, 200));
          throw new Error(
            `${path.split("?")[0]}: ${err.message}; server: ${ended || "running"}\n${output}`,
            { cause: err },
          );
        }
      },
      async stop() {
        if (!ended) {
          child.kill();
          await exited;
        }
      },
    };
    const deadline = Date.now() + 60000;
    while (!ended && Date.now() < deadline) {
      try {
        await send(`${base}/health`);
        // Whoever holds the port answers, so make sure it is this server.
        await new Promise((r) => setTimeout(r, 100));
        if (!ended) {
          return server;
        }
      } catch (_err) {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    await server.stop();
    if (!output.includes("EADDRINUSE")) {
      break;
    }
  }
  throw new Error(`the server did not start\n${output}`);
}

const openApi = parseYaml(
  readFileSync(resolve("lib", "server", "openapi.yaml"), "utf-8"),
);

// The body of an error answer has to be the one the API description gives.
function assertMatchesErrorSchema(body) {
  const validate = new Ajv({ strict: false }).compile(
    openApi.components.schemas.ErrorResponse,
  );
  assert.ok(
    validate(body),
    `${JSON.stringify(body)} does not match ErrorResponse: ${JSON.stringify(validate.errors)}`,
  );
  assert.strictEqual(typeof body.error, "string");
  assert.strictEqual(typeof body.details, "string");
}

// The tests share one server and run one after the other. Starting a server for
// each of them, all at once, is slow on a small machine and leaves room for two
// servers to be given the same port.
const root = mkdtempSync(join(tmpdir(), "cdxgen-server-failures-"));
const emptyDir = join(root, "empty");
mkdirSync(emptyDir);
const server = await startServer(root);
const sbomUrl = (type, path) =>
  `/sbom?type=${type}&path=${encodeURIComponent(path)}`;

try {
  await it("answers an error for a corrupt image archive and a BOM for an empty directory", async () => {
    const archive = join(root, "bad.tar");
    writeFileSync(archive, "not a tar");
    const failed = await server.send(sbomUrl("go", archive));
    assert.strictEqual(failed.status, 422, failed.body);
    const failure = JSON.parse(failed.body);
    assert.strictEqual(failure.error, "Unable to generate SBOM");
    assertMatchesErrorSchema(failure);
    assert.match(failure.details, /could not export the image archive/);
    // The same server carries on after the failure.
    const empty = await server.send(sbomUrl("go", emptyDir));
    assert.strictEqual(empty.status, 200, empty.body);
    assert.deepStrictEqual(JSON.parse(empty.body).components, []);
    const missing = await server.send(sbomUrl("go", join(root, "nowhere")));
    assert.strictEqual(missing.status, 404, missing.body);
    assertMatchesErrorSchema(JSON.parse(missing.body));
  });

  await it("scans a path with a trailing separator", async () => {
    const answer = await server.send(sbomUrl("go", `${emptyDir}/`));
    assert.strictEqual(answer.status, 200, answer.body);
  });

  await it("names the unparsed CI files of several paths relative to their own root", async () => {
    const roots = ["root-a", "root-b"].map((name) => join(root, name));
    for (const dir of roots) {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      writeFileSync(
        join(dir, ".github", "workflows", "ci.yml"),
        "name: ci\non: [push\njobs:\n  build: {runs-on: ubuntu-latest\n",
      );
    }
    const answer = await server.send(sbomUrl("github", roots.join(",")));
    assert.strictEqual(answer.status, 200, answer.body);
    const values = JSON.parse(answer.body)
      .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
      .map((p) => p.value);
    assert.deepStrictEqual(values, [
      "github-actions: root-a/.github/workflows/ci.yml",
      "github-actions: root-b/.github/workflows/ci.yml",
    ]);
  });

  await it("answers the same error for every failed Dependency-Track submission", async () => {
    // One stub answers by the API key it is sent: 400 with a list of errors,
    // 401 with no body, a redirect, 503, and 200 with a body that is not JSON.
    let requests = 0;
    const dt = createServer((req, res) => {
      requests++;
      req.resume();
      req.on("end", () => {
        const mode = req.headers["x-api-key"];
        if (mode === "errors") {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({ errors: ["first problem", "second problem"] }),
          );
        } else if (mode === "redirect") {
          res.writeHead(302, {
            Location: "http://127.0.0.1:1/login?token=SECRET",
          });
          res.end();
        } else if (mode === "unavailable") {
          res.writeHead(503, { "Content-Type": "text/plain" });
          res.end("down");
        } else if (mode === "text200") {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("ok not json");
        } else {
          res.writeHead(401);
          res.end();
        }
      });
    });
    await new Promise((r) => dt.listen(0, "127.0.0.1", r));
    const { port } = dt.address();
    const closedPort = await freePort();
    const submit = (toPort, apiKey, extra = {}) =>
      server.send("/sbom", {
        path: emptyDir,
        type: "go",
        serverUrl: `http://127.0.0.1:${toPort}`,
        apiKey,
        projectName: "dt-fail",
        projectVersion: "1",
        ...extra,
      });
    try {
      const joined = await submit(port, "errors");
      assert.strictEqual(joined.status, 500, joined.body);
      const joinedFailure = JSON.parse(joined.body);
      assertMatchesErrorSchema(joinedFailure);
      assert.strictEqual(
        joinedFailure.details,
        "first problem; second problem",
      );

      // An open port that answers 401 and a closed port read the same.
      for (const [toPort, apiKey] of [
        [port, "unauthorized"],
        [port, "redirect"],
        [port, "unavailable"],
        [closedPort, "unauthorized"],
      ]) {
        const answer = await submit(toPort, apiKey);
        assert.strictEqual(answer.status, 500, `${apiKey}: ${answer.body}`);
        const failure = JSON.parse(answer.body);
        assertMatchesErrorSchema(failure);
        assert.strictEqual(
          failure.error,
          "Unable to submit the SBOM to the Dependency-Track server",
        );
        assert.strictEqual(
          failure.details,
          "The Dependency-Track submission failed.",
          apiKey,
        );
        assert.doesNotMatch(answer.body, /SECRET|127\.0\.0\.1/);
      }

      // A 200 with a body that is not JSON may have been accepted, and says so.
      const text200 = await submit(port, "text200");
      assert.strictEqual(text200.status, 500, text200.body);
      assert.match(JSON.parse(text200.body).details, /may have been accepted/);

      // Arguments that cannot be submitted fail with 400 before any request.
      const before = requests;
      const invalid = await submit(port, "unauthorized", {
        parentProjectName: "par",
      });
      assert.strictEqual(invalid.status, 400, invalid.body);
      assertMatchesErrorSchema(JSON.parse(invalid.body));
      assert.strictEqual(requests, before, "no upload was tried");
    } finally {
      dt.close();
    }
  });
} finally {
  await server.stop();
  rmSync(root, { recursive: true, force: true });
}
