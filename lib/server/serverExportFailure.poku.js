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
import { createServer, get, request } from "node:http";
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

function fetchUrl(url) {
  return new Promise((resolveResponse, reject) => {
    get(url, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () =>
        resolveResponse({
          status: res.statusCode,
          body: Buffer.concat(chunks).toString("utf-8"),
        }),
      );
    }).on("error", reject);
  });
}

async function waitForServer(port) {
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      await fetchUrl(`http://127.0.0.1:${port}/health`);
      return;
    } catch (_err) {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error("the server did not start");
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

it("answers an error for a corrupt image archive and a BOM for an empty directory", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-server-export-"));
  const archive = join(dir, "bad.tar");
  writeFileSync(archive, "not a tar");
  const emptyDir = join(dir, "empty");
  mkdirSync(emptyDir);
  const port = await freePort();
  const env = { ...process.env, CDXGEN_SERVER_ALLOWED_PATHS: dir };
  delete env.CDXGEN_SECURE_MODE;
  const server = spawn(
    process.execPath,
    [BIN, "--server", "--server-host", "127.0.0.1", "--server-port", `${port}`],
    { env, stdio: "ignore" },
  );
  try {
    await waitForServer(port);
    const base = `http://127.0.0.1:${port}/sbom`;
    const failed = await fetchUrl(
      `${base}?type=go&path=${encodeURIComponent(archive)}`,
    );
    assert.strictEqual(failed.status, 422, failed.body);
    const failure = JSON.parse(failed.body);
    assert.strictEqual(failure.error, "Unable to generate SBOM");
    assertMatchesErrorSchema(failure);
    assert.match(failure.details, /could not export the image archive/);
    const empty = await fetchUrl(
      `${base}?type=go&path=${encodeURIComponent(emptyDir)}`,
    );
    assert.strictEqual(empty.status, 200, empty.body);
    assert.deepStrictEqual(JSON.parse(empty.body).components, []);
    const missing = await fetchUrl(
      `${base}?type=go&path=${encodeURIComponent(join(dir, "nowhere"))}`,
    );
    assert.strictEqual(missing.status, 404, missing.body);
    assertMatchesErrorSchema(JSON.parse(missing.body));
  } finally {
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

function postJson(url, body) {
  return new Promise((resolveResponse, reject) => {
    const req = request(
      url,
      { method: "POST", headers: { "Content-Type": "application/json" } },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          resolveResponse({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf-8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
}

async function withServer(env, run) {
  const port = await freePort();
  const server = spawn(
    process.execPath,
    [BIN, "--server", "--server-host", "127.0.0.1", "--server-port", `${port}`],
    { env, stdio: "ignore" },
  );
  try {
    await waitForServer(port);
    return await run(`http://127.0.0.1:${port}`);
  } finally {
    server.kill();
  }
}

function serverEnv(allowedPath) {
  const env = { ...process.env, CDXGEN_SERVER_ALLOWED_PATHS: allowedPath };
  delete env.CDXGEN_SECURE_MODE;
  delete env.NODE_PATH;
  return env;
}

it("joins the errors that Dependency-Track answers into one text", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-server-dt-"));
  const project = join(dir, "empty");
  mkdirSync(project);
  const dt = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ errors: ["first problem", "second problem"] }));
    });
  });
  await new Promise((r) => dt.listen(0, "127.0.0.1", r));
  try {
    await withServer(serverEnv(dir), async (base) => {
      const answer = await postJson(`${base}/sbom`, {
        path: project,
        type: "go",
        serverUrl: `http://127.0.0.1:${dt.address().port}`,
        apiKey: "test-key",
        projectName: "dt-join",
        projectVersion: "1",
      });
      assert.strictEqual(answer.status, 500, answer.body);
      const failure = JSON.parse(answer.body);
      assertMatchesErrorSchema(failure);
      assert.strictEqual(failure.details, "first problem; second problem");
    });
  } finally {
    dt.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("names the unparsed CI files of several paths relative to their own root", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-server-roots-"));
  for (const name of ["root-a", "root-b"]) {
    mkdirSync(join(dir, name, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(dir, name, ".github", "workflows", "ci.yml"),
      "name: ci\non: [push\njobs:\n  build: {runs-on: ubuntu-latest\n",
    );
  }
  try {
    await withServer(serverEnv(dir), async (base) => {
      const answer = await fetchUrl(
        `${base}/sbom?type=github&path=${encodeURIComponent(`${join(dir, "root-a")},${join(dir, "root-b")}`)}`,
      );
      assert.strictEqual(answer.status, 200, answer.body);
      const values = JSON.parse(answer.body)
        .metadata.properties.filter((p) => p.name === "cdx:ci:unparsedFile")
        .map((p) => p.value);
      assert.deepStrictEqual(values, [
        "github-actions: root-a/.github/workflows/ci.yml",
        "github-actions: root-b/.github/workflows/ci.yml",
      ]);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("answers the same error for every failed Dependency-Track submission", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-server-dt-fail-"));
  const project = join(dir, "empty");
  mkdirSync(project);
  // One stub answers by the path it is asked for: 401 with no body, a redirect,
  // 503, and 200 with a body that is not JSON. One port has nothing listening.
  let requests = 0;
  const dt = createServer((req, res) => {
    requests++;
    req.resume();
    req.on("end", () => {
      const mode = req.headers["x-api-key"];
      if (mode === "redirect") {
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
  const closed = await freePort();
  const GENERIC = "The Dependency-Track submission failed.";
  try {
    await withServer(serverEnv(dir), async (base) => {
      const submit = async (port, apiKey, extra = {}) =>
        postJson(`${base}/sbom`, {
          path: project,
          type: "go",
          serverUrl: `http://127.0.0.1:${port}`,
          apiKey,
          projectName: "dt-fail",
          projectVersion: "1",
          ...extra,
        });
      const texts = [];
      for (const [port, apiKey] of [
        [dt.address().port, "unauthorized"],
        [dt.address().port, "redirect"],
        [dt.address().port, "unavailable"],
        [closed, "unauthorized"],
      ]) {
        const answer = await submit(port, apiKey);
        assert.strictEqual(answer.status, 500, `${apiKey}: ${answer.body}`);
        const failure = JSON.parse(answer.body);
        assertMatchesErrorSchema(failure);
        assert.strictEqual(
          failure.error,
          "Unable to submit the SBOM to the Dependency-Track server",
        );
        assert.strictEqual(failure.details, GENERIC, apiKey);
        assert.doesNotMatch(answer.body, /SECRET|127\.0\.0\.1/);
        texts.push(failure.details);
      }
      // An open port that answers 401 and a closed port read the same.
      assert.strictEqual(texts[0], texts[3]);
      // A 200 with a body that is not JSON may have been accepted, and says so.
      const text200 = await submit(dt.address().port, "text200");
      assert.strictEqual(text200.status, 500, text200.body);
      assert.match(JSON.parse(text200.body).details, /may have been accepted/);
      // Arguments that cannot be submitted fail with 400 before any request.
      const before = requests;
      const invalid = await submit(dt.address().port, "unauthorized", {
        parentProjectName: "par",
      });
      assert.strictEqual(invalid.status, 400, invalid.body);
      assertMatchesErrorSchema(JSON.parse(invalid.body));
      assert.strictEqual(requests, before, "no upload was tried");
    });
  } finally {
    dt.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

it("scans a path with a trailing separator", async () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-server-slash-"));
  const project = join(dir, "empty");
  mkdirSync(project);
  try {
    await withServer(serverEnv(dir), async (base) => {
      const answer = await fetchUrl(
        `${base}/sbom?type=go&path=${encodeURIComponent(`${project}/`)}`,
      );
      assert.strictEqual(answer.status, 200, answer.body);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
