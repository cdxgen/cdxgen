// Each server request has its own internal package policy: the operator's
// settings, plus the patterns and the level the request adds.

import { spawn } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { createRequestPolicy } from "./packageRequest.js";

const operator = {
  options: {
    internalPackagePrefix: ["cdxcanaryop-"],
    internalPackagePolicy: "safe",
  },
  env: {},
};

it("adds patterns and raises the level, and nothing else", () => {
  const { policy } = createRequestPolicy(
    operator,
    { internalPackagePrefix: "cdxcanary-", internalRegistry: "a.invalid" },
    { internalPackagePolicy: "metadata-only", internalPackageDetect: false },
  );
  assert.strictEqual(policy.level, "safe");
  assert.strictEqual(policy.detect, true);
  assert.strictEqual(policy.isTrustedHost("a.invalid"), false);
  assert.ok(policy.isInternal("pkg:npm/cdxcanaryop-x"));
  assert.strictEqual(
    policy.isInternal("pkg:npm/cdxcanary-x"),
    "server-request",
  );
  const raised = createRequestPolicy(
    operator,
    {},
    {
      internalPackagePolicy: "strict",
    },
  ).policy;
  assert.strictEqual(raised.level, "strict");
  assert.strictEqual(raised.isInternal("pkg:npm/cdxcanary-x"), undefined);
});

it("refuses an invalid or oversized request without showing it", () => {
  for (const body of [
    { internalPackagePrefix: "pkg:npm/@cdxcanary/a@1" },
    { internalPackagePrefix: Array(201).fill("cdxcanary-") },
    { internalPackagePrefix: `cdxcanary-${"a".repeat(300)}` },
    { internalPackagePrefix: [{ name: "cdxcanary" }] },
    { internalPackagePolicy: "cdxcanary" },
  ]) {
    const answer = createRequestPolicy(operator, {}, body);
    assert.strictEqual(answer.status, 400, JSON.stringify(answer));
    assert.ok(!answer.details.includes("cdxcanary"), answer.details);
  }
});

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

function post(port, body) {
  return new Promise((resolveResponse, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: "/sbom",
        method: "POST",
        headers: { "Content-Type": "application/json" },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () =>
          resolveResponse({
            status: res.statusCode,
            body: JSON.parse(Buffer.concat(chunks).toString("utf-8")),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
}

async function waitForServer(port, child) {
  for (let i = 0; i < 300 && child.exitCode === null; i++) {
    try {
      await new Promise((resolveProbe, reject) => {
        request({ host: "127.0.0.1", port, path: "/health" }, (res) => {
          res.resume();
          resolveProbe();
        })
          .on("error", reject)
          .end();
      });
      return;
    } catch {
      await new Promise((again) => setTimeout(again, 100));
    }
  }
  throw new Error("The server did not start.");
}

const marked = (bom) =>
  (bom.components || [])
    .filter((component) =>
      component.properties?.some(
        (property) => property.name === "cdx:pkg:internal",
      ),
    )
    .map((component) => component.name)
    .sort();

it("keeps concurrent requests apart and the operator's settings in force", async () => {
  // The stand-in for npm is a shell script.
  if (process.platform === "win32") {
    return;
  }
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-server-")));
  const home = join(root, "home");
  const stubs = join(root, "stubs");
  mkdirSync(home);
  mkdirSync(stubs);
  writeFileSync(
    join(stubs, "npm"),
    '#!/bin/sh\ncase "$1" in --version) echo 10.0.0;; config) echo "{}";; esac\n',
  );
  chmodSync(join(stubs, "npm"), 0o755);
  const project = (name) => {
    const dir = join(root, name);
    mkdirSync(dir);
    const names = ["cdxcanaryop-x", "cdxcanarya-x", "cdxcanaryb-x"];
    const packages = Object.fromEntries(
      names.map((each) => [`node_modules/${each}`, { version: "1.0.0" }]),
    );
    const dependencies = Object.fromEntries(
      names.map((each) => [each, "1.0.0"]),
    );
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "app", version: "1.0.0", dependencies }),
    );
    writeFileSync(
      join(dir, "package-lock.json"),
      JSON.stringify({
        name: "app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": {
            name: "app",
            version: "1.0.0",
            dependencies,
          },
          ...packages,
        },
      }),
    );
    return dir;
  };
  const first = project("a");
  const second = project("b");
  const report = join(root, "egress.json");
  const port = await freePort();
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !/^(CDXGEN_|NODE_OPTIONS$|FETCH_LICENSE$)/.test(name),
    ),
  );
  const child = spawn(
    process.execPath,
    [
      resolve("bin", "cdxgen.js"),
      "--server",
      "--server-port",
      String(port),
      "--internal-package-prefix",
      "cdxcanaryop-",
      "--egress-report",
      report,
    ],
    {
      env: {
        ...env,
        HOME: home,
        CDXGEN_NO_RUST: "true",
        PATH: `${stubs}${delimiter}${env.PATH}`,
      },
      stdio: "ignore",
    },
  );
  try {
    await waitForServer(port, child);
    const [a, b] = await Promise.all([
      post(port, {
        path: first,
        type: "js",
        multiProject: true,
        internalPackagePrefix: "cdxcanarya-",
      }),
      post(port, {
        path: second,
        type: "js",
        multiProject: true,
        internalPackagePrefix: "cdxcanaryb-",
        internalRegistry: "registry.corp.invalid",
      }),
    ]);
    assert.strictEqual(a.status, 200, JSON.stringify(a.body));
    assert.strictEqual(b.status, 200, JSON.stringify(b.body));
    assert.deepStrictEqual(marked(a.body), ["cdxcanarya-x", "cdxcanaryop-x"]);
    assert.deepStrictEqual(marked(b.body), ["cdxcanaryb-x", "cdxcanaryop-x"]);

    // A strict request fails when npm has to be skipped, and only that one.
    rmSync(join(first, "package-lock.json"));
    writeFileSync(
      join(first, "package.json"),
      '{"name":"app","version":"1.0.0","dependencies":{"cdxcanaryop-x":"1.0.0"}}',
    );
    const strict = await post(port, {
      path: first,
      type: "js",
      multiProject: true,
      installDeps: true,
      internalPackagePolicy: "strict",
    });
    assert.strictEqual(strict.status, 422, JSON.stringify(strict.body));
    assert.match(strict.body.details, /strict/);
    assert.strictEqual(strict.body.bom.bomFormat, "CycloneDX");

    // The report is written after the response has been sent.
    let written;
    for (let tries = 0; tries < 100; tries++) {
      try {
        written = JSON.parse(readFileSync(report, "utf-8"));
      } catch {
        // It is being written.
      }
      if (written?.serverRequests === 3) {
        break;
      }
      await new Promise((done) => setTimeout(done, 100));
    }
    assert.strictEqual(written?.serverRequests, 3);
    assert.strictEqual(written.policy.trustedHostCount, 0);
    assert.ok(written.tools.some((tool) => tool.tool === "npm"));
    assert.ok(!JSON.stringify(written).includes("cdxcanary"));
  } finally {
    child.kill();
    rmSync(root, { recursive: true, force: true });
  }
});
