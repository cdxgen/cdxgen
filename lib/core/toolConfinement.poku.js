import { spawn } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { buildEgressReport, summaryLine } from "../cli/egressReport.js";
import { safeSpawn, safeSpawnSync } from "./fs.js";
import { createPackagePolicy, withPackagePolicy } from "./packagePolicy.js";
import { TOOL_SKIPPED_ERROR_CODE } from "./packageTools.js";
import {
  CONFINEMENT_REASONS,
  confineSpawn,
  resetConfinementProbe,
} from "./toolConfinement.js";

const RUNNER = fileURLToPath(
  new URL("../inventory/confinedRunner.js", import.meta.url),
);

/** Bun and Deno confine nothing, so every tool is refused there. */
const otherRuntime = Boolean(globalThis.Bun || globalThis.Deno);

const root = mkdtempSync(join(tmpdir(), "cdx-confine-test-"));
const bin = join(root, "bin");
const home = join(root, "home");
mkdirSync(bin);
mkdirSync(home);

// A stand-in for pip: `fetch` uses the proxy variables as a package tool
// does, `direct` ignores them, `nested` does so from a shell it starts.
writeFileSync(
  join(bin, "pip"),
  `#!${process.execPath}
const http = require("node:http");
const net = require("node:net");
const [mode, target, code] = process.argv.slice(2);
function fetch(url) {
  const proxy = process.env.HTTP_PROXY && new URL(process.env.HTTP_PROXY);
  const at = new URL(url);
  const options = proxy
    ? { host: proxy.hostname, port: proxy.port, path: url, headers: { host: at.host } }
    : url;
  http
    .get(options, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => {
        process.stdout.write(res.statusCode + " " + body);
        process.stderr.write("done\\n");
        process.exitCode = Number(code || 0);
      });
    })
    .on("error", (err) => {
      process.stdout.write("error " + err.code);
      process.exitCode = 1;
    });
}
function direct(port) {
  const socket = net.connect(Number(port), "127.0.0.1");
  socket.on("connect", () => {
    socket.end();
    process.stdout.write("connected");
  });
  socket.on("error", () => {
    process.stdout.write("blocked");
    process.exitCode = 1;
  });
}
if (mode === "fetch") {
  fetch(target);
} else if (mode === "direct") {
  direct(target);
} else if (mode === "nested") {
  const out = require("node:child_process").spawnSync(
    "/bin/sh",
    ["-c", '"$0" "$1" direct "$2"', process.execPath, __filename, target],
    { encoding: "utf-8" },
  );
  process.stdout.write(out.stdout);
  process.exitCode = out.status;
} else if (mode === "sleep") {
  setTimeout(() => {}, 60000);
}
`,
);
chmodSync(join(bin, "pip"), 0o755);

function policyWith(options = {}, env = {}) {
  return createPackagePolicy({
    options: {
      internalRegistryOnly: true,
      internalRegistry: ["127.0.0.1"],
      ...options,
    },
    env,
  });
}

const spawnOptions = (env = {}) => ({
  cwd: root,
  env: {
    PATH: `${bin}${delimiter}${process.env.PATH}`,
    HOME: home,
    ...env,
  },
});

/** Run a confineSpawn without spawning anything. */
const decide = (policy, command, args = [], options = {}) =>
  withPackagePolicy(policy, () => {
    const spawned = {
      command,
      args,
      options: { env: { PATH: process.env.PATH }, ...options },
    };
    return confineSpawn({ command, args }, spawned);
  });

await describe("which spawns are confined", async () => {
  await it("leaves everything alone without the option", () => {
    const policy = createPackagePolicy({ env: {} });
    assert.strictEqual(decide(policy, "npm", ["install"]), undefined);
  });

  await it("takes the option from the environment", () => {
    for (const value of ["true", "1", "TRUE"]) {
      const policy = createPackagePolicy({
        env: { CDXGEN_INTERNAL_REGISTRY_ONLY: value },
      });
      assert.ok(policy.registryOnly, value);
    }
    assert.ok(
      !createPackagePolicy({ env: { CDXGEN_INTERNAL_REGISTRY_ONLY: "false" } })
        .registryOnly,
    );
  });

  await it("refuses every package tool when no registry is trusted", () => {
    const policy = createPackagePolicy({
      options: { internalRegistryOnly: true },
      env: {},
    });
    for (const [command, args] of [
      ["npm", ["install"]],
      ["pip", ["install", "x"]],
      ["sh", ["-c", "cd a && go list -deps ./..."]],
      ["sh", ["-c", "sdk install java 21-tem"]],
      ["corepack", ["prepare", "yarn@4"]],
      ["./gradlew", ["--version"]],
    ]) {
      const decision = decide(policy, command, args);
      assert.strictEqual(
        decision?.result.error.code,
        TOOL_SKIPPED_ERROR_CODE,
        command,
      );
    }
    assert.strictEqual(decide(policy, "npm", ["--version"]), undefined);
    assert.strictEqual(decide(policy, "git", ["clone", "x"]), undefined);
  });

  await it("does not trust a host that only the project routes to", () => {
    const policy = policyWith({ internalRegistry: undefined });
    policy.addDetected([], "npmrc-scope", {
      trustedHosts: ["https://attacker.invalid/"],
      fromProject: true,
    });
    assert.deepStrictEqual(policy.confinementHosts(), []);
  });

  await it("refuses tools that hand work to daemons", () => {
    const policy = policyWith();
    for (const [command, args] of [
      ["gradle", ["dependencies"]],
      ["./gradlew", ["dependencies"]],
      ["mvnd", ["dependency:tree"]],
      ["bazel", ["query", "//..."]],
      ["sbt", ["dependencyTree"]],
      ["dotnet", ["restore"]],
      ["docker", ["pull", "alpine"]],
      ["sh", ["-c", "npm ci && dotnet restore"]],
    ]) {
      decide(policy, command, args);
    }
    const tools = policy.summary().tools;
    assert.ok(tools.every((entry) => entry.verdict === "unconfinable"));
    assert.ok(
      tools.every((entry) => entry.reason === CONFINEMENT_REASONS.background),
    );
    assert.strictEqual(
      tools.reduce((total, entry) => total + entry.count, 0),
      8,
    );
    // Local reads are not stopped.
    assert.strictEqual(decide(policy, "docker", ["images"]), undefined);
  });

  await it("refuses Maven, which would only connect directly", () => {
    const policy = policyWith();
    for (const command of ["mvn", "./mvnw"]) {
      const decision = decide(policy, command, ["dependency:tree"]);
      assert.strictEqual(decision.result.error.code, TOOL_SKIPPED_ERROR_CODE);
    }
    assert.strictEqual(
      policy.summary().tools[0].reason,
      CONFINEMENT_REASONS.proxy,
    );
  });

  await it("counts a host as confining only when nothing gets around the proxy", async () => {
    // A proxy that refuses, which is what the sandbox's own one does.
    const proxy = createServer();
    proxy.on("connect", (_req, socket) =>
      socket.end("HTTP/1.1 403 Forbidden\r\n\r\n"),
    );
    const listener = createServer();
    for (const server of [proxy, listener]) {
      await new Promise((done) => server.listen(0, "127.0.0.1", done));
    }
    const open = listener.address().port;
    const verdict = () =>
      new Promise((done) => {
        const child = spawn(
          process.execPath,
          [RUNNER, "probe-inner", String(open)],
          {
            env: {
              ...process.env,
              HTTPS_PROXY: `http://127.0.0.1:${proxy.address().port}`,
            },
          },
        );
        let out = "";
        child.stdout.on("data", (chunk) => {
          out += chunk;
        });
        child.on("close", () => done(out));
      });
    // The listener is reached directly, so this host is not confining.
    assert.strictEqual(await verdict(), "");
    await new Promise((done) => listener.close(done));
    assert.strictEqual(await verdict(), "cdxgen-confinement-ok");
    proxy.close();
  });

  await it("refuses what the host cannot enforce, and says why", () => {
    resetConfinementProbe({ reason: CONFINEMENT_REASONS.unenforceable });
    try {
      const policy = policyWith();
      const decision = decide(policy, process.execPath, ["x/npm-cli.js", "i"]);
      assert.strictEqual(decision.result.error.code, TOOL_SKIPPED_ERROR_CODE);
      const report = buildEgressReport(policy.summary(), { policy });
      assert.strictEqual(
        report.tools[0].reason,
        process.platform === "win32"
          ? CONFINEMENT_REASONS.platform
          : otherRuntime
            ? CONFINEMENT_REASONS.runtime
            : CONFINEMENT_REASONS.unenforceable,
      );
      assert.ok(report.policy.registryOnly);
      assert.match(summaryLine(policy.summary()), /could not be confined \(/);
    } finally {
      resetConfinementProbe();
    }
  });

  await it("refuses a port that Linux cannot enforce", () => {
    const policy = policyWith({ internalRegistry: ["127.0.0.1:4873"] });
    resetConfinementProbe({});
    try {
      const decision = decide(policy, "npm", ["install"]);
      if (process.platform === "linux") {
        assert.strictEqual(
          policy.summary().tools[0].reason,
          CONFINEMENT_REASONS.ports,
        );
      } else if (process.platform === "darwin" && otherRuntime) {
        assert.strictEqual(
          policy.summary().tools[0].reason,
          CONFINEMENT_REASONS.runtime,
        );
      } else if (process.platform === "darwin") {
        assert.ok(decision.command);
        decision.finish({ status: 0 });
      }
    } finally {
      resetConfinementProbe();
    }
  });
});

/** A server that records what reaches it. */
async function recorder(port, reply) {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push(req.url);
    const { status = 200, body = "ok", type = "text/plain" } = reply(req);
    res.writeHead(status, { "content-type": type });
    res.end(body);
  });
  await new Promise((done, fail) => {
    server.once("error", fail);
    server.listen(port, "127.0.0.1", done);
  });
  return { seen, port: server.address().port, close: () => server.close() };
}

const packument = () => ({
  type: "application/json",
  body: JSON.stringify({
    name: "cdxcanary-pkg",
    "dist-tags": { latest: "1.0.0" },
    versions: {
      "1.0.0": {
        name: "cdxcanary-pkg",
        version: "1.0.0",
        dist: { tarball: "http://127.0.0.1/x.tgz", shasum: "a".repeat(40) },
      },
    },
  }),
});

/**
 * Leave the confined runs out. A job that is there to cover them sets
 * CDXGEN_REQUIRE_CONFINEMENT to have that fail.
 */
function skipRuns(reason) {
  if (process.env.CDXGEN_REQUIRE_CONFINEMENT) {
    throw new Error(`The confined runs were NOT RUN: ${reason}`);
  }
  console.log(`SKIPPED: ${reason}`);
}

// The servers run in this process, so the tools are started asynchronously.
const run = (policy, command, args, options) =>
  withPackagePolicy(policy, () => safeSpawn(command, args, options));

async function endToEnd() {
  let trusted;
  try {
    // Linux can only enforce proxy egress for ports 80 and 443.
    trusted = await recorder(process.platform === "linux" ? 80 : 0, packument);
  } catch (err) {
    skipRuns(`they need a server on port 80 here (${err.code}).`);
    return;
  }
  // Stands for the public internet: an unconfined tool reaches it through the
  // proxy variables the user has set.
  const outside = await recorder(0, packument);
  const outsideEnv = { HTTP_PROXY: `http://127.0.0.1:${outside.port}` };
  const trustedPort = trusted.port === 80 ? "" : `:${trusted.port}`;
  const policy = () =>
    policyWith({ internalRegistry: [`127.0.0.1${trustedPort}`] });
  const open = createPackagePolicy({ env: {} });

  const check = await run(
    policy(),
    "pip",
    ["fetch", `http://127.0.0.1${trustedPort}/a`],
    spawnOptions(),
  );
  if (check.error?.code === TOOL_SKIPPED_ERROR_CODE) {
    trusted.close();
    outside.close();
    skipRuns("this host cannot enforce proxy-only egress.");
    return;
  }

  await describe("a confined tool", async () => {
    await it("completes against the trusted registry, output unchanged", async () => {
      const args = ["fetch", `http://127.0.0.1${trustedPort}/b`, "7"];
      const control = await run(open, "pip", args, spawnOptions());
      const confined = await run(policy(), "pip", args, spawnOptions());
      assert.strictEqual(control.status, 7);
      assert.strictEqual(confined.status, 7);
      assert.strictEqual(confined.stdout, control.stdout);
      assert.strictEqual(confined.stderr, control.stderr);
      assert.match(confined.stdout, /^200 /);
      assert.strictEqual(trusted.seen.at(-1), "/b");
    });

    await it("is refused a public host, which the report names", async () => {
      const args = ["fetch", "http://registry.npmjs.org/cdxcanary-pkg"];
      const before = outside.seen.length;
      await run(open, "pip", args, spawnOptions(outsideEnv));
      assert.strictEqual(outside.seen.length, before + 1, "blind control");
      const confinedPolicy = policy();
      const result = await run(
        confinedPolicy,
        "pip",
        args,
        spawnOptions(outsideEnv),
      );
      assert.match(result.stdout, /^403 /);
      assert.strictEqual(outside.seen.length, before + 1);
      const report = buildEgressReport(confinedPolicy.summary(), {
        policy: confinedPolicy,
      });
      assert.deepStrictEqual(report.refused.hosts, [
        { host: "registry.npmjs.org", label: "npm", count: 1 },
      ]);
    });

    await it("only counts a refused host that is not a public registry", async () => {
      const confinedPolicy = policy();
      await run(
        confinedPolicy,
        "pip",
        ["fetch", "http://cdxcanary.attacker.invalid/"],
        spawnOptions(),
      );
      const report = buildEgressReport(confinedPolicy.summary(), {
        policy: confinedPolicy,
      });
      assert.strictEqual(report.refused.otherHosts.count, 1);
      assert.ok(!JSON.stringify(report).includes("cdxcanary"));
    });

    await it("cannot go around the proxy, nor can a shell it starts", async () => {
      for (const mode of ["direct", "nested"]) {
        const args = [mode, String(outside.port)];
        const control = await run(open, "pip", args, spawnOptions());
        assert.strictEqual(control.stdout, "connected", "blind control");
        const result = await run(policy(), "pip", args, spawnOptions());
        assert.strictEqual(result.stdout, "blocked", mode);
      }
    });

    await it("cannot connect directly to the trusted registry's port either", async () => {
      // On Linux the port is 80, so no web port is left open.
      const args = ["direct", String(trusted.port)];
      const control = await run(open, "pip", args, spawnOptions());
      assert.strictEqual(control.stdout, "connected", "blind control");
      const result = await run(policy(), "pip", args, spawnOptions());
      assert.strictEqual(result.stdout, "blocked");
    });

    await it("keeps the timeout of its caller", async () => {
      const result = await run(policy(), "pip", ["sleep"], {
        ...spawnOptions(),
        timeout: 3000,
      });
      assert.strictEqual(result.error?.code, "ETIMEDOUT");
    });

    await it("is confined when run synchronously", () => {
      const confinedPolicy = policy();
      const result = withPackagePolicy(confinedPolicy, () =>
        safeSpawnSync("pip", ["direct", String(outside.port)], spawnOptions()),
      );
      assert.strictEqual(result.stdout, "blocked");
    });
  });

  await describe("confined npm", async () => {
    const view = (registry) => [
      "view",
      "cdxcanary-pkg",
      "version",
      `--registry=${registry}`,
      "--fetch-retries=0",
    ];
    const npmOptions = (env) =>
      spawnOptions({ npm_config_cache: join(root, "cache"), ...env });

    await it("completes against a trusted registry", async () => {
      const confinedPolicy = policy();
      const result = await run(
        confinedPolicy,
        "npm",
        view(`http://127.0.0.1${trustedPort}/`),
        npmOptions(),
      );
      assert.strictEqual(result.status, 0, result.stderr);
      assert.strictEqual(result.stdout.trim(), "1.0.0");
      assert.strictEqual(confinedPolicy.summary().refused.total, 0);
    });

    await it("is refused a public registry and recorded", async () => {
      const args = view("http://registry.npmjs.org/");
      const env = { npm_config_proxy: outsideEnv.HTTP_PROXY };
      const control = await run(open, "npm", args, npmOptions(env));
      assert.strictEqual(control.stdout.trim(), "1.0.0", control.stderr);
      const before = outside.seen.length;
      const confinedPolicy = policy();
      const result = await run(confinedPolicy, "npm", args, npmOptions(env));
      assert.notStrictEqual(result.status, 0);
      assert.strictEqual(outside.seen.length, before);
      assert.ok(
        confinedPolicy.summary().refused.byHost["registry.npmjs.org"] > 0,
      );
    });
  });

  trusted.close();
  outside.close();
}

try {
  if (process.platform === "darwin" || process.platform === "linux") {
    await endToEnd();
  } else {
    console.log(
      `SKIPPED: confinement is not supported on ${process.platform}, so no tool is run there.`,
    );
  }
} finally {
  rmSync(root, { recursive: true, force: true });
}
