/**
 * The program behind `--internal-registry-only`. `toolConfinement.js` starts
 * it in place of a package tool, so that synchronous callers can use the
 * asynchronous safer-exec API.
 *
 * `run` puts the tool under safer-exec, `probe` shows that this host really
 * blocks connections that go around the proxy, and `inner` and `probe-inner`
 * are what runs inside the sandbox. The tool's stdout, stderr and exit status
 * pass through unchanged. What the proxy refused goes to the report file.
 */

import "../core/directoryOrder.js";

import { spawnSync } from "node:child_process";
import { readdirSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import process from "node:process";

/** The path of this file, as it was started. */
const [, SELF, mode, input] = process.argv;

/** Loopback is reachable on the ports of the trusted hosts. */
const LOOPBACK = ["127.0.0.1", "::1", "localhost"];

const PROBE_MARKER = "cdxgen-confinement-ok";

/** A name that resolves nowhere, which the proxy has to refuse. */
const PROBE_HOST = "probe.invalid";

/** Grant the whole filesystem: only the network is confined. */
function grantFilesystem(exec) {
  exec.allowHidden(true);
  if (process.platform !== "linux") {
    exec.readPaths("/").writePaths("/", tmpdir());
    return;
  }
  // safer-exec leaves "/" out of a mount namespace, so each entry is named.
  const entries = readdirSync("/")
    .filter((name) => !["dev", "proc", "sys"].includes(name))
    .map((name) => `/${name}`);
  exec.readPaths("/proc", "/sys").writePaths(...entries);
}

async function createSandbox({ hosts, ports, timeout, cwd }) {
  const { SaferExec } = await import("@cdxgen/safer-exec");
  const { resolveSaferExecBinary } = await import("./traceRunner.js");
  const exec = new SaferExec();
  const binary = resolveSaferExecBinary();
  if (binary) {
    exec.binaryPath(binary);
  }
  grantFilesystem(exec);
  exec.proxyEgress().allowHosts(...hosts, ...LOOPBACK);
  if (ports.length) {
    exec.allowPorts(...ports);
  }
  // The tool gets the environment it would have had.
  for (const [name, value] of Object.entries(process.env)) {
    exec.env(name, value);
  }
  exec.allowEnvs(...Object.keys(process.env));
  if (cwd) {
    exec.workingDir(cwd);
  }
  if (timeout) {
    exec.timeout(timeout);
  }
  // The engine's audit mode reads the macOS system log after every run, which
  // takes seconds. Proxy refusals are reported without it, so it is asked for
  // here only to have them collected.
  exec.enableAudit();
  const build = exec._buildConfig?.bind(exec);
  if (build) {
    exec._buildConfig = async (...args) => {
      const built = await build(...args);
      built.config.enableAudit = false;
      return built;
    };
  }
  return exec;
}

async function run(spec) {
  const exec = await createSandbox(spec);
  const { parseEgressEntries } = await import("./traceRunner.js");
  const started = Date.now();
  const result = await exec.runPipe(
    process.execPath,
    [SELF, "inner", JSON.stringify([spec.command, spec.args])],
    {
      stdout: process.stdout,
      // The engine's own messages arrive as strings and can name hosts.
      stderr: {
        write: (chunk) => {
          if (typeof chunk !== "string") {
            process.stderr.write(chunk);
          }
        },
      },
    },
  );
  const timedOut =
    result.timedOut ||
    (result.exitCode === 124 &&
      spec.timeout > 0 &&
      Date.now() - started >= spec.timeout);
  writeFileSync(
    spec.report,
    JSON.stringify({
      timedOut,
      denied: parseEgressEntries(result.auditLog)
        .filter((entry) => entry.decision === "denied")
        .map((entry) => entry.host),
    }),
  );
  process.exitCode = result.exitCode;
}

/**
 * The proxy settings a tool inside the sandbox needs: loopback goes through
 * the proxy too, and no setting of the user's may point somewhere else.
 */
function proxyEnvironment() {
  const env = { ...process.env };
  const proxy = env.HTTPS_PROXY;
  env.NO_PROXY = "";
  env.no_proxy = "";
  delete env.ALL_PROXY;
  delete env.all_proxy;
  env.npm_config_noproxy = "";
  // npm's version check would be refused and counted against a strict run.
  env.npm_config_update_notifier = "false";
  env.npm_config_proxy = proxy;
  env.npm_config_https_proxy = proxy;
  env.YARN_HTTP_PROXY = proxy;
  env.YARN_HTTPS_PROXY = proxy;
  return env;
}

function inner([command, args]) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    env: proxyEnvironment(),
  });
  // safer-exec reports some of the signals' exit codes as success.
  const status = result.status ?? 1;
  process.exitCode = [132, 137, 153].includes(status) ? 1 : status;
  if (result.error?.code === "ENOENT") {
    process.exitCode = 127;
  }
}

async function probe(spec) {
  let direct = 0;
  const server = createServer((socket) => {
    direct++;
    socket.destroy();
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const exec = await createSandbox(spec);
  let output = "";
  await exec.runPipe(
    process.execPath,
    [SELF, "probe-inner", String(server.address().port)],
    {
      stdout: {
        write: (chunk) => {
          output += chunk;
        },
      },
      stderr: null,
    },
  );
  server.close();
  writeFileSync(
    spec.report,
    JSON.stringify({ ok: direct === 0 && output.includes(PROBE_MARKER) }),
  );
}

/** Try to go around the proxy, then ask it for a host that is not allowed. */
async function probeInner(port) {
  const reached = await new Promise((done) => {
    const socket = connect(Number(port), "127.0.0.1");
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
    socket.setTimeout(5000, () => done(true));
  });
  const proxy = new URL(process.env.HTTPS_PROXY);
  const status = await new Promise((done) => {
    const asked = request({
      host: proxy.hostname,
      port: proxy.port,
      method: "CONNECT",
      path: `${PROBE_HOST}:443`,
    });
    asked.once("connect", (response, socket) => {
      socket.destroy();
      done(response.statusCode);
    });
    asked.once("error", () => done(0));
    asked.end();
  });
  if (!reached && status === 403) {
    process.stdout.write(PROBE_MARKER);
  }
  process.exit(0);
}

if (mode === "inner") {
  inner(JSON.parse(input));
} else if (mode === "probe-inner") {
  await probeInner(input);
} else if (mode === "run" || mode === "probe") {
  // Nothing but the tool may write to the streams the caller reads.
  const silent = () => undefined;
  console.log = silent;
  console.warn = silent;
  console.error = silent;
  const spec = JSON.parse(input);
  try {
    await (mode === "run" ? run : probe)(spec);
  } catch (err) {
    writeFileSync(
      spec.report,
      JSON.stringify({
        failed:
          err?.code === "ERR_MODULE_NOT_FOUND" ? "not-installed" : "failed",
      }),
    );
    process.exitCode = 1;
  }
}
