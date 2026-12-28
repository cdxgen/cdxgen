/**
 * A recording forward proxy, and a runner that scans a fixture twice through
 * it: once protected and once as the control. The proxy terminates TLS with an
 * authority made for the run, answers from the fixture's recorded responses
 * and 404 otherwise, and never connects anywhere itself.
 */

import { spawn } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import process from "node:process";
import { createSecureContext, TLSSocket } from "node:tls";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";

import { createAuthority } from "./authority.js";

const BIN = fileURLToPath(new URL("../../bin/", import.meta.url));
const PRELOAD = new URL("./preload.js", import.meta.url).href;
export const FIXTURES = fileURLToPath(
  new URL("../data/internal-packages/", import.meta.url),
);

const BODY_LIMIT = 256 * 1024;
const RUN_TIMEOUT_MS = 120_000;
// The recorder shares its process with the tests. On a busy machine it can take
// longer to answer than the default of 15 seconds, and a lookup that was
// given up before it arrived is missing from the records.
const REQUEST_TIMEOUT_MS = 60_000;

/** Files of a fixture that describe it and are not part of the project. */
const DESCRIPTION_FILES = ["README.md", "expect.json", "responses.json"];

function responseKey(host, path) {
  const pathname = path.split("?")[0];
  try {
    return `${host}${decodeURIComponent(pathname)}`.toLowerCase();
  } catch {
    return `${host}${pathname}`.toLowerCase();
  }
}

/**
 * Which transport made a request: cdxrs names itself in its user agent, and
 * everything else in a scan goes through undici.
 */
function clientOf(headers) {
  return /cdxrs/i.test(headers["user-agent"] || "") ? "cdxrs" : "undici";
}

/**
 * Start a recording proxy on a free local port.
 *
 * @param {{responses?: {url: string, status?: number, body: *}[]}} [options]
 * @returns {Promise<{url: string, port: number, ca: string, records: Object[],
 *   close: () => Promise<void>}>}
 */
export async function startRecorder({ responses = [] } = {}) {
  const answers = new Map(
    responses.map((response) => {
      const url = new URL(response.url);
      return [responseKey(url.hostname, url.pathname), response];
    }),
  );
  const authority = createAuthority();
  const records = [];
  const sockets = new Set();
  const tunnels = new WeakMap();

  function handle(request, response) {
    const tunnel = tunnels.get(request.socket);
    let { url } = request;
    let host = tunnel?.host;
    let port = tunnel?.port;
    if (!tunnel) {
      // A plain request through the proxy, or one sent to the recorder itself
      // as if it were a container daemon.
      const target = new URL(url, `http://${request.headers.host}`);
      host = target.hostname;
      port = Number(target.port || 80);
      url = `${target.pathname}${target.search}`;
    }
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      if (size < BODY_LIMIT) {
        chunks.push(chunk);
      }
      size += chunk.length;
    });
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      records.push({
        transport: "http",
        client: clientOf(request.headers),
        host,
        port,
        method: request.method,
        path: url,
        headers: request.headers,
        ...(body.length ? { body: body.toString("base64") } : {}),
      });
      // A container daemon is asked whether it is there before it is used.
      if (!tunnel && url === "/_ping") {
        response.end("OK");
        return;
      }
      const answer = answers.get(responseKey(host, url));
      response.writeHead(answer ? (answer.status ?? 200) : 404, {
        "content-type": "application/json",
      });
      response.end(answer ? JSON.stringify(answer.body) : "{}");
    });
  }

  const inner = createServer(handle);
  const proxy = createServer(handle);
  proxy.on("connect", (request, socket) => {
    const separator = request.url.lastIndexOf(":");
    const host = request.url.slice(0, separator).replace(/^\[|\]$/g, "");
    const port = Number(request.url.slice(separator + 1));
    records.push({ transport: "tls", host, port });
    socket.on("error", () => socket.destroy());
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const context = (name) => createSecureContext(authority.issue(name));
    const secure = new TLSSocket(socket, {
      isServer: true,
      ALPNProtocols: ["http/1.1"],
      secureContext: context(host),
      SNICallback: (name, done) => done(null, context(name)),
    });
    secure.on("error", () => secure.destroy());
    tunnels.set(secure, { host, port });
    inner.emit("connection", secure);
  });
  proxy.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise((done) => proxy.listen(0, "127.0.0.1", done));
  const { port } = proxy.address();
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    ca: authority.ca,
    records,
    async close() {
      inner.closeAllConnections();
      for (const socket of sockets) {
        socket.destroy();
      }
      await new Promise((done) => proxy.close(done));
    },
  };
}

/** A zip archive of the files of a directory, stored uncompressed. */
function zipDirectory(dir) {
  const files = readdirSync(dir, { recursive: true }).filter((file) =>
    statSync(join(dir, file)).isFile(),
  );
  const entries = [];
  const directory = [];
  let offset = 0;
  for (const file of files.sort()) {
    const name = Buffer.from(
      relative(dir, join(dir, file)).split(sep).join("/"),
    );
    const data = readFileSync(join(dir, file));
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc32(data), 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    local.copy(central, 6, 4, 30);
    central.writeUInt32LE(offset, 42);
    entries.push(local, name, data);
    directory.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const size = directory.reduce((total, part) => total + part.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(size, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...entries, ...directory, end]);
}

/**
 * @param {string} id A fixture, such as `npm/pnpm-lock`
 * @returns {Object} Its expect.json, with `id`, `dir` and `responses`
 */
export function readFixture(id) {
  const dir = resolve(FIXTURES, id);
  const read = (name) => JSON.parse(readFileSync(join(dir, name), "utf-8"));
  return {
    ...read("expect.json"),
    id,
    dir,
    responses: existsSync(join(dir, "responses.json"))
      ? read("responses.json")
      : [],
  };
}

/** Copy the project of a fixture, and build the archives it asks for. */
function materialize(fixture, target, removes) {
  cpSync(fixture.dir, target, {
    recursive: true,
    filter: (source) =>
      !DESCRIPTION_FILES.includes(relative(fixture.dir, source)),
  });
  for (const [jar, from] of Object.entries(fixture.jars || {})) {
    writeFileSync(join(target, jar), zipDirectory(join(target, from)));
    rmSync(join(target, from), { recursive: true });
  }
  for (const file of removes) {
    rmSync(join(target, file), { force: true });
  }
}

/**
 * The environment of a run. Only what a process needs to start is taken over,
 * so no token, proxy or registry setting of this machine reaches the run.
 */
function childEnvironment(root, recorder, transport) {
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) =>
      /^(SystemRoot|SystemDrive|windir|ComSpec|PATHEXT|TEMP|TMP|TMPDIR|NUMBER_OF_PROCESSORS)$/i.test(
        name,
      ),
    ),
  );
  const home = join(root, "home");
  const bin = join(root, "bin");
  const ca = join(root, "authority.pem");
  mkdirSync(home, { recursive: true });
  mkdirSync(bin, { recursive: true });
  writeFileSync(ca, recorder.ca);
  return {
    ...inherited,
    // Without the package tools every name comes from the files.
    PATH: bin,
    HOME: home,
    USERPROFILE: home,
    APPDATA: home,
    LOCALAPPDATA: home,
    HTTP_PROXY: recorder.url,
    HTTPS_PROXY: recorder.url,
    http_proxy: recorder.url,
    https_proxy: recorder.url,
    NODE_USE_ENV_PROXY: "1",
    NODE_EXTRA_CA_CERTS: ca,
    CDXRS_EXTRA_CA_FILE: ca,
    SSL_CERT_FILE: ca,
    DOCKER_HOST: `http://127.0.0.1:${recorder.port}`,
    EGRESS_DNS_LOG: join(root, "dns.jsonl"),
    CDXGEN_NO_CACHE: "true",
    CDXGEN_HTTP_TIMEOUT_MS: String(REQUEST_TIMEOUT_MS),
    ...(transport === "cdxrs"
      ? // An operator's choice of binary is the one thing taken over.
        { ...(process.env.CDXRS_CMD && { CDXRS_CMD: process.env.CDXRS_CMD }) }
      : { CDXGEN_NO_RUST: "true" }),
  };
}

function readOptional(path) {
  return existsSync(path) ? readFileSync(path, "utf-8") : "";
}

/**
 * Run one of the cdxgen commands through a new recorder, in a directory of its
 * own that is removed afterwards.
 *
 * @param {Object} options
 * @param {string} [options.script] The command, under `bin/`
 * @param {(root: string) => string[]} options.args Its arguments, given the
 *   directory, which may be written to first
 * @param {Object[]} [options.responses] Recorded responses
 * @param {"undici"|"cdxrs"} [options.transport]
 * @param {Object} [options.env] More environment variables
 * @param {(root: string) => Object} [options.collect] What to read back
 * @returns {Promise<{records: Object[], exitCode: number|null,
 *   output: string}>} With the fields of `collect`
 */
export async function runRecorded({
  script = "cdxgen.js",
  args,
  responses = [],
  transport = "undici",
  env = {},
  collect = () => ({}),
}) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-recorder-"));
  const recorder = await startRecorder({ responses });
  try {
    const childEnv = {
      ...childEnvironment(root, recorder, transport),
      ...env,
    };
    const child = spawn(
      process.execPath,
      ["--import", PRELOAD, join(BIN, script), ...args(root)],
      {
        cwd: root,
        env: childEnv,
        stdio: ["ignore", "pipe", "pipe"],
        timeout: RUN_TIMEOUT_MS,
      },
    );
    const output = [];
    child.stdout.on("data", (chunk) => output.push(chunk));
    child.stderr.on("data", (chunk) => output.push(chunk));
    const exitCode = await new Promise((done) => child.on("close", done));
    const lookups = readOptional(childEnv.EGRESS_DNS_LOG)
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line));
    return {
      records: [...recorder.records, ...lookups],
      exitCode,
      output: Buffer.concat(output).toString("utf-8"),
      ...collect(root),
    };
  } finally {
    await recorder.close();
    rmSync(root, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 100,
    });
  }
}

/**
 * Scan a fixture once through a new recorder.
 *
 * @param {Object} fixture As `readFixture` returns it
 * @param {Object} [options]
 * @param {boolean} [options.guarded] Protect the run with the fixture's
 *   patterns, trusted hosts and detection sources
 * @param {"undici"|"cdxrs"} [options.transport]
 * @param {string[]} [options.args] More cdxgen arguments
 * @param {string[]} [options.guardedArgs] More arguments of a protected run
 * @param {Object} [options.env] More environment variables
 * @param {string} [options.target] What to scan instead of the project
 * @returns {Promise<{records: Object[], exitCode: number|null, output: string,
 *   bomText: string, bom: Object|undefined, reportText: string,
 *   report: Object|undefined}>}
 */
export async function runScan(
  fixture,
  {
    guarded = false,
    transport = "undici",
    args = [],
    guardedArgs = [],
    env = {},
    target,
  } = {},
) {
  const files = (root) => ({
    project: join(root, "project"),
    bom: join(root, "bom.json"),
    report: join(root, "egress.json"),
  });
  return runRecorded({
    responses: fixture.responses,
    transport,
    env: {
      FETCH_LICENSE: "true",
      // These are detection sources, which the control goes without.
      ...(guarded ? fixture.env : {}),
      ...env,
    },
    args: (root) => {
      const { project, bom, report } = files(root);
      materialize(
        fixture,
        project,
        guarded ? [] : (fixture.controlRemoves ?? []),
      );
      const protection = guarded
        ? [
            ...fixture.patterns.flatMap((pattern) => [
              "--internal-package-prefix",
              pattern,
            ]),
            ...fixture.trustedHosts.flatMap((host) => [
              "--internal-registry",
              host,
            ]),
            "--egress-report",
            report,
            ...guardedArgs,
          ]
        : ["--no-internal-package-detect"];
      return [
        ...fixture.projectType.flatMap((type) => ["-t", type]),
        ...(fixture.args ?? []).filter((arg) => arg !== "--install-deps"),
        "--no-install-deps",
        "-o",
        bom,
        ...args,
        ...protection,
        "--",
        target ?? fixture.target ?? project,
      ];
    },
    collect: (root) => {
      const bomText = readOptional(files(root).bom);
      const reportText = readOptional(files(root).report);
      return {
        bomText,
        bom: bomText ? JSON.parse(bomText) : undefined,
        reportText,
        report: reportText ? JSON.parse(reportText) : undefined,
      };
    },
  });
}

/**
 * Scan a fixture protected and as the control, and hand both runs to `fn`.
 *
 * @param {string|Object} fixture A fixture id or `readFixture`'s result
 * @param {Parameters<typeof runScan>[1]} options
 * @param {(runs: {fixture: Object, protected: Object, control: Object}) => *} fn
 * @returns {Promise<*>} What `fn` returns
 */
export async function withEgressRecorder(fixture, options, fn) {
  const loaded = typeof fixture === "string" ? readFixture(fixture) : fixture;
  const guarded = await runScan(loaded, { ...options, guarded: true });
  const control = await runScan(loaded, { ...options, guarded: false });
  return fn({ fixture: loaded, protected: guarded, control });
}
