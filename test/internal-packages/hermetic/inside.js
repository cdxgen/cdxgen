/**
 * Runs inside a container that has no network: makes a certificate authority,
 * starts the DNS server and the recorder, has the tools trust them, and runs
 * cdxgen as an unprivileged user. `/out/spec.json` says what to run; `run.js`
 * writes it and reads what is left in `/out`.
 */

import { execFileSync, spawn } from "node:child_process";
import {
  appendFileSync,
  chmodSync,
  cpSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { connect } from "node:net";
import { dirname, join } from "node:path";

import { createAuthority } from "./certs.js";
import { startDns } from "./dns.js";
import { startRecorder } from "./recorder.js";

const OUT = "/out";
// Not a directory called `project`, which in an sbt build is not a root.
const PROJECT = "/tmp/scan/app";
const USER = { uid: 1000, gid: 1000 };
const spec = JSON.parse(readFileSync(join(OUT, "spec.json"), "utf-8"));

/** The error of a connection to a public address, which has to be one. */
function connectError(host, port) {
  return new Promise((resolve) => {
    const socket = connect({ host, port, timeout: 3000 });
    socket.on("connect", () => resolve(undefined));
    socket.on("timeout", () => resolve("ETIMEDOUT"));
    socket.on("error", (err) => resolve(err.code));
  }).finally(() => {});
}

const isolation = [];
for (const [host, port] of [
  ["1.1.1.1", 443],
  ["8.8.8.8", 53],
]) {
  const error = await connectError(host, port);
  if (!["ENETUNREACH", "EHOSTUNREACH"].includes(error)) {
    console.error(
      `The container is not cut off: ${host}:${port} gave ${error || "a connection"}.`,
    );
    process.exit(3);
  }
  isolation.push(`${host}:${port} ${error}`);
}

const records = join(OUT, "records.jsonl");
writeFileSync(records, "");
const record = (entry) =>
  appendFileSync(records, `${JSON.stringify(entry)}\n`);

const keys = "/tmp/authority";
mkdirSync(keys, { mode: 0o700 });
const authority = createAuthority(keys);
const caFile = "/usr/local/share/ca-certificates/cdxgen-test.crt";
cpSync(authority.caFile, caFile);
execFileSync("update-ca-certificates", { stdio: "ignore" });
execFileSync(
  "keytool",
  [
    "-importcert",
    "-noprompt",
    "-cacerts",
    "-storepass",
    "changeit",
    "-alias",
    "cdxgen-test",
    "-file",
    caFile,
  ],
  { stdio: "ignore" },
);
const bundle = "/etc/ssl/certs/ca-certificates.crt";

await startDns(record);
await startRecorder({
  authority,
  record,
  catalog: { names: spec.names || [] },
});

mkdirSync(dirname(PROJECT), { recursive: true });
cpSync(spec.fixture, PROJECT, { recursive: true });
for (const file of spec.drop || []) {
  rmSync(join(PROJECT, file), { recursive: true, force: true });
}
const writeFiles = (root, files) => {
  for (const [file, content] of Object.entries(files || {})) {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), content);
  }
};
writeFiles(PROJECT, spec.write);
// Configuration of the user, such as settings.xml.
writeFiles("/home/node", spec.home);
execFileSync("chown", ["-R", `${USER.uid}:${USER.gid}`, "/home/node"]);
execFileSync("chown", ["-R", `${USER.uid}:${USER.gid}`, PROJECT]);
chmodSync(OUT, 0o777);
chmodSync(records, 0o666);
mkdirSync("/tmp/composer", { recursive: true });
writeFileSync(
  "/tmp/composer/config.json",
  JSON.stringify({ config: { cafile: bundle } }),
);
execFileSync("chown", ["-R", `${USER.uid}:${USER.gid}`, "/tmp/composer"]);

const env = {
  ...process.env,
  HOME: "/home/node",
  USER: "node",
  LOGNAME: "node",
  NODE_EXTRA_CA_CERTS: authority.caFile,
  SSL_CERT_FILE: bundle,
  REQUESTS_CA_BUNDLE: bundle,
  PIP_CERT: bundle,
  CARGO_HTTP_CAINFO: bundle,
  DENO_CERT: authority.caFile,
  COMPOSER_HOME: "/tmp/composer",
  CARGO_HOME: "/home/node/.cargo",
  GOTOOLCHAIN: "local",
  // CocoaPods stops without a UTF-8 locale.
  LANG: "C.UTF-8",
  CDXGEN_DEBUG_MODE: "debug",
  ...spec.env,
};
// The authority's directory is private; tools only need the certificate.
chmodSync(keys, 0o711);
chmodSync(authority.caFile, 0o644);

function run(command, args, { log, timeout }) {
  return new Promise((resolve) => {
    const fd = openSync(log, "a");
    const child = spawn(command, args, {
      ...USER,
      cwd: PROJECT,
      env,
      stdio: ["ignore", fd, fd],
      detached: true,
    });
    const timer = setTimeout(() => {
      appendFileSync(log, "\nhermetic: the command timed out\n");
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        // It ended on its own.
      }
    }, timeout);
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ error: err.message });
    });
    child.on("close", (status, signal) => {
      clearTimeout(timer);
      resolve({ status, signal });
    });
  });
}

// The recorder has to be seen from the tools' side before anything counts.
const probe = await run("curl", ["-fsS", "-o", "/dev/null", "-w", "%{http_code}", "https://probe.example.com/"], {
  log: join(OUT, "probe.log"),
  timeout: 15000,
});
const seen = readFileSync(records, "utf-8");
if (!seen.includes('"transport":"dns"') || !seen.includes('"transport":"http"')) {
  console.error("The recorder did not see its own probe.", probe);
  process.exit(3);
}
writeFileSync(records, "");

const fill = (value) =>
  value.replaceAll("{project}", PROJECT).replaceAll("{out}", OUT);
const results = [];
for (const command of spec.commands) {
  const [name, ...args] = command.map(fill);
  results.push(
    await run(name, args, {
      log: join(OUT, "cdxgen.log"),
      timeout: spec.timeout || 600000,
    }),
  );
}
writeFileSync(
  join(OUT, "result.json"),
  JSON.stringify({ isolation, results }),
);
process.exit(0);
