/**
 * A certificate authority made at start, and a certificate per server name.
 * Node.js cannot issue certificates, so this runs openssl.
 */

import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createSecureContext } from "node:tls";
import { promisify } from "node:util";

const run = promisify(execFile);

function config(subject, extensions) {
  return `[req]
prompt = no
distinguished_name = subject
x509_extensions = extensions
[subject]
CN = ${subject}
[extensions]
${extensions.join("\n")}
`;
}

/**
 * @param {string} directory An empty directory for the keys
 * @returns {{caFile: string, fallback: Function, contextFor: Function}}
 */
export function createAuthority(directory) {
  const path = (name) => join(directory, name);
  const key = (file) =>
    execFileSync("openssl", ["genrsa", "-out", path(file), "2048"], {
      stdio: "ignore",
    });
  key("ca.key");
  key("leaf.key");
  writeFileSync(
    path("ca.cnf"),
    config("cdxgen hermetic test authority", [
      "basicConstraints = critical,CA:TRUE",
      "keyUsage = critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier = hash",
    ]),
  );
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-new",
      "-key",
      path("ca.key"),
      "-days",
      "7",
      "-config",
      path("ca.cnf"),
      "-out",
      path("ca.pem"),
    ],
    { stdio: "ignore" },
  );
  const contexts = new Map();
  const issue = async (name) => {
    const id = createHash("sha256").update(name).digest("hex").slice(0, 24);
    const safeName = /^[a-z0-9_.-]+$/i.test(name) ? name : "invalid.invalid";
    const alternative = /^[\d.]+$/.test(safeName) ? "IP" : "DNS";
    writeFileSync(
      path(`${id}.cnf`),
      config("leaf", [
        "basicConstraints = critical,CA:FALSE",
        "keyUsage = critical,digitalSignature,keyEncipherment",
        "extendedKeyUsage = serverAuth",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid",
        `subjectAltName = ${alternative}:${safeName}`,
      ]),
    );
    await run("openssl", [
      "req",
      "-x509",
      "-new",
      "-CA",
      path("ca.pem"),
      "-CAkey",
      path("ca.key"),
      "-key",
      path("leaf.key"),
      "-days",
      "2",
      "-config",
      path(`${id}.cnf`),
      "-out",
      path(`${id}.pem`),
    ]);
    return {
      key: readFileSync(path("leaf.key")),
      cert: readFileSync(path(`${id}.pem`)),
    };
  };
  return {
    caFile: path("ca.pem"),
    /** The key and certificate for a client without a server name. */
    fallback: () => issue("127.0.0.1"),
    contextFor(name) {
      if (!contexts.has(name)) {
        contexts.set(name, issue(name).then(createSecureContext));
      }
      return contexts.get(name);
    },
  };
}
