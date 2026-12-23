/**
 * Loaded into the scanned run with `--import`. Every name lookup other than for
 * this machine is written to the log as a `dns` record and fails, so a request
 * that ignores the proxy is seen and still reaches nothing.
 */

import dns from "node:dns";
import { appendFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { isIP } from "node:net";
import process from "node:process";

const log = process.env.EGRESS_DNS_LOG;

function refuse(host) {
  if (!host || host === "localhost" || isIP(host)) {
    return undefined;
  }
  appendFileSync(log, `${JSON.stringify({ transport: "dns", host })}\n`);
  return Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), {
    code: "ENOTFOUND",
    hostname: host,
  });
}

const { lookup } = dns;
dns.lookup = (host, options, callback) => {
  const done = typeof options === "function" ? options : callback;
  const error = refuse(host);
  return error
    ? process.nextTick(done, error)
    : lookup(host, options, callback);
};
const promised = dns.promises.lookup;
dns.promises.lookup = async (host, options) => {
  const error = refuse(host);
  if (error) {
    throw error;
  }
  return promised(host, options);
};
syncBuiltinESMExports();
