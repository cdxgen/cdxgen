/**
 * A throwaway certificate authority for the recording proxy. Keys are made at
 * run time and never stored. Node.js cannot issue X.509 certificates and
 * `openssl` is not on every runner, so the few DER structures are written here.
 */

import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { isIP } from "node:net";

function der(tag, ...contents) {
  const body = Buffer.concat(contents);
  const length = [];
  for (let rest = body.length; rest > 0; rest >>= 8) {
    length.unshift(rest & 0xff);
  }
  const header =
    body.length < 128 ? [body.length] : [0x80 | length.length, ...length];
  return Buffer.concat([Buffer.from([tag, ...header]), body]);
}

const sequence = (...items) => der(0x30, ...items);
const bytes = (...values) => Buffer.from(values);
const octets = (content) => der(0x04, content);
const oid = (...encoded) => der(0x06, bytes(...encoded));
const TRUE = der(0x01, bytes(0xff));
const ECDSA_SHA256 = sequence(
  oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02),
);

const commonName = (name) =>
  sequence(
    der(0x31, sequence(oid(0x55, 0x04, 0x03), der(0x0c, Buffer.from(name)))),
  );

const utcTime = (date) =>
  der(
    0x17,
    Buffer.from(`${date.toISOString().replace(/\D/g, "").slice(2, 14)}Z`),
  );

const extension = (id, value, critical = false) =>
  sequence(id, ...(critical ? [TRUE] : []), octets(value));

function certificate({ subject, issuer, publicKey, signer, extensions }) {
  const now = Date.now();
  const serial = randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x40;
  const body = sequence(
    der(0xa0, der(0x02, bytes(2))),
    der(0x02, serial),
    ECDSA_SHA256,
    commonName(issuer),
    sequence(
      utcTime(new Date(now - 86_400_000)),
      utcTime(new Date(now + 2 * 86_400_000)),
    ),
    commonName(subject),
    publicKey.export({ type: "spki", format: "der" }),
    der(0xa3, sequence(...extensions)),
  );
  const signature = sign("sha256", body, signer);
  const encoded = sequence(
    body,
    ECDSA_SHA256,
    der(0x03, bytes(0), signature),
  ).toString("base64");
  return `-----BEGIN CERTIFICATE-----\n${encoded.match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
}

function altName(host) {
  if (isIP(host) === 4) {
    return der(0x87, bytes(...host.split(".").map(Number)));
  }
  return der(0x82, Buffer.from(host));
}

/**
 * @returns {{ca: string, issue: (host: string) => {cert: string, key: string}}}
 *   The authority's certificate in PEM, and a maker of server certificates
 */
export function createAuthority() {
  const issuer = "egress recorder authority";
  const root = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ca = certificate({
    subject: issuer,
    issuer,
    publicKey: root.publicKey,
    signer: root.privateKey,
    extensions: [
      extension(oid(0x55, 0x1d, 0x13), sequence(TRUE), true),
      // keyCertSign and cRLSign
      extension(oid(0x55, 0x1d, 0x0f), der(0x03, bytes(1, 0x06)), true),
    ],
  });
  const leaf = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const key = leaf.privateKey.export({ type: "pkcs8", format: "pem" });
  const issued = new Map();
  return {
    ca,
    issue(host) {
      let cert = issued.get(host);
      if (!cert) {
        cert = certificate({
          subject: host.slice(0, 64),
          issuer,
          publicKey: leaf.publicKey,
          signer: root.privateKey,
          extensions: [
            extension(oid(0x55, 0x1d, 0x11), sequence(altName(host))),
            // serverAuth
            extension(
              oid(0x55, 0x1d, 0x25),
              sequence(oid(0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01)),
            ),
          ],
        });
        issued.set(host, cert);
      }
      return { cert, key };
    },
  };
}
