// Writes the OpenSSH line (ssh-dss, RFC 4253 section 6.6) of a DSA key from the
// text `openssl dsa -text -noout` prints for it: node dsa-line.mjs <text-file>
import { readFileSync } from "node:fs";

const text = readFileSync(process.argv[2], "utf8");
const number = (name) => {
  const match = new RegExp(`^${name}:\\s*\\n((?:\\s+[0-9a-f:]+\\n)+)`, "m").exec(text);
  return BigInt(`0x${match[1].replace(/[\s:]/g, "")}`);
};
const string = (bytes) => {
  const out = Buffer.alloc(4 + bytes.length);
  out.writeUInt32BE(bytes.length, 0);
  Buffer.from(bytes).copy(out, 4);
  return out;
};
const mpint = (value) => {
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let bytes = Buffer.from(hex, "hex");
  if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0]), bytes]);
  return string(bytes);
};
const blob = Buffer.concat([
  string(Buffer.from("ssh-dss")),
  mpint(number("P")),
  mpint(number("Q")),
  mpint(number("G")),
  mpint(number("pub")),
]);
console.log(`ssh-dss ${blob.toString("base64")}`);
