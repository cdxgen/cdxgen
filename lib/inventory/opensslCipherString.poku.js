import { spawnSync } from "node:child_process";

import { assert, describe, it } from "poku";

import { applyCipherString } from "./opensslCipherString.js";
import { cipherListEntries } from "./tlsGroupConfig.js";

const openssl = (args) => {
  const result = spawnSync("openssl", ["ciphers", ...args], {
    encoding: "utf-8",
  });
  return result.status === 0 ? result.stdout : "";
};
const suiteNames = (output) =>
  output
    .split("\n")
    .map((line) => line.trim().split(/\s+/)[0])
    .filter(Boolean);
// The suites this openssl builds at all. A build without 3DES or RC4, or a
// LibreSSL, cannot answer for the suites it leaves out.
const built = new Set(
  suiteNames(openssl(["-v", "ALL:COMPLEMENTOFALL:eNULL:@SECLEVEL=0"])),
);
// LibreSSL and OpenSSL 1.1 read some keywords and levels differently.
const isOpenssl =
  /^OpenSSL [34]\./.test(
    spawnSync("openssl", ["version"], { encoding: "utf-8" }).stdout || "",
  ) && built.size > 0;

const A = "ECDHE-RSA-AES128-GCM-SHA256";
const B = "ECDHE-ECDSA-AES256-GCM-SHA384";
const C = "AES128-SHA";
const D = "DHE-RSA-AES256-SHA256";
const E = "ECDHE-RSA-CHACHA20-POLY1305";
const F = "ADH-AES128-SHA";
const G = "NULL-SHA256";
const H = "AES256-GCM-SHA384";
const ALL = [A, B, C, D, E, F, G, H].join(":");

const STRINGS = [
  ALL,
  `${ALL}:!SHA1`,
  `${ALL}:!SHA`,
  `${ALL}:!SHA256`,
  `${ALL}:!SHA384`,
  `${ALL}:!RSA`,
  `${ALL}:!kRSA`,
  `${ALL}:!aRSA`,
  `${ALL}:!AES128`,
  `${ALL}:!AES256`,
  `${ALL}:!AES`,
  `${ALL}:!AESGCM`,
  `${ALL}:!CHACHA20`,
  `${ALL}:!aNULL`,
  `${ALL}:!eNULL`,
  `${ALL}:!ECDHE`,
  `${ALL}:!DHE`,
  `${ALL}:!ECDSA`,
  `${ALL}:!DH`,
  `${ALL}:!HIGH`,
  `${ALL}:!MEDIUM`,
  `${ALL}:-AESGCM`,
  `${ALL}:-AESGCM:${A}`,
  `${ALL}:!AESGCM:${A}`,
  `${ALL}:-AES128:HIGH`,
  `${ALL}:!AES128:HIGH`,
  `${ALL}:+AES128`,
  `${ALL}:+SHA1:+AESGCM`,
  `${ALL}:!ECDHE+AESGCM`,
  `${ALL}:!kRSA+AES128`,
  `${ALL}:@STRENGTH`,
  `${ALL}:@SECLEVEL=0`,
  `${ALL}:@SECLEVEL=1`,
  `${ALL}:@SECLEVEL=2`,
  `${ALL}:@SECLEVEL=3`,
  `${ALL}:@SECLEVEL=4`,
  `${ALL}:@SECLEVEL=5`,
  `${C}:!SHA1`,
  `${C}:!RSA:${A}`,
  `!SHA1:${C}:${A}`,
  `HIGH:-SHA1:${C}:${A}`,
  `${A}:${C}:-${C}:${C}`,
  `${A}:${C}:!${C}:${C}`,
  `${A}:${C}:+${A}`,
  `HIGH:!aNULL:${C}`,
  `${C}:${H}:!TLSv1.2`,
  `${C},${H};${A} !kRSA`,
];

describe("applyCipherString()", () => {
  it("removes a named suite a rule covers", () => {
    assert.deepStrictEqual(applyCipherString(`${C}:!SHA1`).selected, []);
    assert.deepStrictEqual(cipherListEntries(`${C}:!SHA1`), []);
    assert.deepStrictEqual(cipherListEntries(`HIGH:${C}:!kRSA`), ["HIGH"]);
    assert.deepStrictEqual(cipherListEntries("HIGH:!aNULL"), ["HIGH"]);
    assert.deepStrictEqual(applyCipherString("HIGH:!aNULL").named, []);
  });

  it("leaves TLS 1.3 suites to their own configuration", () => {
    assert.deepStrictEqual(
      cipherListEntries("TLS_AES_128_GCM_SHA256:!AES128:!SHA256:@SECLEVEL=5"),
      ["TLS_AES_128_GCM_SHA256"],
    );
  });

  it("agrees with openssl ciphers on the named suites", () => {
    if (!isOpenssl) {
      console.log("Skipped: no OpenSSL 3 or later to compare with.");
      return;
    }
    assert.ok(STRINGS.length >= 40);
    for (const value of STRINGS) {
      const { named, selected } = applyCipherString(value);
      // `ciphers -v` lists every suite of a string; `-s` applies the level.
      const level = value.includes("@SECLEVEL") ? ["-s", "-psk", "-srp"] : [];
      const expected = suiteNames(openssl([...level, "-v", value])).filter(
        (name) => named.includes(name),
      );
      assert.deepStrictEqual(
        selected.filter((name) => built.has(name)),
        expected,
        value,
      );
    }
  });
});
