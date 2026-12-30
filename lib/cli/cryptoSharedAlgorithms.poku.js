// End-to-end checks, through bin/cdxgen.js, of an algorithm that several
// files share: calls in the source, a certificate or public key beside them,
// and a server configuration that names it (issue 5295). Each finding has to
// stay on the one component they have in common.

import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

const BIN = resolve("bin", "cdxgen.js");
const DATA = resolve("test", "data");
const CERTIFICATE = join(DATA, "x509-signature-names", "ed25519.crt");
const PUBLIC_KEY = join(DATA, "jsf", "ed25519-public.pem");

const SIGN = `const jose = require("jose");
exports.a = (p, k) => new jose.SignJWT(p).setProtectedHeader({ alg: "EdDSA" }).sign(k);
exports.b = (p, k) => new jose.SignJWT(p).setProtectedHeader({ alg: "EdDSA" }).sign(k);
`;

// The BOM of a project made of `files` (path to content) and `copies` (path
// to the file to copy).
function scan(files, copies = {}, args = []) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-shared-alg-"));
  try {
    const project = join(dir, "project");
    for (const [file, write] of [
      ...Object.entries(files).map(([file, text]) => [
        file,
        (target) => writeFileSync(target, text),
      ]),
      ...Object.entries(copies).map(([file, source]) => [
        file,
        (target) => copyFileSync(source, target),
      ]),
    ]) {
      mkdirSync(dirname(join(project, file)), { recursive: true });
      write(join(project, file));
    }
    const output = join(dir, "bom.json");
    const result = spawnSync(
      process.execPath,
      [
        BIN,
        "-t",
        "js",
        "--include-crypto",
        "--no-install-deps",
        "--spec-version",
        "1.7",
        ...args,
        "-o",
        output,
        project,
      ],
      { encoding: "utf-8", cwd: dir },
    );
    assert.strictEqual(result.status, 0, result.stderr);
    return JSON.parse(readFileSync(output, "utf-8"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const algorithm = (bom, name) =>
  bom.components.find(
    (component) =>
      component.cryptoProperties?.assetType === "algorithm" &&
      component.name === name,
  );
const valuesOf = (subject, name) =>
  (subject.properties || [])
    .filter((property) => property.name === name)
    .map(({ value }) => value);

describe("an algorithm that several files share", () => {
  it("keeps every call when a certificate or a public key names it too", () => {
    const files = { "a.js": SIGN, "b.js": SIGN, "c.js": SIGN };
    const alone = algorithm(scan(files), "Ed25519");
    const places = valuesOf(alone, "cdx:crypto:sourceLocation");
    assert.strictEqual(places.length, 6);
    for (const [file, source] of [
      ["z.crt", CERTIFICATE],
      ["z.pem", PUBLIC_KEY],
    ]) {
      const bom = scan(files, { [file]: source });
      const shared = algorithm(bom, "Ed25519");
      assert.deepStrictEqual(
        valuesOf(shared, "cdx:crypto:sourceLocation"),
        places,
        file,
      );
      assert.deepStrictEqual(
        valuesOf(shared, "internal:SrcFile").filter((name) => name !== file),
        ["a.js", "b.js", "c.js"],
      );
      assert.deepStrictEqual(
        shared.evidence.occurrences.map(({ location }) => location),
        ["a.js", "a.js", "b.js", "b.js", "c.js", "c.js", file],
      );
      // The files the BOM says its components come from.
      const [sources] = valuesOf(bom.metadata, "cdx:bom:componentSrcFiles");
      for (const name of ["a.js", "b.js", "c.js"]) {
        assert.ok(sources.includes(name), `${file}: ${sources}`);
      }
    }
  });

  it("does not call an algorithm test-only when a certificate outside the tests uses it", () => {
    const files = { "tap/sign.js": SIGN };
    const testOnly = (bom) =>
      valuesOf(algorithm(bom, "Ed25519"), "cdx:crypto:testOnly");
    assert.deepStrictEqual(testOnly(scan(files)), ["true"]);
    assert.deepStrictEqual(
      testOnly(scan(files, { "tap/z.crt": CERTIFICATE })),
      ["true"],
    );
    assert.deepStrictEqual(testOnly(scan(files, { "z.crt": CERTIFICATE })), []);
  });

  it("keeps the calls and the configuration that name one cipher apart from its composite", () => {
    const encrypt = `const jose = require("jose");
exports.e = (p, k) => new jose.CompactEncrypt(p).setProtectedHeader({ alg: "dir", enc: "A256CBC-HS512" }).encrypt(k);
`;
    const files = {
      "package.json": '{"name":"app","version":"1.0.0"}',
      "jwe.js": encrypt,
    };
    const composite = (bom) =>
      valuesOf(algorithm(bom, "AES-256-CBC"), "cdx:crypto:composite");
    assert.deepStrictEqual(composite(scan(files)), ["A256CBC-HS512"]);
    const bom = scan({
      ...files,
      "etc/ssh/sshd_config": "Ciphers aes256-cbc\n",
    });
    // The SSH server runs the CBC cipher without the HMAC of the composite.
    assert.deepStrictEqual(composite(bom), []);
    const cipher = algorithm(bom, "AES-256-CBC");
    assert.deepStrictEqual(
      valuesOf(cipher, "cdx:crypto:sourceLocation").map((place) =>
        place.replaceAll("\\", "/").replace(/:.*/, ""),
      ),
      ["etc/ssh/sshd_config", "jwe.js"],
    );
    // The code of the project uses the cipher, whatever the server does.
    assert.ok(
      bom.dependencies
        .find(({ ref }) => ref === bom.metadata.component["bom-ref"])
        .provides.includes(cipher["bom-ref"]),
    );
  });

  it("keeps the identity evidence of the calls beside a certificate", () => {
    const bom = scan({ "a.js": SIGN }, { "z.crt": CERTIFICATE }, [
      "--evidence",
    ]);
    const [identity] = algorithm(bom, "Ed25519").evidence.identity;
    assert.deepStrictEqual(
      identity.methods.map(({ value }) => value),
      ["a.js#2", "a.js#3"],
    );
  });
});
