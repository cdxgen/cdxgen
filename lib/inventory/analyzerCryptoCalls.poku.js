import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { analyzeJsCryptoSource, detectJsCryptoInventory } from "./analyzer.js";

const analyze = (source) => analyzeJsCryptoSource(source);
// One line per record: name, operation and what else the record states.
const summaries = (records) =>
  records.map((record) =>
    [
      record.name,
      record.role === "algorithm" ? undefined : record.role,
      record.operation,
      record.scheme,
      record.namedCurve,
      record.modulusLength,
    ]
      .filter((part) => part !== undefined)
      .join(" "),
  );
const found = (source) => summaries(analyze(source).algorithms).sort();
const expectRecords = (source, expected) =>
  assert.deepStrictEqual(found(source), [...expected].sort(), source);
const expectNothing = (source) => expectRecords(source, []);

describe("createHmac with a digest that is no plain literal", () => {
  const hmac = (body) =>
    analyze(`const { createHmac } = require("node:crypto");\n${body}`)
      .algorithms;

  it("records every digest of a branch as an HMAC", () => {
    const records = hmac(`createHmac(flag ? "sha1" : "sha256", key);`);
    assert.deepStrictEqual(records.map((record) => record.name).sort(), [
      "sha1",
      "sha256",
    ]);
    assert.ok(records.every((record) => record.scheme === "hmac"));
  });

  it("records the digest a caller passes as an HMAC", () => {
    const records = hmac(
      `function mac(alg) { return createHmac(alg, key); }\nmac("sha512");`,
    );
    assert.deepStrictEqual(
      records.map((record) => [record.name, record.scheme]),
      [["sha512", "hmac"]],
    );
  });

  it("records plain HMAC when the file never states the digest", () => {
    assert.deepStrictEqual(
      hmac("createHmac(process.argv[2], key);").map((record) => record.name),
      ["HMAC"],
    );
  });
});

describe("JOSE table entries built by a helper", () => {
  const table = (entries) => `
    function rsa(bits, saltLength) {
      const name = saltLength ? "RSA-PSS" : "RSASSA-PKCS1-v1_5";
      const subtle = { name, hash: \`SHA-\${bits}\` };
      return { subtle, signing: saltLength ? { ...subtle, saltLength } : subtle };
    }
    export const JWS = { ${entries} };`;
  const names = (source) =>
    analyze(source)
      .algorithms.filter((record) => record.role === "algorithm")
      .map((record) => record.name);

  it("keeps only the scheme the label selects", () => {
    const rs = names(table("RS256: rsa(256)"));
    assert.ok(rs.includes("RSASSA-PKCS1-v1_5"));
    assert.ok(!rs.includes("RSA-PSS"));
    const ps = names(table("PS256: rsa(256, 32)"));
    assert.ok(ps.includes("RSA-PSS"));
    assert.ok(!ps.includes("RSASSA-PKCS1-v1_5"));
  });

  it("keeps X25519 beside ECDH for ECDH-ES", () => {
    const records = names(`
      const curve = (x) => x;
      export const JWE = {
        "ECDH-ES": { subtle: { name: flag ? "ECDH" : "X25519" } },
      };`);
    assert.ok(records.includes("ECDH"));
    assert.ok(records.includes("X25519"));
  });
});

describe("Node.js crypto.hash and crypto.argon2", () => {
  it("reads every import form", () => {
    expectRecords(`const c = require("crypto"); c.hash("sha256", d);`, [
      "sha256 digest",
    ]);
    expectRecords(`import { hash as h } from "node:crypto"; h("sha1", d);`, [
      "sha1 digest",
    ]);
    expectRecords(
      `const { argon2Sync } = require("node:crypto"); argon2Sync("argon2i", p);`,
      ["Argon2i keyderive"],
    );
    expectRecords(
      `import crypto from "node:crypto";
       import { promisify } from "node:util";
       const argon = promisify(crypto.argon2); await argon("argon2id", p);`,
      ["Argon2id keyderive"],
    );
  });

  it("records plain Argon2 for a variant it cannot read", () => {
    expectRecords(
      `const c = require("crypto"); c.argon2(options.variant, p, cb);`,
      ["Argon2 keyderive"],
    );
  });

  it("leaves other hash and argon2 names alone", () => {
    expectNothing(`const store = { hash() {} }; store.hash("sha256", d);`);
    expectNothing(`const c = require("crypto");
      function f(c) { c.hash("sha256", d); c.argon2Sync("argon2id", p); }`);
    expectNothing(`crypto.hash("sha256", d); hash("md5", d);`);
  });
});

describe("library calls", () => {
  it("reads password hashing", () => {
    expectRecords(`const bcrypt = require("bcrypt"); bcrypt.hashSync(p, 10);`, [
      "bcrypt keyderive",
    ]);
    expectRecords(`import { compare as same } from "bcryptjs"; same(p, h);`, [
      "bcrypt keyderive",
    ]);
    expectRecords(
      `import argon2 from "argon2";
       argon2.hash(p); argon2.hash(p, { type: argon2.argon2i }); argon2.verify(h, p);`,
      ["Argon2id keyderive", "Argon2i keyderive", "Argon2 keyderive"],
    );
    expectRecords(`import { hash } from "argon2"; hash(p, options);`, [
      "Argon2 keyderive",
    ]);
    expectRecords(
      `import { hash, Algorithm } from "@node-rs/argon2";
       hash(p, { algorithm: Algorithm.Argon2d });`,
      ["Argon2d keyderive"],
    );
    expectRecords(
      `const { verify } = require("@node-rs/bcrypt"); verify(p, h);`,
      ["bcrypt keyderive"],
    );
  });

  it("reads crypto-js, its subpaths and its mode option", () => {
    expectRecords(
      `import CryptoJS from "crypto-js";
       CryptoJS.AES.encrypt(m, k);
       CryptoJS.AES.decrypt(c, k, { mode: CryptoJS.mode.ECB });
       CryptoJS.TripleDES.encrypt(m, k, config);
       CryptoJS.SHA3(m);
       CryptoJS.HmacSHA1(m, k);`,
      [
        "AES-CBC encrypt",
        "AES-ECB decrypt",
        "TripleDES encrypt",
        "Keccak-512 digest",
        "SHA-1 tag hmac",
      ],
    );
    expectRecords(
      `const AES = require("crypto-js/aes"); const sha = require("crypto-js/sha256.js");
       AES.encrypt(m, k); sha(m);`,
      ["AES-CBC encrypt", "SHA-256 digest"],
    );
    expectRecords(
      `import PBKDF2 from "crypto-js/pbkdf2";
       import CryptoJS from "crypto-js";
       PBKDF2(p, s, { hasher: CryptoJS.algo.SHA512 });`,
      ["PBKDF2 keyderive", "SHA-512 hash"],
    );
  });

  it("reads node-forge", () => {
    expectRecords(
      `const forge = require("node-forge");
       forge.md.sha256.create();
       const mac = forge.hmac.create(); mac.start("sha1", key);
       forge.cipher.createCipher("AES-GCM", key);
       forge.cipher.createDecipher(name, key);
       forge.pki.rsa.generateKeyPair({ bits: 2048 });
       forge.pkcs5.pbkdf2(p, s, 1000, 32);
       forge.pkcs5.pbkdf2(p, s, 1000, 32, forge.md.sha384.create());`,
      [
        "SHA-256 digest",
        "SHA-1 tag hmac",
        "AES-GCM encrypt",
        "rsa key-type keygen 2048",
        "PBKDF2 keyderive",
        "PBKDF2 keyderive",
        "SHA-1 hash",
        "SHA-384 hash",
        "SHA-384 digest",
      ],
    );
  });

  it("reads tweetnacl", () => {
    expectRecords(
      `import nacl from "tweetnacl";
       nacl.box.keyPair(); nacl.sign.detached(m, k); nacl.secretbox.open(b, n, k);
       nacl.hash(m); nacl.randomBytes(32);`,
      [
        "X25519 keygen",
        "Ed25519 sign",
        "XSalsa20-Poly1305 decrypt",
        "SHA-512 digest",
      ],
    );
  });

  it("reads the noble packages", () => {
    expectRecords(
      `import { sha256 } from "@noble/hashes/sha2";
       import { sha1 } from "@noble/hashes/legacy.js";
       import { hmac } from "@noble/hashes/hmac.js";
       import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
       import { gcm } from "@noble/ciphers/aes.js";
       import { p256 } from "@noble/curves/nist.js";
       import { x25519 } from "@noble/curves/ed25519";
       sha256.create(); hmac(sha1, k, m); hmac(unknown, k, m);
       pbkdf2(sha256, p, s, { c: 1 }); gcm(k, n).encrypt(m);
       p256.getSharedSecret(a, b); x25519.utils.randomSecretKey();`,
      [
        "SHA-256 digest",
        "SHA-1 tag hmac",
        "HMAC tag",
        "PBKDF2 keyderive",
        "SHA-256 hash",
        "AES-GCM",
        "ECDH keyderive P-256",
        "X25519 keygen",
      ],
    );
  });

  it("reads the small hashing and password packages", () => {
    expectRecords(
      `const md5 = require("md5");
       const { sha224 } = require("js-sha256");
       const shajs = require("sha.js");
       const createHash = require("create-hash");
       const createHmac = require("create-hmac");
       const passwordHash = require("password-hash");
       const webpush = require("web-push");
       md5(x); sha224(x); shajs("sha1"); new shajs.sha512();
       createHash("rmd160"); createHmac("sha256", k);
       passwordHash.generate(p); passwordHash.verify(p, h);
       webpush.generateVAPIDKeys(); webpush.sendNotification(s);`,
      [
        "MD5 digest",
        "SHA-224 digest",
        "SHA-1 digest",
        "SHA-512 digest",
        "rmd160 digest",
        "sha256 tag hmac",
        "sha1 tag hmac",
        "HMAC tag",
        "ECDSA keygen P-256",
      ],
    );
  });

  it("follows a parameter to its callers", () => {
    expectRecords(
      `const createHash = require("create-hash");
       function digest(name) { return createHash(name); }
       digest("sha384");`,
      ["sha384 digest"],
    );
  });

  it("lists the package among the libraries", () => {
    assert.deepStrictEqual(
      analyze(`import { sha256 } from "@noble/hashes/sha2.js";`).libraries,
      ["@noble/hashes"],
    );
  });

  it("needs a live binding of the exact module", () => {
    expectNothing("function md5(x) { return x; } md5(data);");
    expectNothing("const hash = (x) => x; hash(data);");
    expectNothing(`import md5 from "./md5.js"; md5(data);`);
    expectNothing(`const bcrypt = require("my-bcrypt"); bcrypt.hash(p, 10);`);
    expectNothing(`import md5 from "md5"; function f(md5) { md5(data); }`);
    expectNothing(`const nacl = require("tweetnacl");
      { const nacl = local(); nacl.sign(m, k); }`);
    expectNothing(`import { sha256 } from "@noble/hashes/sha3.js"; sha256(x);`);
  });
});

describe("literal algorithms passed to an imported function", () => {
  const scan = async (files) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-imported-call-"));
    try {
      for (const [name, source] of Object.entries(files)) {
        const file = join(root, name);
        mkdirSync(dirname(file), { recursive: true });
        writeFileSync(file, source);
      }
      const { algorithms } = await detectJsCryptoInventory(root, true);
      return algorithms.map(
        (record) =>
          `${record.fileName}:${record.lineNumber} ${record.name} ${record.nameSource}`,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const util = `export async function digest(algorithm, data) {
  return crypto.subtle.digest(algorithm, data);
}
function local(algorithm) {
  return crypto.subtle.digest(algorithm, "");
}
`;

  it("records the algorithm at the sink", async () => {
    assert.deepStrictEqual(
      await scan({
        "util.ts": util,
        "a.ts": `import { digest as d } from "./util.js"; await d("SHA-256", x);`,
      }),
      ["util.ts:2 SHA-256 parameter"],
    );
    assert.deepStrictEqual(
      await scan({
        "util.js": `const h = require("crypto");
function make(name) { return h.createHash(name); }
module.exports = { make };
`,
        "a.js": `const { make } = require("./util"); make("sha1");`,
      }),
      ["util.js:2 sha1 parameter"],
    );
  });

  it("needs the export the caller imports", async () => {
    assert.deepStrictEqual(
      await scan({
        "util.ts": util,
        "a.ts": `import { local } from "./util"; local("SHA-1");
import { digest } from "./other"; digest("MD5", x);
import { digest as d } from "./util"; function f(d) { d("MD5", x); } d(name, x);`,
      }),
      [],
    );
  });
});
