// Standalone public key files (issue 4929): every encoding gives the
// SubjectPublicKeyInfo the key would have in a certificate, so one key found
// in several files, or in a certificate and a key file, is one component.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  publicKeyRecordsFromEntries,
  recordsFromEntries,
} from "./certificates.js";
import { readPublicKeyEntries } from "./publicKeys.js";

const KEYS = resolve("test", "data", "cbom-public-keys");
const read = (...parts) => readFileSync(join(KEYS, ...parts));
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

describe("readPublicKeyEntries()", () => {
  const rsa = [
    ["openssl", "rsa-2048.spki.pem", "SPKI"],
    ["openssl", "rsa-2048.spki.der", "SPKI"],
    ["openssl", "rsa-2048.pkcs1.pem", "PKCS1"],
    ["openssl", "rsa-2048.pkcs1.der", "PKCS1"],
    ["openssh", "rsa-2048.pub", "OpenSSH"],
    ["openssh", "rsa-2048.rfc4716.pub", "SSH2"],
  ];

  it("gives one SPKI for one RSA key written six ways", () => {
    const hashes = new Set();
    for (const [dir, file, format] of rsa) {
      const entries = readPublicKeyEntries(read(dir, file));
      assert.strictEqual(entries.length, 1, file);
      assert.strictEqual(entries[0].format, format, file);
      hashes.add(sha(entries[0].spkiDer));
    }
    assert.strictEqual(hashes.size, 1);
    // The PKCS#1 and OpenSSH forms build the SPKI OpenSSL writes.
    const spki = readPublicKeyEntries(read("openssl", "rsa-2048.spki.der"))[0];
    assert.deepStrictEqual(
      readPublicKeyEntries(read("openssh", "rsa-2048.pub"))[0].spkiDer,
      spki.spkiDer,
    );
  });

  it("builds the SPKI of each OpenSSH key type that OpenSSL also wrote", () => {
    const names = readdirSync(join(KEYS, "openssh")).filter((name) =>
      name.endsWith(".spki.pem"),
    );
    assert.ok(names.length >= 4, "ecdsa and dsa pairs are present");
    for (const spkiName of names) {
      const line = readPublicKeyEntries(
        read("openssh", spkiName.replace(".spki.pem", ".pub")),
      );
      const pem = readPublicKeyEntries(read("openssh", spkiName));
      assert.strictEqual(line.length, 1, spkiName);
      assert.strictEqual(pem.length, 1, spkiName);
      assert.strictEqual(sha(line[0].spkiDer), sha(pem[0].spkiDer), spkiName);
    }
  });

  it("reads Ed25519, brainpool and ML-DSA keys", () => {
    assert.strictEqual(
      readPublicKeyEntries(read("openssh", "ed25519.pub")).length,
      1,
    );
    for (const file of ["ec-brainpoolP256r1.spki.pem", "ml-dsa-65.spki.pem"]) {
      assert.strictEqual(
        readPublicKeyEntries(read("openssl", file)).length,
        1,
        file,
      );
    }
  });

  it("reads authorized_keys lines with options, skips comments and bad lines", () => {
    const base64 = read("openssh", "rsa-2048.pub").toString().split(" ")[1];
    const text = [
      "# a comment line",
      `command="echo \\"hi there\\"",no-pty ssh-rsa ${base64} user@host secret-comment`,
      "ssh-rsa !!!notbase64!!!",
      "ssh-rsa",
      "",
      `ssh-rsa ${base64}`,
    ].join("\n");
    const entries = readPublicKeyEntries(Buffer.from(text));
    assert.strictEqual(entries.length, 2);
    for (const entry of entries) {
      assert.strictEqual(entry.format, "OpenSSH");
      assert.ok(!JSON.stringify(entry).includes("secret-comment"));
      assert.ok(!JSON.stringify(entry).includes("echo"));
    }
  });

  it("names security keys by the hash of the key blob", () => {
    const blob = Buffer.concat([
      Buffer.from([0, 0, 0, 26]),
      Buffer.from("sk-ssh-ed25519@openssh.com"),
      Buffer.from([0, 0, 0, 32]),
      Buffer.alloc(32, 7),
      Buffer.from([0, 0, 0, 3]),
      Buffer.from("ssh"),
    ]);
    const line = `sk-ssh-ed25519@openssh.com ${blob.toString("base64")} me`;
    const [entry] = readPublicKeyEntries(Buffer.from(line));
    assert.strictEqual(entry.securityKey.name, "sk-ssh-ed25519");
    assert.strictEqual(entry.blobSha256, sha(blob));
    assert.strictEqual(entry.spkiDer, undefined);
  });

  it("gives nothing for other files and never throws", () => {
    const inputs = [
      Buffer.alloc(0),
      Buffer.from("hello world\n"),
      Buffer.from(
        "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n",
      ),
      Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]),
      Buffer.from(`ssh-rsa ${"A".repeat(100000)}`),
      Buffer.from("ssh-rsa AAAA\n".repeat(30000)),
      Buffer.from("---- BEGIN SSH2 PUBLIC KEY ----\nx\n"),
      "not a buffer",
      undefined,
    ];
    for (const input of inputs) {
      assert.deepStrictEqual(readPublicKeyEntries(input), []);
    }
  });

  it("bounds the number of keys of one file", () => {
    const line = read("openssh", "rsa-2048.pub").toString().trim();
    const entries = readPublicKeyEntries(Buffer.from(`${line}\n`.repeat(5000)));
    assert.ok(entries.length > 0 && entries.length <= 1000);
  });
});

describe("publicKeyRecordsFromEntries()", () => {
  it("describes a key like a certificate's key", () => {
    const [record] = publicKeyRecordsFromEntries(
      readPublicKeyEntries(read("openssl", "rsa-2048.pkcs1.der")),
      { location: "/k/rsa.der" },
    );
    assert.strictEqual(record.keyName, "RSA-2048");
    assert.strictEqual(record.keyBits, 2048);
    assert.strictEqual(record.rsaPublicExponent, "65537");
    assert.strictEqual(record.keyFormat, "PKCS1");
    assert.strictEqual(record.occurrences[0].location, "/k/rsa.der");
    assert.strictEqual(
      record.spkiSha256,
      sha(readFileSync(join(KEYS, "openssl", "rsa-2048.spki.der"))),
    );
  });

  it("reports the SPKI issues the certificate reader reports", () => {
    const [record] = publicKeyRecordsFromEntries(
      readPublicKeyEntries(read("openssl", "ec-brainpoolP256r1.spki.pem")),
      { location: "/k/bp.pem" },
    );
    assert.strictEqual(record.keyName, "ECDSA-brainpoolP256r1");
    assert.ok(record.keyParseIssues.includes("ec-unsupported-curve"));
  });

  it("gives an empty list for no entries", () => {
    assert.deepStrictEqual(publicKeyRecordsFromEntries(undefined), []);
    assert.ok(Array.isArray(recordsFromEntries([])));
  });
});
