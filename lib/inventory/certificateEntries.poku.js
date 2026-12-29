import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  derPrivateKeyAlgorithm,
  derPrivateKeyFormat,
  scanPemBlocks,
} from "./certificateEntries.js";
import { walkCertificate } from "./certificateParse.js";
import {
  classifyCryptoFile,
  keystoreReadability,
  privateKeyFileIdentity,
  recordsFromEntries,
} from "./certificates.js";
import { keyAlgorithmName } from "./cryptoIdentity.js";
import { curveInfo } from "./ecCurves.js";
import { privateKeySpkiSha256 } from "./publicKeys.js";

const SINGLE = join("test", "data", "cbom-nonconformant", "single");
const single = (name, extension = "der") =>
  readFileSync(join(SINGLE, `${name}.${extension}`));
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

const states = (classification, location = "/x") =>
  recordsFromEntries(classification.entries, {
    location,
    fileBase: location.slice(1),
  }).map((record) => [
    record.name,
    record.readable === false
      ? "unreadable"
      : record.parseIssues?.length
        ? "lenient"
        : "parsed",
  ]);

describe("DER private keys are never certificates", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  const encrypted = rsa.export({
    type: "pkcs8",
    format: "der",
    cipher: "aes-256-cbc",
    passphrase: "x",
  });
  const keys = {
    PKCS1: rsa.export({ type: "pkcs1", format: "der" }),
    SEC1: ec.export({ type: "sec1", format: "der" }),
    PKCS8: rsa.export({ type: "pkcs8", format: "der" }),
  };
  const spkiSha256 = (key) =>
    sha256(createPublicKey(key).export({ type: "spki", format: "der" }));
  const rsaFacts = {
    keyAlgorithmOid: "1.2.840.113549.1.1.1",
    keyBits: 2048,
    spkiSha256: spkiSha256(rsa),
  };
  // The algorithm facts the bounded walk reads (issue 5015); an encrypted
  // container names the encryption, so it names no key algorithm.
  const facts = {
    PKCS1: rsaFacts,
    SEC1: {
      keyAlgorithmOid: "1.2.840.10045.2.1",
      keyCurveOid: "1.2.840.10045.3.1.7",
      spkiSha256: spkiSha256(ec),
    },
    PKCS8: rsaFacts,
  };
  for (const [format, der] of Object.entries(keys)) {
    it(`classifies ${format} by its outer framing`, () => {
      assert.strictEqual(walkCertificate(der), undefined);
      assert.deepStrictEqual(classifyCryptoFile(der), {
        kind: "private-key",
        format,
        ...facts[format],
      });
    });
  }

  it("reads the PBES2 header of an encrypted PKCS#8 without the host PRF", () => {
    // The unencrypted header names the encryption of the file (issue
    // 4964); the PRF spelling is the OpenSSL version's choice, so only the
    // facts the format states everywhere are asserted, and no key
    // algorithm is ever named.
    const classification = classifyCryptoFile(encrypted);
    assert.strictEqual(classification.kind, "private-key");
    assert.strictEqual(classification.format, "ENCRYPTED-PKCS8");
    assert.strictEqual(classification.keyEncrypted, true);
    assert.strictEqual(classification.kdf, "PBKDF2");
    assert.strictEqual(classification.cipher, "aes-256-cbc");
    assert.strictEqual(classification.keyAlgorithmOid, undefined);
    assert.ok(
      classification.prf === undefined ||
        /^hmacWithSHA(1|256)$/.test(classification.prf),
    );
    assert.ok(Number.isInteger(classification.kdfIterations));
  });

  it("decides from the element tags and never from the key body", () => {
    // Overwrite the end of the last element of every key; the format and
    // the algorithm facts must not change, so no value was decoded.
    for (const [format, der] of Object.entries(keys)) {
      const scrambled = Buffer.from(der);
      scrambled.fill(0xa5, scrambled.length - 16);
      const classification = classifyCryptoFile(scrambled);
      assert.strictEqual(classification.kind, "private-key");
      assert.strictEqual(classification.format, format);
      assert.strictEqual(
        classification.keyAlgorithmOid,
        facts[format].keyAlgorithmOid,
      );
      assert.strictEqual(classification.keyBits, facts[format].keyBits);
      assert.strictEqual(classification.keyCurveOid, facts[format].keyCurveOid);
    }
  });

  it("does not take any other SEQUENCE for a certificate", () => {
    for (const bytes of [
      Buffer.from("3003020100", "hex"),
      Buffer.from("3006020100020101", "hex"),
      Buffer.from("30030a0100", "hex"),
      Buffer.from("3000", "hex"),
      Buffer.from("308000000000", "hex"),
    ]) {
      assert.strictEqual(walkCertificate(bytes), undefined);
      assert.notStrictEqual(classifyCryptoFile(bytes).kind, "certificates");
    }
  });

  it("stops quickly on nested indefinite lengths and impossible lengths", () => {
    const nested = Buffer.concat([
      ...Array.from({ length: 200 }, () => Buffer.from([0x30, 0x80])),
    ]);
    assert.strictEqual(walkCertificate(nested), undefined);
    assert.strictEqual(
      walkCertificate(Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0])),
      undefined,
    );
  });
});

describe("PEM entries", () => {
  const pemOf = (der, label = "CERTIFICATE", eol = "\n") =>
    `-----BEGIN ${label}-----${eol}${der
      .toString("base64")
      .match(/.{1,64}/g)
      .join(eol)}${eol}-----END ${label}-----${eol}`;

  it("keeps an invalid base64 block as an unreadable entry hashed over its text", () => {
    const good = pemOf(single("good-rsa"));
    // Node would drop the invalid characters and decode the rest; the
    // block must be unreadable instead.
    const bad = good.replace("MII", "M!I");
    for (const eol of ["\n", "\r\n"]) {
      const text = `${bad.replace(/\n/g, eol)}${good.replace(/\n/g, eol)}`;
      const classification = classifyCryptoFile(Buffer.from(text, "latin1"));
      assert.strictEqual(classification.entries.length, 2);
      const raw = bad.replace(/\n/g, eol).replace(/\r?\n$/, "");
      assert.strictEqual(
        classification.entries[0].unreadableSha256,
        sha256(Buffer.from(raw, "latin1")),
      );
      assert.deepStrictEqual(states(classification, "/bundle.pem"), [
        ["bundle.pem#1", "unreadable"],
        ["good-rsa", "parsed"],
      ]);
    }
  });

  it("rejects bad padding and accepts RFC 1421 header lines", () => {
    const der = single("good-rsa");
    const unpadded = pemOf(der).replace(/=+\n-----END/, "\n-----END");
    if (unpadded !== pemOf(der)) {
      assert.deepStrictEqual(
        states(classifyCryptoFile(Buffer.from(unpadded))),
        [["x#1", "unreadable"]],
      );
    }
    const withHeader = pemOf(der).replace(
      "-----BEGIN CERTIFICATE-----\n",
      "-----BEGIN CERTIFICATE-----\nSubject: nothing\n\n",
    );
    assert.deepStrictEqual(
      states(classifyCryptoFile(Buffer.from(withHeader))),
      [["good-rsa", "parsed"]],
    );
  });

  it("is not hidden by a BEGIN without an END", () => {
    const text = `-----BEGIN CERTIFICATE-----\nabc\n${pemOf(single("good-rsa"))}`;
    assert.deepStrictEqual(states(classifyCryptoFile(Buffer.from(text))), [
      ["good-rsa", "parsed"],
    ]);
  });

  it("scans a file made of BEGIN markers in bounded time", () => {
    const text = "-----BEGIN CERTIFICATE-----\n".repeat(200000);
    classifyCryptoFile(Buffer.from(text));
  });

  it("names unreadable entries by position among the certificate entries", () => {
    const text = `${pemOf(single("good-rsa"))}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n${pemOf(single("ec-p256"))}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n`;
    assert.deepStrictEqual(
      states(classifyCryptoFile(Buffer.from(text)), "/f.pem"),
      [
        ["good-rsa", "parsed"],
        ["f.pem#2", "unreadable"],
        ["ec-p256", "parsed"],
        ["f.pem#4", "unreadable"],
      ],
    );
  });
});

// JKS framing (OpenJDK JavaKeyStore): magic, version, count, then per entry
// a tag, alias, date and either the key and its chain (1) or one trusted
// certificate (2). The key bytes are arbitrary here: the reader must skip
// them by length.
function utf(text) {
  const bytes = Buffer.from(text, "utf8");
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return Buffer.concat([length, bytes]);
}
const u32 = (value) => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
};
const certificateField = (der) =>
  Buffer.concat([utf("X.509"), u32(der.length), der]);
const trusted = (alias, der) =>
  Buffer.concat([u32(2), utf(alias), Buffer.alloc(8), certificateField(der)]);
const keyEntry = (alias, chain) =>
  Buffer.concat([
    u32(1),
    utf(alias),
    Buffer.alloc(8),
    u32(32),
    Buffer.alloc(32, 0xff),
    u32(chain.length),
    ...chain.map(certificateField),
  ]);
const keystore = (magic, entries) =>
  Buffer.concat([
    u32(magic),
    u32(2),
    u32(entries.length),
    ...entries,
    Buffer.alloc(20),
  ]);

describe("JKS and JCEKS", () => {
  it("lists the chain of a private-key entry and counts the key without reading it", () => {
    const store = keystore(0xfeedfeed, [
      keyEntry("server", [single("rsa-exp-2p64plus1"), single("good-rsa")]),
      trusted("ca", single("lab-ca")),
    ]);
    const classification = classifyCryptoFile(store);
    assert.strictEqual(classification.kind, "keystore");
    assert.strictEqual(classification.format, "JKS");
    assert.strictEqual(classification.privateKeyEntries, 1);
    assert.strictEqual(classification.complete, true);
    assert.deepStrictEqual(states(classification, "/server.jks"), [
      ["rsa-exp-2p64plus1", "lenient"],
      ["good-rsa", "parsed"],
      ["lab-ca", "parsed"],
    ]);
    assert.deepStrictEqual(keystoreReadability(classification), {
      state: "true",
      privateKeyEntries: 1,
    });
    // No alias reaches the entries.
    assert.ok(!JSON.stringify(classification.entries).includes("server"));
  });

  it("reads JCEKS and ends the walk at a secret-key entry", () => {
    const secret = Buffer.concat([
      u32(3),
      utf("secret"),
      Buffer.alloc(8),
      Buffer.alloc(16),
    ]);
    const store = keystore(0xcececece, [
      trusted("ca", single("lab-ca")),
      secret,
      trusted("never", single("good-rsa")),
    ]);
    const classification = classifyCryptoFile(store);
    assert.strictEqual(classification.format, "JCEKS");
    assert.strictEqual(classification.complete, false);
    assert.deepStrictEqual(states(classification, "/s.jceks"), [
      ["lab-ca", "parsed"],
    ]);
    assert.strictEqual(keystoreReadability(classification).state, "partial");
  });

  it("keeps an unreadable trusted entry, named by position, and reports a partial store", () => {
    const store = keystore(0xfeedfeed, [
      trusted("a", single("good-rsa")),
      trusted("b", Buffer.from("3003020100", "hex")),
    ]);
    const classification = classifyCryptoFile(store);
    assert.deepStrictEqual(states(classification, "/t.jks"), [
      ["good-rsa", "parsed"],
      ["t.jks#2", "unreadable"],
    ]);
    assert.strictEqual(
      classification.entries[1].unreadableSha256,
      sha256(Buffer.from("3003020100", "hex")),
    );
    assert.strictEqual(classification.complete, false);
    assert.strictEqual(keystoreReadability(classification).state, "partial");
  });

  it("keeps the certificates read before a truncated entry", () => {
    const whole = keystore(0xfeedfeed, [
      trusted("a", single("good-rsa")),
      trusted("b", single("lab-ca")),
    ]);
    const classification = classifyCryptoFile(
      whole.subarray(0, whole.length - 600),
    );
    assert.deepStrictEqual(states(classification, "/t.jks"), [
      ["good-rsa", "parsed"],
    ]);
    assert.strictEqual(classification.complete, false);
  });

  it("reads a keytool PrivateKeyEntry when keytool is available", () => {
    const probe = spawnSync("keytool", ["-help"], { encoding: "utf-8" });
    if (probe.error) {
      console.log(
        "skipped: keytool is not installed, so no PrivateKeyEntry store is generated",
      );
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-keytool-"));
    try {
      const file = join(dir, "server.jks");
      const generated = spawnSync(
        "keytool",
        [
          "-genkeypair",
          "-alias",
          "server",
          "-keyalg",
          "RSA",
          "-keysize",
          "2048",
          "-dname",
          "CN=keytool-server",
          "-storetype",
          "JKS",
          "-keystore",
          file,
          "-storepass",
          "changeit",
          "-keypass",
          "changeit",
          "-validity",
          "30",
        ],
        { encoding: "utf-8" },
      );
      if (generated.status !== 0) {
        console.log("skipped: keytool could not generate a JKS key pair");
        return;
      }
      const classification = classifyCryptoFile(readFileSync(file));
      assert.strictEqual(classification.privateKeyEntries, 1);
      assert.deepStrictEqual(states(classification, "/server.jks"), [
        ["keytool-server", "parsed"],
      ]);
      assert.deepStrictEqual(keystoreReadability(classification), {
        state: "true",
        privateKeyEntries: 1,
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("key names", () => {
  const ec = "1.2.840.10045.2.1";
  it("names the NIST curves, SM2 and the registry curves", () => {
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.2.840.10045.3.1.1" }),
      "ECDSA-P192",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.132.0.33" }),
      "ECDSA-P224",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.2.840.10045.3.1.7" }),
      "ECDSA-P256",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.132.0.34" }),
      "ECDSA-P384",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.132.0.35" }),
      "ECDSA-P521",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.2.156.10197.1.301" }),
      "SM2",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.132.0.10" }),
      "ECDSA-secp256k1",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.36.3.3.2.8.1.1.13" }),
      "ECDSA-brainpoolP512r1",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.2.840.10045.3.1.4" }),
      "ECDSA-prime239v1",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.2.840.10045.3.1.2" }),
      "ECDSA-prime192v2",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.132.0.1" }),
      "ECDSA-K-163",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: ec, curveOid: "1.3.6.1.4.1.99999.1", bits: 256 }),
      "ECDSA",
    );
    assert.strictEqual(keyAlgorithmName({ oid: ec }), "ECDSA");
  });

  it("takes sizes from the registry names", () => {
    assert.strictEqual(curveInfo("1.3.36.3.3.2.8.1.1.7").bits, 256);
    assert.strictEqual(curveInfo("1.3.132.0.1").bits, 163);
    assert.strictEqual(curveInfo("1.2.250.1.223.101.256.1").bits, 256);
    assert.strictEqual(curveInfo("1.3.132.0.10").name, "secp256k1");
    assert.strictEqual(curveInfo("1.2.840.10045.3.0.1").bits, 163);
    assert.strictEqual(curveInfo("1.3.6.1.4.1.99999.1"), undefined);
  });

  it("names RSA-PSS, DSA and Edwards keys", () => {
    assert.strictEqual(
      // The KEY name keeps its size; only the algorithm component identity
      // for this OID collapses to RSASSA-PSS.
      keyAlgorithmName({ oid: "1.2.840.113549.1.1.10", bits: 2048 }),
      "RSA-PSS-2048",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.2.840.113549.1.1.1" }),
      "RSA",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.2.840.10040.4.1", bits: 3072 }),
      "DSA-3072",
    );
    assert.strictEqual(keyAlgorithmName({ oid: "1.3.101.110" }), "X25519");
    assert.strictEqual(keyAlgorithmName({ oid: "1.3.101.111" }), "X448");
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.3.6.1.4.1.99999.2" }),
      "1.3.6.1.4.1.99999.2",
    );
  });
});

describe("DER files: only certificate-shaped elements are entries", () => {
  const pkcs8 = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  }).privateKey.export({ type: "pkcs8", format: "der" });
  const sec1 = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  }).privateKey.export({ type: "sec1", format: "der" });

  it("ignores a private key that follows a certificate", () => {
    const cert = single("good-rsa");
    for (const key of [pkcs8, sec1]) {
      const classification = classifyCryptoFile(Buffer.concat([cert, key]));
      assert.strictEqual(classification.kind, "certificates");
      const records = recordsFromEntries(classification.entries, {
        location: "/cert-plus-key.der",
        fileBase: "cert-plus-key.der",
      });
      assert.strictEqual(records.length, 1);
      assert.strictEqual(records[0].certSha256, sha256(cert));
      assert.ok(
        !JSON.stringify(records).includes(sha256(key)),
        "the digest of the private key must not be published",
      );
    }
  });

  it("still lists every certificate of a concatenated file", () => {
    const bytes = Buffer.concat([single("good-rsa"), single("lab-ca")]);
    const classification = classifyCryptoFile(bytes);
    assert.strictEqual(classification.entries.length, 2);
  });

  it("reports a lone truncated certificate as one unreadable entry", () => {
    const cut = single("good-rsa").subarray(0, 400);
    const classification = classifyCryptoFile(cut);
    assert.strictEqual(classification.kind, "certificates");
    assert.deepStrictEqual(states(classification, "/truncated.der"), [
      ["truncated.der#1", "unreadable"],
    ]);
    assert.strictEqual(classification.entries[0].unreadableSha256, sha256(cut));
  });

  it("keeps a certificate read before a truncated one", () => {
    const cert = single("good-rsa");
    const cut = single("lab-ca").subarray(0, 300);
    const classification = classifyCryptoFile(Buffer.concat([cert, cut]));
    assert.deepStrictEqual(states(classification, "/two.der"), [
      ["good-rsa", "parsed"],
      ["two.der#2", "unreadable"],
    ]);
  });

  it("does not take a truncated private key for a certificate", () => {
    assert.strictEqual(
      classifyCryptoFile(pkcs8.subarray(0, 200)).kind,
      "unknown",
    );
  });
});

describe("registry curve sizes", () => {
  it("gives every registry curve a size between 100 and 600 bits", () => {
    const defs = JSON.parse(
      readFileSync(join("data", "cryptography-defs.json"), "utf-8"),
    );
    const checked = [];
    for (const family of defs.ellipticCurves) {
      for (const curve of family.curves || []) {
        if (!curve.oid || curve.name.startsWith("wap-wsg-idm-ecid-wtls")) {
          continue;
        }
        const info = curveInfo(curve.oid);
        assert.ok(
          info.bits >= 100 && info.bits <= 600,
          `${curve.name} has size ${info.bits}`,
        );
        checked.push(curve.name);
      }
    }
    // The 20 X9.62 binary curves are part of the registry.
    assert.ok(checked.filter((name) => /^c2[pto]nb/.test(name)).length >= 20);
    assert.strictEqual(curveInfo("1.2.840.10045.3.0.1").bits, 163);
  });
});

describe("PEM block scanning is linear", () => {
  const MEBIBYTE = 1024 * 1024;

  it("finds the block when many BEGIN lines share one END at the end", () => {
    const begins = "-----BEGIN CERTIFICATE-----\n".repeat(2000);
    const text = `${begins}${"A".repeat(16 * MEBIBYTE)}\n-----END CERTIFICATE-----\n`;
    const blocks = scanPemBlocks(text);
    // Only the last BEGIN has no other BEGIN before the END.
    assert.strictEqual(blocks.length, 1);
    assert.ok(blocks[0].raw.startsWith("-----BEGIN CERTIFICATE-----\nAAAA"));
    assert.ok(blocks[0].raw.endsWith("-----END CERTIFICATE-----"));
  });

  it("stays fast when every BEGIN has its own label and no END", () => {
    const text = `${Array.from(
      { length: 2000 },
      (_, index) => `-----BEGIN L${index}-----\n`,
    ).join("")}${"A".repeat(16 * MEBIBYTE)}`;
    assert.deepStrictEqual(scanPemBlocks(text), []);
  });

  it("matches blocks of different labels and ignores a stray END", () => {
    const text = [
      "-----END CERTIFICATE-----",
      "-----BEGIN CERTIFICATE-----",
      "QUJD",
      "-----END CERTIFICATE-----",
      "-----BEGIN PKCS7-----",
      "REVG",
      "-----END PKCS7-----",
      "-----BEGIN CERTIFICATE-----",
      "no end for this one",
    ].join("\n");
    const blocks = scanPemBlocks(text);
    assert.deepStrictEqual(
      blocks.map((block) => [block.label, block.body.trim()]),
      [
        ["CERTIFICATE", "QUJD"],
        ["PKCS7", "REVG"],
      ],
    );
  });
});

// Certificate revocation lists of an EC P-256 issuer, made by
// `openssl ca -gencrl`: version 1 (no version field) and version 2.
const CRL_V1 = Buffer.from(
  "MIGVMD0wCgYIKoZIzj0EAwIwETEPMA0GA1UEAwwGY3JsLWNhFw0yNjEyMjMwODA1" +
    "NTVaFw0yNzAxMjIwODA1NTVaMAoGCCqGSM49BAMCA0gAMEUCIHAPVFfqM9L91F6h" +
    "lpCMSvHftmxQXaS+099MCbm84gc4AiEAtunVZ5jbxphb61NMERHuKcNQYftuk8Qd" +
    "n+yCRj7apTM=",
  "base64",
);
const CRL_V2 = Buffer.from(
  "MIGoMFACAQEwCgYIKoZIzj0EAwIwETEPMA0GA1UEAwwGY3JsLWNhFw0yNjEyMjMw" +
    "ODA1NTVaFw0yNzAxMjIwODA1NTVaoA4wDDAKBgNVHRQEAwIBATAKBggqhkjOPQQD" +
    "AgNIADBFAiEAysqlPxmJi/gGjJD4owMcmWBJPuthrIt/TGzKWvsNYy4CIG5jHAcn" +
    "2O533ysB5aqJiX/UxtJE3gAwYyjXXK/N1NBf",
  "base64",
);

describe("DER certificate revocation lists are not certificates", () => {
  const first = single("good-rsa");
  const second = single("ec-p256");

  for (const [version, crl] of [
    ["1", CRL_V1],
    ["2", CRL_V2],
  ]) {
    it(`reports no certificate for a version ${version} list`, () => {
      assert.deepStrictEqual(classifyCryptoFile(crl), { kind: "unknown" });
      // Cut inside the signature, after thisUpdate.
      assert.deepStrictEqual(
        classifyCryptoFile(crl.subarray(0, crl.length - 20)),
        { kind: "unknown" },
      );
    });

    it(`passes over a version ${version} list in concatenated DER`, () => {
      for (const parts of [
        [first, crl, second],
        [crl, first, second],
        [first, second, crl],
      ]) {
        assert.deepStrictEqual(
          classifyCryptoFile(Buffer.concat(parts)).ders.map(sha256),
          [first, second].map(sha256),
        );
      }
    });
  }

  it("still lists a truncated certificate as unreadable", () => {
    for (const name of ["good-rsa", "version-1-no-extensions"]) {
      const der = single(name);
      const cut = der.subarray(0, der.length - 20);
      assert.deepStrictEqual(states(classifyCryptoFile(cut), "/cut.der"), [
        ["cut.der#1", "unreadable"],
      ]);
    }
  });
});

describe("the size a private key states", () => {
  // The reader looks at lengths and top bits only, so every number is a run of
  // a chosen bit length and no fixture is a usable key.
  const tlv = (tag, ...parts) => {
    const content = Buffer.concat(parts);
    const length = content.length;
    const head =
      length < 0x80
        ? [tag, length]
        : length < 0x100
          ? [tag, 0x81, length]
          : [tag, 0x82, length >> 8, length & 0xff];
    return Buffer.concat([Buffer.from(head), content]);
  };
  const hex = (text) => Buffer.from(text, "hex");
  // An INTEGER whose highest set bit makes it `bits` long.
  const number = (bits, padding = 0) => {
    const bytes = Buffer.alloc(Math.ceil(bits / 8), 0xff);
    bytes[0] = 0xff >> (bytes.length * 8 - bits);
    const sign = Buffer.alloc(padding + (bytes[0] & 0x80 ? 1 : 0));
    return tlv(0x02, sign, bytes);
  };
  const small = (value) => tlv(0x02, Buffer.from([value]));
  const pkcs1 = (modulus, version = 0, ...more) =>
    tlv(
      0x30,
      small(version),
      modulus,
      small(3),
      ...Array.from({ length: 6 }, () => small(5)),
      ...more,
    );
  const pkcs8 = (algorithm, key) =>
    tlv(0x30, small(0), tlv(0x30, ...algorithm), tlv(0x04, key));
  const RSA_ENCRYPTION = hex("06092a864886f70d010101");
  const RSASSA_PSS = hex("06092a864886f70d01010a");
  const PKCS3_DH = hex("06092a864886f70d010301");
  const X942_DH = hex("06072a8648ce3e0201");
  const EC_PUBLIC_KEY = hex("06072a8648ce3d0201");
  const NULL = hex("0500");

  it("counts the bits of an RSA modulus, not its octets", () => {
    for (const bits of [1023, 1024, 2047, 2048, 3070]) {
      for (const [der, oid] of [
        [pkcs1(number(bits)), "1.2.840.113549.1.1.1"],
        [
          pkcs8([RSA_ENCRYPTION, NULL], pkcs1(number(bits))),
          "1.2.840.113549.1.1.1",
        ],
        [pkcs8([RSASSA_PSS], pkcs1(number(bits))), "1.2.840.113549.1.1.10"],
      ]) {
        const facts = derPrivateKeyAlgorithm(der);
        assert.strictEqual(facts.keyAlgorithmOid, oid);
        assert.strictEqual(facts.keyBits, bits);
      }
    }
    assert.strictEqual(
      privateKeyFileIdentity(derPrivateKeyAlgorithm(pkcs1(number(2047)))).name,
      "RSA-2047",
    );
  });

  it("does not count zero octets in front of a modulus", () => {
    const padded = derPrivateKeyAlgorithm(pkcs1(number(1024, 128)));
    assert.strictEqual(padded.keyBits, 1024);
    const zero = derPrivateKeyAlgorithm(pkcs1(tlv(0x02, Buffer.alloc(129))));
    assert.strictEqual(zero.keyBits, undefined);
  });

  it("reads an RSA key of more than two primes", () => {
    const further = tlv(0x30, tlv(0x30, small(7), small(7), small(7)));
    const der = pkcs1(number(1024), 1, further);
    assert.strictEqual(derPrivateKeyFormat(der), "PKCS1");
    assert.deepStrictEqual(derPrivateKeyAlgorithm(der), {
      keyAlgorithmOid: "1.2.840.113549.1.1.1",
      keyBits: 1024,
    });
    assert.strictEqual(
      privateKeySpkiSha256(der),
      privateKeySpkiSha256(pkcs1(number(1024))),
    );
  });

  it("reads the prime of a PKCS#3 and an X9.42 Diffie-Hellman key", () => {
    for (const [oid, dotted, more] of [
      [PKCS3_DH, "1.2.840.113549.1.3.1", []],
      [X942_DH, "1.2.840.10046.2.1", [number(160)]],
    ]) {
      for (const [bits, level] of [
        [1024, 80],
        [2048, 112],
      ]) {
        const facts = derPrivateKeyAlgorithm(
          pkcs8([oid, tlv(0x30, number(bits), small(2), ...more)], small(9)),
        );
        assert.deepStrictEqual(facts, {
          keyAlgorithmOid: dotted,
          keyBits: bits,
        });
        const identity = privateKeyFileIdentity(facts);
        assert.strictEqual(identity.name, `FFDH-${bits}`);
        assert.strictEqual(identity.classicalSecurityLevel, level);
      }
    }
  });

  it("reads the field size of explicit elliptic-curve parameters", () => {
    const explicit = (type, value) =>
      tlv(0x30, small(1), tlv(0x30, type, value), tlv(0x30), small(1));
    const prime = hex("06072a8648ce3d0101");
    const binary = hex("06072a8648ce3d0102");
    const basis = hex("06092a8648ce3d01020302");
    for (const [parameters, bits] of [
      [explicit(prime, number(192)), 192],
      [explicit(prime, number(521)), 521],
      [explicit(binary, tlv(0x30, hex("020200a3"), basis, small(1))), 163],
      [explicit(binary, tlv(0x30)), undefined],
      [explicit(prime, basis), undefined],
    ]) {
      const secret = tlv(0x04, Buffer.alloc(8));
      for (const der of [
        pkcs8([EC_PUBLIC_KEY, parameters], tlv(0x30, small(1), secret)),
        tlv(0x30, small(1), secret, tlv(0xa0, parameters)),
      ]) {
        const facts = derPrivateKeyAlgorithm(der);
        assert.strictEqual(facts.keyAlgorithmOid, "1.2.840.10045.2.1");
        assert.strictEqual(facts.curveOid, undefined);
        assert.strictEqual(facts.keyBits, bits);
      }
    }
  });
});
