// Standalone public key files (issue 4929): every encoding gives the
// SubjectPublicKeyInfo the key would have in a certificate, so one key found
// in several files, or in a certificate and a key file, is one component.

import { createHash, generateKeyPairSync } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  CertificateCollector,
  certRecordFromDer,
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
    const base64 = read("openssh", "rsa-2048.pub")
      .toString()
      .split(" ")[1]
      .trim();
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
    // The comment reaches no field of the record or of the component.
    const collector = new CertificateCollector();
    for (const record of publicKeyRecordsFromEntries(entries, {
      location: "/home/u/.ssh/authorized_keys",
    })) {
      assert.ok(!JSON.stringify(record).includes("secret-comment"));
      assert.ok(!JSON.stringify(record).includes("user@host"));
      collector.addPublicKey(record);
    }
    const built = JSON.stringify(collector.build());
    assert.ok(!built.includes("secret-comment"));
    assert.ok(!built.includes("user@host"));
    assert.ok(!built.includes("no-pty"));
  });

  it("takes the key type from the first word or the second only", () => {
    const base64 = read("openssh", "rsa-2048.pub")
      .toString()
      .split(" ")[1]
      .trim();
    const count = (line) => readPublicKeyEntries(Buffer.from(line)).length;
    assert.strictEqual(count(`ssh-rsa ${base64}`), 1);
    assert.strictEqual(count(`no-pty ssh-rsa ${base64}`), 1);
    assert.strictEqual(count(`command="a b c" ssh-rsa ${base64} me`), 1);
    // An unknown type does not let the key in the comment through.
    assert.strictEqual(count(`ssh-xmss@openssh.com AAAA ssh-rsa ${base64}`), 0);
    assert.strictEqual(count(`one two ssh-rsa ${base64}`), 0);
    assert.strictEqual(count(`ssh-rsa AAAA ssh-rsa ${base64}`), 0);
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

describe("a key found in a certificate and in a key file", () => {
  const single = resolve("test", "data", "cbom-nonconformant", "single");
  const withKeyId = readdirSync(single)
    .filter((name) => name.endsWith(".der"))
    .sort()
    .map((name) =>
      certRecordFromDer(readFileSync(join(single, name)), {
        location: `/single/${name}`,
      }),
    )
    .find((record) => record.subjectKeyId && record.spkiSha256);
  const keyComponent = (components) =>
    components.find((component) =>
      component["bom-ref"].startsWith("crypto/public-key/"),
    );
  const build = (order) => {
    const collector = new CertificateCollector();
    const keys = publicKeyRecordsFromEntries(
      [{ format: "SPKI", spkiDer: withKeyId.walked.spkiDer }],
      { location: "/keys/authorized_keys" },
    );
    const add = {
      certificate: () => collector.addRecords([withKeyId]),
      key: () => {
        for (const key of keys) {
          collector.addPublicKey(key);
        }
      },
    };
    for (const step of order) {
      add[step]();
    }
    return keyComponent(collector.build().components);
  };

  it("is the same component whichever is added first", () => {
    assert.ok(withKeyId, "the lab has a certificate with a subject key id");
    const certFirst = build(["certificate", "key"]);
    const keyFirst = build(["key", "certificate"]);
    assert.deepStrictEqual(keyFirst, certFirst);
    assert.strictEqual(
      certFirst.cryptoProperties.relatedCryptoMaterialProperties.id,
      withKeyId.subjectKeyId,
    );
    assert.strictEqual(certFirst.evidence.occurrences.length, 2);
  });
});

describe("readPublicKeyEntries() on files that are not keys", () => {
  it("gives nothing for DH and DSA parameter files", () => {
    const dh = Buffer.concat([
      Buffer.from([0x30, 0x82, 0x01, 0x08, 0x02, 0x82, 0x01, 0x01, 0x00]),
      Buffer.alloc(256, 0xab),
      Buffer.from([0x02, 0x01, 0x02]),
    ]);
    // p is odd and 2048 bits, g = 2: the shape of `openssl dhparam -outform DER`.
    dh[8 + 256] |= 1;
    assert.deepStrictEqual(readPublicKeyEntries(dh), []);
    const pem = `-----BEGIN DH PARAMETERS-----\n${dh.toString("base64")}\n-----END DH PARAMETERS-----\n`;
    assert.deepStrictEqual(readPublicKeyEntries(Buffer.from(pem)), []);
    // DSA parameters: SEQUENCE { p, q, g }.
    const dsa = Buffer.concat([
      Buffer.from([0x30, 0x82, 0x01, 0x2d, 0x02, 0x82, 0x01, 0x01, 0x00]),
      Buffer.alloc(256, 0xcd),
      Buffer.from([0x02, 0x15, 0x00]),
      Buffer.alloc(20, 0x77),
      Buffer.from([0x02, 0x04, 0x01, 0x02, 0x03, 0x05]),
    ]);
    assert.deepStrictEqual(readPublicKeyEntries(dsa), []);
  });

  it("gives nothing for a pair of INTEGERs with an even or tiny exponent", () => {
    const number = (bytes) =>
      Buffer.concat([Buffer.from([2, bytes.length]), bytes]);
    const sequence = (...parts) => {
      const body = Buffer.concat(parts);
      return Buffer.concat([Buffer.from([0x30, 0x81, body.length]), body]);
    };
    const modulus = Buffer.alloc(100, 0xab);
    for (const exponent of [[2], [1], [4], [0x01, 0x00, 0x00]]) {
      assert.deepStrictEqual(
        readPublicKeyEntries(
          sequence(number(modulus), number(Buffer.from(exponent))),
        ),
        [],
        `e=${exponent.join(",")}`,
      );
    }
    assert.strictEqual(
      readPublicKeyEntries(
        sequence(number(modulus), number(Buffer.from([1, 0, 1]))),
      ).length,
      1,
    );
  });
});

describe("encoding defects of PKCS #1 and OpenSSH keys", () => {
  const integer = (bytes) =>
    Buffer.concat([Buffer.from([2, bytes.length]), Buffer.from(bytes)]);
  const sequence = (...parts) => {
    const body = Buffer.concat(parts);
    return Buffer.concat([
      Buffer.from(
        body.length < 128 ? [0x30, body.length] : [0x30, 0x81, body.length],
      ),
      body,
    ]);
  };
  const modulus = Buffer.concat([
    Buffer.from([0x80]),
    Buffer.alloc(98, 0x11),
    Buffer.from([0x0d]),
  ]);
  const issuesOf = (entries) =>
    publicKeyRecordsFromEntries(entries, { location: "/k" }).map(
      (record) => record.keyParseIssues,
    );

  it("reports a modulus or exponent that is not a minimal INTEGER", () => {
    const padded = Buffer.concat([
      Buffer.from([0, 0x7f]),
      Buffer.alloc(98, 0x11),
      Buffer.from([0x0d]),
    ]);
    const good = Buffer.concat([
      Buffer.from([0, 0xff]),
      Buffer.alloc(98, 0x11),
      Buffer.from([0x0d]),
    ]);
    const plain = readPublicKeyEntries(
      sequence(integer(good), integer([1, 0, 1])),
    );
    assert.deepStrictEqual(issuesOf(plain), [[]]);
    const redundantModulus = readPublicKeyEntries(
      sequence(integer(padded), integer([1, 0, 1])),
    );
    assert.deepStrictEqual(issuesOf(redundantModulus), [
      ["invalid-public-key"],
    ]);
    const redundantExponent = readPublicKeyEntries(
      sequence(integer(good), integer([0, 3])),
    );
    assert.deepStrictEqual(issuesOf(redundantExponent), [
      ["invalid-public-key"],
    ]);
  });

  it("reports a modulus or exponent that is not positive", () => {
    const negative = readPublicKeyEntries(
      sequence(integer(modulus), integer([1, 0, 1])),
    );
    assert.deepStrictEqual(issuesOf(negative), [["rsa-modulus-not-positive"]]);
    const good = Buffer.concat([
      Buffer.from([0, 0xff]),
      Buffer.alloc(98, 0x11),
      Buffer.from([0x0d]),
    ]);
    const body = Buffer.concat([sequence(integer(good), integer([0xfd]))]);
    const pem = `-----BEGIN RSA PUBLIC KEY-----\n${body.toString("base64")}\n-----END RSA PUBLIC KEY-----\n`;
    assert.deepStrictEqual(issuesOf(readPublicKeyEntries(Buffer.from(pem))), [
      ["rsa-exponent-not-positive"],
    ]);
  });

  it("reports an OpenSSH mpint with an unnecessary leading byte", () => {
    const string = (bytes) =>
      Buffer.concat([Buffer.from([0, 0, 0, bytes.length]), Buffer.from(bytes)]);
    const key = (exponent, n) =>
      Buffer.from(
        `ssh-rsa ${Buffer.concat([string(Buffer.from("ssh-rsa")), string(exponent), string(n)]).toString("base64")}\n`,
      );
    const n = Buffer.concat([
      Buffer.from([0, 0xc1]),
      Buffer.alloc(126, 0x22),
      Buffer.from([0x05]),
    ]);
    assert.deepStrictEqual(
      issuesOf(readPublicKeyEntries(key(Buffer.from([1, 0, 1]), n))),
      [[]],
    );
    assert.deepStrictEqual(
      issuesOf(readPublicKeyEntries(key(Buffer.from([0, 1, 0, 1]), n))),
      [["invalid-public-key"]],
    );
    assert.deepStrictEqual(
      issuesOf(
        readPublicKeyEntries(
          key(Buffer.from([1, 0, 1]), Buffer.concat([Buffer.from([0]), n])),
        ),
      ),
      [["invalid-public-key"]],
    );
  });
});

describe("large key files", () => {
  const added = (fn) => {
    const before = process.memoryUsage().heapUsed;
    fn();
    return process.memoryUsage().heapUsed - before;
  };
  const MiB = 1024 * 1024;

  it("reads a 16 MiB RFC 4716 block without building it", () => {
    const body = Buffer.from(
      `---- BEGIN SSH2 PUBLIC KEY ----\n${"AAAAAAA\n".repeat((16 * MiB) / 8)}---- END SSH2 PUBLIC KEY ----\n`,
    );
    let entries;
    const grew = added(() => {
      entries = readPublicKeyEntries(body);
    });
    assert.deepStrictEqual(entries, []);
    assert.ok(grew < 64 * MiB, `heap grew by ${Math.round(grew / MiB)} MiB`);
  });

  it("stops at the line cap of a 16 MiB file of short lines", () => {
    const body = Buffer.from("ab\n".repeat((16 * MiB) / 3));
    let entries;
    const grew = added(() => {
      entries = readPublicKeyEntries(body);
    });
    assert.deepStrictEqual(entries, []);
    assert.ok(grew < 64 * MiB, `heap grew by ${Math.round(grew / MiB)} MiB`);
  });
});

describe("the value of a key in a key file", () => {
  const text = (value) => Buffer.from(value);
  const field = (bytes) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
  };
  const lineIssues = (type, ...fields) => {
    const blob = Buffer.concat([text(type), ...fields].map(field));
    const [record] = publicKeyRecordsFromEntries(
      readPublicKeyEntries(text(`${type} ${blob.toString("base64")} host`)),
      { location: "/k/id.pub" },
    );
    return record.keyParseIssues;
  };
  const application = text("ssh:");

  it("is checked for a plain and a security-key ECDSA line", () => {
    const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const spki = publicKey.export({ type: "spki", format: "der" });
    const point = spki.subarray(spki.length - 65);
    const offCurve = Buffer.from(point);
    offCurve[64] ^= 1;
    const cases = [
      [point, []],
      [offCurve, ["ec-invalid-point"]],
      [Buffer.from([0]), ["ec-invalid-point"]],
      [point.subarray(0, 64), ["ec-invalid-point"]],
      [
        Buffer.concat([Buffer.from([2]), Buffer.alloc(64)]),
        ["ec-invalid-point"],
      ],
      [
        Buffer.concat([Buffer.from([2]), point.subarray(1, 33)]),
        ["ec-compressed-point"],
      ],
    ];
    for (const [key, expected] of cases) {
      const curve = text("nistp256");
      assert.deepStrictEqual(
        lineIssues("ecdsa-sha2-nistp256", curve, key),
        expected,
      );
      assert.deepStrictEqual(
        lineIssues(
          "sk-ecdsa-sha2-nistp256@openssh.com",
          curve,
          key,
          application,
        ),
        expected,
      );
    }
  });

  it("is checked for a plain and a security-key Ed25519 line", () => {
    // The published key of RFC 8032 section 7.1, the identity (y = 1) and
    // y = 2, which is no point of the curve.
    const published = Buffer.from(
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "hex",
    );
    const small = (y) => Buffer.concat([Buffer.from([y]), Buffer.alloc(31)]);
    for (const [key, expected] of [
      [published, []],
      [small(1), ["low-order-public-key"]],
      [small(2), ["invalid-public-key"]],
    ]) {
      assert.deepStrictEqual(lineIssues("ssh-ed25519", key), expected);
      assert.deepStrictEqual(
        lineIssues("sk-ssh-ed25519@openssh.com", key, application),
        expected,
      );
    }
  });

  it("is checked for an SPKI file, and the component carries the code", () => {
    // An X25519 key of 32 zero bytes.
    const der = Buffer.concat([
      Buffer.from("302a300506032b656e032100", "hex"),
      Buffer.alloc(32),
    ]);
    const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString("base64")}\n-----END PUBLIC KEY-----\n`;
    for (const bytes of [der, text(pem)]) {
      const collector = new CertificateCollector();
      const [record] = publicKeyRecordsFromEntries(
        readPublicKeyEntries(bytes),
        { location: "/k/x25519.pub" },
      );
      assert.deepStrictEqual(record.keyParseIssues, ["low-order-public-key"]);
      collector.addPublicKey(record);
      const component = collector
        .build()
        .components.find(
          ({ cryptoProperties }) =>
            cryptoProperties.assetType === "related-crypto-material",
        );
      assert.strictEqual(
        component.properties.find(
          ({ name }) => name === "cdx:crypto:parseIssues",
        ).value,
        "low-order-public-key",
      );
    }
  });
});
