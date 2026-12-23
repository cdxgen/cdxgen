// Content-based key-material finding (issue 4964). The values asserted here
// come from test/data/cbom-key-material/README.md, which records them from
// the oracles (ssh-keygen, openssl, keytool and gpg), never from cdxgen
// output.

import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { decodePemBody } from "./certificateEntries.js";
import {
  classifyCryptoFile,
  openPgpKeyComponent,
  privateKeyFileIdentity,
  privateKeyFormatName,
  privateKeyMaterialSize,
  splitPemBlocks,
} from "./certificates.js";
import {
  isOpenPgpKeyPacketHead,
  KEY_MATERIAL_HEAD_BYTES,
  looksLikeKeyMaterial,
  parseEncryptedPkcs8Header,
  readKeyMaterialHead,
  readOpenPgpKey,
  readOpenSshContainer,
} from "./keyMaterial.js";

const FIXTURE = resolve("test", "data", "cbom-key-material");
const ROOT = join(FIXTURE, "r");

const read = (relativePath) => readFileSync(join(ROOT, relativePath));

describe("looksLikeKeyMaterial", () => {
  it("names a PEM header wherever a key or certificate starts", () => {
    assert.equal(looksLikeKeyMaterial(read("etc/ssh/ssh_host_rsa_key")), true);
    assert.equal(looksLikeKeyMaterial(read("deploy/server.key")), true);
    assert.equal(looksLikeKeyMaterial(read("deploy/legacy_rsa")), true);
    assert.equal(
      looksLikeKeyMaterial(read("etc/apk/keys/probe-1.rsa.pub")),
      true,
    );
    assert.equal(
      looksLikeKeyMaterial(read("etc/apt/trusted.gpg.d/probe.asc")),
      true,
    );
  });

  it("names an OpenSSH container by its magic", () => {
    // The armoured fixture key starts with its PEM header; the magic itself
    // is what a decoded container starts with.
    assert.equal(looksLikeKeyMaterial(Buffer.from("openssh-key-v1\0")), true);
  });

  it("names binary OpenPGP key packets by their tag bits", () => {
    // probe.gpg starts with an old-format public-key packet (tag 6): the
    // first byte 0x99 has the high bit set, bit 6 clear and the tag 6.
    assert.equal(
      looksLikeKeyMaterial(read("etc/apt/trusted.gpg.d/probe.gpg")),
      true,
    );
    assert.equal(
      looksLikeKeyMaterial(
        read("usr/share/keyrings/probe-ed-archive-keyring.gpg"),
      ),
      true,
    );
    // A signature packet (tag 2, first byte 0x02 old format with a one octet
    // length) is not key material.
    assert.equal(looksLikeKeyMaterial(Buffer.from([0x02, 0x05, 0x48])), false);
  });

  it("names a DER container the certificate walk recognises", () => {
    assert.equal(looksLikeKeyMaterial(read("keystores/keystore.p12")), true);
    // A bare PKCS#8/SPKI/SEC1/PKCS#1 key is named by its strict head shape
    // (version + a known key AlgorithmIdentifier, or the SEC1/PKCS1 integer
    // forms) so extensionless DER keys are found by content (#4964); the
    // full classification still verifies the whole structure.
    assert.equal(looksLikeKeyMaterial(read("deploy/server.der")), true);
    assert.equal(
      looksLikeKeyMaterial(Buffer.from("300c300506032a03040403010203", "hex")),
      false,
      "a SEQUENCE whose AlgorithmIdentifier names no known key algorithm is not key material",
    );
  });

  it("names a DER key or store that is larger than the head", () => {
    // The outer header says 9,000 bytes; the head ends long before that.
    const cut = (...inner) =>
      Buffer.concat([
        Buffer.from("30822328", "hex"),
        ...inner.map((hex) => Buffer.from(hex, "hex")),
        Buffer.alloc(4000),
      ]);
    const pbes2 = "300b06092a864886f70d01050d";
    const rsa = "300d06092a864886f70d0101010500";
    assert.equal(
      looksLikeKeyMaterial(cut(pbes2, "04822000")),
      true,
      "encrypted PKCS#8",
    );
    assert.equal(
      looksLikeKeyMaterial(cut("020100", rsa, "04822000")),
      true,
      "PKCS#8",
    );
    assert.equal(
      looksLikeKeyMaterial(cut("020103", "3082200006092a864886f70d010701")),
      true,
      "PKCS#12",
    );
    const digestInfo = Buffer.from(
      `3031300d0609608648016503040201050004${"20".padEnd(66, "0")}`,
      "hex",
    );
    assert.equal(looksLikeKeyMaterial(digestInfo), false, "a DigestInfo");
  });

  it("tolerates a byte-order mark and bounded white space before a header", () => {
    // Editors and templates leave a BOM or blank lines in front of the
    // key; a bounded lead names key material, a text prefix does not, and
    // an over-long lead is not a lead (issue 4964).
    const pem = Buffer.from("-----BEGIN PRIVATE KEY-----");
    assert.equal(
      looksLikeKeyMaterial(
        Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from("\n\n  "),
          pem,
        ]),
      ),
      true,
      "byte-order mark and blank lines",
    );
    assert.equal(
      looksLikeKeyMaterial(
        Buffer.from("\r\n\t-----BEGIN PGP PUBLIC KEY BLOCK-----"),
      ),
      true,
      "carriage returns and a tab",
    );
    assert.equal(
      looksLikeKeyMaterial(
        Buffer.from("not a key, but mentions -----BEGIN PRIVATE KEY-----"),
      ),
      false,
      "a text prefix is not a lead",
    );
    assert.equal(
      looksLikeKeyMaterial(Buffer.concat([Buffer.from(" ".repeat(80)), pem])),
      false,
      "an over-long lead is not a lead",
    );
  });

  it("names nothing for ordinary files", () => {
    assert.equal(looksLikeKeyMaterial(Buffer.from("node_modules\n")), false);
    assert.equal(looksLikeKeyMaterial(Buffer.from("")), false);
    assert.equal(looksLikeKeyMaterial(undefined), false);
  });
});

describe("readKeyMaterialHead", () => {
  it("reads at most the head bytes of a file", () => {
    const head = readKeyMaterialHead(join(ROOT, "deploy", "server.key"), 16);
    assert.equal(head.length, 16);
    assert.equal(head.toString("latin1"), "-----BEGIN PRIVA");
  });

  it("reads a small file whole: the cap bounds the read, not the file", () => {
    // The PEM of the ML-DSA key is larger than the default head; its head
    // still reads, so the sweep finds the file.
    const whole = read("deploy/mldsa65.pem");
    assert.ok(whole.length > KEY_MATERIAL_HEAD_BYTES);
    const head = readKeyMaterialHead(
      join(ROOT, "deploy", "mldsa65.pem"),
      KEY_MATERIAL_HEAD_BYTES,
    );
    assert.equal(head.length, KEY_MATERIAL_HEAD_BYTES);
    assert.equal(looksLikeKeyMaterial(head), true);
  });

  it("reads nothing for a directory or an empty file", () => {
    assert.equal(readKeyMaterialHead(join(ROOT, "deploy"), 16), undefined);
  });

  it("reads nothing, and does not throw, for a file it may not open", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "head-"));
    try {
      const locked = join(dir, "locked.key");
      writeFileSync(locked, "-----BEGIN PRIVATE KEY-----\n");
      chmodSync(locked, 0o000);
      assert.equal(readKeyMaterialHead(locked, 16), undefined);
      assert.equal(
        readKeyMaterialHead(locked, 16, { knownRegular: true }),
        undefined,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("with knownRegular reads the head without a size lookup and refuses a link", () => {
    const key = join(ROOT, "deploy", "server.key");
    assert.equal(
      readKeyMaterialHead(key, 16, { knownRegular: true }).toString("latin1"),
      "-----BEGIN PRIVA",
    );
    if (process.platform === "win32") {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "head-"));
    try {
      const link = join(dir, "link.key");
      symlinkSync(key, link);
      assert.equal(
        readKeyMaterialHead(link, 16, { knownRegular: true }),
        undefined,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("isOpenPgpKeyPacketHead", () => {
  it("takes the key packets of the fixture keys", () => {
    assert.equal(
      isOpenPgpKeyPacketHead(read("etc/apt/trusted.gpg.d/probe.gpg")),
      true,
    );
    assert.equal(
      isOpenPgpKeyPacketHead(
        read("usr/share/keyrings/probe-ed-archive-keyring.gpg"),
      ),
      true,
    );
  });

  it("refuses a key tag with an implausible length, version or algorithm", () => {
    // Tag 6 (old format, one length octet), body of 12 octets.
    const head = (version, algorithm, lengthOctet = 12) =>
      Buffer.from([
        0x98,
        lengthOctet,
        version,
        0,
        0,
        0,
        1,
        algorithm,
        0,
        0,
        0,
        0,
        0,
        0,
      ]);
    assert.equal(isOpenPgpKeyPacketHead(head(4, 1)), true);
    assert.equal(isOpenPgpKeyPacketHead(head(4, 1, 3)), false, "length");
    assert.equal(isOpenPgpKeyPacketHead(head(7, 1)), false, "version");
    assert.equal(isOpenPgpKeyPacketHead(head(4, 99)), false, "algorithm");
    // A v3 body carries two octets of validity before the algorithm.
    assert.equal(isOpenPgpKeyPacketHead(head(3, 0)), false);
    assert.equal(isOpenPgpKeyPacketHead(Buffer.from([0x98])), false);
  });

  it("takes almost no random binary file", () => {
    let seed = 12345;
    const next = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed & 0xff;
    };
    let hits = 0;
    const cases = 20000;
    for (let index = 0; index < cases; index++) {
      const head = Buffer.alloc(64);
      for (let at = 0; at < head.length; at++) {
        head[at] = next();
      }
      if (isOpenPgpKeyPacketHead(head)) {
        hits += 1;
      }
    }
    assert.ok(hits < cases / 500, `${hits} of ${cases} random heads`);
  });
});

describe("classifyCryptoFile by content (issue 4964)", () => {
  it("classifies an OpenSSH container as a private key by its magic alone", () => {
    // A decoded OpenSSH container starts with the magic; the fixture key is
    // the armoured form of the same container.
    const classification = classifyCryptoFile(read("etc/ssh/ssh_host_rsa_key"));
    assert.equal(classification.kind, "private-key");
    assert.equal(classification.format, "OpenSSH");
  });

  it("classifies a binary OpenPGP key as gpg", () => {
    assert.equal(
      classifyCryptoFile(read("etc/apt/trusted.gpg.d/probe.gpg")).kind,
      "gpg",
    );
    assert.equal(
      classifyCryptoFile(
        read("usr/share/keyrings/probe-ed-archive-keyring.gpg"),
      ).kind,
      "gpg",
    );
  });

  it("classifies a PKCS#12 without relying on the file name", () => {
    assert.equal(
      classifyCryptoFile(read("keystores/keystore.p12")).kind,
      "keystore",
    );
  });
});

describe("readOpenSshContainer (issue 4964)", () => {
  // The decoded container bytes of an armoured fixture key, decoded the
  // way the classification decodes them.
  const containerOf = (relativePath) => {
    const block = splitPemBlocks(read(relativePath).toString("latin1"))[0];
    return decodePemBody(block.body);
  };

  it("reads the host RSA key: RSA, 2048 bits, unencrypted", () => {
    // ssh-keygen -l -f etc/ssh/ssh_host_rsa_key: 2048 SHA256:...
    const facts = readOpenSshContainer(containerOf("etc/ssh/ssh_host_rsa_key"));
    assert.equal(facts.keyAlgorithmOid, "1.2.840.113549.1.1.1");
    assert.equal(facts.keyBits, 2048);
    assert.equal(facts.keyEncrypted, false);
    assert.equal(facts.kdf, "none");
    assert.equal(facts.cipher, "none");
  });

  it("reads the host ECDSA key: P-384", () => {
    const facts = readOpenSshContainer(
      containerOf("etc/ssh/ssh_host_ecdsa_key"),
    );
    assert.equal(facts.keyAlgorithmOid, "1.2.840.10045.2.1");
    assert.equal(facts.keyCurveOid, "1.3.132.0.34");
    assert.equal(facts.keyBits, 384);
  });

  it("reads the passphrase-protected key without touching the private section", () => {
    // The README: cipher aes256-ctr, KDF bcrypt, Ed25519, 256 bits. The
    // KDF options hold the salt; the facts name them, never quote them.
    const facts = readOpenSshContainer(
      containerOf("home/u/.ssh/id_enc_ed25519"),
    );
    assert.equal(facts.keyAlgorithmOid, "1.3.101.112");
    assert.equal(facts.keyBits, 256);
    assert.equal(facts.keyEncrypted, true);
    assert.equal(facts.kdf, "bcrypt");
    assert.equal(facts.cipher, "aes256-ctr");
  });

  it("yields no algorithm for a tampered container, never a wrong one", () => {
    // The public-key blob length is corrupted: the reader must not read
    // past it and must not name an algorithm it did not see.
    const container = Buffer.from(containerOf("etc/ssh/ssh_host_rsa_key"));
    let cursor = 15; // after the magic
    for (let field = 0; field < 3; field++) {
      cursor += 4 + container.readUInt32BE(cursor);
    }
    cursor += 4; // the key count
    container[cursor + 2] = 0x7f; // the blob length now exceeds the container
    const facts = readOpenSshContainer(container);
    assert.equal(facts.keyAlgorithmOid, undefined);
    assert.equal(facts.keyBits, undefined);
    const classification = classifyCryptoFile(
      Buffer.concat([
        Buffer.from("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
        Buffer.from(container.toString("base64"), "utf-8"),
        Buffer.from("\n-----END OPENSSH PRIVATE KEY-----\n"),
      ]),
    );
    assert.equal(classification.kind, "private-key");
    assert.equal(classification.format, "OpenSSH");
    assert.equal(classification.keyAlgorithmOid, undefined);
    assert.equal(privateKeyFileIdentity(classification), undefined);
  });

  it("names a hostile cipher or KDF unknown, never its raw bytes", () => {
    // The container stores the cipher and KDF names as raw bytes; a name
    // with control characters is recorded as unknown, so no file bytes
    // reach a BOM property (issue 4964).
    const container = Buffer.concat([
      Buffer.from("openssh-key-v1\0"),
      Buffer.from([0, 0, 0, 8]),
      Buffer.from("noma\0\0\0\0"),
      Buffer.from([0, 0, 0, 6]),
      Buffer.from("bcrypt"),
      Buffer.from([0, 0, 0, 0]),
      Buffer.from([0, 0, 0, 1]),
      Buffer.from([0, 0, 0, 4]),
      Buffer.from([0, 1, 2, 3]),
    ]);
    const facts = readOpenSshContainer(container);
    assert.equal(facts.cipher, "unknown");
    assert.equal(facts.kdf, "bcrypt");
    assert.equal(facts.keyEncrypted, true);
  });

  it("answers nothing for bytes that are no OpenSSH container", () => {
    assert.deepEqual(readOpenSshContainer(Buffer.from("-----BEGIN ")), {});
    assert.deepEqual(readOpenSshContainer(undefined), {});
  });
});

describe("the one format vocabulary and the size of every private key", () => {
  // The README oracle values: file, format, size in bits.
  const rows = new Map([
    ["deploy/legacy_rsa", { format: "PKCS1", size: 2048 }],
    ["deploy/server.key", { format: "PKCS8", size: 2048 }],
    ["deploy/server.der", { format: "PKCS8", size: 2048 }],
    ["deploy/ec-pkcs8.pem", { format: "PKCS8", size: 256 }],
    ["deploy/ec-sec1.pem", { format: "SEC1", size: 384 }],
    ["deploy/ed448.pem", { format: "PKCS8", size: 456 }],
    // The size of a post-quantum key is the length of its public key
    // encoding in bits, the convention trustinspector states for the same
    // key (platform Size() times eight): ML-DSA-65 is 1952 bytes of
    // FIPS 204 Table 2, ML-KEM-768 is 1184 bytes of FIPS 203 Table 3.
    ["deploy/mldsa65.pem", { format: "PKCS8", size: 15616 }],
    ["deploy/mlkem768.pem", { format: "PKCS8", size: 9472 }],
    ["deploy/enc-pkcs8.key", { format: "ENCRYPTED-PKCS8", size: undefined }],
    ["etc/ssh/ssh_host_rsa_key", { format: "OpenSSH", size: 2048 }],
    ["etc/ssh/ssh_host_ecdsa_key", { format: "OpenSSH", size: 384 }],
    ["home/u/.ssh/id_ed25519", { format: "OpenSSH", size: 256 }],
    ["home/u/.ssh/id_enc_ed25519", { format: "OpenSSH", size: 256 }],
  ]);

  it("names the format and the size the oracles state", () => {
    for (const [relativePath, row] of rows) {
      const classification = classifyCryptoFile(read(relativePath));
      assert.equal(classification.kind, "private-key", relativePath);
      assert.equal(
        classification.format,
        row.format,
        `format of ${relativePath}`,
      );
      assert.equal(
        privateKeyMaterialSize(classification),
        row.size,
        `size of ${relativePath}`,
      );
    }
  });

  it("never names a format an algorithm family", () => {
    // A DER PKCS#8 key is PKCS8, not RSA: the format says how the key is
    // encoded, the algorithm says what it is.
    for (const relativePath of ["deploy/server.der", "deploy/server.key"]) {
      const format = classifyCryptoFile(read(relativePath)).format;
      assert.ok(
        !["RSA", "EC", "DSA", "OPENSSH"].includes(format),
        `format of ${relativePath}: ${format}`,
      );
    }
  });

  it("maps the report labels onto the vocabulary", () => {
    assert.equal(privateKeyFormatName("RSA"), "PKCS1");
    assert.equal(privateKeyFormatName("EC"), "SEC1");
    assert.equal(privateKeyFormatName("OPENSSH"), "OpenSSH");
    assert.equal(privateKeyFormatName("PKCS8"), "PKCS8");
    assert.equal(privateKeyFormatName("ENCRYPTED-PKCS8"), "ENCRYPTED-PKCS8");
    assert.equal(privateKeyFormatName(undefined), undefined);
  });

  it("states no size for a key the walk cannot read", () => {
    const classification = classifyCryptoFile(read("deploy/enc-pkcs8.key"));
    assert.equal(classification.keyAlgorithmOid, undefined);
    assert.equal(privateKeyMaterialSize(classification), undefined);
  });
});

describe("parseEncryptedPkcs8Header (issue 4964)", () => {
  // The decoded EncryptedPrivateKeyInfo of the fixture key, decoded the
  // way the classification decodes it.
  const headerDer = (relativePath) => {
    const block = splitPemBlocks(read(relativePath).toString("latin1"))[0];
    return decodePemBody(block.body);
  };

  it("reads the PBES2 facts of the fixture key, and no key algorithm", () => {
    // The README: PBES2 with PBKDF2 (2048 iterations, PRF hmacWithSHA256)
    // and AES-256-CBC; the key algorithm is unreadable without the
    // password.
    const facts = parseEncryptedPkcs8Header(headerDer("deploy/enc-pkcs8.key"));
    assert.equal(facts.kdf, "PBKDF2");
    assert.equal(facts.prf, "hmacWithSHA256");
    assert.equal(facts.cipher, "aes-256-cbc");
    assert.equal(facts.kdfIterations, 2048);
    assert.equal(facts.keyAlgorithmOid, undefined);
    const classification = classifyCryptoFile(read("deploy/enc-pkcs8.key"));
    assert.equal(classification.format, "ENCRYPTED-PKCS8");
    assert.equal(classification.keyAlgorithmOid, undefined);
    assert.equal(privateKeyMaterialSize(classification), undefined);
  });

  it("answers nothing for bytes that are no encrypted PKCS#8", () => {
    assert.deepEqual(parseEncryptedPkcs8Header(undefined), {});
    assert.deepEqual(parseEncryptedPkcs8Header(Buffer.from([0x30, 0x00])), {});
  });
});

describe("readOpenPgpKey (issue 4964)", () => {
  it("reads the same facts from the armoured and the binary copy of one key", () => {
    // gpg --show-keys: 3072 bits, keyid AE515739D4892A8E, created
    // 1796995502, expires 1828531502 (one year after creation).
    const armoured = readOpenPgpKey(read("etc/apt/trusted.gpg.d/probe.asc"));
    const binary = readOpenPgpKey(read("etc/apt/trusted.gpg.d/probe.gpg"));
    assert.deepEqual(armoured, binary);
    assert.equal(armoured.keyAlgorithmOid, "1.2.840.113549.1.1.1");
    assert.equal(armoured.keyBits, 3072);
    assert.equal(armoured.keyId, "AE515739D4892A8E");
    assert.equal(
      armoured.fingerprint,
      "11c68b0a89c808ee3a77109cae515739d4892a8e",
    );
    assert.equal(armoured.createdAt, "2026-12-11T13:25:02Z");
    assert.equal(armoured.expiresAt, "2027-12-11T13:25:02Z");
  });

  it("reads the Ed25519 keyring by its key id", () => {
    const facts = readOpenPgpKey(
      read("usr/share/keyrings/probe-ed-archive-keyring.gpg"),
    );
    assert.equal(facts.keyAlgorithmOid, "1.3.101.112");
    assert.equal(facts.keyBits, 256);
    assert.equal(facts.keyId, "8AEDA0B632FD7948");
    assert.equal(facts.fingerprint, "b24104660fab76c3c0fbfd268aeda0b632fd7948");
  });

  it("names no algorithm for an unknown packet algorithm", () => {
    // A v4 public-key packet whose algorithm byte no table row defines:
    // the facts are the creation time and the key id, and no ALGO-<n>
    // label is invented.
    const keyBody = Buffer.concat([
      Buffer.from([4]),
      Buffer.from([0, 1, 2, 3]),
      Buffer.from([100]), // no such algorithm
      Buffer.from([0, 1, 2]),
    ]);
    const packet = Buffer.concat([
      Buffer.from([0x99, keyBody.length >> 8, keyBody.length & 0xff]),
      keyBody,
    ]);
    const facts = readOpenPgpKey(packet);
    assert.equal(facts.keyAlgorithmOid, undefined);
    assert.equal(facts.keyBits, undefined);
    assert.match(facts.keyId, /^[0-9A-F]{16}$/);
  });

  it("takes the expiry from the signature that states one", () => {
    const uint32 = (value) => {
      const bytes = Buffer.alloc(4);
      bytes.writeUInt32BE(value);
      return bytes;
    };
    const packet = (tag, body) =>
      Buffer.concat([Buffer.from([0xc0 | tag, body.length]), body]);
    const created = 1_700_000_000;
    const keyBody = Buffer.concat([
      Buffer.from([4]),
      uint32(created),
      // An RSA key of 16 bits: n and e.
      Buffer.from([1, 0, 16, 0xff, 0xff, 0, 2, 3]),
    ]);
    const key = packet(6, keyBody);
    const { keyId } = readOpenPgpKey(key);
    const signature = (type, signedAt, expiry) => {
      const subpacket = (kind, body) =>
        Buffer.concat([Buffer.from([body.length + 1, kind]), body]);
      const hashed = Buffer.concat([
        subpacket(2, uint32(signedAt)),
        ...(expiry ? [subpacket(9, uint32(expiry))] : []),
      ]);
      const unhashed = subpacket(16, Buffer.from(keyId, "hex"));
      return packet(
        2,
        Buffer.concat([
          Buffer.from([4, type, 1, 8, 0, hashed.length]),
          hashed,
          Buffer.from([0, unhashed.length]),
          unhashed,
          Buffer.from([0, 0]),
        ]),
      );
    };
    const user = packet(13, Buffer.from("a"));
    const expiryOf = (...parts) =>
      readOpenPgpKey(Buffer.concat([key, ...parts])).expiresAt;
    const after = (seconds) =>
      new Date((created + seconds) * 1000).toISOString().replace(".000Z", "Z");
    // A newer direct-key signature that only names a revoker, as Debian's
    // archive keys have, does not hide the expiry of the user id.
    assert.equal(
      expiryOf(
        signature(0x1f, created + 9),
        user,
        signature(0x13, created, 500),
      ),
      after(500),
    );
    // One that states an expiry wins over the user id.
    assert.equal(
      expiryOf(
        signature(0x1f, created, 700),
        user,
        signature(0x13, created + 9, 500),
      ),
      after(700),
    );
    // A newer certification of the same user id lifts the expiry.
    assert.equal(
      expiryOf(
        user,
        signature(0x13, created, 500),
        signature(0x13, created + 9),
      ),
      undefined,
    );
  });

  it("answers nothing for bytes that are no OpenPGP key", () => {
    assert.deepEqual(readOpenPgpKey(undefined), {});
    assert.deepEqual(readOpenPgpKey(Buffer.from("not a key")), {});
  });
});

describe("corrupt and truncated OpenPGP input (issue 4964)", () => {
  // Bytes whose first octet only masks a key packet, committed under
  // test/data/cbom-key-material/probes: each of them threw a RangeError
  // out of the reader before it was made total.
  const PROBES = resolve("test", "data", "cbom-key-material", "probes");

  it("yields no facts and no throw for the three probe files", () => {
    for (const name of [
      "probe-packet-tag-2-bytes.gpg",
      "probe-short-length-5-bytes.gpg",
      "probe-short-body-9-bytes.gpg",
    ]) {
      const bytes = readFileSync(join(PROBES, name));
      assert.deepEqual(readOpenPgpKey(bytes), {}, name);
      assert.equal(classifyCryptoFile(bytes).kind, "unknown", name);
    }
  });

  it("yields no throw for truncations of a real key at several lengths", () => {
    // The first packet of probe.gpg needs 400 bytes; below that the key
    // packet is incomplete and the file names nothing.
    const raw = read("etc/apt/trusted.gpg.d/probe.gpg");
    for (const cut of [1, 2, 5, 10, 100, 200, 398, 399]) {
      const part = raw.subarray(0, cut);
      assert.doesNotThrow(() => readOpenPgpKey(part), `cut at ${cut}`);
      assert.doesNotThrow(() => classifyCryptoFile(part), `cut at ${cut}`);
      assert.deepEqual(readOpenPgpKey(part), {}, `cut at ${cut} facts`);
      assert.equal(classifyCryptoFile(part).kind, "unknown", `cut at ${cut}`);
    }
    // From the end of the first packet on, the key itself is complete and
    // keeps its facts.
    const complete = readOpenPgpKey(raw.subarray(0, 400));
    assert.equal(complete.keyId, "AE515739D4892A8E");
    assert.equal(classifyCryptoFile(raw.subarray(0, 400)).kind, "gpg");
  });

  it("yields no throw for truncations of an armoured key", () => {
    const raw = read("etc/apt/trusted.gpg.d/probe.asc");
    for (const cut of [1, 5, 30, 100, 1000]) {
      const part = raw.subarray(0, cut);
      assert.doesNotThrow(() => classifyCryptoFile(part), `cut at ${cut}`);
      assert.equal(classifyCryptoFile(part).kind, "unknown", `cut at ${cut}`);
    }
  });

  it("gives no component to a scan of a tree holding only the probes", async () => {
    const { createCryptoCertsBom } = await esmock("../cli/managedBom.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: () => undefined,
        getPluginToolComponents: () => [],
      },
    });
    const bom = await createCryptoCertsBom(PROBES, {
      multiProject: true,
      deep: true,
      includeCrypto: true,
      specVersion: 1.7,
    });
    const cryptoComponents = bom.bomJson.components.filter(
      (c) => c.type === "cryptographic-asset",
    );
    assert.deepEqual(
      cryptoComponents.map((c) => c.name),
      [],
      `no component from the probe files: ${cryptoComponents.map((c) => c.name).join(", ")}`,
    );
  });
});

describe("OpenPGP key versions", () => {
  // A key packet (tag 6, new format) of the given version: only the v4
  // layout is decoded, so a v3, v5 or v6 key keeps the file hash as its
  // identity and states no algorithm.
  const packetOfVersion = (version) => {
    const header =
      version === 3
        ? [3, 0x65, 0, 0, 0, 0, 0, 1] // creation, validity days, RSA
        : [version, 0x65, 0, 0, 0, 1]; // creation, RSA
    const body = Buffer.concat([Buffer.from(header), Buffer.alloc(40, 7)]);
    return Buffer.concat([Buffer.from([0xc6, body.length]), body]);
  };

  it("derives no facts from a v3, v5 or v6 key and keeps it a key", () => {
    for (const version of [3, 5, 6]) {
      const bytes = packetOfVersion(version);
      const facts = readOpenPgpKey(bytes);
      assert.equal(facts.keyAlgorithmOid, undefined, `v${version}`);
      assert.equal(facts.fingerprint, undefined, `v${version}`);
      assert.equal(isOpenPgpKeyPacketHead(bytes), true, `v${version}`);
      assert.equal(classifyCryptoFile(bytes).kind, "gpg", `v${version}`);
      const component = openPgpKeyComponent(bytes, { location: "/k.gpg" });
      assert.equal(component.hashes?.[0]?.alg, "SHA-256", `v${version}`);
      assert.equal(
        component.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef,
        undefined,
      );
    }
  });

  it("names the Ed25519 and Ed448 algorithm ids of RFC 9580", () => {
    for (const [algorithm, oid, bits] of [
      [27, "1.3.101.112", 256],
      [28, "1.3.101.113", 456],
    ]) {
      const body = Buffer.concat([
        Buffer.from([4, 0x65, 0x00, 0x00, 0x00, algorithm]),
        Buffer.alloc(57, 9),
      ]);
      const facts = readOpenPgpKey(
        Buffer.concat([Buffer.from([0xc6, body.length]), body]),
      );
      assert.equal(facts.keyAlgorithmOid, oid);
      assert.equal(facts.keyBits, bits);
    }
  });
});

describe("the OpenPGP reader is total", () => {
  it("clamps the unhashed subpacket area to its signature packet", () => {
    // A signature whose unhashed area states 0xffff octets and a subpacket
    // length that needs four more octets than the packet holds.
    const key = read("etc/apt/trusted.gpg.d/probe.gpg").subarray(0, 400);
    const signature = Buffer.from([
      0x88, 10, 4, 0x13, 1, 8, 0, 0, 0xff, 0xff, 0xff, 0x01,
    ]);
    const bytes = Buffer.concat([key, signature]);
    assert.doesNotThrow(() => readOpenPgpKey(bytes));
    assert.equal(readOpenPgpKey(bytes).keyId, "AE515739D4892A8E");
  });

  it("never throws for seeded corruption of the fixture keys", () => {
    let seed = 4964;
    const next = (limit) => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed % limit;
    };
    const originals = [
      read("etc/apt/trusted.gpg.d/probe.gpg"),
      read("etc/apt/trusted.gpg.d/probe.asc"),
      read("usr/share/keyrings/probe-ed-archive-keyring.gpg"),
    ];
    for (let index = 0; index < 4000; index++) {
      const bytes = Buffer.from(originals[index % originals.length]);
      for (let flips = 1 + next(4); flips > 0; flips--) {
        bytes[next(bytes.length)] = next(256);
      }
      const cut = bytes.subarray(0, 1 + next(bytes.length));
      assert.doesNotThrow(() => readOpenPgpKey(cut), `case ${index}`);
      assert.doesNotThrow(() => classifyCryptoFile(cut), `case ${index}`);
    }
  });
});

describe("looksLikeKeyMaterial on DER certificates", () => {
  const SINGLE = resolve("test", "data", "cbom-nonconformant", "single");
  const headOf = (der) => der.subarray(0, KEY_MATERIAL_HEAD_BYTES);
  const tlv = (tag, ...parts) => {
    const content = Buffer.concat(parts);
    const length = Buffer.alloc(4);
    length.writeUInt8(tag, 0);
    length.writeUInt8(0x82, 1);
    length.writeUInt16BE(content.length, 2);
    return Buffer.concat([length, content]);
  };
  const oid = Buffer.from("06032b6570", "hex");
  const algorithm = tlv(0x30, oid);
  const integer = tlv(0x02, Buffer.from([1]));
  const time = tlv(0x17, Buffer.from("260101000000Z"));
  const rdn = tlv(
    0x31,
    tlv(
      0x30,
      Buffer.from("0603550403", "hex"),
      tlv(0x0c, Buffer.alloc(60, 97)),
    ),
  );
  const name = tlv(0x30, rdn);
  const certificate = (...fields) =>
    tlv(0x30, tlv(0x30, ...fields), algorithm, tlv(0x03, Buffer.alloc(65)));

  it("recognises every certificate of the nonconformant set", () => {
    const files = readdirSync(SINGLE).filter((file) => file.endsWith(".der"));
    assert.ok(files.length > 100);
    const missed = files.filter(
      (file) => !looksLikeKeyMaterial(headOf(readFileSync(join(SINGLE, file)))),
    );
    assert.deepStrictEqual(missed, []);
  });

  it("recognises a certificate whose issuer runs past the head", () => {
    const issuer = tlv(0x30, ...Array(80).fill(rdn));
    assert.ok(issuer.length > KEY_MATERIAL_HEAD_BYTES);
    const der = certificate(integer, algorithm, issuer, tlv(0x30, time, time));
    assert.equal(looksLikeKeyMaterial(headOf(der)), true);
  });

  it("does not take other SEQUENCEs for certificates", () => {
    const others = {
      revocationList: certificate(integer, algorithm, name, time, time),
      noValidity: certificate(integer, algorithm, name, name),
      noName: certificate(integer, algorithm, tlv(0x30, integer), name),
      noSerial: certificate(algorithm, name, tlv(0x30, time, time)),
      longNotAName: certificate(
        integer,
        algorithm,
        tlv(0x30, Buffer.alloc(5000)),
      ),
      nested: tlv(0x30, tlv(0x30, tlv(0x30, integer))),
      zeros: Buffer.concat([Buffer.from("30820100", "hex"), Buffer.alloc(256)]),
    };
    for (const [label, der] of Object.entries(others)) {
      assert.equal(looksLikeKeyMaterial(headOf(der)), false, label);
    }
  });

  it("answers for every truncation of a certificate head", () => {
    const der = readFileSync(join(SINGLE, "ber-indefinite.der"));
    for (let length = 0; length <= der.length; length++) {
      assert.doesNotThrow(() => looksLikeKeyMaterial(der.subarray(0, length)));
    }
  });
});
