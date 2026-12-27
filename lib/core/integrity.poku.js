import { createHash } from "node:crypto";

import { assert, describe, it } from "poku";

import {
  collectLockFileHashes,
  createExternalReferenceAdder,
  integrityOf,
  parseIntegrity,
  toCycloneDxHash,
} from "./integrity.js";

const SHA512 = createHash("sha512").update("a").digest("base64");
const SHA1 = createHash("sha1").update("a").digest("base64");

describe("parseIntegrity()", () => {
  it("reads a single hash", () => {
    assert.deepStrictEqual(parseIntegrity(`sha512-${SHA512}`), [
      { algorithm: "sha512", digest: SHA512 },
    ]);
  });

  it("reads several hashes separated by any whitespace", () => {
    assert.deepStrictEqual(
      parseIntegrity(`  sha1-${SHA1}\tsha512-${SHA512}\n`),
      [
        { algorithm: "sha1", digest: SHA1 },
        { algorithm: "sha512", digest: SHA512 },
      ],
    );
  });

  it("keeps every hash of one algorithm", () => {
    const parsed = parseIntegrity(`sha512-${SHA512} sha512-AAAA`);
    assert.strictEqual(parsed.length, 2);
    assert.strictEqual(parsed[1].digest, "AAAA");
  });

  it("ignores options after the digest", () => {
    assert.deepStrictEqual(parseIntegrity(`sha512-${SHA512}?foo=bar?baz`), [
      { algorithm: "sha512", digest: SHA512 },
    ]);
  });

  it("splits at the first dash only", () => {
    assert.deepStrictEqual(parseIntegrity("sha256-ab-cd"), []);
  });

  it("skips unknown algorithms and malformed tokens", () => {
    assert.deepStrictEqual(parseIntegrity("md5-AAAA"), []);
    assert.deepStrictEqual(parseIntegrity("sha512"), []);
    assert.deepStrictEqual(parseIntegrity("-AAAA"), []);
    assert.deepStrictEqual(parseIntegrity("sha512-"), []);
    assert.deepStrictEqual(parseIntegrity("sha512-===="), []);
    assert.deepStrictEqual(parseIntegrity("sha512-AA=A"), []);
    assert.deepStrictEqual(parseIntegrity("sha512-AAA==="), []);
    assert.deepStrictEqual(parseIntegrity("sha512-not_base64"), []);
    assert.deepStrictEqual(parseIntegrity("sha512-AA$A"), []);
  });

  it("keeps the valid hashes next to invalid ones", () => {
    assert.deepStrictEqual(parseIntegrity(`junk md5-AA sha1-${SHA1} sha1-!`), [
      { algorithm: "sha1", digest: SHA1 },
    ]);
  });

  it("returns nothing for empty or non-string input", () => {
    for (const value of ["", "   ", undefined, null, 42, {}]) {
      assert.deepStrictEqual(parseIntegrity(value), []);
    }
  });
});

describe("integrityOf()", () => {
  it("hashes with sha512 by default", () => {
    assert.strictEqual(integrityOf("a"), `sha512-${SHA512}`);
  });

  it("names the algorithm it used", () => {
    assert.strictEqual(integrityOf("a", "sha1"), `sha1-${SHA1}`);
  });

  it("hashes strings as UTF-8 and buffers as given", () => {
    assert.strictEqual(integrityOf("é"), integrityOf(Buffer.from("é", "utf8")));
  });

  it("matches the known SRI value for an empty input", () => {
    assert.strictEqual(
      integrityOf(""),
      "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==",
    );
  });

  it("round-trips through parseIntegrity()", () => {
    const [entry] = parseIntegrity(integrityOf("payload", "sha384"));
    assert.strictEqual(entry.algorithm, "sha384");
    assert.strictEqual(
      entry.digest,
      createHash("sha384").update("payload").digest("base64"),
    );
  });
});

const hex = (length, char = "a") => char.repeat(length);

describe("toCycloneDxHash()", () => {
  it("names each algorithm a lock file can write the CycloneDX way", () => {
    for (const [name, alg, length] of [
      ["md5", "MD5", 32],
      ["sha1", "SHA-1", 40],
      ["SHA256", "SHA-256", 64],
      ["sha-384", "SHA-384", 96],
      ["sha512", "SHA-512", 128],
      ["sha3_256", "SHA3-256", 64],
      ["SHA3-384", "SHA3-384", 96],
      ["sha3_512", "SHA3-512", 128],
      ["blake2b", "BLAKE2b-256", 64],
      ["blake2b", "BLAKE2b-512", 128],
      ["blake2b_384", "BLAKE2b-384", 96],
      ["blake3", "BLAKE3", 64],
      ["streebog-256", "Streebog-256", 64],
    ]) {
      assert.deepStrictEqual(toCycloneDxHash(name, hex(length, "A")), {
        alg,
        content: hex(length),
      });
    }
  });

  it("omits what CycloneDX cannot hold", () => {
    for (const [name, digest] of [
      ["sha224", hex(56)],
      ["blake2s", hex(64)],
      ["shake_128", hex(64)],
      ["constructor", hex(64)],
      ["__proto__", hex(64)],
      ["toString", hex(64)],
      ["sha256", hex(63)],
      ["sha256", hex(128)],
      ["sha256", hex(64, "g")],
      ["sha256", ""],
      ["sha256", `${hex(64)}\n`],
      ["sha256", 5],
      ["sha256", undefined],
      [undefined, hex(64)],
      ["blake2b", hex(40)],
      ["blake2b_256", hex(128)],
      ["blake3", hex(50)],
    ]) {
      assert.strictEqual(toCycloneDxHash(name, digest), undefined, name);
    }
  });
});

describe("collectLockFileHashes()", () => {
  it("reads the string and the table forms", () => {
    const sha256 = { alg: "SHA-256", content: hex(64) };
    assert.deepStrictEqual(
      collectLockFileHashes({ hash: `sha256:${hex(64)}` }),
      [sha256],
    );
    assert.deepStrictEqual(
      collectLockFileHashes({ hashes: { sha256: hex(64), md5: hex(32) } }),
      [{ alg: "MD5", content: hex(32) }, sha256],
    );
  });

  it("is undefined rather than empty", () => {
    for (const file of [
      undefined,
      {},
      { hash: "" },
      { hash: hex(64) },
      { hash: `sha224:${hex(56)}` },
      { hash: ["sha256"] },
      { hashes: {} },
      { hashes: "sha256" },
    ]) {
      assert.strictEqual(collectLockFileHashes(file), undefined);
    }
  });

  it("leaves out an algorithm given two different digests", () => {
    assert.deepStrictEqual(
      collectLockFileHashes({
        hashes: { sha256: hex(64), "sha-256": hex(64, "b"), md5: hex(32) },
      }),
      [{ alg: "MD5", content: hex(32) }],
    );
  });
});

describe("createExternalReferenceAdder()", () => {
  const sha = (char) => [{ alg: "SHA-256", content: hex(64, char) }];
  const add = (...references) => {
    const list = [];
    const addReference = createExternalReferenceAdder(list, (r) => r.url);
    references.forEach(addReference);
    return list;
  };

  it("keeps the hashes whichever sighting comes first", () => {
    const bare = { url: "u" };
    const hashed = { url: "u", hashes: sha("a") };
    assert.deepStrictEqual(add(bare, hashed), [hashed]);
    assert.deepStrictEqual(add(hashed, bare), [hashed]);
    assert.strictEqual(bare.hashes, undefined, "the input is not changed");
  });

  it("unites the algorithms of two sightings", () => {
    const md5 = { alg: "MD5", content: hex(32) };
    assert.deepStrictEqual(
      add({ url: "u", hashes: sha("a") }, { url: "u", hashes: [md5] }),
      [{ url: "u", hashes: [...sha("a"), md5] }],
    );
  });

  it("lists conflicting digests as separate references", () => {
    const first = { url: "u", hashes: sha("a") };
    const second = { url: "u", hashes: sha("b") };
    assert.deepStrictEqual(add(first, second, { url: "u" }, second), [
      first,
      second,
    ]);
  });

  it("bounds the entries one key can hold", () => {
    const many = [..."0123456789"].map((c) => ({ url: "u", hashes: sha(c) }));
    assert.strictEqual(add(...many).length, 4);
  });
});
