// Raw-TBS signature checks (issue 4929). A runtime that lacks a digest for a
// key family must give "cannot check", never "not signed"; keys that cost
// milliseconds per check are left unchecked.

import { createHash, generateKeyPairSync, sign } from "node:crypto";

import { assert, describe, it } from "poku";

import {
  MESSAGE,
  PROBE_KEYS,
  PROBE_SIGNATURES,
} from "./signatureProbeVectors.js";
import { verifyCertificateSignature } from "./signatureVerify.js";

function der(tag, content) {
  const length =
    content.length < 0x80
      ? Buffer.from([content.length])
      : content.length < 0x100
        ? Buffer.from([0x81, content.length])
        : Buffer.from([0x82, content.length >> 8, content.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, content]);
}

function oid(dotted) {
  const arcs = dotted.split(".").map(Number);
  const bytes = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const groups = [arc & 0x7f];
    for (let rest = arc >> 7; rest > 0; rest >>= 7) {
      groups.unshift((rest & 0x7f) | 0x80);
    }
    bytes.push(...groups);
  }
  return der(0x06, Buffer.from(bytes));
}

const integer = (bigint) => {
  let hex = bigint.toString(16);
  if (hex.length % 2) {
    hex = `0${hex}`;
  }
  const bytes = Buffer.from(hex, "hex");
  return der(
    0x02,
    bytes[0] & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes,
  );
};

const NULL = Buffer.from([5, 0]);

function signed(privateKey, digest, signatureOid) {
  const tbs = der(0x30, Buffer.from("to be signed, by a test key"));
  const signature = sign(digest, tbs, privateKey);
  return {
    tbs,
    algorithm: der(0x30, Buffer.concat([oid(signatureOid), NULL])),
    signature: der(0x03, Buffer.concat([Buffer.from([0]), signature])),
  };
}

function rsaSpki(modulus, exponent) {
  return der(
    0x30,
    Buffer.concat([
      der(0x30, Buffer.concat([oid("1.2.840.113549.1.1.1"), NULL])),
      der(
        0x03,
        Buffer.concat([
          Buffer.from([0]),
          der(0x30, Buffer.concat([integer(modulus), integer(exponent)])),
        ]),
      ),
    ]),
  );
}

describe("verifyCertificateSignature()", () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const spki = publicKey.export({ type: "spki", format: "der" });

  it("verifies RSA signatures with SHA-2", () => {
    const input = signed(privateKey, "sha256", "1.2.840.113549.1.1.11");
    assert.strictEqual(verifyCertificateSignature(input, spki), true);
    input.tbs[input.tbs.length - 1] ^= 1;
    assert.strictEqual(verifyCertificateSignature(input, spki), false);
  });

  it("never calls a valid RSA SHA-3 signature unsigned", () => {
    // Some runtimes (Bun) return false instead of throwing for a digest
    // their crypto library lacks; that has to read as "cannot check". The
    // signatures were made once with Node.js, so no runtime has to sign.
    const probeSpki = Buffer.from(PROBE_KEYS.rsa, "base64");
    for (const [digest, signatureOid] of [
      ["sha256", "1.2.840.113549.1.1.11"],
      ["sha3-224", "2.16.840.1.101.3.4.3.13"],
      ["sha3-256", "2.16.840.1.101.3.4.3.14"],
      ["sha3-384", "2.16.840.1.101.3.4.3.15"],
      ["sha3-512", "2.16.840.1.101.3.4.3.16"],
    ]) {
      const input = {
        tbs: MESSAGE,
        algorithm: der(0x30, Buffer.concat([oid(signatureOid), NULL])),
        signature: der(
          0x03,
          Buffer.concat([
            Buffer.from([0]),
            Buffer.from(PROBE_SIGNATURES.rsa[digest], "base64"),
          ]),
        ),
      };
      const result = verifyCertificateSignature(input, probeSpki);
      assert.ok(
        result === true || result === undefined,
        `${digest}: ${result}`,
      );
      if (digest === "sha256") {
        assert.strictEqual(result, true);
      }
    }
  });

  it("leaves oversized RSA keys unchecked", () => {
    const modulus = (1n << 3499n) | 12345n | 1n;
    const exponent = (1n << 100n) + 1n;
    const input = signed(privateKey, "sha256", "1.2.840.113549.1.1.11");
    assert.strictEqual(
      verifyCertificateSignature(input, rsaSpki(modulus, exponent)),
      undefined,
    );
    const huge = (1n << 16500n) | 1n;
    assert.strictEqual(
      verifyCertificateSignature(input, rsaSpki(huge, 65537n)),
      undefined,
    );
  });

  it("leaves DSA keys with a p over 3072 bits unchecked", () => {
    const p = (1n << 4000n) | 1n;
    const q = (1n << 255n) | 1n;
    const spkiDsa = der(
      0x30,
      Buffer.concat([
        der(
          0x30,
          Buffer.concat([
            oid("1.2.840.10040.4.1"),
            der(0x30, Buffer.concat([integer(p), integer(q), integer(2n)])),
          ]),
        ),
        der(0x03, Buffer.concat([Buffer.from([0]), integer(12345n)])),
      ]),
    );
    const input = signed(privateKey, "sha256", "2.16.840.1.101.3.4.3.2");
    assert.strictEqual(verifyCertificateSignature(input, spkiDsa), undefined);
  });

  it("does not throw on bad input", () => {
    assert.strictEqual(verifyCertificateSignature(undefined, spki), undefined);
    assert.strictEqual(
      verifyCertificateSignature({ tbs: Buffer.alloc(1) }, spki),
      undefined,
    );
    assert.ok(createHash("sha256"));
  });
});

describe("a key the verifier has no implementation for (#4983)", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const spki = publicKey.export({ type: "spki", format: "der" });

  it("reads an uncheckable composite key as unchecked, not failed", () => {
    // The signature OID names ECDSA with SHA-256 and the key OID names a
    // composite (RFC 10073): the verifier has no implementation for the
    // key, which is not the same as a signature that was checked and
    // failed. A self-signed root of that shape stays self-signed
    // (unverified) instead of becoming a non-self-signed intermediate.
    const input = signed(privateKey, "sha256", "1.2.840.10045.4.3.2");
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "1.3.6.1.5.5.7.6.46"),
      undefined,
    );
    // The same signature under a key the verifier knows is a real mismatch.
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "1.2.840.113549.1.1.1"),
      false,
    );
  });

  it("checks a key the NIST arc names classically (#4983)", () => {
    // 2.16.840.1.101.3.4.3.1 to .16 are the classical DSA, ECDSA and RSA
    // names of the NIST arc (DSA with SHA-2, the SHA-3 names of all three
    // families); the arc as a whole is not PQ, so a key named by one of
    // them is a key this verifier knows and the mismatch is checked and
    // failed, not unchecked. The PQ signatures are .17 to .31, and ML-KEM
    // is 2.16.840.1.101.3.4.4.x.
    const input = signed(privateKey, "sha256", "1.2.840.10045.4.3.2");
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "2.16.840.1.101.3.4.3.2"),
      false,
    );
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "2.16.840.1.101.3.4.3.13"),
      false,
    );
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "2.16.840.1.101.3.4.3.20"),
      undefined,
    );
    assert.strictEqual(
      verifyCertificateSignature(input, spki, "2.16.840.1.101.3.4.4.2"),
      undefined,
    );
  });
});
