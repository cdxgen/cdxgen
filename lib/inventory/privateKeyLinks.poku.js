// The public side of private key files and the link from a private key to the
// certificates and the public key of the same key pair. The expected hashes
// come from node:crypto, or from ssh-keygen and openssl for the OpenSSH
// fixtures, never from the reader under test.

import { createHash, generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  classifyCryptoFile,
  linkPrivateKeysToCertificates,
  privateKeyContainerProperties,
} from "./certificates.js";

const ROOT = resolve("test", "data", "cbom-key-material", "r");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function keyPair(type, options) {
  try {
    const { publicKey, privateKey } = generateKeyPairSync(type, options);
    return {
      privateKey,
      hash: sha256(publicKey.export({ type: "spki", format: "der" })),
    };
  } catch {
    // The runtime cannot make this key type.
    return undefined;
  }
}

describe("the public key hash of a private key file", () => {
  const rsa = { modulusLength: 2048 };
  for (const [type, options, encodings] of [
    ["rsa", rsa, ["pkcs8", "pkcs1"]],
    ["rsa-pss", rsa, ["pkcs8"]],
    ["ec", { namedCurve: "P-256" }, ["pkcs8", "sec1"]],
    ["ec", { namedCurve: "P-384" }, ["pkcs8", "sec1"]],
    ["dsa", { modulusLength: 2048, divisorLength: 256 }, ["pkcs8"]],
  ]) {
    it(`matches the certificate form for ${type} ${options.namedCurve || ""}`, () => {
      const pair = keyPair(type, options);
      if (!pair) {
        return;
      }
      // A PKCS#8 DSA key states the parameters and the private value only.
      const expected = type === "dsa" ? undefined : pair.hash;
      for (const encoding of encodings) {
        for (const format of ["pem", "der"]) {
          let bytes;
          try {
            bytes = Buffer.from(
              pair.privateKey.export({ type: encoding, format }),
            );
          } catch {
            continue;
          }
          const found = classifyCryptoFile(bytes);
          assert.equal(found.kind, "private-key", `${encoding} ${format}`);
          assert.equal(found.spkiSha256, expected, `${encoding} ${format}`);
        }
      }
    });
  }

  it("states the size of an RSA-PSS key", () => {
    const pair = keyPair("rsa-pss", rsa);
    let der;
    try {
      der = pair.privateKey.export({ type: "pkcs8", format: "der" });
    } catch {
      // The runtime cannot make or write this key type.
      return;
    }
    assert.equal(classifyCryptoFile(Buffer.from(der)).keyBits, 2048);
  });

  it("gives no hash when the file does not state the public key", () => {
    const { privateKey } = keyPair("ed25519");
    const plain = privateKey.export({ type: "pkcs8", format: "der" });
    const ed = classifyCryptoFile(Buffer.from(plain));
    assert.equal(ed.keyAlgorithmOid, "1.3.101.112");
    assert.equal(ed.spkiSha256, undefined);
  });

  it("reads the publicKey field of an RFC 5958 key", () => {
    const { privateKey, hash } = keyPair("ed25519");
    const der = Buffer.from(
      privateKey.export({ type: "pkcs8", format: "der" }),
    );
    const publicValue = Buffer.from(
      privateKey.export({ format: "jwk" }).x,
      "base64url",
    );
    const withPublic = Buffer.concat([
      der,
      Buffer.from([0x81, publicValue.length + 1, 0]),
      publicValue,
    ]);
    withPublic[1] = withPublic.length - 2;
    withPublic[4] = 1;
    assert.equal(classifyCryptoFile(withPublic).spkiSha256, hash);
  });

  it("does not throw or invent a hash for a cut key", () => {
    const { privateKey, hash } = keyPair("ec", { namedCurve: "P-256" });
    const der = Buffer.from(
      privateKey.export({ type: "pkcs8", format: "der" }),
    );
    for (let length = 0; length < der.length; length++) {
      assert.notEqual(
        classifyCryptoFile(der.subarray(0, length)).spkiSha256,
        hash,
      );
    }
  });

  it("reads the public part of an OpenSSH container, encrypted or not", () => {
    for (const [file, hash] of [
      [
        "etc/ssh/ssh_host_rsa_key",
        "5d37fb56e0df7f9eecf8f7259f61566ef3e01d8e9c4a33f5cc4b23935425b54c",
      ],
      [
        "home/u/.ssh/id_ed25519",
        "78bbf190e4e81e0f9fd070496f39bd06d6d2ad69e4ea293beb9b12de90f9db77",
      ],
      [
        "home/u/.ssh/id_enc_ed25519",
        "3559525077bd149700e947f35d569d8e6438a7f3f256e6e205a7b4a9c44286af",
      ],
    ]) {
      const found = classifyCryptoFile(readFileSync(resolve(ROOT, file)));
      assert.equal(found.spkiSha256, hash, file);
    }
  });

  it("accepts only a SHA-256 from a report", () => {
    assert.deepEqual(privateKeyContainerProperties({ spkiSha256: "abcd" }), []);
    assert.deepEqual(
      privateKeyContainerProperties({ spkiSha256: "AB".repeat(32) }),
      [{ name: "cdx:crypto:spkiSha256", value: "ab".repeat(32) }],
    );
  });
});

describe("linkPrivateKeysToCertificates()", () => {
  const HASH = "ab".repeat(32);
  const asset = (ref, type, hash) => ({
    "bom-ref": ref,
    type: "cryptographic-asset",
    cryptoProperties:
      type === "certificate"
        ? { assetType: "certificate" }
        : {
            assetType: "related-crypto-material",
            relatedCryptoMaterialProperties: { type },
          },
    properties: hash ? [{ name: "cdx:crypto:spkiSha256", value: hash }] : [],
  });

  it("links by hash alone, keeps other edges and is repeatable", () => {
    const bom = {
      components: [
        asset("key", "private-key", HASH),
        asset("key-other", "private-key", "cd".repeat(32)),
        asset("key-unknown", "private-key"),
        asset("cert-b", "certificate", HASH.toUpperCase()),
        asset("cert-a", "certificate", HASH),
        asset("cert-unknown", "certificate"),
        asset("public", "public-key", HASH),
        asset("store", "other", HASH),
        { "bom-ref": "library", type: "library" },
      ],
      dependencies: [
        { ref: "key", dependsOn: ["kept"] },
        { ref: "library", dependsOn: [] },
      ],
    };
    const expected = [
      { ref: "key", dependsOn: ["cert-a", "cert-b", "kept", "public"] },
      { ref: "library", dependsOn: [] },
    ];
    assert.deepEqual(linkPrivateKeysToCertificates(bom).dependencies, expected);
    assert.deepEqual(linkPrivateKeysToCertificates(bom).dependencies, expected);
  });

  it("leaves a BOM without a match as it is", () => {
    const bom = { components: [asset("key", "private-key", HASH)] };
    assert.equal(linkPrivateKeysToCertificates(bom).dependencies, undefined);
    assert.equal(linkPrivateKeysToCertificates(undefined), undefined);
  });

  it("bounds the certificates of one key and keeps the public key", () => {
    const bom = {
      components: [
        asset("key", "private-key", HASH),
        asset("z-public", "public-key", HASH),
      ],
    };
    for (let i = 0; i < 150; i++) {
      bom.components.push(asset(`cert-${i}`, "certificate", HASH));
    }
    const [entry] = linkPrivateKeysToCertificates(bom).dependencies;
    assert.equal(entry.dependsOn.length, 101);
    assert.ok(entry.dependsOn.includes("z-public"));
  });
});
