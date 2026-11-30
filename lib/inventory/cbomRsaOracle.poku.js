// The oracle of the cbom-js-rsa expectations: every fact the expectation
// table rests on is checked here against Node.js itself. The fixture modules
// of test/data/cbom-js-rsa run with keys generated in memory, one shared
// pair per key type, and nothing is written to disk and no key material
// leaves this process.

import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

const require = createRequire(import.meta.url);
const corpusDir = join(
  fileURLToPath(new URL(".", import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "cbom-js-rsa",
);
const fixture = (folder, name) => require(join(corpusDir, folder, name));

const crypto = require("node:crypto");
const { RSA_NO_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PSS_PADDING } =
  crypto.constants;

const secret = crypto.randomBytes(32);
const data = Buffer.from("a release to sign");

// One shared pair per key type: the fixtures that take a key argument get
// these, and the fixtures that make their own keys make their own.
const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const dsa = crypto.generateKeyPairSync("dsa", {
  modulusLength: 2048,
  divisorLength: 256,
});
const pss = crypto.generateKeyPairSync("rsa-pss", {
  modulusLength: 2048,
  hashAlgorithm: "sha384",
});

const opensAs = (sealed, options) => {
  try {
    return crypto.privateDecrypt(options, sealed).equals(secret);
  } catch {
    return false;
  }
};
const verifies = (scheme, signature) => {
  try {
    return crypto.verify(scheme, data, rsa.publicKey, signature);
  } catch {
    return false;
  }
};

describe("cbom-js-rsa oracle", () => {
  it("encryption/: which padding opens what the fixture sealed", () => {
    const bKey = fixture("encryption", "b-key.js");
    const sealedSha1 = bKey.seal(rsa.publicKey, secret);
    assert.ok(
      opensAs(sealedSha1, {
        key: rsa.privateKey,
        padding: RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha1",
      }),
      "b-key.js:5: the key argument alone runs OAEP with SHA-1",
    );
    assert.ok(
      !opensAs(sealedSha1, { key: rsa.privateKey, oaepHash: "sha256" }),
      "b-key.js:5: the call does not run OAEP with SHA-256",
    );

    const dOptions = fixture("encryption", "d-options-name.js");
    assert.ok(
      opensAs(dOptions.seal(rsa.publicKey, secret), {
        key: rsa.privateKey,
        oaepHash: "sha256",
      }),
      "d-options-name.js:6: the options object of a name keeps its oaepHash",
    );

    const gNoPadding = fixture("encryption", "g-no-padding.js");
    // A raw RSA block has the size of the modulus and must stay below it.
    const block = Buffer.concat([Buffer.alloc(1), crypto.randomBytes(255)]);
    const sealedRaw = gNoPadding.raw(rsa.publicKey, block);
    assert.ok(
      sealedRaw.equals(gNoPadding.raw(rsa.publicKey, block)),
      "g-no-padding.js:5: the raw block transforms deterministically",
    );
    assert.ok(
      crypto
        .privateDecrypt(
          { key: rsa.privateKey, padding: RSA_NO_PADDING },
          sealedRaw,
        )
        .equals(block),
      "g-no-padding.js:5: the call runs with no padding",
    );
    assert.throws(
      () =>
        crypto.privateDecrypt(
          { key: rsa.privateKey, padding: RSA_PKCS1_OAEP_PADDING },
          sealedRaw,
        ),
      "g-no-padding.js:5: the output opens as no OAEP ciphertext",
    );

    const aOptions = fixture("encryption", "a-options.js");
    assert.ok(
      opensAs(aOptions.seal(rsa.publicKey, secret), {
        key: rsa.privateKey,
        oaepHash: "sha256",
      }),
      "a-options.js:5: the control keeps its explicit digest",
    );
  });

  it("signature/: which scheme verifies what the fixtures signed", () => {
    const aPrivateEncrypt = fixture("signature", "a-private-encrypt.js");
    // The DigestInfo block of a PKCS #1 v1.5 signature with SHA-256.
    const digestInfo = Buffer.concat([
      Buffer.from("3031300d060960864801650304020105000420", "hex"),
      crypto.createHash("sha256").update(data).digest(),
    ]);
    const signedBlock = aPrivateEncrypt.signBlock(rsa.privateKey, digestInfo);
    assert.ok(
      crypto.verify("sha256", data, rsa.publicKey, signedBlock),
      "a-private-encrypt.js:5: privateEncrypt gives an RSASSA-PKCS1-v1_5 signature",
    );
    assert.ok(
      signedBlock.equals(crypto.sign("sha256", data, rsa.privateKey)),
      "a-private-encrypt.js:5: the output is byte for byte what crypto.sign gives",
    );

    const bPublicDecrypt = fixture("signature", "b-public-decrypt.js");
    assert.ok(
      bPublicDecrypt
        .openBlock(rsa.publicKey, crypto.sign("sha256", data, rsa.privateKey))
        .equals(digestInfo),
      "b-public-decrypt.js:5: publicDecrypt reads the signature block back",
    );

    const cSign = fixture("signature", "c-sign-own-key.js");
    const made = cSign.signWithNewKey(data);
    assert.ok(
      crypto.verify("sha256", data, made.publicKey, made.signature),
      "c-sign-own-key.js:6: the one-call signature verifies as PKCS #1 v1.5",
    );
    assert.ok(
      !crypto.verify(
        "sha256",
        data,
        { key: made.publicKey, padding: RSA_PKCS1_PSS_PADDING },
        made.signature,
      ),
      "c-sign-own-key.js:6: the one-call signature is no PSS signature",
    );

    const dSign = fixture("signature", "d-sign-own-key-pss.js");
    const pssMade = dSign.signWithNewKey(data);
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        { key: pssMade.publicKey, padding: RSA_PKCS1_PSS_PADDING },
        pssMade.signature,
      ),
      "d-sign-own-key-pss.js:6: the PSS padding makes an RSASSA-PSS signature",
    );
    assert.ok(
      !crypto.verify("sha256", data, pssMade.publicKey, pssMade.signature),
      "d-sign-own-key-pss.js:6: the PSS signature verifies as no PKCS #1 v1.5 signature",
    );

    const eSign = fixture("signature", "e-sign-own-pss-key.js");
    const pssKeyMade = eSign.signWithNewKey(data);
    assert.strictEqual(
      pssKeyMade.publicKey.asymmetricKeyType,
      "rsa-pss",
      "e-sign-own-pss-key.js:6: the key type alone says PSS",
    );
    assert.ok(
      crypto.verify("sha256", data, pssKeyMade.publicKey, pssKeyMade.signature),
      "e-sign-own-pss-key.js:6: an rsa-pss key signs with its own parameters",
    );

    const fSign = fixture("signature", "f-sign-pss.js");
    assert.ok(
      !verifies("sha256", fSign.sign(rsa.privateKey, data)),
      "f-sign-pss.js:5: the PSS signature of an outside key verifies as no PKCS #1 v1.5 signature",
    );
    const gVerify = fixture("signature", "g-verify-pss.js");
    assert.ok(
      gVerify.verify(
        rsa.publicKey,
        data,
        crypto.sign("sha256", data, {
          key: rsa.privateKey,
          padding: RSA_PKCS1_PSS_PADDING,
        }),
      ),
      "g-verify-pss.js:5: the verify side of f checks the PSS signature",
    );
    const hSign = fixture("signature", "h-sign-pkcs1.js");
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        rsa.publicKey,
        hSign.sign(rsa.privateKey, data),
      ),
      "h-sign-pkcs1.js:5: the PKCS #1 v1.5 padding signs what verifies",
    );
    const jSign = fixture("signature", "j-sign-key.js");
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        rsa.publicKey,
        jSign.sign(rsa.privateKey, data),
      ),
      "j-sign-key.js:5: the key alone signs RSASSA-PKCS1-v1_5",
    );
  });

  it("the four raw RSA calls refuse every key that is not rsa", () => {
    const others = [
      ec,
      dsa,
      crypto.generateKeyPairSync("ed25519"),
      crypto.generateKeyPairSync("x25519"),
      crypto.generateKeyPairSync("ml-kem-768"),
    ];
    const calls = [
      ["publicEncrypt", (pair) => crypto.publicEncrypt(pair.publicKey, secret)],
      [
        "privateDecrypt",
        (pair) => crypto.privateDecrypt(pair.privateKey, secret),
      ],
      [
        "privateEncrypt",
        (pair) => crypto.privateEncrypt(pair.privateKey, secret),
      ],
      ["publicDecrypt", (pair) => crypto.publicDecrypt(pair.publicKey, secret)],
    ];
    for (const [callName, run] of calls) {
      for (const pair of others) {
        assert.throws(
          () => run(pair),
          `${callName} accepts a key of type ${pair.privateKey.asymmetricKeyType}`,
        );
      }
    }
  });

  it("extra/: the call shapes keep the facts they are expected to carry", () => {
    // The fixtures that make their own key check their own signature; the
    // oracle checks they run and return what the shape gives.
    const x06 = fixture("extra", "x06-createsign-unchained.js");
    assert.strictEqual(
      x06.signWithNewKey(data),
      true,
      "x06:9: the Sign object under a name signs what its Verify object checks",
    );
    assert.ok(
      Buffer.isBuffer(x06.signPss(data)),
      "x06:19: the unchained sign with PSS gives a signature",
    );

    const x14 = fixture("extra", "x14-ec-padding-hint.js");
    assert.ok(
      Buffer.isBuffer(x14.sign(data)),
      "x14:6: the fixture with the PSS constant beside an EC key runs",
    );
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        ec.publicKey,
        crypto.sign("sha256", data, {
          key: ec.privateKey,
          padding: RSA_PKCS1_PSS_PADDING,
        }),
      ),
      "x14:6: the PSS padding constant with an EC key still signs ECDSA",
    );
    assert.strictEqual(
      x14.notCrypto(rsa.publicKey, data),
      data,
      "x14:9: the box method is no node:crypto call",
    );

    const x08 = fixture("extra", "x08-other-key-types.js");
    assert.ok(
      Buffer.isBuffer(x08.rsaSha3(data)) &&
        Buffer.isBuffer(x08.ecUnchained(data)),
      "x08: the self-keyed fixtures run and give signatures",
    );

    const x10 = fixture("extra", "x10-async-callback.js");
    x10.signLater(data, (error, signature) => {
      assert.ifError(error);
      assert.ok(
        Buffer.isBuffer(signature),
        "x10:7: the callback form of crypto.sign gives a signature",
      );
    });

    // RSA-SHA256 beside an EC key is a digest alias: the same EC key signs
    // one ECDSA signature under both names.
    const x09 = fixture("extra", "x09-scheme-digest.js");
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        ec.publicKey,
        x09.sign(ec.privateKey, data),
      ),
      "x09:5: RSA-SHA256 beside an EC key verifies as ECDSA with SHA-256",
    );
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        ec.publicKey,
        crypto.sign("RSA-SHA256", data, ec.privateKey),
      ),
      "x09:5: crypto.sign('RSA-SHA256', ..) with an EC key verifies as ECDSA with SHA-256",
    );
  });

  it("matrix/: the digest the table records is the digest Node.js signs with", () => {
    const m01 = fixture("matrix", "m01-digest-matrix.js");

    // A null digest is SHA-256 for an rsa key, and for an EC key.
    assert.ok(
      crypto
        .sign(null, data, rsa.privateKey)
        .equals(crypto.sign("sha256", data, rsa.privateKey)),
      "m01:3: crypto.sign(null, ..) with an rsa key is the SHA-256 signature",
    );
    assert.ok(
      crypto.verify(
        "sha256",
        data,
        ec.publicKey,
        crypto.sign(null, data, ec.privateKey),
      ),
      "m01:7: crypto.sign(null, ..) with an EC key verifies as ECDSA with SHA-256",
    );
    // The fixtures of the matrix make their own key in every function, so
    // the oracle checks they run and give one signature block each.
    for (const name of [
      "rsaNull",
      "rsaSha3",
      "rsaMd5",
      "rsaS512t",
      "ecNull",
      "ecSha3",
      "ecSha1",
      "dsaSha1",
      "ecRsaName",
      "ecCreateSignRsaName",
      "pssKeySha3",
      "pssKeyNull",
    ]) {
      assert.ok(
        Buffer.isBuffer(m01[name](data)),
        `m01: ${name} runs and gives a signature`,
      );
    }
    // An rsa-pss key signs with the digest its generation states when the
    // call passes none, here SHA-384.
    assert.ok(
      crypto.verify(
        "sha384",
        data,
        pss.publicKey,
        crypto.sign(null, data, pss.privateKey),
      ),
      "m01:14: the rsa-pss key parameters state the SHA-384 digest of a null digest",
    );
  });
});
