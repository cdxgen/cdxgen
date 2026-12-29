import { readFileSync } from "node:fs";
import { join } from "node:path";

import { strict as assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
import {
  algorithmFamilies,
  algorithmPrimitiveNames,
  applyAlgorithmProperties,
  classicalSecurityStrength,
  curveDigits,
  curveSecurityStrength,
  familyRules,
  resolveAlgorithmFamily,
  resolveAlgorithmPrimitive,
  resolveEllipticCurve,
  statedKeySize,
} from "./cryptoAlgorithmFamily.js";
import { canonicalAlgorithm } from "./cryptoIdentity.js";

const cryptoDefs = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "cryptography-defs.schema.json"),
    "utf-8",
  ),
);
const FAMILY_ENUM = new Set(cryptoDefs.definitions.algorithmFamiliesEnum.enum);
const CURVE_ENUM = new Set(cryptoDefs.definitions.ellipticCurvesEnum.enum);

describe("resolveAlgorithmFamily()", () => {
  it("maps OID-style names to the algorithmFamily enum", () => {
    const cases = [
      ["aes128-GCM", "AES"],
      ["aes256-CBC", "AES"],
      ["sha-256", "SHA-2"],
      ["sha-384", "SHA-2"],
      ["sha3-256", "SHA-3"],
      ["ecdsaWithSHA256", "ECDSA"],
      ["ecdsaWithSHA1", "ECDSA"],
      ["hmacWithSHA256", "HMAC"],
      ["sha256WithRSAEncryption", "RSASSA-PKCS1"],
      ["PBKDF2", "PBKDF2"],
      ["ecdhHKDF-SHA256", "ECDH"],
      ["HKDF-SHA256", "HKDF"],
      ["rsaesOaep", "RSAES-OAEP"],
      ["rsassaPss", "RSASSA-PSS"],
    ];
    for (const [name, expected] of cases) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        expected,
        `${name} should map to ${expected}`,
      );
    }
  });

  it("maps the stateful hash-based signature names to their own family, not to their hash (#4948)", () => {
    // The set names carry the hash function as a token, so the HBS rules
    // must run before the SHA-2 and SHA-3 rules read it as the answer.
    const cases = [
      ["LMS_SHA256_M32_H10", "LMS"],
      ["LMS_SHAKE_M32_H10", "LMS"],
      ["LMOTS_SHA256_N32_W8", "LMS"],
      ["LMOTS_SHAKE_N24_W4", "LMS"],
      ["HSS-LMS", "LMS"],
      ["hssLmsHashSig", "LMS"],
      ["XMSS-SHA2_10_256", "XMSS"],
      ["XMSS-SHAKE256_10_192", "XMSS"],
      ["XMSSMT-SHA2_20/2_256", "XMSS"],
      ["XMSSMT-SHAKE256_20/4_192", "XMSS"],
      ["WOTSP-SHA2_256", "XMSS"],
      ["WOTSP-SHAKE256_192", "XMSS"],
    ];
    for (const [name, expected] of cases) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        expected,
        `${name} should map to ${expected}`,
      );
    }
  });

  it("maps a digest paired with DSA to DSA, not to the digest", () => {
    const cases = [
      ["SHA1withDSA", "DSA"],
      ["SHA224withDSA", "DSA"],
      ["SHA256withDSA", "DSA"],
      ["SHA256withDSAinP1363Format", "DSA"],
      ["NONEwithDSA", "DSA"],
      ["dsaWithSha1", "DSA"],
      ["dsaWithSha224", "DSA"],
      ["dsaWithSha256", "DSA"],
      ["dsa-with-sha256", "DSA"],
      ["id-dsa-with-sha3-256", "DSA"],
      ["DSA-SHA1", "DSA"],
      ["DSA-SHA256", "DSA"],
      ["DSA-SHA2-256", "DSA"],
      ["DSA-SHA3-256", "DSA"],
      ["DSA-RIPEMD160", "DSA"],
      ["SHA256withECDSA", "ECDSA"],
      ["ecdsaWithSHA256", "ECDSA"],
      ["id-ml-dsa-65", "ML-DSA"],
      ["id-hash-ml-dsa-65-with-sha512", "ML-DSA"],
      ["id-slh-dsa-sha2-128s", "SLH-DSA"],
    ];
    for (const [name, expected] of cases) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        expected,
        `${name} should map to ${expected}`,
      );
    }
    assert.notStrictEqual(resolveAlgorithmFamily("kcdsaWithSHA1"), "DSA");
    assert.notStrictEqual(resolveAlgorithmFamily("kcdsaWithHAS160"), "DSA");
  });

  it("maps a digest paired with RSA to RSASSA-PKCS1, not to the digest", () => {
    const cases = [
      ["SHA1withRSA", "RSASSA-PKCS1"],
      ["SHA256withRSA", "RSASSA-PKCS1"],
      ["sha256WithRSAEncryption", "RSASSA-PKCS1"],
      ["rsaWithSHA1", "RSASSA-PKCS1"],
      ["rsaWithSha256", "RSASSA-PKCS1"],
      ["RSA-SHA1", "RSASSA-PKCS1"],
      ["RSA-SHA256", "RSASSA-PKCS1"],
      ["RSA-SHA2-256", "RSASSA-PKCS1"],
      ["RSA-SHA3-256", "RSASSA-PKCS1"],
      ["RSA-RIPEMD160", "RSASSA-PKCS1"],
      ["RSA_PKCS1_SHA256", "RSASSA-PKCS1"],
      ["RSA_PKCS1_SHA3_512", "RSASSA-PKCS1"],
    ];
    for (const [name, expected] of cases) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        expected,
        `${name} should map to ${expected}`,
      );
    }
    // The encryption schemes are not signatures, PSS keeps its own family,
    // and a bare RSA name resolves as it did before the rule widened.
    assert.strictEqual(resolveAlgorithmFamily("RSAES-OAEP"), "RSAES-OAEP");
    assert.strictEqual(
      resolveAlgorithmFamily("RSAES-PKCS1-v1_5"),
      "RSAES-PKCS1",
    );
    assert.strictEqual(resolveAlgorithmFamily("RSA-PSS"), "RSASSA-PSS");
    assert.strictEqual(resolveAlgorithmFamily("rsassaPss"), "RSASSA-PSS");
    assert.strictEqual(resolveAlgorithmFamily("RSA"), undefined);
    // Other signature families are untouched by the RSA spellings.
    assert.strictEqual(resolveAlgorithmFamily("SHA256withECDSA"), "ECDSA");
    assert.strictEqual(resolveAlgorithmFamily("Ed25519"), "EdDSA");
    assert.strictEqual(resolveAlgorithmFamily("ML-DSA-65"), "ML-DSA");
    assert.strictEqual(resolveAlgorithmFamily("SLH-DSA-SHA2-128s"), "SLH-DSA");
  });

  it("returns a family that is always a valid enum member", () => {
    const names = [
      "AES",
      "ECDSA",
      "EdDSA",
      "ML-KEM",
      "ML-DSA",
      "SLH-DSA",
      "ChaCha20-Poly1305",
      "BLAKE2b",
    ];
    for (const name of names) {
      const family = resolveAlgorithmFamily(name);
      assert.ok(family, `${name} should resolve`);
      assert.ok(FAMILY_ENUM.has(family), `${family} must be in the enum`);
    }
  });

  it("returns undefined for names with no defensible mapping", () => {
    assert.strictEqual(resolveAlgorithmFamily(""), undefined);
    assert.strictEqual(
      resolveAlgorithmFamily("totally-unknown-scheme"),
      undefined,
    );
  });
});

describe("resolveEllipticCurve()", () => {
  it("maps common curve aliases to the ellipticCurve enum", () => {
    const cases = [
      ["P-256", "nist/P-256"],
      ["secp256r1", "secg/secp256r1"],
      ["prime256v1", "x962/prime256v1"],
      ["P-384", "nist/P-384"],
      ["P-521", "nist/P-521"],
      ["secp256k1", "secg/secp256k1"],
      ["Ed25519", "other/Ed25519"],
      ["Ed448", "other/Ed448"],
      ["X25519", "other/Curve25519"],
      ["brainpoolP256r1", "brainpool/brainpoolP256r1"],
      ["SM2", "oscaa/SM2"],
      ["BLS12-381", "bls/BLS12-381"],
    ];
    for (const [name, expected] of cases) {
      const result = resolveEllipticCurve(name);
      assert.strictEqual(
        result.ellipticCurve,
        expected,
        `${name} -> ${expected}`,
      );
      assert.ok(CURVE_ENUM.has(result.ellipticCurve));
    }
  });

  it("falls back to the deprecated free-text curve property when unmappable", () => {
    const result = resolveEllipticCurve("weird-curve-XYZ");
    assert.strictEqual(result.ellipticCurve, undefined);
    assert.strictEqual(result.curve, "weird-curve-XYZ");
    assert.ok(!CURVE_ENUM.has(result.curve));
  });

  it("returns nothing when no curve is named", () => {
    assert.deepStrictEqual(resolveEllipticCurve(""), {});
    assert.deepStrictEqual(resolveEllipticCurve(undefined), {});
  });
});

describe("applyAlgorithmProperties()", () => {
  it("sets algorithmFamily, primitive, and ellipticCurve on an algorithm component", () => {
    const component = {
      type: "cryptographic-asset",
      name: "ecdsaWithSHA256",
      cryptoProperties: { assetType: "algorithm", oid: "1.2.840.10045.4.3.2" },
    };
    applyAlgorithmProperties(component, {
      name: "ecdsaWithSHA256",
      primitive: "signature",
      curve: "P-256",
    });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.algorithmFamily,
      "ECDSA",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.primitive,
      "signature",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.ellipticCurve,
      "nist/P-256",
    );
  });

  it("does not read the digest of a signature name as a key size", () => {
    for (const name of [
      "RSA-SHA1",
      "RSA-SHA224",
      "RSA-SHA256",
      "RSA-SHA384",
      "RSA-SHA512",
      "RSA-SHA512/256",
      "RSA-SHA-512",
      "RSA-SHA3-256",
      "RSA-SHA3256",
      "RSA-RIPEMD160",
      "SHA256withRSA",
      "SHA256-RSA",
      "RSASSA-PSS",
      "RSASSA-PSS-SHA384",
      "RSASSA-PSS-SHAKE128",
      "RSA-OAEP-256",
      "RSA-OAEP-512",
      "DSA-SHA1",
      "DSA-SHA256",
      "DSA-SHA3-256",
      "dsa-with-SHA256",
      "ECDSA-SHA256",
      "ECDSA-SHA3-256",
      "HMAC-SHA-256",
      "AES-128-GCM",
      "ed25519ph",
    ]) {
      const component = { name, cryptoProperties: { assetType: "algorithm" } };
      assert.strictEqual(statedKeySize(component), undefined, name);
      applyAlgorithmProperties(component, { name });
      assert.strictEqual(
        component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
        undefined,
        name,
      );
    }
    // A digest size beside the scheme name is not a key size either.
    assert.strictEqual(
      statedKeySize({
        name: "RSA-SHA256",
        cryptoProperties: {
          algorithmProperties: { parameterSetIdentifier: "256" },
        },
      }),
      undefined,
    );
  });

  it("keeps the key size a name states beside its digest", () => {
    for (const [name, keyFamily, keySize] of [
      ["RSA-512", "rsa", 512],
      ["RSA-2047", "rsa", 2047],
      ["RSA2048", "rsa", 2048],
      ["RSA-2048-SHA256", "rsa", 2048],
      ["RSA-1024-SHA512", "rsa", 1024],
      ["RSA-SHA256-2048", "rsa", 2048],
      ["RSASSA-PSS-3072", "rsa", 3072],
      ["RSA-OAEP-2048", "rsa", 2048],
      ["DSA-1024", "ff", 1024],
      ["DSA-2048-SHA256", "ff", 2048],
      ["FFDH-2048", "ff", 2048],
      ["ffdhe3072", "ff", 3072],
    ]) {
      assert.deepStrictEqual(
        statedKeySize({ name, cryptoProperties: {} }),
        { keyFamily, keySize },
        name,
      );
    }
    assert.deepStrictEqual(
      statedKeySize({
        name: "RSA",
        cryptoProperties: {
          algorithmProperties: { parameterSetIdentifier: "512" },
        },
      }),
      { keyFamily: "rsa", keySize: 512 },
    );
  });

  it("takes the curve of an EC key from its canonical name", () => {
    for (const [name, curve, level] of [
      ["ECDSA-P192", "nist/P-192", 80],
      ["ECDH-P256", "nist/P-256", 128],
      ["ECDSA-brainpoolP160r1", "brainpool/brainpoolP160r1", 80],
      ["ECDSA-SHA256", undefined, undefined],
      ["ECDSA", undefined, undefined],
    ]) {
      const component = { name, cryptoProperties: { assetType: "algorithm" } };
      applyAlgorithmProperties(component, { name });
      const properties = component.cryptoProperties.algorithmProperties;
      assert.strictEqual(properties.ellipticCurve, curve, name);
      assert.strictEqual(properties.curve, undefined, name);
      assert.strictEqual(properties.classicalSecurityLevel, level, name);
    }
  });

  it("uses the deprecated curve property for an unmappable curve", () => {
    const component = {
      type: "cryptographic-asset",
      name: "ecdsaWithSHA256",
      cryptoProperties: { assetType: "algorithm" },
    };
    applyAlgorithmProperties(component, { curve: "custom-curve" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.curve,
      "custom-curve",
    );
    assert.ok(!component.cryptoProperties.algorithmProperties.ellipticCurve);
  });

  it("does not touch non-algorithm crypto assets", () => {
    const component = {
      type: "cryptographic-asset",
      cryptoProperties: { assetType: "related-crypto-material" },
    };
    applyAlgorithmProperties(component, { name: "AES" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties,
      undefined,
    );
  });
});

describe("resolveAlgorithmPrimitive()", () => {
  it("resolves the primitive the algorithm identity alone decides", () => {
    const cases = [
      ["sha-256", "hash"],
      ["sha-512/256", "hash"],
      ["sha3-256", "hash"],
      ["md5", "hash"],
      ["ripemd160", "hash"],
      ["blake2b512", "hash"],
      ["sm3", "hash"],
      ["shake256", "xof"],
      ["hmacWithSHA256", "mac"],
      ["id-hmacWithSHA3-256", "mac"],
      ["kmacShake128", "mac"],
      ["hmacMD5", "mac"],
      ["aes256-GCM", "ae"],
      ["aes256-CCM", "ae"],
      ["chaCha20Poly1305", "ae"],
      ["aes256-CBC", "block-cipher"],
      ["aes128-ECB", "block-cipher"],
      ["des-EDE3-CBC", "block-cipher"],
      ["sm4-cbc", "block-cipher"],
      ["camellia128-cbc", "block-cipher"],
      ["rc4", "stream-cipher"],
      ["aes256-wrap", "key-wrap"],
      ["aes128-wrap-pad", "key-wrap"],
      ["cms3DESwrap", "key-wrap"],
      ["ed25519", "signature"],
      ["ecdsaWithSHA256", "signature"],
      ["sha256WithRSAEncryption", "signature"],
      ["sha1-with-rsa-signature", "signature"],
      ["rsassa-pss", "signature"],
      ["id-rsassa-pkcs1-v1_5-with-sha3-256", "signature"],
      ["dsa", "signature"],
      ["ml-dsa-65", "signature"],
      ["slh-dsa-sha2-128s", "signature"],
      ["x25519", "key-agree"],
      ["curveX448", "key-agree"],
      ["id-ecDH", "key-agree"],
      ["dhKeyAgreement", "key-agree"],
      ["dhpublicnumber", "key-agree"],
      ["ml-kem-768", "kem"],
      ["id-RSAES-OAEP", "pke"],
      ["hkdfWithSha256", "kdf"],
      ["PBKDF2", "kdf"],
      ["scrypt", "kdf"],
    ];
    for (const [name, primitive] of cases) {
      assert.strictEqual(
        resolveAlgorithmPrimitive(name),
        primitive,
        `${name} resolves to ${primitive}`,
      );
    }
  });

  it("resolves by OID when the name is not a table name", () => {
    assert.strictEqual(
      resolveAlgorithmPrimitive("unknown-name", "2.16.840.1.101.3.4.2.1"),
      "hash",
    );
    assert.strictEqual(
      resolveAlgorithmPrimitive("unknown-name", "1.3.101.112"),
      "signature",
    );
  });

  it("leaves ambiguous and bare key types undecided", () => {
    assert.strictEqual(resolveAlgorithmPrimitive("rsaEncryption"), undefined);
    assert.strictEqual(resolveAlgorithmPrimitive("rsa"), undefined);
    assert.strictEqual(resolveAlgorithmPrimitive("ecPublicKey"), undefined);
    assert.strictEqual(resolveAlgorithmPrimitive("aes"), undefined);
    assert.strictEqual(
      resolveAlgorithmPrimitive("not-an-algorithm"),
      undefined,
    );
  });
});

describe("applyAlgorithmProperties() with the primitive table", () => {
  it("lets the algorithm identity override the passed primitive", () => {
    const component = {
      type: "cryptographic-asset",
      name: "sha-256",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.2.1",
        algorithmProperties: { primitive: "signature" },
      },
    };
    applyAlgorithmProperties(component, { name: "sha-256", primitive: "kdf" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.primitive,
      "hash",
    );
  });

  it("keeps the passed primitive when the identity decides nothing", () => {
    const component = {
      type: "cryptographic-asset",
      name: "rsaEncryption",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.113549.1.1.1",
        algorithmProperties: { primitive: "pke" },
      },
    };
    applyAlgorithmProperties(component, { name: "rsaEncryption" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.primitive,
      "pke",
    );
    const generated = {
      type: "cryptographic-asset",
      name: "rsaEncryption",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.113549.1.1.1",
        algorithmProperties: {},
      },
    };
    applyAlgorithmProperties(generated, {
      name: "rsaEncryption",
      primitive: "keygen",
    });
    // keygen is not a primitive; the non-conforming value is dropped
    assert.strictEqual(
      generated.cryptoProperties.algorithmProperties.primitive,
      undefined,
    );
  });

  it("gives traced cipher suites the same primitive in any application order", () => {
    const build = () => {
      const component = {
        type: "cryptographic-asset",
        name: "aes128-CBC",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "2.16.840.1.101.3.4.1.2",
          algorithmProperties: {},
        },
      };
      applyAlgorithmProperties(component, {
        name: "aes128-CBC",
        primitive: "block-cipher",
      });
      return component.cryptoProperties.algorithmProperties.primitive;
    };
    assert.strictEqual(build(), "block-cipher");
  });

  it("gives dosai and scalasem results the table primitive in any order", () => {
    // The producers pass their own kind (dosai a family label, scalasem an
    // operation kind); once the table decides, both orders agree.
    const fromProducerFirst = () => {
      const component = {
        type: "cryptographic-asset",
        name: "sha-256",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "2.16.840.1.101.3.4.2.1",
          algorithmProperties: {},
        },
      };
      applyAlgorithmProperties(component, {
        name: "sha-256",
        primitive: "Signature",
      });
      applyAlgorithmProperties(component, { name: "sha-256" });
      return component.cryptoProperties.algorithmProperties.primitive;
    };
    const fromTableFirst = () => {
      const component = {
        type: "cryptographic-asset",
        name: "sha-256",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "2.16.840.1.101.3.4.2.1",
          algorithmProperties: {},
        },
      };
      applyAlgorithmProperties(component, { name: "sha-256" });
      applyAlgorithmProperties(component, {
        name: "sha-256",
        primitive: "Signature",
      });
      return component.cryptoProperties.algorithmProperties.primitive;
    };
    assert.strictEqual(fromProducerFirst(), "hash");
    assert.strictEqual(fromTableFirst(), "hash");
  });

  it("keeps traced key-exchange primitives the table leaves undecided", () => {
    // A NIST curve over which ECDH runs is key agreement; the table has no
    // entry for the curve alone, so the producer's value stands.
    const component = {
      type: "cryptographic-asset",
      name: "secp384r1",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.3.132.0.34",
        algorithmProperties: {},
      },
    };
    applyAlgorithmProperties(component, {
      name: "secp384r1",
      primitive: "key-agree",
    });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.primitive,
      "key-agree",
    );
  });
});

describe("classicalSecurityStrength() against SP 800-57 Part 1 Rev. 5 Table 2", () => {
  it("gives every table row its strength", () => {
    const rows = [
      ["rsa", 1024, 80],
      ["rsa", 2048, 112],
      ["rsa", 3072, 128],
      ["rsa", 7680, 192],
      ["rsa", 15360, 256],
      ["ff", 1024, 80],
      ["ff", 2048, 112],
      ["ff", 3072, 128],
      ["ff", 7680, 192],
      ["ff", 15360, 256],
      ["ec", 160, 80],
      ["ec", 224, 112],
      ["ec", 256, 128],
      ["ec", 384, 192],
      ["ec", 512, 256],
    ];
    for (const [keyFamily, size, strength] of rows) {
      assert.strictEqual(
        classicalSecurityStrength(keyFamily, size),
        strength,
        `${keyFamily}-${size}`,
      );
    }
  });

  it("gives a size between rows the strength of the row below it", () => {
    assert.strictEqual(classicalSecurityStrength("rsa", 1536), 80);
    assert.strictEqual(classicalSecurityStrength("rsa", 4096), 128);
    assert.strictEqual(classicalSecurityStrength("ff", 6144), 128);
    assert.strictEqual(classicalSecurityStrength("rsa", 8192), 192);
    assert.strictEqual(classicalSecurityStrength("ec", 192), 80);
    assert.strictEqual(classicalSecurityStrength("ec", 233), 112);
    assert.strictEqual(classicalSecurityStrength("ec", 521), 256);
  });

  it("gives a key below the first row that row's upper bound of 80", () => {
    assert.strictEqual(classicalSecurityStrength("rsa", 512), 80);
    assert.strictEqual(classicalSecurityStrength("rsa", 768), 80);
    assert.strictEqual(classicalSecurityStrength("ec", 112), 80);
  });

  it("states nothing for a size that is not a positive integer", () => {
    assert.strictEqual(classicalSecurityStrength("rsa", undefined), undefined);
    assert.strictEqual(classicalSecurityStrength("rsa", 0), undefined);
    assert.strictEqual(classicalSecurityStrength("aes", 256), undefined);
  });

  it("reads the 25519 and 448 curves by name, not by their digits", () => {
    assert.strictEqual(curveDigits("x25519"), 255);
    assert.strictEqual(curveDigits("other/Ed25519"), 255);
    assert.strictEqual(curveDigits("X448"), 448);
    assert.strictEqual(curveDigits("secp384r1"), 384);
    // RFC 7748 section 1: about 128 bits for curve25519, 224 for curve448.
    assert.strictEqual(curveSecurityStrength("X25519"), 128);
    assert.strictEqual(curveSecurityStrength("other/Ed25519"), 128);
    assert.strictEqual(curveSecurityStrength("X448"), 224);
    assert.strictEqual(curveSecurityStrength("other/Ed448"), 224);
    assert.strictEqual(curveSecurityStrength("nist/P-256"), 128);
  });

  it("levels the X25519 and Ed448 names through applyAlgorithmProperties", () => {
    const level = (name, oid) => {
      const component = {
        type: "cryptographic-asset",
        name,
        cryptoProperties: { assetType: "algorithm", oid },
      };
      applyAlgorithmProperties(component, { name });
      return component.cryptoProperties.algorithmProperties
        .classicalSecurityLevel;
    };
    assert.strictEqual(level("X25519", "1.3.101.110"), 128);
    assert.strictEqual(level("Ed25519", "1.3.101.112"), 128);
    assert.strictEqual(level("X448", "1.3.101.111"), 224);
    assert.strictEqual(level("Ed448", "1.3.101.113"), 224);
  });

  it("lets CBS-003 report RSA-512, RSA-1536 and ECDSA on P-192", async () => {
    const rules = await loadRules(join(dirNameStr, "data", "rules"));
    const rule = rules.find((r) => r.id === "CBS-003");
    assert.ok(rule, "CBS-003 exists");
    const rsa = (name) => {
      const component = {
        "bom-ref": `crypto/algorithm/${name}@1.2.840.113549.1.1.1`,
        type: "cryptographic-asset",
        name,
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.113549.1.1.1",
          algorithmProperties: { nistQuantumSecurityLevel: 0 },
        },
      };
      return applyAlgorithmProperties(component, { name });
    };
    const p192 = applyAlgorithmProperties(
      {
        "bom-ref": "crypto/algorithm/ECDSA-P192@1.2.840.10045.2.1",
        type: "cryptographic-asset",
        name: "ECDSA-P192",
        cryptoProperties: {
          assetType: "algorithm",
          oid: "1.2.840.10045.2.1",
          algorithmProperties: { algorithmFamily: "ECDSA" },
        },
      },
      { name: "ECDSA", curve: "P-192" },
    );
    const components = [rsa("RSA-512"), rsa("RSA-1536"), p192];
    for (const component of components) {
      assert.strictEqual(
        component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
        80,
        component.name,
      );
    }
    const findings = await evaluateRule(rule, {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      components,
    });
    for (const component of components) {
      assert.ok(
        findings.some(
          (finding) => finding.location?.bomRef === component["bom-ref"],
        ),
        `CBS-003 reports ${component.name}`,
      );
    }
  });
});

describe("registry drift guard (#4948)", () => {
  const pqTable = JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "crypto-pq-algorithms.json"),
      "utf-8",
    ),
  );

  it("maps the names the refreshed registry covers (issue table)", () => {
    const cases = [
      ["scrypt", "scrypt"],
      ["sm3", "SM3"],
      ["sm4-gcm", "SM4"],
      ["sm4-ccm", "SM4"],
      ["sm4-cbc", "SM4"],
      ["SM2", "SM2"],
      ["sm2encrypt", "SM2"],
      // The family follows the scheme the way sha256WithRSAEncryption
      // follows RSA: an SM3withSM2 signature is SM2 over an SM3 digest.
      ["SM3withSM2", "SM2"],
      ["Argon2id", "Argon2"],
      ["Argon2i", "Argon2"],
      ["HPKE", "HPKE"],
      ["CTR_DRBG", "CTR_DRBG"],
      ["Hash_DRBG", "Hash_DRBG"],
      ["HMAC_DRBG", "HMAC_DRBG"],
      // KMAC left the enum; it is a SHA-3 family pattern since
      // CycloneDX/specification#824.
      ["kmacShake128", "SHA-3"],
      ["kmacShake256", "SHA-3"],
      ["KMAC128", "SHA-3"],
      ["KMAC256", "SHA-3"],
      // A bare KMAC names the construction without a key length.
      ["KMAC", "SHA-3"],
      ["SHAKE128", "SHA-3"],
      ["SHAKE256", "SHA-3"],
      // The families the 2026-02-24 registry added.
      ["BIKE-L1", "BIKE"],
      ["FrodoKEM-640-AES", "FrodoKEM"],
      ["HQC-128", "HQC"],
      ["mceliece348864", "Classic-McEliece"],
      ["Falcon-512", "Falcon"],
      ["SM9-SIG", "SM9"],
      ["UMAC-128", "UMAC"],
      ["hssLmsHashSig", "LMS"],
      ["dhKeyAgreement", "FFDH"],
      ["dhpublicnumber", "FFDH"],
      ["rc2CBC", "RC2"],
      ["rc5-CBCPad", "RC5"],
      ["rsaSignatureWithsha1", "RSASSA-PKCS1"],
    ];
    for (const [name, expected] of cases) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        expected,
        `${name} should map to ${expected}`,
      );
    }
  });

  it("maps the composite ML-DSA rows to Composite-ML-DSA, not ML-DSA", () => {
    const composites = pqTable.algorithms.filter(
      (row) => row.kind === "composite",
    );
    assert.ok(composites.length > 0, "the PQ table lists composite rows");
    for (const row of composites) {
      assert.strictEqual(
        resolveAlgorithmFamily(row.name),
        "Composite-ML-DSA",
        `${row.name} should map to Composite-ML-DSA`,
      );
    }
    assert.strictEqual(resolveAlgorithmFamily("ML-DSA-65"), "ML-DSA");
    assert.strictEqual(
      resolveAlgorithmFamily("id-hash-ml-dsa-65-with-sha512"),
      "ML-DSA",
    );
  });

  it("has every crypto-pq-algorithms.json family in the enum, and every row name resolves to it", () => {
    for (const row of pqTable.algorithms) {
      assert.ok(
        algorithmFamilies.has(row.family),
        `${row.family} of ${row.name} must be in the schema enum`,
      );
      assert.strictEqual(
        resolveAlgorithmFamily(row.name),
        row.family,
        `${row.name} should resolve to its own family ${row.family}`,
      );
    }
  });

  it("gives a registry family the 1.7 enum lacks no family at all", () => {
    // The registry and the 2.0 cryptography defs name ANSI-KDF, SSH-KDF,
    // TLS-PRF, SP800-56C and RSA-X931; the 1.7 schema enum does not, and a
    // family the BOM schema would reject is worse than none. SSH-KDF
    // otherwise falls into the HKDF rule through its HKDF substring.
    for (const name of [
      "ANSI-KDF",
      "SSH-KDF",
      "TLS-PRF",
      "SP800-56C",
      "RSA-X931",
    ]) {
      assert.strictEqual(
        resolveAlgorithmFamily(name),
        undefined,
        `${name} should resolve to no family`,
      );
    }
    assert.strictEqual(resolveAlgorithmFamily("HKDF"), "HKDF");
    assert.strictEqual(resolveAlgorithmFamily("hkdfSha256"), "HKDF");
  });

  it("resolves every primitive-table name except the reviewed no-family list", () => {
    // Names the CycloneDX registry assigns no family: either an algorithm
    // the registry does not model (TIGER, HAS-160, MDC-2, SM1, SSF33,
    // Misty1, KCDSA, AuthEnc, the DEC DEA and ESDH spellings, the RSA-KEM
    // schemes, the bare rsaSignature and ssDH key types) or a composite
    // form whose family the registry leaves to the wrapped cipher
    // (cmsRC2wrap, pwriKEK, esDHwithRC2). Extend this list only with the
    // same justification, never to silence a real drift.
    const NO_REGISTRY_FAMILY = new Set([
      "authEnc128",
      "authEnc256",
      "cmsRC2wrap",
      "decDEA",
      "decDEAMAC",
      "esDH",
      "esDHwithRC2",
      "has160",
      "kcdsaWithHAS160",
      "kemRSA",
      "mdc2doubleLength",
      "mdc2singleLength",
      "misty1-cbc",
      "pwriKEK",
      "rsaKEM",
      "rsaSignature",
      "sm1_ecb",
      "ssDH",
      "ssf33_ecb",
      "tiger",
    ]);
    const missing = algorithmPrimitiveNames().filter(
      (name) => !NO_REGISTRY_FAMILY.has(name) && !resolveAlgorithmFamily(name),
    );
    assert.deepStrictEqual(
      missing,
      [],
      `primitive-table names with neither a family rule nor a reviewed reason: ${missing.join(", ")}`,
    );
  });

  it("maps every parameterSets key to its row's family (#4949)", () => {
    // The stateful rows carry the scheme OID and the set travels in the
    // name, so a set name is what a producer hands the resolver: each of
    // the approved sets, LM-OTS included, must land on its own row's
    // family and on an identity whose set matches the name.
    for (const row of pqTable.algorithms) {
      if (!row.parameterSets) {
        continue;
      }
      assert.strictEqual(
        resolveAlgorithmFamily(row.name),
        row.family,
        `${row.name} should map to ${row.family}`,
      );
      for (const set of Object.keys(row.parameterSets)) {
        assert.strictEqual(
          resolveAlgorithmFamily(set),
          row.family,
          `${set} should map to ${row.family}`,
        );
        const identity = canonicalAlgorithm({ name: set });
        assert.strictEqual(
          identity?.parameterSetIdentifier,
          set,
          `${set} should refine its scheme's identity`,
        );
        assert.strictEqual(
          identity?.algorithmFamily,
          row.family,
          `${set} should carry the family ${row.family}`,
        );
        // IR 8547 Table 3 categorises the stateful sets by hash function
        // (3 for the 192-bit-output sets, 5 for the 256-bit-output ones),
        // and the shared table carries that category on every set: the
        // identity the set name resolves to states the category of the
        // set itself (issue 5043).
        assert.strictEqual(
          identity?.nistQuantumSecurityLevel,
          row.parameterSets[set].nistQuantumSecurityLevel,
          `${set} carries the NIST category its row states`,
        );
      }
    }
  });

  it("keeps every family a rule can emit inside the enum", () => {
    // Every resolvable primitive-table name and PQ row resolves into the
    // enum by construction; the composite and no-family cases above pin the
    // two ways a rule could drift out of it (a family the enum dropped,
    // and a name that lost its rule).
    for (const name of algorithmPrimitiveNames()) {
      const family = resolveAlgorithmFamily(name);
      if (family !== undefined) {
        assert.ok(
          algorithmFamilies.has(family),
          `${name} resolved to ${family}, which the enum does not list`,
        );
      }
    }
  });

  it("keeps every family the rules and the migration tables name inside both enums (#4948)", () => {
    // The 2.0 cryptography defs are a second enum a BOM must pass through
    // (the 2.0 renderer and validator read them), so a family only one
    // enum lists is drift: the 2.0 renderer would drop the family or the
    // 2.0 validator would reject the BOM. Both packs the resolver and the
    // migration table name are checked against both enums.
    const defs20 = JSON.parse(
      readFileSync(
        join(dirNameStr, "data", "cyclonedx-2.0-cryptography-defs.schema.json"),
        "utf-8",
      ),
    );
    const families20 = new Set(defs20.definitions.algorithmFamiliesEnum.enum);
    const pqc = JSON.parse(
      readFileSync(join(dirNameStr, "data", "pqc-migration.json"), "utf-8"),
    );
    const named = [
      ...familyRules.map(([family]) => family),
      ...pqc.quantumSafeFamilies.filter((f) => !f.startsWith("$")),
    ];
    for (const family of named) {
      assert.ok(
        algorithmFamilies.has(family),
        `${family} is not in the 1.7 cryptography defs enum`,
      );
      assert.ok(
        families20.has(family),
        `${family} is not in the 2.0 cryptography defs enum`,
      );
    }
  });
});
