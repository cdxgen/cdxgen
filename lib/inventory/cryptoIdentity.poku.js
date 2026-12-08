import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { strict as assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import {
  applyAlgorithmProperties,
  resolveAlgorithmFamily,
} from "./cryptoAlgorithmFamily.js";
import {
  buildAlgorithmBomRef,
  canonicalAlgorithm,
  isPostQuantumAlgorithmOid,
  keyAlgorithmName,
  pqAlgorithmEntry,
  signatureAlgorithmName,
  x509KeyForbiddenInCertificate,
} from "./cryptoIdentity.js";
import { classifyPqcCryptoAsset } from "./pqcMigration.js";

const TABLE_FILE = join(dirNameStr, "data", "crypto-pq-algorithms.json");
// The digest the vendored copy in cdxgen-plugins-bin
// (thirdparty/trustinspector/pqtable/crypto-pq-algorithms.json and its
// checksums.sha256) must keep. Both sides hash the content with CRLF
// normalised, so a Windows checkout does not create a false drift.
const EXPECTED_TABLE_SHA256 =
  "fb406f5e4d81fad94e964c9ef5843e92835f4654c4d05044d0bd1ba64825f6c9";

describe("crypto-pq-algorithms.json drift guard", () => {
  it("matches the digest vendored into cdxgen-plugins-bin", () => {
    const normalized = readFileSync(TABLE_FILE, "utf-8").replaceAll(
      "\r\n",
      "\n",
    );
    const actual = createHash("sha256")
      .update(normalized, "utf-8")
      .digest("hex");
    assert.strictEqual(actual, EXPECTED_TABLE_SHA256);
  });
});

describe("canonicalAlgorithm()", () => {
  it("resolves a post-quantum OID to the registry identity", () => {
    assert.deepStrictEqual(
      canonicalAlgorithm({ oid: "2.16.840.1.101.3.4.3.18" }),
      {
        kind: "pq",
        name: "ML-DSA-65",
        oid: "2.16.840.1.101.3.4.3.18",
        algorithmFamily: "ML-DSA",
        primitive: "signature",
        parameterSetIdentifier: "65",
        nistQuantumSecurityLevel: 3,
        ellipticCurve: undefined,
        identityKey: "2.16.840.1.101.3.4.3.18",
        bomRef: "crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18",
      },
    );
  });

  it("resolves a post-quantum name the way a code call spells it", () => {
    // The Node type string and the WebCrypto name land on the same identity.
    assert.strictEqual(
      canonicalAlgorithm({ name: "ml-dsa-65" })?.bomRef,
      canonicalAlgorithm({ name: "ML-DSA-65" })?.bomRef,
    );
    assert.strictEqual(
      canonicalAlgorithm({ name: "ml-kem-768" })?.name,
      "ML-KEM-768",
    );
    assert.strictEqual(
      canonicalAlgorithm({ name: "ml-kem-768" })?.nistQuantumSecurityLevel,
      3,
    );
  });

  it("splits RSA by modulus length and never guesses one", () => {
    const sized = canonicalAlgorithm({
      oid: "1.2.840.113549.1.1.1",
      keyBits: 2048,
    });
    assert.strictEqual(sized.name, "RSA-2048");
    assert.strictEqual(
      sized.bomRef,
      "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
    );
    assert.strictEqual(sized.parameterSetIdentifier, "2048");
    assert.strictEqual(sized.nistQuantumSecurityLevel, 0);
    const bare = canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1" });
    assert.strictEqual(bare.name, "RSA");
    assert.strictEqual(
      bare.bomRef,
      "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
    );
    assert.strictEqual(bare.identityKey, "1.2.840.113549.1.1.1|");
  });

  it("splits EC keys by curve, by OID or by name", () => {
    const byOid = canonicalAlgorithm({
      oid: "1.2.840.10045.2.1",
      curveOid: "1.2.840.10045.3.1.7",
    });
    assert.strictEqual(byOid.name, "ECDSA-P256");
    assert.strictEqual(byOid.ellipticCurve, "nist/P-256");
    assert.strictEqual(
      byOid.bomRef,
      "crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256",
    );
    // Node's P-256 and OpenSSL's prime256v1 are the same curve as the OID.
    const byNodeName = canonicalAlgorithm({
      oid: "1.2.840.10045.2.1",
      curve: "P-256",
    });
    assert.strictEqual(byNodeName.bomRef, byOid.bomRef);
    const byOpenSslName = canonicalAlgorithm({
      oid: "1.2.840.10045.2.1",
      curve: "prime256v1",
    });
    assert.strictEqual(byOpenSslName.bomRef, byOid.bomRef);
    const unknown = canonicalAlgorithm({ oid: "1.2.840.10045.2.1" });
    assert.strictEqual(unknown.name, "ECDSA");
    assert.strictEqual(unknown.bomRef, "crypto/algorithm/EC@1.2.840.10045.2.1");
    const sm2 = canonicalAlgorithm({
      oid: "1.2.840.10045.2.1",
      curveOid: "1.2.156.10197.1.301",
    });
    assert.strictEqual(sm2.name, "SM2");
    assert.strictEqual(sm2.identityKey, "1.2.840.10045.2.1|SM2");
    assert.strictEqual(
      sm2.bomRef,
      "crypto/algorithm/SM2@1.2.840.10045.2.1-SM2",
    );
  });

  it("resolves RSASSA-PSS to one identity whatever the key size", () => {
    const asKey = canonicalAlgorithm({
      oid: "1.2.840.113549.1.1.10",
      keyBits: 2048,
    });
    const asSignature = canonicalAlgorithm({
      oid: "1.2.840.113549.1.1.10",
      role: "signature",
    });
    assert.strictEqual(asKey.bomRef, asSignature.bomRef);
    assert.strictEqual(asKey.name, "RSASSA-PSS");
    assert.strictEqual(asKey.algorithmFamily, "RSASSA-PSS");
  });

  it("names signature-only OIDs the way Go names them", () => {
    const identity = canonicalAlgorithm({ oid: "1.2.840.113549.1.1.11" });
    assert.strictEqual(identity.name, "SHA256-RSA");
    assert.strictEqual(identity.primitive, "signature");
    assert.strictEqual(
      identity.bomRef,
      "crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
    );
    // The certificate path and the code path land on one component.
    assert.strictEqual(
      identity.bomRef,
      canonicalAlgorithm({ name: "sha256WithRSAEncryption" })?.bomRef,
    );
  });

  it("fixes the capitalisation the two producers disagreed on", () => {
    // The registry lists the key-agreement curves as `x25519|x448` under
    // ECDH (data/cryptography-defs.json), so the name and the family follow.
    const x25519 = canonicalAlgorithm({ name: "x25519" });
    assert.strictEqual(x25519?.name, "x25519");
    assert.strictEqual(x25519?.algorithmFamily, "ECDH");
    assert.strictEqual(
      canonicalAlgorithm({ name: "ed25519" })?.name,
      "Ed25519",
    );
  });

  it("carries a generic OID's parameter set into the ref", () => {
    const identity = canonicalAlgorithm({
      oid: "1.2.840.113549.1.3.1",
      parameterSet: 2048,
    });
    // FFDH[-{namedGroup}] is the registry's spelling of finite-field DH.
    assert.strictEqual(identity.name, "FFDH-2048");
    assert.strictEqual(
      identity.bomRef,
      "crypto/algorithm/FFDH-2048@1.2.840.113549.1.3.1-2048",
    );
  });

  it("returns undefined when no OID maps the detection", () => {
    assert.strictEqual(
      canonicalAlgorithm({ name: "definitely-not-an-algorithm" }),
      undefined,
    );
    assert.strictEqual(canonicalAlgorithm({ oid: "9.9.9.9.9" }), undefined);
    assert.strictEqual(canonicalAlgorithm({}), undefined);
  });

  it("names HashML-DSA and flags the certificate prohibition", () => {
    assert.strictEqual(
      canonicalAlgorithm({ oid: "2.16.840.1.101.3.4.3.32" })?.name,
      "HashML-DSA-44-SHA512",
    );
    assert.strictEqual(
      x509KeyForbiddenInCertificate("2.16.840.1.101.3.4.3.32"),
      true,
    );
    assert.strictEqual(
      x509KeyForbiddenInCertificate("2.16.840.1.101.3.4.3.35"),
      false,
    );
    assert.strictEqual(
      x509KeyForbiddenInCertificate("2.16.840.1.101.3.4.3.18"),
      false,
    );
  });

  it("names composite ML-DSA from RFC 10073", () => {
    const identity = canonicalAlgorithm({ oid: "1.3.6.1.5.5.7.6.41" });
    assert.strictEqual(identity.name, "MLDSA65-RSA3072-PSS-SHA512");
    assert.strictEqual(identity.kind, "composite");
    assert.strictEqual(identity.nistQuantumSecurityLevel, undefined);
    assert.strictEqual(isPostQuantumAlgorithmOid("1.3.6.1.5.5.7.6.41"), true);
  });

  it("keeps the classical naming helpers consistent", () => {
    assert.strictEqual(
      keyAlgorithmName({ oid: "1.2.840.113549.1.1.1", bits: 3072 }),
      "RSA-3072",
    );
    assert.strictEqual(
      keyAlgorithmName({ oid: "2.16.840.1.101.3.4.3.18" }),
      "ML-DSA-65",
    );
    assert.strictEqual(
      signatureAlgorithmName({ oid: "1.2.840.10045.4.3.2" }),
      "ECDSA-SHA256",
    );
    assert.strictEqual(
      signatureAlgorithmName({ oid: "2.16.840.1.101.3.4.3.18" }),
      "ML-DSA-65",
    );
    assert.strictEqual(
      buildAlgorithmBomRef("RSA", "1.2.840.113549.1.1.1"),
      "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
    );
    assert.strictEqual(
      pqAlgorithmEntry("2.16.840.1.101.3.4.4.2")?.parameterSet,
      "768",
    );
  });
});

describe("resolveAlgorithmFamily()", () => {
  it("keeps the FIPS families for the registry names", () => {
    assert.strictEqual(resolveAlgorithmFamily("ML-KEM-768"), "ML-KEM");
    assert.strictEqual(resolveAlgorithmFamily("ML-DSA-65"), "ML-DSA");
    assert.strictEqual(resolveAlgorithmFamily("SLH-DSA-SHA2-128s"), "SLH-DSA");
  });

  it("gives a TLS hybrid group no family", () => {
    assert.strictEqual(resolveAlgorithmFamily("X25519MLKEM768"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("SecP384r1MLKEM1024"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("SecP256r1MLKEM768"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("curveSM2MLKEM768"), undefined);
    assert.strictEqual(
      resolveAlgorithmFamily("X25519Kyber768Draft00"),
      undefined,
    );
  });

  it("gives the pre-standard names no family", () => {
    assert.strictEqual(resolveAlgorithmFamily("Kyber768"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("kyber1024-ke"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("Dilithium3"), undefined);
    assert.strictEqual(resolveAlgorithmFamily("SPHINCS+-SHA2-128s"), undefined);
  });

  it("reads the Go-style RSA signature names as RSASSA-PKCS1", () => {
    assert.strictEqual(resolveAlgorithmFamily("SHA256-RSA"), "RSASSA-PKCS1");
    assert.strictEqual(resolveAlgorithmFamily("MD5-RSA"), "RSASSA-PKCS1");
    assert.strictEqual(resolveAlgorithmFamily("SHA1-RSA"), "RSASSA-PKCS1");
  });
});

describe("pqcMigration pre-standard names", () => {
  it("classifies a pre-standard PQ algorithm as quantum-safe, so no risk", () => {
    // The resolver gives Kyber no family and the migration classes hold no
    // ML-KEM entry: a post-quantum algorithm, by whatever name, lists no
    // quantum-vulnerability risk.
    const component = {
      type: "cryptographic-asset",
      name: "Kyber768",
      "bom-ref": "crypto/algorithm/Kyber768@1.3.6.1.4.1.44690.2.1.1",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.3.6.1.4.1.44690.2.1.1",
      },
    };
    assert.strictEqual(classifyPqcCryptoAsset(component), undefined);
    const fips = {
      type: "cryptographic-asset",
      name: "ML-KEM-768",
      "bom-ref": "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "2.16.840.1.101.3.4.4.2",
        algorithmProperties: {
          algorithmFamily: "ML-KEM",
          primitive: "kem",
        },
      },
    };
    assert.strictEqual(classifyPqcCryptoAsset(fips), undefined);
  });
});

describe("canonicalAlgorithm() round trip", () => {
  it("resolves a name it produced back to the same identity", () => {
    for (const oid of [
      "2.16.840.1.101.3.4.1",
      "2.16.840.1.101.3.4.1.46",
      "2.16.840.1.101.3.4.2.1",
      "2.16.840.1.101.3.4.2.3",
      "1.2.840.113549.2.9",
      "1.2.840.113549.1.1.11",
      "1.3.101.110",
    ]) {
      const byOid = canonicalAlgorithm({ oid });
      const byName = canonicalAlgorithm({ name: byOid.name });
      assert.strictEqual(byName?.oid, oid, `${byOid.name} resolves to ${oid}`);
      assert.strictEqual(byName.bomRef, byOid.bomRef);
    }
  });
});

describe("classical security level and family on key identities (#4961)", () => {
  it("levels RSA keys from their modulus and leaves the family to the enum", () => {
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 1024 })
        ?.classicalSecurityLevel,
      80,
    );
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 2048 })
        ?.classicalSecurityLevel,
      112,
    );
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 3072 })
        ?.classicalSecurityLevel,
      128,
    );
    // A 4096-bit modulus is past the 3072-bit row of SP 800-57 Table 2 and
    // short of the 7680-bit row, so it reaches 128 bits.
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 4096 })
        ?.classicalSecurityLevel,
      128,
    );
    // A 512-bit modulus is below the first row, whose strength is "<= 80".
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 512 })
        ?.classicalSecurityLevel,
      80,
    );
    // The CycloneDX family enum has the RSASSA and RSAES schemes, not the
    // plain RSA key type.
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.113549.1.1.1", keyBits: 1024 })
        ?.algorithmFamily,
      undefined,
    );
  });

  it("gives DSA keys the DSA family and the finite-field level", () => {
    const dsa = canonicalAlgorithm({ oid: "1.2.840.10040.4.1", keyBits: 1024 });
    assert.strictEqual(dsa?.algorithmFamily, "DSA");
    assert.strictEqual(dsa?.classicalSecurityLevel, 80);
  });

  it("levels EC keys from their curve", () => {
    assert.strictEqual(
      canonicalAlgorithm({
        oid: "1.2.840.10045.2.1",
        curve: "P-256",
      })?.classicalSecurityLevel,
      128,
    );
    assert.strictEqual(
      canonicalAlgorithm({
        oid: "1.2.840.10045.2.1",
        curve: "secp384r1",
      })?.classicalSecurityLevel,
      192,
    );
    // P-192 is in the 160-223 row, P-521 in the 512-and-above row.
    assert.strictEqual(
      canonicalAlgorithm({
        oid: "1.2.840.10045.2.1",
        curve: "P-192",
      })?.classicalSecurityLevel,
      80,
    );
    assert.strictEqual(
      canonicalAlgorithm({
        oid: "1.2.840.10045.2.1",
        curve: "P-521",
      })?.classicalSecurityLevel,
      256,
    );
  });

  it("levels a finite-field key establishment group from its name", () => {
    const modp = canonicalAlgorithm({
      oid: "1.2.840.113549.1.3.1",
      parameterSet: "modp14",
    });
    // modp14 is a 2048-bit group: 112 bits of security per SP 800-57.
    assert.strictEqual(modp?.classicalSecurityLevel, 112);
    const ffdhe = canonicalAlgorithm({
      oid: "1.2.840.113549.1.3.1",
      parameterSet: "ffdhe3072",
    });
    assert.strictEqual(ffdhe?.classicalSecurityLevel, 128);
  });

  it("keeps every data row cited in crypto-classical-strength.json", () => {
    const strength = JSON.parse(
      readFileSync(
        join(dirNameStr, "data", "crypto-classical-strength.json"),
        "utf-8",
      ),
    );
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(strength.lastUpdated));
    assert.ok(strength.source?.url);
    for (const section of ["rsa", "ff", "ec"]) {
      assert.ok(strength[section]?.source, `${section} cites its source`);
      for (const value of Object.values(strength[section].modulusBits ?? {})) {
        assert.ok(Number.isInteger(value) && value > 0);
      }
    }
    assert.ok(strength.namedGroups?.source);
  });
});

describe("applyAlgorithmProperties() levels producer-shaped components (#4961)", () => {
  it("gives a golem sha-1 asset the SHA-1 family and no invented level", () => {
    const component = {
      type: "cryptographic-asset",
      name: "sha-1",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.3.14.3.2.26",
        algorithmProperties: { primitive: "hash" },
      },
    };
    applyAlgorithmProperties(component, { name: "sha-1" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.algorithmFamily,
      "SHA-1",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
      undefined,
    );
  });

  it("gives an atom RSA flow component its modulus level", () => {
    const component = {
      type: "cryptographic-asset",
      name: "RSA-1024",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.113549.1.1.1",
        algorithmProperties: { nistQuantumSecurityLevel: 0 },
      },
    };
    applyAlgorithmProperties(component, { name: "RSA-1024" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
      80,
    );
  });

  it("gives a DSA key its family and level, and never overwrites a level", () => {
    const component = {
      type: "cryptographic-asset",
      name: "DSA-1024",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.10040.4.1",
        algorithmProperties: {},
      },
    };
    applyAlgorithmProperties(component, { name: "DSA-1024" });
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.algorithmFamily,
      "DSA",
    );
    assert.strictEqual(
      component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
      80,
    );
    const levelled = {
      type: "cryptographic-asset",
      name: "RSA-2048",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { classicalSecurityLevel: 112 },
      },
    };
    applyAlgorithmProperties(levelled, { name: "RSA-2048" });
    assert.strictEqual(
      levelled.cryptoProperties.algorithmProperties.classicalSecurityLevel,
      112,
    );
  });

  it("gives nothing to an algorithm whose name states no key size", () => {
    const unknown = {
      type: "cryptographic-asset",
      name: "mystery",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {},
      },
    };
    applyAlgorithmProperties(unknown, { name: "mystery" });
    assert.deepEqual(unknown.cryptoProperties.algorithmProperties, {});
  });
});
