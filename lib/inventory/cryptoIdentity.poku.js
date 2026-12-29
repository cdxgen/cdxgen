import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { strict as assert, describe, it } from "poku";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { dirNameStr } from "../core/paths.js";
import { resetRunState } from "../core/runState.js";
import {
  applyAlgorithmProperties,
  resolveAlgorithmFamily,
} from "./cryptoAlgorithmFamily.js";
import {
  buildAlgorithmBomRef,
  canonicalAlgorithm,
  isClassicalSignatureAlgorithmOid,
  isPostQuantumAlgorithmOid,
  keyAlgorithmName,
  pqAlgorithmEntry,
  pqAlgorithmOidByName,
  publicKeyType,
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
  "4e89523f34b59b92c7db5f4cac01ce49e94dc15124ae50ff25c0edf3473731be";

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

describe("the Montgomery and Edwards curve identities (#5015)", () => {
  // RFC 7748 and RFC 8032 name the curve each algorithm runs on, and the
  // CycloneDX registry names it in the ellipticCurves section.
  it("names the curve of x25519 and x448", () => {
    const x25519 = canonicalAlgorithm({ oid: "1.3.101.110", name: "x25519" });
    assert.strictEqual(x25519?.ellipticCurve, "other/Curve25519");
    assert.strictEqual(x25519?.algorithmFamily, "ECDH");
    assert.strictEqual(x25519?.classicalSecurityLevel, 128);
    const x448 = canonicalAlgorithm({ oid: "1.3.101.111", name: "x448" });
    assert.strictEqual(x448?.ellipticCurve, "other/Curve448");
    assert.strictEqual(x448?.classicalSecurityLevel, 224);
  });

  it("names the curve of Ed25519 and Ed448", () => {
    const ed25519 = canonicalAlgorithm({ oid: "1.3.101.112" });
    assert.strictEqual(ed25519?.name, "Ed25519");
    assert.strictEqual(ed25519?.ellipticCurve, "other/Ed25519");
    assert.strictEqual(ed25519?.algorithmFamily, "EdDSA");
    assert.strictEqual(ed25519?.classicalSecurityLevel, 128);
    const ed448 = canonicalAlgorithm({ oid: "1.3.101.113" });
    assert.strictEqual(ed448?.name, "Ed448");
    assert.strictEqual(ed448?.ellipticCurve, "other/Ed448");
    assert.strictEqual(ed448?.classicalSecurityLevel, 224);
  });
});

describe("publicKeyType() names the key the way both producers spell it (#5043)", () => {
  // The Node reader writes this name on the certificate component's
  // cdx:crypto:algorithm property when the plugin did not run, so it has
  // to match the plugin's publicKeyType (issue 5043, gap 6): SM2 for the
  // sm2p256v1 curve, the plain families for the rest, and the shared
  // table's name for a post-quantum key.
  it("names the classical families and the SM2 curve", () => {
    assert.strictEqual(publicKeyType({ oid: "1.2.840.113549.1.1.1" }), "RSA");
    assert.strictEqual(publicKeyType({ oid: "1.2.840.113549.1.1.10" }), "RSA");
    assert.strictEqual(publicKeyType({ oid: "1.2.840.10040.4.1" }), "DSA");
    assert.strictEqual(
      publicKeyType({
        oid: "1.2.840.10045.2.1",
        curveOid: "1.2.840.10045.3.1.7",
      }),
      "ECDSA",
    );
    assert.strictEqual(
      publicKeyType({
        oid: "1.2.840.10045.2.1",
        curveOid: "1.2.156.10197.1.301",
      }),
      "SM2",
    );
    // An EC key of an unstated curve is still an ECDSA key component.
    assert.strictEqual(publicKeyType({ oid: "1.2.840.10045.2.1" }), "ECDSA");
    assert.strictEqual(publicKeyType({ oid: "1.3.101.112" }), "Ed25519");
    assert.strictEqual(publicKeyType({ oid: "1.3.101.113" }), "Ed448");
    assert.strictEqual(publicKeyType({ oid: "1.3.101.110" }), "X25519");
    assert.strictEqual(publicKeyType({ oid: "1.3.101.111" }), "X448");
    assert.strictEqual(publicKeyType({}), undefined);
  });

  it("names a post-quantum key from the shared table", () => {
    assert.strictEqual(
      publicKeyType({ oid: "2.16.840.1.101.3.4.3.18" }),
      "ML-DSA-65",
    );
    assert.strictEqual(
      publicKeyType({ oid: "2.16.840.1.101.3.4.3.20" }),
      "SLH-DSA-SHA2-128s",
    );
    assert.strictEqual(
      publicKeyType({ oid: "1.2.840.113549.1.9.16.3.17" }),
      "HSS-LMS",
    );
    assert.strictEqual(publicKeyType({ oid: "1.3.6.1.5.5.7.6.34" }), "XMSS");
    assert.strictEqual(publicKeyType({ oid: "1.3.6.1.5.5.7.6.35" }), "XMSSMT");
    // An OID the identity layers know nothing about keeps the dotted OID,
    // never a guessed name.
    assert.strictEqual(publicKeyType({ oid: "1.2.3.4.5" }), "1.2.3.4.5");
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

describe("stateful hash-based signatures (#4949)", () => {
  it("resolves the HSS-LMS scheme OID with no NIST category", () => {
    const identity = canonicalAlgorithm({ oid: "1.2.840.113549.1.9.16.3.17" });
    assert.strictEqual(identity.kind, "pq");
    assert.strictEqual(identity.name, "HSS-LMS");
    assert.strictEqual(identity.algorithmFamily, "LMS");
    assert.strictEqual(identity.primitive, "signature");
    // SP 800-208 defines no NIST PQC category for the stateful schemes and
    // IR 8547 gives one to a set's hash function, so the scheme-level
    // identity, whose OID names no set, carries none: absent reads as "not
    // stated by the source", not as a failure.
    assert.strictEqual(identity.nistQuantumSecurityLevel, undefined);
    assert.strictEqual(identity.parameterSetIdentifier, undefined);
    assert.strictEqual(
      identity.bomRef,
      "crypto/algorithm/HSS-LMS@1.2.840.113549.1.9.16.3.17",
    );
    assert.ok(
      isPostQuantumAlgorithmOid("1.2.840.113549.1.9.16.3.17"),
      "the RFC 9708 OID counts as post-quantum",
    );
  });

  it("refines an HSS-LMS detection that names its parameter set", () => {
    const identity = canonicalAlgorithm({
      oid: "1.2.840.113549.1.9.16.3.17",
      name: "LMS_SHA256_M32_H10",
    });
    assert.strictEqual(identity.name, "HSS-LMS");
    assert.strictEqual(identity.parameterSetIdentifier, "LMS_SHA256_M32_H10");
    // NIST IR 8547 (final) Table 3 gives the SHA-256 sets of the stateful
    // schemes category 5, so the refined identity carries the set's level.
    assert.strictEqual(identity.nistQuantumSecurityLevel, 5);
    assert.strictEqual(
      identity.bomRef,
      "crypto/algorithm/HSS-LMS@1.2.840.113549.1.9.16.3.17-LMS_SHA256_M32_H10",
    );
    // An LM-OTS set name refines the same row: the signature names both the
    // LMS set and the LM-OTS set, and SP 800-208 section 4 approves the
    // sixteen LM-OTS sets the table lists.
    const lmots = canonicalAlgorithm({ name: "LMOTS_SHA256_N32_W8" });
    assert.strictEqual(lmots.oid, "1.2.840.113549.1.9.16.3.17");
    assert.strictEqual(lmots.parameterSetIdentifier, "LMOTS_SHA256_N32_W8");
    assert.strictEqual(lmots.nistQuantumSecurityLevel, 5);
    const setFacts = pqAlgorithmEntry("1.2.840.113549.1.9.16.3.17")
      .parameterSets["LMS_SHA256_M32_H10"];
    // The facts SP 800-208 states about a set: the hash function, the
    // output size n, the tree height, and the security strength in bits
    // sections 1 and 3 target, plus the category IR 8547 gives the set's
    // hash function.
    assert.strictEqual(setFacts.hashFunction, "SHA-256");
    assert.strictEqual(setFacts.outputBytes, 32);
    assert.strictEqual(setFacts.treeHeight, 10);
    assert.strictEqual(setFacts.securityStrengthBits, 256);
    assert.strictEqual(setFacts.nistQuantumSecurityLevel, 5);
  });

  it("resolves XMSS and XMSSMT names through the RFC 9802 OIDs", () => {
    const xmss = canonicalAlgorithm({ name: "XMSS-SHA2_10_256" });
    assert.strictEqual(xmss.oid, "1.3.6.1.5.5.7.6.34");
    assert.strictEqual(xmss.name, "XMSS");
    assert.strictEqual(xmss.algorithmFamily, "XMSS");
    assert.strictEqual(xmss.parameterSetIdentifier, "XMSS-SHA2_10_256");
    assert.strictEqual(xmss.nistQuantumSecurityLevel, 5);

    const xmssmt = canonicalAlgorithm({ name: "XMSSMT-SHAKE256_20/2_192" });
    assert.strictEqual(xmssmt.oid, "1.3.6.1.5.5.7.6.35");
    assert.strictEqual(xmssmt.name, "XMSSMT");
    assert.strictEqual(
      xmssmt.parameterSetIdentifier,
      "XMSSMT-SHAKE256_20/2_192",
    );
    // The 192-bit sets IR 8547 Table 3 places at category 3.
    assert.strictEqual(xmssmt.nistQuantumSecurityLevel, 3);
    assert.ok(
      isPostQuantumAlgorithmOid("1.3.6.1.5.5.7.6.34"),
      "the XMSS OID counts as post-quantum",
    );
    assert.ok(
      isPostQuantumAlgorithmOid("1.3.6.1.5.5.7.6.35"),
      "the XMSSMT OID counts as post-quantum",
    );
  });

  it("keys a refined identity by its OID and its set (#4949)", () => {
    // Two sets of one scheme are two keys: without the set beside the OID
    // every sighting of the scheme merged into one component and the sets
    // were lost in the merge. A sighting that names no set keeps the bare
    // OID as its key, so it stays a distinct, coarser component.
    const refined = canonicalAlgorithm({ name: "XMSS-SHA2_10_256" });
    const other = canonicalAlgorithm({ name: "XMSS-SHA2_10_192" });
    assert.strictEqual(
      refined.identityKey,
      "1.3.6.1.5.5.7.6.34|XMSS-SHA2_10_256",
    );
    assert.strictEqual(
      other.identityKey,
      "1.3.6.1.5.5.7.6.34|XMSS-SHA2_10_192",
    );
    assert.notStrictEqual(refined.identityKey, other.identityKey);
    const bare = canonicalAlgorithm({ oid: "1.3.6.1.5.5.7.6.34" });
    assert.strictEqual(bare.identityKey, "1.3.6.1.5.5.7.6.34");
    assert.strictEqual(bare.parameterSetIdentifier, undefined);
    // A scheme whose OID already names its set keeps the bare OID key.
    const plain = canonicalAlgorithm({ name: "ML-DSA-65" });
    assert.strictEqual(plain.identityKey, "2.16.840.1.101.3.4.3.18");
  });

  it("resolves the toolchain names the primary sources register (#4949)", () => {
    // BouncyCastle registers the JCA names LMS, XMSS and XMSSMT (bc-java's
    // prov LMS.java and XMSS.java), OpenSSL 3.6 the LMS keytype; each row's
    // $comment cites the registration its alias fields carry.
    assert.strictEqual(
      canonicalAlgorithm({ name: "LMS" }).oid,
      "1.2.840.113549.1.9.16.3.17",
    );
    assert.strictEqual(
      pqAlgorithmOidByName("lms"),
      "1.2.840.113549.1.9.16.3.17",
    );
    assert.strictEqual(
      canonicalAlgorithm({ name: "XMSS" }).oid,
      "1.3.6.1.5.5.7.6.34",
    );
    assert.strictEqual(pqAlgorithmOidByName("XMSSMT"), "1.3.6.1.5.5.7.6.35");
    const lmsRow = pqAlgorithmEntry("1.2.840.113549.1.9.16.3.17");
    assert.strictEqual(lmsRow.javaName, "LMS");
    assert.strictEqual(lmsRow.openSslName, "LMS");
    const xmssRow = pqAlgorithmEntry("1.3.6.1.5.5.7.6.34");
    assert.strictEqual(xmssRow.javaName, "XMSS");
    assert.strictEqual(xmssRow.openSslName, undefined);
    const xmssmtRow = pqAlgorithmEntry("1.3.6.1.5.5.7.6.35");
    assert.strictEqual(xmssmtRow.javaName, "XMSSMT");
    assert.strictEqual(xmssmtRow.openSslName, undefined);
    assert.match(xmssmtRow.$comment, /XMSS\.java/);
    for (const row of [lmsRow, xmssRow, xmssmtRow]) {
      assert.match(
        row.$comment,
        /BouncyCastle|No primary source/,
        `${row.name} cites its alias sources`,
      );
    }
  });

  it("lists every SP 800-208 approved set and none of the unapproved ones", () => {
    const lms = pqAlgorithmEntry("1.2.840.113549.1.9.16.3.17");
    const lmsSets = Object.keys(lms.parameterSets);
    // The twenty LMS sets of sections 4.1 to 4.4 and the sixteen LM-OTS
    // sets of the same sections.
    assert.strictEqual(lmsSets.length, 36);
    for (const height of [5, 10, 15, 20, 25]) {
      for (const [prefix, n] of [
        ["SHA256", 32],
        ["SHAKE", 32],
        ["SHA256", 24],
        ["SHAKE", 24],
      ]) {
        assert.ok(
          lmsSets.includes(`LMS_${prefix}_M${n}_H${height}`),
          `LMS_${prefix}_M${n}_H${height} is listed`,
        );
      }
    }
    for (const [prefix, n] of [
      ["SHA256", 32],
      ["SHA256", 24],
      ["SHAKE", 32],
      ["SHAKE", 24],
    ]) {
      for (const w of [1, 2, 4, 8]) {
        assert.ok(
          lmsSets.includes(`LMOTS_${prefix}_N${n}_W${w}`),
          `LMOTS_${prefix}_N${n}_W${w} is listed`,
        );
      }
    }
    const xmss = pqAlgorithmEntry("1.3.6.1.5.5.7.6.34");
    const xmssSets = Object.keys(xmss.parameterSets);
    assert.strictEqual(xmssSets.length, 12);
    // RFC 8391's SHA-512, SHAKE128 and SHAKE256 sets are not approved by
    // SP 800-208, so no 512-output set and no bare SHAKE name is listed.
    assert.ok(xmssSets.every((set) => !set.includes("512")));
    assert.ok(xmssSets.every((set) => !set.startsWith("XMSS-SHAKE_")));
    const xmssmt = pqAlgorithmEntry("1.3.6.1.5.5.7.6.35");
    assert.strictEqual(Object.keys(xmssmt.parameterSets).length, 32);
    // The scheme rows stay without a category: their OID names no set, and
    // NIST IR 8547 Table 3 gives a category to a set's hash function. Every
    // set carries the category of its hash function: 3 for the 192-bit
    // ones, 5 for the 256-bit ones.
    const LEVELS = {
      "SHA-256/192": 3,
      "SHAKE256/192": 3,
      "SHA-256": 5,
      "SHAKE256/256": 5,
    };
    for (const row of [lms, xmss, xmssmt]) {
      assert.strictEqual(row.nistQuantumSecurityLevel, undefined);
      for (const [set, facts] of Object.entries(row.parameterSets)) {
        assert.strictEqual(
          facts.nistQuantumSecurityLevel,
          LEVELS[facts.hashFunction],
          `${set} carries the category of ${facts.hashFunction}`,
        );
      }
    }
  });

  it("gives an HSS-LMS signature no migration risk", () => {
    // The quantum-safe families carry no class: the migration view counts
    // them as moved, not as quantum-vulnerable.
    const component = {
      type: "cryptographic-asset",
      name: "HSS-LMS",
      "bom-ref": "crypto/algorithm/HSS-LMS@1.2.840.113549.1.9.16.3.17",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.2.840.113549.1.9.16.3.17",
        algorithmProperties: {
          algorithmFamily: "LMS",
          primitive: "signature",
        },
      },
    };
    assert.strictEqual(classifyPqcCryptoAsset(component), undefined);
  });
});

describe("the SP 800-208 sections the stateful rows cite (#4949)", () => {
  it("cites the LMS parameter-set sections the publication has", () => {
    const lmsRow = pqAlgorithmEntry("1.2.840.113549.1.9.16.3.17");
    // Section 4 of SP 800-208 ends at 4.4 (LMS with SHAKE256/192); the
    // publication cites its approved sets as "tables in Sections 4.1
    // through 4.4", and section 5 is the XMSS parameter sets, so no 4.5
    // exists to cite.
    assert.match(lmsRow.standard, /NIST SP 800-208 sections 4\.1 to 4\.4/);
    assert.doesNotMatch(lmsRow.standard, /4\.5/);
    // The XMSS and XMSSMT rows cite section 5, which the publication has.
    for (const oid of ["1.3.6.1.5.5.7.6.34", "1.3.6.1.5.5.7.6.35"]) {
      assert.match(pqAlgorithmEntry(oid).standard, /NIST SP 800-208 section 5/);
    }
  });
});

// The degradation tests need the ledger on; the rest of this file runs with
// it off, so each test switches it on and restores the run's setting. Each
// test is one run: the ledger buffer and the per-run state of every module
// start empty, the way the server starts a scan.
function withLedger(run) {
  const previous = process.env.CDXGEN_INTROSPECT;
  process.env.CDXGEN_INTROSPECT = "true";
  resetLedgerEvents();
  resetRunState();
  try {
    run();
  } finally {
    resetLedgerEvents();
    resetRunState();
    if (previous === undefined) {
      delete process.env.CDXGEN_INTROSPECT;
    } else {
      process.env.CDXGEN_INTROSPECT = previous;
    }
  }
}

describe("a stateful set name the table does not know (#4949)", () => {
  it("records one degradation and still resolves no identity", () => {
    withLedger(() => {
      const identity = canonicalAlgorithm({ name: "LMS_SHA256_M32_H99" });
      assert.strictEqual(identity, undefined);
      const events = getLedgerEvents();
      assert.strictEqual(events.length, 1);
      assert.strictEqual(events[0].kind, "evidence.degraded");
      assert.strictEqual(events[0].ecosystem, "generic");
      assert.strictEqual(
        events[0].remediationId,
        "crypto.identity.set-unrecognized",
      );
      // The degradation names the scheme the set belongs to and the name
      // that was seen.
      assert.match(events[0].detail, /HSS-LMS/);
      assert.match(events[0].detail, /LMS_SHA256_M32_H99/);
    });
  });

  it("names the XMSS scheme for an XMSS-shaped set", () => {
    withLedger(() => {
      const identity = canonicalAlgorithm({ name: "XMSS-SHA2_99_256" });
      assert.strictEqual(identity, undefined);
      const events = getLedgerEvents();
      assert.strictEqual(events.length, 1);
      assert.match(events[0].detail, /XMSS/);
      assert.match(events[0].detail, /XMSS-SHA2_99_256/);
    });
  });

  it("records one name once per run", () => {
    withLedger(() => {
      canonicalAlgorithm({ name: "LMS_SHA256_M32_H99" });
      canonicalAlgorithm({ name: "LMS_SHA256_M32_H99" });
      // The compact-upper spelling of the same name is the same set, seen
      // again, not a second finding.
      canonicalAlgorithm({ name: "lms_sha256_m32_h99" });
      assert.strictEqual(getLedgerEvents().length, 1);
    });
  });

  it("stays silent for listed sets and for names of other shapes", () => {
    withLedger(() => {
      // Every set name of the three rows resolves to its scheme with the
      // set refined, and records nothing.
      for (const oid of [
        "1.2.840.113549.1.9.16.3.17",
        "1.3.6.1.5.5.7.6.34",
        "1.3.6.1.5.5.7.6.35",
      ]) {
        const row = pqAlgorithmEntry(oid);
        for (const set of Object.keys(row.parameterSets)) {
          const identity = canonicalAlgorithm({ name: set });
          assert.strictEqual(identity?.oid, oid, `${set} resolves`);
          assert.strictEqual(identity.parameterSetIdentifier, set);
        }
      }
      // A name of an unrelated family, a pre-standard SPHINCS+ name and a
      // name that merely contains the letters lms record nothing.
      for (const name of [
        "RSA-2048",
        "SPHINCS+-SHA2-128s",
        "palms_sha256_test",
      ]) {
        canonicalAlgorithm({ name });
      }
      assert.strictEqual(getLedgerEvents().length, 0);
    });
  });

  it("notes an unknown XMSS set the OID road leaves at scheme level", () => {
    withLedger(() => {
      // golem, rusi and kosi pass the scheme OID together with the set name,
      // so an unrecognised set resolves at scheme level here instead of the
      // name-only road the other tests take. The identity does not change:
      // the OID still resolves, and nothing about the set is guessed into it.
      const identity = canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.34",
        name: "XMSS-SHA2_99_256",
      });
      assert.strictEqual(identity.name, "XMSS");
      assert.strictEqual(identity.parameterSetIdentifier, undefined);
      assert.strictEqual(identity.identityKey, "1.3.6.1.5.5.7.6.34");
      const events = getLedgerEvents();
      assert.strictEqual(events.length, 1);
      assert.strictEqual(events[0].kind, "evidence.degraded");
      assert.strictEqual(events[0].ecosystem, "generic");
      assert.strictEqual(
        events[0].remediationId,
        "crypto.identity.set-unrecognized",
      );
      assert.match(events[0].detail, /XMSS/);
      assert.match(events[0].detail, /XMSS-SHA2_99_256/);
      // The road must stay silent for a name that states no set, a set the
      // table lists, a set of another stateful scheme, and a name of an
      // unrelated algorithm. The listed set keeps its refinement; the OID
      // decides the identity in every case.
      const listed = canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.34",
        name: "XMSS-SHA2_10_256",
      });
      assert.strictEqual(listed.parameterSetIdentifier, "XMSS-SHA2_10_256");
      assert.strictEqual(getLedgerEvents().length, 1);
      for (const name of ["XMSS", "LMS_SHA256_M32_H99", "ML-DSA-44"]) {
        assert.strictEqual(
          canonicalAlgorithm({ oid: "1.3.6.1.5.5.7.6.34", name })?.name,
          "XMSS",
          `${name} keeps the OID's scheme`,
        );
        assert.strictEqual(getLedgerEvents().length, 1, `${name} is silent`);
      }
    });
  });

  it("notes an unknown XMSSMT set the OID road leaves at scheme level", () => {
    withLedger(() => {
      const identity = canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.35",
        name: "XMSSMT-SHAKE256_20/2_999",
      });
      assert.strictEqual(identity.name, "XMSSMT");
      assert.strictEqual(identity.parameterSetIdentifier, undefined);
      const events = getLedgerEvents();
      assert.strictEqual(events.length, 1);
      assert.strictEqual(
        events[0].remediationId,
        "crypto.identity.set-unrecognized",
      );
      assert.match(events[0].detail, /XMSSMT/);
      assert.match(events[0].detail, /XMSSMT-SHAKE256_20\/2_999/);
    });
  });

  it("notes the compact spelling of an unknown XMSSMT set on the OID road", () => {
    withLedger(() => {
      const identity = canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.35",
        name: "xmssmtshake25620_2999",
      });
      assert.strictEqual(identity.name, "XMSSMT");
      assert.strictEqual(identity.parameterSetIdentifier, undefined);
      const events = getLedgerEvents();
      assert.strictEqual(events.length, 1);
      assert.match(events[0].detail, /xmssmtshake25620_2999/);
      // The registry spelling of the same set compacts to the same name, so
      // the sighting adds no second event.
      canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.35",
        name: "XMSSMT-SHAKE256_20/2_999",
      });
      assert.strictEqual(getLedgerEvents().length, 1);
    });
  });

  it("records one event per name across the OID road and the name-only road", () => {
    withLedger(() => {
      // The OID road records the name.
      canonicalAlgorithm({
        oid: "1.3.6.1.5.5.7.6.34",
        name: "XMSS-SHA2_99_256",
      });
      assert.strictEqual(getLedgerEvents().length, 1);
      // The name-only road seeing the same name is the same sighting, not a
      // second finding.
      canonicalAlgorithm({ name: "XMSS-SHA2_99_256" });
      assert.strictEqual(getLedgerEvents().length, 1);
      // A different name records again.
      canonicalAlgorithm({ name: "XMSS-SHA2_99_192" });
      assert.strictEqual(getLedgerEvents().length, 2);
    });
  });
});

it("isClassicalSignatureAlgorithmOid answers for the classical signature families", () => {
  // RSA (RFC 8017) and RSASSA-PSS
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.2.840.113549.1.1.11"),
    true,
  );
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.2.840.113549.1.1.10"),
    true,
  );
  // ECDSA (RFC 5480) and DSA (FIPS 186-4)
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.2.840.10045.4.3.2"),
    true,
  );
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("2.16.840.1.101.3.4.3.2"),
    true,
  );
  // EdDSA (RFC 8410): the OID doubles as the signature algorithm
  assert.strictEqual(isClassicalSignatureAlgorithmOid("1.3.101.112"), true);
  assert.strictEqual(isClassicalSignatureAlgorithmOid("1.3.101.113"), true);
  // SM2 (GM/T 0006-2012)
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.2.156.10197.1.501"),
    true,
  );
  // The SHA-3, SHAKE and GOST signatures, and the rsaEncryption key OID a
  // CBOM may name as the signature algorithm, are classical too
  for (const oid of [
    "2.16.840.1.101.3.4.3.14",
    "2.16.840.1.101.3.4.3.10",
    "2.16.840.1.101.3.4.3.1",
    "1.3.6.1.5.5.7.6.32",
    "1.2.643.7.1.1.3.2",
    "1.2.840.113549.1.1.1",
  ]) {
    assert.strictEqual(isClassicalSignatureAlgorithmOid(oid), true, oid);
  }
  // A post-quantum signature is not classical
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("2.16.840.1.101.3.4.3.18"),
    false,
  );
  // A composite (RFC 10073) counts as post-quantum material
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.3.6.1.5.5.7.6.46"),
    false,
  );
  // An OID that states no signature at all is not a classical signature
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.3.6.1.5.5.7.6.36"),
    false,
  );
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.3.6.1.5.5.7.6.67"),
    false,
  );
  // A scheme the tables do not know is not classical
  assert.strictEqual(
    isClassicalSignatureAlgorithmOid("1.3.6.1.4.1.99999.1"),
    false,
  );
  assert.strictEqual(isClassicalSignatureAlgorithmOid(undefined), false);
});

it("gives a Diffie-Hellman key the strength of its prime", () => {
  for (const [context, name, level] of [
    [{ keyBits: 1024 }, "FFDH-1024", 80],
    [{ keyBits: 2048 }, "FFDH-2048", 112],
    [{ parameterSet: "modp1" }, "FFDH-modp1", 80],
    [{ parameterSet: "modp2" }, "FFDH-modp2", 80],
    [{ parameterSet: "modp5" }, "FFDH-modp5", 80],
    [{ parameterSet: "modp14", keyBits: 2048 }, "FFDH-modp14", 112],
    [{}, "FFDH", undefined],
  ]) {
    for (const oid of ["1.2.840.113549.1.3.1", "1.2.840.10046.2.1"]) {
      const identity = canonicalAlgorithm({ oid, ...context });
      assert.strictEqual(identity.name, name);
      assert.strictEqual(identity.oid, oid);
      assert.strictEqual(identity.classicalSecurityLevel, level, name);
    }
  }
  // The name alone still means PKCS#3.
  assert.strictEqual(
    canonicalAlgorithm({ name: "dhKeyAgreement" }).oid,
    "1.2.840.113549.1.3.1",
  );
});
