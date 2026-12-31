import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { assertRefIntegrity } from "../../test/helpers/cyclonedx20RefIntegrity.js";
import { createBom } from "../cli/index.js";
import { auditBom } from "../stages/postgen/auditBom.js";
import { postProcess } from "../stages/postgen/postgen.js";
import precompiled20 from "../validator/generated/validate-2.0.mjs";
import { flattenComponents } from "./componentTree.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";
import { readCycloneDx20, renderCycloneDx20 } from "./cyclonedx20.js";
import {
  applyPqcComponentProperties,
  applyPqcReplacementProperties,
  classifyPqcCryptoAsset,
  collectPqcRisks,
  compactAlgorithmName,
  createTransitionIndex,
  cryptoAssetComponents,
  cryptoReferences,
  isDisallowedCutoff,
  isHybridCombiner,
  isQuantumSafeAlgorithm,
  transitionValidityCutoff,
} from "./pqcMigration.js";
import { classifyBomForPqcView, pqcMigrationGroups } from "./pqcView.js";

const pqcData = JSON.parse(
  readFileSync(join("data", "pqc-migration.json"), "utf-8"),
);

// The shapes the collectors emit: certificates.js algorithmComponent (name,
// OID, nistQuantumSecurityLevel 0, no family) and cbomutils (family and
// primitive from the OID table).
const algorithm = (name, oid, algorithmProperties) => ({
  "bom-ref": `crypto/algorithm/${name}@${oid || "none"}`,
  type: "cryptographic-asset",
  name,
  cryptoProperties: {
    assetType: "algorithm",
    ...(algorithmProperties ? { algorithmProperties } : {}),
    ...(oid ? { oid } : {}),
  },
});

const publicKey = (name, size, algorithmRef) => ({
  "bom-ref": `crypto/public-key/${name}@spki-sha256:00`,
  type: "cryptographic-asset",
  name,
  cryptoProperties: {
    assetType: "related-crypto-material",
    relatedCryptoMaterialProperties: {
      type: "public-key",
      size,
      ...(algorithmRef ? { algorithmRef } : {}),
    },
  },
});

const scheduleOf = (id) =>
  pqcData.schedules.find((schedule) => schedule.id === id);
const propertiesOf = (component) =>
  Object.fromEntries(
    (component.properties || []).map((p) => [p.name, p.value]),
  );

const CERT_LEVEL = { nistQuantumSecurityLevel: 0 };

describe("classifyPqcCryptoAsset() classes", () => {
  const cases = [
    // certificates.js output: no algorithmFamily, the OID decides.
    [
      "rsaEncryption key algorithm (certificates)",
      algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL),
      { className: "quantum-vulnerable-public-key", keyFamily: "rsa" },
    ],
    [
      "SHA256-RSA signature (certificates)",
      algorithm("SHA256-RSA", "1.2.840.113549.1.1.11", CERT_LEVEL),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    [
      "id-ecPublicKey (certificates)",
      algorithm("EC", "1.2.840.10045.2.1", CERT_LEVEL),
      { className: "quantum-vulnerable-public-key", keyFamily: "ec" },
    ],
    [
      "ecdsa-with-SHA256 by OID",
      algorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2", CERT_LEVEL),
      { className: "quantum-vulnerable-signature", keyFamily: "ec" },
    ],
    [
      "X25519 by OID",
      algorithm("X25519", "1.3.101.110", CERT_LEVEL),
      { className: "quantum-vulnerable-key-establishment" },
    ],
    [
      "X448 by name only",
      algorithm("X448"),
      { className: "quantum-vulnerable-key-establishment" },
    ],
    [
      "Ed25519 by OID",
      algorithm("Ed25519", "1.3.101.112", CERT_LEVEL),
      { className: "quantum-vulnerable-signature" },
    ],
    [
      "Ed448 by OID",
      algorithm("Ed448", "1.3.101.113", CERT_LEVEL),
      { className: "quantum-vulnerable-signature" },
    ],
    [
      "X9.42 DH by OID",
      algorithm("DH", "1.2.840.10046.2.1", CERT_LEVEL),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "ff" },
    ],
    [
      "ECMQV by name",
      algorithm("ECMQV"),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "ec" },
    ],
    [
      "MQV by family",
      algorithm("mqv", undefined, { algorithmFamily: "MQV" }),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "ff" },
    ],
    [
      "DSA by OID",
      algorithm("DSA", "1.2.840.10040.4.1", CERT_LEVEL),
      { className: "dsa-generation-not-approved" },
    ],
    // cbomutils output: family and primitive set.
    [
      "sha256WithRSAEncryption (cbomutils)",
      algorithm("sha256WithRSAEncryption", "1.2.840.113549.1.1.11", {
        algorithmFamily: "RSASSA-PKCS1",
        primitive: "signature",
      }),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    [
      "sha-224 (cbomutils, family SHA-2)",
      algorithm("sha-224", "2.16.840.1.101.3.4.2.4", {
        algorithmFamily: "SHA-2",
        primitive: "signature",
      }),
      { className: "symmetric-112-bit" },
    ],
    [
      "SHA-512/224 by name, family SHA-2",
      algorithm("SHA-512/224", undefined, { algorithmFamily: "SHA-2" }),
      { className: "symmetric-112-bit" },
    ],
    [
      "SHA3-224 by name, family SHA-3",
      algorithm("SHA3-224", undefined, { algorithmFamily: "SHA-3" }),
      { className: "symmetric-112-bit" },
    ],
    [
      "SHA-1 by family",
      algorithm("sha-1", "1.3.14.3.2.26", {
        algorithmFamily: "SHA-1",
        primitive: "hash",
      }),
      { className: "hash-sha1" },
    ],
    [
      "RSA-1024 by name: below the minimum",
      algorithm("RSA-1024"),
      {
        className: "below-minimum-strength",
        keyFamily: "rsa",
        keySize: 1024,
        minimumKeySize: 2048,
      },
    ],
    [
      "ECDSA on P-192: below the minimum",
      algorithm("ecdsa", undefined, {
        algorithmFamily: "ECDSA",
        ellipticCurve: "nist/P-192",
      }),
      {
        className: "below-minimum-strength",
        keyFamily: "ec",
        keySize: 192,
        minimumKeySize: 224,
      },
    ],
    [
      "RSA signature whose parameter set is a digest size, not a key size",
      algorithm("sha256WithRSAEncryption", undefined, {
        algorithmFamily: "RSASSA-PKCS1",
        parameterSetIdentifier: "256",
      }),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    // A trailing digest size is not a key size.
    [
      "RSASSA-PSS-SHA-512 by name",
      algorithm("RSASSA-PSS-SHA-512"),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    [
      "RSA-OAEP-SHA-512 by name",
      algorithm("RSA-OAEP-SHA-512"),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "rsa" },
    ],
    [
      "sha512WithRSAEncryption-512 by name",
      algorithm("sha512WithRSAEncryption-512"),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    [
      "ECDSA-SHA-256 on P-192: the curve decides, not the digest",
      algorithm("ECDSA-SHA-256", undefined, { ellipticCurve: "nist/P-192" }),
      {
        className: "below-minimum-strength",
        keyFamily: "ec",
        keySize: 192,
        minimumKeySize: 224,
      },
    ],
    // A hash paired with a signature algorithm is that signature algorithm.
    [
      "SHA256withDSA by name",
      algorithm("SHA256withDSA"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "dsa-with-sha256 by name",
      algorithm("dsa-with-sha256"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "SHA1withDSA by name, not SHA-1",
      algorithm("SHA1withDSA"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "RSA-SHA-512 by name",
      algorithm("RSA-SHA-512"),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    [
      "SHA256withECDSA by name",
      algorithm("SHA256withECDSA"),
      { className: "quantum-vulnerable-signature", keyFamily: "ec" },
    ],
    // NIST CSOR sigAlgs arc 2.16.840.1.101.3.4.3.
    [
      "id-dsa-with-sha384 by OID",
      algorithm("x", "2.16.840.1.101.3.4.3.3"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "id-dsa-with-sha512 by OID",
      algorithm("x", "2.16.840.1.101.3.4.3.4"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "id-dsa-with-sha3-256 by OID",
      algorithm("x", "2.16.840.1.101.3.4.3.6"),
      { className: "dsa-generation-not-approved" },
    ],
    [
      "id-ecdsa-with-sha3-384 by OID",
      algorithm("x", "2.16.840.1.101.3.4.3.11"),
      { className: "quantum-vulnerable-signature", keyFamily: "ec" },
    ],
    [
      "id-rsassa-pkcs1-v1_5-with-sha3-512 by OID",
      algorithm("x", "2.16.840.1.101.3.4.3.16"),
      { className: "quantum-vulnerable-signature", keyFamily: "rsa" },
    ],
    // RFC 7919 groups: the name carries the modulus size.
    [
      "ffdhe2048 by name",
      algorithm("ffdhe2048"),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "ff" },
    ],
    [
      "ffdhe8192 whose name size wins over a parameter set",
      algorithm("ffdhe8192", undefined, { parameterSetIdentifier: "1024" }),
      { className: "quantum-vulnerable-key-establishment", keyFamily: "ff" },
    ],
    [
      "RSA-3072 key generator (parameter set is the key size)",
      algorithm("RSA", undefined, { parameterSetIdentifier: "3072" }),
      { className: "quantum-vulnerable-public-key", keyFamily: "rsa" },
    ],
  ];
  for (const [label, asset, expected] of cases) {
    it(`classifies ${label}`, () => {
      const { schedule, ...classified } = classifyPqcCryptoAsset(asset);
      assert.deepStrictEqual(classified, expected);
      assert.ok(pqcData.schedules.some(({ id }) => id === schedule));
    });
  }

  const unclassified = [
    [
      "SHA-256",
      algorithm("sha-256", "2.16.840.1.101.3.4.2.1", {
        algorithmFamily: "SHA-2",
      }),
    ],
    [
      "SHA3-256",
      algorithm("SHA3-256", undefined, { algorithmFamily: "SHA-3" }),
    ],
    [
      "AES-128",
      algorithm("aes128-CBC", undefined, {
        algorithmFamily: "AES",
        parameterSetIdentifier: "128",
      }),
    ],
    [
      "ML-KEM-768",
      algorithm("ML-KEM-768", undefined, {
        algorithmFamily: "ML-KEM",
        parameterSetIdentifier: "768",
      }),
    ],
    ["ML-DSA-65", algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18")],
    ["X3DH", algorithm("x3dh", undefined, { algorithmFamily: "X3DH" })],
    // IR 8547 Sec. 3.2.1: a hybrid combiner is not judged by one input's OID.
    [
      "a hybrid X25519 combiner",
      algorithm("draft-ietf-tls-hybrid-design-13", "1.3.101.110", {
        primitive: "combiner",
      }),
    ],
    [
      "a certificate",
      {
        "bom-ref": "c",
        name: "c",
        cryptoProperties: { assetType: "certificate" },
      },
    ],
  ];
  for (const [label, asset] of unclassified) {
    it(`gives ${label} no class`, () => {
      assert.strictEqual(classifyPqcCryptoAsset(asset), undefined);
    });
  }

  it("classes a digest-paired DSA name as DSA after applyAlgorithmProperties", () => {
    // Collectors run applyAlgorithmProperties before classification, so the
    // digest-paired DSA names must arrive with family DSA rather than the
    // digest's SHA family.
    for (const [name, oid] of [
      ["SHA256withDSA", "2.16.840.1.101.3.4.3.2"],
      ["SHA224withDSA", "2.16.840.1.101.3.4.3.1"],
      ["SHA1withDSA", "1.2.840.10040.4.3"],
      ["dsaWithSha256", "2.16.840.1.101.3.4.3.2"],
      ["DSA-SHA256", "2.16.840.1.101.3.4.3.2"],
    ]) {
      const asset = algorithm(name, oid);
      applyAlgorithmProperties(asset, { name });
      assert.deepStrictEqual(classifyPqcCryptoAsset(asset), {
        className: "dsa-generation-not-approved",
        schedule: "disallowed",
      });
    }
  });

  it("classes a digest-paired RSA name as RSA after applyAlgorithmProperties", () => {
    // Collectors run applyAlgorithmProperties before classification, so the
    // digest-paired RSA names must arrive with family RSASSA-PKCS1 rather
    // than the digest's SHA family, which the classifier reads first and
    // treats as quantum-safe. rsaWithSHA1 would additionally be reported as
    // a SHA-1 hash.
    for (const [name, oid] of [
      ["RSA-SHA256", "1.2.840.113549.1.1.11"],
      ["RSA-SHA3-256", "2.16.840.1.101.3.4.3.14"],
      ["RSA_PKCS1_SHA256", "1.2.840.113549.1.1.11"],
      ["rsaWithSHA1", "1.2.840.113549.1.1.5"],
      ["SHA256withRSA", "1.2.840.113549.1.1.11"],
    ]) {
      const asset = algorithm(name, oid);
      applyAlgorithmProperties(asset, { name });
      assert.deepStrictEqual(classifyPqcCryptoAsset(asset), {
        className: "quantum-vulnerable-signature",
        keyFamily: "rsa",
        schedule: name === "rsaWithSHA1" ? "disallowed" : "quantum-vulnerable",
      });
    }
  });

  it("classes a key below the minimum and leaves an approved key to its algorithm", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const byRef = new Map([[rsa["bom-ref"], rsa]]);
    assert.deepStrictEqual(
      classifyPqcCryptoAsset(
        publicKey("RSA-1024", 1024, rsa["bom-ref"]),
        byRef,
      ),
      {
        className: "below-minimum-strength",
        keyFamily: "rsa",
        keySize: 1024,
        minimumKeySize: 2048,
        schedule: "disallowed",
      },
    );
    assert.strictEqual(
      classifyPqcCryptoAsset(
        publicKey("RSA-2048", 2048, rsa["bom-ref"]),
        byRef,
      ),
      undefined,
    );
    // Without a resolvable algorithmRef the key name decides.
    assert.strictEqual(
      classifyPqcCryptoAsset(publicKey("RSA-1024", 1024)).className,
      "below-minimum-strength",
    );
  });

  it("checks a key's own size against its algorithm's base class", () => {
    const weakAlgorithm = algorithm("RSA-1024");
    const byRef = new Map([[weakAlgorithm["bom-ref"], weakAlgorithm]]);
    const strongKey = publicKey("rsa-key", 4096, weakAlgorithm["bom-ref"]);
    assert.strictEqual(classifyPqcCryptoAsset(strongKey, byRef), undefined);
    assert.deepStrictEqual(
      collectPqcRisks({ components: [weakAlgorithm, strongKey] }).map(
        (risk) => risk.affects[0],
      ),
      [weakAlgorithm["bom-ref"]],
    );
    const strongAlgorithm = algorithm("RSA-3072");
    const weakKey = publicKey("rsa-key", 1024, strongAlgorithm["bom-ref"]);
    assert.deepStrictEqual(
      classifyPqcCryptoAsset(
        weakKey,
        new Map([[strongAlgorithm["bom-ref"], strongAlgorithm]]),
      ),
      {
        className: "below-minimum-strength",
        keyFamily: "rsa",
        keySize: 1024,
        minimumKeySize: 2048,
        schedule: "disallowed",
      },
    );
  });

  it("normalises names to lower-case letters and digits", () => {
    assert.strictEqual(compactAlgorithmName("SHA-512/224"), "sha512224");
    assert.strictEqual(compactAlgorithmName("id-ecPublicKey"), "idecpublickey");
    assert.strictEqual(compactAlgorithmName(undefined), "");
  });
});

describe("collectPqcRisks() entries", () => {
  it("renders the rsaEncryption risk exactly, without confidence or organisational facts", () => {
    const risks = collectPqcRisks({
      components: [algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL)],
    });
    assert.deepStrictEqual(risks, [
      {
        refId: "risk-pqc-crypto/algorithm/RSA@1.2.840.113549.1.1.1",
        name: "Post-quantum migration: RSA",
        statement:
          "This public-key algorithm is quantum-vulnerable whether it signs or establishes keys. NIST status for both uses: Acceptable now; deprecated after 2028; disallowed after 2032.",
        domains: [{ type: "security" }],
        affects: ["crypto/algorithm/RSA@1.2.840.113549.1.1.1"],
        inherentRisk: {
          likelihood: { level: "high" },
          impacts: [{ level: "major" }],
          rationale:
            "RSA is a quantum-vulnerable public-key algorithm. NIST status for signing and for establishing new keys: Acceptable now; deprecated after 2028; disallowed after 2032.",
        },
        properties: [
          {
            name: "cdx:crypto:pqc:class",
            value: "quantum-vulnerable-public-key",
          },
          { name: "cdx:crypto:pqc:status", value: "acceptable" },
          { name: "cdx:crypto:pqc:deprecatedAfter", value: "2028" },
          { name: "cdx:crypto:pqc:disallowedAfter", value: "2032" },
          {
            name: "cdx:crypto:pqc:transition",
            value:
              "Acceptable now; deprecated after 2028; disallowed after 2032",
          },
          {
            name: "cdx:crypto:pqc:source",
            value: `${pqcData.source.document}. ${pqcData.classes["quantum-vulnerable-public-key"].source}. ${scheduleOf("quantum-vulnerable").source}.`,
          },
        ],
        externalReferences: [
          {
            type: "documentation",
            url: "https://csrc.nist.gov/projects/crypto-transitions/timelines",
          },
        ],
      },
    ]);
  });

  it("states the transition of SHA-1 and SHA-224 outside signatures", () => {
    const risks = collectPqcRisks({
      components: [
        algorithm("sha-1", "1.3.14.3.2.26", { algorithmFamily: "SHA-1" }),
        algorithm("sha-224", "2.16.840.1.101.3.4.2.4", {
          algorithmFamily: "SHA-2",
        }),
      ],
    });
    for (const [index, className] of [
      "hash-sha1",
      "symmetric-112-bit",
    ].entries()) {
      const values = propertiesOf(risks[index]);
      assert.match(
        values["cdx:crypto:pqc:source"],
        /^NIST Cryptographic Algorithm Transitions, catalog version 0\.1\.0/u,
      );
      delete values["cdx:crypto:pqc:source"];
      assert.deepStrictEqual(values, {
        "cdx:crypto:pqc:class": className,
        "cdx:crypto:pqc:status": "deprecated",
        "cdx:crypto:pqc:disallowedAfter": "2030",
        "cdx:crypto:pqc:transition": "Deprecated now; disallowed after 2030",
      });
      // A weak hash is not a quantum-vulnerable algorithm.
      assert.ok(
        !risks[index].inherentRisk.rationale.includes("quantum-vulnerable"),
      );
    }
    assert.strictEqual(risks[0].name, "Deprecated hash function: sha-1");
    assert.strictEqual(
      risks[1].inherentRisk.rationale,
      "sha-224 has 112 bits of collision security strength. NIST status for new protection: Deprecated now; disallowed after 2030.",
    );
  });

  it("names the minimum in the rationale of a weak key", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const weak = publicKey("RSA-1024", 1024, rsa["bom-ref"]);
    const risks = collectPqcRisks({ components: [rsa, weak] });
    assert.deepStrictEqual(
      risks.map((risk) => [risk.refId, risk.properties[0].value]),
      [
        [`risk-pqc-${rsa["bom-ref"]}`, "quantum-vulnerable-public-key"],
        [`risk-pqc-${weak["bom-ref"]}`, "below-minimum-strength"],
      ],
    );
    assert.strictEqual(
      risks[1].inherentRisk.rationale,
      "RSA-1024 uses a 1024-bit key, below the 2048-bit minimum (112 bits of classical security strength). NIST status for new protection: Disallowed for new protection.",
    );
    assert.deepStrictEqual(risks[1].inherentRisk.likelihood, {
      level: "very-high",
    });
    assert.ok(
      !risks[1].properties.some((p) => p.name.endsWith("deprecatedAfter")),
    );
  });

  it("classifies an algorithm once, however many keys refer to it", () => {
    // The name decides the class of this algorithm (no family, no OID), so
    // each classification reads it. Count the reads.
    const nameReadsFor = (keyCount) => {
      let nameReads = 0;
      const weakRsa = {
        ...algorithm("RSA-1024"),
        get name() {
          nameReads += 1;
          return "RSA-1024";
        },
      };
      const keys = Array.from({ length: keyCount }, (_, index) =>
        publicKey(`key-${index}`, 1024, weakRsa["bom-ref"]),
      );
      const risks = collectPqcRisks({ components: [weakRsa, ...keys] });
      assert.deepStrictEqual(
        risks.map((risk) => risk.properties[0].value),
        Array(keyCount + 1).fill("below-minimum-strength"),
      );
      return nameReads;
    };
    assert.strictEqual(nameReadsFor(50), nameReadsFor(1));
  });

  it("skips assets without a bom-ref and keeps one risk per refId", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const { "bom-ref": _ref, ...unreferenced } = algorithm(
      "ECDSA",
      "1.2.840.10045.4.3.2",
    );
    const risks = collectPqcRisks({
      components: [
        rsa,
        structuredClone(rsa),
        unreferenced,
        { components: [structuredClone(rsa)] },
      ],
    });
    assert.deepStrictEqual(
      risks.map((risk) => risk.refId),
      ["risk-pqc-crypto/algorithm/RSA@1.2.840.113549.1.1.1"],
    );
    for (const risk of risks) {
      assert.strictEqual(risk.inherentRisk.confidence, undefined);
      assert.strictEqual(risk.owner, undefined);
      assert.strictEqual(risk.status, undefined);
      assert.strictEqual(risk.responses, undefined);
    }
  });
});

describe("the schedule NIST gives an algorithm", () => {
  const scheduleOfAsset = (asset) => classifyPqcCryptoAsset(asset)?.schedule;
  const byName = {
    disallowed: [
      "RSA-1024",
      "ECDSA-P192",
      "DSA",
      "sha1WithRSAEncryption",
      "ecdsa-with-SHA1",
      // The digest is stricter than the curve.
      "SHA1withECDSA-P256",
      "SHA1withECDSA-P384",
      "md5WithRSAEncryption",
      "RSA-X931",
      "X25519",
      "X448",
      "ECDH-X25519",
      "RSAES-PKCS1-v1_5",
      "RSA1_5",
      "RSA/ECB/PKCS1Padding",
      "modp1024",
      "modp1024s160",
      "modp2048s224",
      "modp2048s256",
      "FFDH-modp24",
    ],
    "curve-under-384": [
      "ECDSA-P256",
      "ECDH-P256",
      "ECDSA-P224",
      "ecdsa-sha2-nistp256",
      "nistp256",
      "prime256v1",
      "secp256k1",
      "ECDSA-256",
      // The curve is stricter than the digest.
      "SHA224withECDSA-P256",
      "ECDSA-brainpoolP320r1",
      "SM2",
      "SM2withSM3",
      "Ed25519",
      "ed25519ph",
    ],
    "hash-112-bit": [
      "SHA-1",
      "SHA-224",
      "SHA-512/224",
      "SHA3-224",
      "SHA224withRSA",
      "ECDSA-SHA224",
      "ECDSA-SHA3-224",
      "ECDSA-P384-SHA224",
      "HMAC-SHA-1",
    ],
    "binary-curve-384-up": ["ECDSA-K-409", "ECDH-B-571", "K-409", "sect409r1"],
    "quantum-vulnerable-unknown-curve": [
      "ecdsa-with-SHA256",
      "ECDSA-SHA-384",
      "ECDH-ES+HKDF-256",
      "EdDSA",
      "ecPublicKey",
      "ECDH",
      "ECMQV",
    ],
    "quantum-vulnerable": [
      "RSA",
      "RSA-3072",
      "SHA256withRSA",
      "RSA-OAEP",
      // The digest of the mask generation function is not signed.
      "RSASSA-PSS-MGF1-SHA1",
      "DH",
      "ffdhe2048",
      "modp14",
      "ECDSA-P384",
      "ECDSA-P521",
      "P-384",
      "brainpoolP384r1",
      "Ed448",
    ],
  };
  for (const [id, names] of Object.entries(byName)) {
    it(`gives ${id} to its members by name`, () => {
      for (const name of names) {
        assert.strictEqual(scheduleOfAsset(algorithm(name)), id, name);
      }
    });
  }

  it("reads the curve from every place that states it", () => {
    const ecdsa = (properties, name = "ECDSA", oid = "1.2.840.10045.2.1") =>
      algorithm(name, oid, { algorithmFamily: "ECDSA", ...properties });
    for (const [asset, id] of [
      [ecdsa({ ellipticCurve: "nist/P-256" }), "curve-under-384"],
      [ecdsa({ ellipticCurve: "nist/P-384" }), "quantum-vulnerable"],
      [ecdsa({ ellipticCurve: "secg/sect409k1" }), "binary-curve-384-up"],
      [ecdsa({ curve: "secp256k1" }), "curve-under-384"],
      [ecdsa({ parameterSetIdentifier: "P-256" }), "curve-under-384"],
      [ecdsa({ parameterSetIdentifier: "384" }), "quantum-vulnerable"],
      [algorithm("EC-P256", "1.2.840.10045.2.1"), "curve-under-384"],
      [algorithm("x", "1.2.840.10045.3.1.7"), "curve-under-384"],
      [algorithm("x", "1.3.132.0.34"), "quantum-vulnerable"],
      [algorithm("x", "1.3.101.110"), "disallowed"],
      [algorithm("x", "1.3.101.111"), "disallowed"],
      [algorithm("x", "1.3.101.112"), "curve-under-384"],
      [algorithm("x", "1.3.101.113"), "quantum-vulnerable"],
      // An ecdsa-with-SHA* OID and a digest size state no curve.
      [
        algorithm("x", "1.2.840.10045.4.3.2"),
        "quantum-vulnerable-unknown-curve",
      ],
      [
        ecdsa(
          { parameterSetIdentifier: "256" },
          "ECDSA-SHA256",
          "1.2.840.10045.4.3.2",
        ),
        "quantum-vulnerable-unknown-curve",
      ],
      [
        ecdsa({ ellipticCurve: "nist/P-256" }, "x", "1.2.840.10045.4.3.2"),
        "curve-under-384",
      ],
    ]) {
      assert.strictEqual(scheduleOfAsset(asset), id, JSON.stringify(asset));
    }
  });

  it("reads a finite-field group from the parameter set", () => {
    const group = (parameterSetIdentifier) =>
      algorithm(`FFDH-${parameterSetIdentifier}`, "1.2.840.113549.1.3.1", {
        parameterSetIdentifier,
      });
    assert.strictEqual(scheduleOfAsset(group("2048")), "quantum-vulnerable");
    assert.strictEqual(scheduleOfAsset(group("modp14")), "quantum-vulnerable");
    assert.strictEqual(scheduleOfAsset(group("modp24")), "disallowed");
    assert.strictEqual(
      classifyPqcCryptoAsset(group("modp22")).className,
      "below-minimum-strength",
    );
  });

  it("reads the digest of a signature from its OID", () => {
    for (const [oid, id] of [
      ["1.2.840.113549.1.1.5", "disallowed"],
      ["1.2.840.113549.1.1.4", "disallowed"],
      ["1.2.840.10045.4.1", "disallowed"],
      ["1.2.840.113549.1.1.14", "hash-112-bit"],
      ["1.2.840.10045.4.3.1", "hash-112-bit"],
      ["2.16.840.1.101.3.4.3.13", "hash-112-bit"],
      ["1.2.840.113549.1.1.11", "quantum-vulnerable"],
    ]) {
      assert.strictEqual(scheduleOfAsset(algorithm("x", oid)), id, oid);
    }
  });

  it("classes a curve by what its primitive says it does", () => {
    for (const [primitive, className] of [
      ["signature", "quantum-vulnerable-signature"],
      ["key-agree", "quantum-vulnerable-key-establishment"],
      [undefined, "quantum-vulnerable-public-key"],
    ]) {
      assert.strictEqual(
        classifyPqcCryptoAsset(algorithm("secp256k1", undefined, { primitive }))
          .className,
        className,
      );
    }
    // A pairing-friendly curve is in no NIST schedule.
    assert.strictEqual(
      classifyPqcCryptoAsset(algorithm("BLS12-381")),
      undefined,
    );
  });

  it("separates RSA key transport by its padding", () => {
    const rsa = (name, primitive, padding, properties = []) => ({
      ...algorithm(name, "1.2.840.113549.1.1.1", {
        primitive,
        ...(padding ? { padding } : {}),
      }),
      properties: properties.map((value) => ({
        name: "cdx:crypto:padding",
        value,
      })),
    });
    const classOf = (asset) => classifyPqcCryptoAsset(asset).className;
    for (const name of ["RSA", "rsaEncryption"]) {
      for (const padding of ["pkcs1v15", "raw"]) {
        assert.strictEqual(
          classOf(rsa(name, "pke", padding)),
          "key-transport-not-approved",
        );
        assert.strictEqual(
          classOf(rsa(name, "pke", undefined, ["oaep", padding])),
          "key-transport-not-approved",
        );
        assert.strictEqual(
          classOf(rsa(name, "signature", padding)),
          "quantum-vulnerable-public-key",
        );
      }
      for (const padding of ["oaep", "unknown", undefined]) {
        assert.strictEqual(
          classOf(rsa(name, "pke", padding)),
          "quantum-vulnerable-public-key",
        );
      }
    }
    assert.strictEqual(
      classOf({
        ...algorithm("RSA", undefined, {
          primitive: "pke",
          padding: "pkcs1v15",
        }),
      }),
      "key-transport-not-approved",
      "matched by name without an OID",
    );
    assert.strictEqual(
      classOf(rsa("RSA-1024", "pke", "pkcs1v15")),
      "below-minimum-strength",
    );
  });

  it("classes a MAC, KDF or DRBG only when it states a deprecated hash", () => {
    for (const name of [
      "HMAC-SHA-1",
      "hmac-sha1",
      "HMAC-SHA1-96",
      "HmacSHA1",
      "HMAC-SHA-224",
      "HMAC-SHA-512/224",
      "HMAC-SHA3-224",
      "PBKDF2WithHmacSHA1",
      "PBKDF2-SHA-1",
      "HKDF-SHA-1",
      "Hash_DRBG-SHA-1",
      "HMAC_DRBG-SHA-224",
      "SP800-108-HMAC-SHA1",
      "SP800-56C-SHA1",
    ]) {
      const { className, schedule } = classifyPqcCryptoAsset(algorithm(name));
      assert.strictEqual(className, "legacy-hash-construction", name);
      assert.strictEqual(schedule, "hash-112-bit", name);
    }
    for (const oid of [
      "1.2.840.113549.2.7",
      "1.2.840.113549.2.8",
      "1.2.840.113549.2.12",
      "2.16.840.1.101.3.4.2.13",
    ]) {
      assert.strictEqual(
        classifyPqcCryptoAsset(
          algorithm("x", oid, { algorithmFamily: "HMAC", primitive: "mac" }),
        ).className,
        "legacy-hash-construction",
        oid,
      );
    }
    assert.strictEqual(
      classifyPqcCryptoAsset(
        algorithm("PBKDF2", "1.2.840.113549.1.5.12", {
          algorithmFamily: "PBKDF2",
          parameterSetIdentifier: "SHA-1",
        }),
      ).className,
      "legacy-hash-construction",
    );
    for (const name of [
      "HMAC",
      "PBKDF2",
      "HKDF",
      "HMAC_DRBG",
      "HMAC-MD5",
      "HMAC-SHA-256",
      "HMAC-SHA-512",
      "HMAC-SHA-512/256",
      "HMAC-SHA3-256",
      "HMAC-SHA-192",
      "HMAC-SHA-1024",
      "PBKDF2WithHmacSHA256",
      "KMAC128",
    ]) {
      assert.strictEqual(
        classifyPqcCryptoAsset(algorithm(name)),
        undefined,
        name,
      );
    }
    // A key agreement that ends in a KDF is still a key agreement.
    assert.strictEqual(
      classifyPqcCryptoAsset(algorithm("ecdhHKDF-SHA1")).className,
      "quantum-vulnerable-key-establishment",
    );
  });
});

/** The rows of a CSV text with quoted fields, as objects keyed by header. */
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  for (let at = text.charCodeAt(0) === 0xfeff ? 1 : 0; at < text.length; at++) {
    const character = text[at];
    if (quoted) {
      if (character !== '"') {
        field += character;
      } else if (text[at + 1] === '"') {
        field += '"';
        at += 1;
      } else {
        quoted = false;
      }
    } else if (character === '"') {
      quoted = true;
    } else if (character === "," || character === "\n") {
      row.push(field);
      field = "";
      if (character === "\n") {
        rows.push(row);
        row = [];
      }
    } else if (character !== "\r") {
      field += character;
    }
  }
  if (field || row.length) {
    rows.push([...row, field]);
  }
  const [header, ...records] = rows;
  return records.map((record) =>
    Object.fromEntries(header.map((name, index) => [name, record[index]])),
  );
}

/**
 * The status, deprecatedAfter and disallowedAfter a catalog row states. The
 * columns are periods ("Through 2027", "2028–2032", "2033 and later"), and a
 * cell may change its status inside its period.
 */
function transitionOfRow(row) {
  const periods = Object.keys(row).filter((name) =>
    /^(?:Through )?20\d\d/u.test(name),
  );
  assert.strictEqual(periods.length, 3, "the catalog has three periods");
  const transition = {};
  let current;
  let currentEnd;
  const enter = (status, end) => {
    if (current === undefined) {
      transition.status = status.toLowerCase();
    } else if (status !== current) {
      transition[`${status.toLowerCase()}After`] = currentEnd;
    }
    current = status;
    currentEnd = end;
  };
  for (const period of periods) {
    const periodEnd = period.match(/20\d\d/gu).at(-1);
    for (const part of row[period].split("; ")) {
      const [, status, limit, year] =
        /^(\w+)(?: (through|after) Dec\. 31, (\d{4}))?$/u.exec(part) ?? [];
      assert.ok(status, `reads the status "${part}"`);
      enter(status, limit === "through" ? year : periodEnd);
    }
  }
  return transition;
}

// The uses that apply new protection. The others verify, decrypt or recompute
// what was protected earlier.
const PROTECTING_USES = new Set([
  "All uses",
  "Key derivation",
  "Key derivation and re-deriving keys",
  "MAC generation",
  "MAC generation and MAC verification",
  "New key establishment",
  "Other protection",
  "Random bit generation",
  "Signing",
  "Signing and other protection",
]);
const COMPARED_FUNCTIONS = new Set([
  "Digital signatures",
  "Hash functions and XOFs",
  "Key derivation",
  "Key establishment",
  "Message authentication",
  "Random bit generation",
]);
// Rows whose condition an inventory does not state, or whose algorithm is a
// symmetric cipher, which cdxgen gives no migration class.
const isOutsideTheClasses = (row) =>
  /^Finite-field DH and MQV not conforming|SP 800-90[BC]/u.test(
    row.Algorithm,
  ) ||
  /Ascon-Hash256|Block cipher|CMAC|KMAC|Key strength: (?:<|≥ 112 and)/u.test(
    row.Parameters,
  ) ||
  ["KMAC", "GMAC"].includes(row.Algorithm);

const listed = (row, label) =>
  (new RegExp(`${label}: ([^;]+)`, "u").exec(row.Parameters)?.[1] ?? "")
    .split(", ")
    .filter(Boolean);

/** Example components of a row, or undefined when the row is not known. */
function examplesOf(row) {
  const name = row.Algorithm;
  const curves = listed(row, "Curve");
  const hashes = listed(row, "Hash function");
  const [, comparison, bound] =
    /(?:Modulus|Prime p): ([≥<]) (\d+) bits/u.exec(row.Parameters) ?? [];
  const sizes = comparison === "≥" ? [bound, "4096"] : ["1024"];
  const sized = (algorithmFamily) =>
    sizes.map((size) =>
      algorithm(name, undefined, {
        algorithmFamily,
        parameterSetIdentifier: size,
      }),
    );
  const onHashes = (prefix) => hashes.map((hash) => `${prefix}-${hash}`);
  const named = (names) => names.map((entry) => algorithm(entry));
  switch (name) {
    case "RSASSA-PKCS1-v1_5":
      return sized("RSASSA-PKCS1");
    case "RSASSA-PSS":
      return sized("RSASSA-PSS");
    case "KTS-OAEP":
      return sized("RSAES-OAEP");
    case "RSA (ANS X9.31)":
      return [algorithm("RSA", undefined, { algorithmFamily: "RSA-X931" })];
    case "KAS1 and KAS2":
      return sizes.map((size) =>
        algorithm(`RSA-${size}`, "1.2.840.113549.1.1.1", {
          primitive: "key-agree",
        }),
      );
    case "RSA key establishment not conforming to SP 800-56B":
      return [
        ...named(["RSAES-PKCS1-v1_5"]),
        algorithm("RSA", "1.2.840.113549.1.1.1", {
          primitive: "pke",
          padding: "pkcs1v15",
        }),
      ];
    case "ECDSA":
    case "ECDH":
    case "ECMQV":
      return curves.flatMap((curve) => [
        algorithm(`${name}-${curve}`),
        algorithm(name, undefined, { ellipticCurve: `nist/${curve}` }),
      ]);
    case "EdDSA":
      return named(curves);
    // The row names no curve: IG C.K says X25519 and X448 do not conform.
    case "Elliptic-curve DH and MQV not conforming to SP 800-56A":
      return [
        ...named(["X25519", "X448"]),
        algorithm("ECDH", undefined, { ellipticCurve: "other/Curve25519" }),
      ];
    case "Finite-field DH":
    case "Finite-field MQV": {
      let groups = ["modp2", "1024"];
      if (comparison === "≥") {
        groups = row.Parameters.includes("Safe-prime")
          ? ["ffdhe2048", "modp14", "3072"]
          : ["modp23", "modp24"];
      }
      return groups.map((parameterSetIdentifier) =>
        algorithm(name, undefined, {
          algorithmFamily: name.endsWith("DH") ? "FFDH" : "MQV",
          parameterSetIdentifier,
        }),
      );
    }
    case "Hash_DRBG":
    case "HMAC_DRBG":
    case "HMAC":
      return named(onHashes(name));
    case "One-step KDF":
      return named(onHashes("ConcatKDF"));
    case "Two-step KDM":
      return named(onHashes("HKDF"));
    case "SP 800-108 KDF":
      return named(onHashes("SP800-108-HMAC"));
    case "PBKDF":
      return named(onHashes("PBKDF2"));
    case "SHA-1":
    case "SHA-224":
    case "SHA-512/224":
    case "SHA3-224":
      return named([
        ...(row.Use === "Signing" ? [] : [name]),
        ...(row.Use === "Other protection"
          ? []
          : [`RSA-${name}`, `ECDSA-P384-${name}`]),
      ]);
    case "ML-DSA":
      return named(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
    case "ML-KEM":
      return named(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]);
    case "SLH-DSA":
      return named(["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-256f"]);
    case "DSA":
    case "LMS":
    case "HSS":
    case "XMSS":
    case "XMSS^MT":
      return named([name]);
    default:
      return /^(?:SHA-(?:256|384|512|512\/256)|SHA3-(?:256|384|512)|c?SHAKE(?:128|256)|(?:Tuple|Parallel)Hash(?:128|256)|Ascon-(?:Hash256|XOF128|CXOF128))$/u.test(
        name,
      )
        ? named([name])
        : undefined;
  }
}

describe("the digest of a mask generation function", () => {
  it("does not decide the schedule of a signature", () => {
    for (const [name, schedule] of [
      ["SHA256withRSA/PSS/MGF1withSHA1", "quantum-vulnerable"],
      ["RSASSA-PSS-SHA-256-MGF1-SHA-1", "quantum-vulnerable"],
      ["SHA1withRSA/PSS/MGF1withSHA1", "disallowed"],
    ]) {
      assert.strictEqual(
        classifyPqcCryptoAsset(algorithm(name)).schedule,
        schedule,
        name,
      );
    }
  });
});

describe("the NIST Cryptographic Algorithm Transitions catalog", () => {
  const catalog = parseCsv(
    readFileSync(
      join("test", "data", "nist-crypto-transitions", "crypto-status.csv"),
      "utf-8",
    ),
  );
  const compared = catalog.filter(
    (row) =>
      COMPARED_FUNCTIONS.has(row.Function) &&
      PROTECTING_USES.has(row.Use) &&
      !isOutsideTheClasses(row),
  );

  it("reads the quoted fields and the periods", () => {
    assert.strictEqual(catalog.length, 196);
    assert.deepStrictEqual(
      transitionOfRow({
        "Through 2027": "Acceptable",
        "2028–2032":
          "Acceptable through Dec. 31, 2028; Deprecated after Dec. 31, 2028",
        "2033 and later": "Disallowed",
      }),
      {
        status: "acceptable",
        deprecatedAfter: "2028",
        disallowedAfter: "2032",
      },
    );
  });

  it("gives every compared row its status and years", () => {
    assert.ok(compared.length > 70, `compares ${compared.length} rows`);
    for (const row of compared) {
      const label = `${row.Algorithm} (${row.Parameters}), ${row.Use}`;
      const examples = examplesOf(row);
      assert.ok(examples?.length, `${label} has example components`);
      const expected = transitionOfRow(row);
      // An algorithm that stays acceptable has nothing to migrate.
      const stays =
        Object.keys(expected).length === 1 && expected.status === "acceptable";
      applyPqcComponentProperties({ components: examples });
      for (const example of examples) {
        const values = propertiesOf(example);
        const actual = Object.fromEntries(
          ["status", "deprecatedAfter", "disallowedAfter"]
            .map((field) => [field, values[`cdx:crypto:pqc:${field}`]])
            .filter(([, value]) => value !== undefined),
        );
        assert.deepStrictEqual(
          actual,
          stays ? {} : expected,
          `${label}: ${example.name}`,
        );
      }
    }
  });
});

describe("data/pqc-migration.json", () => {
  it("gives every class text, a source and a schedule, and no date of its own", () => {
    for (const [className, definition] of Object.entries(pqcData.classes)) {
      assert.ok(definition.source, `${className} cites its source`);
      assert.ok(definition.rationale.includes("{transition}"), className);
      assert.ok(definition.statement.includes("{transition}"), className);
      for (const field of ["status", "deprecatedAfter", "disallowedAfter"]) {
        assert.strictEqual(definition[field], undefined);
      }
      const reachable = pqcData.schedules.some(({ appliesTo }) =>
        appliesTo.classes?.includes(className),
      );
      assert.ok(reachable, `${className} has a schedule that always applies`);
    }
  });

  it("states every date of a schedule in its transition text", () => {
    for (const schedule of pqcData.schedules) {
      assert.ok(
        ["disallowed", "deprecated", "acceptable"].includes(schedule.status),
      );
      assert.ok(schedule.source, schedule.id);
      for (const field of ["deprecatedAfter", "disallowedAfter"]) {
        if (schedule[field]) {
          assert.ok(schedule.transition.includes(schedule[field]), schedule.id);
        }
      }
      // A cutoff is the first moment after the next change of status, and the
      // catalog date for what the catalog disallows already.
      if (schedule.id === "disallowed") {
        assert.strictEqual(
          schedule.validityCutoff,
          `${pqcData.source.lastUpdated}T00:00:00Z`,
        );
      } else if (schedule.validityCutoff) {
        const next = schedule.deprecatedAfter ?? schedule.disallowedAfter;
        assert.strictEqual(
          schedule.validityCutoff,
          `${Number(next) + 1}-01-01T00:00:00Z`,
        );
      }
    }
  });

  it("rates the key-transport and hash-construction classes", () => {
    const rating = (name) => {
      const { likelihood, impact } = pqcData.classes[name];
      return [likelihood, impact];
    };
    assert.deepStrictEqual(rating("key-transport-not-approved"), [
      "high",
      "major",
    ]);
    assert.deepStrictEqual(rating("legacy-hash-construction"), [
      "medium",
      "moderate",
    ]);
  });

  it("says which members are an inference and not NIST's wording", () => {
    assert.match(scheduleOf("curve-under-384").source, /cdxgen's inference/u);
    assert.match(
      scheduleOf("disallowed").source,
      /does not name MD2, MD4 or MD5: cdxgen/u,
    );
    assert.match(
      scheduleOf("disallowed").source,
      /X25519 and X448 are such schemes: .*IG C\.K/u,
    );
  });

  it("cites FIPS 186-5 beside the transitions page for DSA", () => {
    const [dsa] = collectPqcRisks({
      components: [algorithm("DSA", "1.2.840.10040.4.1", CERT_LEVEL)],
    });
    assert.deepStrictEqual(
      dsa.externalReferences.map(({ url }) => url),
      [
        "https://csrc.nist.gov/projects/crypto-transitions/timelines",
        "https://csrc.nist.gov/pubs/fips/186-5/final",
      ],
    );
    assert.match(dsa.statement, /FIPS 186-5, section 4/u);
  });
});

describe("transitionValidityCutoff()", () => {
  const SHORT_CURVE = "2028-01-01T00:00:00Z";
  const OTHER = "2029-01-01T00:00:00Z";
  const DISALLOWED = "2026-12-30T00:00:00Z";
  const key = (id, algorithmRef, extra = {}) => ({
    type: "cryptographic-asset",
    name: extra.name ?? "key",
    "bom-ref": `crypto/public-key/${id}@spki-sha256:${id}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        ...(extra.size ? { size: extra.size } : {}),
        ...(algorithmRef
          ? {
              relatedCryptographicAssets: [
                { type: "algorithm", ref: algorithmRef },
              ],
            }
          : {}),
      },
    },
  });
  const certificate = (id, keyRef, extra = {}) => ({
    type: "cryptographic-asset",
    name: id,
    "bom-ref": `crypto/certificate/${id}`,
    cryptoProperties: {
      assetType: "certificate",
      certificateProperties: {
        subjectName: `CN=${id}`,
        ...(extra.issuerName ? { issuerName: extra.issuerName } : {}),
        relatedCryptographicAssets: [
          ...(keyRef ? [{ type: "publicKey", ref: keyRef }] : []),
          ...(extra.signature
            ? [{ type: "algorithm", ref: extra.signature }]
            : []),
        ],
      },
    },
    properties: extra.properties ?? [],
  });
  const p256 = algorithm("ECDSA-P256", "1.2.840.10045.2.1", {
    ellipticCurve: "nist/P-256",
  });
  const p384 = algorithm("ECDSA-P384", "1.2.840.10045.2.1", {
    ellipticCurve: "nist/P-384",
  });
  const rsa = algorithm("RSA-2048", "1.2.840.113549.1.1.1");
  const ecdsaSha256 = algorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2");
  const p256Key = key("p256", p256["bom-ref"]);
  const p384Key = key("p384", p384["bom-ref"]);
  const rsaKey = key("rsa", rsa["bom-ref"]);
  const shared = [p256, p384, rsa, ecdsaSha256, p256Key, p384Key, rsaKey];
  const cutoffOf = (asset, components = [], dependencies = []) =>
    transitionValidityCutoff(
      asset,
      createTransitionIndex({
        components: [...shared, asset, ...components],
        dependencies,
      }),
    );

  it("follows the certified key", () => {
    assert.strictEqual(
      cutoffOf(certificate("a", p256Key["bom-ref"])),
      SHORT_CURVE,
    );
    assert.strictEqual(cutoffOf(certificate("b", p384Key["bom-ref"])), OTHER);
    assert.strictEqual(cutoffOf(certificate("c", rsaKey["bom-ref"])), OTHER);
    // The deprecated subjectPublicKeyRef of 1.6 names the key as well.
    const older = certificate("d");
    older.cryptoProperties.certificateProperties.subjectPublicKeyRef =
      p256Key["bom-ref"];
    assert.strictEqual(cutoffOf(older), SHORT_CURVE);
  });

  it("reads no curve from an ecdsa-with-SHA256 signature", () => {
    assert.strictEqual(
      cutoffOf(
        certificate("a", p384Key["bom-ref"], {
          signature: ecdsaSha256["bom-ref"],
          properties: [
            {
              name: "cdx:crypto:signatureAlgorithmOid",
              value: "1.2.840.10045.4.3.2",
            },
          ],
        }),
      ),
      OTHER,
    );
  });

  it("reads Ed25519 from the key and the signature OID", () => {
    for (const name of [
      "cdx:crypto:publicKeyAlgorithmOid",
      "cdx:crypto:signatureAlgorithmOid",
    ]) {
      const withOid = (value) =>
        certificate("a", undefined, { properties: [{ name, value }] });
      assert.strictEqual(cutoffOf(withOid("1.3.101.112")), SHORT_CURVE);
      assert.strictEqual(cutoffOf(withOid("1.3.101.113")), OTHER);
    }
  });

  it("follows the issuer's key when the BOM names the issuer", () => {
    const leaf = certificate("leaf", rsaKey["bom-ref"], {
      issuerName: "CN=ca",
    });
    const ca = certificate("ca", p256Key["bom-ref"]);
    const edge = [{ ref: leaf["bom-ref"], dependsOn: [ca["bom-ref"]] }];
    assert.strictEqual(cutoffOf(leaf, [ca]), OTHER);
    assert.strictEqual(cutoffOf(leaf, [ca], edge), SHORT_CURVE);
    // A dependency on a certificate with another subject is not its issuer.
    const other = certificate("other", p256Key["bom-ref"]);
    assert.strictEqual(
      cutoffOf(
        leaf,
        [other],
        [{ ref: leaf["bom-ref"], dependsOn: [other["bom-ref"]] }],
      ),
      OTHER,
    );
    // An SSH certificate depends on the public key that signed it.
    assert.strictEqual(
      cutoffOf(
        leaf,
        [],
        [{ ref: leaf["bom-ref"], dependsOn: [p256Key["bom-ref"]] }],
      ),
      SHORT_CURVE,
    );
    assert.strictEqual(
      cutoffOf(
        certificate("spki", rsaKey["bom-ref"], {
          properties: [{ name: "cdx:crypto:issuerSpkiSha256", value: "p256" }],
        }),
      ),
      SHORT_CURVE,
    );
  });

  it("reads a key from its algorithm, its name and its size", () => {
    const ec = algorithm("EC", "1.2.840.10045.2.1");
    assert.strictEqual(cutoffOf(p256Key), SHORT_CURVE);
    assert.strictEqual(cutoffOf(rsaKey), OTHER);
    assert.strictEqual(
      cutoffOf(key("named", undefined, { name: "ECDSA-P256" })),
      SHORT_CURVE,
    );
    assert.strictEqual(
      cutoffOf(key("sized", ec["bom-ref"], { size: 256 }), [ec]),
      SHORT_CURVE,
    );
    assert.strictEqual(
      cutoffOf(key("larger", ec["bom-ref"], { size: 384 }), [ec]),
      OTHER,
    );
    // The size of an RSA key is not a curve size.
    assert.strictEqual(
      cutoffOf(key("larger-rsa", rsa["bom-ref"], { size: 3072 })),
      OTHER,
    );
    // A number at the end of a name is not always a size.
    assert.strictEqual(
      cutoffOf(key("counted", ec["bom-ref"], { name: "ca-key-2" }), [ec]),
      OTHER,
    );
  });

  it("gives a key NIST disallows today a cutoff that has passed", () => {
    const ec = algorithm("EC", "1.2.840.10045.2.1");
    const anyRsa = algorithm("RSA", "1.2.840.113549.1.1.1");
    const p192 = algorithm("EC-secp192r1", "1.2.840.10045.2.1", {
      ellipticCurve: "secg/secp192r1",
    });
    const rsa1024 = algorithm("RSA-1024", "1.2.840.113549.1.1.1");
    const dsa = algorithm("DSA", "1.2.840.10040.4.1");
    const group24 = algorithm("FFDH-modp24", "1.2.840.113549.1.3.1");
    const algorithms = [ec, anyRsa, p192, rsa1024, dsa, group24];
    for (const [id, ref, extra] of [
      ["p192", p192["bom-ref"]],
      ["p192-size", ec["bom-ref"], { size: 192 }],
      ["p192-name", undefined, { name: "ECDSA-P192" }],
      ["rsa1024", rsa1024["bom-ref"]],
      ["rsa1024-size", anyRsa["bom-ref"], { size: 1024 }],
      ["dsa", dsa["bom-ref"]],
      ["group24", group24["bom-ref"], { size: 2048 }],
    ]) {
      const weak = key(id, ref, extra);
      assert.strictEqual(cutoffOf(weak, algorithms), DISALLOWED, id);
      const own = certificate("own", weak["bom-ref"]);
      assert.strictEqual(cutoffOf(own, [weak, ...algorithms]), DISALLOWED, id);
      // The certificate of a strong key is as weak as its issuer's key.
      const leaf = certificate("leaf", p256Key["bom-ref"]);
      assert.strictEqual(
        cutoffOf(
          leaf,
          [own, weak, ...algorithms],
          [{ ref: leaf["bom-ref"], dependsOn: [own["bom-ref"]] }],
        ),
        DISALLOWED,
        id,
      );
    }
    assert.ok(isDisallowedCutoff(DISALLOWED));
    assert.ok(!isDisallowedCutoff(SHORT_CURVE));
    // The size the key states wins over the one of a shared algorithm.
    assert.strictEqual(
      cutoffOf(key("large", rsa1024["bom-ref"], { size: 4096 }), algorithms),
      OTHER,
    );
  });

  it("reads the key and not the digest or the padding", () => {
    for (const [oid, expected] of [
      ["1.2.840.113549.1.1.5", OTHER],
      ["1.2.840.10045.4.1", OTHER],
      ["1.2.840.10040.4.3", DISALLOWED],
    ]) {
      assert.strictEqual(
        cutoffOf(
          certificate("a", undefined, {
            properties: [
              { name: "cdx:crypto:signatureAlgorithmOid", value: oid },
            ],
          }),
        ),
        expected,
        oid,
      );
    }
    const encrypting = algorithm("RSA-3072", "1.2.840.113549.1.1.1", {
      primitive: "pke",
      padding: "pkcs1v15",
    });
    assert.strictEqual(
      cutoffOf(key("k", encrypting["bom-ref"]), [encrypting]),
      OTHER,
    );
  });

  // The bounds are far above the measured times (under 0.1 s each), so that a
  // slow machine passes and a cost that grows with the square does not.
  const secondsFor = (components, dependencies) => {
    const start = performance.now();
    const index = createTransitionIndex({ components, dependencies });
    const cutoffs = components.map((asset) =>
      transitionValidityCutoff(asset, index),
    );
    return { cutoffs, seconds: (performance.now() - start) / 1000 };
  };

  it("reads 2,000 leaves of an issuer with 2,000 keys in linear time", () => {
    const ec = algorithm("EC", "1.2.840.10045.2.1");
    const issuer = certificate("issuer");
    const components = [ec, issuer];
    const dependencies = [];
    for (let i = 0; i < 2000; i++) {
      const related = key(`k${i}`, ec["bom-ref"], { name: `some key ${i}` });
      const leaf = certificate(`c${i}`, undefined, { issuerName: "CN=issuer" });
      issuer.cryptoProperties.certificateProperties.relatedCryptographicAssets.push(
        { type: "publicKey", ref: related["bom-ref"] },
      );
      components.push(related, leaf);
      dependencies.push({
        ref: leaf["bom-ref"],
        dependsOn: [issuer["bom-ref"]],
      });
    }
    const { cutoffs, seconds } = secondsFor(components, dependencies);
    assert.ok(cutoffs.every((cutoff) => cutoff === OTHER));
    assert.ok(seconds < 2, `${seconds} s`);
  });

  it("reads a 100,000-character key name once for 500 certificates", () => {
    for (const name of ["a-".repeat(50_000), "ECDSA-sha1".repeat(10_000)]) {
      const long = key("long", undefined, { name });
      const { seconds } = secondsFor([
        long,
        ...Array.from({ length: 500 }, (_, i) =>
          certificate(`c${i}`, long["bom-ref"]),
        ),
      ]);
      assert.ok(seconds < 2, `${seconds} s`);
    }
  });

  it("gives no cutoff to anything but a cryptographic asset", () => {
    assert.strictEqual(cutoffOf({ type: "library", name: "x" }), undefined);
    assert.strictEqual(
      transitionValidityCutoff(undefined, createTransitionIndex(undefined)),
      undefined,
    );
  });
});

describe("a BOM with members of the wrong type", () => {
  const WRONG = [null, [], [null], {}, { a: null }, 5, "x"];
  const ec = "1.2.840.10045.2.1";
  const base = () => ({
    components: [
      {
        type: "cryptographic-asset",
        name: "ECDSA-P256",
        "bom-ref": "alg",
        evidence: { occurrences: [{ location: "a.js", line: 1 }] },
        properties: [{ name: "cdx:crypto:sourceLocation", value: "a.js:1" }],
        cryptoProperties: {
          assetType: "algorithm",
          oid: ec,
          algorithmProperties: {
            primitive: "signature",
            algorithmFamily: "ECDSA",
            ellipticCurve: "nist/P-256",
            curve: "P-256",
            parameterSetIdentifier: "256",
            padding: "raw",
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "X25519MLKEM768",
        "bom-ref": "pair",
        cryptoProperties: {
          assetType: "algorithm",
          algorithmProperties: { primitive: "combiner" },
        },
      },
      {
        type: "cryptographic-asset",
        name: "key",
        "bom-ref": "key",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "public-key",
            size: 256,
            algorithmRef: "alg",
            relatedCryptographicAssets: [{ type: "algorithm", ref: "alg" }],
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "certificate",
        "bom-ref": "certificate",
        properties: [{ name: "cdx:crypto:issuerSpkiSha256", value: "00" }],
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: "CN=a",
            issuerName: "CN=a",
            notValidAfter: "2040-01-01T00:00:00Z",
            signatureAlgorithmRef: "alg",
            subjectPublicKeyRef: "key",
            relatedCryptographicAssets: [
              { type: "publicKey", ref: "key" },
              { type: "algorithm", ref: "alg" },
            ],
          },
        },
      },
    ],
    dependencies: [
      { ref: "certificate", dependsOn: ["certificate", "key"] },
      { ref: "pair", dependsOn: ["alg", "key"], provides: ["alg"] },
    ],
  });
  const pathsOf = (value, path = []) =>
    value && typeof value === "object"
      ? Object.keys(value).flatMap((name) => [
          [...path, name],
          ...pathsOf(value[name], [...path, name]),
        ])
      : [];

  it("classifies it, reads its cutoffs and groups it without an error", () => {
    for (const path of pathsOf(base())) {
      for (const wrong of WRONG) {
        const bom = () => {
          const document = base();
          const parent = path
            .slice(0, -1)
            .reduce((value, name) => value[name], document);
          parent[path.at(-1)] = structuredClone(wrong);
          return document;
        };
        assert.doesNotThrow(
          () => {
            applyPqcReplacementProperties(applyPqcComponentProperties(bom()));
            collectPqcRisks(bom());
            const index = createTransitionIndex(bom());
            for (const component of index.byRef.values()) {
              transitionValidityCutoff(component, index);
            }
            pqcMigrationGroups(classifyBomForPqcView(bom()));
          },
          `${path.join(".")} = ${JSON.stringify(wrong)}`,
        );
      }
    }
  });

  it("still classifies the asset by what it can read", () => {
    const bom = base();
    bom.components[0].cryptoProperties.algorithmProperties = null;
    bom.components[0].properties = [null, 5];
    const [properties] =
      applyPqcComponentProperties(bom).components.map(propertiesOf);
    assert.strictEqual(properties["cdx:crypto:pqc:disallowedAfter"], "2027");
  });
});

describe("a BOM cannot state its own NIST status", () => {
  it("removes hand-written status and dates and writes its own", () => {
    const forged = (component) => ({
      ...component,
      properties: [
        { name: "cdx:crypto:pqc:class", value: "none" },
        { name: "cdx:crypto:pqc:status", value: "acceptable" },
        { name: "cdx:crypto:pqc:deprecatedAfter", value: "2099" },
        { name: "cdx:crypto:pqc:disallowedAfter", value: "2099" },
        { name: "cdx:crypto:pqc:disallowedIn", value: "2099" },
        { name: "cdx:crypto:pqc:transition", value: "None" },
        { name: "cdx:crypto:pqc:source", value: "None" },
        { name: "kept", value: "yes" },
      ],
    });
    const bom = applyPqcComponentProperties({
      components: [
        forged(algorithm("ECDSA-P256")),
        forged(algorithm("sha1WithRSAEncryption")),
        forged(algorithm("AES-256-GCM")),
      ],
    });
    const [p256, sha1Rsa, aes] = bom.components.map(propertiesOf);
    assert.strictEqual(p256["cdx:crypto:pqc:status"], "deprecated");
    assert.strictEqual(p256["cdx:crypto:pqc:disallowedAfter"], "2027");
    assert.strictEqual(p256["cdx:crypto:pqc:deprecatedAfter"], undefined);
    assert.strictEqual(p256["cdx:crypto:pqc:disallowedIn"], undefined);
    assert.strictEqual(sha1Rsa["cdx:crypto:pqc:status"], "disallowed");
    assert.strictEqual(sha1Rsa["cdx:crypto:pqc:disallowedAfter"], undefined);
    assert.deepStrictEqual(aes, { kept: "yes" });
    const once = structuredClone(bom);
    assert.deepStrictEqual(applyPqcComponentProperties(bom), once);
  });
});

async function generate20(fixture) {
  const options = {
    projectType: ["universal"],
    includeCrypto: true,
    installDeps: false,
    specVersion: "2.0",
  };
  const bomNSData = await createBom(fixture, options);
  await postProcess(bomNSData, options, fixture);
  return bomNSData.bomJson;
}

const riskSummary = (bom20) =>
  (bom20.risks?.risks || []).map((risk) => [
    risk.refId,
    risk.properties.find((p) => p.name === "cdx:crypto:pqc:class").value,
  ]);

/** Scan a directory with the given files; the algorithms by name. */
async function scanAlgorithms(files) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-nist-"));
  try {
    for (const [name, lines] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), lines.join("\n"));
    }
    const options = {
      projectType: ["universal"],
      includeCrypto: true,
      installDeps: false,
      specVersion: "1.7",
    };
    const bomNSData = await createBom(root, options);
    await postProcess(bomNSData, options, root);
    return Object.fromEntries(
      cryptoAssetComponents(bomNSData.bomJson)
        .filter(
          (component) => component.cryptoProperties.assetType === "algorithm",
        )
        .map((component) => {
          const values = propertiesOf(component);
          return [
            component.name,
            [
              values["cdx:crypto:pqc:class"],
              values["cdx:crypto:pqc:status"],
              values["cdx:crypto:pqc:deprecatedAfter"],
              values["cdx:crypto:pqc:disallowedAfter"],
            ],
          ];
        }),
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("NIST statuses in a scan", () => {
  const unclassified = [undefined, undefined, undefined, undefined];
  const legacyHash = [
    "legacy-hash-construction",
    "deprecated",
    undefined,
    "2030",
  ];

  it("classes key derivation and RSA encryption in JavaScript", async () => {
    const algorithms = await scanAlgorithms({
      "package.json": ['{ "name": "scan", "version": "1.0.0" }'],
      "app.js": [
        'const crypto = require("node:crypto");',
        'crypto.pbkdf2Sync(p, s, 1300000, 32, "sha1");',
        'crypto.pbkdf2Sync(p, s, 210000, 32, "sha512");',
        "exports.derive = (digest) => crypto.pbkdf2Sync(p, s, 1, 32, digest);",
        'crypto.hkdfSync("sha1", k, s, i, 32);',
        'crypto.hkdfSync("sha256", k, s, i, 32);',
        'crypto.createHmac("sha1", k);',
        "crypto.publicEncrypt(",
        "  { key, padding: crypto.constants.RSA_PKCS1_PADDING },",
        "  data,",
        ");",
      ],
    });
    assert.deepStrictEqual(algorithms["PBKDF2-SHA-1"], legacyHash);
    assert.deepStrictEqual(algorithms["PBKDF2-SHA-512"], unclassified);
    assert.deepStrictEqual(
      algorithms.PBKDF2,
      unclassified,
      "a digest the source does not state is not guessed",
    );
    assert.deepStrictEqual(algorithms["HKDF-SHA-1"], legacyHash);
    assert.deepStrictEqual(algorithms.hkdfWithSha256, unclassified);
    assert.deepStrictEqual(algorithms["HMAC-SHA-1"], legacyHash);
    assert.deepStrictEqual(algorithms.RSA, [
      "key-transport-not-approved",
      "disallowed",
      undefined,
      undefined,
    ]);
  });

  it("classes the RFC 5114 groups of an IPsec configuration", async () => {
    const algorithms = await scanAlgorithms({
      "etc/ipsec.conf": [
        "conn a",
        "    keyexchange=ikev2",
        "    ike=aes256-sha256-modp1024s160,aes256-sha256-modp2048s224,aes256-sha256-dh24,aes256-sha256-modp2048!",
        "    auto=start",
      ],
    });
    const disallowed = (className) => [
      className,
      "disallowed",
      undefined,
      undefined,
    ];
    assert.deepStrictEqual(
      algorithms["FFDH-modp22"],
      disallowed("below-minimum-strength"),
    );
    for (const name of ["FFDH-modp23", "FFDH-modp24"]) {
      assert.deepStrictEqual(
        algorithms[name],
        disallowed("quantum-vulnerable-key-establishment"),
      );
    }
    assert.deepStrictEqual(algorithms["FFDH-2048"], [
      "quantum-vulnerable-key-establishment",
      "acceptable",
      "2028",
      "2032",
    ]);
  });
});

describe("quoted and joined libreswan proposals in a scan", () => {
  const scanConf = async (line) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-ipsec-"));
    try {
      mkdirSync(join(root, "etc"));
      writeFileSync(
        join(root, "etc", "ipsec.conf"),
        ["conn a", `    ${line}`, "    auto=start"].join("\n"),
      );
      const options = {
        projectType: ["universal"],
        includeCrypto: true,
        installDeps: false,
        specVersion: "1.7",
      };
      const bomNSData = await createBom(root, options);
      await postProcess(bomNSData, options, root);
      return bomNSData.bomJson;
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };

  it("gives each group an algorithm and keeps CBS-012 firing", async () => {
    for (const [line, groups, recorded] of [
      ['ike="aes256-sha2;dh24"', ["FFDH-modp24"], "aes256-sha2;dh24"],
      [
        "ike=aes256-sha2;dh14+dh24",
        ["FFDH-2048", "FFDH-modp24"],
        "aes256-sha2;dh14+dh24",
      ],
    ]) {
      const bomJson = await scanConf(line);
      const assets = cryptoAssetComponents(bomJson);
      const byName = new Map(assets.map((asset) => [asset.name, asset]));
      for (const name of ["AES-256-CBC", "HMAC-SHA-256", ...groups]) {
        assert.ok(byName.has(name), `${line} names ${name}`);
      }
      assert.strictEqual(
        propertiesOf(byName.get("FFDH-modp24"))["cdx:crypto:pqc:status"],
        "disallowed",
      );
      assert.ok(
        assets.some(
          (asset) =>
            propertiesOf(asset)["cdx:crypto:ipsec:ikeProposals"] === recorded,
        ),
        `${line} is recorded as ${recorded}`,
      );
      const findings = await auditBom(bomJson, {
        bomAudit: true,
        bomAuditCategories: "cbom-security",
      });
      assert.ok(
        findings.some(({ ruleId }) => ruleId === "CBS-012"),
        `CBS-012 reads ${line}`,
      );
    }
  });
});

describe("post-quantum risks in rendered 2.0 documents (#4592)", () => {
  it("derives the cbom-js fixture's risks", async () => {
    const bom20 = await generate20(join("test", "data", "cbom-js-repotest"));
    assert.ok(precompiled20(bom20), "the risk-carrying document validates");
    assertRefIntegrity(bom20, "cbom-js");
    assert.deepStrictEqual(riskSummary(bom20), [
      [
        "risk-pqc-crypto/algorithm/SHA-224@2.16.840.1.101.3.4.2.4",
        "symmetric-112-bit",
      ],
      [
        "risk-pqc-crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
        "quantum-vulnerable-signature",
      ],
      [
        "risk-pqc-crypto/algorithm/SHA512-RSA@1.2.840.113549.1.1.13",
        "quantum-vulnerable-signature",
      ],
    ]);
  });

  it("derives the cbom-certs fixture's risks from certificate algorithms", async () => {
    const bom20 = await generate20(
      join("test", "data", "cbom-certs", "rootfs"),
    );
    assert.ok(precompiled20(bom20));
    assertRefIntegrity(bom20, "cbom-certs");
    assert.deepStrictEqual(riskSummary(bom20), [
      [
        "risk-pqc-crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
        "quantum-vulnerable-public-key",
      ],
      [
        "risk-pqc-crypto/algorithm/SHA256-RSA@1.2.840.113549.1.1.11",
        "quantum-vulnerable-signature",
      ],
    ]);
  });
});

describe("post-quantum risks after a 2.0 read (#4592)", () => {
  const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
  const ecdsa = algorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2", CERT_LEVEL);
  const foreignRisk = {
    refId: "risk-foreign",
    name: "Foreign risk",
    statement: "Recorded by another tool.",
    affects: [rsa["bom-ref"]],
  };
  const cdxgenTool = {
    type: "application",
    name: "cdxgen",
    version: "12.9.1",
    "bom-ref": "pkg:npm/@cdxgen/cdxgen@12.9.1",
  };
  const baseModel = (tools = { components: [cdxgenTool] }) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    ...(tools ? { metadata: { tools: structuredClone(tools) } } : {}),
    components: [structuredClone(rsa)],
  });

  it("derives risks only when cdxgen is a listed tool", () => {
    assert.deepStrictEqual(
      renderCycloneDx20(baseModel()).risks.risks.map((risk) => risk.refId),
      [`risk-pqc-${rsa["bom-ref"]}`],
    );
    const syft = {
      type: "application",
      name: "syft",
      version: "1.20.0",
      "bom-ref": "pkg:golang/github.com/anchore/syft@v1.20.0",
    };
    // A cdxgen entry without a bom-ref is not a listed tool either.
    const { "bom-ref": _ref, ...unreferencedCdxgen } = cdxgenTool;
    for (const tools of [
      { components: [syft] },
      { components: [unreferencedCdxgen, syft] },
      null,
    ]) {
      const rendered = renderCycloneDx20(baseModel(tools));
      assert.strictEqual(rendered.risks, undefined);
      assert.ok(precompiled20(rendered));
    }
    // A foreign 2.0 document keeps its own risks and gains none.
    const foreign = renderCycloneDx20(baseModel({ components: [syft] }));
    foreign.risks = { risks: [structuredClone(foreignRisk)] };
    const { internalBom } = readCycloneDx20(foreign);
    assert.deepStrictEqual(
      renderCycloneDx20(internalBom).risks.risks.map((risk) => risk.refId),
      ["risk-foreign"],
    );
  });

  it("carries another tool's risk-pqc-* entries unchanged", () => {
    const syft = {
      type: "application",
      name: "syft",
      version: "1.20.0",
      "bom-ref": "pkg:golang/github.com/anchore/syft@v1.20.0",
    };
    const foreign = renderCycloneDx20(baseModel({ components: [syft] }));
    const lookalike = {
      ...structuredClone(foreignRisk),
      refId: `risk-pqc-${rsa["bom-ref"]}`,
      name: "Another tool's PQC assessment",
    };
    foreign.risks = { risks: [lookalike] };
    const { internalBom, losses } = readCycloneDx20(foreign);
    assert.ok(
      !losses.some((loss) => loss.pointer.startsWith("/risks/risks/")),
      JSON.stringify(losses),
    );
    assert.deepStrictEqual(renderCycloneDx20(internalBom).risks.risks, [
      lookalike,
    ]);
  });

  it("reads its own risks back without a loss and renders them once", () => {
    const bom20 = renderCycloneDx20(baseModel());
    const { internalBom, losses } = readCycloneDx20(bom20);
    assert.deepStrictEqual(losses, []);
    assert.strictEqual(internalBom.cdx20Sections?.risks, undefined);
    assert.deepStrictEqual(renderCycloneDx20(internalBom), bom20);
  });

  it("re-derives risks for added and removed assets and keeps a foreign risk", () => {
    const bom20 = renderCycloneDx20(baseModel());
    bom20.risks.risks.push(foreignRisk);
    const { internalBom, losses } = readCycloneDx20(bom20);
    assert.deepStrictEqual(
      losses.map((loss) => loss.pointer),
      ["/risks"],
    );
    internalBom.components = [structuredClone(ecdsa)];
    const rendered = renderCycloneDx20(internalBom);
    assert.deepStrictEqual(
      rendered.risks.risks.map((risk) => risk.refId),
      ["risk-foreign", `risk-pqc-${ecdsa["bom-ref"]}`],
    );
    assert.ok(precompiled20(rendered));
  });

  it("reports a carried derived risk that no longer matches, and replaces it", () => {
    const bom20 = renderCycloneDx20(baseModel());
    bom20.risks.risks[0].statement = "Edited elsewhere.";
    const { internalBom, losses } = readCycloneDx20(bom20);
    assert.deepStrictEqual(
      losses.map((loss) => loss.pointer),
      ["/risks/risks/0"],
    );
    const rendered = renderCycloneDx20(internalBom);
    assert.deepStrictEqual(rendered, renderCycloneDx20(baseModel()));
  });

  it("drops a carried derived risk the model no longer supports", () => {
    const model = baseModel();
    model.cdx20Sections = {
      risks: {
        risks: [
          { ...foreignRisk },
          {
            refId: "risk-pqc-gone",
            name: "Stale",
            statement: "Stale",
            affects: ["gone"],
          },
        ],
      },
    };
    const rendered = renderCycloneDx20(model);
    assert.deepStrictEqual(
      rendered.risks.risks.map((risk) => risk.refId),
      ["risk-foreign", `risk-pqc-${rsa["bom-ref"]}`],
    );
  });
});

describe("classifyPqcCryptoAsset() with relatedCryptographicAssets", () => {
  const keyWithRelatedAssets = (size, refs) => ({
    "bom-ref": "crypto/related-crypto-material/private-key/js:sign.js:5:16",
    type: "cryptographic-asset",
    name: "private-key@sign.js:5:16",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "private-key",
        size,
        relatedCryptographicAssets: refs.map((ref) => ({
          type: "algorithm",
          ref,
        })),
      },
    },
  });

  it("reads the algorithm list when no algorithmRef is set", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const byRef = new Map([[rsa["bom-ref"], rsa]]);
    // A source-derived RSA key: the generation algorithm first, the signature
    // scheme it flows into second.
    const weakKey = keyWithRelatedAssets(1024, [
      rsa["bom-ref"],
      "crypto/algorithm/sha256WithRSAEncryption@1.2.840.113549.1.1.11",
    ]);
    assert.deepStrictEqual(classifyPqcCryptoAsset(weakKey, byRef), {
      className: "below-minimum-strength",
      keyFamily: "rsa",
      keySize: 1024,
      minimumKeySize: 2048,
      schedule: "disallowed",
    });
    const strongKey = keyWithRelatedAssets(3072, [rsa["bom-ref"]]);
    assert.strictEqual(classifyPqcCryptoAsset(strongKey, byRef), undefined);
  });

  it("is not fooled by an EC key that states no size", () => {
    const ec = algorithm("EC", "1.2.840.10045.2.1", CERT_LEVEL);
    const byRef = new Map([[ec["bom-ref"], ec]]);
    const p256Key = keyWithRelatedAssets(undefined, [ec["bom-ref"]]);
    assert.strictEqual(classifyPqcCryptoAsset(p256Key, byRef), undefined);
  });

  it("keeps the deprecated algorithmRef working beside the list", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const byRef = new Map([[rsa["bom-ref"], rsa]]);
    const legacy = publicKey("rsa-key", 1024, rsa["bom-ref"]);
    assert.strictEqual(
      classifyPqcCryptoAsset(legacy, byRef).className,
      "below-minimum-strength",
    );
  });
});

describe("applyPqcComponentProperties() at 1.x (#4950)", () => {
  const property = (component, name) =>
    component.properties?.find((p) => p.name === name)?.value;

  it("writes the risk entry's properties onto the classified component", () => {
    const rsa = algorithm("RSA-2048", "1.2.840.113549.1.1.1-2048", CERT_LEVEL);
    const bom = applyPqcComponentProperties({ components: [rsa] });
    const values = bom.components[0].properties;
    assert.strictEqual(
      values.find((p) => p.name === "cdx:crypto:pqc:class").value,
      "quantum-vulnerable-public-key",
    );
    assert.strictEqual(
      values.find((p) => p.name === "cdx:crypto:pqc:deprecatedAfter").value,
      "2028",
    );
    assert.strictEqual(
      values.find((p) => p.name === "cdx:crypto:pqc:disallowedAfter").value,
      "2032",
    );
    assert.ok(
      values
        .find((p) => p.name === "cdx:crypto:pqc:source")
        .value.includes("catalog version 0.1.0"),
    );
  });

  it("classes a below-minimum key as the risks do", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const key = publicKey("rsa-key", 1024, rsa["bom-ref"]);
    const bom = applyPqcComponentProperties({
      components: [rsa, key],
    });
    assert.strictEqual(
      property(bom.components[1], "cdx:crypto:pqc:class"),
      "below-minimum-strength",
    );
  });

  it("gives a quantum-safe asset no property, like the risks section", () => {
    const aes = algorithm("AES-256-GCM", undefined, { algorithmFamily: "AES" });
    const unknown = algorithm("mystery", undefined, undefined);
    const bom = applyPqcComponentProperties({
      components: [aes, unknown],
    });
    for (const component of bom.components) {
      assert.strictEqual(
        component.properties?.some((p) =>
          p.name.startsWith("cdx:crypto:pqc:"),
        ) ?? false,
        false,
      );
    }
  });

  it("classifies once per algorithm however many keys refer to it, and is idempotent", () => {
    const rsa = algorithm("RSA", "1.2.840.113549.1.1.1", CERT_LEVEL);
    const keys = [
      publicKey("k1", 1024, rsa["bom-ref"]),
      publicKey("k2", 512, rsa["bom-ref"]),
    ];
    const bom = applyPqcComponentProperties({
      components: [rsa, ...keys],
    });
    for (const component of bom.components) {
      const classProperties = component.properties.filter(
        (p) => p.name === "cdx:crypto:pqc:class",
      );
      assert.strictEqual(classProperties.length, 1);
    }
    const once = structuredClone(bom);
    assert.deepStrictEqual(applyPqcComponentProperties(bom), once);
  });

  it("leaves a BOM without components unchanged", () => {
    assert.deepStrictEqual(applyPqcComponentProperties({}), {});
  });
});

describe("applyPqcReplacementProperties() migration targets (#4958)", () => {
  const property = (component, name) =>
    component.properties?.find((p) => p.name === name)?.value;

  const applyTo = (component) =>
    applyPqcReplacementProperties(
      applyPqcComponentProperties({ components: [component] }),
    ).components[0];

  it("names ML-KEM-768 for a key-establishment algorithm, with the Node API", () => {
    const ecdh = algorithm("ECDH-P256", "1.3.132.1.12-P256", {
      algorithmFamily: "ECDH",
      primitive: "key-agree",
    });
    ecdh.properties = [
      { name: "cdx:crypto:sourceLocation", value: "src/crypto.js:3:13" },
      { name: "cdx:crypto:sourceType", value: "js-ast:node:crypto.createECDH" },
    ];
    const component = applyTo(ecdh);
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacement"),
      "ML-KEM-768",
    );
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacementApi"),
      "generateKeyPairSync('ml-kem-768')",
    );
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacementMinRuntime"),
      "node@24.7.0",
    );
  });

  it("names ML-DSA-65 for a quantum-vulnerable signature", () => {
    const rsa = algorithm("SHA256-RSA", "1.2.840.113549.1.1.11", CERT_LEVEL);
    rsa.properties = [
      { name: "cdx:crypto:sourceLocation", value: "src/sign.go:9:1" },
    ];
    const component = applyTo(rsa);
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacement"),
      "ML-DSA-65",
    );
    // Go 1.27 added crypto/mldsa, whose GenerateKey takes the parameter set.
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacementApi"),
      "mldsa.GenerateKey(mldsa.MLDSA65())",
    );
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacementMinRuntime"),
      "go@1.27.0",
    );
  });

  it("names both replacements for the public-key class and no API", () => {
    const rsa = algorithm("RSA-2048", "1.2.840.113549.1.1.1", CERT_LEVEL);
    rsa.properties = [
      { name: "cdx:crypto:sourceLocation", value: "src/keys.js:2:22" },
      {
        name: "cdx:crypto:sourceType",
        value: "js-ast:node:crypto.generateKeyPairSync",
      },
    ];
    const component = applyTo(rsa);
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacement"),
      "ML-KEM-768 (key establishment) or ML-DSA-65 (signatures)",
    );
    assert.strictEqual(
      property(component, "cdx:crypto:pqc:replacementApi"),
      undefined,
    );
  });

  it("writes each replacement property once when the pass runs twice", () => {
    const ecdh = algorithm("ECDH-P256", "1.3.132.1.12-P256", {
      algorithmFamily: "ECDH",
      primitive: "key-agree",
    });
    ecdh.properties = [
      { name: "cdx:crypto:sourceLocation", value: "src/crypto.js:3:13" },
      { name: "cdx:crypto:sourceType", value: "js-ast:node:crypto.createECDH" },
    ];
    const bom = applyPqcComponentProperties({ components: [ecdh] });
    applyPqcReplacementProperties(bom);
    applyPqcReplacementProperties(bom);
    const names = bom.components[0].properties.map((p) => p.name);
    for (const name of [
      "cdx:crypto:pqc:replacement",
      "cdx:crypto:pqc:replacementApi",
      "cdx:crypto:pqc:replacementMinRuntime",
    ]) {
      assert.strictEqual(
        names.filter((n) => n === name).length,
        1,
        `${name} appears once`,
      );
    }
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:pqc:replacement"),
      "ML-KEM-768",
    );
  });

  it("gives an unclassifiable or quantum-safe component no replacement", () => {
    const aes = algorithm("AES-256-GCM", undefined, { algorithmFamily: "AES" });
    const component = applyTo(aes);
    assert.strictEqual(
      component.properties?.some((p) =>
        p.name.startsWith("cdx:crypto:pqc:replacement"),
      ) ?? false,
      false,
    );
  });

  it("keeps the runtime API table sourced", () => {
    const runtimeData = JSON.parse(
      readFileSync(join("data", "crypto-pq-runtime-api.json"), "utf-8"),
    );
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(runtimeData.lastUpdated));
    assert.ok(runtimeData.source?.url);
    for (const [runtime, families] of Object.entries(runtimeData.runtimes)) {
      for (const [family, row] of Object.entries(families)) {
        assert.ok(row.api, `${runtime}/${family} has an api`);
        assert.ok(row.minVersion, `${runtime}/${family} has a minVersion`);
        assert.ok(
          typeof row.source === "string" && row.source.length > 10,
          `${runtime}/${family} cites its source`,
        );
      }
    }
  });
});

describe("hybrid constituents are marked only when every use is a combiner (#5051 review)", () => {
  const X = "crypto/algorithm/x25519@1.3.101.110";
  const K = "crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2";
  const kexAlgorithm = (name, oid, extra = {}) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/algorithm/${name}@${oid}`,
    cryptoProperties: {
      assetType: "algorithm",
      oid,
      algorithmProperties: {
        primitive: "key-agree",
        cryptoFunctions: ["keygen"],
      },
      ...extra,
    },
    properties: [],
  });
  const tls = (version) => ({
    type: "cryptographic-asset",
    name: "tls",
    "bom-ref": `crypto/protocol/tls@${version}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: { type: "tls", version },
    },
    properties: [],
  });
  const combiner = (name = "X25519MLKEM768") => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/algorithm/${name}`,
    cryptoProperties: {
      assetType: "algorithm",
      algorithmProperties: { primitive: "combiner" },
    },
    properties: [],
  });
  const marked = (bom, name) =>
    flattenComponents(bom.components)
      .find((component) => component.name === name)
      ?.properties?.find(
        (property) => property.name === "cdx:crypto:pqc:hybridConstituent",
      )?.value;

  it("marks x25519 used only inside a combiner", () => {
    const bom = applyPqcComponentProperties({
      components: [
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), "2.16.840.1.101.3.4.4.2");
  });

  it("ignores an algorithm dependsOn self-reference when marking a hybrid constituent (#5057)", () => {
    const bom = applyPqcComponentProperties({
      components: [
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
        // The classical half depends on itself only, which is not a use
        // of the algorithm by another component.
        { ref: X, dependsOn: [X] },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), "2.16.840.1.101.3.4.4.2");
  });

  it("does not count a combiner itself as one of its own halves", () => {
    // The combiner carries a post-quantum OID of its own and lists itself
    // beside the classical half only. Counting that self-reference would
    // give it two halves and a post-quantum partner -- itself -- and mark
    // x25519 as a hybrid constituent of a combiner that has no real
    // second half.
    const selfPartnerCombiner = combiner();
    selfPartnerCombiner.cryptoProperties.oid = "2.16.840.1.101.3.4.4.2";
    const bom = applyPqcComponentProperties({
      components: [
        selfPartnerCombiner,
        kexAlgorithm("x25519", "1.3.101.110"),
        tls("1.3"),
      ],
      dependencies: [
        {
          ref: "crypto/algorithm/X25519MLKEM768",
          dependsOn: ["crypto/algorithm/X25519MLKEM768", X],
        },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });

  it("still blocks the hybrid constituent mark when another component depends on the algorithm, beside a self-reference (#5057)", () => {
    const bom = applyPqcComponentProperties({
      components: [
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
        tls("1.2"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
        { ref: X, dependsOn: [X] },
        { ref: "crypto/protocol/tls@1.2", dependsOn: [X] },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });

  it("does not count a library provides edge as a use of the classical half (#5057)", () => {
    const library = (name, ref) => ({
      type: "library",
      name,
      "bom-ref": ref,
      purl: ref,
      properties: [],
    });
    const curvesRef = "pkg:npm/%40noble/curves@2.4.0";
    const pqRef = "pkg:npm/%40noble/post-quantum@0.7.1";
    const bom = applyPqcComponentProperties({
      components: [
        library("@noble/curves", curvesRef),
        library("@noble/post-quantum", pqRef),
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
        // Variant 1 of #5057: the libraries provide the classical half,
        // the post-quantum partner and the combiner itself. CycloneDX
        // 1.7 states that implementing a component does not imply the
        // implementation is in use, so none of these provides edges is
        // a use, and none defeats the mark.
        { ref: curvesRef, provides: [X] },
        {
          ref: pqRef,
          provides: [K, "crypto/algorithm/X25519MLKEM768"],
        },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), "2.16.840.1.101.3.4.4.2");
    assert.strictEqual(marked(bom, "X25519MLKEM768"), undefined);
  });

  it("still does not mark x25519 that a protocol depends on directly, beside a library provides edge (#5057)", () => {
    const bom = applyPqcComponentProperties({
      components: [
        {
          type: "library",
          name: "@noble/curves",
          "bom-ref": "pkg:npm/%40noble/curves@2.4.0",
          properties: [],
        },
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768", X],
        },
        { ref: "pkg:npm/%40noble/curves@2.4.0", provides: [X] },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });

  it("does not mark x25519 that a TLS 1.2 protocol also uses directly", () => {
    const bom = applyPqcComponentProperties({
      components: [
        combiner(),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
        tls("1.3"),
        tls("1.2"),
      ],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        {
          ref: "crypto/protocol/tls@1.3",
          dependsOn: ["crypto/algorithm/X25519MLKEM768"],
        },
        { ref: "crypto/protocol/tls@1.2", dependsOn: [X] },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });

  it("counts cipher-suite and relatedCryptographicAssets references as uses", () => {
    for (const protocolProperties of [
      { type: "tls", cipherSuites: [{ name: "x", algorithms: [X] }] },
      {
        type: "tls",
        relatedCryptographicAssets: [{ type: "algorithm", ref: X }],
      },
    ]) {
      const protocol = tls("1.2");
      protocol.cryptoProperties.protocolProperties = protocolProperties;
      const bom = applyPqcComponentProperties({
        components: [
          combiner(),
          kexAlgorithm("x25519", "1.3.101.110"),
          kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
          protocol,
        ],
        dependencies: [
          { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: [K, X] },
        ],
      });
      assert.strictEqual(marked(bom, "x25519"), undefined);
    }
  });

  it("ignores a non-combiner whose name mentions a hybrid", () => {
    const notes = {
      type: "cryptographic-asset",
      name: "hybrid-mlkem-notes",
      "bom-ref": "notes",
      cryptoProperties: { assetType: "algorithm" },
      properties: [],
    };
    const bom = applyPqcComponentProperties({
      components: [
        notes,
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
      ],
      dependencies: [{ ref: "notes", dependsOn: [K, X] }],
    });
    assert.strictEqual(isHybridCombiner(notes), false);
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });

  it("takes a hybrid group's halves by name when the combiner has no row", () => {
    // A traced run that saw the group but no handshake records the combiner
    // with no dependency row.
    // A foreign BOM may also give the group another primitive.
    const named = combiner();
    named.cryptoProperties.algorithmProperties.primitive = "kem";
    assert.strictEqual(isHybridCombiner(named), true);
    const bom = applyPqcComponentProperties({
      components: [
        named,
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), "2.16.840.1.101.3.4.4.2");
  });

  it("accepts an ML-KEM partner a foreign BOM names without an OID", () => {
    const partner = {
      type: "cryptographic-asset",
      name: "ML-KEM-768",
      "bom-ref": "k",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "kem" },
      },
      properties: [],
    };
    const bom = applyPqcComponentProperties({
      components: [combiner(), kexAlgorithm("x25519", "1.3.101.110"), partner],
      dependencies: [
        { ref: "crypto/algorithm/X25519MLKEM768", dependsOn: ["k", X] },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), "ML-KEM-768");
  });

  it("does not mark a combiner whose partner is classical", () => {
    const bom = applyPqcComponentProperties({
      components: [
        combiner("x25519-secp256r1"),
        kexAlgorithm("x25519", "1.3.101.110"),
        kexAlgorithm("secp256r1", "1.2.840.10045.3.1.7"),
      ],
      dependencies: [
        {
          ref: "crypto/algorithm/x25519-secp256r1",
          dependsOn: [X, "crypto/algorithm/secp256r1@1.2.840.10045.3.1.7"],
        },
      ],
    });
    assert.strictEqual(marked(bom, "x25519"), undefined);
  });
});

describe("shared component helpers", () => {
  it("flattens nested components and selects the cryptographic assets", () => {
    const bom = {
      components: [
        {
          type: "library",
          name: "outer",
          components: [
            { type: "cryptographic-asset", name: "inner" },
            { type: "library", name: "lib" },
          ],
        },
      ],
    };
    assert.deepStrictEqual(
      flattenComponents(bom.components).map((c) => c.name),
      ["outer", "inner", "lib"],
    );
    assert.deepStrictEqual(
      cryptoAssetComponents(bom).map((c) => c.name),
      ["inner"],
    );
    assert.deepStrictEqual(flattenComponents(undefined), []);
  });

  it("reads the bom-refs a cryptographic asset names", () => {
    assert.deepStrictEqual(
      cryptoReferences({
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: {
            cipherSuites: [
              { name: "s", algorithms: ["a"], identifiers: ["0x13", "0x01"] },
            ],
            relatedCryptographicAssets: [{ type: "algorithm", ref: "b" }],
          },
          certificateProperties: { signatureAlgorithmRef: "c" },
        },
      }),
      ["a", "b", "c"],
    );
  });

  it("treats post-quantum and quantum-safe families as quantum-safe", () => {
    const asset = (name, oid, family) => ({
      name,
      cryptoProperties: {
        assetType: "algorithm",
        ...(oid ? { oid } : {}),
        algorithmProperties: family ? { algorithmFamily: family } : {},
      },
    });
    assert.ok(isQuantumSafeAlgorithm(asset("x", "2.16.840.1.101.3.4.4.2")));
    assert.ok(isQuantumSafeAlgorithm(asset("ML-DSA-65")));
    assert.ok(isQuantumSafeAlgorithm(asset("y", undefined, "ML-KEM")));
    assert.ok(
      !isQuantumSafeAlgorithm(asset("RSA-2048", "1.2.840.113549.1.1.1")),
    );
  });
});

describe("uses of a classical half outside its combiner", () => {
  const algorithm = (name, oid, algorithmProperties = {}) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": `crypto/algorithm/${name}`,
    cryptoProperties: {
      assetType: "algorithm",
      ...(oid ? { oid } : {}),
      algorithmProperties,
    },
  });
  const protocol = (protocolProperties) => ({
    type: "cryptographic-asset",
    name: protocolProperties.type,
    "bom-ref": `crypto/protocol/${protocolProperties.type}`,
    cryptoProperties: { assetType: "protocol", protocolProperties },
  });
  const hybridBom = (...protocols) => ({
    components: [
      algorithm("x25519", "1.3.101.110"),
      algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2"),
      algorithm("X25519MLKEM768", undefined, { primitive: "combiner" }),
      ...protocols,
    ],
    dependencies: [
      {
        ref: "crypto/protocol/tls",
        dependsOn: ["crypto/algorithm/X25519MLKEM768"],
      },
    ],
  });
  const isMarked = (bom) =>
    applyPqcComponentProperties(bom).components[0].properties.some(
      (property) => property.name === "cdx:crypto:pqc:hybridConstituent",
    );
  const tls = (tlsGroups) =>
    protocol({ type: "tls", cipherSuites: [{ tlsGroups }] });

  it("counts a classical group a protocol states", () => {
    assert.strictEqual(isMarked(hybridBom(tls(["X25519MLKEM768"]))), true);
    assert.strictEqual(
      isMarked(hybridBom(tls(["X25519MLKEM768", "x25519"]))),
      false,
    );
  });

  it("counts an IKEv2 transform in the object and the array form", () => {
    for (const ke of [
      [{ group: 31, algorithm: "crypto/algorithm/x25519" }],
      ["crypto/algorithm/x25519"],
    ]) {
      const ike = protocol({ type: "ike", ikev2TransformTypes: { ke } });
      assert.deepStrictEqual(cryptoReferences(ike), [
        "crypto/algorithm/x25519",
      ]);
      assert.strictEqual(isMarked(hybridBom(tls([]), ike)), false);
    }
    assert.deepStrictEqual(
      cryptoReferences(
        protocol({
          type: "ike",
          ikev2TransformTypes: { ke: [null, { algorithm: 1 }], encr: "x" },
        }),
      ),
      [],
    );
  });

  it("reads a combiner named after an object member without halves", () => {
    const bom = {
      components: [
        algorithm("constructor", undefined, { primitive: "combiner" }),
      ],
    };
    assert.doesNotThrow(() => applyPqcComponentProperties(bom));
  });

  const pairOf = (classical, partner, ...others) => ({
    components: [
      classical,
      partner,
      algorithm("pair", undefined, { primitive: "combiner" }),
      ...others,
    ],
    dependencies: [
      {
        ref: "crypto/algorithm/pair",
        dependsOn: [classical["bom-ref"], partner["bom-ref"]],
      },
    ],
  });
  const markOf = (bom) =>
    applyPqcComponentProperties(bom).components[0].properties.find(
      (property) => property.name === "cdx:crypto:pqc:hybridConstituent",
    )?.value;
  const mlKem = algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2");
  const mlDsa = algorithm("ML-DSA-44", "2.16.840.1.101.3.4.3.17");
  const ecKey = () =>
    algorithm("EC-P256", "1.2.840.10045.2.1", { ellipticCurve: "nist/P-256" });

  it("marks a public-key or signature half with a fitting partner", () => {
    const ed25519 = () => algorithm("Ed25519", "1.3.101.112");
    const x25519 = () => algorithm("x25519", "1.3.101.110");
    const kemOid = mlKem.cryptoProperties.oid;
    const signatureOid = mlDsa.cryptoProperties.oid;
    assert.strictEqual(markOf(pairOf(ecKey(), mlKem)), kemOid);
    assert.strictEqual(markOf(pairOf(ecKey(), mlDsa)), signatureOid);
    assert.strictEqual(markOf(pairOf(ed25519(), mlDsa)), signatureOid);
    assert.strictEqual(markOf(pairOf(x25519(), mlKem)), kemOid);
    // A KEM does not protect a signature, nor a signature a key exchange.
    assert.strictEqual(markOf(pairOf(ed25519(), mlKem)), undefined);
    assert.strictEqual(markOf(pairOf(x25519(), mlDsa)), undefined);
    for (const name of ["SLH-DSA-SHA2-128s", "LMS_SHA256_M32_H10", "XMSSMT"]) {
      assert.strictEqual(markOf(pairOf(ed25519(), algorithm(name))), name);
    }
    assert.strictEqual(
      markOf(pairOf(ed25519(), algorithm("SHA-512"))),
      undefined,
    );
  });

  it("leaves a half unmarked that a key or certificate uses", () => {
    const key = {
      type: "cryptographic-asset",
      name: "key",
      "bom-ref": "crypto/key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "private-key",
          algorithmRef: "crypto/algorithm/EC-P256",
        },
      },
    };
    assert.strictEqual(markOf(pairOf(ecKey(), mlDsa, key)), undefined);
  });
});

describe("IKE proposals with ML-KEM in a scan", () => {
  const classicalHalves = async (proposals) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-pqc-ike-"));
    try {
      writeFileSync(
        join(dir, "ipsec.conf"),
        `conn a\n  ike=${proposals}!\n  keyexchange=ikev2\n`,
      );
      const options = {
        projectType: ["universal"],
        includeCrypto: true,
        installDeps: false,
        specVersion: "1.7",
      };
      const bom = await createBom(dir, options);
      await postProcess(bom, options, dir);
      const findings = await auditBom(bom.bomJson, {
        bomAuditCategories: "cbom-pqc",
      });
      return {
        combiners: bom.bomJson.components
          .filter(isHybridCombiner)
          .map(({ name }) => name),
        marked: bom.bomJson.components
          .filter(
            (component) =>
              propertiesOf(component)["cdx:crypto:pqc:hybridConstituent"],
          )
          .map(({ name }) => name),
        findings: findings.length,
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it("does not report the classical half of an RFC 9370 pair", async () => {
    assert.deepStrictEqual(
      await classicalHalves("aes256gcm16-prfsha384-ecp256-ke1_mlkem768"),
      {
        combiners: ["ecp256-ke1_mlkem768"],
        marked: ["ECDH-P256"],
        findings: 0,
      },
    );
  });

  it("reports the half that another proposal offers alone", async () => {
    const { combiners, marked, findings } = await classicalHalves(
      "aes256gcm16-prfsha384-x25519-ke1_mlkem768,aes256gcm16-prfsha384-x25519",
    );
    assert.deepStrictEqual(combiners, ["x25519-ke1_mlkem768"]);
    assert.deepStrictEqual(marked, []);
    assert.ok(findings > 0);
  });
});
