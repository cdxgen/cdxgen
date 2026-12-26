import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applyCnsaStatusProperties, cnsaStatus } from "./cnsa.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";

const cnsaData = JSON.parse(
  readFileSync(join("data", "cnsa-algorithms.json"), "utf-8"),
);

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

// The shapes the collectors emit: the JS analyser writes a parameter set on
// RSA and PQ algorithms, the certificate collector writes family and curve
// through applyAlgorithmProperties.
const CERT_LEVEL = { nistQuantumSecurityLevel: 0 };

const status = (component) => {
  const byRef = new Map([[component["bom-ref"], component]]);
  return cnsaStatus(component, byRef, new Map());
};

describe("data/cnsa-algorithms.json", () => {
  it("carries lastUpdated and a source with the advisory URL", () => {
    assert.ok(/^\d{4}-\d{2}-\d{2}$/.test(cnsaData.lastUpdated));
    assert.ok(cnsaData.source?.url);
    assert.ok(cnsaData.source?.advisoryUrl);
    // The FAQ citation uses the CSI spelling and the version 2.2 filename
    // that the NSA media server serves for this document (#5059).
    assert.strictEqual(
      cnsaData.source.url,
      "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF",
    );
    assert.strictEqual(
      cnsaData.source.announcementUrl,
      "https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF",
    );
  });

  it("does not attribute a through-2033 protection term to the CNSA 2.0 FAQ (issue 5059)", () => {
    const text = JSON.stringify(cnsaData);
    assert.ok(
      !text.includes("may protect NSS through 2033"),
      "stale FAQ through-2033 claim remains in data/cnsa-algorithms.json",
    );
    assert.ok(
      text.includes("December 31, 2031"),
      "current FAQ mandate date is missing from data/cnsa-algorithms.json",
    );
  });

  it("cites a source on every row", () => {
    const rowLists = [
      cnsaData.algorithms,
      cnsaData.parameterSets,
      cnsaData.curves,
      cnsaData.families,
      cnsaData.names,
    ];
    for (const rows of rowLists) {
      for (const row of rows) {
        assert.ok(
          typeof row.source === "string" && row.source.length > 10,
          `row without a source: ${JSON.stringify(row.name || row.oid || row.family || row.curve)}`,
        );
      }
    }
    for (const [keyFamily, threshold] of Object.entries(cnsaData.thresholds)) {
      if (keyFamily.startsWith("$")) {
        continue;
      }
      assert.ok(threshold.source);
    }
    // The prime lengths of named Diffie-Hellman groups and their source
    // live in data/crypto-classical-strength.json, guarded in
    // cryptoIdentity.poku.js.
  });

  it("uses only the three statuses the issue defines", () => {
    const allowed = new Set(["cnsa-2.0", "cnsa-1.0", "outside-cnsa"]);
    for (const rows of [
      cnsaData.algorithms,
      cnsaData.parameterSets,
      cnsaData.curves,
      cnsaData.families,
      cnsaData.names,
    ]) {
      for (const row of rows) {
        // A threshold row names the threshold family instead of a status;
        // the size decides at resolution time.
        if (!row.threshold) {
          assert.ok(allowed.has(row.status), `bad status ${row.status}`);
        }
      }
    }
  });

  it("keeps the CNSA 2.0 suite of the FAQ as its own rows", () => {
    const statuses = new Set(
      [
        ...cnsaData.algorithms,
        ...cnsaData.parameterSets,
        ...cnsaData.curves,
        ...cnsaData.names,
      ].map((row) => row.status),
    );
    assert.ok(statuses.has("cnsa-2.0"));
    assert.ok(statuses.has("cnsa-1.0"));
    assert.ok(statuses.has("outside-cnsa"));
  });
});

describe("cnsaStatus() against the CNSA suites", () => {
  const cases = [
    // #4951's reproducer: every one of these five is outside both suites.
    [
      "EC-P256 key",
      algorithm("EC-P256", "1.2.840.10045.2.1", {
        parameterSetIdentifier: "P256",
        nistQuantumSecurityLevel: 0,
        ellipticCurve: "nist/P-256",
      }),
      "outside-cnsa",
    ],
    [
      "ECDSA-SHA256 signature",
      algorithm("ECDSA-SHA256", "1.2.840.10045.4.3.2", CERT_LEVEL),
      "outside-cnsa",
    ],
    [
      "Ed25519 key",
      algorithm("Ed25519", "1.3.101.112", CERT_LEVEL),
      "outside-cnsa",
    ],
    [
      "FFDH modp14 group",
      algorithm("FFDH-modp14", "1.2.840.113549.1.3.1", {
        parameterSetIdentifier: "modp14",
        nistQuantumSecurityLevel: 0,
      }),
      "outside-cnsa",
    ],
    [
      "ML-KEM-768",
      algorithm("ML-KEM-768", "2.16.840.1.101.3.4.4.2", {
        parameterSetIdentifier: "768",
        nistQuantumSecurityLevel: 3,
      }),
      "outside-cnsa",
    ],
    // The CNSA 2.0 suite.
    [
      "ML-KEM-1024",
      algorithm("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", {
        parameterSetIdentifier: "1024",
        nistQuantumSecurityLevel: 5,
      }),
      "cnsa-2.0",
    ],
    [
      "ML-DSA-87",
      algorithm("ML-DSA-87", "2.16.840.1.101.3.4.3.19", {
        parameterSetIdentifier: "87",
        nistQuantumSecurityLevel: 5,
      }),
      "cnsa-2.0",
    ],
    [
      "ML-DSA-65",
      algorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18", {
        parameterSetIdentifier: "65",
        nistQuantumSecurityLevel: 3,
      }),
      "outside-cnsa",
    ],
    [
      "SLH-DSA",
      algorithm("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", {
        parameterSetIdentifier: "SHA2-128s",
        nistQuantumSecurityLevel: 1,
      }),
      "outside-cnsa",
    ],
    [
      "LMS",
      algorithm("LMS", undefined, { algorithmFamily: "LMS" }),
      "cnsa-2.0",
    ],
    [
      "SHA-384",
      algorithm("SHA-384", "2.16.840.1.101.3.4.2.2", CERT_LEVEL),
      "cnsa-2.0",
    ],
    [
      "SHA-512",
      algorithm("SHA-512", "2.16.840.1.101.3.4.2.3", CERT_LEVEL),
      "cnsa-2.0",
    ],
    [
      "AES-256-GCM",
      algorithm("AES-256-GCM", undefined, { algorithmFamily: "AES" }),
      "cnsa-2.0",
    ],
    // The transition terms: 3072-bit RSA and finite-field DH, P-384, P-521.
    [
      "RSA-2048",
      algorithm("RSA-2048", "1.2.840.113549.1.1.1", {
        parameterSetIdentifier: "2048",
        nistQuantumSecurityLevel: 0,
      }),
      "outside-cnsa",
    ],
    [
      "RSA-3072",
      algorithm("RSA-3072", "1.2.840.113549.1.1.1", {
        parameterSetIdentifier: "3072",
        nistQuantumSecurityLevel: 0,
      }),
      "cnsa-1.0",
    ],
    [
      "ffdhe3072 group",
      algorithm("FFDH-ffdhe3072", "1.2.840.113549.1.3.1", {
        parameterSetIdentifier: "ffdhe3072",
        nistQuantumSecurityLevel: 0,
      }),
      "cnsa-1.0",
    ],
    [
      "P-384 key",
      algorithm("EC-P384", "1.2.840.10045.2.1", {
        ellipticCurve: "nist/P-384",
        nistQuantumSecurityLevel: 0,
      }),
      "cnsa-1.0",
    ],
    [
      "P-521 key",
      algorithm("EC-P521", "1.2.840.10045.2.1", {
        ellipticCurve: "nist/P-521",
        nistQuantumSecurityLevel: 0,
      }),
      "cnsa-1.0",
    ],
    // Outside both suites, and never guessed.
    [
      "DSA",
      algorithm("DSA-1024", "1.2.840.10040.4.1", {
        parameterSetIdentifier: "1024",
        nistQuantumSecurityLevel: 0,
      }),
      "outside-cnsa",
    ],
    [
      "SHA-256",
      algorithm("SHA-256", "2.16.840.1.101.3.4.2.1", CERT_LEVEL),
      "outside-cnsa",
    ],
    [
      "SHA3-384",
      algorithm("SHA3-384", "2.16.840.1.101.3.4.2.9", CERT_LEVEL),
      "outside-cnsa",
    ],
    [
      "AES-128-CBC",
      algorithm("AES-128-CBC", undefined, { algorithmFamily: "AES" }),
      "outside-cnsa",
    ],
    ["X25519", algorithm("X25519", "1.3.101.110", CERT_LEVEL), "outside-cnsa"],
    [
      "an AES mode without a size is never guessed",
      algorithm("AES", undefined, { algorithmFamily: "AES" }),
      undefined,
    ],
    [
      "an HMAC stays unlabelled, the suites say nothing about KDFs",
      algorithm("HMAC-SHA-256", undefined, { algorithmFamily: "HMAC" }),
      undefined,
    ],
    [
      "an unknown algorithm is never guessed",
      algorithm("mystery", undefined, undefined),
      undefined,
    ],
  ];
  for (const [label, component, expected] of cases) {
    it(`statuses ${label} as ${expected}`, () => {
      assert.strictEqual(status(component), expected);
    });
  }

  // Named without an OID, family or parameter set: the modulus in the name
  // decides against the 3072-bit thresholds of the CNSA 2.0 FAQ.
  const nameOnlyCases = [
    ["RSA-2048", "outside-cnsa"],
    ["RSA-4096", "cnsa-1.0"],
    ["DH-2048", "outside-cnsa"],
    ["ffdhe3072", "cnsa-1.0"],
    ["ffdhe2048", "outside-cnsa"],
  ];
  for (const [name, expected] of nameOnlyCases) {
    it(`statuses the bare name ${name} as ${expected}`, () => {
      assert.strictEqual(status(algorithm(name)), expected);
    });
  }

  // The CNSA 2.0 FAQ and the advisory allow P-384 and P-521 and no other
  // curve, whichever namespace or OID names it (RFC 5480 section 2.1.1.1).
  const curveFieldCases = [
    ["secg/secp384r1", "cnsa-1.0"],
    ["secg/secp521r1", "cnsa-1.0"],
    ["nist/P-384", "cnsa-1.0"],
    ["1.3.132.0.34", "cnsa-1.0"],
    ["1.3.132.0.35", "cnsa-1.0"],
    ["secg/secp256r1", "outside-cnsa"],
    ["x962/prime256v1", "outside-cnsa"],
    ["nist/P-256", "outside-cnsa"],
  ];
  for (const [curve, expected] of curveFieldCases) {
    it(`statuses an ECDSA key on ${curve} as ${expected}`, () => {
      const component = algorithm("ECDSA", "1.2.840.10045.2.1", {
        algorithmFamily: "ECDSA",
        ellipticCurve: curve,
      });
      assert.strictEqual(status(component), expected);
    });
  }

  it("statuses secp384r1 and secp521r1 resolved through applyAlgorithmProperties as cnsa-1.0", () => {
    for (const curve of ["secp384r1", "secp521r1"]) {
      const component = algorithm(`EC-${curve}`, "1.2.840.10045.2.1", {
        nistQuantumSecurityLevel: 0,
      });
      applyAlgorithmProperties(component, { name: "ECDSA", curve });
      assert.strictEqual(status(component), "cnsa-1.0", curve);
    }
    const p256 = algorithm("EC-prime256v1", "1.2.840.10045.2.1", {
      nistQuantumSecurityLevel: 0,
    });
    applyAlgorithmProperties(p256, { name: "ECDSA", curve: "prime256v1" });
    assert.strictEqual(status(p256), "outside-cnsa");
  });

  it("statuses an asset whose OID is the curve OID", () => {
    assert.strictEqual(
      status(algorithm("secp384r1", "1.3.132.0.34")),
      "cnsa-1.0",
    );
    assert.strictEqual(
      status(algorithm("secp521r1", "1.3.132.0.35")),
      "cnsa-1.0",
    );
  });

  // A curve stated only by the name or the parameter set (#4951 lists
  // EC-P256 as outside both suites).
  const namedCurveCases = [
    ["ECDSA-P384", "cnsa-1.0"],
    ["EC-P256", "outside-cnsa"],
    ["P-256", "outside-cnsa"],
    ["secp384r1", "cnsa-1.0"],
    ["secp256r1", "outside-cnsa"],
    ["prime256v1", "outside-cnsa"],
    ["ECDSA-P-521", "cnsa-1.0"],
  ];
  for (const [name, expected] of namedCurveCases) {
    it(`statuses the curve named in ${name} as ${expected}`, () => {
      assert.strictEqual(status(algorithm(name)), expected);
    });
  }

  it("statuses ECDH by the curve in its parameter set", () => {
    const p384 = algorithm("ECDH", "1.3.132.1.12", {
      algorithmFamily: "ECDH",
      parameterSetIdentifier: "P384",
    });
    assert.strictEqual(status(p384), "cnsa-1.0");
    const p256 = algorithm("ECDH", "1.3.132.1.12", {
      algorithmFamily: "ECDH",
      parameterSetIdentifier: "P256",
    });
    assert.strictEqual(status(p256), "outside-cnsa");
    const bare = algorithm("ECDH", undefined, {
      parameterSetIdentifier: "P384",
    });
    assert.strictEqual(status(bare), "cnsa-1.0");
  });

  it("decides a name that states a modulus by the modulus before its digest", () => {
    assert.strictEqual(status(algorithm("RSA-1024-SHA384")), "outside-cnsa");
    assert.strictEqual(status(algorithm("RSA-2048-SHA384")), "outside-cnsa");
    assert.strictEqual(status(algorithm("RSA-3072-SHA384")), "cnsa-1.0");
    // SHA-512 is a suite digest like SHA-384; SHA-3 and the truncated
    // SHA-512 variants are not, although their names contain one.
    assert.strictEqual(status(algorithm("SHA512-RSA")), "cnsa-1.0");
    assert.strictEqual(status(algorithm("RSA-3072-SHA512")), "cnsa-1.0");
    assert.strictEqual(status(algorithm("RSA-2048-SHA512")), "outside-cnsa");
    assert.strictEqual(
      status(algorithm("sha512-256WithRSAEncryption")),
      "outside-cnsa",
    );
    assert.strictEqual(status(algorithm("SHA3-384-RSA")), "outside-cnsa");
    assert.strictEqual(status(algorithm("ECDSA-SHA3-256")), "outside-cnsa");
    assert.strictEqual(status(algorithm("ECDSA-SHA384")), "cnsa-1.0");
    assert.strictEqual(
      status(
        algorithm("ChaCha20-Poly1305", undefined, {
          algorithmFamily: "ChaCha20",
          primitive: "ae",
        }),
      ),
      "outside-cnsa",
    );
    // A modulus inside the transition terms leaves the digest to decide.
    assert.strictEqual(status(algorithm("RSA-3072-SHA256")), "outside-cnsa");
    const withFamily = algorithm("RSA-1024-SHA384", undefined, {
      algorithmFamily: "RSASSA-PKCS1",
    });
    assert.strictEqual(status(withFamily), "outside-cnsa");
  });

  it("statuses a weak signature by its digest through the family resolver", () => {
    const component = algorithm("SHA256-RSA", "1.2.840.113549.1.1.11", {
      nistQuantumSecurityLevel: 0,
    });
    applyAlgorithmProperties(component, { name: "SHA256-RSA" });
    assert.strictEqual(status(component), "outside-cnsa");
  });

  it("statuses a key through its algorithm ref", () => {
    const rsa = algorithm("RSA-3072", "1.2.840.113549.1.1.1", {
      parameterSetIdentifier: "3072",
      nistQuantumSecurityLevel: 0,
    });
    const key = {
      "bom-ref": "crypto/public-key/rsa-key@spki-sha256:00",
      type: "cryptographic-asset",
      name: "rsa-key",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "public-key",
          size: 3072,
          algorithmRef: rsa["bom-ref"],
        },
      },
    };
    const byRef = new Map([
      [rsa["bom-ref"], rsa],
      [key["bom-ref"], key],
    ]);
    assert.strictEqual(cnsaStatus(key, byRef, new Map()), "cnsa-1.0");
  });

  it("statuses a key without an algorithm ref from its name and size", () => {
    const key = {
      "bom-ref": "crypto/public-key/RSA-1024@spki-sha256:00",
      type: "cryptographic-asset",
      name: "RSA-1024",
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type: "public-key", size: 1024 },
      },
    };
    assert.strictEqual(status(key), "outside-cnsa");
  });

  const sizedKey = (name, size, { oid, keyAlgorithmOid } = {}) => ({
    type: "cryptographic-asset",
    name,
    cryptoProperties: {
      assetType: "related-crypto-material",
      ...(oid ? { oid } : {}),
      relatedCryptoMaterialProperties: { type: "private-key", size },
    },
    properties: keyAlgorithmOid
      ? [{ name: "cdx:crypto:keyAlgorithmOid", value: keyAlgorithmOid }]
      : [],
  });

  it("decides a sized key by the family its name states, not as RSA", () => {
    for (const [name, size, expected] of [
      ["EC P-384 key", 384, "cnsa-1.0"],
      ["EC P-256 public key", 256, "outside-cnsa"],
      ["ML-DSA-87 key", 20736, "cnsa-2.0"],
      ["ML-DSA-65", 15616, "outside-cnsa"],
      ["AES-256", 256, "cnsa-2.0"],
      ["DSA-3072", 3072, "outside-cnsa"],
      ["id_ed25519", 256, "outside-cnsa"],
      ["RSA public key", 3072, "cnsa-1.0"],
      ["id_rsa", 2048, "outside-cnsa"],
      ["ffdhe3072", 3072, "cnsa-1.0"],
      ["DH key", 2048, "outside-cnsa"],
    ]) {
      assert.strictEqual(status(sizedKey(name, size)), expected, name);
    }
  });

  it("leaves a sized key without a status when nothing names its family", () => {
    for (const [name, size] of [
      ["server.key", 2048],
      ["server.key", 4096],
      ["dhcp-server.key", 2048],
      ["dsavings.pem", 2048],
      ["id_ecdsa", 384],
      ["MLDSA65-RSA3072-PSS-SHA512 key", 3072],
    ]) {
      assert.strictEqual(status(sizedKey(name, size)), undefined, name);
    }
  });

  it("decides a sized key by the OID of its algorithm", () => {
    const rsa = "1.2.840.113549.1.1.1";
    const ec = "1.2.840.10045.2.1";
    for (const [oid, size, expected] of [
      [rsa, 2048, "outside-cnsa"],
      [rsa, 3072, "cnsa-1.0"],
      // No curve of 256 bits is in either suite, while brainpoolP384r1 has
      // the size of P-384, so 384 bits alone decide nothing.
      [ec, 256, "outside-cnsa"],
      [ec, 384, undefined],
      ["2.16.840.1.101.3.4.3.19", 20736, "cnsa-2.0"],
      ["1.3.101.112", 256, "outside-cnsa"],
      ["1.3.6.1.5.5.7.6.41", 3072, undefined],
    ]) {
      const label = `${oid} ${size}`;
      assert.strictEqual(
        status(sizedKey("server.key", size, { oid })),
        expected,
        label,
      );
      assert.strictEqual(
        status(sizedKey("server.key", size, { keyAlgorithmOid: oid })),
        expected,
        `property ${label}`,
      );
    }
    // The OID wins over a file name that suggests another family.
    assert.strictEqual(
      status(sizedKey("old-rsa.key", 384, { oid: ec })),
      undefined,
    );
  });
});

describe("applyCnsaStatusProperties()", () => {
  const property = (component, name) =>
    component.properties?.find((p) => p.name === name)?.value;

  it("writes the status onto the resolving components", () => {
    const p256 = algorithm("EC-P256", "1.2.840.10045.2.1", {
      ellipticCurve: "nist/P-256",
    });
    const mlkem = algorithm("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", {
      parameterSetIdentifier: "1024",
    });
    const hmac = algorithm("HMAC-SHA-256", undefined, {
      algorithmFamily: "HMAC",
    });
    const plain = {
      type: "library",
      name: "left-pad",
      version: "1.3.0",
    };
    const bom = applyCnsaStatusProperties({
      components: [p256, mlkem, hmac, plain],
    });
    assert.strictEqual(
      property(bom.components[0], "cdx:crypto:cnsa:status"),
      "outside-cnsa",
    );
    assert.strictEqual(
      property(bom.components[1], "cdx:crypto:cnsa:status"),
      "cnsa-2.0",
    );
    assert.strictEqual(
      bom.components[2].properties?.some(
        (p) => p.name === "cdx:crypto:cnsa:status",
      ) ?? false,
      false,
    );
    assert.strictEqual(plain.properties, undefined);
  });

  it("is idempotent and leaves a BOM without components unchanged", () => {
    const p256 = algorithm("EC-P256", "1.2.840.10045.2.1", {
      ellipticCurve: "nist/P-256",
    });
    const bom = applyCnsaStatusProperties(
      applyCnsaStatusProperties({ components: [p256] }),
    );
    assert.strictEqual(
      bom.components[0].properties.filter(
        (p) => p.name === "cdx:crypto:cnsa:status",
      ).length,
      1,
    );
    assert.deepStrictEqual(applyCnsaStatusProperties({}), {});
  });
});

describe("RFC 10073 composite signatures carry no CNSA status (issue 5043)", () => {
  it("leaves every composite ML-DSA signature without a status", () => {
    // The CNSA 2.0 suite names ML-DSA-87 and no composite; the NSA FAQ's
    // hybrids-and-composites section counts only the hybrid solutions NSA
    // itself identified as compliant; nothing NSA publishes flags a
    // composite as outside the suites. The classical half of the name
    // decides nothing.
    for (const [name, oid] of [
      ["MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46"],
      ["MLDSA65-RSA3072-PSS-SHA512", "1.3.6.1.5.5.7.6.41"],
      ["MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49"],
      ["MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39"],
    ]) {
      const component = algorithm(name, oid, {
        algorithmFamily: "Composite-ML-DSA",
        primitive: "signature",
      });
      assert.strictEqual(status(component), undefined, name);
    }
  });

  it("writes no status property on a composite component", () => {
    const composite = algorithm(
      "MLDSA65-RSA3072-PSS-SHA512",
      "1.3.6.1.5.5.7.6.41",
      {
        algorithmFamily: "Composite-ML-DSA",
        primitive: "signature",
      },
    );
    const bom = applyCnsaStatusProperties({ components: [composite] });
    assert.strictEqual(bom.components[0].properties, undefined);
  });

  it("keeps deciding the classical schemes beside the composites", () => {
    // The guard is on the family, not on the shape of the name.
    const ecdsa = algorithm("ECDSA-SHA512", "1.2.840.10045.4.3.4", CERT_LEVEL);
    assert.strictEqual(status(ecdsa), "cnsa-1.0");
    const rsa = algorithm("SHA512-RSA", "1.2.840.113549.1.1.13", CERT_LEVEL);
    assert.strictEqual(status(rsa), "cnsa-1.0");
  });
});

describe("composites are decided by OID before name tokens (review)", () => {
  const asset = (name, oid, algorithmProperties = {}) => ({
    type: "cryptographic-asset",
    name,
    cryptoProperties: {
      assetType: "algorithm",
      ...(oid ? { oid } : {}),
      algorithmProperties,
    },
  });

  it("gives a composite OID no status whatever its name spells", () => {
    for (const oid of [
      "1.3.6.1.5.5.7.6.37",
      "1.3.6.1.5.5.7.6.45",
      "1.3.6.1.5.5.7.6.54",
    ]) {
      assert.strictEqual(
        cnsaStatus(asset("MLDSA65-ECDSA-P256-SHA512", oid)),
        undefined,
        oid,
      );
    }
  });

  it("gives a composite name without an OID no status", () => {
    assert.strictEqual(
      cnsaStatus(asset("MLDSA65-ECDSA-P384-SHA512")),
      undefined,
    );
  });

  it("leaves the arcs around the composite range to the other rows", () => {
    assert.strictEqual(
      cnsaStatus(
        asset("ECDSA", "1.2.840.10045.2.1", { ellipticCurve: "P-384" }),
      ),
      "cnsa-1.0",
    );
    assert.strictEqual(
      cnsaStatus(asset("x", "1.3.6.1.5.5.7.6.55", { ellipticCurve: "P-384" })),
      "cnsa-1.0",
    );
  });

  it("recomputes a status the BOM arrived with", () => {
    const component = {
      ...asset("MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45"),
      properties: [{ name: "cdx:crypto:cnsa:status", value: "cnsa-2.0" }],
    };
    applyCnsaStatusProperties({ components: [component] });
    assert.deepStrictEqual(component.properties, []);
  });
});
