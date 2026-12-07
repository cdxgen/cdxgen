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
      "SHA-3-384",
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
