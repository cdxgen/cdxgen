import { assert, describe, it } from "poku";

import { applyCnsaStatusProperties } from "./cnsa.js";
import { applyPqcComponentProperties } from "./pqcMigration.js";
import { classifyTlsGroup, statedTlsGroups } from "./statedTlsGroups.js";

const protocol = (tlsGroups, type = "tls", properties = []) => ({
  type: "cryptographic-asset",
  name: "TLS",
  "bom-ref": "crypto/protocol/tls@1.3",
  cryptoProperties: {
    assetType: "protocol",
    protocolProperties: {
      type,
      cipherSuites: [{ name: "TLS_AES_256_GCM_SHA384", tlsGroups }],
    },
  },
  properties,
});

const x25519 = () => ({
  type: "cryptographic-asset",
  name: "x25519",
  "bom-ref": "crypto/algorithm/x25519@1.3.101.110",
  cryptoProperties: { assetType: "algorithm", oid: "1.3.101.110" },
});

const classify = (components) =>
  applyCnsaStatusProperties(applyPqcComponentProperties({ components }))
    .components;

const stated = (component) =>
  Object.fromEntries(
    (component.properties || []).map((p) => [
      p.name.replace("cdx:crypto:", ""),
      p.value,
    ]),
  );

describe("statedTlsGroups()", () => {
  it("normalises, splits and de-duplicates the groups of every suite in order", () => {
    const component = protocol(["x25519mlkem768,P-256", "0x001D:4588"]);
    component.cryptoProperties.protocolProperties.cipherSuites.push({
      tlsGroups: ["prime256v1", "26", "0x0029", "4590"],
    });
    assert.deepStrictEqual(statedTlsGroups(component), [
      "X25519MLKEM768",
      "secp256r1",
      "x25519",
      "brainpoolP256r1",
      "curveSM2",
      "curveSM2MLKEM768",
    ]);
  });

  it("tolerates malformed input and ignores GREASE code points", () => {
    for (const cipherSuites of [undefined, "x25519", {}, [null, 1, "a"]]) {
      assert.deepStrictEqual(
        statedTlsGroups({
          cryptoProperties: { protocolProperties: { cipherSuites } },
        }),
        [],
      );
    }
    assert.deepStrictEqual(statedTlsGroups(protocol("x25519")), []);
    assert.deepStrictEqual(statedTlsGroups(null), []);
    assert.deepStrictEqual(
      statedTlsGroups(
        protocol([null, 7, {}, "", " , ", "0x0A0A", "64250", "x25519\u001b"]),
      ),
      ["x25519"],
    );
  });

  it("classifies without guessing", () => {
    const kinds = Object.fromEntries(
      [
        "X25519MLKEM768",
        "MLKEM1024",
        "x25519",
        "secp256k1",
        "sect283r1",
        "constructor",
        "p256_mlkem768",
        "DEFAULT",
      ].map((group) => [group, classifyTlsGroup(group)]),
    );
    assert.deepStrictEqual(kinds, {
      X25519MLKEM768: "post-quantum",
      MLKEM1024: "post-quantum",
      x25519: "classical",
      secp256k1: "classical",
      sect283r1: "classical",
      constructor: "unassessed",
      p256_mlkem768: "unassessed",
      DEFAULT: "unassessed",
    });
  });
});

describe("stated group properties", () => {
  it("records a classical group no component stands for", () => {
    const [tls] = classify([protocol(["x25519"])]);
    assert.deepStrictEqual(stated(tls), {
      "tls:statedGroups": "x25519",
      "tls:statedHybridPq": "false",
      "pqc:vulnerableGroups": "x25519",
      "cnsa:groupsOutside": "x25519",
    });
  });

  it("is written for every protocol type", () => {
    for (const type of ["dtls", "quic", "unknown"]) {
      const [component] = classify([protocol(["x25519"], type)]);
      assert.strictEqual(
        stated(component)["pqc:vulnerableGroups"],
        "x25519",
        type,
      );
    }
  });

  it("does not repeat a group an algorithm component reports", () => {
    const ecdh = {
      type: "cryptographic-asset",
      name: "ECDH",
      "bom-ref": "crypto/algorithm/ECDH@p256",
      cryptoProperties: {
        assetType: "algorithm",
        oid: "1.3.132.1.12",
        algorithmProperties: { ellipticCurve: "nist/P-256" },
      },
    };
    const [tls] = classify([protocol(["x25519", "secp256r1"]), x25519(), ecdh]);
    assert.strictEqual(stated(tls)["pqc:vulnerableGroups"], undefined);
    assert.strictEqual(stated(tls)["cnsa:groupsOutside"], undefined);
  });

  it("does not take a signature over the same curve for the key exchange", () => {
    const ecdsa = {
      type: "cryptographic-asset",
      name: "ECDSA-P256",
      "bom-ref": "crypto/algorithm/ECDSA-P256@x",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "signature",
          ellipticCurve: "nist/P-256",
        },
      },
    };
    const [tls] = classify([protocol(["secp256r1"]), ecdsa]);
    assert.strictEqual(stated(tls)["pqc:vulnerableGroups"], "secp256r1");
    assert.strictEqual(stated(tls)["cnsa:groupsOutside"], "secp256r1");
  });

  it("stays quiet for hybrid groups, CNSA groups and absent tlsGroups", () => {
    const [hybrid] = classify([protocol(["SecP384r1MLKEM1024", "MLKEM1024"])]);
    assert.deepStrictEqual(stated(hybrid), {
      "tls:statedGroups": "SecP384r1MLKEM1024,MLKEM1024",
      "tls:statedHybridPq": "true",
    });
    for (const groups of [undefined, []]) {
      const [quiet] = classify([protocol(groups)]);
      assert.deepStrictEqual(stated(quiet), {});
    }
  });

  it("does not call a list classical while a name in it is unassessed", () => {
    const [tls] = classify([protocol(["p256_mlkem768"])]);
    assert.deepStrictEqual(stated(tls), {
      "tls:statedGroups": "p256_mlkem768",
      "tls:unassessedGroups": "p256_mlkem768",
    });
    const [mixed] = classify([protocol(["x25519", "p256_mlkem768"])]);
    assert.strictEqual(stated(mixed)["tls:statedHybridPq"], undefined);
    assert.strictEqual(stated(mixed)["pqc:vulnerableGroups"], "x25519");
    const [hybrid] = classify([protocol(["MLKEM768", "p256_mlkem768"])]);
    assert.strictEqual(stated(hybrid)["tls:statedHybridPq"], "true");
  });

  it("replaces forged properties and gives the same result twice", () => {
    const forged = () => [
      { name: "cdx:crypto:tls:statedHybridPq", value: "true" },
      { name: "cdx:crypto:tls:statedGroups", value: "X25519MLKEM768" },
      { name: "cdx:crypto:tls:unassessedGroups", value: "forged" },
      { name: "cdx:crypto:pqc:vulnerableGroups", value: "forged" },
      { name: "cdx:crypto:cnsa:groupsOutside", value: "forged" },
    ];
    const components = [
      protocol(["x25519"], "tls", forged()),
      { ...protocol(undefined, "tls", forged()), "bom-ref": "other" },
    ];
    const once = structuredClone(classify(components));
    assert.strictEqual(stated(once[0])["tls:statedHybridPq"], "false");
    assert.strictEqual(stated(once[0])["pqc:vulnerableGroups"], "x25519");
    assert.deepStrictEqual(once[1].properties, []);
    assert.deepStrictEqual(classify(components), once);
  });
});
