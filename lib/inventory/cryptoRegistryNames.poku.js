import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import { canonicalAlgorithm, ecPublicKeyFamily } from "./cryptoIdentity.js";
import {
  classicalQuantumSecurityLevel,
  registryNameOfOidName,
} from "./cryptoRegistryNames.js";

const defs = JSON.parse(
  readFileSync(join(dirNameStr, "data", "cryptography-defs.json"), "utf-8"),
);
const cryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);

// A registry variant pattern, as a regular expression. `[x]` is optional,
// `(a|b)` is an alternation and `{name}` is a free field.
// The registry writes the ephemeral marker of FFDH(E) as a one-letter group
// that a plain static FFDH name omits, so that group is optional here.
function patternToRegExp(pattern) {
  let source = "";
  for (let index = 0; index < pattern.length; index++) {
    const char = pattern[index];
    if (char === "[") {
      source += "(?:";
    } else if (char === "]") {
      source += ")?";
    } else if (char === "(") {
      source += "(?:";
      if (/^\(E\)/.test(pattern.slice(index))) {
        source += "E)?";
        index += 2;
      }
    } else if (char === ")") {
      source += ")";
    } else if (char === "|") {
      source += "|";
    } else if (char === "{") {
      index = pattern.indexOf("}", index);
      source += "[A-Za-z0-9./_-]+";
    } else {
      source += char.replace(/[.*+?^$\\/-]/g, "\\$&");
    }
  }
  return new RegExp(`^${source}$`);
}

function familyPatterns(family) {
  return defs.algorithms
    .filter((entry) => entry.family === family)
    .flatMap((entry) => entry.variant.map((v) => patternToRegExp(v.pattern)));
}

// NIST PQC call for proposals, "Evaluation Criteria", section 4.A.5: the
// categories are defined by AES key search (1, 3, 5) and by SHA-256/SHA3-256
// (2) and SHA-384/SHA3-384 (4) collision search.
describe("nistQuantumSecurityLevel of classical algorithms", () => {
  const level = (context) =>
    canonicalAlgorithm(context)?.nistQuantumSecurityLevel;

  it("gives AES the category of its key size, whatever the mode", () => {
    const aes = {
      128: ["2.16.840.1.101.3.4.1.6", "2.16.840.1.101.3.4.1.2"],
      192: ["2.16.840.1.101.3.4.1.26", "2.16.840.1.101.3.4.1.22"],
      256: ["2.16.840.1.101.3.4.1.46", "2.16.840.1.101.3.4.1.42"],
    };
    const expected = { 128: 1, 192: 3, 256: 5 };
    for (const [bits, oids] of Object.entries(aes)) {
      for (const oid of oids) {
        assert.strictEqual(level({ oid }), expected[bits], `${bits} ${oid}`);
      }
    }
  });

  it("gives digests their collision category", () => {
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.1" }), 2);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.8" }), 2);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.2" }), 4);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.9" }), 4);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.3" }), 5);
  });

  it("states no category for HMAC, KDFs and XOFs", () => {
    assert.strictEqual(level({ oid: "1.2.840.113549.2.9" }), undefined);
    assert.strictEqual(level({ oid: "1.2.840.113549.1.5.12" }), undefined);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.2.11" }), undefined);
  });

  it("gives the broken classical primitives level 0", () => {
    assert.strictEqual(level({ oid: "1.2.840.113549.2.5" }), 0);
    assert.strictEqual(level({ oid: "1.3.14.3.2.26" }), 0);
    assert.strictEqual(level({ oid: "1.3.36.3.1.1" }), 0);
    assert.strictEqual(level({ oid: "1.2.840.113549.3.4" }), 0);
  });

  it("gives what Shor breaks level 0", () => {
    assert.strictEqual(
      level({ oid: "1.2.840.113549.1.1.1", keyBits: 2048 }),
      0,
    );
    assert.strictEqual(level({ oid: "1.2.840.10045.3.1.7" }), 0);
    assert.strictEqual(level({ oid: "1.3.101.110" }), 0);
    assert.strictEqual(level({ oid: "1.3.101.112" }), 0);
    assert.strictEqual(level({ oid: "1.2.840.113549.1.1.11" }), 0);
    assert.strictEqual(level({ oid: "1.2.840.10045.4.3.2" }), 0);
    assert.strictEqual(level({ oid: "1.2.840.113549.1.1.2" }), 0);
  });

  it("never defaults an unrecognised algorithm to 0", () => {
    assert.strictEqual(classicalQuantumSecurityLevel("Whirlpool"), undefined);
    assert.strictEqual(
      classicalQuantumSecurityLevel("unknown-thing"),
      undefined,
    );
    assert.strictEqual(classicalQuantumSecurityLevel(""), undefined);
  });

  it("keeps the post-quantum levels from the table", () => {
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.4.3" }), 5);
    assert.strictEqual(level({ oid: "2.16.840.1.101.3.4.3.17" }), 2);
  });
});

describe("classical names follow the registry variant patterns", () => {
  it("matches a registry pattern of its own family, for every name a rule spells", () => {
    let checked = 0;
    for (const [oidName, entry] of Object.entries(cryptoOids)) {
      const registryName = registryNameOfOidName(oidName);
      if (!registryName || !entry.oid) {
        continue;
      }
      const identity = canonicalAlgorithm({ oid: entry.oid });
      assert.ok(identity, `${oidName} resolves`);
      // The certificate signature names are the producers' spelling and
      // keep their own contract: Go's SHA256-RSA style, and the GB/T and
      // GM/T schemes Go prints nothing for, named after Bouncy Castle's
      // JCA names (issue 5043). Every other name is the registry's.
      if (
        /-RSA$/.test(identity.name) ||
        identity.name === "SM2withSM3" ||
        identity.name === "SM3withRSA"
      ) {
        continue;
      }
      assert.ok(identity.algorithmFamily, `${identity.name} has a family`);
      const patterns = familyPatterns(identity.algorithmFamily);
      assert.ok(
        patterns.some((pattern) => pattern.test(identity.name)),
        `${identity.name} (${identity.algorithmFamily}) matches no registry pattern`,
      );
      checked++;
    }
    assert.ok(checked > 80, `only ${checked} names were checked`);
  });

  it("spells the common hashes, ciphers and MACs the registry way", () => {
    const name = (oid) => canonicalAlgorithm({ oid })?.name;
    assert.strictEqual(name("2.16.840.1.101.3.4.2.1"), "SHA-256");
    assert.strictEqual(name("2.16.840.1.101.3.4.2.8"), "SHA3-256");
    assert.strictEqual(name("2.16.840.1.101.3.4.1.46"), "AES-256-GCM");
    assert.strictEqual(name("2.16.840.1.101.3.4.1.2"), "AES-128-CBC");
    assert.strictEqual(name("1.2.840.113549.2.9"), "HMAC-SHA-256");
    assert.strictEqual(name("1.2.840.113549.2.5"), "MD5");
    assert.strictEqual(name("1.2.840.10045.3.1.7"), "ECDSA-P256");
  });

  it("maps a bare curve finding to the EC key algorithm with the curve set", () => {
    const identity = canonicalAlgorithm({ oid: "1.2.840.10045.3.1.7" });
    assert.strictEqual(identity.oid, "1.2.840.10045.2.1");
    assert.strictEqual(identity.ellipticCurve, "nist/P-256");
    assert.notStrictEqual(identity.name, "P-256");
  });

  it("maps the X.500 rsa algorithm to the RSA key", () => {
    assert.strictEqual(canonicalAlgorithm({ oid: "2.5.8.1.1" })?.name, "RSA");
  });
});

describe("canonicalAlgorithm() sizes and divergence", () => {
  it("accepts a parameter set as the modulus length of RSA and DSA", () => {
    assert.strictEqual(
      canonicalAlgorithm({
        oid: "1.2.840.113549.1.1.1",
        parameterSet: "3072",
      }).name,
      "RSA-3072",
    );
    assert.strictEqual(
      canonicalAlgorithm({ oid: "1.2.840.10040.4.1", parameterSet: 2048 }).name,
      "DSA-2048",
    );
  });

  it("refuses a parameter set that is not the modulus length", () => {
    assert.throws(() =>
      canonicalAlgorithm({
        oid: "1.2.840.113549.1.1.1",
        parameterSet: "P256",
      }),
    );
    assert.throws(() =>
      canonicalAlgorithm({
        oid: "1.2.840.113549.1.1.1",
        keyBits: 2048,
        parameterSet: "3072",
      }),
    );
  });

  it("keeps the OID and records the name when they disagree", () => {
    const identity = canonicalAlgorithm({
      name: "ml-kem-768",
      oid: "2.16.840.1.101.3.4.4.1",
    });
    assert.strictEqual(identity.name, "ML-KEM-512");
    assert.strictEqual(identity.oid, "2.16.840.1.101.3.4.4.1");
    assert.match(identity.divergence, /ml-kem-768/);
    const agreeing = canonicalAlgorithm({
      name: "ml-kem-768",
      oid: "2.16.840.1.101.3.4.4.2",
    });
    assert.strictEqual(agreeing.divergence, undefined);
  });
});

describe("the family of an EC key follows its use", () => {
  it("is ECDH for key agreement alone and ECDSA otherwise", () => {
    const oid = "1.2.840.10045.2.1";
    assert.strictEqual(ecPublicKeyFamily(oid, ["keygen", "keyderive"]), "ECDH");
    assert.strictEqual(ecPublicKeyFamily(oid, ["keygen"]), "ECDSA");
    assert.strictEqual(ecPublicKeyFamily(oid, []), "ECDSA");
    assert.strictEqual(ecPublicKeyFamily(oid, ["keyderive", "sign"]), "ECDSA");
    assert.strictEqual(ecPublicKeyFamily("1.3.101.112", ["sign"]), undefined);
  });
});
