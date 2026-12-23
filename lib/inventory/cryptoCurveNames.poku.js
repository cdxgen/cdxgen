import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import {
  applyAlgorithmProperties,
  curveDigits,
  resolveEllipticCurve,
} from "./cryptoAlgorithmFamily.js";

const read = (name) => JSON.parse(readFileSync(join("data", name), "utf-8"));
const curves = read("cryptography-defs.json").ellipticCurves.flatMap((family) =>
  family.curves.map((curve) => ({
    ...curve,
    key: `${family.name}/${curve.name}`,
  })),
);
const enumValues = new Set(
  read("cryptography-defs.schema.json").definitions.ellipticCurvesEnum.enum,
);
const UNMAPPED = ["gost256", "gost512"];
const resolved = (name) => resolveEllipticCurve(name).ellipticCurve;

describe("resolveEllipticCurve over the registry", () => {
  it("maps every enum value and every curve's own name to itself", () => {
    for (const curve of curves) {
      assert.ok(enumValues.has(curve.key), curve.key);
      assert.strictEqual(resolved(curve.key), curve.key);
      if (!UNMAPPED.includes(curve.name)) {
        assert.strictEqual(resolved(curve.name), curve.key, curve.name);
        assert.strictEqual(resolved(curve.name.toUpperCase()), curve.key);
      }
    }
  });

  it("maps every alias to an enum value of the same curve", () => {
    const names = new Map(curves.map((c) => [c.name.toLowerCase(), c.key]));
    for (const curve of curves) {
      for (const alias of curve.aliases || []) {
        // An alias that is another entry's name resolves to that entry.
        const own = names.get(alias.name.toLowerCase());
        const got = resolved(alias.name);
        assert.ok(enumValues.has(got), `${alias.name} of ${curve.key}`);
        if (own) {
          assert.strictEqual(got, own, alias.name);
        }
      }
    }
  });

  it("maps every OID to the first curve listed under it", () => {
    const first = new Map();
    for (const curve of curves) {
      if (curve.oid && !first.has(curve.oid)) {
        first.set(curve.oid, curve.key);
      }
    }
    for (const [oid, key] of first) {
      assert.strictEqual(resolved(oid), key, oid);
    }
    assert.strictEqual(resolved("1.2.840.10045.3.1.7"), "nist/P-256");
    assert.strictEqual(resolved("1.3.132.0.10"), "secg/secp256k1");
  });

  it("keeps the spellings that were mapped before", () => {
    for (const [name, key] of [
      ["P-192", "nist/P-192"],
      ["P192", "nist/P-192"],
      ["P224", "nist/P-224"],
      ["p-256", "nist/P-256"],
      ["P384", "nist/P-384"],
      ["P521", "nist/P-521"],
      ["prime256v1", "x962/prime256v1"],
      ["SECP256R1", "secg/secp256r1"],
      ["secp384r1", "secg/secp384r1"],
      ["secp521r1", "secg/secp521r1"],
      ["secp256k1", "secg/secp256k1"],
      ["secp224k1", "secg/secp224k1"],
      ["secp192k1", "secg/secp192k1"],
      ["ed25519", "other/Ed25519"],
      ["ED448", "other/Ed448"],
      ["curve25519", "other/Curve25519"],
      ["X25519", "other/Curve25519"],
      ["curve448", "other/Curve448"],
      ["x448", "other/Curve448"],
      ["brainpool-p256r1", "brainpool/brainpoolP256r1"],
      ["brainpoolP512t1", "brainpool/brainpoolP512t1"],
      ["SM2", "oscaa/SM2"],
      ["BLS12381", "bls/BLS12-381"],
      ["bls12-377", "bls/BLS12-377"],
      ["BN254", "bn/bn254"],
      ["BN254G1", "bn/bn254"],
      ["JubJub", "other/JubJub"],
      ["bandersnatch", "bls/Bandersnatch"],
      ["pallas", "other/Pallas"],
      ["vesta", "other/Vesta"],
      ["nistp256", "nist/P-256"],
      ["sect571k1", "secg/sect571k1"],
    ]) {
      assert.strictEqual(resolved(name), key, name);
    }
  });

  it("leaves a name that is not one curve as free text", () => {
    for (const name of [
      "gost256",
      "GOST-256",
      "gost512",
      "secp",
      "P-257",
      "256",
      "SHA-256",
      "my-curve",
      "1.2.840.10045.2.1",
    ]) {
      assert.deepStrictEqual(resolveEllipticCurve(name), { curve: name });
    }
  });

  it("states wtls7 as itself, never as secp160r1 or secp160r2", () => {
    // WAP-261 gives curve 7 the parameters of secp160r1 and the SEC OID;
    // OpenSSL reads its wtls7 name as secp160r2.
    for (const name of ["wap-wsg-idm-ecid-wtls7", "2.23.43.1.4.7"]) {
      assert.strictEqual(resolved(name), "wtls/wap-wsg-idm-ecid-wtls7");
    }
    assert.strictEqual(resolved("secp160r1"), "secg/secp160r1");
    assert.strictEqual(resolved("1.3.132.0.8"), "secg/secp160r1");
  });

  it("sizes a curve whose name states another number by its order", () => {
    for (const [name, bits] of [
      ["id-tc26-gost-3410-2012-256-paramSetA", 255],
      ["id-GostR3410-2001-CryptoPro-A-ParamSet", 256],
      ["Curve4417", 224],
      ["Curve1174", 249],
      ["nist/P-521", 521],
      ["Ed25519", 255],
      ["BLS12-381", 381],
    ]) {
      assert.strictEqual(curveDigits(name), bits, name);
    }
  });
});

describe("a newly mapped curve across spec versions", () => {
  const component = (curve) =>
    applyAlgorithmProperties(
      {
        type: "cryptographic-asset",
        name: "ECDSA-x",
        "bom-ref": "crypto/algorithm/ecdsa-x",
        cryptoProperties: { assetType: "algorithm" },
      },
      { curve },
    );

  it("states ellipticCurve at 1.7 and the bare name at 1.6", () => {
    for (const [curve, key, bare] of [
      ["sect571k1", "secg/sect571k1", "sect571k1"],
      ["mnt2/1", "mnt/mnt2/1", "mnt2/1"],
    ]) {
      const algorithm = component(curve);
      assert.strictEqual(
        algorithm.cryptoProperties.algorithmProperties.ellipticCurve,
        key,
      );
      assert.strictEqual(algorithm.name, "ECDSA-x");
      assert.strictEqual(algorithm["bom-ref"], "crypto/algorithm/ecdsa-x");
      for (const [specVersion, expected] of [
        [1.6, { ellipticCurve: undefined, curve: bare }],
        [1.7, { ellipticCurve: key, curve: undefined }],
      ]) {
        const bom = applySpecVersionCompatibility(
          {
            bomFormat: "CycloneDX",
            specVersion: `${specVersion}`,
            components: [component(curve)],
          },
          { specVersion },
        );
        const properties =
          bom.components[0].cryptoProperties.algorithmProperties;
        assert.strictEqual(properties.ellipticCurve, expected.ellipticCurve);
        assert.strictEqual(properties.curve, expected.curve);
      }
    }
  });
});
