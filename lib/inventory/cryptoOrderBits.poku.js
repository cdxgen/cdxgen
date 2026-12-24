import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import Ajv from "ajv";
import addFormats from "ajv-formats";
import { assert, describe, it } from "poku";

import { createBom } from "../cli/index.js";
import { postProcess } from "../stages/postgen/postgen.js";
import {
  applyOrderBitsProperties,
  componentOrderBits,
  curveOrderBits,
  groupOrderBits,
  ORDER_BITS_PROPERTY,
} from "./cryptoOrderBits.js";

const read = (name) => JSON.parse(readFileSync(join("data", name), "utf-8"));
const table = read("cryptography-order-bits.json");
const registry = read("cryptography-defs.json");
const registryCurves = registry.ellipticCurves.flatMap((family) =>
  family.curves.map((curve) => ({
    ...curve,
    key: `${family.name}/${curve.name}`,
  })),
);

const algorithm = (name, algorithmProperties, oid) => ({
  type: "cryptographic-asset",
  name,
  cryptoProperties: {
    assetType: "algorithm",
    algorithmProperties: { ...algorithmProperties },
    ...(oid ? { oid } : {}),
  },
});

describe("the order size table", () => {
  it("validates against its schema", () => {
    const ajv = new Ajv({ strict: false });
    addFormats(ajv);
    const validate = ajv.compile(read("cryptography-order-bits.schema.json"));
    assert.ok(validate(table), JSON.stringify(validate.errors));
  });

  it("sits beside a registry that validates against its own schema", () => {
    const ajv = new Ajv({ strict: false });
    addFormats(ajv);
    ajv.addFormat("iri-reference", true);
    const validate = ajv.compile(read("cryptography-defs.schema.json"));
    assert.ok(validate(registry), JSON.stringify(validate.errors));
  });

  it("has a size and a known source for every registry curve", () => {
    assert.deepStrictEqual(
      Object.keys(table.ellipticCurves).sort(),
      registryCurves.map((curve) => curve.key).sort(),
    );
    const entries = [
      ...Object.values(table.ellipticCurves),
      ...Object.values(table.namedGroups),
    ];
    for (const entry of entries) {
      assert.ok(table.sources[entry.source], entry.source);
    }
  });

  it("gives every alias and shared OID of a curve the same size", () => {
    const byName = new Map();
    for (const curve of registryCurves) {
      byName.set(curve.key.toLowerCase(), curve.key);
    }
    const byOid = new Map();
    for (const curve of registryCurves) {
      const bits = table.ellipticCurves[curve.key].orderBits;
      for (const alias of curve.aliases || []) {
        const key = byName.get(`${alias.category}/${alias.name}`.toLowerCase());
        if (key) {
          assert.strictEqual(
            table.ellipticCurves[key].orderBits,
            bits,
            `${curve.key} and ${key}`,
          );
        }
      }
      if (curve.oid) {
        assert.strictEqual(byOid.get(curve.oid) ?? bits, bits, curve.key);
        byOid.set(curve.oid, bits);
      }
    }
  });

  it("finds the orders that are not a whole number of bytes", () => {
    const odd = new Set(
      Object.entries(table.ellipticCurves)
        .filter(([, entry]) => entry.orderBits % 8 !== 0)
        .map(([key]) => key),
    );
    assert.strictEqual(curveOrderBits("nist/P-521"), 521);
    assert.strictEqual(curveOrderBits("secp224k1"), 225);
    assert.strictEqual(curveOrderBits("sect571k1"), 570);
    assert.strictEqual(curveOrderBits("P-256"), 256);
    for (const key of ["nist/P-521", "secg/secp224k1"]) {
      assert.ok(odd.has(key), key);
    }
    // Of the 18 binary sect curves only sect233k1 has an order (232 bits)
    // of a whole number of bytes.
    const sect = registryCurves.filter((curve) =>
      curve.name.startsWith("sect"),
    );
    assert.strictEqual(sect.length, 18);
    assert.deepStrictEqual(
      sect.filter((curve) => !odd.has(curve.key)).map((curve) => curve.name),
      ["sect233k1"],
    );
    assert.strictEqual(curveOrderBits("sect233k1"), 232);
    for (const key of ["nist/P-256", "nist/P-384", "secg/secp256k1"]) {
      assert.ok(!odd.has(key), key);
    }
  });

  it("states the prime subgroup order of a curve with a cofactor", () => {
    assert.strictEqual(curveOrderBits("X25519"), 253);
    assert.strictEqual(curveOrderBits("Ed25519"), 253);
    assert.strictEqual(curveOrderBits("X448"), 446);
    assert.strictEqual(curveOrderBits("Ed448"), 446);
    // RFC 2409 states the order of the whole group of its binary curves.
    assert.strictEqual(curveOrderBits("Oakley Group 3"), 154);
    assert.strictEqual(curveOrderBits("Oakley Group 4"), 184);
  });

  it("states q for the finite-field groups", () => {
    assert.strictEqual(groupOrderBits("ffdhe2048"), 2047);
    assert.strictEqual(groupOrderBits("modp14"), 2047);
    assert.strictEqual(groupOrderBits("modp_3072"), 3071);
    assert.strictEqual(groupOrderBits("modp2"), 1023);
    assert.strictEqual(groupOrderBits("dh_2048_224"), 224);
    assert.strictEqual(groupOrderBits("2048"), undefined);
    assert.strictEqual(groupOrderBits("modp3"), undefined);
  });
});

// Explicit parameters, so the order comes from OpenSSL's own tables.
const openssl = (args) => spawnSync("openssl", args, { encoding: "utf-8" });
const curveList = openssl(["ecparam", "-list_curves"]);

describe("the order size table against the installed openssl", () => {
  it("agrees on every curve both know", () => {
    if (curveList.status !== 0) {
      return;
    }
    const names = curveList.stdout
      .split("\n")
      .map((line) => line.split(":")[0].trim())
      .filter((name) => name && !name.includes(" "));
    // OpenSSL spells two registry curve names its own way.
    const spelling = {
      c2pnb176v1: "c2pnb176w1",
      "Oakley-EC2N-3": "Oakley Group 3",
      "Oakley-EC2N-4": "Oakley Group 4",
    };
    let checked = 0;
    for (const name of names) {
      const expected = curveOrderBits(spelling[name] ?? name);
      if (!expected) {
        continue;
      }
      const run = openssl([
        "ecparam",
        "-name",
        name,
        "-param_enc",
        "explicit",
        "-text",
        "-noout",
      ]);
      // LibreSSL and FIPS builds refuse some curves.
      const order = run.stdout?.split(/Order:/)[1]?.split(/Cofactor:/)[0];
      if (run.status !== 0 || !order) {
        continue;
      }
      const value = BigInt(`0x${order.replace(/[\s:]/g, "")}`);
      assert.strictEqual(value.toString(2).length, expected, name);
      checked++;
    }
    assert.ok(checked >= 5, `only ${checked} curves were compared`);
    console.log(`compared ${checked} curves with openssl`);
  });
});

describe("componentOrderBits", () => {
  it("reads the curve field, a curve OID or the name", () => {
    const cases = [
      [algorithm("ECDSA", { ellipticCurve: "nist/P-521" }), 521],
      [algorithm("ECDSA", { curve: "secp224k1" }), 225],
      [algorithm("ECDSA-sect571k1"), 570],
      [algorithm("ECDH-K-163"), 163],
      [algorithm("EC-P521"), 521],
      [algorithm("x25519"), 253],
      [algorithm("Ed25519", {}, "1.3.101.112"), 253],
      [algorithm("P-521", {}, "1.3.132.0.35"), 521],
      [algorithm("FFDH-ffdhe3072"), 3071],
      [algorithm("FFDH", { parameterSetIdentifier: "modp14" }), 2047],
    ];
    for (const [component, bits] of cases) {
      assert.strictEqual(componentOrderBits(component), bits, component.name);
    }
  });

  it("states nothing without a curve or group of its own", () => {
    for (const component of [
      algorithm("ECDSA"),
      algorithm("ECDH", { parameterSetIdentifier: "256" }),
      algorithm("FFDH-2048", { parameterSetIdentifier: "2048" }),
      algorithm("RSA-2048"),
      algorithm("SHA-256"),
      algorithm("gost256"),
      algorithm("AES-256-GCM"),
      algorithm("X25519MLKEM768"),
      algorithm("ECDSA-P256", { curve: "myCurve" }),
      algorithm("MLDSA65-ECDSA-P256-SHA512"),
      { ...algorithm("secp521r1"), cryptoProperties: undefined },
      {
        type: "cryptographic-asset",
        name: "secp521r1",
        cryptoProperties: { assetType: "related-crypto-material" },
      },
      { type: "library", name: "ed25519" },
    ]) {
      assert.strictEqual(
        componentOrderBits(component),
        undefined,
        component.name,
      );
    }
  });

  it("writes the property once and drops a value the BOM arrived with", () => {
    const stale = [{ name: ORDER_BITS_PROPERTY, value: "1" }];
    const bom = {
      components: [
        { ...algorithm("ECDSA-P521"), properties: stale },
        { ...algorithm("RSA-2048"), properties: stale },
      ],
    };
    applyOrderBitsProperties(applyOrderBitsProperties(bom));
    assert.deepStrictEqual(bom.components[0].properties, [
      { name: ORDER_BITS_PROPERTY, value: "521" },
    ]);
    assert.deepStrictEqual(bom.components[1].properties, []);
  });
});

describe("a BOM of the P-521 fixture", () => {
  it("carries the order size on its ECDSA-P521 algorithm", async () => {
    const dir = join(
      "test",
      "data",
      "cbom-pq-mixed",
      "classical",
      "ec-p521-cert-only",
    );
    const options = {
      projectType: ["js"],
      specVersion: 1.7,
      includeCrypto: true,
      installDeps: false,
      multiProject: false,
    };
    const { bomJson } = await postProcess(
      await createBom(dir, options),
      options,
      dir,
    );
    const component = bomJson.components.find(
      (c) =>
        c.name === "ECDSA-P521" &&
        c.cryptoProperties?.assetType === "algorithm",
    );
    assert.deepStrictEqual(
      component?.properties?.filter((p) => p.name === ORDER_BITS_PROPERTY),
      [{ name: ORDER_BITS_PROPERTY, value: "521" }],
    );
  });
});
