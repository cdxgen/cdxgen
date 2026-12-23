import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
import {
  certRecordFromObservedChainEntry,
  certRecordFromTrustInspector,
} from "./certificates.js";
import {
  keyAlgorithmName,
  publicKeyType,
  signatureAlgorithmName,
} from "./cryptoIdentity.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const FIXTURES = join(REPO, "test", "data", "x509-signature-names");

// openssl x509 -text on each certificate, in the spelling of the BOM.
const EXPECTED = {
  "dsa-sha384": "DSA-SHA384",
  "ecdsa-sha224": "ECDSA-SHA224",
  ed25519: "Ed25519",
  ed448: "Ed448",
  "key-x25519": "Ed25519",
  "key-x448": "Ed25519",
  "pss-maxsalt": "RSASSA-PSS",
  "pss-mgf": "RSASSA-PSS",
  "pss-sha1": "RSASSA-PSS",
  "pss-sha256": "SHA256-RSAPSS",
  "pss-sha384": "SHA384-RSAPSS",
  "pss-sha512": "SHA512-RSAPSS",
  "rsa-sha224": "SHA224-RSA",
  "rsa-sha3-256": "SHA3-256-RSA",
  "rsa-sha512-256": "sha512-256WithRSAEncryption",
};

function scan(env) {
  const work = mkdtempSync(join(tmpdir(), "x509-names-"));
  try {
    const output = join(work, "bom.json");
    const run = spawnSync(
      process.execPath,
      [
        join(REPO, "bin", "cdxgen.js"),
        "-t",
        "js",
        "--include-crypto",
        "--no-install-deps",
        "--no-banner",
        "-o",
        output,
        FIXTURES,
      ],
      {
        encoding: "utf-8",
        env: { ...process.env, ...env },
        maxBuffer: 64 * 1024 * 1024,
      },
    );
    assert.strictEqual(run.status, 0, run.stderr);
    return JSON.parse(readFileSync(output, "utf-8"));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const property = (component, name) =>
  component.properties?.find((entry) => entry.name === name)?.value;
const certificatesOf = (bom) =>
  bom.components.filter(
    (component) => component.cryptoProperties?.assetType === "certificate",
  );

await describe("X.509 signature algorithm names", async () => {
  const rules = await loadRules(join(REPO, "data", "rules"));
  const rule = rules.find((entry) => entry.id === "CBC-007");

  for (const [reader, env] of [
    ["the Node reader", { TRUSTINSPECTOR_CMD: "/no-trustinspector" }],
    ["the default readers", {}],
  ]) {
    await it(`names every signature with ${reader}`, async () => {
      const bom = scan(env);
      const found = Object.fromEntries(
        certificatesOf(bom).map((component) => [
          component.name,
          property(component, "cdx:crypto:signatureAlgorithm"),
        ]),
      );
      assert.deepStrictEqual(found, EXPECTED);
      assert.deepStrictEqual(await evaluateRule(rule, bom), []);
    });
  }

  it("names the OID a producer could not", () => {
    for (const name of ["1.3.101.113", "0", undefined]) {
      const record = certRecordFromTrustInspector({
        kind: "certificate",
        certSha256: "a".repeat(64),
        signatureAlgorithm: name,
        signatureAlgorithmOid: "1.3.101.113",
      });
      assert.strictEqual(record.signatureAlgorithm, "Ed448", String(name));
      assert.strictEqual(
        certRecordFromObservedChainEntry({
          certSha256: "b".repeat(64),
          signatureAlgorithm: name,
          signatureAlgorithmOid: "1.3.101.113",
        }).signatureAlgorithm,
        "Ed448",
      );
    }
    // A name the producer has is kept, and an unknown OID stays itself.
    assert.strictEqual(
      certRecordFromTrustInspector({
        kind: "certificate",
        certSha256: "a".repeat(64),
        signatureAlgorithm: "SHA256-RSAPSS",
        signatureAlgorithmOid: "1.2.840.113549.1.1.10",
      }).signatureAlgorithm,
      "SHA256-RSAPSS",
    );
    assert.strictEqual(
      signatureAlgorithmName({ oid: "1.2.3.4.5" }),
      "1.2.3.4.5",
    );
  });

  it("names the key and signature OIDs the short tables do not list", () => {
    // Key agreement and GOST OIDs, from RFC 8410, PKCS #3, RFC 4491 and 9215.
    for (const [oid, name] of [
      ["1.3.101.110", "X25519"],
      ["1.3.101.111", "X448"],
      ["1.2.840.113549.1.3.1", "FFDH"],
      ["1.3.132.1.12", "ECDH"],
    ]) {
      assert.strictEqual(keyAlgorithmName({ oid }), name);
      assert.strictEqual(publicKeyType({ oid }), name);
    }
    for (const oid of [
      "1.2.643.2.2.3",
      "1.2.643.7.1.1.3.2",
      "1.2.643.7.1.1.3.3",
    ]) {
      assert.match(signatureAlgorithmName({ oid }), /GOSTR3410-20/);
    }
  });
});
