import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { addCryptoComponents } from "../inventory/cryptoMerge.js";
import { collectGolemEvidence } from "./golem.js";
import { golemCryptoReach } from "./golemCryptoReach.js";

const fixtures = join(
  import.meta.dirname,
  "..",
  "..",
  "test",
  "data",
  "golem-crypto",
);

function cryptoComponents(file) {
  const report = JSON.parse(readFileSync(join(fixtures, file), "utf-8"));
  const evidence = collectGolemEvidence(report, [], {
    projectDir: "/src/cryptosvc",
  });
  return new Map(
    evidence.cryptoComponents.map((component) => [component.name, component]),
  );
}

const property = (component, name) =>
  component.properties.find((entry) => entry.name === name)?.value;
const lines = (component) =>
  component.evidence.occurrences.map((entry) => entry.line).sort();
const frames = (component) =>
  component.evidence.callstack?.frames.map(
    (frame) => `${frame.function}:${frame.line}`,
  );
const material = (component) =>
  component.cryptoProperties.relatedCryptoMaterialProperties;

describe("golem crypto evidence", () => {
  const components = cryptoComponents("golem-report.json");

  it("names sizes and curves and ties each key to its algorithm", () => {
    for (const [name, size, curve] of [
      ["ECDSA-P256", undefined, "nist/P-256"],
      ["ECDSA-P521", undefined, "nist/P-521"],
      ["RSA-3072", 3072, undefined],
    ]) {
      const algorithm = components.get(name);
      assert.strictEqual(
        algorithm.cryptoProperties.algorithmProperties.ellipticCurve,
        curve,
      );
      const key = material(components.get(`${name} private-key`));
      assert.strictEqual(key.type, "private-key");
      assert.strictEqual(key.algorithmRef, algorithm["bom-ref"]);
      assert.strictEqual(key.size, size);
    }
  });

  it("records the line and symbol of every use", () => {
    const algorithm = components.get("ECDSA-P256");
    assert.deepStrictEqual(lines(algorithm), [22, 24]);
    assert.deepStrictEqual(
      algorithm.evidence.occurrences.map((entry) => entry.symbol).sort(),
      ["crypto/ecdsa.GenerateKey", "crypto/ecdsa.SignASN1"],
    );
  });

  it("states the shortest static call path and the route behind it", () => {
    const algorithm = components.get("ECDSA-P256");
    assert.deepStrictEqual(frames(algorithm), ["handleSign:27", "sign:22"]);
    assert.strictEqual(
      algorithm.evidence.callstack.frames[0].module,
      "example.com/cryptosvc",
    );
    assert.strictEqual(
      property(algorithm, "cdx:golem:crypto:callstackEngine"),
      "golem-callgraph-static",
    );
    assert.strictEqual(
      property(algorithm, "cdx:golem:crypto:callstackGranularity"),
      "function",
    );
    assert.strictEqual(
      property(algorithm, "cdx:crypto:exposedBy"),
      "POST /sign",
    );
  });

  it("says nothing about a function nothing calls", () => {
    const algorithm = components.get("ECDSA-P521");
    assert.strictEqual(algorithm.evidence.callstack, undefined);
    assert.strictEqual(property(algorithm, "cdx:crypto:exposedBy"), undefined);
  });

  it("follows a handler written as a function literal", () => {
    for (const name of ["ECDH-P256", "RSA-4096"]) {
      const algorithm = components.get(name);
      assert.strictEqual(property(algorithm, "cdx:crypto:exposedBy"), "/keys");
    }
    assert.deepStrictEqual(frames(components.get("RSA-4096")), [
      "main$1:61",
      "wrap:48",
    ]);
  });

  it("keeps ECDH apart from ECDSA on the same curve", () => {
    assert.strictEqual(
      components.get("ECDH-P256").cryptoProperties.oid,
      "1.3.132.1.12",
    );
  });

  it("names what a password function protects", () => {
    const algorithm = components.get("PBKDF2");
    assert.strictEqual(property(algorithm, "cdx:crypto:protects"), "password");
    assert.strictEqual(property(algorithm, "cdx:crypto:exposedBy"), "/login");
    assert.strictEqual(
      property(components.get("ECDSA-P256"), "cdx:crypto:protects"),
      undefined,
    );
  });

  it("records what the signing key issues", () => {
    assert.match(
      property(
        components.get("RSA-3072"),
        "cdx:golem:crypto:certificateIssuance",
      ),
      /^issue-certificate isCA=true at .*main\.go:40/,
    );
  });

  it("reads a golem 4.7.0 report", () => {
    const released = cryptoComponents("golem-report-4.7.0.json");
    const algorithm = released.get("ECDSA");
    assert.deepStrictEqual(lines(algorithm), [22, 24, 52]);
    assert.deepStrictEqual(frames(algorithm), ["handleSign:27", "sign:22"]);
    assert.strictEqual(
      property(algorithm, "cdx:crypto:exposedBy"),
      "POST /sign",
    );
    assert.strictEqual(
      material(released.get("ECDSA private-key")).algorithmRef,
      algorithm["bom-ref"],
    );
    assert.strictEqual(
      material(released.get("RSA private-key")).size,
      undefined,
    );
  });

  it("keeps HPKE and the hybrid KEMs, which have no object identifier", () => {
    const names = [
      "HPKE",
      "MLKEM768-X25519",
      "MLKEM768-P256",
      "MLKEM1024-P384",
    ];
    const evidence = collectGolemEvidence(
      {
        crypto: {
          assets: names.map((name, index) => ({
            id: String(index),
            assetType: "algorithm",
            name,
          })),
        },
      },
      [],
      { projectDir: "/src/cryptosvc" },
    );
    assert.deepStrictEqual(
      evidence.cryptoComponents.map((component) => component.name).sort(),
      [...names].sort(),
    );
    for (const component of evidence.cryptoComponents) {
      assert.strictEqual(component.cryptoProperties.oid, undefined);
    }
  });

  it("names a generic function in a call stack without its type arguments", () => {
    const at = (line) => ({ filename: "/src/cryptosvc/main.go", line });
    const node = (id, name) => ({ id, name, packagePath: "svc" });
    const reach = golemCryptoReach(
      {
        callGraph: {
          algorithm: "static",
          roots: [{ id: "svc.main" }],
          nodes: [
            node("svc.main", "main"),
            node("svc.wrap[map[string][]int]", "wrap[map[string][]int]"),
            node("svc.wrap[int]$1", "wrap[int]$1"),
          ],
          edges: [
            {
              sourceId: "svc.main",
              targetId: "svc.wrap[map[string][]int]",
              callType: "static",
              static: true,
              position: at(3),
            },
            {
              sourceId: "svc.wrap[map[string][]int]",
              targetId: "svc.wrap[int]$1",
              callType: "static",
              static: true,
              position: at(7),
            },
          ],
        },
      },
      (file) => file,
      () => undefined,
    );
    const { callstack } = reach([
      { functionId: "svc.wrap[int]$1", range: { start: at(8) } },
    ]);
    assert.deepStrictEqual(
      callstack.frames.map((entry) => entry.function),
      ["main", "wrap", "wrap$1"],
    );
  });

  it("claims nothing for a literal handler golem 4.7.0 cannot follow", () => {
    const released = cryptoComponents("golem-report-4.7.0.json");
    for (const component of released.values()) {
      assert.ok(
        !property(component, "cdx:crypto:exposedBy")?.includes("/keys"),
      );
    }
  });

  it("takes no call through a function value or an interface as proof", () => {
    const node = (id) => ({ id, name: id, packagePath: "p" });
    const describeSites = golemCryptoReach(
      {
        callGraph: {
          mode: "rta",
          algorithm: "rta",
          nodes: [node("p.main"), node("p.use")],
          roots: [{ id: "p.main" }],
          edges: [{ sourceId: "p.main", targetId: "p.use", static: false }],
        },
      },
      (file) => file,
      () => undefined,
    );
    assert.strictEqual(
      describeSites([{ functionId: "p.use", range: {} }]).callstack,
      undefined,
    );
  });

  it("keeps the call stack when two records of a component merge", () => {
    const component = (callstack) => ({
      type: "cryptographic-asset",
      name: "SHA-256",
      "bom-ref": "crypto/algorithm/SHA-256@2.16.840.1.101.3.4.2.1",
      cryptoProperties: { assetType: "algorithm" },
      ...(callstack ? { evidence: { callstack } } : {}),
    });
    const callstack = { frames: [{ module: "p" }] };
    const components = [component()];
    addCryptoComponents(components, [component(callstack)]);
    assert.deepStrictEqual(components[0].evidence.callstack, callstack);
  });
});
