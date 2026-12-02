import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, parse, resolve } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { dedupeBom } from "../cli/bomAssembly.js";
import {
  createCryptoCertsBom,
  scanRelativeLocation,
} from "../cli/managedBom.js";
import { dirNameStr } from "../core/paths.js";
import { isRuntimeRejectedSpelling } from "./cbomutils.js";

const scanDir = (files) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-cryptofacts-"));
  for (const [name, content] of Object.entries(files)) {
    writeFileSync(join(dir, name), content, "utf-8");
  }
  return dir;
};

const scan = async (dir, options = {}) => {
  const bom = await createCryptoCertsBom(dir, { specVersion: 1.7, ...options });
  return bom?.bomJson?.components || [];
};

const algorithmsOf = (components) =>
  components.filter(
    (component) => component.cryptoProperties?.assetType === "algorithm",
  );

const propertyValues = (component, name) =>
  (component.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

describe("a runtime-rejected spelling is a fact about one API", () => {
  it("is true only for an upper-case PQ type string given to node:crypto", () => {
    assert.strictEqual(
      isRuntimeRejectedSpelling(
        "ML-KEM-768",
        "node:crypto.generateKeyPairSync",
      ),
      true,
    );
    assert.strictEqual(
      isRuntimeRejectedSpelling(
        "ml-kem-768",
        "node:crypto.generateKeyPairSync",
      ),
      false,
    );
  });

  it("is never true for a WebCrypto call, whatever the case", () => {
    for (const name of ["ML-KEM-768", "ml-kem-768", "Ml-Kem-768"]) {
      assert.strictEqual(
        isRuntimeRejectedSpelling(name, "webcrypto.generateKey"),
        false,
        name,
      );
    }
  });

  it("agrees with what this Node runtime does", async () => {
    const nodeCrypto = await import("node:crypto");
    const webcryptoAccepts = async (name) => {
      try {
        await nodeCrypto.webcrypto.subtle.generateKey({ name }, true, [
          "encapsulateKey",
          "decapsulateKey",
        ]);
        return true;
      } catch {
        return false;
      }
    };
    const nodeCryptoAccepts = (type) => {
      try {
        nodeCrypto.generateKeyPairSync(type);
        return true;
      } catch {
        return false;
      }
    };
    if (!nodeCryptoAccepts("ml-kem-768")) {
      // This runtime has no ML-KEM at all: nothing to compare with.
      return;
    }
    assert.strictEqual(nodeCryptoAccepts("ML-KEM-768"), false);
    assert.strictEqual(
      isRuntimeRejectedSpelling(
        "ML-KEM-768",
        "node:crypto.generateKeyPairSync",
      ),
      true,
    );
    for (const name of ["ML-KEM-768", "ml-kem-768"]) {
      assert.strictEqual(await webcryptoAccepts(name), true, name);
      assert.strictEqual(
        isRuntimeRejectedSpelling(name, "webcrypto.generateKey"),
        false,
        name,
      );
    }
  });
});

describe("one component, many calls: the facts stay on each occurrence", () => {
  const files = {
    "app.js": [
      "const crypto = require('node:crypto');",
      "crypto.generateKeyPairSync('ML-KEM-768');",
      "crypto.subtle.generateKey({ name: 'ml-kem-768' }, true, ['encapsulateKey']);",
    ].join("\n"),
  };

  it("keeps the name source of each call on its own occurrence", async () => {
    const dir = scanDir(files);
    try {
      const components = await scan(dir, { evidence: true });
      const [kem] = algorithmsOf(components).filter(
        (component) => component.name === "ML-KEM-768",
      );
      assert.ok(kem);
      const occurrences = kem.evidence.occurrences;
      assert.strictEqual(occurrences.length, 2);
      const rejected = occurrences.find((o) => o.line === 2);
      const accepted = occurrences.find((o) => o.line === 3);
      assert.match(rejected.additionalContext, /nameSource=runtime-rejected/);
      assert.doesNotMatch(accepted.additionalContext, /runtime-rejected/);
      assert.strictEqual(rejected.symbol, "node:crypto.generateKeyPairSync");
      assert.strictEqual(typeof rejected.offset, "number");
      // The component itself states no single name source.
      assert.deepStrictEqual(propertyValues(kem, "cdx:crypto:nameSource"), []);
      assert.deepStrictEqual(
        propertyValues(kem, "cdx:crypto:nameSourceDetail"),
        [],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes the identity evidence only with --evidence, at the best confidence", async () => {
    const dir = scanDir(files);
    try {
      const without = algorithmsOf(await scan(dir)).find(
        (component) => component.name === "ML-KEM-768",
      );
      assert.strictEqual(without.evidence?.identity, undefined);
      assert.ok(without.evidence.occurrences.length >= 1);
      const withEvidence = algorithmsOf(
        await scan(dir, { evidence: true }),
      ).find((component) => component.name === "ML-KEM-768");
      const [identity] = withEvidence.evidence.identity;
      assert.strictEqual(
        identity.confidence,
        Math.max(...identity.methods.map((method) => method.confidence)),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a source scan names files relative to the scan root", () => {
  it("leaves the scan root and the temporary directory out of locations and refs", async () => {
    const dir = scanDir({
      "keys.js": [
        "const crypto = require('node:crypto');",
        "crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });",
        "require('tls').createServer({ ecdhCurve: 'X25519MLKEM768' });",
      ].join("\n"),
    });
    try {
      const components = await scan(dir, { evidence: true });
      const strings = [];
      for (const component of components) {
        strings.push(component["bom-ref"]);
        for (const occurrence of component.evidence?.occurrences || []) {
          strings.push(occurrence.location);
        }
        for (const location of propertyValues(
          component,
          "cdx:crypto:sourceLocation",
        )) {
          strings.push(location);
        }
      }
      assert.ok(strings.length > 3);
      for (const value of strings.filter(Boolean)) {
        assert.ok(!value.startsWith("/"), value);
        assert.ok(!value.includes(dir), value);
        assert.ok(!value.includes(tmpdir()), value);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a TLS group setting is one component per setting site", () => {
  it("gives two calls in one file two components, with the groups in written order", async () => {
    const dir = scanDir({
      "server.js": [
        "const tls = require('node:tls');",
        "tls.createServer({ ecdhCurve: 'X25519MLKEM768:x25519' }, () => {});",
        "tls.createServer({ ecdhCurve: 'x25519:MLKEM768' }, () => {});",
      ].join("\n"),
    });
    try {
      const protocols = (await scan(dir)).filter(
        (component) => component.cryptoProperties?.assetType === "protocol",
      );
      assert.strictEqual(protocols.length, 2);
      assert.notStrictEqual(protocols[0]["bom-ref"], protocols[1]["bom-ref"]);
      const byLine = new Map(
        protocols.map((component) => [
          component.evidence.occurrences[0].line,
          component,
        ]),
      );
      assert.deepStrictEqual(
        propertyValues(byLine.get(2), "cdx:crypto:tls:configuredGroups"),
        ["X25519MLKEM768,x25519"],
      );
      assert.deepStrictEqual(
        propertyValues(byLine.get(3), "cdx:crypto:tls:configuredGroups"),
        ["x25519,MLKEM768"],
      );
      for (const component of protocols) {
        assert.strictEqual(component.evidence.occurrences.length, 1);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("an EC key used for key agreement is an ECDH key", () => {
  it("makes createECDH an ECDH component with the key-agree primitive", async () => {
    const dir = scanDir({
      "agree.js": [
        "const crypto = require('node:crypto');",
        "const ecdh = crypto.createECDH('prime256v1');",
        "ecdh.generateKeys();",
      ].join("\n"),
    });
    try {
      const ecdh = algorithmsOf(await scan(dir)).find(
        (component) => component.name === "ECDH-P256",
      );
      assert.ok(ecdh);
      assert.strictEqual(
        ecdh.cryptoProperties.algorithmProperties.algorithmFamily,
        "ECDH",
      );
      assert.strictEqual(
        ecdh.cryptoProperties.algorithmProperties.primitive,
        "key-agree",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("makes an EC key pair that only feeds diffieHellman an ECDH family", async () => {
    const dir = scanDir({
      "dh.js": [
        "const crypto = require('node:crypto');",
        "const a = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });",
        "const b = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });",
        "crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey });",
      ].join("\n"),
    });
    try {
      const [key] = algorithmsOf(await scan(dir)).filter((component) =>
        component.name.endsWith("-P384"),
      );
      assert.strictEqual(
        key.cryptoProperties.algorithmProperties.algorithmFamily,
        "ECDH",
      );
      // The name follows the use; the ref names the key and stays put.
      assert.strictEqual(key.name, "ECDH-P384");
      assert.strictEqual(
        key["bom-ref"],
        "crypto/algorithm/EC-P384@1.2.840.10045.2.1-P384",
      );
      assert.ok(
        key.cryptoProperties.algorithmProperties.cryptoFunctions.includes(
          "keyderive",
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps ECDSA for an EC key that signs", async () => {
    const dir = scanDir({
      "sign.js": [
        "const crypto = require('node:crypto');",
        "const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });",
        "crypto.sign('sha256', Buffer.from('x'), privateKey);",
      ].join("\n"),
    });
    try {
      const key = algorithmsOf(await scan(dir)).find(
        (component) => component.name === "ECDSA-P256",
      );
      assert.ok(key);
      assert.strictEqual(
        key.cryptoProperties.algorithmProperties.algorithmFamily,
        "ECDSA",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("crypto.webcrypto reaches the same subtle API", () => {
  it("detects subtle calls through webcrypto, a required module and an alias", async () => {
    const dir = scanDir({
      "chain.js": [
        "const crypto = require('node:crypto');",
        "crypto.webcrypto.subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign']);",
      ].join("\n"),
      "required.js": [
        "require('node:crypto').webcrypto.subtle.generateKey({ name: 'ML-KEM-1024' }, true, ['encapsulateKey']);",
      ].join("\n"),
      "alias.js": [
        "const crypto = require('node:crypto');",
        "const subtle = crypto.webcrypto.subtle;",
        "subtle.generateKey({ name: 'ML-DSA-87' }, true, ['sign']);",
        "const wc = crypto.webcrypto;",
        "wc.subtle.generateKey({ name: 'ML-KEM-512' }, true, ['encapsulateKey']);",
      ].join("\n"),
    });
    try {
      const names = algorithmsOf(await scan(dir)).map(
        (component) => component.name,
      );
      for (const expected of [
        "ML-DSA-65",
        "ML-KEM-1024",
        "ML-DSA-87",
        "ML-KEM-512",
      ]) {
        assert.ok(names.includes(expected), `${expected} in ${names}`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("composite ML-DSA entries follow RFC 10073", () => {
  const table = JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "crypto-pq-algorithms.json"),
      "utf-8",
    ),
  );
  const composites = table.algorithms.filter(
    (entry) => entry.kind === "composite",
  );

  it("names RFC 10073 and carries no parameter set of its own", () => {
    assert.ok(composites.length > 10);
    for (const entry of composites) {
      assert.strictEqual(entry.standard, "RFC 10073", entry.name);
      assert.strictEqual(entry.parameterSet, undefined, entry.name);
    }
  });
});

describe("one place builds an algorithm bom-ref", () => {
  const walk = (dir) =>
    readdirSync(dir).flatMap((entry) => {
      const path = join(dir, entry);
      if (entry === "node_modules") {
        return [];
      }
      return statSync(path).isDirectory() ? walk(path) : [path];
    });

  it("is cryptoIdentity.js alone", () => {
    const offenders = [];
    for (const root of ["lib", "bin", "contrib"]) {
      for (const file of walk(join(dirNameStr, root))) {
        if (!/\.(js|mjs)$/.test(file) || file.endsWith(".poku.js")) {
          continue;
        }
        if (file.endsWith(join("inventory", "cryptoIdentity.js"))) {
          continue;
        }
        const lines = readFileSync(file, "utf-8").split("\n");
        lines.forEach((line, index) => {
          const code = line.trim();
          if (code.startsWith("//") || code.startsWith("*")) {
            return;
          }
          if (/["'`]crypto\/algorithm\//.test(code)) {
            offenders.push(`${file}:${index + 1}`);
          }
        });
      }
    }
    assert.deepStrictEqual(offenders, []);
  });
});

describe("dedupeBom keeps the dependency graph resolved", () => {
  it("rewrites the references to a component dropped for a shared purl", () => {
    const parent = {
      name: "app",
      type: "application",
      "bom-ref": "pkg:npm/app@1.0.0",
    };
    const components = [
      {
        name: "left-pad",
        version: "1.3.0",
        type: "library",
        purl: "pkg:npm/left-pad@1.3.0",
        "bom-ref": "pkg:npm/left-pad@1.3.0",
      },
      {
        name: "left-pad",
        version: "1.3.0",
        type: "library",
        purl: "pkg:npm/left-pad@1.3.0",
        "bom-ref": "left-pad-second-ref",
      },
    ];
    const dependencies = [
      {
        ref: "pkg:npm/app@1.0.0",
        dependsOn: ["pkg:npm/left-pad@1.3.0", "left-pad-second-ref"],
      },
      { ref: "left-pad-second-ref", dependsOn: [] },
    ];
    const result = dedupeBom(
      { specVersion: 1.7 },
      components,
      parent,
      dependencies,
    );
    const refs = new Set(
      [...result.components, result.parentComponent || parent]
        .filter(Boolean)
        .map((component) => component["bom-ref"]),
    );
    assert.strictEqual(result.components.length, 1);
    for (const dependency of result.bomJson.dependencies) {
      assert.ok(refs.has(dependency.ref), `ref ${dependency.ref} resolves`);
      for (const target of dependency.dependsOn || []) {
        assert.ok(refs.has(target), `dependsOn ${target} resolves`);
      }
      assert.strictEqual(
        new Set(dependency.dependsOn || []).size,
        (dependency.dependsOn || []).length,
        "no duplicate dependsOn",
      );
    }
    assert.strictEqual(
      new Set(result.bomJson.dependencies.map((dependency) => dependency.ref))
        .size,
      result.bomJson.dependencies.length,
      "one entry per ref",
    );
  });
});

describe("cdx-validate checks crypto references", () => {
  const run = (bom, args) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-validate-"));
    mkdirSync(dir, { recursive: true });
    try {
      const file = join(dir, "bom.json");
      writeFileSync(file, JSON.stringify(bom));
      return spawnSync(
        process.env.NODE_BIN || "node",
        [join(dirNameStr, "bin", "validate.js"), "-i", file, ...args],
        { encoding: "utf-8", cwd: dirNameStr },
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const bom = (relatedRef) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    version: 1,
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    components: [
      {
        type: "cryptographic-asset",
        name: "key",
        "bom-ref": "crypto/key/a",
        cryptoProperties: {
          assetType: "related-crypto-material",
          relatedCryptoMaterialProperties: {
            type: "private-key",
            algorithmRef: relatedRef,
          },
        },
      },
      {
        type: "cryptographic-asset",
        name: "RSA-2048",
        "bom-ref": "crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048",
        cryptoProperties: { assetType: "algorithm" },
      },
    ],
  });

  it("reports and fails on a crypto reference that names no component", () => {
    const result = run(bom("crypto/algorithm/does-not-exist@1.2.3"), [
      "--strict",
    ]);
    assert.notStrictEqual(result.status, 0, result.stdout + result.stderr);
    assert.match(
      result.stdout + result.stderr,
      /unresolved crypto reference at .*crypto\/algorithm\/does-not-exist@1\.2\.3/,
    );
  });

  it("passes a BOM whose crypto references all resolve", () => {
    const result = run(
      bom("crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048"),
      ["--strict"],
    );
    assert.doesNotMatch(
      result.stdout + result.stderr,
      /unresolved crypto reference/,
    );
  });
});

describe("scanRelativeLocation()", () => {
  it("reports a file below the scan root relative to it, with forward slashes", () => {
    const root = resolve(tmpdir(), "scan-root");
    assert.strictEqual(
      scanRelativeLocation(join(root, "certs", "a.crt"), root),
      "certs/a.crt",
    );
  });

  it("falls back to the file name outside the scan root", () => {
    const root = resolve(tmpdir(), "scan-root");
    assert.strictEqual(
      scanRelativeLocation(resolve(tmpdir(), "elsewhere", "b.crt"), root),
      "b.crt",
    );
  });

  it("keeps the absolute path when the scan root is the filesystem root", () => {
    const fsRoot = parse(resolve(tmpdir())).root;
    const file = join(fsRoot, "etc", "ssl", "c.pem");
    assert.strictEqual(
      scanRelativeLocation(file, fsRoot),
      resolve(file).split(/[\\/]/).join("/"),
    );
  });
});
