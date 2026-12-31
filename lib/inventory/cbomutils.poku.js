import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  algorithmUsagesFromFlowNode,
  collectOSCryptoLibs,
  collectSourceCryptoComponents,
  flowAlgorithmHints,
  foldUnsizedFlowAlgorithms,
  resolveFlowAlgorithmName,
} from "./cbomutils.js";

describe("cbom utils", () => {
  it("collectOSCryptoLibs() returns a result set", () => {
    const noopOsQuery = () => undefined;
    const cryptoLibs = collectOSCryptoLibs({}, noopOsQuery);
    assert.ok(cryptoLibs);
  });

  it("collectOSCryptoLibs() degrades instead of throwing when no executor is injected", () => {
    // postgen receives `executeOsQuery` by injection from a layer above it. A
    // caller that omits it used to reach `executeOsQueryFn(...)` and abort
    // post-processing with a TypeError mid-SBOM.
    for (const missing of [undefined, null, {}]) {
      assert.deepStrictEqual(collectOSCryptoLibs({}, missing), []);
    }
  });

  it("collectOSCryptoLibs() lists the crypto libraries pacman, Linuxbrew and MacPorts installed", async () => {
    const { collectOSCryptoLibs: collect } = await esmock(
      "./cbomutils.js",
      {},
      {
        "./osinfo.js": {
          getDistroInfo: () => ({
            purlType: "alpm",
            namespace: "arch",
            distroId: "arch-20261018.0.612668",
            distroName: "",
          }),
        },
      },
    );
    // What osquery 5.24.0 returns for each crypto library query on a host
    // that has the three package managers.
    const rowsByTable = {
      pacman_packages: [
        {
          arch: "x86_64",
          licenses: "Apache-2.0",
          name: "openssl",
          source: "openssl",
          url: "https://www.openssl.org",
          version: "3.6.5-1",
        },
      ],
      homebrew_packages: [
        {
          name: "openssl@3",
          path: "/home/linuxbrew/.linuxbrew/Cellar/openssl@3",
          type: "formula",
          version: "3.6.0",
        },
      ],
      macports_packages: [
        { name: "openssl3", version: "3.6.0", revision: "0", arch: "arm64" },
      ],
    };
    const executor = (query) =>
      Object.entries(rowsByTable).find(([table]) =>
        query.toLowerCase().includes(`from ${table} `),
      )?.[1];
    const cryptoLibs = collect({}, executor);
    assert.deepStrictEqual(
      cryptoLibs.map((component) => [component.purl, component.type]),
      [
        ["pkg:alpm/arch/openssl@3.6.5-1?arch=x86_64", "library"],
        ["pkg:brew/openssl%403@3.6.0", "library"],
        ["pkg:macports/openssl3@3.6.0_0", "library"],
      ],
    );
  });

  it("collectSourceCryptoComponents() merges many uses of one algorithm in linear time", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-many-uses-"));
    try {
      const lines = ["import { createHash } from 'node:crypto';"];
      for (let i = 0; i < 20000; i++) {
        lines.push("createHash('sha256');");
      }
      writeFileSync(join(projectDir, "index.js"), lines.join("\n"), "utf-8");
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const sha256 = components.find(
        (component) => component.name === "SHA-256",
      );
      assert.ok(sha256);
      assert.strictEqual(sha256.evidence.occurrences.length, 20000);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() leaves an excluded file out of the evidence", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-exclude-"));
    try {
      mkdirSync(join(projectDir, "bench"));
      writeFileSync(
        join(projectDir, "bench", "cases.js"),
        "import { createHash } from 'node:crypto';\ncreateHash('sha256');\n",
        "utf-8",
      );
      const { components: included } = await collectSourceCryptoComponents(
        projectDir,
        {
          evidence: true,
          specVersion: 1.7,
        },
      );
      assert.ok(included.some((component) => component.name === "SHA-256"));
      const { components: excluded } = await collectSourceCryptoComponents(
        projectDir,
        {
          evidence: true,
          exclude: ["bench/**"],
          specVersion: 1.7,
        },
      );
      assert.deepStrictEqual(excluded, []);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() maps the OpenSSL names of issue 4896", async () => {
    // The repro.js of the issue: seven calls whose Node.js/OpenSSL names the
    // OID table did not know, plus two RSA key sizes that must stay apart.
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-4896-"));
    try {
      writeFileSync(
        join(projectDir, "repro.js"),
        [
          "import crypto from 'node:crypto';",
          "",
          "const key = crypto.randomBytes(32);",
          "const iv = crypto.randomBytes(12);",
          "",
          "crypto.createHash('sha256');",
          "crypto.createCipheriv('aes-256-gcm', key, iv);",
          "crypto.createCipheriv('chacha20-poly1305', key, iv);",
          "crypto.createSign('RSA-SHA256');",
          "crypto.scryptSync('password', 'salt', 32);",
          "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
          "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
          "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const byName = new Map(
        components.map((component) => [component.name, component]),
      );
      for (const expectedName of [
        "SHA-256",
        "AES-256-GCM",
        "ChaCha20-Poly1305",
        "SHA256-RSA",
        "scrypt",
        "ECDSA-P256",
        // Node's `rsa` key type is RSA encryption (PKCS #1), not the
        // ambiguous X.500 `rsa` OID the table also carries. The identity
        // names the key component RSA-<bits> per key size.
        "RSA-2048",
        "RSA-4096",
      ]) {
        const component = byName.get(expectedName);
        assert.ok(
          component,
          `${expectedName} is missing from the collected components: ${components.map((c) => c.name).join(", ")}`,
        );
        assert.ok(
          component.properties.some(
            (property) =>
              property.name === "cdx:crypto:sourceLocation" &&
              property.value.startsWith("repro.js:"),
          ),
          `${expectedName} carries no source location`,
        );
        assert.ok(
          component.cryptoProperties?.oid,
          `${expectedName} has no OID`,
        );
      }
      // Two RSA key sizes are two components with their own parameter set.
      const rsaComponents = components.filter(
        (component) =>
          component.name === "RSA-2048" || component.name === "RSA-4096",
      );
      assert.deepStrictEqual(rsaComponents.length, 2);
      assert.deepStrictEqual(
        rsaComponents.map(
          (component) =>
            component.cryptoProperties.algorithmProperties
              .parameterSetIdentifier,
        ),
        ["2048", "4096"],
      );
      const ecComponent = byName.get("ECDSA-P256");
      assert.deepStrictEqual(
        ecComponent.cryptoProperties.oid,
        "1.2.840.10045.2.1",
      );
      assert.deepStrictEqual(
        ecComponent.cryptoProperties.algorithmProperties.ellipticCurve,
        "nist/P-256",
      );
      assert.strictEqual(
        ecComponent.cryptoProperties.algorithmProperties.parameterSetIdentifier,
        undefined,
      );
      const scryptComponent = byName.get("scrypt");
      assert.deepStrictEqual(
        scryptComponent.cryptoProperties.oid,
        "1.3.6.1.4.1.11591.4.11",
      );
      const rsaSignComponent = byName.get("SHA256-RSA");
      assert.deepStrictEqual(
        rsaSignComponent.cryptoProperties.oid,
        "1.2.840.113549.1.1.11",
      );
      // The components must survive the validator as a BOM of their own.
      const bomJson = {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components,
      };
      const { validateBom } = await import("../validator/bomValidator.js");
      assert.ok(await validateBom(bomJson, { deep: false }));
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() keeps one component for a key length the name already states", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-keylength-"));
    try {
      writeFileSync(
        join(projectDir, "app.js"),
        [
          "import crypto from 'node:crypto';",
          "crypto.createCipheriv('aes-256-gcm', key, iv);",
          "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);",
          "crypto.generateKeySync('hmac', { length: 512 });",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        specVersion: 1.7,
      });
      const aesComponents = components.filter(
        (component) => component.name === "AES-256-GCM",
      );
      assert.strictEqual(aesComponents.length, 1);
      assert.strictEqual(
        aesComponents[0].cryptoProperties.algorithmProperties
          ?.parameterSetIdentifier,
        undefined,
      );
      assert.deepStrictEqual(
        components
          .filter((component) => component.name.startsWith("AES"))
          .map((component) => component.name),
        ["AES-256-GCM"],
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() maps OpenSSL aliases and registry names to their OIDs", async () => {
    // Each name with the OID the OpenSSL object registry or the NIST
    // algorithm registry assigns it.
    const expected = {
      des3: "1.2.840.113549.3.7",
      "des-ede3-cbc": "1.2.840.113549.3.7",
      "des-ede": "1.3.14.3.2.17",
      // OpenSSL des-ede3 is three-key ECB: the ECB entry, not des-EDE3-CBC.
      "des-ede3": "1.3.14.3.2.17",
      aes128: "2.16.840.1.101.3.4.1.2",
      "aes-256-xts": "1.3.111.2.1619.0.1.2",
      "aes-192-wrap-pad": "2.16.840.1.101.3.4.1.28",
      "camellia-128-cbc": "1.2.392.200011.61.1.1.1.2",
      "camellia-256-ctr": "0.3.4401.5.3.1.9.49",
      camellia192: "1.2.392.200011.61.1.1.1.3",
      "aria-256-gcm": "1.2.410.200046.1.1.36",
      sm4: "1.2.156.10197.1.104.2",
      "sm4-gcm": "1.2.156.10197.1.104.8",
      sm3: "1.2.156.10197.1.401",
      blake2b512: "1.3.6.1.4.1.1722.12.2.1.16",
      "blake2s-256": "1.3.6.1.4.1.1722.12.2.2.8",
      "sha512-224": "2.16.840.1.101.3.4.2.5",
      "sha2-512/256": "2.16.840.1.101.3.4.2.6",
      "sha2-384": "2.16.840.1.101.3.4.2.2",
      "ripemd-160": "1.3.36.3.2.1",
      "shake-256": "2.16.840.1.101.3.4.2.12",
      "ssl3-sha1": "1.3.14.3.2.26",
    };
    const signatures = {
      "RSA-SHA3-256": "2.16.840.1.101.3.4.3.14",
      "RSA-SHA512/224": "1.2.840.113549.1.1.15",
      "RSA-SM3": "1.2.156.10197.1.504",
      "RSA-SHA1-2": "1.3.14.3.2.29",
      "RSA-RIPEMD160": "1.3.36.3.3.1.2",
    };
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-openssl-oids-"));
    try {
      const lines = ["const crypto = require('node:crypto');"];
      const lineNames = new Map();
      for (const name of Object.keys(expected)) {
        const call =
          name.startsWith("sha") ||
          [
            "sm3",
            "blake2b512",
            "blake2s-256",
            "ripemd-160",
            "shake-256",
            "ssl3-sha1",
          ].includes(name)
            ? `crypto.createHash('${name}');`
            : `crypto.createCipheriv('${name}', key, iv);`;
        lines.push(call);
        lineNames.set(lines.length, name);
      }
      for (const name of Object.keys(signatures)) {
        lines.push(`crypto.createSign('${name}');`);
        lineNames.set(lines.length, name);
      }
      writeFileSync(join(projectDir, "app.js"), lines.join("\n"), "utf-8");
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        specVersion: 1.7,
      });
      // A signature digest name also records its digest as a hash, so a
      // line can carry two components; the expected OID is one of them.
      const oidsByLine = new Map();
      for (const component of components) {
        for (const property of component.properties) {
          if (property.name === "cdx:crypto:sourceLocation") {
            const line = Number(property.value.split(":")[1]);
            const oids = oidsByLine.get(line) || new Set();
            oids.add(component.cryptoProperties.oid);
            oidsByLine.set(line, oids);
          }
        }
      }
      for (const [line, name] of lineNames) {
        assert.ok(
          oidsByLine.get(line)?.has(expected[name] || signatures[name]),
          `${name} on line ${line}`,
        );
      }
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() keeps known names that have no OID, without one", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-no-oid-"));
    try {
      writeFileSync(
        join(projectDir, "app.js"),
        [
          "const crypto = require('node:crypto');",
          "crypto.createCipheriv('aes-256-ctr', key, iv);",
          "crypto.createCipheriv('aes-128-cfb8', key, iv);",
          "crypto.createCipheriv('aes-256-ocb', key, iv);",
          "crypto.createCipheriv('aes-256-gcm-siv', key, iv);",
          "crypto.createCipheriv('chacha20', key, iv);",
          "crypto.createHash('sha256-192');",
          "crypto.createHash('keccak-256');",
        ].join("\n"),
        "utf-8",
      );
      const { components, skippedAlgorithms } =
        await collectSourceCryptoComponents(projectDir, {
          deep: false,
          specVersion: 1.7,
        });
      assert.deepStrictEqual(
        components.map((component) => [
          component.name,
          component.cryptoProperties.oid,
        ]),
        [
          "AES-128-CFB8",
          "AES-256-CTR",
          "AES-256-GCM-SIV",
          "AES-256-OCB",
          "ChaCha20",
          "Keccak-256",
        ].map((name) => [name, undefined]),
      );
      assert.deepStrictEqual(skippedAlgorithms, ["sha256-192"]);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() maps WebCrypto, JWT and key agreement calls", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-webcrypto-"));
    try {
      writeFileSync(
        join(projectDir, "app.mjs"),
        [
          "import crypto from 'node:crypto';",
          "import jwt from 'jsonwebtoken';",
          "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);",
          "await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, key, data);",
          "await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 3072, hash: 'SHA-256' }, true, ['encrypt']);",
          "await crypto.subtle.importKey('spki', der, { name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-512' } }, true, ['verify']);",
          "await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);",
          "await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-384', salt, info }, ikm, 256);",
          "await crypto.subtle.generateKey({ name: 'AES-KW', length: 256 }, true, ['wrapKey']);",
          "await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);",
          "crypto.createECDH('prime256v1');",
          "crypto.getDiffieHellman('modp14');",
          "crypto.createDiffieHellman(2048);",
          "jwt.verify(token, key, { algorithms: ['RS256', 'ES384'] });",
          "jwt.sign(payload, secret);",
          "jwt.sign(payload, key, signOptions);",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        specVersion: 1.7,
      });
      const describe = (component) => {
        const source = component.properties
          .filter((property) => property.name === "cdx:crypto:sourceType")
          .map((property) => property.value)
          .sort()
          .join(",");
        const algorithmProperties =
          component.cryptoProperties.algorithmProperties || {};
        return [
          component.name,
          component.cryptoProperties.oid,
          algorithmProperties.parameterSetIdentifier ||
            algorithmProperties.ellipticCurve ||
            "",
          source,
        ].join(" ");
      };
      const described = components
        .filter(
          (component) =>
            component.cryptoProperties.assetType === "algorithm" &&
            !component.name.startsWith("SHA-"),
        )
        .map(describe)
        .sort();
      assert.deepStrictEqual(
        described,
        [
          "AES-256-Wrap 2.16.840.1.101.3.4.1.45  js-ast:webcrypto.generateKey",
          "ECDH-P256 1.3.132.1.12 P256 js-ast:node:crypto.createECDH",
          "ECDH-P384 1.3.132.1.12 P384 js-ast:webcrypto.generateKey",
          "ECDSA-P256 1.2.840.10045.2.1 nist/P-256 js-ast:webcrypto.generateKey",
          "ECDSA-SHA384 1.2.840.10045.4.3.3  js-ast:jsonwebtoken.verify,js-ast:webcrypto.sign",
          "FFDH-2048 1.2.840.113549.1.3.1 2048 js-ast:node:crypto.createDiffieHellman",
          "FFDH-modp14 1.2.840.113549.1.3.1 modp14 js-ast:node:crypto.getDiffieHellman",
          "HMAC-SHA-256 1.2.840.113549.2.9  js-ast:jsonwebtoken.sign:default,js-ast:webcrypto.importKey",
          "RSA-OAEP-3072 1.2.840.113549.1.1.7 3072 js-ast:webcrypto.generateKey",
          "SHA256-RSA 1.2.840.113549.1.1.11  js-ast:jsonwebtoken.verify",
          "SHA512-RSA 1.2.840.113549.1.1.13  js-ast:webcrypto.importKey",
          "hkdfWithSha384 1.2.840.113549.1.9.16.3.29  js-ast:webcrypto.deriveBits",
        ].sort(),
      );
      const { validateBom } = await import("../validator/bomValidator.js");
      assert.ok(
        await validateBom(
          {
            bomFormat: "CycloneDX",
            specVersion: "1.7",
            version: 1,
            components,
          },
          { deep: false },
        ),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() follows parameters and marks environment-driven names", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-params-"));
    try {
      writeFileSync(
        join(projectDir, "app.js"),
        [
          "const crypto = require('node:crypto');",
          "const pick = (name) => crypto.createHash(name);",
          "pick('sha384');",
          "function digest(data, algorithm = 'sha256') {",
          "  return crypto.createHash(algorithm).update(data);",
          "}",
          "digest(buf, 'sha512');",
          "crypto.createHash(process.env.DIGEST || 'sha1');",
          "const configured = import.meta.env.HASH ?? 'sha224';",
          "crypto.createHash(configured);",
          "crypto.createHash('md5');",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        specVersion: 1.7,
      });
      const runtimeConfigurable = (name) =>
        components
          .find((component) => component.name === name)
          ?.properties.some(
            (property) =>
              property.name === "cdx:crypto:runtimeConfigurable" &&
              property.value === "true",
          );
      const names = components.map((component) => component.name).sort();
      for (const name of ["SHA-384", "SHA-512", "SHA-1", "SHA-224", "MD5"]) {
        assert.ok(names.includes(name), `${name} missing from ${names}`);
      }
      assert.strictEqual(runtimeConfigurable("SHA-1"), true);
      assert.strictEqual(runtimeConfigurable("SHA-224"), true);
      assert.strictEqual(runtimeConfigurable("MD5"), false);
      assert.strictEqual(runtimeConfigurable("SHA-384"), false);
      const sha384Location = components
        .find((component) => component.name === "SHA-384")
        .properties.find(
          (property) => property.name === "cdx:crypto:sourceLocation",
        ).value;
      assert.strictEqual(sha384Location, "app.js:2:23");
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() maps every OpenSSL cipher and signature spelling", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-map-"));
    try {
      writeFileSync(
        join(projectDir, "ciphers.js"),
        [
          "import crypto from 'node:crypto';",
          "const key = crypto.randomBytes(32);",
          "const iv = crypto.randomBytes(12);",
          "crypto.createCipheriv('aes-256-gcm', key, iv);",
          "crypto.createCipheriv('AES-192-CBC', key, iv);",
          "crypto.createCipheriv('id-aes128-GCM', key, iv);",
          "crypto.createCipheriv('aes-128-ECB', key, iv);",
          "crypto.createCipheriv('aes-256-ccm', key, iv);",
          "crypto.createCipheriv('aes-192-ofb', key, iv);",
          "crypto.createCipheriv('aes-128-cfb', key, iv);",
          "crypto.createCipheriv('aes-256-wrap', key, iv);",
          "crypto.createCipheriv('chacha20-poly1305', key, iv);",
          "crypto.createSign('RSA-SHA256');",
          "crypto.createSign('RSA-SHA384');",
          "crypto.createSign('RSA-SHA512');",
          "crypto.createSign('RSA-SHA224');",
          "crypto.createSign('RSA-SHA1');",
          "crypto.createSign('sha1WithRSAEncryption');",
          "crypto.createSign('sha-512-WithRSAEncryption');",
          "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      // The digests the RSA signature names record as hashes are not part
      // of this table.
      const oidsByName = new Map(
        components
          .filter(
            (component) =>
              component.cryptoProperties?.assetType === "algorithm" &&
              component.cryptoProperties?.algorithmProperties?.primitive !==
                "hash",
          )
          .map((component) => [
            component.name,
            component.cryptoProperties?.oid,
          ]),
      );
      const expected = new Map([
        ["AES-256-GCM", "2.16.840.1.101.3.4.1.46"],
        ["AES-192-CBC", "2.16.840.1.101.3.4.1.22"],
        ["AES-128-GCM", "2.16.840.1.101.3.4.1.6"],
        ["AES-128-ECB", "2.16.840.1.101.3.4.1.1"],
        ["AES-256-CCM", "2.16.840.1.101.3.4.1.47"],
        ["AES-192-OFB", "2.16.840.1.101.3.4.1.23"],
        ["AES-128-CFB", "2.16.840.1.101.3.4.1.4"],
        ["AES-256-Wrap", "2.16.840.1.101.3.4.1.45"],
        ["ChaCha20-Poly1305", "1.2.840.113549.1.9.16.3.18"],
        ["SHA256-RSA", "1.2.840.113549.1.1.11"],
        ["SHA384-RSA", "1.2.840.113549.1.1.12"],
        ["SHA512-RSA", "1.2.840.113549.1.1.13"],
        ["SHA224-RSA", "1.2.840.113549.1.1.14"],
        ["SHA1-RSA", "1.2.840.113549.1.1.5"],
        ["ECDSA-P256", "1.2.840.10045.2.1"],
      ]);
      for (const [name, oid] of expected) {
        assert.strictEqual(
          oidsByName.get(name),
          oid,
          `${name} did not resolve to ${oid}`,
        );
      }
      assert.strictEqual(oidsByName.size, expected.size);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() skips an unknown name and says so", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-unmapped-"));
    const logged = [];
    const originalWarn = console.warn;
    try {
      writeFileSync(
        join(projectDir, "ciphers.js"),
        [
          "import crypto from 'node:crypto';",
          "const key = crypto.randomBytes(32);",
          "const iv = crypto.randomBytes(12);",
          "crypto.createCipheriv('sealed-box', key, iv);",
          "crypto.createHash('sha256');",
        ].join("\n"),
        "utf-8",
      );
      // The one-line summary of the run is written under DEBUG_MODE, which
      // the debug build of the module below turns on.
      const { collectSourceCryptoComponents: collect } = await esmock(
        "./cbomutils.js",
        {
          "../core/activity.js": { DEBUG_MODE: true },
        },
      );
      console.warn = (...args) => logged.push(args.join(" "));
      const { components } = await collect(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      console.warn = originalWarn;
      // A scanned string that is no known algorithm makes no component,
      // and the run says so.
      assert.deepStrictEqual(
        components.map((component) => component.name),
        ["SHA-256"],
      );
      const summary = logged.join("\n");
      assert.ok(
        summary.includes("sealed-box") && summary.includes("Skipped 1"),
        `the debug summary names the skipped algorithm: ${summary}`,
      );
    } finally {
      console.warn = originalWarn;
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() extracts algorithms from JS source", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-source-"));
    try {
      writeFileSync(
        join(projectDir, "index.js"),
        [
          "import { createHash, webcrypto } from 'node:crypto';",
          "import jwt from 'jsonwebtoken';",
          "const subtle = webcrypto.subtle;",
          "const digest = 'sha256';",
          "const signingAlgorithm = 'Ed25519';",
          "const profile = { name: 'AES-GCM', length: 256 };",
          "createHash(digest);",
          "subtle.generateKey(profile, true, ['encrypt']);",
          "jwt.sign({ sub: '123' }, 'secret', { algorithm: 'RS256' });",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const names = components.map((component) => component.name);
      const sha256Component = components.find(
        (component) => component.name === "SHA-256",
      );
      assert.ok(names.includes("SHA-256"));
      assert.ok(names.includes("AES-256-GCM"));
      assert.ok(names.includes("Ed25519"));
      assert.ok(names.includes("SHA256-RSA"));
      assert.ok(!names.includes("hmac"));
      assert.ok(sha256Component);
      assert.ok(Array.isArray(sha256Component.evidence.identity));
      assert.strictEqual(sha256Component.evidence.identity[0].field, "name");
      assert.strictEqual(
        sha256Component.evidence.identity[0].concludedValue,
        "SHA-256",
      );
      assert.ok(
        sha256Component.evidence.identity[0].methods.some(
          (method) => method.technique === "source-code-analysis",
        ),
      );
      assert.ok(
        sha256Component.evidence.occurrences.some(
          (occurrence) =>
            occurrence.location === "index.js" && occurrence.line === 7,
        ),
      );
      const sha256Occurrence = sha256Component.evidence.occurrences.find(
        (occurrence) =>
          occurrence.location === "index.js" && occurrence.line === 7,
      );
      assert.ok(sha256Occurrence);
      assert.match(sha256Occurrence.additionalContext, /primitive=hash/);
      assert.strictEqual(sha256Occurrence.symbol, "node:crypto.createHash");
      assert.strictEqual(sha256Occurrence.offset, undefined);
      assert.ok(
        components
          .filter(
            (component) =>
              component.cryptoProperties?.assetType === "algorithm",
          )
          .every((component) => component.cryptoProperties?.oid?.length),
      );
      assert.ok(
        components.some((component) =>
          component.properties.some(
            (property) =>
              property.name === "cdx:crypto:sourceType" &&
              property.value.startsWith("js-ast:"),
          ),
        ),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() records each occurrence's own operation (#5033, #5036)", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-ops-"));
    try {
      const { mkdirSync: mk } = await import("node:fs");
      mk(join(projectDir, "a"), { recursive: true });
      mk(join(projectDir, "b"), { recursive: true });
      writeFileSync(
        join(projectDir, "a", "sign.js"),
        [
          "import crypto from 'node:crypto';",
          "const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
          "const sig = crypto.sign(null, Buffer.from('x'), kp.privateKey);",
          "",
        ].join("\n"),
      );
      writeFileSync(
        join(projectDir, "b", "ecdh.js"),
        [
          "import crypto from 'node:crypto';",
          "const one = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
          "const two = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
          "const secret = crypto.diffieHellman({ privateKey: one.privateKey, publicKey: two.publicKey });",
          "",
        ].join("\n"),
      );
      writeFileSync(
        join(projectDir, "mac.js"),
        [
          "import crypto from 'node:crypto';",
          "const key = crypto.createSecretKey(Buffer.alloc(32));",
          "const tag = crypto.createHmac('sha256', key).update('data').digest();",
          "const ok = await crypto.webcrypto.subtle.verify({ name: 'HMAC', hash: 'SHA-256' }, key, tag, Buffer.from('data'));",
          "",
        ].join("\n"),
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const p256 = components.find((c) => c.name === "ECDH-P256");
      assert.ok(p256, components.map((c) => c.name).join(","));
      const contextAt = (file, line) =>
        p256.evidence.occurrences.find(
          (o) => o.location === file && o.line === line,
        )?.additionalContext;
      assert.match(contextAt("a/sign.js", 2) || "", /cryptoFunction=keygen/);
      assert.match(contextAt("b/ecdh.js", 4) || "", /cryptoFunction=keyderive/);
      const hmac = components.find((c) => c.name === "HMAC-SHA-256");
      assert.ok(hmac, components.map((c) => c.name).join(","));
      const functions =
        hmac.cryptoProperties.algorithmProperties.cryptoFunctions;
      assert.ok(functions.includes("tag"), functions.join(","));
      // At a 1.7 target tagver downgrades to tag at emission (#5036), with
      // the loss recorded on the component; the occurrence below still
      // names the verification. At specVersion 2.0 it is kept.
      assert.ok(
        !functions.includes("tagver"),
        `1.7 output must not carry the 2.0-only tagver: ${functions.join(",")}`,
      );
      assert.ok(
        hmac.properties.some(
          (prop) =>
            prop.name === "cdx:crypto:tagverDowngradedToTag" &&
            prop.value === "true",
        ),
        "the downgrade is recorded on the component",
      );
      const at20 = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 2.0,
      });
      const hmac20 = at20.components.find((c) => c.name === "HMAC-SHA-256");
      assert.ok(
        hmac20.cryptoProperties.algorithmProperties.cryptoFunctions.includes(
          "tagver",
        ),
        "at specVersion 2.0 the internal model keeps tagver",
      );
      const verifyOccurrence = hmac.evidence.occurrences.find(
        (o) => o.location === "mac.js" && o.line === 4,
      );
      assert.ok(
        verifyOccurrence,
        "the verify sighting keeps its occurrence (not folded away)",
      );
      assert.match(
        verifyOccurrence.additionalContext || "",
        /cryptoFunction=tagver/,
      );
      const tagOccurrence = hmac.evidence.occurrences.find(
        (o) => o.location === "mac.js" && o.line === 3,
      );
      assert.match(
        tagOccurrence?.additionalContext || "",
        /cryptoFunction=tag/,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() reads TLS versions and ciphers set in code (#4962)", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-tlscode-"));
    try {
      writeFileSync(
        join(projectDir, "server.js"),
        [
          "const tls = require('node:tls');",
          "const https = require('node:https');",
          "tls.createServer({ ecdhCurve: 'P-256:X25519', minVersion: 'TLSv1', ciphers: 'DES-CBC3-SHA' });",
          "https.request({ host: 'example.com', ecdhCurve: 'P-256', minVersion: 'TLSv1.1' });",
          "tls.createSecureContext({ ciphers: 'ECDHE-RSA-AES256-GCM-SHA384' });",
          "",
        ].join("\n"),
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const protocols = components.filter(
        (c) => c.cryptoProperties?.assetType === "protocol",
      );
      assert.strictEqual(protocols.length, 3, JSON.stringify(protocols));
      const [weakest, singleArg, secureCtx] = protocols;
      assert.strictEqual(
        weakest.cryptoProperties.protocolProperties.version,
        "1.0",
      );
      assert.deepStrictEqual(
        weakest.cryptoProperties.protocolProperties.cipherSuites.map(
          (s) => s.name,
        ),
        ["DES-CBC3-SHA"],
      );
      assert.ok(
        weakest.cryptoProperties.protocolProperties.relatedCryptographicAssets.some(
          (a) => a.ref.includes("3DES"),
        ),
      );
      const propOf = (c, name) =>
        c.properties.find((p) => p.name === name)?.value;
      assert.strictEqual(
        propOf(weakest, "cdx:crypto:tls:forwardSecrecy"),
        "false",
      );
      // The single-argument https.request options are read, not skipped.
      assert.strictEqual(
        singleArg.cryptoProperties.protocolProperties.version,
        "1.1",
      );
      assert.strictEqual(
        secureCtx.cryptoProperties.protocolProperties.version,
        undefined,
      );
      assert.strictEqual(
        propOf(secureCtx, "cdx:crypto:tls:forwardSecrecy"),
        "true",
      );
      // The ECDHE suite's cipher is a real algorithm component.
      assert.ok(
        components.some((c) => c.name === "AES-256-GCM"),
        components.map((c) => c.name).join(","),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectSourceCryptoComponents() keeps branch-derived evidence for dynamic crypto values", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-branches-"));
    try {
      writeFileSync(
        join(projectDir, "dynamic-branches.mjs"),
        [
          "import crypto, { createHash, webcrypto } from 'node:crypto';",
          "import jwt from 'jsonwebtoken';",
          "const subtle = webcrypto.subtle;",
          "const digestName = process.env.CDXGEN_TEST_DIGEST || 'sha384';",
          "const keyProfiles = globalThis.__legacyCipher",
          "  ? { active: { name: 'AES-CBC', length: 256 } }",
          "  : { active: { name: 'AES-GCM', length: 256 } };",
          "const signingAlgorithm = globalThis.__legacySignature ? 'RS256' : 'RS512';",
          "const jwtOptions = globalThis.__jwtOptions ?? { algorithm: signingAlgorithm };",
          "createHash(digestName);",
          "await subtle.generateKey(keyProfiles.active, true, ['encrypt', 'decrypt']);",
          "jwt.sign({ sub: '123' }, 'secret', jwtOptions);",
          "export function signPayload(payload, privateKey, alg) {",
          "  let hashAlg = null;",
          "  if (alg === 'RS256' || alg === 'RS512') {",
          "    hashAlg = alg.replace('RS', 'SHA');",
          "    return crypto.sign(hashAlg, Buffer.from(payload, 'utf8'), { key: privateKey });",
          "  }",
          "  if (alg !== 'RS384') {",
          "    return crypto.sign('SHA-224', Buffer.from(payload, 'utf8'), { key: privateKey });",
          "  } else {",
          "    hashAlg = alg.replace('RS', 'SHA');",
          "    return crypto.sign(hashAlg, Buffer.from(payload, 'utf8'), { key: privateKey });",
          "  }",
          "}",
          "export function signPayloadWithSwitch(payload, privateKey, alg) {",
          "  switch (alg) {",
          "    case 'RS256':",
          "    case 'RS512':",
          "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
          "    case 'RS384':",
          "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
          "    default:",
          "      return crypto.sign('SHA-224', Buffer.from(payload, 'utf8'), { key: privateKey });",
          "  }",
          "}",
          "export function signPayloadWithSwitchDefault(payload, privateKey) {",
          "  const alg = globalThis.__preferLegacy ? 'RS256' : 'RS384';",
          "  switch (alg) {",
          "    case 'RS256':",
          "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
          "    default:",
          "      return crypto.sign(alg.replace('RS', 'SHA'), Buffer.from(payload, 'utf8'), { key: privateKey });",
          "  }",
          "}",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const names = components.map((component) => component.name);
      const sha384Component = components.find(
        (component) => component.name === "SHA-384",
      );

      assert.ok(names.includes("SHA-384"));
      assert.ok(names.includes("SHA-224"));
      assert.ok(names.includes("SHA-256"));
      assert.ok(names.includes("SHA-512"));
      assert.ok(names.includes("AES-256-CBC"));
      assert.ok(names.includes("AES-256-GCM"));
      assert.ok(names.includes("SHA256-RSA"));
      assert.ok(names.includes("SHA512-RSA"));
      assert.ok(sha384Component);
      assert.ok(
        sha384Component.evidence.occurrences.some(
          (occurrence) =>
            occurrence.location === "dynamic-branches.mjs" &&
            occurrence.line === 10 &&
            occurrence.symbol === "node:crypto.createHash" &&
            occurrence.additionalContext?.includes("primitive=hash"),
        ),
      );
      assert.ok(
        sha384Component.properties.some(
          (property) =>
            property.name === "cdx:crypto:sourceLocation" &&
            property.value === "dynamic-branches.mjs:10:0",
        ),
      );
      assert.ok(
        sha384Component.properties.some(
          (property) =>
            property.name === "cdx:crypto:sourceType" &&
            property.value === "js-ast:node:crypto.sign",
        ),
      );
      assert.ok(
        sha384Component.evidence.occurrences.some(
          (occurrence) =>
            occurrence.location === "dynamic-branches.mjs" &&
            occurrence.symbol === "node:crypto.sign" &&
            occurrence.additionalContext?.includes("primitive=hash"),
        ),
      );
      assert.ok(
        components.some(
          (component) =>
            component.name === "SHA-256" &&
            component.properties.some(
              (property) =>
                property.name === "cdx:crypto:sourceType" &&
                property.value === "js-ast:node:crypto.sign",
            ) &&
            component.evidence.occurrences.some(
              (occurrence) =>
                occurrence.location === "dynamic-branches.mjs" &&
                occurrence.symbol === "node:crypto.sign" &&
                occurrence.additionalContext?.includes("primitive=hash"),
            ),
        ),
      );
      assert.ok(
        components.some(
          (component) =>
            component.name === "SHA-512" &&
            component.properties.some(
              (property) =>
                property.name === "cdx:crypto:sourceType" &&
                property.value === "js-ast:node:crypto.sign",
            ) &&
            component.evidence.occurrences.some(
              (occurrence) =>
                occurrence.location === "dynamic-branches.mjs" &&
                occurrence.line === 30 &&
                occurrence.symbol === "node:crypto.sign" &&
                occurrence.additionalContext?.includes("primitive=hash"),
            ),
        ),
      );
      assert.ok(
        components.some(
          (component) =>
            component.name === "SHA-384" &&
            component.evidence.occurrences.some(
              (occurrence) =>
                occurrence.location === "dynamic-branches.mjs" &&
                occurrence.symbol === "node:crypto.sign" &&
                occurrence.additionalContext?.includes("primitive=hash") &&
                occurrence.line > 30,
            ),
        ),
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("collectDosaiCryptoComponents() maps dosai algorithms to CBOM components with OIDs", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [
        {
          Id: "cas1",
          AssetType: "algorithm",
          Name: "SHA-256",
          Family: "hash",
          Strength: "strong",
          Location: {
            Path: "Program.cs",
            FileName: "Program.cs",
            LineNumber: 12,
            ColumnNumber: 9,
          },
          ReachableFromEntryPoint: true,
          EntryPointIds: ["ep1"],
        },
        {
          Id: "cas2",
          AssetType: "algorithm",
          Name: "UnknownCipher",
          Location: {
            Path: "Program.cs",
            FileName: "Program.cs",
            LineNumber: 20,
            ColumnNumber: 9,
          },
        },
      ],
      Operations: [
        {
          Id: "cop1",
          OperationType: "hash",
          Algorithm: "SHA-256",
          Location: {
            Path: "Program.cs",
            FileName: "Program.cs",
            LineNumber: 12,
            ColumnNumber: 9,
          },
        },
        {
          Id: "cop2",
          OperationType: "use",
          Algorithm: "SHA-2",
          Symbol: "SHA256.HashData",
          Location: {
            Path: "Program.vb",
            FileName: "Program.vb",
            LineNumber: 42,
            ColumnNumber: 22,
          },
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    assert.strictEqual(components.length, 1);
    assert.strictEqual(components[0].name, "SHA-256");
    assert.strictEqual(components[0].type, "cryptographic-asset");
    assert.strictEqual(components[0].cryptoProperties.assetType, "algorithm");
    assert.ok(components[0].cryptoProperties.oid);
    assert.ok(
      components[0].properties.some(
        (property) =>
          property.name === "cdx:crypto:sourceType" &&
          property.value === "dosai:operation",
      ),
    );
    assert.ok(
      !components[0].properties.some(
        (property) =>
          property.name === "cdx:crypto:sourceType" &&
          ["dosai", "js-ast:dosai"].includes(property.value),
      ),
    );
    assert.ok(
      components[0].evidence.occurrences.some(
        (occurrence) =>
          occurrence.location === "Program.cs" && occurrence.line === 12,
      ),
    );
    assert.ok(
      components[0].evidence.occurrences.some(
        (occurrence) =>
          occurrence.location === "Program.vb" && occurrence.line === 42,
      ),
    );
  });

  it("collectDosaiCryptoComponents() maps dosai 5.0.0 .NET 11 crypto assets to CBOM components", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [
        {
          Id: "cas-pq-sign",
          AssetType: "algorithm",
          Name: "ML-DSA",
          Family: "signature",
          Strength: "strong",
          Standard: "FIPS 204",
          Location: { Path: "Program.cs", LineNumber: 55, ColumnNumber: 23 },
        },
        {
          Id: "cas-x25519",
          AssetType: "algorithm",
          Name: "X25519",
          Family: "key-agreement",
          Strength: "strong",
          Standard: "RFC 7748",
          Location: { Path: "Program.cs", LineNumber: 62, ColumnNumber: 19 },
        },
        {
          Id: "cas-csprng",
          AssetType: "algorithm",
          Name: "CSPRNG",
          Family: "random",
          Strength: "strong",
          Location: { Path: "Program.cs", LineNumber: 60, ColumnNumber: 26 },
        },
      ],
      Operations: [
        {
          Id: "cop-pq-sign",
          OperationType: "sign",
          Algorithm: "ML-DSA",
          Symbol: "MLDsa",
          Code: "using var mldsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);",
          Location: { Path: "Program.cs", LineNumber: 55, ColumnNumber: 23 },
        },
        {
          Id: "cop-slh-dsa",
          OperationType: "sign",
          Algorithm: "SLH-DSA",
          Symbol: "SlhDsa",
          Code: "using var slh = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);",
          Location: { Path: "Program.cs", LineNumber: 63, ColumnNumber: 21 },
        },
        {
          Id: "cop-ml-kem",
          OperationType: "key-encapsulate",
          Algorithm: "ML-KEM",
          Symbol: "MLKem",
          Code: "using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);",
          Location: { Path: "Program.cs", LineNumber: 64, ColumnNumber: 19 },
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    const byName = new Map(components.map((c) => [c.name, c]));
    // CSPRNG and the generic AES Key Wrap family have no single OID and are
    // skipped; the generic ML-DSA asset has no parameter set of its own and
    // only the operation with a resolvable call-site context maps.
    assert.strictEqual(
      components.length,
      4,
      "unmapped families (CSPRNG, AES Key Wrap) must be skipped",
    );
    assert.ok(!byName.has("CSPRNG"));
    assert.ok(
      !byName.has("aes-key-wrap"),
      "AES Key Wrap must not reuse the 128-bit wrap OID",
    );
    const mlDsa = byName.get("ML-DSA-65");
    assert.ok(mlDsa, "ML-DSA-65 must be resolved from the call-site context");
    assert.strictEqual(mlDsa.cryptoProperties.assetType, "algorithm");
    assert.strictEqual(mlDsa.cryptoProperties.oid, "2.16.840.1.101.3.4.3.18");
    assert.strictEqual(
      mlDsa.cryptoProperties.algorithmProperties.algorithmFamily,
      "ML-DSA",
    );
    const slhDsa = byName.get("SLH-DSA-SHA2-128s");
    assert.ok(
      slhDsa,
      "SLH-DSA parameter set must be resolved from the context",
    );
    assert.strictEqual(slhDsa.cryptoProperties.oid, "2.16.840.1.101.3.4.3.20");
    const mlKem = byName.get("ML-KEM-768");
    assert.ok(mlKem, "ML-KEM-768 must be resolved from the call-site context");
    assert.strictEqual(mlKem.cryptoProperties.oid, "2.16.840.1.101.3.4.4.2");
    const x25519 = byName.get("x25519");
    assert.ok(x25519, "X25519 asset must map to a component");
    assert.strictEqual(x25519.cryptoProperties.oid, "1.3.101.110");
    assert.ok(
      x25519.properties.some(
        (property) =>
          property.name === "cdx:crypto:primitive" &&
          property.value === "key-agreement",
      ),
    );
  });

  it("collectDosaiCryptoComponents() gives the same shape when dosai reports nothing", async () => {
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto: () => undefined },
    });

    assert.deepStrictEqual(await collectDosaiCryptoComponents("/tmp/project"), {
      components: [],
      metadataProperties: [],
    });
  });

  it("collectDosaiCryptoComponents() skips post-quantum families whose context names no single parameter set", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [],
      Operations: [
        {
          Id: "cop-slh-dsa-bare",
          OperationType: "sign",
          Algorithm: "SLH-DSA",
          Symbol: "SlhDsa",
          // SHA2 and SHAKE have distinct OIDs, so the size alone resolves to none.
          Code: 'var alg = ResolveSignatureAlgorithm("SLH-DSA-192f");',
          Location: { Path: "Program.cs", LineNumber: 71, ColumnNumber: 15 },
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    assert.deepStrictEqual(components, []);
  });

  it("collectDosaiCryptoComponents() includes related-crypto-material from dosai Materials", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [],
      Operations: [
        {
          Id: "cop1",
          OperationType: "encrypt",
          Algorithm: "AES",
          DataFlowSliceIds: ["dfs1"],
          Location: {
            Path: "Crypto.cs",
            FileName: "Crypto.cs",
            LineNumber: 10,
            ColumnNumber: 9,
          },
          ReachableFromEntryPoint: true,
          EntryPointIds: ["ep1"],
        },
      ],
      Materials: [
        {
          Id: "mat1",
          Name: "StaticKey",
          MaterialType: "key-or-secret",
          Storage: "hardcoded",
          Fingerprint: "abc123",
          DataFlowSliceIds: ["dfs1"],
          Location: {
            Path: "Crypto.cs",
            FileName: "Crypto.cs",
            LineNumber: 5,
            ColumnNumber: 4,
          },
          ReachableFromEntryPoint: true,
          EntryPointIds: ["ep1"],
        },
        {
          Id: "mat2",
          Name: "StaticNonce",
          MaterialType: "iv-or-nonce",
          Storage: "hardcoded",
          DataFlowSliceIds: ["dfs1"],
          Location: {
            Path: "Crypto.cs",
            FileName: "Crypto.cs",
            LineNumber: 6,
            ColumnNumber: 4,
          },
          ReachableFromEntryPoint: false,
          EntryPointIds: [],
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    const materialComponents = components.filter(
      (component) =>
        component.cryptoProperties?.assetType === "related-crypto-material",
    );
    assert.strictEqual(materialComponents.length, 2);

    const keyComponent = materialComponents.find(
      (component) => component.name === "StaticKey",
    );
    assert.ok(keyComponent);
    assert.strictEqual(keyComponent.type, "cryptographic-asset");
    assert.strictEqual(
      keyComponent.cryptoProperties.relatedCryptoMaterialProperties.type,
      "secret-key",
    );
    assert.strictEqual(
      keyComponent.cryptoProperties.relatedCryptoMaterialProperties.id,
      "abc123",
    );
    assert.strictEqual(
      keyComponent.cryptoProperties.relatedCryptoMaterialProperties.state,
      undefined,
    );
    assert.ok(
      keyComponent.properties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:storage" &&
          property.value === "hardcoded",
      ),
    );
    assert.ok(
      keyComponent.properties.some(
        (property) =>
          property.name === "cdx:crypto:sourceType" &&
          property.value === "dosai:material",
      ),
    );
    assert.ok(
      keyComponent.properties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:dataFlowSliceIds" &&
          property.value === "dfs1",
      ),
    );

    const nonceComponent = materialComponents.find(
      (component) => component.name === "StaticNonce",
    );
    assert.ok(nonceComponent);
    assert.strictEqual(
      nonceComponent.cryptoProperties.relatedCryptoMaterialProperties.type,
      "initialization-vector",
    );
    assert.ok(
      !nonceComponent.cryptoProperties.relatedCryptoMaterialProperties.id,
    );
  });

  it("collectDosaiCryptoComponents() adds DataFlowSliceIds property for algorithm operations", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [],
      Operations: [
        {
          Id: "cop1",
          OperationType: "hash",
          Algorithm: "SHA-256",
          DataFlowSliceIds: ["dfs1", "dfs2"],
          Location: {
            Path: "Program.cs",
            FileName: "Program.cs",
            LineNumber: 12,
            ColumnNumber: 9,
          },
          ReachableFromEntryPoint: true,
          EntryPointIds: ["ep1"],
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    assert.strictEqual(components.length, 1);
    assert.ok(
      components[0].properties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:dataFlowSliceIds" &&
          property.value === "dfs1,dfs2",
      ),
    );
  });

  it("resolveFlowAlgorithmName() gives RSA and Diffie-Hellman the stated size", () => {
    for (const [name, sized] of [
      ["RSA", "RSA-1024"],
      ["dh", "FFDH-1024"],
      ["DH", "FFDH-1024"],
      ["DiffieHellman", "FFDH-1024"],
    ]) {
      assert.strictEqual(
        resolveFlowAlgorithmName(name, { asymmetricKeySize: 1024 })?.name,
        sized,
        name,
      );
    }
    assert.strictEqual(resolveFlowAlgorithmName("DH", {})?.name, "FFDH");
  });

  // #4921: a flow node's algorithm name is parsed whole, never text-matched
  // out of the joined flow. Each row is the issue's table.
  it("resolveFlowAlgorithmName() parses JCA transformations whole", () => {
    assert.strictEqual(
      resolveFlowAlgorithmName("AES/GCM/NoPadding", {
        symmetricKeySize: 256,
      })?.oid,
      "2.16.840.1.101.3.4.1.46", // aes256-GCM, not the bare aes arc
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("AES/GCM/NoPadding", {})?.oid,
      undefined, // unsized generic AES has no honest OID
    );
    const triple = resolveFlowAlgorithmName("DESede/CBC/PKCS5Padding", {});
    assert.strictEqual(triple?.oid, "1.2.840.113549.3.7"); // des-EDE3-CBC
    assert.strictEqual(triple?.mode, "cbc");
    assert.strictEqual(triple?.name, "3DES-CBC"); // canonical identity name
    assert.strictEqual(
      resolveFlowAlgorithmName("des-ede3-cbc", {})?.oid,
      "1.2.840.113549.3.7",
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("DESede", {})?.name,
      "3DES-CBC", // the JCA table's identity for DESede, never single DES
    );
    // The DESede spelling matrix (review H7): explicit modes never
    // contradict the identity's name.
    const ecb = resolveFlowAlgorithmName("DESede/ECB/PKCS5Padding", {});
    assert.strictEqual(ecb?.oid, "1.3.14.3.2.17"); // des-EDE (two-key ECB)
    assert.strictEqual(ecb?.mode, "ecb");
    assert.strictEqual(
      resolveFlowAlgorithmName("DES-EDE", {})?.oid,
      "1.3.14.3.2.17",
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("TripleDES", {})?.oid,
      "1.2.840.113549.3.7",
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("TripleDES", {})?.mode,
      undefined,
      "no CBC invented for a bare TripleDES",
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("SHA512/256withRSA", {})?.oid,
      "1.2.840.113549.1.1.16",
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", {})
        ?.oid,
      "1.2.840.113549.1.1.7", // id-RSAES-OAEP
    );
  });

  it("resolveFlowAlgorithmName() maps fused JCA and OpenSSL names to their sized entries", () => {
    assert.strictEqual(
      resolveFlowAlgorithmName("HmacSHA256", {})?.oid,
      "1.2.840.113549.2.9", // hmacWithSHA256, not hmacSHA (SHA-1)
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("PBKDF2WithHmacSHA256", {})?.tableName,
      "PBKDF2",
    );
    // The digest is the parameter set, and an unknown one names none.
    for (const [name, expected] of [
      ["PBKDF2WithHmacSHA1", "PBKDF2-SHA-1"],
      ["PBKDF2WithHmacSHA512/256", "PBKDF2-SHA-512/256"],
      ["PBKDF2WithHmacGOST3411", "PBKDF2"],
      ["PBKDF2", "PBKDF2"],
    ]) {
      const parsed = resolveFlowAlgorithmName(name, {});
      assert.strictEqual(parsed?.name, expected);
      assert.strictEqual(parsed?.oid, "1.2.840.113549.1.5.12");
      assert.strictEqual(parsed?.primitiveHint, "kdf");
    }
    assert.strictEqual(
      resolveFlowAlgorithmName("SHA256withRSA", {})?.oid,
      "1.2.840.113549.1.1.11", // sha256WithRSAEncryption, not rsaSignature
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("EVP_aes_128_ecb", {})?.oid,
      "2.16.840.1.101.3.4.1.1",
    );
    assert.strictEqual(resolveFlowAlgorithmName("EVP_md5", {})?.name, "MD5");
    assert.strictEqual(
      resolveFlowAlgorithmName("EVP_PKEY_X25519", {})?.oid,
      "1.3.101.110",
    );
    const rsa = resolveFlowAlgorithmName("RSA", { asymmetricKeySize: 2048 });
    assert.strictEqual(rsa?.oid, "1.2.840.113549.1.1.1"); // rsaEncryption
    assert.strictEqual(rsa?.parameterSetIdentifier, "2048");
    assert.strictEqual(
      resolveFlowAlgorithmName("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", {})
        ?.padding,
      "oaep",
    );
  });

  it("algorithmUsagesFromFlowNode() reads an unquoted hyphenated name whole", () => {
    const names = (code) =>
      algorithmUsagesFromFlowNode(code, {}).map((usage) => usage.name);
    assert.deepStrictEqual(names("ml-dsa-65"), ["ML-DSA-65"]);
    assert.deepStrictEqual(names("ML-DSA-87"), ["ML-DSA-87"]);
    assert.deepStrictEqual(names("slh-dsa-sha2-128s"), ["SLH-DSA-SHA2-128s"]);
    // A form the registry does not name is not the classical DSA either.
    assert.deepStrictEqual(names("ML-DSA"), []);
    assert.deepStrictEqual(names("HashML-DSA-65"), []);
    assert.deepStrictEqual(names("DSA"), ["DSA"]);
  });

  it("algorithmUsagesFromFlowNode() expands Fernet and reads HMAC constructors", () => {
    assert.deepStrictEqual(
      algorithmUsagesFromFlowNode("Fernet(k)", {}).map((a) => a.tableName),
      ["aes128-CBC", "hmacWithSHA256"],
    );
    assert.deepStrictEqual(
      algorithmUsagesFromFlowNode("hmac.HMAC(k, hashes.SHA256())", {}).map(
        (a) => a.tableName,
      ),
      ["hmacWithSHA256"],
    );
    assert.deepStrictEqual(
      algorithmUsagesFromFlowNode(
        "Cipher(algorithms.TripleDES(k), modes.CBC(iv))",
        { mode: "cbc" },
      ).map((a) => a.tableName),
      ["des-EDE3-CBC"],
    );
    // A bare generic AES with a mode but no size anywhere yields nothing.
    assert.deepStrictEqual(
      algorithmUsagesFromFlowNode("algorithms.AES(k)", { mode: "gcm" }),
      [],
    );
  });

  const usagesOf = (codes, index = 0, options = {}) =>
    algorithmUsagesFromFlowNode(
      codes[index],
      flowAlgorithmHints(codes),
      options,
    ).map((a) => ({
      name: a.name,
      oid: a.oid,
      mode: a.mode,
      padding: a.padding,
    }));

  it("applies a flow's mode and key size only to the family they belong to", () => {
    // modes.GCM is the cipher's mode, not the digest's.
    const pyFlow = [
      "digest = hashes.Hash(hashes.SHA256())",
      "Cipher(algorithms.AES256(key), modes.GCM(iv))",
    ];
    assert.deepStrictEqual(usagesOf(pyFlow, 0), [
      {
        name: "SHA-256",
        oid: "2.16.840.1.101.3.4.2.1",
        mode: undefined,
        padding: undefined,
      },
    ]);
    // A sized name without a mode of its own takes the flow's mode.
    assert.strictEqual(usagesOf(pyFlow, 1)[0]?.name, "AES-256-GCM");
    // KeyGenerator.init(256) sizes an AES key, never the RSA cipher.
    const javaFlow = [
      'KeyGenerator kg = KeyGenerator.getInstance("AES")',
      "kg.init(256)",
      'Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding")',
    ];
    assert.deepStrictEqual(flowAlgorithmHints(javaFlow), {
      symmetricKeySize: 256,
      asymmetricKeySize: undefined,
      mode: undefined,
      curve: undefined,
      keyPairAlgorithm: undefined,
    });
    assert.deepStrictEqual(usagesOf(javaFlow, 2), [
      {
        name: "RSA",
        oid: "1.2.840.113549.1.1.1",
        mode: undefined,
        padding: "pkcs1v15",
      },
    ]);
    // KeyPairGenerator.initialize(2048) sizes the RSA key.
    assert.strictEqual(
      usagesOf([
        'KeyPairGenerator.getInstance("RSA")',
        "kpg.initialize(2048)",
      ])[0]?.name,
      "RSA-2048",
    );
    // A name that states its mode keeps it, and MACs, KDFs and fixed-size
    // keys take no mode.
    const hints = { mode: "gcm", symmetricKeySize: 128 };
    for (const name of [
      "PBKDF2WithHmacSHA256",
      "HmacSHA256",
      "Ed25519",
      "SHA-256",
      "aes-256-cbc",
    ]) {
      const parsed = resolveFlowAlgorithmName(name, hints);
      assert.ok(parsed, name);
      assert.notStrictEqual(parsed.mode, "gcm", name);
    }
  });

  it("keeps padding but no mode on an asymmetric transformation", () => {
    const pkcs1 = resolveFlowAlgorithmName("RSA/ECB/PKCS1Padding", {});
    assert.strictEqual(pkcs1?.mode, undefined);
    assert.strictEqual(pkcs1?.padding, "pkcs1v15");
    assert.strictEqual(
      resolveFlowAlgorithmName("RSA/NONE/OAEPPadding", {})?.oid,
      "1.2.840.113549.1.1.7",
    );
  });

  it("resolves the ChaCha20-Poly1305, PKCS 1 SHA-1 and remaining name forms", () => {
    for (const name of ["chacha20-poly1305", "EVP_chacha20_poly1305"]) {
      assert.strictEqual(
        resolveFlowAlgorithmName(name, {})?.oid,
        "1.2.840.113549.1.9.16.3.18",
        name,
      );
    }
    // One SHA-1 RSA signature identity across JCA, JS and certificates.
    assert.strictEqual(
      resolveFlowAlgorithmName("SHA1withRSA", {})?.oid,
      "1.2.840.113549.1.1.5",
    );
    const sized = [
      ["AES_256/GCM/NoPadding", "AES-256-GCM"],
      ["AES_128/CBC/PKCS5Padding", "AES-128-CBC"],
      ["SHA256withRSA/PSS", "RSASSA-PSS"],
      ["ecdsa-with-SHA256", "ECDSA-SHA256"],
    ];
    for (const [name, expected] of sized) {
      assert.strictEqual(resolveFlowAlgorithmName(name, {})?.name, expected);
    }
    // No exact OID: CFB8 is not the CFB128 entry, KW is no GCM, EdDSA names
    // no curve, and bare SM4 states no mode.
    const wide = { symmetricKeySize: 256, mode: "gcm" };
    assert.strictEqual(
      resolveFlowAlgorithmName("AES/CFB8/NoPadding", wide),
      undefined,
    );
    assert.strictEqual(
      resolveFlowAlgorithmName("AES/KW/NoPadding", wide)?.oid,
      "2.16.840.1.101.3.4.1.45",
    );
    assert.strictEqual(resolveFlowAlgorithmName("EdDSA", {}), undefined);
    assert.strictEqual(resolveFlowAlgorithmName("sm4", {}), undefined);
  });

  it("reads the Triple DES spellings with the mode each implies", () => {
    const of = (name, hints = {}) => {
      const parsed = resolveFlowAlgorithmName(name, hints);
      return parsed ? [parsed.oid, parsed.mode] : undefined;
    };
    // OpenSSL names without a mode are ECB.
    assert.deepStrictEqual(of("des-ede3"), ["1.3.14.3.2.17", "ecb"]);
    assert.deepStrictEqual(of("des-ede", { mode: "cbc" }), [
      "1.3.14.3.2.17",
      "ecb",
    ]);
    // Two-key CBC has no OID of its own: it keeps the des-EDE identity and
    // its CBC mode rather than the three-key des-EDE3-CBC one.
    assert.deepStrictEqual(of("des-ede-cbc"), ["1.3.14.3.2.17", "cbc"]);
    assert.deepStrictEqual(usagesOf(["c = DES3.new(key, DES3.MODE_ECB)"]), [
      {
        name: "des-EDE",
        oid: "1.3.14.3.2.17",
        mode: "ecb",
        padding: undefined,
      },
    ]);
  });

  it("reads the identifiers of a node beside its literals", () => {
    assert.deepStrictEqual(
      usagesOf([
        'kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"salt", iterations=1)',
      ]).map((a) => a.name),
      ["PBKDF2"],
    );
    assert.deepStrictEqual(
      usagesOf(['h = hmac.new(b"key", msg, hashlib.sha256)']).map(
        (a) => a.name,
      ),
      ["HMAC-SHA-256"],
    );
  });

  it("drops the unsized EC key a curve-qualified one of the same node names", () => {
    assert.deepStrictEqual(
      usagesOf(["priv = ec.generate_private_key(ec.SECP384R1())"]).map(
        (a) => a.name,
      ),
      ["ECDSA-P384"],
    );
  });

  it("needs a call context for short names in a flow without a tagged node", () => {
    const strict = { requireCallContext: true };
    for (const code of [
      "ec = load(); return ec.size",
      "if (des) { return idea }",
      "x = sha + md2",
    ]) {
      assert.deepStrictEqual(usagesOf([code], 0, strict), [], code);
    }
    assert.deepStrictEqual(
      usagesOf(["h = hashlib.md5(data)"], 0, strict).map((a) => a.name),
      ["MD5"],
    );
    // A literal is always a candidate.
    assert.deepStrictEqual(
      usagesOf(['Cipher.getInstance("DES")'], 0, strict).map((a) => a.name),
      ["DES"],
    );
  });
});
describe("collectSourceCryptoComponents() primitives from the algorithm", () => {
  const primitivesDir = fileURLToPath(
    new URL("../../test/data/cbom-js-primitives", import.meta.url),
  );
  const collect = async (dir, options = {}) =>
    collectSourceCryptoComponents(join(primitivesDir, dir), {
      specVersion: 1.7,
      ...options,
    });
  const byName = (components, name) =>
    components.filter((component) => component.name === name);
  const propsOf = (component, propertyName) =>
    (component.properties || [])
      .filter((property) => property.name === propertyName)
      .map((property) => property.value);

  it("gives the reporter's algorithms the primitive the identity decides", async () => {
    const { components } = await collect(".");
    const cases = [
      // ECDH-ES in a JWE header derives the content key, like the WebCrypto
      // and node ECDH calls of the issue-4917 files.
      ["ECDH", "key-agree", ["keyderive"]],
      ["ECDH-P256", "key-agree", ["keyderive", "keygen"]],
      ["x25519", "key-agree", ["keygen", "keyderive"]],
      ["hkdfWithSha256", "kdf", ["keyderive"]],
      // tag from createHmac/jwtSign construction sites; the jwtVerify HS256
      // sighting is tagver internally and downgrades to tag at this 1.7
      // emission (#5036), so the union reads ["tag"] here.
      ["HMAC-SHA-256", "mac", ["tag"]],
      // d-jwt-hmac tags with HS384; the WebCrypto HMAC key adds keygen and
      // the sign its usages array asks for.
      ["HMAC-SHA-384", "mac", ["keygen", "tag"]],
      ["ECDSA-SHA256", "signature", ["sign"]],
      ["HMAC-SHA3-256", "mac", ["tag"]],
      ["SHA3-256", "hash", []],
      // encrypt from createCipheriv and the derived key's usages; the merged
      // corpus adds the decrypt of createDecipheriv.
      ["AES-256-GCM", "ae", ["decrypt", "encrypt"]],
      ["ChaCha20-Poly1305", "ae", ["encrypt"]],
      ["AES-256-CBC", "block-cipher", ["encrypt"]],
      ["Ed25519", "signature", ["keygen"]],
      // p-subtle-pqc generates an ML-DSA key with sign and verify usages.
      ["ML-DSA-65", "signature", ["keygen", "sign", "verify"]],
      // p-subtle-pqc encapsulates and decapsulates with the generated key.
      ["ML-KEM-768", "kem", ["encapsulate", "decapsulate", "keygen"]],
      // The raw RSA and EC keygen calls land on the canonical key
      // components RSA-<bits> and ECDSA-<curve> since the identity function.
      ["RSA-3072", undefined, ["keygen"]],
      ["ECDSA-P256", undefined, ["keygen"]],

      ["SHA-512", "hash", []],
    ];
    for (const [name, primitive, cryptoFunctions] of cases) {
      const matches = byName(components, name);
      assert.ok(matches.length, `component ${name} is emitted`);
      // A name can be two components when a parameter set differs; the
      // primitive agrees across them and the operations union.
      const operations = new Set();
      for (const component of matches) {
        assert.strictEqual(
          component.cryptoProperties.algorithmProperties?.primitive,
          primitive,
          `${name} primitive`,
        );
        for (const fn of component.cryptoProperties.algorithmProperties
          ?.cryptoFunctions || []) {
          operations.add(fn);
        }
      }
      assert.deepStrictEqual(
        [...operations].sort(),
        [...cryptoFunctions].sort(),
        `${name} cryptoFunctions`,
      );
    }
  });

  it("links an HMAC key to the construction and shares RSA-OAEP's parameters", async () => {
    const { components } = await collect(".");
    const hmacKey = components.find(
      (component) =>
        component["bom-ref"] ===
        "crypto/related-crypto-material/secret-key/js:f-hmac.js:5:9",
    );
    assert.deepStrictEqual(
      hmacKey.cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets.map(
        (asset) => asset.ref,
      ),
      ["crypto/algorithm/HMAC-SHA3-256@2.16.840.1.101.3.4.2.14"],
    );
    // The encrypt use of the WebCrypto RSA-OAEP key lands on the key's
    // RSA-3072 component.
    assert.deepStrictEqual(
      byName(components, "RSA-OAEP-3072")
        .filter((component) =>
          propsOf(component, "cdx:crypto:sourceLocation").includes(
            "p-subtle-pqc.js:25:9",
          ),
        )
        .map((component) => component["bom-ref"]),
      ["crypto/algorithm/RSA-OAEP-3072@1.2.840.113549.1.1.7-3072"],
    );
    // One spelling per OID: the Ed25519 components are all the canonical
    // name, none the lower-case alias.
    assert.deepStrictEqual(byName(components, "ed25519"), []);
  });

  it("reads JOSE defaults only from the JOSE libraries", async () => {
    const { components } = await collect(".");
    // WebCrypto RSA-OAEP takes its digest from the key (SHA-256 here), not
    // the SHA-1 default of the JOSE RSA-OAEP name.
    assert.deepStrictEqual(byName(components, "SHA-1"), []);
    // generateKey for ML-DSA yields a pair even when one half is unused.
    const halves = components
      .filter((component) =>
        component["bom-ref"]?.endsWith("/js:p-subtle-pqc.js:10:21"),
      )
      .map(
        (component) =>
          component.cryptoProperties.relatedCryptoMaterialProperties.type,
      )
      .sort();
    assert.deepStrictEqual(halves, ["private-key", "public-key"]);
  });

  it("writes the cipher mode and no sha3-256 MAC", async () => {
    const { components } = await collect(".");
    const gcm = byName(components, "AES-256-GCM")[0];
    assert.strictEqual(gcm.cryptoProperties.algorithmProperties.mode, "gcm");
    const cbc = byName(components, "AES-256-CBC")[0];
    assert.strictEqual(cbc.cryptoProperties.algorithmProperties.mode, "cbc");
    const ecb = byName(components, "AES-128-ECB")[0];
    assert.strictEqual(ecb.cryptoProperties.algorithmProperties.mode, "ecb");
    // createHmac('sha3-256') is the id-hmacWithSHA3-256 MAC plus the sha3-256
    // hash; sha3-256 itself never becomes a MAC.
    for (const component of byName(components, "SHA3-256")) {
      assert.strictEqual(
        component.cryptoProperties.algorithmProperties?.primitive,
        "hash",
      );
      assert.ok(
        !component.cryptoProperties.algorithmProperties?.cryptoFunctions,
        "a bare digest takes no operation",
      );
    }
    assert.ok(
      !byName(components, "A128CBC-HS256").length,
      "the composite JWE enc is recorded through its parts",
    );
    const rJoseCbc = byName(components, "AES-128-CBC").find((component) =>
      propsOf(component, "cdx:crypto:sourceLocation").some((location) =>
        location.startsWith("r-jose.mjs"),
      ),
    );
    assert.ok(
      rJoseCbc,
      "A128CBC-HS256 records the AES-128-CBC part at the size the label states",
    );
    assert.deepStrictEqual(
      propsOf(rJoseCbc, "cdx:crypto:composite"),
      ["A128CBC-HS256"],
      "the CBC part names the composite that authenticates it",
    );
    assert.ok(
      byName(components, "HMAC-SHA-256").some((component) =>
        propsOf(component, "cdx:crypto:sourceLocation").some((location) =>
          location.startsWith("r-jose.mjs"),
        ),
      ),
      "A128CBC-HS256 records the HMAC-SHA-256 part it authenticates with",
    );
  });

  it("records the per-usage primitive so a digest is never a MAC", async () => {
    const { components } = await collect(".");
    for (const component of byName(components, "SHA-256")) {
      for (const primitive of propsOf(component, "cdx:crypto:primitive")) {
        assert.strictEqual(primitive, "hash");
      }
    }
    const signDigest = byName(components, "SHA-512")[0];
    assert.ok(signDigest);
    assert.deepStrictEqual(
      propsOf(signDigest, "cdx:crypto:primitive"),
      ["hash"],
      "the digest of crypto.sign('sha512', ..) is a hash",
    );
  });

  it("resolves to the same components whatever order the files sort in", async () => {
    const { components: orderA } = await collect("order-a");
    const { components: orderB } = await collect("order-b");
    // The two trees hold the same calls under different file names, so the
    // per-file lists (properties, occurrences) are compared as multisets.
    const sortedBySerialization = (items) =>
      items
        ?.map((item) => JSON.stringify(item))
        .sort()
        .map((item) => JSON.parse(item));
    const canonical = (components, dirName) =>
      components
        .map((component) => {
          const normalized = JSON.parse(
            JSON.stringify(component)
              // A path joined on Windows has an escaped backslash.
              .replace(new RegExp(`${dirName}(?:/|\\\\\\\\)`, "g"), "DIR/")
              .replace(/[a-f]-[a-z0-9-]*\.js/g, "CALLS.js"),
          );
          normalized.properties = sortedBySerialization(normalized.properties);
          if (normalized.evidence?.occurrences) {
            normalized.evidence.occurrences = sortedBySerialization(
              normalized.evidence.occurrences,
            );
          }
          return JSON.stringify(normalized);
        })
        .sort();
    assert.deepStrictEqual(
      canonical(orderA, "order-a"),
      canonical(orderB, "order-b"),
      "the six calls of order-a and order-b give the same components",
    );
    const sha256 = byName(orderA, "SHA-256")[0];
    assert.strictEqual(
      sha256.cryptoProperties.algorithmProperties.primitive,
      "hash",
    );
    const hmac = byName(orderA, "HMAC-SHA-256")[0];
    assert.strictEqual(
      hmac.cryptoProperties.algorithmProperties.primitive,
      "mac",
    );
    const pbkdf2 = byName(orderA, "PBKDF2-SHA-256")[0];
    assert.strictEqual(
      pbkdf2.cryptoProperties.algorithmProperties.primitive,
      "kdf",
    );
    const x25519 = byName(orderA, "x25519")[0];
    assert.strictEqual(
      x25519.cryptoProperties.algorithmProperties.primitive,
      "key-agree",
    );
  });
});

describe("collectSourceCryptoComponents() key components", () => {
  const keysDir = fileURLToPath(
    new URL("../../test/data/cbom-js-keys", import.meta.url),
  );
  const collect = async (options = {}) =>
    collectSourceCryptoComponents(keysDir, {
      specVersion: 1.7,
      ...options,
    });
  const byName = (components, name) =>
    components.filter((component) => component.name === name);
  const keyComponents = (components) =>
    components.filter(
      (component) =>
        component.cryptoProperties?.assetType === "related-crypto-material",
    );
  const prop = (component, propertyName) =>
    (component.properties || []).find(
      (property) => property.name === propertyName,
    )?.value;
  const propsOf = (component, propertyName) =>
    (component.properties || [])
      .filter((property) => property.name === propertyName)
      .map((property) => property.value);
  const byRef = (components, ref) =>
    keyComponents(components).find((component) => component["bom-ref"] === ref);
  const relatedRefs = (component) =>
    (
      component.cryptoProperties.relatedCryptoMaterialProperties
        .relatedCryptographicAssets || []
    ).map((asset) => asset.ref);

  it("emits one component per site and material type", async () => {
    const { components } = await collect();
    // generate.js and load.js are two sites, each pair private and public.
    assert.ok(
      byRef(
        components,
        "crypto/related-crypto-material/private-key/js:generate.js:6:2",
      ),
    );
    assert.ok(
      byRef(
        components,
        "crypto/related-crypto-material/public-key/js:generate.js:6:2",
      ),
    );
    const loadKey = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:load.js:9:2",
    );
    assert.ok(loadKey);
    const material = loadKey.cryptoProperties.relatedCryptoMaterialProperties;
    assert.strictEqual(material.type, "private-key");
    assert.deepStrictEqual(propsOf(loadKey, "cdx:crypto:keyOrigin"), ["file"]);
    assert.strictEqual(
      prop(loadKey, "cdx:crypto:keyOriginLocation"),
      "load.js:5:19",
    );
    assert.strictEqual(
      prop(loadKey, "cdx:crypto:keyPath"),
      "/etc/app/ecdh.key",
    );
    // one-call.js adds an x25519 usage with keyderive
    const x25519 = byName(components, "x25519").find((component) =>
      propsOf(component, "cdx:crypto:sourceLocation").includes(
        "one-call.js:7:9",
      ),
    );
    assert.ok(x25519, "the diffieHellman use lands on X25519");
    assert.ok(
      x25519.cryptoProperties.algorithmProperties.cryptoFunctions.includes(
        "keyderive",
      ),
    );
    // kem.js adds ml-kem-768 usages with encapsulate and decapsulate
    const mlKem = byName(components, "ML-KEM-768")[0];
    assert.deepStrictEqual(
      mlKem.cryptoProperties.algorithmProperties.cryptoFunctions,
      ["keygen", "encapsulate", "decapsulate"],
    );
    // sign.js links the RSA private key to rsaEncryption and the scheme
    const signKey = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:sign.js:5:16",
    );
    assert.ok(signKey);
    const signRefs = relatedRefs(signKey);
    assert.ok(
      signRefs.some((ref) => ref.startsWith("crypto/algorithm/RSA-")),
      "the RSA key links its canonical key component",
    );
    assert.ok(
      signRefs.some((ref) => ref.startsWith("crypto/algorithm/SHA256-RSA@")),
    );
    assert.ok(
      signRefs.includes(
        "crypto/related-crypto-material/public-key/js:sign.js:5:16",
      ),
    );
  });

  it("links each key to the components its uses landed on", async () => {
    const { components } = await collect();
    const algorithmRefs = (ref) =>
      relatedRefs(byRef(components, ref))
        .filter((related) => related.startsWith("crypto/algorithm/"))
        .map((related) => related.replace(/^crypto\/algorithm\//, ""));
    // An EC key links the ECDSA scheme it signs with.
    assert.deepStrictEqual(
      algorithmRefs(
        "crypto/related-crypto-material/private-key/js:k05-ec-size.js:4:13",
      ),
      ["EC-P256@1.2.840.10045.2.1-P256", "ECDSA-SHA256@1.2.840.10045.4.3.2"],
    );
    // createECDH plus generateKeys links the curve's ECDH component.
    assert.deepStrictEqual(
      algorithmRefs(
        "crypto/related-crypto-material/private-key/js:generate.js:6:2",
      ),
      ["ECDH-P256@1.3.132.1.12-P256"],
    );
    // Every linked component exists, and a key never lacks an origin.
    const refs = new Set(components.map((component) => component["bom-ref"]));
    for (const component of keyComponents(components)) {
      for (const related of relatedRefs(component)) {
        assert.ok(refs.has(related), `${related} exists`);
      }
      assert.ok(propsOf(component, "cdx:crypto:keyOrigin").length);
    }
  });

  it("emits both halves for every generated key pair", async () => {
    const { components } = await collect();
    for (const site of ["k12-jose-keys.mjs:15:9", "k09-webcrypto.mjs:13:9"]) {
      for (const half of ["private-key", "public-key"]) {
        assert.ok(
          byRef(
            components,
            `crypto/related-crypto-material/${half}/js:${site}`,
          ),
          `${half} at ${site}`,
        );
      }
    }
  });

  it("decides the imported half from the format and the algorithm", async () => {
    const { components } = await collect();
    const typeAt = (site) =>
      keyComponents(components)
        .filter((component) => component["bom-ref"].endsWith(`/js:${site}`))
        .map(
          (component) =>
            component.cryptoProperties.relatedCryptoMaterialProperties.type,
        )
        .sort();
    // A raw import is the public key of Ed25519 and the secret of AES.
    assert.deepStrictEqual(typeAt("k13-import-formats.mjs:5:9"), [
      "public-key",
    ]);
    assert.deepStrictEqual(typeAt("k13-import-formats.mjs:9:9"), [
      "secret-key",
    ]);
    // A JWK may hold either half of an ES256 pair.
    assert.deepStrictEqual(typeAt("k13-import-formats.mjs:13:9"), ["key"]);
    assert.deepStrictEqual(typeAt("k13-import-formats.mjs:17:9"), [
      "public-key",
    ]);
  });

  it("states the size of RSA keys and never of EC keys", async () => {
    const { components } = await collect();
    const rsaKey = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:k04-callback.js:5:2",
    );
    assert.strictEqual(
      rsaKey.cryptoProperties.relatedCryptoMaterialProperties.size,
      1024,
    );
    for (const location of [
      "k05-ec-size.js:4:13",
      "k03-destructure.js:4:34",
      "k06-memo.js:7:13",
    ]) {
      const component = byRef(
        components,
        `crypto/related-crypto-material/private-key/js:${location}`,
      );
      assert.ok(component, `${location} key exists`);
      assert.strictEqual(
        component.cryptoProperties.relatedCryptoMaterialProperties.size,
        undefined,
        `no size on ${location}`,
      );
    }
    const derived = byRef(
      components,
      "crypto/related-crypto-material/secret-key/js:k09-webcrypto.mjs:18:9",
    );
    assert.strictEqual(
      derived.cryptoProperties.relatedCryptoMaterialProperties.size,
      256,
    );
  });

  it("records origins, scope and formats", async () => {
    const { components } = await collect();
    const envKey = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:k01-env.js:4:19",
    );
    assert.deepStrictEqual(propsOf(envKey, "cdx:crypto:keyOrigin"), [
      "environment",
    ]);
    assert.strictEqual(
      prop(envKey, "cdx:crypto:keyEnvironmentVariable"),
      "SIGNING_KEY_PEM",
    );
    assert.ok(
      !envKey.cryptoProperties.relatedCryptoMaterialProperties
        .relatedCryptographicAssets,
      "a PEM of unknown content links no algorithm",
    );
    const imported = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:k09-webcrypto.mjs:9:9",
    );
    assert.strictEqual(
      imported.cryptoProperties.relatedCryptoMaterialProperties.format,
      "PKCS8",
    );
    assert.deepStrictEqual(propsOf(imported, "cdx:crypto:keyOrigin"), ["file"]);
    assert.strictEqual(
      prop(imported, "cdx:crypto:keyOriginLocation"),
      "k09-webcrypto.mjs:8:14",
    );
    const memo = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:k06-memo.js:7:13",
    );
    assert.strictEqual(prop(memo, "cdx:crypto:keyScope"), "module");
    const reassigned = byRef(
      components,
      "crypto/related-crypto-material/private-key/js:k08-reassigned.js:6:8",
    );
    assert.deepStrictEqual(propsOf(reassigned, "cdx:crypto:keyOrigin"), [
      "environment",
    ]);
  });

  it("links a key used in another module through one relative import", async () => {
    const { components } = await collect();
    const importedKey = keyComponents(components).find((component) =>
      component.name.startsWith("private-key@lib/keys.js"),
    );
    assert.ok(importedKey, "the key site lives in lib/keys.js");
    const refs = relatedRefs(importedKey);
    assert.ok(
      refs.some((ref) => ref.startsWith("crypto/algorithm/ECDSA-SHA256@")),
      "the ES256 use in k10-cross-file.js links the imported key",
    );
    const scheme = byName(components, "ECDSA-SHA256").find((component) =>
      propsOf(component, "cdx:crypto:sourceLocation").includes(
        "k10-cross-file.js:5:9",
      ),
    );
    assert.ok(scheme, "the use itself is a usage of the scheme");
  });

  it("never writes a secret into the BOM or the log", async () => {
    const outputWrites = [];
    const originalWarn = console.warn;
    const originalLog = console.log;
    const originalError = console.error;
    console.warn = (...args) => outputWrites.push(args.join(" "));
    console.log = (...args) => outputWrites.push(args.join(" "));
    console.error = (...args) => outputWrites.push(args.join(" "));
    let components;
    try {
      ({ components } = await collect({ deep: true }));
    } finally {
      console.warn = originalWarn;
      console.log = originalLog;
      console.error = originalError;
    }
    const serialized = JSON.stringify(components) + outputWrites.join("\n");
    for (const secret of [
      "do-not-ship-this-secret-4918",
      "another-inline-secret-4918",
      "jose-inline-secret-4918",
    ]) {
      assert.ok(
        !serialized.includes(secret),
        "no literal secret appears anywhere in the output",
      );
    }
    const literalKeys = keyComponents(components).filter((component) =>
      propsOf(component, "cdx:crypto:keyOrigin").includes("literal"),
    );
    assert.ok(literalKeys.length >= 3, "the literal secrets become keys");
    for (const key of literalKeys) {
      assert.ok(
        relatedRefs(key).some((ref) =>
          ref.startsWith("crypto/algorithm/HMAC-SHA-256@"),
        ),
        "a literal secret links to the HMAC it authenticates with",
      );
    }
  });
});

describe("cbom-js-rsa corpus expectations", () => {
  const corpusDir = join(
    fileURLToPath(new URL(".", import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "cbom-js-rsa",
  );
  const scannedFolders = new Map();
  const scanFolder = async (folder) => {
    if (!scannedFolders.has(folder)) {
      scannedFolders.set(
        folder,
        (
          await collectSourceCryptoComponents(join(corpusDir, folder), {
            specVersion: 1.7,
          })
        ).components,
      );
    }
    return scannedFolders.get(folder);
  };
  const locationsOf = (component) =>
    (component.properties || [])
      .filter((property) => property.name === "cdx:crypto:sourceLocation")
      .map((property) => property.value);
  // The algorithm component that carries a place. Places are relative to
  // the scanned folder, and key material at the same line is skipped: the
  // expectations are about the algorithm entries.
  const atPlace = (components, place) =>
    components.find(
      (component) =>
        component.cryptoProperties?.assetType === "algorithm" &&
        locationsOf(component).some((location) => location.startsWith(place)),
    );
  const named = (components, name) =>
    components.filter((component) => component.name === name);
  const propsOf = (component, name) =>
    (component.properties || [])
      .filter((property) => property.name === name)
      .map((property) => property.value);
  const structured = (component, field) =>
    component.cryptoProperties?.algorithmProperties?.[field];
  const relatedRefs = (component) =>
    (
      component.cryptoProperties?.relatedCryptoMaterialProperties
        ?.relatedCryptographicAssets || []
    ).map((asset) => asset.ref);
  const refWithName = (refs, algorithmName) =>
    refs.find((ref) =>
      ref.startsWith(`crypto/algorithm/${encodeURIComponent(algorithmName)}@`),
    );
  const placeOf = (place) => place.replace(/^.*?\//, "");

  // One row of the expectations table: the component that holds the place,
  // the operations its cryptoFunctions carry, the structured padding, and
  // the padding a usage at the place states.
  const assertPlace = (components, place, expectation) => {
    const relative = placeOf(place);
    // A place can carry more than one entry (a scheme and the hash it was
    // resolved with), so the row names the entry it wants.
    const component = named(components, expectation.name).find((candidate) =>
      locationsOf(candidate).some((location) => location.startsWith(relative)),
    );
    assert.ok(component, `no component carries the location ${place}`);
    assert.strictEqual(
      component.name,
      expectation.name,
      `${place}: the entry is ${component.name}, expected ${expectation.name}`,
    );
    if (expectation.primitive) {
      assert.strictEqual(
        structured(component, "primitive"),
        expectation.primitive,
        `${place}: the primitive`,
      );
    }
    if (expectation.cryptoFunctions) {
      const componentFunctions = structured(component, "cryptoFunctions") || [];
      for (const expectedFunction of expectation.cryptoFunctions) {
        assert.ok(
          componentFunctions.includes(expectedFunction),
          `${place}: the cryptoFunctions ${JSON.stringify(componentFunctions)} carry no ${expectedFunction}`,
        );
      }
    }
    if (expectation.padding !== undefined) {
      assert.strictEqual(
        structured(component, "padding") ?? null,
        expectation.padding,
        `${place}: the structured padding`,
      );
    }
    if (expectation.perUsagePadding) {
      assert.ok(
        propsOf(component, "cdx:crypto:padding").includes(
          expectation.perUsagePadding,
        ),
        `${place}: the usage padding`,
      );
    }
    return component;
  };
  const assertNotAtPlace = (components, place, algorithmName) => {
    const relative = placeOf(place);
    const component = named(components, algorithmName).find((candidate) =>
      locationsOf(candidate).some((location) => location.startsWith(relative)),
    );
    assert.ok(
      !component,
      `${place}: ${algorithmName} is recorded for this call`,
    );
  };
  const assertHashAtPlace = async (folder, place, hashName, sourceSuffix) => {
    const components = await scanFolder(folder);
    const relative = placeOf(place);
    const hashComponent = named(components, hashName).find((candidate) =>
      locationsOf(candidate).some((location) => location.startsWith(relative)),
    );
    assert.ok(
      hashComponent,
      `${place}: no ${hashName} entry carries the location`,
    );
    if (sourceSuffix) {
      assert.ok(
        propsOf(hashComponent, "cdx:crypto:sourceType").some((source) =>
          source.endsWith(sourceSuffix),
        ),
        `${place}: the ${hashName} entry comes from ${sourceSuffix}`,
      );
    }
    return hashComponent;
  };
  const assertKeyLinks = (components, keyName, algorithmName) => {
    const key = components.find((candidate) => candidate.name === keyName);
    assert.ok(key, `no key component named ${keyName}`);
    const refs = relatedRefs(key);
    assert.ok(
      refWithName(refs, algorithmName),
      `${keyName} links to no ${algorithmName} (has: ${refs.join(", ")})`,
    );
  };
  const assertKeyNotLinked = (components, keyName, algorithmName) => {
    const key = components.find((candidate) => candidate.name === keyName);
    assert.ok(key, `no key component named ${keyName}`);
    assert.ok(
      !refWithName(relatedRefs(key), algorithmName),
      `${keyName} links to ${algorithmName}`,
    );
  };

  it("encryption/: the key argument alone says RSA with the OAEP default", async () => {
    const components = await scanFolder("encryption");
    assertPlace(components, "encryption/b-key.js:5", {
      name: "RSA-OAEP",
      primitive: "pke",
      cryptoFunctions: ["encrypt"],
      padding: "oaep",
    });
    await assertHashAtPlace(
      "encryption",
      "encryption/b-key.js:5",
      "SHA-1",
      "node:crypto.publicEncrypt:hash:default",
    );
    assertPlace(components, "encryption/c-decrypt-key.js:5", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    assertPlace(components, "encryption/d-options-name.js:6", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace(
      "encryption",
      "encryption/d-options-name.js:6",
      "SHA-256",
    );
    assertNotAtPlace(components, "encryption/d-options-name.js:6", "SHA-1");
    assertPlace(components, "encryption/e-own-key.js:6", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    assertKeyLinks(components, "public-key@e-own-key.js:5:36", "RSA-OAEP");
    assertPlace(components, "encryption/f-own-key-options.js:6", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    assertPlace(components, "encryption/g-no-padding.js:5", {
      name: "RSA",
      cryptoFunctions: ["encrypt"],
      padding: "raw",
      perUsagePadding: "raw",
    });
    assertNotAtPlace(components, "encryption/g-no-padding.js:5", "RSA-OAEP");
    assertNotAtPlace(components, "encryption/g-no-padding.js:5", "SHA-1");
  });

  it("signature/: the private-key calls are sign and verify, PKCS #1 v1.5 by default", async () => {
    const components = await scanFolder("signature");
    assertPlace(components, "signature/a-private-encrypt.js:5", {
      name: "RSA",
      cryptoFunctions: ["sign"],
      padding: "pkcs1v15",
      perUsagePadding: "pkcs1v15",
    });
    assertPlace(components, "signature/b-public-decrypt.js:5", {
      name: "RSA",
      cryptoFunctions: ["verify"],
      padding: "pkcs1v15",
    });
    assertPlace(components, "signature/d-sign-own-key-pss.js:6", {
      name: "RSASSA-PSS",
      cryptoFunctions: ["sign"],
    });
    await assertHashAtPlace(
      "signature",
      "signature/d-sign-own-key-pss.js:6",
      "SHA-256",
    );
    assertKeyNotLinked(
      components,
      "private-key@d-sign-own-key-pss.js:5:36",
      "SHA256-RSA",
    );
    assertKeyLinks(
      components,
      "private-key@d-sign-own-key-pss.js:5:36",
      "RSASSA-PSS",
    );
    assertPlace(components, "signature/i-createsign-pss.js:5", {
      name: "RSASSA-PSS",
      cryptoFunctions: ["sign"],
    });
    await assertHashAtPlace(
      "signature",
      "signature/i-createsign-pss.js:5",
      "SHA-256",
    );
    assertNotAtPlace(
      components,
      "signature/i-createsign-pss.js:5",
      "SHA256-RSA",
    );
    for (const place of [
      "signature/f-sign-pss.js:5",
      "signature/g-verify-pss.js:5",
      "signature/h-sign-pkcs1.js:5",
      "signature/j-sign-key.js:5",
    ]) {
      const component = atPlace(components, placeOf(place));
      assert.ok(component, `${place} has no entry`);
      assert.strictEqual(component.name, "SHA-256", `${place}: the entry`);
      assert.strictEqual(structured(component, "primitive"), "hash");
    }
  });

  it("extra/: every variant of the call shape gives the same answer", async () => {
    const components = await scanFolder("extra");
    assertPlace(components, "x01-destructured-import.js:5", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace("extra", "x01-destructured-import.js:5", "SHA-1");
    assertPlace(components, "x01-destructured-import.js:9", {
      name: "RSA",
      padding: null,
      perUsagePadding: "raw",
    });
    assertPlace(components, "x02-esm-named.mjs:5", {
      name: "RSA",
      cryptoFunctions: ["sign"],
      padding: null,
      perUsagePadding: "pkcs1v15",
    });
    assertPlace(components, "x02-esm-named.mjs:8", {
      name: "RSA",
      padding: null,
      perUsagePadding: "pkcs1v15",
    });
    assertPlace(components, "x03-namespace.mjs:4", {
      name: "RSA",
      perUsagePadding: "raw",
    });
    assertPlace(components, "x03-namespace.mjs:6", {
      name: "RSA",
      cryptoFunctions: ["encrypt"],
      perUsagePadding: "pkcs1v15",
    });
    assertPlace(components, "x04-padding-name.js:6", {
      name: "RSA",
      perUsagePadding: "raw",
    });
    assertPlace(components, "x04-padding-name.js:11", {
      name: "RSA",
      perUsagePadding: "pkcs1v15",
    });
    for (const place of ["x05-loaded-key.js:8", "x05-loaded-key.js:9"]) {
      assertPlace(components, place, {
        name: "RSA-OAEP",
        padding: "oaep",
      });
      await assertHashAtPlace("extra", place, "SHA-1");
    }
    assertKeyLinks(components, "public-key@x05-loaded-key.js:5:18", "RSA-OAEP");
    assertKeyLinks(
      components,
      "private-key@x05-loaded-key.js:6:19",
      "RSA-OAEP",
    );
    assertPlace(components, "x06-createsign-unchained.js:9", {
      name: "SHA256-RSA",
      cryptoFunctions: ["sign"],
    });
    assertPlace(components, "x06-createsign-unchained.js:12", {
      name: "SHA256-RSA",
      cryptoFunctions: ["verify"],
    });
    assertKeyLinks(
      components,
      "private-key@x06-createsign-unchained.js:5:36",
      "SHA256-RSA",
    );
    assertKeyLinks(
      components,
      "public-key@x06-createsign-unchained.js:5:36",
      "SHA256-RSA",
    );
    assertPlace(components, "x06-createsign-unchained.js:19", {
      name: "RSASSA-PSS",
      cryptoFunctions: ["sign"],
    });
    await assertHashAtPlace(
      "extra",
      "x06-createsign-unchained.js:19",
      "SHA-384",
    );
    assertKeyLinks(
      components,
      "private-key@x06-createsign-unchained.js:16:25",
      "RSASSA-PSS",
    );
    assert.ok(
      !named(components, "SHA384-RSA").some((component) =>
        locationsOf(component).some((location) =>
          location.startsWith("x06-createsign-unchained.js"),
        ),
      ),
      "x06: sha384WithRSAEncryption appears in the file",
    );
    assertPlace(components, "x07-sign-options-name.js:7", {
      name: "RSASSA-PSS",
    });
    await assertHashAtPlace("extra", "x07-sign-options-name.js:7", "SHA-512");
    assertKeyLinks(
      components,
      "private-key@x07-sign-options-name.js:5:25",
      "RSASSA-PSS",
    );
    assertPlace(components, "x08-other-key-types.js:22", {
      name: "SHA3-256-RSA",
    });
    await assertHashAtPlace("extra", "x08-other-key-types.js:22", "SHA3-256");
    assertPlace(components, "x08-other-key-types.js:28", {
      name: "ECDSA-SHA256",
    });
    assertKeyLinks(
      components,
      "private-key@x08-other-key-types.js:25:25",
      "ECDSA-SHA256",
    );
    assertPlace(components, "x10-async-callback.js:7", {
      name: "RSASSA-PSS",
    });
    assertPlace(components, "x10-async-callback.js:8", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace("extra", "x10-async-callback.js:8", "SHA-1");
    assertKeyLinks(
      components,
      "public-key@x10-async-callback.js:5:2",
      "RSA-OAEP",
    );
    assertPlace(components, "x14-ec-padding-hint.js:6", {
      name: "ECDSA-SHA256",
      cryptoFunctions: ["sign"],
    });
    assertNotAtPlace(components, "x14-ec-padding-hint.js:6", "RSASSA-PSS");
    assert.ok(
      !components.some(
        (component) =>
          component.name === "RSA-OAEP" &&
          locationsOf(component).some((location) =>
            location.startsWith("x14-ec-padding-hint.js"),
          ),
      ),
      "x14: box.publicEncrypt is recorded",
    );
    const x15 = atPlace(components, "x15-cross-file-options.js:6");
    assert.ok(x15, "x15 has no entry");
    assert.strictEqual(x15.name, "RSA");
    assert.ok(
      !propsOf(x15, "cdx:crypto:padding").includes("oaep"),
      "x15: the import spread claims OAEP",
    );
    assertPlace(components, "x16-ts-typed.ts:6", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    assertPlace(components, "x16-ts-typed.ts:9", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace("extra", "x16-ts-typed.ts:6", "SHA-1");
    assertPlace(components, "x17-oaep-sha1-explicit.js:8", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace("extra", "x17-oaep-sha1-explicit.js:8", "SHA-1");
    assertPlace(components, "x12-webcrypto-name.mjs:9", {
      name: "RSA-OAEP-3072",
    });
    assertPlace(components, "x12-webcrypto-name.mjs:7", {
      name: "RSASSA-PSS",
    });
    assertPlace(components, "x09-scheme-digest.js:5", {
      name: "SHA256-RSA",
    });
    assertPlace(components, "x09-scheme-digest.js:9", {
      name: "SHA1-RSA",
    });
    assertPlace(components, "x09-scheme-digest.js:12", {
      name: "MD5-RSA",
    });
  });

  it("extra2/: an unreadable padding is unknown, and the rsa-pss key states its digest", async () => {
    const components = await scanFolder("extra2");
    assertPlace(components, "y01-jwt-default-name.js:4", {
      name: "HMAC-SHA-256",
      cryptoFunctions: ["tag"],
    });
    const y01 = atPlace(components, "y01-jwt-default-name.js:4");
    assert.ok(
      propsOf(y01, "cdx:crypto:sourceType").some((source) =>
        source.endsWith("jsonwebtoken.sign:default"),
      ),
      "y01: the HS256 default does not carry the jsonwebtoken source",
    );
    assertPlace(components, "y02-padding-param.js:4", {
      name: "RSA",
      cryptoFunctions: ["encrypt"],
      padding: "unknown",
    });
    assertNotAtPlace(components, "y02-padding-param.js:4", "RSA-OAEP");
    assertPlace(components, "y02-padding-param.js:8", {
      // The key the call holds is a 2048-bit RSA key, so the scheme shares
      // the key's parameter set.
      name: "RSA-2048",
      padding: "unknown",
    });
    await assertHashAtPlace("extra2", "y02-padding-param.js:8", "SHA-256");
    assertNotAtPlace(components, "y02-padding-param.js:8", "SHA256-RSA");
    assertNotAtPlace(components, "y02-padding-param.js:8", "RSASSA-PSS");
    assertPlace(components, "y03-pss-key-params.js:5", {
      name: "RSASSA-PSS",
    });
    await assertHashAtPlace("extra2", "y03-pss-key-params.js:5", "SHA-384");
    assertPlace(components, "y03-pss-key-params.js:9", {
      name: "RSA-OAEP",
      padding: "oaep",
    });
    await assertHashAtPlace("extra2", "y03-pss-key-params.js:9", "SHA-1");
    assertKeyLinks(
      components,
      "public-key@y03-pss-key-params.js:8:14",
      "RSA-OAEP",
    );
  });

  it("matrix/: the digest and key type decide the scheme together", async () => {
    const components = await scanFolder("matrix");
    assertPlace(components, "m01-digest-matrix.js:3:112", {
      name: "SHA256-RSA",
    });
    assertPlace(components, "m01-digest-matrix.js:4:112", {
      name: "SHA3-512-RSA",
    });
    assertPlace(components, "m01-digest-matrix.js:5:111", {
      name: "MD5-RSA",
    });
    assertPlace(components, "m01-digest-matrix.js:6:113", {
      name: "sha512-256WithRSAEncryption",
    });
    assertPlace(components, "m01-digest-matrix.js:7:110", {
      name: "ECDSA-SHA256",
    });
    assertPlace(components, "m01-digest-matrix.js:8:110", {
      name: "ECDSA-SHA3-256",
    });
    for (const place of [
      "m01-digest-matrix.js:11:113",
      "m01-digest-matrix.js:12:123",
    ]) {
      assertPlace(components, place, { name: "ECDSA-SHA256" });
      assertNotAtPlace(components, place, "SHA256-RSA");
    }
    assertKeyNotLinked(
      components,
      "private-key@m01-digest-matrix.js:11:47",
      "SHA256-RSA",
    );
    assertPlace(components, "m01-digest-matrix.js:14:144", {
      name: "RSASSA-PSS",
    });
    await assertHashAtPlace("matrix", "m01-digest-matrix.js:14:144", "SHA-384");
  });

  it("review/: the key decides the scheme and the step decides the operation", async () => {
    const components = await scanFolder("review");
    const exactFunctions = (name, expected) => {
      const matches = named(components, name);
      assert.ok(matches.length, `${name} is emitted`);
      for (const component of matches) {
        assert.deepStrictEqual(
          structured(component, "cryptoFunctions"),
          expected,
          `${name} cryptoFunctions`,
        );
      }
    };
    // r01 only signs, through a chain, a held Sign object and one call.
    for (const place of [
      "r01-sign-only.js:7:9",
      "r01-sign-only.js:13:9",
      "r01-sign-only.js:17:9",
    ]) {
      assertPlace(components, place, { name: "ECDSA-SHA256" });
      assertNotAtPlace(components, place, "SHA256-RSA");
      assertNotAtPlace(components, place, "RSASSA-PSS");
    }
    exactFunctions("ECDSA-SHA256", ["sign"]);
    for (const keyName of [
      "private-key@r01-sign-only.js:6:25",
      "private-key@r01-sign-only.js:10:25",
      "private-key@r01-sign-only.js:16:25",
    ]) {
      assertKeyLinks(components, keyName, "ECDSA-SHA256");
      assertKeyNotLinked(components, keyName, "RSASSA-PSS");
    }
    // r02: a key of no stated type leaves the scheme to the digest name.
    assertPlace(components, "r02-loaded-key-scheme.js:7:9", {
      name: "SHA256-RSA",
    });
    assertPlace(components, "r02-loaded-key-scheme.js:10:9", {
      name: "SHA384-RSA",
    });
    await assertHashAtPlace(
      "review",
      "r02-loaded-key-scheme.js:10:9",
      "SHA-384",
    );
    // r03: options written after their declaration leave the padding unknown.
    for (const place of [
      "r03-options-written-later.js:7:9",
      "r03-options-written-later.js:12:9",
      "r03-options-written-later.js:17:9",
    ]) {
      assertPlace(components, place, {
        name: "RSA",
        padding: "unknown",
      });
      assertNotAtPlace(components, place, "RSA-OAEP");
    }
    // r04 only verifies.
    exactFunctions("SHA512-RSA", ["verify"]);
    assertKeyLinks(
      components,
      "public-key@r04-verify-only.js:5:24",
      "SHA512-RSA",
    );
  });

  it("no hash of the corpus takes the parameter set of the key it was used with", async () => {
    for (const folder of [
      "encryption",
      "signature",
      "extra",
      "extra2",
      "matrix",
      "review",
    ]) {
      const components = await scanFolder(folder);
      for (const component of components) {
        if (structured(component, "primitive") !== "hash") {
          continue;
        }
        assert.strictEqual(
          structured(component, "parameterSetIdentifier"),
          undefined,
          `${folder}: ${component["bom-ref"]} carries a parameter set`,
        );
      }
    }
  });

  it("no component of the corpus is the X.500 rsa (2.5.8.1.1)", async () => {
    for (const folder of [
      "encryption",
      "signature",
      "extra",
      "extra2",
      "matrix",
      "review",
    ]) {
      const components = await scanFolder(folder);
      const rsaComponent = components.find(
        (component) =>
          component.name === "rsa" &&
          component.cryptoProperties?.oid === "2.5.8.1.1",
      );
      assert.ok(!rsaComponent, `${folder}: the X.500 rsa component appears`);
    }
  });
});

describe("collectDosaiCryptoComponents() findings and primitives (#4956)", () => {
  it("attaches each finding to the entries its AssetIds and OperationIds name", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [
        {
          Id: "cas-aes",
          AssetType: "algorithm",
          Name: "AES",
          Family: "symmetric",
          Strength: "acceptable",
          Location: { Path: "Program.cs", LineNumber: 11, ColumnNumber: 9 },
        },
        {
          Id: "cas-rsa",
          AssetType: "algorithm",
          Name: "RSA",
          Family: "asymmetric",
          Strength: "acceptable",
          Location: { Path: "Program.cs", LineNumber: 15, ColumnNumber: 9 },
        },
      ],
      Operations: [
        {
          Id: "cop-ecb",
          OperationType: "encrypt/decrypt",
          Algorithm: "AES",
          Location: { Path: "Program.cs", LineNumber: 11, ColumnNumber: 20 },
        },
        {
          Id: "cop-sign",
          OperationType: "sign/verify",
          Algorithm: "RSA",
          Location: { Path: "Program.cs", LineNumber: 16, ColumnNumber: 20 },
        },
      ],
      Findings: [
        {
          Id: "f1",
          RuleId: "DOSAI-CRYPTO-ECB-MODE",
          Severity: "High",
          Confidence: "High",
          Summary: "ECB cipher mode is used.",
          Cwe: "CWE-327",
          AssetIds: ["cas-aes"],
          OperationIds: ["cop-ecb"],
        },
        {
          Id: "f2",
          RuleId: "DOSAI-CRYPTO-WEAK-KEY-SIZE",
          Severity: "High",
          Confidence: "High",
          Summary: "RSA key size 1024 bits is below 2048.",
          Cwe: "CWE-326",
          AssetIds: ["cas-rsa"],
          OperationIds: ["cop-sign"],
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });

    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });

    const aes = components.find((component) => component.name === "AES");
    const rsa = components.find((component) => component.name === "RSA");
    assert.ok(aes, "the AES component exists");
    assert.ok(rsa, "the RSA component exists");
    const aesProperties = Object.fromEntries(
      aes.properties.map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      aesProperties["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-ECB-MODE",
    );
    assert.strictEqual(
      aesProperties["cdx:dosai:crypto:findingSeverity"],
      "High",
    );
    assert.strictEqual(aesProperties["cdx:dosai:crypto:findingCwe"], "CWE-327");
    // The finding whole: code, severity and CWE in one value.
    assert.strictEqual(
      aesProperties["cdx:dosai:crypto:findingDetail"],
      "DOSAI-CRYPTO-ECB-MODE|High|CWE-327",
    );
    const rsaProperties = Object.fromEntries(
      rsa.properties.map((property) => [property.name, property.value]),
    );
    assert.strictEqual(
      rsaProperties["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-WEAK-KEY-SIZE",
    );
    // The key size the finding's summary states reaches the RSA entry.
    assert.strictEqual(rsaProperties["cdx:dosai:crypto:keySizeBits"], "1024");
  });

  it("does not write an operation's OperationType as a primitive", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [
        {
          Id: "cas-aes",
          AssetType: "algorithm",
          Name: "AES",
          Family: "symmetric",
          Location: { Path: "Program.cs", LineNumber: 11, ColumnNumber: 9 },
        },
      ],
      Operations: [
        {
          Id: "cop-ecb",
          OperationType: "encrypt/decrypt",
          Algorithm: "AES",
          Location: { Path: "Program.cs", LineNumber: 11, ColumnNumber: 20 },
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });
    const { components } = await collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });
    const aes = components.find((component) => component.name === "AES");
    const primitives = aes.properties
      .filter((property) => property.name === "cdx:crypto:primitive")
      .map((property) => property.value);
    assert.deepStrictEqual(primitives, ["symmetric"]);
  });

  it("joins the empty-id findings of a real dosai 5.0.0 report by location and method", async () => {
    // The report dosai 5.0.0 wrote for the issue's weak C# project, trimmed
    // to the sections cdxgen reads. Its Roslyn path reports the ECB-mode,
    // weak-key-size, PBKDF2-iteration, KDF-PRF and obsolete-API findings
    // with empty AssetIds and OperationIds, which the earlier code dropped.
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/dosai/crypto-findings.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    const analyzeDosaiCrypto = () => report;
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });
    const { components, metadataProperties } =
      await collectDosaiCryptoComponents("/tmp/project", {
        evidence: true,
        specVersion: 1.7,
      });
    const propertiesOf = (name) => {
      const component = components.find((candidate) => candidate.name === name);
      return Object.fromEntries(
        (component?.properties || []).map((property) => [
          property.name,
          property.value,
        ]),
      );
    };
    // The ECB finding sits on line 11 where no asset or operation is
    // recorded; the nearest one in the same method is the AES asset one
    // line above.
    const aesProperties = propertiesOf("AES");
    assert.strictEqual(
      aesProperties["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-ECB-MODE",
      `the ECB finding lands on AES: ${JSON.stringify(aesProperties)}`,
    );
    assert.strictEqual(aesProperties["cdx:dosai:crypto:findingCwe"], "CWE-327");
    assert.strictEqual(
      aesProperties["cdx:dosai:crypto:findingSeverity"],
      "High",
    );
    // The weak-key-size finding sits on the RSA asset's own line and its
    // summary's key size travels with it.
    const rsaProperties = propertiesOf("RSA-1024");
    assert.strictEqual(
      rsaProperties["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-WEAK-KEY-SIZE",
    );
    assert.strictEqual(rsaProperties["cdx:dosai:crypto:keySizeBits"], "1024");
    assert.strictEqual(rsaProperties["cdx:dosai:crypto:findingCwe"], "CWE-326");
    // The id-bearing findings keep their direct joins.
    const md5Properties = propertiesOf("MD5");
    assert.strictEqual(
      md5Properties["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-WEAK-HASH-MD5",
    );
    // Every finding of the report is stated somewhere: the eight findings
    // cover seven distinct rules (WEAK-HASH-SHA1 fires twice), and no
    // orphan is left for this project.
    const statedFindings = new Set(
      components
        .flatMap((component) => component.properties || [])
        .filter((property) => property.name === "cdx:dosai:crypto:finding")
        .map((property) => property.value),
    );
    const expectedFindings = new Set(
      report.Findings.map((finding) => finding.RuleId),
    );
    assert.strictEqual(statedFindings.size, expectedFindings.size);
    assert.deepStrictEqual(
      [...statedFindings].sort(),
      [...expectedFindings].sort(),
    );
    assert.deepStrictEqual(metadataProperties, []);
  });

  it("states a finding from a method with no asset on the project, not on the nearest file site", async () => {
    // The task's join ends at the method: a finding whose method carries no
    // mapped asset or operation is stated on the project component, never
    // on the nearest site some other method happens to hold. The committed
    // dosai 5.0.0 report's weak-key-size finding (key size 1024) sits on a
    // line and a method with no site (issue 4956).
    const report = JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL(
            "../../test/data/dosai/crypto-findings.json",
            import.meta.url,
          ),
        ),
        "utf-8",
      ),
    );
    for (const finding of report.Findings) {
      if (finding.RuleId === "DOSAI-CRYPTO-WEAK-KEY-SIZE") {
        finding.Location = {
          Path: "Program.cs",
          FileName: "Program.cs",
          LineNumber: 900,
          ColumnNumber: 9,
        };
        finding.MethodId = "Program.Missing():void";
        finding.SinkOperationIds = [];
      }
    }
    const analyzeDosaiCrypto = () => report;
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });
    const { components, metadataProperties } =
      await collectDosaiCryptoComponents("/tmp/project", {
        evidence: true,
        specVersion: 1.7,
      });
    const propertiesOf = (name) => {
      const component = components.find((candidate) => candidate.name === name);
      return Object.fromEntries(
        (component?.properties || []).map((property) => [
          property.name,
          property.value,
        ]),
      );
    };
    // No entry of the file's other methods carries the moved finding or
    // the key size its summary states.
    for (const name of ["PBKDF2", "SHA-1", "RSA", "AES", "MD5"]) {
      const properties = propertiesOf(name);
      assert.strictEqual(
        properties["cdx:dosai:crypto:keySizeBits"],
        undefined,
        `${name} carries no key size from the methodless finding`,
      );
      assert.ok(
        !`${properties["cdx:dosai:crypto:finding"] || ""}`.includes(
          "DOSAI-CRYPTO-WEAK-KEY-SIZE",
        ),
        `${name} carries no finding from the methodless case`,
      );
    }
    // The finding is recorded against the project, whole.
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:finding" &&
          property.value === "DOSAI-CRYPTO-WEAK-KEY-SIZE",
      ),
      `the project states the finding: ${JSON.stringify(metadataProperties)}`,
    );
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:findingDetail" &&
          property.value.endsWith("|High|CWE-326"),
      ),
    );
    // The findings of the methods with sites stay where they landed.
    assert.strictEqual(
      propertiesOf("PBKDF2")["cdx:dosai:crypto:finding"],
      "DOSAI-CRYPTO-OBSOLETE-API",
    );
    assert.strictEqual(
      propertiesOf("RSA")["cdx:dosai:crypto:finding"],
      undefined,
    );
  });

  it("states a finding that matches nothing on the project component properties", async () => {
    const analyzeDosaiCrypto = () => ({
      Assets: [
        {
          Id: "cas-aes",
          AssetType: "algorithm",
          Name: "AES",
          Family: "symmetric",
          Location: { Path: "Program.cs", LineNumber: 5, ColumnNumber: 9 },
        },
      ],
      Operations: [],
      Findings: [
        {
          Id: "f1",
          RuleId: "DOSAI-CRYPTO-WEAK-HASH-MD5",
          Severity: "High",
          Summary: "MD5 hashing was detected.",
          Cwe: "CWE-328",
          AssetIds: [],
          OperationIds: [],
          Location: {
            Path: "Other.cs",
            FileName: "Other.cs",
            LineNumber: 40,
            ColumnNumber: 5,
          },
          MethodId: "Other.Compute():void",
        },
      ],
    });
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto },
    });
    const { components, metadataProperties } =
      await collectDosaiCryptoComponents("/tmp/project", {
        evidence: true,
        specVersion: 1.7,
      });
    assert.strictEqual(metadataProperties.length, 4);
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:finding" &&
          property.value === "DOSAI-CRYPTO-WEAK-HASH-MD5",
      ),
    );
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:findingSeverity" &&
          property.value === "High",
      ),
    );
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:findingCwe" &&
          property.value === "CWE-328",
      ),
    );
    assert.ok(
      metadataProperties.some(
        (property) =>
          property.name === "cdx:dosai:crypto:findingDetail" &&
          property.value.endsWith("|High|CWE-328"),
      ),
      "the orphan states its finding whole",
    );
    // The mapped asset itself is untouched.
    assert.strictEqual(components.length, 1);
    assert.strictEqual(
      components[0].properties.filter(
        (property) => property.name === "cdx:dosai:crypto:finding",
      ).length,
      0,
    );
  });
});

describe("collectSourceCryptoComponents() library scope (#4963)", () => {
  const buildProject = () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-nm-"));
    mkdirSync(join(projectDir, "node_modules", "jose"), { recursive: true });
    writeFileSync(
      join(projectDir, "index.js"),
      "import crypto from 'node:crypto';\ncrypto.createHash('sha256');\n",
      "utf-8",
    );
    writeFileSync(
      join(projectDir, "node_modules", "jose", "dist.js"),
      [
        "import crypto from 'node:crypto';",
        "crypto.createHash('sha512');",
        "crypto.generateKeyPairSync('ed25519');",
      ].join("\n"),
      "utf-8",
    );
    writeFileSync(
      join(projectDir, "node_modules", "jose", "package.json"),
      JSON.stringify({ name: "jose", version: "5.9.6" }),
      "utf-8",
    );
    return projectDir;
  };

  it("leaves node_modules out even when the walk is deep", async () => {
    const projectDir = buildProject();
    try {
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: true,
        evidence: true,
        specVersion: 1.7,
      });
      const locations = components
        .flatMap((component) => component.properties || [])
        .filter((property) => property.name === "internal:SrcFile")
        .map((property) => property.value);
      assert.ok(
        locations.every((location) => !location.includes("node_modules")),
        `no component reads a library file: ${locations.join(", ")}`,
      );
      assert.ok(
        components.some((component) => component.name === "SHA-256"),
        "the project's own use is kept",
      );
      assert.ok(
        !components.some((component) => component.name === "SHA-512"),
        "the library's use is not attributed to the application",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("attributes a scoped library through its decoded purl", async () => {
    // The provides ref must name the component: cdxgen builds npm
    // bom-refs decoded, so an encoded pkg:npm/%40acme/... ref names no
    // component and the row was dropped (issue 4963).
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-nm-scope-"));
    mkdirSync(join(projectDir, "node_modules", "@acme", "cry"), {
      recursive: true,
    });
    try {
      writeFileSync(
        join(projectDir, "index.js"),
        "import crypto from 'node:crypto';\ncrypto.createHash('sha256');\n",
        "utf-8",
      );
      writeFileSync(
        join(projectDir, "node_modules", "@acme", "cry", "dist.js"),
        "import crypto from 'node:crypto';\ncrypto.createHash('sha512');\n",
        "utf-8",
      );
      writeFileSync(
        join(projectDir, "node_modules", "@acme", "cry", "package.json"),
        JSON.stringify({ name: "@acme/cry", version: "1.0.0" }),
        "utf-8",
      );
      const { dependencies } = await collectSourceCryptoComponents(projectDir, {
        deep: true,
        includeCryptoNodeModules: true,
        evidence: true,
        specVersion: 1.7,
      });
      const row = dependencies.find(
        (dependency) => dependency.ref === "pkg:npm/@acme/cry@1.0.0",
      );
      assert.ok(
        row,
        `the scoped purl carries a provides row: ${JSON.stringify(dependencies)}`,
      );
      assert.ok(
        row.provides.some((ref) => ref.startsWith("crypto/algorithm/SHA-512")),
      );
      assert.ok(
        dependencies.every((dependency) => !dependency.ref.includes("%40")),
        "no provides ref keeps the encoded namespace",
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("scans library internals on the explicit option and attributes them through provides", async () => {
    const projectDir = buildProject();
    try {
      const { components, dependencies } = await collectSourceCryptoComponents(
        projectDir,
        {
          deep: true,
          includeCryptoNodeModules: true,
          evidence: true,
          specVersion: 1.7,
        },
      );
      assert.ok(
        components.some((component) => component.name === "SHA-512"),
        "the library's use is scanned",
      );
      const row = dependencies.find(
        (dependency) => dependency.ref === "pkg:npm/jose@5.9.6",
      );
      assert.ok(row, "the package purl carries a provides row");
      assert.ok(
        row.provides.some((ref) => ref.startsWith("crypto/algorithm/SHA-512")),
        `the algorithm is attributed to jose: ${JSON.stringify(row.provides)}`,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

describe("cbom utils source types", () => {
  it("collectSourceCryptoComponents() emits the jwk-file source type for JWK keys", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-jwk-type-"));
    try {
      writeFileSync(
        join(projectDir, "signing.jwk"),
        JSON.stringify({ kty: "OKP", crv: "Ed25519", x: "A", d: "B" }),
        "utf-8",
      );
      writeFileSync(
        join(projectDir, "index.js"),
        [
          "import { createHash } from 'node:crypto';",
          "createHash('sha256');",
        ].join("\n"),
        "utf-8",
      );
      const { components } = await collectSourceCryptoComponents(projectDir, {
        deep: false,
        evidence: true,
        specVersion: 1.7,
      });
      const sourceTypes = components.flatMap((component) =>
        (component.properties || [])
          .filter((property) => property.name === "cdx:crypto:sourceType")
          .map((property) => property.value),
      );
      // A JWK file is a file the scan read, not source the parser read, so
      // its source type carries no js-ast prefix.
      assert.ok(
        sourceTypes.includes("jwk-file"),
        `jwk-file expected, got: ${sourceTypes.join(", ")}`,
      );
      assert.ok(
        sourceTypes.includes("js-ast:node:crypto.createHash"),
        `the call sources keep their prefix: ${sourceTypes.join(", ")}`,
      );
      assert.ok(
        !sourceTypes.includes("js-ast:jwk-file"),
        `the js-ast:jwk-file value must not be emitted: ${sourceTypes.join(", ")}`,
      );
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });
});

it("foldUnsizedFlowAlgorithms() keeps the fuller AES name of a line", () => {
  const component = (name, ...lines) => ({
    type: "cryptographic-asset",
    name,
    "bom-ref": name,
    cryptoProperties: { assetType: "algorithm" },
    evidence: {
      occurrences: lines.map((line) => ({ location: "app.py", line })),
    },
  });
  const { components, replaced } = foldUnsizedFlowAlgorithms(
    [],
    [
      component("AES", 6, 9),
      component("AES-CTR", 6),
      component("AES-256-CTR", 6),
      component("AES-GCM", 7),
      component("AES-CMAC", 9),
    ],
  );
  assert.deepStrictEqual(
    components.map((c) => [c.name, c.evidence.occurrences.map((o) => o.line)]),
    [
      ["AES", [9]],
      ["AES-256-CTR", [6]],
      ["AES-GCM", [7]],
      ["AES-CMAC", [9]],
    ],
  );
  assert.ok(replaced.get("AES-CTR").includes("AES-256-CTR"));
});

describe("source algorithms without an OID", () => {
  const collect = async (lines, files) => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-cbom-unsized-"));
    try {
      for (const [file, content] of Object.entries(
        files || { "index.js": lines },
      )) {
        mkdirSync(join(projectDir, file, ".."), { recursive: true });
        writeFileSync(join(projectDir, file), content.join("\n"), "utf-8");
      }
      return await collectSourceCryptoComponents(projectDir, {
        specVersion: 1.7,
        evidence: true,
      });
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  };
  const byName = (components, name) =>
    components.find((component) => component.name === name);
  const algorithmNames = (components) =>
    components
      .filter((c) => c.cryptoProperties.assetType === "algorithm")
      .map((c) => c.name)
      .sort();

  it("makes the digest of PBKDF2 and HKDF part of the algorithm", async () => {
    const { components, skippedAlgorithms } = await collect([
      "const crypto = require('node:crypto');",
      "crypto.pbkdf2Sync(p, s, 1, 32, 'sha1');",
      "crypto.pbkdf2(p, s, 1, 32, legacy ? 'sha224' : 'sha256', done);",
      "module.exports = (digest) => crypto.pbkdf2Sync(p, s, 1, 32, digest);",
      "crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt }, k, 256);",
      "crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-1', salt }, k, 256);",
      "crypto.hkdfSync('sha3-256', k, s, i, 32);",
      "crypto.scryptSync(p, s, 32);",
    ]);
    assert.deepStrictEqual(skippedAlgorithms, []);
    assert.deepStrictEqual(
      algorithmNames(components).filter((name) => /KDF|scrypt/u.test(name)),
      [
        "HKDF-SHA-1",
        "HKDF-SHA3-256",
        "PBKDF2",
        "PBKDF2-SHA-1",
        "PBKDF2-SHA-224",
        "PBKDF2-SHA-256",
        "PBKDF2-SHA-512",
        "scrypt",
      ],
    );
    const { oid, algorithmProperties } = byName(
      components,
      "PBKDF2-SHA-1",
    ).cryptoProperties;
    assert.strictEqual(oid, "1.2.840.113549.1.5.12");
    assert.strictEqual(algorithmProperties.parameterSetIdentifier, "SHA-1");
  });

  it("names the known algorithms after what the source states", async () => {
    const { components, skippedAlgorithms } = await collect([
      "const crypto = require('node:crypto');",
      "crypto.createCipheriv('aes-256-ctr', k, iv);",
      "crypto.createCipheriv('aes-128-cfb8', k, iv);",
      "crypto.createCipheriv('DES-ECB', k, '');",
      "crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 128 }, k, d);",
      "crypto.subtle.sign('HMAC', k, d);",
      "crypto.subtle.deriveBits({ name: 'HKDF' }, k, 256);",
    ]);
    assert.deepStrictEqual(skippedAlgorithms, []);
    // The length of an AES-CTR call is its counter, not the key size.
    assert.deepStrictEqual(algorithmNames(components), [
      "AES-128-CFB8",
      "AES-256-CTR",
      "AES-CTR",
      "DES-ECB",
      "HKDF",
      "HMAC",
    ]);
    for (const component of components) {
      assert.strictEqual(component.cryptoProperties.oid, undefined);
      assert.strictEqual(
        component["bom-ref"],
        `crypto/algorithm/${component.name}@${component.name}`,
      );
    }
    const ctr = byName(components, "AES-256-CTR").cryptoProperties
      .algorithmProperties;
    assert.strictEqual(ctr.mode, "ctr");
    assert.strictEqual(ctr.parameterSetIdentifier, "256");
    assert.strictEqual(ctr.algorithmFamily, "AES");
    assert.strictEqual(ctr.nistQuantumSecurityLevel, 5);
    assert.strictEqual(
      byName(components, "HMAC").cryptoProperties.algorithmProperties.primitive,
      "mac",
    );
  });

  it("gives a call the size and digest its tracked key states", async () => {
    const { components } = await collect([
      "async function run(d, iv) {",
      "  const aes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);",
      "  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, d);",
      "  const mac = await crypto.subtle.importKey('raw', d, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);",
      "  await crypto.subtle.sign('HMAC', mac, d);",
      "}",
    ]);
    assert.deepStrictEqual(algorithmNames(components), [
      "AES-256-GCM",
      "HMAC-SHA-256",
      "SHA-256",
    ]);
  });

  it("keeps the size of an RSA key off the algorithms that keys of any size share", async () => {
    const lines = [
      "const small = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 1024 });",
      "const large = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 4096 });",
      "crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, hash: 'SHA-256' }, true, ['sign']);",
    ];
    for (const [first, second] of [
      [lines[0], lines[1]],
      [lines[1], lines[0]],
    ]) {
      const { components } = await collect([
        "const crypto = require('node:crypto');",
        first,
        second,
        lines[2],
      ]);
      for (const name of ["RSASSA-PSS", "SHA256-RSA"]) {
        const properties = byName(components, name).cryptoProperties
          .algorithmProperties;
        assert.strictEqual(properties.parameterSetIdentifier, undefined, name);
        assert.strictEqual(properties.classicalSecurityLevel, undefined, name);
      }
      const sizes = components
        .map((c) => c.cryptoProperties.relatedCryptoMaterialProperties)
        .filter((material) => material?.type === "private-key")
        .map((material) => material.size);
      assert.deepStrictEqual(
        sizes.sort((left, right) => left - right),
        [1024, 1024, 4096],
      );
    }
  });

  it("states the size of a Diffie-Hellman key and links it to its group", async () => {
    const { components } = await collect([
      "const crypto = require('node:crypto');",
      "crypto.generateKeyPairSync('dh', { primeLength: 1024 });",
      "crypto.generateKeyPairSync('dh', { group: 'modp2' });",
      "crypto.generateKeyPairSync('dh', { group: 'modp14' });",
    ]);
    const byRef = new Map(components.map((c) => [c["bom-ref"], c]));
    const keys = components
      .map((c) => c.cryptoProperties.relatedCryptoMaterialProperties)
      .filter((material) => material?.type === "private-key")
      .map(({ size, relatedCryptographicAssets }) => {
        const { name, cryptoProperties } = byRef.get(
          relatedCryptographicAssets.find(({ type }) => type === "algorithm")
            .ref,
        );
        const level =
          cryptoProperties.algorithmProperties.classicalSecurityLevel;
        return `${name} ${size} ${level}`;
      });
    assert.deepStrictEqual(keys.sort(), [
      "FFDH-1024 1024 80",
      "FFDH-modp14 2048 112",
      "FFDH-modp2 1024 80",
    ]);
  });

  it("does not guess a size when the keys of a call differ", async () => {
    const { components } = await collect([
      "async function run(d, iv, big) {",
      "  const a = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt']);",
      "  const b = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);",
      "  const key = big ? b : a;",
      "  await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, d);",
      "}",
    ]);
    const call = (name) =>
      (byName(components, name)?.evidence.occurrences || []).filter(
        (o) => o.line === 5,
      ).length;
    assert.strictEqual(call("AES-128-GCM") + call("AES-256-GCM"), 0);
    assert.strictEqual(call("AES-GCM"), 1);
  });

  it("states unwrapped MAC keys as tags and marks their role", async () => {
    const { components } = await collect([
      "async function unwrap(wrapped, kek) {",
      "  return crypto.subtle.unwrapKey('raw', wrapped, kek, 'AES-KW', { name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);",
      "}",
    ]);
    assert.ok(byName(components, "AES-KW"));
    const hmac = byName(components, "HMAC-SHA-256");
    assert.deepStrictEqual(
      hmac.cryptoProperties.algorithmProperties.cryptoFunctions,
      ["tag"],
    );
    assert.ok(
      hmac.evidence.occurrences[0].additionalContext.includes("role=unwrapped"),
    );
  });

  it("marks a JOSE label as a declaration", async () => {
    const { components } = await collect([
      "import { generateSecret } from 'jose';",
      "await generateSecret('HS256');",
    ]);
    const contexts = byName(
      components,
      "HMAC-SHA-256",
    ).evidence.occurrences.map((o) => o.additionalContext);
    assert.ok(
      contexts.every((context) => !context.includes("usage=declaration")),
      "a call that states the label is a use",
    );
  });

  it("drops the compiled copy one directory below the build directory", async () => {
    const source = [
      "export async function seal(d, iv) {",
      "  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt']);",
      "  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, d);",
      "}",
    ];
    const { components } = await collect(undefined, {
      "src/lib/seal.js": source,
      "dist/webapi/lib/seal.js": source,
      "dist/esm/lib/other.js": [
        "crypto.subtle.digest('SHA-512', new Uint8Array(1));",
      ],
    });
    const files = new Set(
      components.flatMap((c) => c.evidence.occurrences.map((o) => o.location)),
    );
    assert.deepStrictEqual([...files].sort(), [
      "dist/esm/lib/other.js",
      "src/lib/seal.js",
    ]);
  });

  it("does not take an arbitrary string for an algorithm", async () => {
    const { components, skippedAlgorithms } = await collect([
      "const crypto = require('node:crypto');",
      "const name = 'aes-something';",
      "crypto.createHash(name);",
      "crypto.createCipheriv('hmac-sealed', k, iv);",
      "crypto.createHmac('nosuchalg', k);",
    ]);
    assert.deepStrictEqual(
      components.filter((c) => c.cryptoProperties.assetType === "algorithm"),
      [],
    );
    assert.deepStrictEqual(skippedAlgorithms, [
      "aes-something",
      "hmac with nosuchalg",
      "hmac-sealed",
    ]);
  });
});

describe("collectDosaiCryptoComponents() key sizes and curves", () => {
  // Reports dosai 5.1.0 wrote for small projects, trimmed to the fields that
  // cdxgen reads.
  const reports = JSON.parse(
    readFileSync(
      fileURLToPath(
        new URL("../../test/data/dosai/key-sizes.json", import.meta.url),
      ),
      "utf-8",
    ),
  );
  const collect = async (report) => {
    const { collectDosaiCryptoComponents } = await esmock("./cbomutils.js", {
      "./dosai.js": { analyzeDosaiCrypto: () => structuredClone(report) },
    });
    return collectDosaiCryptoComponents("/tmp/project", {
      evidence: true,
      specVersion: 1.7,
    });
  };
  const linesByName = ({ components }) =>
    Object.fromEntries(
      components.map((component) => [
        component.name,
        component.evidence.occurrences.map((occurrence) => occurrence.line),
      ]),
    );
  const levelsByName = ({ components }) =>
    Object.fromEntries(
      components
        .map((component) => [
          component.name,
          component.cryptoProperties.algorithmProperties.classicalSecurityLevel,
        ])
        .filter(([, level]) => level !== undefined),
    );
  const valuesOf = (component, name) =>
    component.properties
      .filter((property) => property.name === name)
      .map((property) => property.value);

  it("makes one component for each size and curve of a C# project", async () => {
    const result = await collect(reports.csharp);
    assert.deepStrictEqual(linesByName(result), {
      "DSA-1024": [18],
      "ECDSA-P192": [45, 47],
      "ECDSA-P256": [49],
      "ECDSA-P384": [51],
      "ECDSA-brainpoolP160r1": [43],
      RSA: [29, 34, 37, 41],
      // Line 22 is `RSA.Create()` before `rsa.KeySize = 1024`, and line 27
      // names a constant.
      "RSA-1024": [10, 14, 16, 22, 27],
      "RSA-2048": [12],
    });
    assert.deepStrictEqual(levelsByName(result), {
      "DSA-1024": 80,
      "ECDSA-P192": 80,
      "ECDSA-P256": 128,
      "ECDSA-P384": 192,
      "ECDSA-brainpoolP160r1": 80,
      "RSA-1024": 80,
      "RSA-2048": 112,
    });
  });

  it("keeps the bom-ref and OID of a use without a size", async () => {
    const { components } = await collect(reports.csharp);
    const refs = Object.fromEntries(
      components.map((component) => [
        component.name,
        [component["bom-ref"], component.cryptoProperties.oid],
      ]),
    );
    assert.deepStrictEqual(refs.RSA, [
      "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
      "2.5.8.1.1",
    ]);
    assert.deepStrictEqual(refs["RSA-1024"], [
      "crypto/algorithm/RSA-1024@1.2.840.113549.1.1.1-1024",
      "1.2.840.113549.1.1.1",
    ]);
  });

  it("puts a weak-key-size finding only on the key it is about", async () => {
    const { components, metadataProperties } = await collect(reports.csharp);
    assert.deepStrictEqual(
      components
        .filter((component) =>
          valuesOf(component, "cdx:dosai:crypto:finding").includes(
            "DOSAI-CRYPTO-WEAK-KEY-SIZE",
          ),
        )
        .map((component) => [
          component.name,
          valuesOf(component, "cdx:dosai:crypto:keySizeBits"),
        ]),
      [
        ["DSA-1024", ["1024"]],
        ["ECDSA-P192", []],
        ["ECDSA-brainpoolP160r1", []],
        ["RSA-1024", ["1024"]],
      ],
    );
    assert.deepStrictEqual(metadataProperties, []);
  });

  it("does not call a 256-bit ECDSA or 384-bit ECDH key weak", async () => {
    const result = await collect(reports.csharpProperty);
    assert.deepStrictEqual(linesByName(result), {
      ECDH: [16],
      ECDSA: [9],
      "ECDSA-P256": [21],
      "RSA-1024": [25],
    });
    assert.deepStrictEqual(levelsByName(result), {
      "ECDSA-P256": 128,
      "RSA-1024": 80,
    });
    for (const component of result.components) {
      assert.deepStrictEqual(
        valuesOf(component, "cdx:dosai:crypto:finding"),
        component.name === "RSA-1024" ? ["DOSAI-CRYPTO-WEAK-KEY-SIZE"] : [],
        component.name,
      );
    }
    assert.deepStrictEqual(result.metadataProperties, []);
  });

  it("reads the sizes of a Visual Basic project", async () => {
    assert.deepStrictEqual(linesByName(await collect(reports.visualBasic)), {
      // The declarations `As RSA` state no size.
      RSA: [4, 8, 12],
      "RSA-1024": [5, 13],
      "RSA-2048": [9],
    });
    assert.deepStrictEqual(
      linesByName(await collect(reports.visualBasicShapes)),
      {
        "ECDSA-P192": [26],
        // Line 31 holds the text "RSA.Create(1024)" in a string.
        RSA: [31],
        "RSA-1024": [5, 9, 17, 21],
        "RSA-4096": [13],
      },
    );
  });

  it("does not guess a size from the shapes a C# call can take", async () => {
    const result = await collect(reports.csharpShapes);
    const lines = linesByName(result);
    // Named arguments, an alias, `using static`, a target-typed `new`, a
    // chained call, a `KeySize` property and an object initializer.
    assert.deepStrictEqual(
      lines["RSA-1024"],
      [18, 24, 26, 28, 34, 44, 51, 64, 78],
    );
    // `RSA.Create(/* 1024 */ 4096)`, `new RSACng(1024) { KeySize = 4096 }`
    // and a key that dosai reports for a later `KeySize = 1024`.
    assert.deepStrictEqual(lines["RSA-4096"], [20, 30, 49, 71]);
    assert.deepStrictEqual(lines["RSA-2048"], [10, 14]);
    assert.deepStrictEqual(lines["RSA-3072"], [16, 38]);
    // `1024 * 4`, `new CspParameters(1024)`, `b ? 4096 : 1024`, two keys in
    // one method (55 and 57) and a comment inside the call (104).
    assert.deepStrictEqual(lines.RSA, [3, 4, 12, 22, 32, 39, 46, 55, 57, 104]);
    assert.deepStrictEqual(lines["ECDSA-P256"], [83, 89]);
    assert.deepStrictEqual(lines["ECDH-P384"], [85]);
    // The digest of `RSA.Create(1024).SignData(...)` has no key size, and no
    // good key carries a finding about a weak one.
    for (const component of result.components) {
      const sizes = valuesOf(component, "cdx:dosai:crypto:keySizeBits");
      assert.ok(
        !sizes.length || /^(?:RSA|(?:RSA|DSA)-1024)$/.test(component.name),
        `${component.name}: ${sizes}`,
      );
    }
    // The findings that contradict the code of the call go to the project.
    assert.ok(
      result.metadataProperties.some(
        (property) => property.value === "DOSAI-CRYPTO-WEAK-KEY-SIZE",
      ),
    );
  });
});

describe("key sizes and curves of Java KeyPairGenerator flows", () => {
  const usage = (name, ...calls) => {
    const codes = [
      name,
      `KeyPairGenerator.getInstance("${name}")`,
      ...calls,
      "kpg.generateKeyPair()",
    ];
    return algorithmUsagesFromFlowNode(name, flowAlgorithmHints(codes))[0];
  };

  it("reads the size of an RSAKeyGenParameterSpec", () => {
    const initialize = (size) =>
      `kpg.initialize(new RSAKeyGenParameterSpec(${size}, RSAKeyGenParameterSpec.F4))`;
    assert.strictEqual(usage("RSA", initialize("1024")).name, "RSA-1024");
    assert.strictEqual(usage("RSA", initialize("4096")).name, "RSA-4096");
    assert.strictEqual(usage("RSA", initialize("bits")).name, "RSA");
  });

  it("reads a size only when it is the whole argument", () => {
    for (const [argument, name] of [
      ["1024", "RSA-1024"],
      ["1024, new SecureRandom()", "RSA-1024"],
      ["2_048", "RSA-2048"],
      ["1024 * 4", "RSA"],
      ["1024 << 1", "RSA"],
      ['Integer.getInteger("rsa.bits", 1024)', "RSA"],
      ["WEAK_BITS", "RSA"],
    ]) {
      assert.strictEqual(
        usage("RSA", `kpg.initialize(${argument})`).name,
        name,
        argument,
      );
    }
  });

  it("sizes a DSA key", () => {
    assert.strictEqual(usage("DSA", "kpg.initialize(1024)").name, "DSA-1024");
    assert.strictEqual(usage("DSA", "kpg.initialize(3072)").name, "DSA-3072");
    assert.strictEqual(usage("DSA").name, "DSA");
  });

  it("names the curve that the size of an EC key selects", () => {
    for (const [size, name] of [
      [192, "ECDSA-P192"],
      [224, "ECDSA-P224"],
      [256, "ECDSA-P256"],
      [384, "ECDSA-P384"],
      [521, "ECDSA-P521"],
      // JDK and Bouncy Castle disagree about other sizes.
      [239, "ECDSA"],
      [1024, "ECDSA"],
    ]) {
      assert.strictEqual(usage("EC", `kpg.initialize(${size})`).name, name);
    }
    // Without a KeyPairGenerator the size belongs to something else.
    assert.strictEqual(
      resolveFlowAlgorithmName("EC", { asymmetricKeySize: 256 }).name,
      "ECDSA",
    );
  });

  it("gives a curve below 256 bits to the key that uses it", () => {
    for (const [curve, name] of [
      ["secp192r1", "ECDSA-P192"],
      ["prime192v1", "ECDSA-P192"],
      ["secp224r1", "ECDSA-P224"],
    ]) {
      assert.strictEqual(
        usage("EC", `kpg.initialize(new ECGenParameterSpec("${curve}"))`).name,
        name,
      );
    }
  });

  it("does not size a key from the generator of another algorithm", () => {
    // atom can continue the flow of a strong key into the next generator of
    // the same method.
    const from = (name, ...codes) =>
      algorithmUsagesFromFlowNode(
        name,
        flowAlgorithmHints([name, ...codes]),
      )[0];
    const weakDsa = [
      'KeyPairGenerator.getInstance("DSA")',
      "weak.initialize(1024)",
    ];
    assert.strictEqual(from("RSA", ...weakDsa).name, "RSA");
    assert.strictEqual(
      from("RSA", 'KeyPairGenerator.getInstance("RSA")', ...weakDsa).name,
      "RSA",
    );
    const weakCurve = from(
      "RSA",
      'KeyPairGenerator.getInstance("EC")',
      'kpg.initialize(new ECGenParameterSpec("secp192r1"))',
    );
    assert.strictEqual(weakCurve.name, "RSA");
    assert.strictEqual(weakCurve.curve, undefined);
  });
});
