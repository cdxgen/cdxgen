import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  collectSwiftCryptoComponents,
  swiftUsrSegments,
} from "./swiftCrypto.js";

const fixtureDir = join(
  fileURLToPath(new URL(".", import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "cbom-swift-crypto",
);
const slice = JSON.parse(
  readFileSync(join(fixtureDir, "semantics-slice.json"), "utf-8"),
);

describe("swiftUsrSegments()", () => {
  it("decodes the length-prefixed module path", () => {
    assert.deepEqual(swiftUsrSegments("s:9CryptoKit8InsecureO3MD5V"), [
      "CryptoKit",
      "Insecure",
      "MD5",
    ]);
    assert.deepEqual(
      swiftUsrSegments("s:9CryptoKit4P256O12KeyAgreementO07PrivateD0V"),
      ["CryptoKit", "P256", "KeyAgreement", "Private"],
    );
  });
});

describe("collectSwiftCryptoComponents() (#4954)", () => {
  const components = collectSwiftCryptoComponents(slice, fixtureDir);
  const byName = new Map(components.map((c) => [c.name, c]));

  it("reads Insecure.MD5 as a digest with its occurrence", () => {
    const md5 = byName.get("MD5");
    assert.ok(md5, components.map((c) => c.name).join(","));
    assert.strictEqual(md5.cryptoProperties.oid, "1.2.840.113549.2.5");
    assert.strictEqual(
      md5.cryptoProperties.algorithmProperties.primitive,
      "hash",
    );
    assert.deepStrictEqual(
      md5.evidence.occurrences.map((o) => [o.location, o.line]),
      [["Sources/CryptoFx/main.swift", 6]],
    );
  });

  it("reads P256.KeyAgreement as ECDH on P-256 with keyderive", () => {
    const ecdh = byName.get("ECDH-P256");
    assert.ok(ecdh, components.map((c) => c.name).join(","));
    assert.strictEqual(
      ecdh.cryptoProperties.algorithmProperties.ellipticCurve,
      "nist/P-256",
    );
    assert.strictEqual(
      ecdh.cryptoProperties.algorithmProperties.primitive,
      "key-agree",
    );
    assert.deepStrictEqual(
      ecdh.cryptoProperties.algorithmProperties.cryptoFunctions,
      ["keygen", "keyderive"],
    );
    assert.deepStrictEqual(
      ecdh.evidence.occurrences.map((o) => o.line),
      [11, 12],
    );
  });

  it("reads CCCrypt with its DES algorithm and PKCS7 option as CBC, the CCCrypt default without kCCOptionECBMode", () => {
    const des = byName.get("DES");
    assert.ok(des, components.map((c) => c.name).join(","));
    assert.strictEqual(des.cryptoProperties.oid, "1.3.36.3.1.1");
    assert.strictEqual(
      des.cryptoProperties.algorithmProperties.padding,
      "pkcs7",
    );
    assert.strictEqual(
      des.cryptoProperties.algorithmProperties.mode,
      "cbc",
      "CCCrypt runs CBC unless kCCOptionECBMode is passed; kCCOptionPKCS7Padding is the padding only",
    );
    assert.deepStrictEqual(
      des.evidence.occurrences.map((o) => o.line),
      [19],
    );
  });

  const sliceOf = (obfuscatedSymbols, symbolLocations) => ({
    projectPath: "/p",
    fileIndexes: {
      "/p/A.swift": { obfuscatedSymbols, symbolLocations },
    },
  });
  const summary = (components) =>
    components.map((c) => ({
      name: c.name,
      mode: c.cryptoProperties.algorithmProperties?.mode,
      padding: c.cryptoProperties.algorithmProperties?.padding,
      lines: c.evidence.occurrences.map((o) => o.line),
    }));

  it("sizes CommonCrypto AES from kCCKeySizeAES*, not from kCCAlgorithmAES128, across a multi-line call", () => {
    const components = collectSwiftCryptoComponents(
      sliceOf(
        {
          "CCCrypt(_:algorithm:options:key:keyLength:iv:input:inputLength:output:outputLength:)":
            "c:@F@CCCrypt",
          kCCAlgorithmAES128: "c:@Ea@kCCAlgorithmAES128@kCCAlgorithmAES128",
          kCCAlgorithmAES: "c:@Ea@kCCAlgorithmAES128@kCCAlgorithmAES",
          kCCOptionECBMode: "c:@Ea@kCCOptionPKCS7Padding@kCCOptionECBMode",
          kCCOptionPKCS7Padding:
            "c:@Ea@kCCOptionPKCS7Padding@kCCOptionPKCS7Padding",
          kCCKeySizeAES256: "c:@Ea@kCCKeySizeAES128@kCCKeySizeAES256",
          kCCKeySizeAES192: "c:@Ea@kCCKeySizeAES128@kCCKeySizeAES192",
        },
        {
          // One argument per line: the call on 10, its enums on 11-13.
          "CCCrypt(_:algorithm:options:key:keyLength:iv:input:inputLength:output:outputLength:)":
            [10, 20],
          kCCAlgorithmAES128: [11],
          kCCOptionPKCS7Padding: [12],
          kCCKeySizeAES256: [13],
          // The second call uses kCCAlgorithmAES with the ECB option.
          kCCAlgorithmAES: [20],
          kCCOptionECBMode: [21],
          kCCKeySizeAES192: [22],
        },
      ),
      "/p",
    );
    assert.deepStrictEqual(summary(components), [
      { name: "AES-192-ECB", mode: "ecb", padding: undefined, lines: [20] },
      { name: "AES-256-CBC", mode: "cbc", padding: "pkcs7", lines: [10] },
    ]);
  });

  it("emits no AES identity when the call states no key size", () => {
    const components = collectSwiftCryptoComponents(
      sliceOf(
        {
          CCCrypt: "c:@F@CCCrypt",
          kCCAlgorithmAES128: "c:@Ea@kCCAlgorithmAES128@kCCAlgorithmAES128",
        },
        { CCCrypt: [5], kCCAlgorithmAES128: [5] },
      ),
      "/p",
    );
    assert.deepStrictEqual(components, []);
  });

  it("reads the kCCMode argument of CCCryptorCreateWithMode", () => {
    const components = collectSwiftCryptoComponents(
      sliceOf(
        {
          CCCryptorCreateWithMode: "c:@F@CCCryptorCreateWithMode",
          kCCAlgorithmAES: "c:@Ea@kCCAlgorithmAES128@kCCAlgorithmAES",
          kCCModeCFB8: "c:@Ea@kCCModeECB@kCCModeCFB8",
          kCCModeECB: "c:@Ea@kCCModeECB@kCCModeECB",
          ccNoPadding: "c:@Ea@ccNoPadding@ccNoPadding",
          kCCKeySizeAES128: "c:@Ea@kCCKeySizeAES128@kCCKeySizeAES128",
        },
        {
          CCCryptorCreateWithMode: [3, 30],
          kCCModeECB: [3],
          ccNoPadding: [3],
          kCCAlgorithmAES: [4, 31],
          kCCKeySizeAES128: [5, 32],
          // CFB8 has no registry entry, so the second call yields nothing.
          kCCModeCFB8: [30],
        },
      ),
      "/p",
    );
    assert.deepStrictEqual(summary(components), [
      { name: "AES-128-ECB", mode: "ecb", padding: "raw", lines: [3] },
    ]);
  });

  it("reads CryptoKit HMAC<SHA256> as HMAC-SHA-256 and the CommonCrypto HMAC and streaming digest calls", () => {
    const components = collectSwiftCryptoComponents(
      sliceOf(
        {
          HMAC: "s:9CryptoKit4HMACV",
          SHA256: "s:9CryptoKit6SHA256V",
          SHA384: "s:9CryptoKit6SHA384V",
          CCHmacInit: "c:@F@CCHmacInit",
          kCCHmacAlgSHA512: "c:@Ea@kCCHmacAlgSHA1@kCCHmacAlgSHA512",
          CC_SHA1_Init: "c:@F@CC_SHA1_Init",
          CC_SHA1_Final: "c:@F@CC_SHA1_Final",
          CC_SHA256_DIGEST_LENGTH: "c:@macro@CC_SHA256_DIGEST_LENGTH",
        },
        {
          HMAC: [4],
          SHA256: [4],
          // A plain digest elsewhere stays a digest.
          SHA384: [6],
          CCHmacInit: [8],
          kCCHmacAlgSHA512: [9],
          CC_SHA1_Init: [12],
          CC_SHA1_Final: [14],
          CC_SHA256_DIGEST_LENGTH: [16],
        },
      ),
      "/p",
    );
    assert.deepStrictEqual(
      summary(components).map(({ name, lines }) => ({ name, lines })),
      [
        { name: "HMAC-SHA-256", lines: [4] },
        { name: "HMAC-SHA-512", lines: [8] },
        { name: "SHA-1", lines: [12, 14] },
        { name: "SHA-384", lines: [6] },
      ],
    );
  });

  it("names PBKDF2 with the digest of its pseudorandom function argument", () => {
    const pbkdf2Of = (prf) => {
      const names = { CCKeyDerivationPBKDF: "c:@F@CCKeyDerivationPBKDF" };
      const lines = { CCKeyDerivationPBKDF: [4] };
      if (prf) {
        names[prf] = `c:@${prf}`;
        lines[prf] = [6];
      }
      return collectSwiftCryptoComponents(sliceOf(names, lines), "/p");
    };
    for (const [prf, name] of [
      ["kCCPRFHmacAlgSHA1", "PBKDF2-SHA-1"],
      ["kCCPRFHmacAlgSHA256", "PBKDF2-SHA-256"],
      ["kCCPRFHmacAlgUnknown", "PBKDF2"],
      [undefined, "PBKDF2"],
    ]) {
      const [component, ...others] = pbkdf2Of(prf);
      assert.deepStrictEqual(others, []);
      assert.strictEqual(component.name, name);
      assert.strictEqual(
        component.cryptoProperties.oid,
        "1.2.840.113549.1.5.12",
      );
      assert.strictEqual(
        component.cryptoProperties.algorithmProperties.parameterSetIdentifier,
        name === "PBKDF2" ? undefined : name.slice("PBKDF2-".length),
      );
    }
  });

  it("emits nothing for an empty or foreign slice", () => {
    assert.deepStrictEqual(collectSwiftCryptoComponents({}, fixtureDir), []);
    assert.deepStrictEqual(
      collectSwiftCryptoComponents(
        {
          fileIndexes: {
            "Sources/App/main.swift": {
              obfuscatedSymbols: { Data: "s:10Foundation4DataV" },
              symbolLocations: { Data: [3] },
            },
          },
        },
        fixtureDir,
      ),
      [],
    );
  });

  it("takes no Swift function for the CommonCrypto one of the same name", () => {
    const names = (usr) =>
      collectSwiftCryptoComponents(
        {
          projectPath: "",
          fileIndexes: {
            "Sources/App/main.swift": {
              obfuscatedSymbols: { "CC_SHA1(_:)": usr },
              symbolLocations: { "CC_SHA1(_:)": [4] },
            },
          },
        },
        fixtureDir,
      ).map((component) => component.name);
    assert.deepStrictEqual(names("s:3App7CC_SHA1ySiSSF"), []);
    assert.deepStrictEqual(names("c:@F@CC_SHA1"), ["SHA-1"]);
  });
});
