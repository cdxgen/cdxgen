import { assert, describe, it } from "poku";

import {
  dotnetCurve,
  dotnetKeys,
  statedDotnetKey,
  weakKeyFinding,
} from "./dotnetKeySizes.js";

const NAMESPACE = "System.Security.Cryptography.";
const operation = (symbol, code, path = "Keys.cs") => ({
  Symbol: symbol,
  Code: code,
  Location: { Path: path, LineNumber: 1 },
});
const sizeOf = (symbol, code, path) =>
  statedDotnetKey(operation(symbol, code, path), "rsa")?.keyBits;

describe("statedDotnetKey()", () => {
  it("reads the size argument of a call whose symbol is known", () => {
    for (const [symbol, code, size] of [
      ["RSA.Create(int)", "RSA.Create(1024)", 1024],
      ["RSA.Create(int)", "Create( 2_048 )", 2048],
      ["RSA.Create(Integer)", "rsa.create(1024)", 1024],
      ["RSACng..ctor(int)", "new(3072)", 3072],
      ["RSAOpenSsl..ctor(int)", "new RSAOpenSsl(1024)", 1024],
      [
        "RSACryptoServiceProvider..ctor(int,CspParameters)",
        "new RSACryptoServiceProvider(parameters: p, dwKeySize: 1024)",
        1024,
      ],
      [
        "RSACryptoServiceProvider..ctor(Integer)",
        "New RSACryptoServiceProvider(dwKeySize:=1024)",
        1024,
      ],
      ["RSACng..ctor()", "new RSACng { KeySize = 1024 }", 1024],
      ["RSACng..ctor()", "New RSACng With {.KeySize = 1024}", 1024],
      ["RSACng..ctor(int)", "new RSACng(1024) { KeySize = 4096 }", 4096],
    ]) {
      assert.strictEqual(sizeOf(`${NAMESPACE}${symbol}`, code), size, code);
    }
  });

  it("reads no size where the call states none", () => {
    for (const [symbol, code] of [
      ["RSA.Create(int)", "RSA.Create(1024 * 4)"],
      ["RSA.Create(int)", "RSA.Create(strong ? 4096 : 1024)"],
      ["RSA.Create(int)", "RSA.Create(Bits(1024))"],
      ["RSA.Create(int)", "RSA.Create(WeakBits)"],
      ["RSA.Create(int)", "RSA.Create(     // 1024     bits)"],
      ["RSA.Create(int)", "RSA.Create(1024"],
      ["RSA.Create(string)", 'RSA.Create("1024")'],
      ["RSA.Create(string)", "RSA.Create(1024)"],
      ["RSACng..ctor(int)", "new RSACng(1024) { KeySize = bits }"],
      // 0 asks for the default size of the provider.
      [
        "RSACryptoServiceProvider..ctor(int)",
        "new RSACryptoServiceProvider(0)",
      ],
      [
        "RSACryptoServiceProvider..ctor(CspParameters)",
        "new RSACryptoServiceProvider(new CspParameters(1024))",
      ],
      // The key of another party.
      [
        "RSA.Encrypt(byte[],RSAEncryptionPadding)",
        "strong.Encrypt(RSA.Create(1024).ExportRSAPublicKey(), padding)",
      ],
    ]) {
      assert.strictEqual(
        sizeOf(`${NAMESPACE}${symbol}`, code),
        undefined,
        code,
      );
    }
  });

  it("reads a whole line of F# source, which has no resolved symbols", () => {
    for (const [code, size] of [
      ["let weak () = RSA.Create(1024)", 1024],
      ["let weak = new RSACryptoServiceProvider(1024)", 1024],
      [
        "let k = System.Security.Cryptography.RSA.Create(2048) // RSA.Create(1024)",
        2048,
      ],
      ["let strong = RSA.Create((* 1024 *) 2048)", 2048],
      ["pair (RSA.Create(2048), RSA.Create(2048))", 2048],
      ["pair (RSA.Create(2048), RSA.Create(1024))", undefined],
      ["pair (RSA.Create(bits), RSA.Create(1024))", undefined],
      ['log "RSA.Create(1024)"', undefined],
      ['log (@"C:\\", RSA.Create(2048), "RSA.Create(1024)")', 2048],
      ["let k = MyRSA.Create(1024)", undefined],
      ["let k = Vendor.RSA.Create(1024)", undefined],
      ["let k = DSA.Create(1024)", undefined],
    ]) {
      assert.strictEqual(sizeOf("RSA", code, "Keys.fs"), size, code);
    }
  });

  it("does not take a class of the project for a .NET type", () => {
    // The text pass of dosai reports these lines without a resolved symbol.
    const line = "Console.WriteLine(RSA.Create(1024));";
    assert.strictEqual(sizeOf("RSA", line, "Program.cs"), undefined);
    assert.strictEqual(sizeOf("RSA", line, "Program.vb"), undefined);
    assert.strictEqual(
      sizeOf("Vendor.RSA.Create(int)", "RSA.Create(1024)", "Program.cs"),
      undefined,
    );
  });

  it("ends a Visual Basic string at its quote and a comment at the line", () => {
    const signed = `${NAMESPACE}RSA.SignData(Byte())`;
    assert.strictEqual(
      sizeOf(signed, "RSA.Create(2048).SignData(d) ' RSA.Create(1024)", "K.vb"),
      2048,
    );
    assert.strictEqual(
      sizeOf(
        signed,
        'New RSACng(2048).SignData("C:\\", "RSA.Create(1024)")',
        "K.vb",
      ),
      2048,
    );
  });

  it("reads a key created and used in one call", () => {
    assert.strictEqual(
      sizeOf(
        `${NAMESPACE}RSA.SignData(byte[],HashAlgorithmName)`,
        "RSA.Create(1024).SignData(d, HashAlgorithmName.SHA256)",
      ),
      1024,
    );
  });

  it("states the curve of an elliptic-curve key, never a modulus", () => {
    const keyOf = (symbol, code) =>
      statedDotnetKey(operation(`${NAMESPACE}${symbol}`, code), "ec");
    assert.deepStrictEqual(keyOf("ECDsaCng..ctor(int)", "new ECDsaCng(256)"), {
      curve: "P-256",
    });
    assert.strictEqual(
      keyOf("ECDsaCng..ctor(int)", "new ECDsaCng(192)"),
      undefined,
    );
    assert.deepStrictEqual(
      keyOf(
        "ECDiffieHellman.Create(System.Security.Cryptography.ECCurve)",
        'ECDiffieHellman.Create(curve: ECCurve.CreateFromFriendlyName("secp160r1"))',
      ),
      { curve: "secp160r1" },
    );
    assert.strictEqual(
      keyOf(
        "ECDsa.Create(System.Security.Cryptography.ECCurve)",
        "ECDsa.Create(c)",
      ),
      undefined,
    );
  });
});

describe("dotnetCurve()", () => {
  it("reads the ways .NET names a curve", () => {
    for (const [text, curve] of [
      ["ECCurve.NamedCurves.nistP256", { curve: "P-256" }],
      [
        "global::System.Security.Cryptography.ECCurve.NamedCurves.nistP521",
        { curve: "P-521" },
      ],
      ["ECCurve.NamedCurves.brainpoolP160r1", { curve: "brainpoolP160r1" }],
      ['ECCurve.CreateFromFriendlyName("nistP192")', { curve: "P-192" }],
      ['ECCurve.CreateFromFriendlyName("ECDSA_P384")', { curve: "P-384" }],
      ['ECCurve.CreateFromFriendlyName("secP256k1")', { curve: "secp256k1" }],
      [
        'ECCurve.CreateFromValue("1.2.840.10045.3.1.1")',
        { curveOid: "1.2.840.10045.3.1.1" },
      ],
      [
        'ECCurve.CreateFromOid(new Oid("1.3.132.0.34"))',
        { curveOid: "1.3.132.0.34" },
      ],
      [
        'ECCurve.CreateFromOid(Oid.FromFriendlyName("nistP256", OidGroup.All))',
        { curve: "P-256" },
      ],
      ['ECCurve.CreateFromFriendlyName("no-such-curve")', undefined],
      ['ECCurve.CreateFromValue("1.2.3.4")', undefined],
      ["ECCurve.CreateFromFriendlyName(name)", undefined],
      [
        'strong ? ECCurve.NamedCurves.nistP256 : ECCurve.CreateFromFriendlyName("nistP192")',
        undefined,
      ],
    ]) {
      assert.deepStrictEqual(dotnetCurve(text), curve, text);
    }
  });
});

describe("weakKeyFinding()", () => {
  const finding = (Summary) =>
    weakKeyFinding({ RuleId: "DOSAI-CRYPTO-WEAK-KEY-SIZE", Summary });

  it("rejects the RSA limit for an elliptic-curve key", () => {
    assert.deepStrictEqual(finding("ECDsa key size 256 bits is below 2048."), {
      family: "ec",
      keyBits: 256,
      wrong: true,
    });
    assert.deepStrictEqual(
      finding("ECDiffieHellman key size 192 bits is below 2048."),
      { family: "ec", keyBits: 192 },
    );
    assert.deepStrictEqual(
      finding("RSACng key size 1024 bits is below 2048."),
      {
        family: "rsa",
        keyBits: 1024,
      },
    );
    assert.strictEqual(
      weakKeyFinding({ RuleId: "DOSAI-CRYPTO-ECB-MODE" }),
      undefined,
    );
  });
});

describe("dotnetKeys()", () => {
  const familyOf = (name) => (name === "RSA" ? "rsa" : undefined);
  const at = (LineNumber) => ({ Path: "Keys.cs", LineNumber });
  const create = (Id, line, MethodId = "M()", code = "RSA.Create()") => ({
    Id,
    Algorithm: "RSA",
    Symbol: `${NAMESPACE}RSA.Create(${code === "RSA.Create()" ? "" : "int"})`,
    Code: code,
    MethodId,
    Location: at(line),
  });
  const weak = (line, extra = {}) => ({
    RuleId: "DOSAI-CRYPTO-WEAK-KEY-SIZE",
    Summary: "RSA key size 1024 bits is below 2048.",
    MethodId: "M()",
    SinkOperationIds: [],
    Location: at(line),
    ...extra,
  });
  const keysOf = (Operations, Findings) =>
    Object.fromEntries(dotnetKeys({ Operations, Findings }, familyOf).keys);

  it("joins a KeySize finding to the only key made before it in the method", () => {
    assert.deepStrictEqual(keysOf([create("a", 3)], [weak(4)]), {
      a: { keyBits: 1024 },
    });
    // Two keys in the method, another method, a finding before the key, and
    // no method at all.
    assert.deepStrictEqual(
      keysOf([create("a", 3), create("b", 5)], [weak(6)]),
      {},
    );
    assert.deepStrictEqual(keysOf([create("a", 3, "N()")], [weak(4)]), {});
    assert.deepStrictEqual(keysOf([create("a", 9)], [weak(4)]), {});
    assert.deepStrictEqual(
      keysOf([create("a", 3)], [weak(4, { MethodId: undefined })]),
      {},
    );
    // Two sizes for one key.
    assert.deepStrictEqual(
      keysOf(
        [create("a", 3)],
        [weak(4), weak(5, { Summary: "RSA key size 512 bits is below 2048." })],
      ),
      {},
    );
  });

  it("believes the code of a call before a finding on its line", () => {
    assert.deepStrictEqual(
      keysOf(
        [create("a", 3, "M()", "RSA.Create(2048)")],
        [weak(3, { SinkOperationIds: ["a"] })],
      ),
      { a: { keyBits: 2048 } },
    );
  });

  it("reads a report without operations or findings", () => {
    assert.strictEqual(dotnetKeys({}, familyOf).keys.size, 0);
    assert.strictEqual(dotnetKeys(undefined, familyOf).keys.size, 0);
  });
});
