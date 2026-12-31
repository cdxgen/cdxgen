import { assert, it } from "poku";

import { algorithmUsagesFromFlowNode } from "./cbomutils.js";
import { pythonCryptoNode, pythonFlowContext } from "./pythonCrypto.js";
import { addPythonUsageCrypto } from "./pythonCryptoUsages.js";

const PRIMITIVES = "cryptography.hazmat.primitives";
const EC = `${PRIMITIVES}.asymmetric.ec`;

// Records as atom 4.0.13 writes them, trimmed. An imported name lists its
// calls under the module, and the function repeats each call without it.
const imported = (typeFullName, ...calls) => ({
  targetObj: {
    name: typeFullName.split(".").at(-1),
    typeFullName,
    label: "LOCAL",
  },
  definedBy: { name: "import", typeFullName: "import", label: "CALL" },
  argToCalls: calls,
  invokedCalls: [],
});
const call = (callName, resolvedMethod, lineNumber, position, column = 1) => ({
  callName,
  resolvedMethod,
  position,
  lineNumber,
  columnNumber: column,
});
const inFunction = (...calls) => ({
  targetObj: { name: "__init__", typeFullName: "", label: "CALL" },
  argToCalls: [],
  invokedCalls: calls,
});
const slices = (moduleUsages, functions = {}, fileName = "app.py") => ({
  objectSlices: [
    { fullName: "app", fileName, usages: moduleUsages },
    ...Object.entries(functions).map(([name, usages]) => ({
      fullName: `app.${name}`,
      fileName,
      usages,
    })),
  ],
});
const read = (slice, components = [], pools = {}, imports = {}) => {
  addPythonUsageCrypto(slice, components, pools, imports);
  return components;
};
const summary = (components) =>
  components
    .map(
      (c) =>
        `${c.name}@${c.evidence.occurrences.map((o) => o.line).join(",")} [${(
          c.cryptoProperties.algorithmProperties?.cryptoFunctions || []
        ).join(",")}]`,
    )
    .sort();
const flowComponent = (name, ref, line, cryptoFunctions) => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": ref,
  cryptoProperties: {
    assetType: "algorithm",
    algorithmProperties: { cryptoFunctions },
  },
  properties: [{ name: "cdx:crypto:sourceType", value: "atom:crypto-flow" }],
  evidence: { occurrences: [{ location: "app.py", line }] },
});

it("names a class that is called through a variable", () => {
  // Algorithm = SHA256, then Algorithm() in run().
  const components = read(
    slices(
      [
        imported(
          `${PRIMITIVES}.hashes.SHA256`,
          call("Algorithm", "Algorithm.__init__", 10, -1),
        ),
        {
          targetObj: { name: "H", typeFullName: "sha512", label: "LOCAL" },
          definedBy: { name: "hashlib.sha512", typeFullName: "ANY" },
          argToCalls: [call("H", "H.__init__", 12, -1)],
        },
        imported("Crypto.Cipher.DES3", call("new", "D.new", 13, 0)),
      ],
      { run: [inFunction(call("Algorithm", "Algorithm.__init__", 10))] },
    ),
  );
  assert.deepStrictEqual(summary(components), [
    "3DES@13 []",
    "SHA-256@10 []",
    "SHA-512@12 []",
  ]);
  const sha256 = components.find((c) => c.name === "SHA-256");
  assert.strictEqual(sha256.evidence.occurrences[0].symbol, "run");
  assert.strictEqual(sha256.evidence.callstack, undefined);
  assert.ok(
    sha256.properties.some(
      (p) =>
        p.name === "cdx:crypto:sourceType" && p.value === "atom:crypto-usage",
    ),
  );
});

it("names a class attribute and a cipher kept on self without a key size", () => {
  const cipher = `${PRIMITIVES}.ciphers`;
  const components = read(
    slices(
      [
        imported(
          `${PRIMITIVES}.hashes.SHA1`,
          call("SHA1", `${PRIMITIVES}.hashes.SHA1.__init__`, 33, -1),
        ),
      ],
      {
        create: [
          inFunction(
            call("AES", `${cipher}.algorithms.AES.__init__`, 73, null, 30),
            call("CTR", `${cipher}.modes.CTR.__init__`, 73, null, 45),
            call("Cipher", `${cipher}.Cipher.__init__`, 73, null, 23),
          ),
        ],
      },
    ),
  );
  assert.deepStrictEqual(summary(components), ["AES-CTR@73 []", "SHA-1@33 []"]);
  const aes = components.find((c) => c.name === "AES-CTR");
  assert.strictEqual(aes.cryptoProperties.oid, undefined);
  assert.strictEqual(aes.cryptoProperties.algorithmProperties.mode, "ctr");
});

it("gives a mode only to the cipher it belongs to", () => {
  const cipher = `${PRIMITIVES}.ciphers`;
  const components = read(
    slices([], {
      run: [
        inFunction(
          call("AES", `${cipher}.algorithms.AES.__init__`, 5),
          call("Camellia", `${cipher}.algorithms.Camellia.__init__`, 6),
          call("CBC", `${cipher}.modes.CBC.__init__`, 7, null, 20),
          call("Cipher", `${cipher}.Cipher.__init__`, 7),
        ),
      ],
    }),
  );
  assert.deepStrictEqual(summary(components), ["AES@5 []", "Camellia@6 []"]);
});

it("names ML-KEM and joins the operations of its key", () => {
  const mlkem = `${PRIMITIVES}.asymmetric.mlkem.MLKEM768`;
  assert.deepStrictEqual(
    summary(
      read(
        slices([], {
          run: [
            inFunction(
              call("generate", `${mlkem}PrivateKey.generate`, 7),
              call("public_key", `${mlkem}PrivateKey.public_key`, 8),
              call("encapsulate", `${mlkem}PublicKey.encapsulate`, 8, null, 9),
            ),
          ],
        }),
      ),
    ),
    ["ML-KEM-768@7 [keygen,encapsulate]"],
  );
});

it("names an elliptic curve key by what its function does with it", () => {
  const curveFlow = (curve, line) =>
    flowComponent(
      `ECDSA-${curve}`,
      `crypto/algorithm/EC-${curve}@1.2.840.10045.2.1-${curve}`,
      line,
      ["keygen"],
    );
  const components = read(
    slices([], {
      agree: [
        inFunction(
          call("SECP256R1", `${EC}.SECP256R1.__init__`, 6, null, 35),
          call("generate_private_key", `${EC}.generate_private_key`, 6),
          call("ECDH", `${EC}.ECDH.__init__`, 7),
        ),
      ],
      sign: [
        inFunction(
          call("SECP384R1", `${EC}.SECP384R1.__init__`, 11, null, 35),
          call("ECDSA", `${EC}.ECDSA.__init__`, 12),
        ),
      ],
    }),
    [curveFlow("P256", 6), curveFlow("P384", 11)],
  );
  assert.deepStrictEqual(summary(components), [
    "ECDH-P256@6 [keygen,keyderive]",
    "ECDH@7 []",
    "ECDSA-P384@11 [keygen]",
    "ECDSA@12 []",
  ]);
  const properties = components.find((c) => c.name === "ECDH-P256")
    .cryptoProperties.algorithmProperties;
  assert.strictEqual(properties.algorithmFamily, "ECDH");
  assert.strictEqual(properties.primitive, "key-agree");
});

it("does not guess the use of a key that leaves its function", () => {
  // builder.sign(key) of a certificate names no ECDSA, and another function
  // of the file agrees on a secret with its own key.
  const curve = "P384";
  const key = flowComponent(
    `ECDSA-${curve}`,
    `crypto/algorithm/EC-${curve}@1.2.840.10045.2.1-${curve}`,
    6,
    ["keygen"],
  );
  const slice = slices([], {
    certificate: [
      inFunction(
        call("SECP384R1", `${EC}.SECP384R1.__init__`, 6, null, 35),
        call("generate_private_key", `${EC}.generate_private_key`, 6),
      ),
    ],
    // The curve is an argument.
    agree: [
      inFunction(
        call("generate_private_key", `${EC}.generate_private_key`, 9),
        call("ECDH", `${EC}.ECDH.__init__`, 9, null, 40),
      ),
    ],
  });
  assert.deepStrictEqual(summary(read(slice, [key])), [
    "ECDH@9 []",
    "ECDSA-P384@6 [keygen]",
  ]);
});

it("names 3DES without a mode the slice does not state", () => {
  const cipher = `${PRIMITIVES}.ciphers`;
  const tripleDes = "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES";
  const calls = [
    call("TripleDES", `${tripleDes}.__init__`, 5),
    call("ECB", `${cipher}.modes.ECB.__init__`, 5, null, 20),
  ];
  assert.deepStrictEqual(
    summary(read(slices([], { run: [inFunction(calls[0])] }))),
    ["3DES@5 []"],
  );
  assert.deepStrictEqual(
    summary(read(slices([], { run: [inFunction(...calls)] }))),
    ["des-EDE@5 []"],
  );
  assert.deepStrictEqual(
    summary(
      read(
        slices([], {
          run: [
            inFunction(
              calls[0],
              call("CFB", `${cipher}.modes.CFB.__init__`, 6, null, 20),
            ),
          ],
        }),
      ),
    ),
    ["3DES-CFB@5 []"],
  );
  // The flow has the mode from the arguments.
  assert.deepStrictEqual(
    summary(
      read(
        slices([], {
          run: [inFunction(call("new", "Crypto.Cipher.DES3.new", 5))],
        }),
        [flowComponent("des-EDE", "crypto/algorithm/des-EDE@x", 5, [])],
      ),
    ),
    ["des-EDE@5 []"],
  );
});

it("names the HMAC of PyCryptodome and of the standard library", () => {
  assert.deepStrictEqual(
    summary(
      read(
        slices([], {
          run: [
            inFunction(
              call("new", "Crypto.Hash.HMAC.new", 3),
              call("new", "hmac.new", 4),
            ),
          ],
        }),
      ),
    ),
    ["HMAC@3,4 []"],
  );
});

it("adds nothing at a line where a flow says as much or more", () => {
  const rsa = flowComponent(
    "RSA-3072",
    "crypto/algorithm/RSA-3072@1.2.840.113549.1.1.1-3072",
    4,
    ["keygen"],
  );
  const slice = slices([], {
    run: [
      inFunction(
        call(
          "generate_private_key",
          `${PRIMITIVES}.asymmetric.rsa.generate_private_key`,
          4,
        ),
      ),
    ],
  });
  assert.deepStrictEqual(summary(read(slice, [rsa])), ["RSA-3072@4 [keygen]"]);
  assert.deepStrictEqual(summary(read(slice)), ["RSA@4 [keygen]"]);
});

it("moves a flow's sighting of a method call to where the key is made", () => {
  const rsa = `${PRIMITIVES}.asymmetric.rsa`;
  // A flow node may have no column.
  for (const place of ["app.py:13", "app.py:13:4"]) {
    const flow = flowComponent(
      "RSA",
      "crypto/algorithm/RSA@1.2.840.113549.1.1.1",
      13,
      ["encrypt"],
    );
    flow.properties.push({ name: "cdx:crypto:sourceLocation", value: place });
    const components = read(
      slices([], {
        run: [
          inFunction(
            call("generate_private_key", `${rsa}.generate_private_key`, 11),
            call("encrypt", `${rsa}.RSAPublicKey.encrypt`, 13),
          ),
        ],
      }),
      [flow],
    );
    assert.deepStrictEqual(summary(components), ["RSA@11 [keygen,encrypt]"]);
    assert.ok(
      !components[0].properties.some(({ value }) => value === place),
      place,
    );
  }
});

it("names nothing where no algorithm of a library is called", () => {
  const sha256 = `${PRIMITIVES}.hashes.SHA256`;
  const quiet = [
    // Imported, renamed, checked with isinstance or passed on: no call of it.
    slices([
      imported(sha256),
      imported(sha256, call("isinstance", "__builtin.isinstance", 7, 1)),
      imported(sha256, call("show", "app.show", 8, 1)),
    ]),
    // A class of the project itself.
    slices([
      imported("hashes", call("SHA256", "hashes.SHA256.__init__", 7, 0)),
    ]),
    // Parts of the library that are no algorithm.
    slices([], {
      run: [
        inFunction(
          call("PKCS7", `${PRIMITIVES}.padding.PKCS7.__init__`, 1),
          call("bytes_eq", `${PRIMITIVES}.constant_time.bytes_eq`, 2),
          call("CTR", `${PRIMITIVES}.ciphers.modes.CTR.__init__`, 3),
          call("Name", "cryptography.x509.Name.__init__", 4),
          call("compare_digest", "hmac.compare_digest", 5),
        ),
      ],
    }),
    // An object the caller hands over.
    slices([], {
      run: [
        {
          targetObj: { name: "tmp0", typeFullName: "hashlib", label: "LOCAL" },
          definedBy: { name: "self.hashlib", typeFullName: "ANY" },
          argToCalls: [call("sha1", "tmp0.sha1", 12, 0)],
        },
      ],
    }),
    // A parameter that hides the imported name.
    slices([], {
      run: [
        {
          targetObj: { name: "SHA256", typeFullName: "ANY", label: "PARAM" },
          argToCalls: [call("SHA256", `${sha256}.__init__`, 5, -1)],
        },
        inFunction(call("SHA256", `${sha256}.__init__`, 5)),
      ],
    }),
    // Not a Python file.
    slices([imported(sha256, call("SHA256", sha256, 5, -1))], {}, "app.js"),
    {},
    undefined,
  ];
  for (const slice of quiet) {
    assert.deepStrictEqual(read(slice), []);
  }
});

it("credits the package that provides the algorithm", () => {
  const pools = {};
  read(
    slices([
      imported(
        `${PRIMITIVES}.hashes.MD5`,
        call("MD5", `${PRIMITIVES}.hashes.MD5.__init__`, 3, -1),
      ),
    ]),
    [],
    pools,
    {
      "pkg:pypi/cryptography@51.0.1": ["cryptography"],
      "pkg:pypi/requests@2.32.0": ["requests"],
    },
  );
  assert.deepStrictEqual(pools, {
    "pkg:pypi/cryptography@51.0.1": new Set([
      "crypto/algorithm/MD5@1.2.840.113549.2.5",
    ]),
  });
});

it("names PBKDF2 with the digest its own argument states", () => {
  const PBKDF2HMAC = `${PRIMITIVES}.kdf.pbkdf2.PBKDF2HMAC.__init__`;
  const node = (code, fullName) => ({
    code,
    fullName,
    parentFileName: "app.py",
    lineNumber: 4,
  });
  const namesOf = (code, fullName, ...others) => {
    const fnode = node(code, fullName);
    const stated = pythonCryptoNode(
      fnode,
      pythonFlowContext([fnode, ...others]),
    );
    const usages = stated.exclusive
      ? stated.usages
      : algorithmUsagesFromFlowNode(stated.code ?? code);
    return usages.map(({ name }) => name);
  };
  for (const [code, fullName, expected] of [
    ['hashlib.pbkdf2_hmac("sha1", p, s, 1)', "PBKDF2-SHA-1"],
    [
      'hashlib.pbkdf2_hmac(password = p, hash_name = "sha256")',
      "PBKDF2-SHA-256",
    ],
    ['hashlib.pbkdf2_hmac("whirlpool", p, s, 1)', "PBKDF2"],
    // The hash of the password is not the digest of the derivation.
    ["hashlib.pbkdf2_hmac(name, sha256(p).digest(), s, 1)", "PBKDF2"],
    ["PBKDF2HMAC(algorithm = hashes.SHA1(), length = 20)", "PBKDF2-SHA-1"],
    ["PBKDF2HMAC(length = 32, algorithm = hashes.SHA256())", "PBKDF2-SHA-256"],
    ["PBKDF2HMAC(algorithm = digest, salt = salt)", "PBKDF2"],
  ].map(([code, name]) => [
    code,
    code.startsWith("PBKDF2HMAC") ? PBKDF2HMAC : "hashlib.pbkdf2_hmac",
    name,
  ])) {
    assert.deepStrictEqual(namesOf(code, fullName), [expected], code);
    // An argument node repeats the text of the call and has no fullName.
    assert.deepStrictEqual(namesOf(code, ""), [expected], code);
  }
  // `SHA512 as Algorithm`: the digest object on the line names it.
  assert.deepStrictEqual(
    namesOf(
      "PBKDF2HMAC(algorithm = Algorithm(), length = 32)",
      PBKDF2HMAC,
      node("Algorithm()", `${PRIMITIVES}.hashes.SHA512.__init__`),
    ),
    ["PBKDF2-SHA-512"],
  );
});
