import { assert, describe, it } from "poku";

import { validateBom } from "../validator/bomValidator.js";
import { fitComponentsToSchema } from "./componentSchema.js";

// One valid component per shape the schema tells apart, with the members a
// malformed document is most likely to get wrong.
const COMPONENTS = [
  {
    type: "library",
    "mime-type": "application/java-archive",
    "bom-ref": "pkg:maven/g/a@1.0",
    supplier: {
      name: "Supplier",
      url: ["https://example.com"],
      contact: [{ name: "c", email: "c@example.com" }],
    },
    authors: [{ name: "Author", email: "a@example.com" }],
    publisher: "Publisher",
    group: "g",
    name: "a",
    version: "1.0",
    description: "text",
    scope: "required",
    hashes: [{ alg: "SHA-1", content: "a".repeat(40) }],
    licenses: [
      { license: { id: "MIT", url: "https://example.com/license" } },
      { license: { name: "Custom", text: { content: "text" } } },
    ],
    copyright: "text",
    cpe: "cpe:2.3:a:g:a:1.0:*:*:*:*:*:*:*",
    purl: "pkg:maven/g/a@1.0",
    swid: { tagId: "tag", name: "a" },
    pedigree: {
      ancestors: [{ type: "library", name: "older" }],
      commits: [
        {
          uid: "1",
          url: "https://example.com/c",
          author: { timestamp: "2026-01-01T00:00:00Z", name: "n" },
        },
      ],
      patches: [{ type: "backport", diff: { text: { content: "d" } } }],
    },
    externalReferences: [
      {
        type: "vcs",
        url: "https://example.com/r.git",
        comment: "text",
        hashes: [{ alg: "SHA-1", content: "b".repeat(40) }],
      },
    ],
    components: [{ type: "library", name: "nested" }],
    evidence: {
      identity: [
        {
          field: "purl",
          confidence: 0.8,
          methods: [{ technique: "manifest-analysis", confidence: 0.8 }],
        },
      ],
      occurrences: [{ location: "a.java", line: 3 }],
      callstack: { frames: [{ module: "m", line: 1, parameters: ["p"] }] },
      licenses: [{ license: { id: "MIT" } }],
      copyright: [{ text: "text" }],
    },
    properties: [{ name: "vendor:p", value: "v" }],
    tags: ["tag"],
  },
  {
    type: "cryptographic-asset",
    name: "TLS",
    "bom-ref": "crypto/protocol/tls",
    licenses: [{ expression: "MIT OR Apache-2.0" }],
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: "tls",
        version: "1.3",
        cipherSuites: [
          {
            name: "TLS_AES_128_GCM_SHA256",
            algorithms: ["crypto/algorithm/aes"],
            identifiers: ["0x13"],
            tlsGroups: ["x25519"],
          },
        ],
        relatedCryptographicAssets: [{ type: "publicKey", ref: "crypto/key" }],
      },
    },
  },
  {
    type: "cryptographic-asset",
    name: "IKE",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: "ike",
        ikev2TransformTypes: {
          encr: [{ name: "e", keyLength: 256, algorithm: "crypto/a" }],
          ke: [{ group: 19, algorithm: "crypto/b" }],
          esn: true,
        },
      },
    },
  },
  {
    type: "cryptographic-asset",
    name: "AES",
    cryptoProperties: {
      assetType: "algorithm",
      oid: "2.16.840.1.101.3.4.1.6",
      algorithmProperties: {
        primitive: "ae",
        algorithmFamily: "AES",
        parameterSetIdentifier: "128",
        cryptoFunctions: ["encrypt", "decrypt"],
        classicalSecurityLevel: 128,
        nistQuantumSecurityLevel: 1,
      },
    },
  },
  {
    type: "cryptographic-asset",
    name: "key",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        state: "active",
        size: 256,
        creationDate: "2026-01-01T00:00:00Z",
        securedBy: { mechanism: "HSM", algorithmRef: "crypto/a" },
      },
    },
  },
];
const WRONG = [
  null,
  5,
  -1,
  "",
  "x",
  true,
  {},
  [],
  [null],
  [5],
  ["x"],
  [[]],
  [{}],
];

const bomOf = (components) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.7",
  version: 1,
  components,
});

/** Every path of a value, itself excluded. */
function pathsOf(value, base = []) {
  return Object.keys(value ?? {}).flatMap((key) => {
    const path = [...base, key];
    return typeof value[key] === "object"
      ? [path, ...pathsOf(value[key], path)]
      : [path];
  });
}

async function isValid(components) {
  const { log } = console;
  console.log = () => undefined;
  try {
    return await validateBom(bomOf(components), { deep: false });
  } finally {
    console.log = log;
  }
}

await describe("fitComponentsToSchema()", async () => {
  await it("leaves valid components as they are", async () => {
    const components = structuredClone(COMPONENTS);
    assert.strictEqual(await isValid(components), true);
    assert.deepStrictEqual(fitComponentsToSchema(components), COMPONENTS);
  });

  await it("makes a component valid whichever member is wrong", async () => {
    let refused = 0;
    for (const original of COMPONENTS) {
      for (const path of pathsOf(original)) {
        for (const wrong of WRONG) {
          const component = structuredClone(original);
          let holder = component;
          for (const key of path.slice(0, -1)) {
            holder = holder[key];
          }
          holder[path.at(-1)] = structuredClone(wrong);
          if (!(await isValid([component]))) {
            refused++;
          }
          const label = `${path.join(".")} = ${JSON.stringify(wrong)}`;
          const kept = fitComponentsToSchema([component]);
          assert.ok(
            kept.every((entry) => entry.name || entry.purl),
            label,
          );
          if (kept.every((entry) => entry.name)) {
            assert.strictEqual(await isValid(kept), true, label);
          }
        }
      }
    }
    // The wrong values are wrong: the validator refuses most of them.
    assert.ok(refused > 1000, `${refused} refused`);
  });

  it("drops only the member that does not fit", () => {
    assert.deepStrictEqual(
      fitComponentsToSchema([
        {
          type: "library",
          name: "a",
          version: 5,
          constructor: "x",
          unknown: 1,
          hashes: [
            { alg: "SHA-1", content: "zz" },
            { alg: "SHA-1", content: "a".repeat(40) },
          ],
          evidence: { identity: { field: "purl", confidence: 7 } },
        },
      ]),
      [
        {
          type: "library",
          name: "a",
          hashes: [{ alg: "SHA-1", content: "a".repeat(40) }],
          evidence: { identity: { field: "purl" } },
        },
      ],
    );
  });

  it("keeps a license id SPDX does not list as the name", () => {
    const [component] = fitComponentsToSchema([
      {
        type: "library",
        name: "a",
        licenses: [
          { license: { id: "Apache 2.0" } },
          { license: { id: "MIT", name: "MIT License" } },
          { license: {} },
        ],
      },
    ]);
    assert.deepStrictEqual(component.licenses, [
      { license: { name: "Apache 2.0" } },
      { license: { id: "MIT" } },
    ]);
  });

  it("leaves out what names nothing and nested duplicates", () => {
    assert.deepStrictEqual(
      fitComponentsToSchema([
        null,
        "text",
        [],
        { type: "library" },
        { type: "cryptographic-asset", name: "no properties" },
        {
          name: "holder",
          components: [
            { type: "library", name: "n", version: "1" },
            { version: "1", name: "n", type: "library" },
            { type: "library", version: "2" },
          ],
        },
      ]),
      [
        {
          type: "library",
          name: "holder",
          components: [{ type: "library", name: "n", version: "1" }],
        },
      ],
    );
  });

  it("reads nesting too deep for recursion", () => {
    let nested = { type: "library", name: "leaf" };
    for (let depth = 0; depth < 20000; depth++) {
      nested = { type: "library", name: "holder", components: [nested] };
    }
    assert.strictEqual(fitComponentsToSchema([nested]).length, 1);
    let pedigree = { type: "library", name: "leaf" };
    for (let depth = 0; depth < 5000; depth++) {
      pedigree = {
        type: "library",
        name: "a",
        pedigree: { ancestors: [pedigree] },
      };
    }
    assert.strictEqual(fitComponentsToSchema([pedigree])[0].name, "a");
  });
});
