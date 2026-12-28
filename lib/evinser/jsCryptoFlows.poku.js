import { assert, describe, it } from "poku";

import { createJsCryptoJoin } from "./jsCryptoFlows.js";

// Nodes in the shape of atom's reachables slice.
const node = (
  label,
  file,
  line,
  column,
  method,
  code,
  tags = "",
  more = {},
) => ({
  label,
  name: more.name || "",
  fullName: more.fullName || "",
  code,
  parentFileName: file,
  parentClassName: `${file}::program`,
  parentMethodName: method,
  lineNumber: line,
  columnNumber: column,
  tags,
});

const callNode = (file, line, column, method, name, code) =>
  node("CALL", file, line, column, method, code, "crypto, crypto-generate", {
    name,
  });

const component = (name, occurrences, sourceType = "js-ast:node:crypto") => ({
  type: "cryptographic-asset",
  name,
  "bom-ref": `crypto/algorithm/${name}`,
  cryptoProperties: { assetType: "algorithm" },
  properties: [{ name: "cdx:crypto:sourceType", value: sourceType }],
  evidence: { occurrences },
});

const at = (location, line, symbol = "node:crypto.createHash", more = {}) => ({
  location,
  line,
  symbol,
  ...more,
});

const entryFlow = (file, sinkFile = "src/lib/h.js") => ({
  flows: [
    node("CALL", file, 3, 4, "anonymous", "req.body", "framework-input"),
    node("IDENTIFIER", file, 4, 8, "anonymous", "digest(req.body)"),
    node("METHOD_PARAMETER_IN", sinkFile, 1, 16, "digest", "data"),
    callNode(
      sinkFile,
      2,
      9,
      "digest",
      "createHash",
      'crypto.createHash("sha1")',
    ),
    node("CALL", sinkFile, 6, 2, "digest", "res.send(x)"),
  ],
});

const run = (slices, list) => {
  createJsCryptoJoin(slices, list).applyCallStacks(list);
  return list;
};

const frames = (target) =>
  (target.evidence.callstack?.frames || []).map(
    (frame) => `${frame.function}:${frame.line}`,
  );

const property = (target, name) =>
  target.properties.find((entry) => entry.name === name)?.value;

const context = (target, index = 0) =>
  target.evidence.occurrences[index].additionalContext || "";

describe("data flows", () => {
  it("joins by line and stops the stack at the call", () => {
    const [sha1] = run({ reachables: [entryFlow("src/index.js")] }, [
      component("SHA-1", [at("src/lib/h.js", 2)]),
    ]);
    assert.deepStrictEqual(frames(sha1), ["anonymous:4", "digest:2"]);
    assert.strictEqual(
      property(sha1, "cdx:atom:crypto:callstackEngine"),
      "atom-reachables",
    );
    assert.match(context(sha1), /reachedFrom=src\/index\.js#3/);
    assert.match(context(sha1), /reachedBy=data-flow/);
    assert.strictEqual(sha1.evidence.occurrences.length, 1);
  });

  it("ignores a neighbouring line, a table entry and another call", () => {
    const list = run({ reachables: [entryFlow("src/index.js")] }, [
      component("MD5", [at("src/lib/h.js", 3)]),
      component("SHA-256", [
        at("src/lib/h.js", 2, "jose-algorithm-table", {
          additionalContext: "usage=declaration",
        }),
      ]),
      component("HMAC", [at("src/lib/h.js", 2, "node:crypto.createHmac")]),
    ]);
    for (const target of list) {
      assert.strictEqual(target.evidence.callstack, undefined);
      assert.doesNotMatch(context(target), /reachedBy/);
    }
  });

  it("finds a call written over several lines", () => {
    const flow = {
      flows: [
        node("LITERAL", "a.js", 12, 4, "multi", '"HS384"'),
        callNode("a.js", 10, 2, "multi", "sign", 'jwt\n.sign(d, "HS384")'),
      ],
    };
    const [mac] = run({ reachables: [flow] }, [
      component("HMAC-SHA-384", [at("a.js", 10, "jsonwebtoken.sign")]),
    ]);
    assert.deepStrictEqual(frames(mac), ["multi:10"]);
  });

  it("keeps two calls of one line apart by the name their code states", () => {
    const flow = (column, name) => ({
      flows: [
        callNode(
          "a.js",
          1,
          column,
          "f",
          "createHash",
          `crypto.createHash("${name}")`,
        ),
      ],
    });
    const callsitesSlice = {
      callsites: [3, 30].map((col) => ({
        file: "a.js",
        line: 1,
        col,
        method: "a.js::program:f",
        path: "createHash",
        kind: "call",
      })),
    };
    const [sha1] = run(
      { reachables: [flow(3, "md5"), flow(30, "sha1")], callsitesSlice },
      [component("SHA-1", [at("a.js", 1)])],
    );
    assert.strictEqual(sha1.evidence.callstack.frames[0].column, 30);
  });

  it("prefers the shorter entry and records each occurrence's own", () => {
    const long = entryFlow("src/b.js");
    long.flows[1] = node(
      "IDENTIFIER",
      "src/b.js",
      4,
      8,
      "anonymous",
      "wrap(req.body)",
    );
    long.flows.splice(
      2,
      0,
      node("IDENTIFIER", "src/m.js", 8, 1, "wrap", "digest(data)"),
    );
    const [sha1] = run(
      { reachables: [long, entryFlow("src/a.js", "src/lib/g.js")] },
      [component("SHA-1", [at("src/lib/h.js", 2), at("src/lib/g.js", 2)])],
    );
    assert.match(context(sha1, 0), /reachedFrom=src\/b\.js#3/);
    assert.match(context(sha1, 1), /reachedFrom=src\/a\.js#3/);
    assert.strictEqual(frames(sha1).length, 2);
  });

  it("reads Windows path separators", () => {
    const [sha1] = run(
      { reachables: [entryFlow("src\\index.js", "src\\lib\\h.js")] },
      [component("SHA-1", [at("src/lib/h.js", 2)])],
    );
    assert.strictEqual(
      sha1.evidence.callstack.frames[0].fullFilename,
      "src/index.js",
    );
    assert.match(context(sha1), /reachedFrom=src\/index\.js#3/);
  });
});

describe("call paths", () => {
  const call = (name, target, line) => ({
    callName: name,
    resolvedMethod: target,
    isExternal: false,
    lineNumber: line,
    columnNumber: 2,
  });
  const method = (fullName, calls = []) => ({
    fullName,
    fileName: fullName.split("::")[0],
    usages: [{ invokedCalls: calls }],
  });
  const usageSlice = (extra = []) => ({
    objectSlices: [
      method("a.js::program", [call("top", "a.js::program:top", 5)]),
      method("a.js::program:top", [call("top", "a.js::program:top", 5)]),
      method("a.js::program:run", [call("mid", "a.js::program:mid", 9)]),
      method("a.js::program:mid", [call("leaf", "a.js::program:leaf", 12)]),
      method("a.js::program:leaf", [call("mid", "a.js::program:mid", 16)]),
      ...extra,
    ],
  });
  const callsitesSlice = {
    callsites: [
      {
        file: "a.js",
        line: 15,
        col: 4,
        method: "a.js::program:leaf",
        path: "createHash",
        kind: "call",
      },
    ],
  };

  it("walks the proven calls through a cycle", () => {
    const [md5] = run({ usageSlice: usageSlice(), callsitesSlice }, [
      component("MD5", [at("a.js", 15)]),
    ]);
    assert.deepStrictEqual(frames(md5), ["run:9", "mid:12", "leaf:15"]);
    assert.strictEqual(
      property(md5, "cdx:atom:crypto:callstackEngine"),
      "atom-callgraph",
    );
    assert.match(context(md5), /reachedBy=call-path/);
    assert.match(context(md5), /reachedFrom=a\.js#9/);
  });

  it("states nothing for a call in no known method", () => {
    const [md5] = run({ usageSlice: usageSlice() }, [
      component("MD5", [at("a.js", 30)]),
    ]);
    assert.strictEqual(md5.evidence.callstack, undefined);
  });

  it("does not invent a caller", () => {
    const [md5] = run({ callsitesSlice }, [component("MD5", [at("a.js", 15)])]);
    assert.deepStrictEqual(frames(md5), ["leaf:15"]);
    assert.doesNotMatch(context(md5), /reachedBy/);
  });
});

describe("sightings of atom's flows", () => {
  const sighting = (name, line) => ({
    ...component(name, [at("a.js", line, ":program")], "atom:crypto-flow"),
    evidence: {
      occurrences: [at("a.js", line, ":program")],
      callstack: { frames: [{ module: "" }] },
    },
  });
  const source = () => [
    component("ECDSA-SHA384", [at("a.js", 22, "webcrypto.sign")]),
  ];

  it("gives way to the source scan's call on the same line", () => {
    const known = source();
    const { components, replaced } = createJsCryptoJoin(
      {},
      known,
    ).absorbFlowSightings(known, [sighting("ECDSA", 22), sighting("DES", 23)]);
    assert.deepStrictEqual(
      components.map((entry) => entry.name),
      ["DES"],
    );
    assert.deepStrictEqual(replaced.get("crypto/algorithm/ECDSA"), [
      "crypto/algorithm/ECDSA-SHA384",
    ]);
  });

  it("keeps what atom says about a call the source scan did not read", () => {
    const known = [component("MD5", [at("a.js", 8)])];
    const flow = {
      flows: [callNode("a.js", 8, 1, "f", "hash", 'crypto.hash("sha256", x)')],
    };
    const list = [sighting("SHA-256", 8)];
    const { components } = createJsCryptoJoin({ reachables: [flow] }, [
      ...known,
      ...list,
    ]).absorbFlowSightings(known, list);
    assert.strictEqual(components.length, 1);
  });

  it("takes a constant for part of the call it flows to", () => {
    const flow = {
      flows: [
        {
          label: "LITERAL",
          code: '"sha384"',
          tags: "crypto-algorithm",
          parentFileName: "a.js",
          parentMethodName: ":program",
          lineNumber: 3,
          columnNumber: 15,
        },
        callNode("a.js", 10, 9, "f", "createHash", "crypto.createHash(DIGEST)"),
      ],
    };
    const left = (name) => {
      const known = [
        component(name, [at("a.js", 10, "node:crypto.createHash")]),
      ];
      const list = [sighting("SHA384", 3)];
      return createJsCryptoJoin({ reachables: [flow] }, [
        ...known,
        ...list,
      ]).absorbFlowSightings(known, list).components.length;
    };
    assert.strictEqual(left("SHA-384"), 0);
    // the source scan read another algorithm at the call
    assert.strictEqual(left("SHA-256"), 1);
  });
});
