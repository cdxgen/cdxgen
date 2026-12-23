// The curve grid of issue 5015: eight curves, five Node.js calls and sixteen
// ways of writing the name, generated here as programs. Each program runs
// under node with the key-making functions of node:crypto wrapped, so the
// expected curve is the one the program really asks for, never one the
// scanner printed.

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { collectSourceCryptoComponents } from "./cbomutils.js";

// label, Node.js name, WebCrypto name, key type and the registry curve.
const CURVES = [
  ["P-256", "prime256v1", "P-256", "ec", "nist/P-256"],
  ["P-384", "secp384r1", "P-384", "ec", "nist/P-384"],
  ["P-521", "secp521r1", "P-521", "ec", "nist/P-521"],
  ["secp256k1", "secp256k1", undefined, "ec", "secg/secp256k1"],
  ["X25519", "x25519", "X25519", "okp", "other/Curve25519"],
  ["X448", "x448", "X448", "okp", "other/Curve448"],
  ["Ed25519", "ed25519", "Ed25519", "okp", "other/Ed25519"],
  ["Ed448", "ed448", "Ed448", "okp", "other/Ed448"],
];
const CURVE_OF_NAME = new Map(
  CURVES.flatMap(([, node, web, , curve]) => [
    [node, curve],
    ...(web ? [[web, curve]] : []),
  ]),
);

// The five calls, each as the text that makes a key from a name expression.
const keyPairCall =
  (callee, options = "") =>
  (name, [, , , type]) =>
    type === "ec"
      ? `${callee}('ec', { namedCurve: ${name} }${options})`
      : `${callee}(${name}${options ? `, {}${options}` : ""})`;
const nodeName = ([, node]) => node;
const CALLS = {
  generateKeyPairSync: {
    applies: () => true,
    name: nodeName,
    code: keyPairCall("crypto.generateKeyPairSync"),
  },
  generateKeyPair: {
    applies: () => true,
    name: nodeName,
    code: keyPairCall("crypto.generateKeyPair", ", () => {}"),
  },
  promisified: {
    applies: () => true,
    name: nodeName,
    setup:
      "const make = require('node:util').promisify(crypto.generateKeyPair);",
    code: keyPairCall("make"),
  },
  createECDH: {
    applies: ([, , , type]) => type === "ec",
    name: nodeName,
    code: (name) => `crypto.createECDH(${name}).generateKeys()`,
  },
  subtle: {
    applies: ([, , web]) => Boolean(web),
    name: ([, , web]) => web,
    code: (name, [label]) => {
      const usages = label.startsWith("X")
        ? "['deriveBits']"
        : "['sign', 'verify']";
      const algorithm = label.startsWith("P-")
        ? `{ name: 'ECDSA', namedCurve: ${name} }`
        : `{ name: ${name} }`;
      return `crypto.webcrypto.subtle.generateKey(${algorithm}, true, ${usages})`;
    },
  },
};

// A name split before its first digit, as a template or a sum writes it.
const split = (name) => {
  const at = Math.max(1, name.search(/\d/));
  return [name.slice(0, at), name.slice(at)];
};

// The sixteen ways. Each returns the statements before the call, the text
// the call reads the name from, and optionally extra files or a wrapper.
const WAYS = {
  literal: (name) => ({ expr: `'${name}'` }),
  constant: (name) => ({ pre: `const n = '${name}';`, expr: "n" }),
  letBinding: (name) => ({ pre: `let n = '${name}';`, expr: "n" }),
  concatenation: (name) => {
    const [head, tail] = split(name);
    return { expr: `'${head}' + '${tail}'` };
  },
  templateString: (name) => {
    const [head, tail] = split(name);
    return { pre: `const head = '${head}';`, expr: `\`\${head}${tail}\`` };
  },
  templateNumber: (name) => {
    const [head, tail] = split(name);
    const size = /^\d+/.exec(tail)[0];
    return {
      pre: `const size = ${size};`,
      expr: `\`${head}\${size}${tail.slice(size.length)}\``,
    };
  },
  objectProperty: (name) => ({
    pre: `const config = { curve: '${name}' };`,
    expr: "config.curve",
  }),
  objectDestructuring: (name) => ({
    pre: `const { curve } = { curve: '${name}' };`,
    expr: "curve",
  }),
  constantFlag: (name, other) => ({
    pre: "const FIRST = true;",
    expr: `FIRST ? '${name}' : '${other}'`,
    alternative: other,
  }),
  parameterDefault: (name) => ({
    expr: "n",
    wrap: (call) => `function run(n = '${name}') { return ${call}; }\nrun();`,
  }),
  functionReturn: (name) => ({
    pre: `function curveName() { return '${name}'; }`,
    expr: "curveName()",
  }),
  jsonFile: (name, _other, id) => ({
    pre: `const settings = require('./${id}.settings.json');`,
    expr: "settings.curve",
    files: { [`${id}.settings.json`]: JSON.stringify({ curve: name }) },
  }),
  otherModule: (name, _other, id) => ({
    pre: `const names = require('./${id}.names');`,
    expr: "names.curve",
    files: { [`${id}.names.js`]: `exports.curve = '${name}';\n` },
  }),
  classField: (name) => ({
    pre: `class Settings { curve = '${name}'; }`,
    expr: "new Settings().curve",
  }),
  listIndex: (name, other) => ({
    pre: `const curves = ['${name}', '${other}'];`,
    expr: "curves[0]",
  }),
  environmentDefault: (name) => ({
    expr: `process.env.CBK_UNSET_CURVE || '${name}'`,
  }),
};

// The other name of the same kind, for the ways that write two names.
const otherName = (curve, call) =>
  call.name(
    CURVES.find(
      (entry) =>
        entry[3] === curve[3] && call.applies(entry) && entry !== curve,
    ),
  );

const HEADER = "const crypto = require('node:crypto');\n";

function gridCases() {
  const cases = [];
  for (const [way, write] of Object.entries(WAYS)) {
    for (const [callName, call] of Object.entries(CALLS)) {
      for (const curve of CURVES.filter((entry) => call.applies(entry))) {
        const id = `${way}-${callName}-${curve[0]}`;
        const written = write(call.name(curve), otherName(curve, call), id);
        const made = call.code(written.expr, curve);
        const lines = [
          HEADER.trimEnd(),
          call.setup,
          written.pre,
          written.wrap ? written.wrap(made) : `${made};`,
        ];
        cases.push({
          id,
          way,
          source: `${lines.filter(Boolean).join("\n")}\n`,
          files: written.files,
          alternative: written.alternative,
        });
      }
    }
  }
  return cases;
}

// Wraps the key-making functions before the cases are loaded, runs each one
// and prints the names it asked for.
const RUNNER = `
const crypto = require("node:crypto");
const { promisify } = require("node:util");
let made = [];
const curveOf = (type, options) => (type === "ec" ? options.namedCurve : type);
for (const name of ["generateKeyPairSync", "generateKeyPair"]) {
  const original = crypto[name];
  crypto[name] = (type, ...rest) => {
    made.push(curveOf(type, rest[0]));
    return original(type, ...rest);
  };
  if (name === "generateKeyPair") {
    crypto[name][promisify.custom] = (type, ...rest) => {
      made.push(curveOf(type, rest[0]));
      return promisify(original)(type, ...rest);
    };
  }
}
const ecdh = crypto.createECDH;
crypto.createECDH = (curve) => {
  made.push(curve);
  return ecdh(curve);
};
const subtle = crypto.webcrypto.subtle;
const generateKey = subtle.generateKey.bind(subtle);
subtle.generateKey = (algorithm, ...rest) => {
  made.push(algorithm.namedCurve || algorithm.name);
  return generateKey(algorithm, ...rest);
};
(async () => {
  const results = {};
  for (const id of JSON.parse(process.argv[2])) {
    made = [];
    require("./" + id + ".js");
    await new Promise((done) => setImmediate(done));
    results[id] = made;
  }
  process.stdout.write(JSON.stringify(results));
  process.exit(0);
})();
`;

// The programs state their curves by running, and the crypto modules of Bun and
// Deno lack some of the curves, so there the node on the PATH runs them.
const NODE =
  process.versions.bun || process.versions.deno ? "node" : process.execPath;

async function runGrid(cases) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-curve-grid-"));
  try {
    for (const { id, source, files } of cases) {
      writeFileSync(join(dir, `${id}.js`), source);
      for (const [name, text] of Object.entries(files || {})) {
        writeFileSync(join(dir, name), text);
      }
    }
    const runner = join(dir, "zz-runner.cjs");
    writeFileSync(runner, RUNNER);
    const run = spawnSync(
      NODE,
      [runner, JSON.stringify(cases.map(({ id }) => id))],
      { encoding: "utf-8", timeout: 120000, maxBuffer: 16 * 1024 * 1024 },
    );
    assert.equal(run.status, 0, run.stderr || String(run.error));
    rmSync(runner);
    const { components } = await collectSourceCryptoComponents(dir, {
      evidence: true,
      specVersion: 1.7,
    });
    return { created: JSON.parse(run.stdout), components };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// The components each scanned file is an occurrence of.
function byLocation(components) {
  const files = new Map();
  for (const component of components) {
    const locations = new Set(
      (component.evidence?.occurrences || []).map((o) => o.location),
    );
    for (const location of locations) {
      if (!files.has(location)) {
        files.set(location, []);
      }
      files.get(location).push(component);
    }
  }
  return files;
}

// `right` lists exactly the curves the program makes, `incomplete` misses
// one and claims nothing untrue, `wrong` claims a curve the program cannot
// make or adds a curve-less entry beside the right one.
function judge(entry, created, here) {
  const algorithms = here.filter(
    (c) => c.cryptoProperties.assetType === "algorithm",
  );
  const curveOf = (c) => c.cryptoProperties.algorithmProperties?.ellipticCurve;
  const curves = new Set(algorithms.map(curveOf).filter(Boolean));
  const expected = new Set(created.map((name) => CURVE_OF_NAME.get(name)));
  const allowed = new Set(expected);
  if (entry.alternative) {
    allowed.add(CURVE_OF_NAME.get(entry.alternative));
  }
  const curveless = algorithms.filter((c) => !curveOf(c));
  const missing = [...expected].filter((curve) => !curves.has(curve));
  const untrue = [...curves].filter((curve) => !allowed.has(curve));
  let verdict = "right";
  if (untrue.length || (curveless.length && !missing.length)) {
    verdict = "wrong";
  } else if (missing.length || curveless.length) {
    verdict = "incomplete";
  }
  // The key halves of the call that do not link to an algorithm of the file.
  const refs = new Set(
    algorithms.filter((c) => expected.has(curveOf(c))).map((c) => c["bom-ref"]),
  );
  const keys = here.filter((c) => c.cryptoProperties.assetType !== "algorithm");
  const unlinked = keys.filter(
    (key) =>
      !key.cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets?.some(
        (asset) => refs.has(asset.ref),
      ),
  );
  return {
    verdict,
    got: algorithms.map((c) => `${c.name}:${curveOf(c)}`),
    expected: [...expected],
    keys: keys.length,
    unlinked: unlinked.length,
  };
}

const describeCases = (entries) =>
  entries
    .slice(0, 12)
    .map((e) => `${e.id}: want ${e.expected} got ${e.got}`)
    .join("\n");

describe("the curve grid of issue 5015", () => {
  it("names the curve of every call and links both key halves to it", async () => {
    const cases = gridCases();
    const { created, components } = await runGrid(cases);
    const files = byLocation(components);
    const judged = cases.map((entry) => ({
      ...entry,
      ...judge(entry, created[entry.id], files.get(`${entry.id}.js`) || []),
    }));
    const of = (verdict) => judged.filter((e) => e.verdict === verdict);
    const unlinked = judged.filter((e) => e.keys === 0 || e.unlinked);
    if (process.env.CDXGEN_GRID_REPORT) {
      console.log(
        `grid: ${cases.length} cases, ${of("right").length} right, ${of("incomplete").length} incomplete, ${of("wrong").length} wrong, ${unlinked.length} with unlinked keys`,
      );
      console.log(describeCases([...of("wrong"), ...of("incomplete")]));
      console.log(
        unlinked
          .slice(0, 40)
          .map((e) => e.id)
          .join(" "),
      );
    }
    assert.ok(judged.every((e) => e.expected.length === 1));
    assert.equal(of("wrong").length, 0, describeCases(of("wrong")));
    assert.equal(of("incomplete").length, 0, describeCases(of("incomplete")));
    assert.equal(unlinked.length, 0, unlinked.map((e) => e.id).join(", "));
  });
});

// Shapes the grid does not write: the file's source and the curve-bearing
// algorithm entries it must have, then whether its keys name one of them.
const SHAPES = {
  classFieldOfConstructor: [
    "class S { constructor() { this.curve = 'prime256v1'; } }\ncrypto.generateKeyPairSync('ec', { namedCurve: new S().curve });",
    ["ECDSA-P256"],
    true,
  ],
  helperReturnsItsDefault: [
    "function nameOf(n = 'x25519') { return n; }\ncrypto.generateKeyPairSync(nameOf());",
    ["x25519"],
    true,
  ],
  listIndexInHelper: [
    "function pick(i) { return ['x25519', 'ed448'][i]; }\ncrypto.generateKeyPairSync(pick(0));",
    ["x25519"],
    true,
  ],
  topLevelArrayDestructuring: [
    "const [name] = ['x25519'];\ncrypto.generateKeyPairSync(name);",
    ["x25519"],
    true,
  ],
  // Either name can be made, so both are listed and the keys take neither.
  flagParameter: [
    "function make(f) { return crypto.generateKeyPairSync(f ? 'ed25519' : 'ed448'); }\nmake(true);",
    ["Ed25519", "Ed448"],
    false,
  ],
  webCryptoNameDefault: [
    "function run(n = 'X448') { return crypto.webcrypto.subtle.generateKey({ name: n }, true, ['deriveBits']); }\nrun();",
    ["x448"],
    true,
  ],
  ecdhCurveParameter: [
    "function run(n = 'secp384r1') { const e = crypto.createECDH(n); e.generateKeys(); return e; }\nrun();",
    ["ECDH-P384"],
    true,
  ],
  twoEcdhCallers: [
    "function make(n) { const e = crypto.createECDH(n); e.generateKeys(); return e; }\nmake('prime256v1');\nmake('secp384r1');",
    ["ECDH-P256", "ECDH-P384"],
    false,
  ],
  // Negatives: nothing the source does not state.
  reassigned: [
    "let n = 'secp384r1';\nn = process.argv[2];\ncrypto.generateKeyPairSync('ec', { namedCurve: n });",
    [],
    false,
  ],
  reassignedField: [
    "class S { constructor() { this.curve = 'secp384r1'; } }\nconst s = new S();\ns.curve = process.argv[2];\ncrypto.generateKeyPairSync('ec', { namedCurve: s.curve });",
    [],
    false,
  ],
  unknownEnvironment: [
    "crypto.generateKeyPairSync('ec', { namedCurve: process.env.CURVE });",
    [],
    false,
  ],
  noCallSite: [
    "module.exports = (n) => crypto.generateKeyPairSync('ec', { namedCurve: n });",
    [],
    false,
  ],
  commentsAndStrings: [
    "// crypto.generateKeyPairSync('ed448')\nconst help = \"crypto.createECDH('secp521r1')\";\ncrypto.randomBytes(4);",
    [],
    false,
  ],
  unrelatedMethods: [
    "const f = { generateKeyPairSync: (t) => t, createECDH: (c) => ({ generateKeys: () => c }) };\nf.generateKeyPairSync('ed25519');\nf.createECDH('secp384r1').generateKeys();\ncrypto.randomBytes(4);",
    [],
    false,
  ],
  unrelatedPromisify: [
    "const { promisify } = require('node:util');\nconst f = { generateKeyPair: (t, done) => done(null, t) };\nconst make = promisify(f.generateKeyPair);\nmake('x25519');\ncrypto.randomBytes(4);",
    [],
    false,
  ],
};

describe("shapes beside the grid", () => {
  it("names a curve only where the source states it", async () => {
    // One scan per shape, so no shape's entries answer for another's.
    for (const [shape, [code, names, linked]] of Object.entries(SHAPES)) {
      const dir = mkdtempSync(join(tmpdir(), "cdxgen-curve-shape-"));
      try {
        writeFileSync(join(dir, "a.js"), `${HEADER}${code}\n`);
        const { components } = await collectSourceCryptoComponents(dir, {
          evidence: true,
          specVersion: 1.7,
        });
        const curved = components.filter(
          (c) => c.cryptoProperties.algorithmProperties?.ellipticCurve,
        );
        assert.deepEqual(curved.map((c) => c.name).sort(), names, shape);
        const refs = new Set(curved.map((c) => c["bom-ref"]));
        const keys = components.filter(
          (c) => c.cryptoProperties.assetType !== "algorithm",
        );
        const toCurve = keys.filter((key) =>
          key.cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets?.some(
            (asset) => refs.has(asset.ref),
          ),
        );
        assert.equal(toCurve.length, linked ? 2 : 0, shape);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});
