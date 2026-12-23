import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { validateBom } from "../validator/bomValidator.js";
import { analyzeJsCryptoSource } from "./analyzer.js";
import { collectSourceCryptoComponents } from "./cbomutils.js";

const HEADER = [
  "const tls = require('node:tls');",
  "const https = require('node:https');",
  "const http2 = require('node:http2');",
];

const settingsOf = (lines, contextDir) =>
  analyzeJsCryptoSource([...HEADER, ...lines].join("\n"), contextDir)
    .tlsGroups || [];

// The minimum versions the settings state, in source order.
const minimums = (lines, contextDir) =>
  settingsOf(lines, contextDir).map((setting) => setting.minVersion);

describe("TLS settings in code: argument forms (#4962)", () => {
  const forms = [
    "tls.createServer(OPTIONS);",
    "tls.createServer(OPTIONS, (socket) => socket.end());",
    "tls.createSecureContext(OPTIONS);",
    "tls.connect(OPTIONS);",
    "tls.connect(OPTIONS, () => {});",
    "tls.connect(443, OPTIONS);",
    "tls.connect(443, OPTIONS, () => {});",
    "tls.connect(443, 'example.com', OPTIONS);",
    "tls.connect(port, host, OPTIONS, () => {});",
    "tls.connect('/tmp/socket', OPTIONS);",
    "https.createServer(OPTIONS);",
    "https.createServer(OPTIONS, app);",
    "https.request(OPTIONS);",
    "https.request(OPTIONS, (res) => {});",
    "https.request('https://example.com/', OPTIONS);",
    "https.request(new URL('https://example.com/'), OPTIONS, (res) => {});",
    "https.request(url, OPTIONS);",
    "https.get(OPTIONS);",
    "https.get('https://example.com/', OPTIONS, (res) => {});",
    "new https.Agent(OPTIONS);",
    "http2.createSecureServer(OPTIONS);",
    "http2.createSecureServer(OPTIONS, (req, res) => {});",
    "http2.connect('https://example.com', OPTIONS);",
    "http2.connect(authority, OPTIONS, () => {});",
  ];

  it("reads the options of every documented form", () => {
    for (const form of forms) {
      const lines = [form.replace("OPTIONS", "{ minVersion: 'TLSv1.1' }")];
      assert.deepStrictEqual(minimums(lines), ["1.1"], form);
    }
  });

  it("follows the module through every import shape", () => {
    const shapes = [
      "import tls from 'node:tls'; tls.createServer(o);",
      "import * as secure from 'tls'; secure.createServer(o);",
      "import { createServer } from 'node:tls'; createServer(o);",
      "import { createServer as listen } from 'https'; listen(o);",
      "const { connect } = require('tls'); connect(o);",
      "const { Agent: HttpsAgent } = require('https'); new HttpsAgent(o);",
      "require('node:tls').createSecureContext(o);",
      "const Agent = require('https').Agent; new Agent(o);",
      "import tls = require('node:tls'); tls.connect(o);",
      "const t = await import('node:tls'); t.connect(o);",
    ];
    for (const shape of shapes) {
      const analysis = analyzeJsCryptoSource(
        `const o = { minVersion: 'TLSv1' };\n${shape}`,
      );
      assert.strictEqual(analysis.tlsGroups?.[0]?.minVersion, "1.0", shape);
    }
  });

  it("reads undici dispatchers and an axios https agent", () => {
    const settings = analyzeJsCryptoSource(
      [
        "const { Agent, Client } = require('undici');",
        "const https = require('https');",
        "const axios = require('axios');",
        "new Agent({ connect: { minVersion: 'TLSv1' } });",
        "new Client('https://example.com', { connect: { minVersion: 'TLSv1.1' } });",
        "axios.create({ httpsAgent: new https.Agent({ minVersion: 'TLSv1.2' }) });",
      ].join("\n"),
    ).tlsGroups;
    assert.deepStrictEqual(
      settings.map((setting) => setting.source),
      [
        "undici.Agent.connect.minVersion",
        "undici.Client.connect.minVersion",
        "https.Agent.minVersion",
      ],
    );
  });

  it("reads every tls.DEFAULT_ assignment", () => {
    const settings = settingsOf([
      "tls.DEFAULT_MIN_VERSION = 'TLSv1';",
      "tls.DEFAULT_MAX_VERSION = 'TLSv1.2';",
      "require('tls').DEFAULT_CIPHERS = 'AES128-SHA';",
      "tls.DEFAULT_ECDH_CURVE = 'P-384';",
      "tls.DEFAULT_MIN_VERSION = userChoice;",
    ]);
    assert.deepStrictEqual(
      settings.map((setting) => setting.source),
      [
        "tls.DEFAULT_MIN_VERSION",
        "tls.DEFAULT_MAX_VERSION",
        "tls.DEFAULT_CIPHERS",
        "tls.DEFAULT_ECDH_CURVE",
      ],
    );
    assert.deepStrictEqual(settings[3].groups, ["secp384r1"]);
  });
});

describe("TLS settings in code: how the options are written (#4962)", () => {
  const cases = [
    ["constants", ["const V = 'TLSv1';", "tls.connect({ minVersion: V });"]],
    [
      "a template and a concatenation",
      [
        "const n = '1';",
        // biome-ignore lint/suspicious/noTemplateCurlyInString: source text
        "tls.connect({ minVersion: `TLSv${n}` });",
        "tls.connect({ minVersion: 'TLSv' + n });",
      ],
      ["1.0", "1.0"],
    ],
    [
      "a spread",
      [
        "const base = { minVersion: 'TLSv1' };",
        "tls.connect({ ...base, host: 'a' });",
      ],
    ],
    [
      "a later property over a spread",
      [
        "const base = { minVersion: 'TLSv1.3' };",
        "tls.connect({ ...base, minVersion: 'TLSv1' });",
      ],
    ],
    [
      "an explicit property after an unreadable spread",
      ["tls.connect({ ...input, minVersion: 'TLSv1' });"],
    ],
    [
      "Object.assign as the argument",
      [
        "const base = { host: 'a' };",
        "tls.connect(Object.assign({}, base, { minVersion: 'TLSv1' }));",
      ],
    ],
    [
      "Object.assign onto the variable",
      [
        "const o = { host: 'a' };",
        "Object.assign(o, { minVersion: 'TLSv1' });",
        "tls.connect(o);",
      ],
    ],
    [
      "a later write",
      [
        "const o = { minVersion: 'TLSv1.3' };",
        "o.minVersion = 'TLSv1';",
        "tls.connect(o);",
      ],
    ],
    [
      "a write of a module-level object before a function reads it",
      [
        "const o = {};",
        "o['minVersion'] = 'TLSv1';",
        "function go() { tls.connect(o); }",
      ],
    ],
    [
      "a write after the call",
      [
        "const o = { minVersion: 'TLSv1' };",
        "tls.connect(o);",
        "o.minVersion = 'TLSv1.3';",
      ],
    ],
    [
      "a write through an alias",
      [
        "const o = { minVersion: 'TLSv1.3' };",
        "const alias = o;",
        "alias.minVersion = 'TLSv1';",
        "tls.connect(o);",
      ],
    ],
    [
      "a nested object",
      [
        "const config = { tls: { minVersion: 'TLSv1' } };",
        "tls.connect(config.tls);",
      ],
    ],
    [
      "destructuring",
      [
        "const { min } = { min: 'TLSv1' };",
        "tls.connect({ minVersion: min });",
      ],
    ],
    [
      "a class field and a constructor assignment",
      [
        "class A { options = { minVersion: 'TLSv1' }; go() { tls.connect(this.options); } }",
        "class B { constructor() { this.min = 'TLSv1'; } go() { tls.connect({ minVersion: this.min }); } }",
      ],
      ["1.0", "1.0"],
    ],
    [
      "a static field and an instance",
      [
        "class C { static options = { minVersion: 'TLSv1' }; }",
        "tls.connect(C.options);",
        "class D { constructor() { this.options = { minVersion: 'TLSv1' }; } }",
        "tls.connect(new D().options);",
      ],
      ["1.0", "1.0"],
    ],
    [
      "a function that returns the object",
      [
        "const options = () => ({ minVersion: 'TLSv1' });",
        "tls.connect(options());",
      ],
    ],
  ];

  for (const [label, lines, expected = ["1.0"]] of cases) {
    it(`resolves ${label}`, () => {
      assert.deepStrictEqual(minimums(lines), expected);
    });
  }

  it("resolves a module of the project and applies writes to it", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-"));
    try {
      mkdirSync(join(dir, "config"));
      writeFileSync(
        join(dir, "config", "index.js"),
        "const min = 'TLSv1';\nexports.server = { minVersion: min };\nexports.MAX = 'TLSv1.2';\n",
      );
      writeFileSync(
        join(dir, "esm.ts"),
        "export const options = { minVersion: 'TLSv1.1' };\nexport default { minVersion: 'TLSv1.2' };\n",
      );
      writeFileSync(join(dir, "data.json"), '{"minVersion":"TLSv1.3"}');
      assert.deepStrictEqual(
        minimums(
          [
            "const config = require('./config');",
            "tls.createServer(config.server);",
            "const { MAX } = require('./config');",
            "tls.createServer({ minVersion: MAX });",
            "tls.createServer(require('./data.json'));",
          ],
          dir,
        ),
        ["1.0", "1.2", "1.3"],
      );
      const esm = analyzeJsCryptoSource(
        [
          "import tls from 'node:tls';",
          "import fallback, { options } from './esm.js';",
          "tls.createServer(options);",
          "tls.createServer(fallback);",
        ].join("\n"),
        dir,
      ).tlsGroups;
      assert.deepStrictEqual(
        esm.map((setting) => setting.minVersion),
        ["1.1", "1.2"],
      );
      // A module outside the scanned tree is not read.
      writeFileSync(
        join(dir, "config", "outer.js"),
        "const tls = require('tls');\ntls.createServer(require('../data.json'));\n",
      );
      assert.deepStrictEqual(
        analyzeJsCryptoSource(
          "const tls = require('tls');\ntls.createServer(require('../data.json'));",
          join(dir, "config"),
          join(dir, "config"),
        ).tlsGroups ?? [],
        [],
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("marks a value an environment variable may replace", () => {
    const settings = settingsOf([
      "tls.connect({ minVersion: process.env.MIN || 'TLSv1.2' });",
      "tls.connect({ minVersion: process.env.MIN });",
    ]);
    assert.strictEqual(settings.length, 1);
    assert.strictEqual(settings[0].runtimeConfigurable, true);
  });
});

describe("TLS settings in code: what is left out (#4962)", () => {
  const negatives = [
    [
      "a local function named createServer",
      ["function createServer(o) {}", "createServer({ minVersion: 'TLSv1' });"],
    ],
    [
      "a shadowing parameter",
      ["function f(tls) { tls.createServer({ minVersion: 'TLSv1' }); }"],
    ],
    [
      "http.createServer",
      ["require('http').createServer({ minVersion: 'TLSv1' });"],
    ],
    [
      "options given to an unrelated library",
      [
        "const mqtt = require('mqtt');",
        "mqtt.connect({ minVersion: 'TLSv1', ciphers: 'RC4-SHA' });",
      ],
    ],
    [
      "comments and strings",
      [
        "// tls.createServer({ minVersion: 'TLSv1' });",
        "/* tls.DEFAULT_MIN_VERSION = 'TLSv1'; */",
        "log(\"tls.connect({ minVersion: 'TLSv1' })\");",
      ],
    ],
    ["a parameter", ["function f(o) { tls.connect(o); }"]],
    ["a value that is not constant", ["tls.connect({ minVersion: pick() });"]],
    [
      "a conditional value",
      ["tls.connect({ minVersion: x ? 'TLSv1' : 'TLSv1.2' });"],
    ],
    [
      "a conditional write",
      [
        "const o = { minVersion: 'TLSv1' };",
        "if (x) { o.minVersion = 'TLSv1.3'; }",
        "tls.connect(o);",
      ],
    ],
    [
      "a write in another function",
      [
        "const o = { minVersion: 'TLSv1' };",
        "function f() { o.minVersion = choose(); }",
        "tls.connect(o);",
      ],
    ],
    [
      "a computed write",
      [
        "const o = { minVersion: 'TLSv1' };",
        "o[key] = value;",
        "tls.connect(o);",
      ],
    ],
    [
      "a spread that may replace the value",
      ["tls.connect({ minVersion: 'TLSv1', ...input });"],
    ],
    [
      "Object.assign of an unknown source",
      [
        "const o = { minVersion: 'TLSv1' };",
        "Object.assign(o, input);",
        "tls.connect(o);",
      ],
    ],
    [
      "a helper that writes its parameter",
      [
        "const o = { minVersion: 'TLSv1' };",
        "function harden(x) { x.minVersion = 'TLSv1.3'; }",
        "harden(o);",
        "tls.connect(o);",
      ],
    ],
    [
      "a reassigned binding",
      ["let o = { minVersion: 'TLSv1' };", "o = load();", "tls.connect(o);"],
    ],
    [
      "version strings Node.js rejects",
      [
        "tls.connect({ minVersion: 'TLSv1_2' });",
        "tls.connect({ minVersion: 'SSLv3' });",
        "tls.connect({ maxVersion: '1.2' });",
        "tls.connect({ secureProtocol: 'SSLv3_method' });",
        "tls.connect({ secureProtocol: 'TLSv1_method', minVersion: 'TLSv1.2' });",
      ],
    ],
    [
      "options that state no TLS setting",
      [
        "https.request({ host: 'a', ecdhCurve: 'auto' });",
        "tls.connect({ ciphers: '!aNULL:@SECLEVEL=1' });",
        "http2.connect('http://a', { minVersion: 'TLSv1' });",
      ],
    ],
  ];

  for (const [label, lines] of negatives) {
    it(`reports nothing for ${label}`, () => {
      assert.deepStrictEqual(settingsOf(lines), []);
    });
  }
});

describe("TLS settings in code: versions and cipher strings (#4962)", () => {
  it("maps secureProtocol the way Node.js sets the range", () => {
    const settings = settingsOf(
      [
        "TLSv1_method",
        "TLSv1_1_client_method",
        "TLSv1_2_method",
        "TLS_method",
        "SSLv23_method",
      ].map((method) => `tls.connect({ secureProtocol: '${method}' });`),
    );
    assert.deepStrictEqual(
      settings.map((setting) => [setting.minVersion, setting.maxVersion]),
      [
        ["1.0", "1.0"],
        ["1.1", "1.1"],
        ["1.2", "1.2"],
        [undefined, undefined],
        [undefined, "1.2"],
      ],
    );
  });

  it("builds components with suites, references and groups", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-bom-"));
    try {
      writeFileSync(
        join(dir, "server.js"),
        [
          "const tls = require('node:tls');",
          "const ciphers = ['ECDHE-RSA-AES128-GCM-SHA256', 'HIGH', 'MADE-UP-SHA', '!aNULL'].join(':');",
          "tls.createServer({ ciphers, minVersion: 'TLSv1.1', maxVersion: 'TLSv1.2', sigalgs: 'rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256' });",
          "tls.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519', ciphers: 'TLS_AES_256_GCM_SHA384' });",
        ].join("\n"),
      );
      const { components } = await collectSourceCryptoComponents(dir, {
        specVersion: 1.7,
      });
      const [weak, modern] = components.filter(
        (component) => component.cryptoProperties.assetType === "protocol",
      );
      const value = (component, name) =>
        component.properties.find((property) => property.name === name)?.value;
      const protocol = weak.cryptoProperties.protocolProperties;
      assert.strictEqual(protocol.version, "1.1");
      assert.deepStrictEqual(
        protocol.cipherSuites.map((suite) => [suite.name, suite.identifiers]),
        [["ECDHE-RSA-AES128-GCM-SHA256", ["0xC0,0x2F"]]],
      );
      const refs = new Set(components.map((component) => component["bom-ref"]));
      for (const ref of protocol.cipherSuites[0].algorithms) {
        assert.ok(refs.has(ref), ref);
      }
      assert.strictEqual(
        value(weak, "cdx:crypto:tls:configuredCipherSuites"),
        "ECDHE-RSA-AES128-GCM-SHA256,HIGH,MADE-UP-SHA",
      );
      // HIGH leaves forward secrecy to the library.
      assert.strictEqual(
        value(weak, "cdx:crypto:tls:forwardSecrecy"),
        undefined,
      );
      assert.strictEqual(
        value(weak, "cdx:crypto:tls:configuredVersions"),
        "1.1,1.2",
      );
      assert.strictEqual(value(weak, "cdx:crypto:tls:maxVersion"), "1.2");
      assert.strictEqual(
        value(weak, "cdx:crypto:tls:configuredSignatureAlgorithms"),
        "rsa_pss_rsae_sha256,ecdsa_secp256r1_sha256",
      );
      assert.deepStrictEqual(weak.evidence.occurrences[0].line, 3);
      assert.strictEqual(
        value(modern, "cdx:crypto:tls:configuredHybridPq"),
        "true",
      );
      for (const asset of modern.cryptoProperties.protocolProperties
        .relatedCryptographicAssets) {
        assert.ok(refs.has(asset.ref), asset.ref);
      }
      for (const specVersion of ["1.6", "1.7", "2.0"]) {
        const bom = await collectSourceCryptoComponents(dir, {
          specVersion: Number(specVersion),
        });
        assert.ok(
          validateBom({
            bomFormat: "CycloneDX",
            specVersion,
            version: 1,
            components: bom.components.map((component) => ({
              ...component,
              properties: component.properties.filter(
                (property) => !property.name.startsWith("internal:"),
              ),
            })),
          }),
          specVersion,
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
