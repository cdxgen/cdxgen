// secureOptions, honorCipherOrder, parameters, re-exports, the global agent,
// secureContext and the write limit of the TLS settings read from code
// (#4962). The expected versions follow the Node.js documentation, and the
// last suite compares them with real handshakes.

import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";

import { assert, describe, it } from "poku";

import { validateBom } from "../validator/bomValidator.js";
import { analyzeJsCryptoSource } from "./analyzer.js";
import { collectSourceCryptoComponents } from "./cbomutils.js";
import {
  createProjectFiles,
  createProjectImports,
} from "./tlsProjectImports.js";

const HEADER = [
  "const tls = require('node:tls');",
  "const https = require('node:https');",
  "const crypto = require('node:crypto');",
  "const { SSL_OP_NO_TLSv1, SSL_OP_NO_TLSv1_1 } = crypto.constants;",
].join("\n");

const settingsOf = (code, dir) =>
  analyzeJsCryptoSource(`${HEADER}\n${code}`, dir, dir).tlsGroups || [];

const versionsOf = (code, dir) =>
  settingsOf(code, dir).map(
    (setting) =>
      setting.versions?.join(",") ??
      `${setting.minVersion ?? ""}-${setting.maxVersion ?? ""}`,
  );

describe("secureOptions and honorCipherOrder (#4962)", () => {
  it("narrows the version range as OpenSSL does", () => {
    const grid = [
      ["SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1", "1.2,1.3", "1.2,1.3"],
      ["SSL_OP_NO_TLSv1_1", "1.0,1.2,1.3", "1.0"],
      ["crypto.constants.SSL_OP_NO_TLSv1_2", "1.0,1.1,1.3", "1.0,1.1"],
      ["crypto.constants.SSL_OP_NO_TLSv1_3", "1.0,1.1,1.2", "1.0,1.1,1.2"],
      ["0x04000000 | 0x10000000 | 0x20000000", "1.2", "1.2"],
      ["0x04000000", "1.1,1.2,1.3", "1.1,1.2,1.3"],
    ];
    for (const [flags, server, client] of grid) {
      const options = `{ minVersion: 'TLSv1', secureOptions: ${flags} }`;
      assert.deepStrictEqual(
        versionsOf(`tls.createServer(${options});`),
        [server],
        flags,
      );
      assert.deepStrictEqual(
        versionsOf(`tls.connect(${options});`),
        [client],
        flags,
      );
    }
  });

  it("completes an unstated range with the Node.js defaults", () => {
    assert.deepStrictEqual(
      versionsOf("tls.createServer({ secureOptions: 0x20000000 });"),
      ["1.2"],
    );
    assert.deepStrictEqual(
      versionsOf(
        "const { constants: c } = require('crypto'); tls.createServer({ secureOptions: c.SSL_OP_NO_TLSv1_3 | c.SSL_OP_NO_COMPRESSION });",
      ),
      ["1.2"],
    );
    const [ssl3] = settingsOf(
      "tls.createServer({ secureOptions: crypto.constants.SSL_OP_NO_SSLv3, honorCipherOrder: false });",
    );
    assert.deepStrictEqual(ssl3.disabledVersions, ["ssl3"]);
    assert.strictEqual(ssl3.minVersion, undefined);
    assert.strictEqual(ssl3.honorCipherOrder, false);
  });

  it("states nothing for a value the source does not fix", () => {
    for (const code of [
      "tls.createServer({ secureOptions: flags });",
      "tls.createServer({ secureOptions: SSL_OP_NO_TLSv1 | extra() });",
      "tls.createServer({ honorCipherOrder: order });",
      "tls.createServer({ secureOptions: other.constants.SSL_OP_NO_TLSv1 });",
      "server.configure({ secureOptions: SSL_OP_NO_TLSv1 });",
      "// tls.createServer({ secureOptions: SSL_OP_NO_TLSv1 });",
    ]) {
      assert.deepStrictEqual(settingsOf(code), [], code);
    }
    // An unreadable bound leaves the range unknown.
    const [setting] = settingsOf(
      "tls.createServer({ minVersion: lowest, secureOptions: SSL_OP_NO_TLSv1 });",
    );
    assert.deepStrictEqual(setting.disabledVersions, ["1.0"]);
    assert.strictEqual(setting.minVersion, undefined);
  });
});

describe("TLS options received as a parameter (#4962)", () => {
  const start = "function start(options) { tls.createServer(options); }";

  it("gives one setting for every distinct value", () => {
    assert.deepStrictEqual(
      versionsOf(
        `${start} start({ minVersion: 'TLSv1' }); start({ minVersion: 'TLSv1.1' }); start({ minVersion: 'TLSv1' });`,
      ),
      ["1.0-", "1.1-"],
    );
    assert.deepStrictEqual(
      versionsOf(
        "function start({ min = 'TLSv1' } = {}) { tls.createServer({ minVersion: min }); } start(); start({ min: 'TLSv1.1' });",
      ),
      ["1.0-", "1.1-"],
    );
    assert.deepStrictEqual(
      versionsOf(
        "const start = (v) => tls.createServer({ minVersion: v }); const outer = (w) => start(w); outer('TLSv1.1');",
      ),
      ["1.1-"],
    );
    // Who calls an exported function of a source read on its own is unknown.
    const [exported] = settingsOf(
      "export function start(v = 'TLSv1.1') { tls.createServer({ minVersion: v }); }",
    );
    assert.strictEqual(exported.minVersion, undefined);
    assert.ok(exported.unknownReason);
  });

  it("states nothing when a caller is unknown", () => {
    for (const code of [
      `${start} start({ minVersion: 'TLSv1' }); start(config);`,
      `${start} start({ minVersion: 'TLSv1' }); start(...list);`,
      `${start}`,
      "function start(v) { tls.createServer({ minVersion: v }); } start('TLSv1'); start(input);",
    ]) {
      assert.deepStrictEqual(settingsOf(code), [], code);
    }
    // What the call site itself writes is still read.
    const [setting] = settingsOf(
      "function start(v) { tls.createServer({ minVersion: v, maxVersion: 'TLSv1.2' }); } start('TLSv1'); start(input);",
    );
    assert.strictEqual(setting.minVersion, undefined);
    assert.strictEqual(setting.maxVersion, "1.2");
  });

  it("keeps a literal option beside a parameter with many callers", () => {
    const calls = Array.from({ length: 100 }, (_, i) => `get('u${i}');`);
    assert.deepStrictEqual(
      versionsOf(
        `function get(url) { https.get(url, { minVersion: 'TLSv1.1' }); } ${calls.join(" ")}`,
      ),
      ["1.1-"],
    );
  });
});

describe("the module behind a name (#4962)", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-"));
  writeFileSync(join(dir, "secure.js"), "module.exports = require('tls');\n");
  writeFileSync(
    join(dir, "wrap.js"),
    "const tls = require('node:tls');\nmodule.exports = { tls, listen: tls.createServer };\n",
  );
  writeFileSync(
    join(dir, "re.mjs"),
    "export { connect } from 'node:tls';\nexport * as secure from 'tls';\nexport { default as dflt } from 'tls';\n",
  );
  writeFileSync(join(dir, "star.mjs"), "export * from 'node:tls';\n");
  writeFileSync(join(dir, "own.js"), "exports.connect = (o) => o;\n");
  const read = (code) =>
    analyzeJsCryptoSource(code, dir, dir).tlsGroups?.map(
      (setting) => setting.minVersion,
    ) || [];
  const o = "{ minVersion: 'TLSv1' }";

  it("follows assignments, createRequire and re-exports", () => {
    for (const code of [
      `let t; t = require("tls"); t.createServer(${o});`,
      `var t = null; try { t = require("tls"); } catch { t = null; } t.createServer(${o});`,
      `const t = await import("node:tls"); t.connect(${o});`,
      `const { connect } = (await import("node:tls")).default; connect(${o});`,
      `import { createRequire } from "node:module"; const load = createRequire(import.meta.url); load("tls").createServer(${o});`,
      `const { createRequire } = require("module"); const require2 = createRequire(__filename); const t = require2("tls"); t.createServer(${o});`,
      `const t = require("./secure"); t.createServer(${o});`,
      `const w = require("./wrap"); w.tls.createServer(${o});`,
      `const { listen } = require("./wrap"); listen(${o});`,
      `import { connect as open } from "./re.mjs"; open(${o});`,
      `import { secure } from "./re.mjs"; secure.createServer(${o});`,
      `import { dflt } from "./re.mjs"; dflt.createServer(${o});`,
      `import * as t from "./star.mjs"; t.createServer(${o});`,
    ]) {
      assert.deepStrictEqual(read(code), ["1.0"], code);
    }
  });

  it("leaves other modules and other names alone", () => {
    for (const code of [
      `let t; t = require("tls"); t = fake; t.createServer(${o});`,
      `const load = createRequire(import.meta.url); load("tls").createServer(${o});`,
      `const require = (name) => stubs[name]; require("tls").createServer(${o});`,
      `const t = require("./own"); t.connect(${o});`,
      `const t = require("./missing"); t.createServer(${o});`,
      `const t = require("../../outside"); t.createServer(${o});`,
    ]) {
      assert.deepStrictEqual(read(code), [], code);
    }
    process.on("exit", () => rmSync(dir, { recursive: true, force: true }));
  });
});

describe("new servers and the global HTTPS agent (#4962)", () => {
  it("reads new tls.Server and new https.Server", () => {
    assert.deepStrictEqual(
      versionsOf(
        "new tls.Server({ minVersion: 'TLSv1' }); new https.Server({ maxVersion: 'TLSv1.2' });",
      ),
      ["1.0-", "-1.2"],
    );
  });

  it("reads writes to https.globalAgent.options", () => {
    const settings = settingsOf(
      [
        "https.globalAgent.options.minVersion = 'TLSv1';",
        "https.globalAgent.options = { maxVersion: 'TLSv1.2' };",
        "Object.assign(https.globalAgent.options, { ciphers: 'AES128-SHA' });",
        "agent.globalAgent.options.minVersion = 'TLSv1';",
        "https.globalAgent.options.keepAlive = true;",
      ].join("\n"),
    );
    assert.deepStrictEqual(
      settings.map((setting) => setting.source),
      [
        "https.globalAgent.options.minVersion",
        "https.globalAgent.options.maxVersion",
        "https.globalAgent.options.ciphers",
      ],
    );
  });
});

describe("secureContext (#4962)", () => {
  const context =
    "const context = tls.createSecureContext({ maxVersion: 'TLSv1.2' });";

  it("reports the settings Node.js applies, once", () => {
    // A server ignores the option and keeps its own settings.
    assert.deepStrictEqual(
      settingsOf(
        `${context} tls.createServer({ secureContext: context, minVersion: 'TLSv1.3' });`,
      ).map((setting) => setting.source),
      ["tls.createServer.minVersion"],
    );
    // A client takes everything from the context.
    assert.deepStrictEqual(
      settingsOf(
        `${context} tls.connect({ secureContext: context, minVersion: 'TLSv1.3' });`,
      ).map((setting) => setting.source),
      ["tls.createSecureContext.maxVersion"],
    );
    assert.deepStrictEqual(
      settingsOf(
        "tls.connect({ secureContext: load(), minVersion: 'TLSv1' });",
      ),
      [],
    );
    // A context handed to anything else may be used.
    assert.deepStrictEqual(
      settingsOf(
        `${context} tls.createServer({ secureContext: context, SNICallback: (n, cb) => cb(null, context) });`,
      ).map((setting) => setting.source),
      ["tls.createSecureContext.maxVersion"],
    );
    // A client context offers the lowest unbroken run of versions.
    assert.deepStrictEqual(
      versionsOf(
        "const c = tls.createSecureContext({ minVersion: 'TLSv1', secureOptions: SSL_OP_NO_TLSv1_1 }); tls.connect({ secureContext: c });",
      ),
      ["1.0"],
    );
  });
});

describe("the limit of followed writes (#4962)", () => {
  const writes = Array.from({ length: 201 }, (_, i) => `o.k${i} = 1;`).join("");

  it("reports the site as unknown", () => {
    const [setting] = settingsOf(
      `const o = { minVersion: 'TLSv1' }; ${writes} tls.createServer(o);`,
    );
    assert.strictEqual(setting.source, "tls.createServer");
    assert.match(setting.unknownReason, /more than 200 writes/);
    assert.strictEqual(setting.minVersion, undefined);
    assert.deepStrictEqual(settingsOf(`const o = {}; ${writes} send(o);`), []);
  });
});

describe("protocol components (#4962)", () => {
  it("carries the new properties and validates", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-"));
    try {
      writeFileSync(
        join(dir, "server.js"),
        [
          HEADER,
          "function start(v) { tls.createServer({ minVersion: v, honorCipherOrder: true, secureOptions: SSL_OP_NO_TLSv1_1 }); }",
          "start('TLSv1'); start('TLSv1.2');",
          `const o = {}; ${Array.from({ length: 201 }, (_, i) => `o.k${i} = 1;`).join("")} tls.createServer(o);`,
        ].join("\n"),
      );
      for (const specVersion of ["1.6", "1.7", "2.0"]) {
        const { components } = await collectSourceCryptoComponents(dir, {
          specVersion: Number(specVersion),
        });
        const protocols = components.filter(
          (component) => component.cryptoProperties.assetType === "protocol",
        );
        const value = (component, name) =>
          component.properties.find((property) => property.name === name)
            ?.value;
        assert.deepStrictEqual(
          protocols.map((component) => [
            value(component, "cdx:crypto:tls:configuredVersions"),
            value(component, "cdx:crypto:tls:disabledVersions"),
            value(component, "cdx:crypto:tls:honorCipherOrder"),
            Boolean(value(component, "cdx:crypto:tls:settingUnknown")),
          ]),
          [
            ["1.0,1.2,1.3", "1.1", "true", false],
            ["1.2,1.3", "1.1", "true", false],
            [undefined, undefined, undefined, true],
          ],
        );
        assert.strictEqual(
          new Set(protocols.map((component) => component["bom-ref"])).size,
          3,
        );
        assert.ok(
          validateBom({
            bomFormat: "CycloneDX",
            specVersion,
            version: 1,
            components: components.map((component) => ({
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

// The versions a real client and server negotiate, one version at a time.
describe("secureOptions against real handshakes (#4962)", () => {
  const NAMES = [
    ["1.0", "TLSv1"],
    ["1.1", "TLSv1.1"],
    ["1.2", "TLSv1.2"],
    ["1.3", "TLSv1.3"],
  ];
  // Security level 0 is what lets OpenSSL 3 speak TLS 1.0 and 1.1.
  const ciphers = "DEFAULT:@SECLEVEL=0";

  const handshake = (server, client) =>
    new Promise((resolve) => {
      const listener = tls.createServer(server, (socket) => socket.end());
      // The refused handshakes are the expected ones.
      listener.on("tlsClientError", () => undefined);
      listener.listen(0, "127.0.0.1", () => {
        const done = (result) => {
          socket.destroy();
          listener.close();
          resolve(result);
        };
        let socket;
        try {
          socket = tls.connect(
            {
              ...client,
              host: "127.0.0.1",
              port: listener.address().port,
              rejectUnauthorized: false,
            },
            () => done(true),
          );
          socket.on("error", () => done(false));
        } catch {
          listener.close();
          resolve(false);
        }
      });
    });

  it("agrees with the versions read from the source", async () => {
    // Bun's BoringSSL has no security level to lower, and Deno's rustls speaks
    // neither TLS 1.0 nor 1.1, so only the OpenSSL of Node.js can tell.
    if (process.versions.bun || process.versions.deno) {
      console.log("Skipped: the runtime does not use OpenSSL.");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-"));
    try {
      const made = spawnSync(
        "openssl",
        "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=t -keyout k.pem -out c.pem".split(
          " ",
        ),
        { cwd: dir },
      );
      if (made.status !== 0) {
        console.log("Skipped: no openssl to make a throwaway certificate.");
        return;
      }
      const identity = {
        key: readFileSync(join(dir, "k.pem")),
        cert: readFileSync(join(dir, "c.pem")),
      };
      const off = (versions) =>
        versions.reduce(
          (flags, version) =>
            flags |
            {
              "1.0": 0x04000000,
              1.1: 0x10000000,
              1.2: 0x08000000,
              1.3: 0x20000000,
            }[version],
          0,
        );
      for (const disabled of [
        ["1.0", "1.1"],
        ["1.1"],
        ["1.2"],
        ["1.3"],
        ["1.1", "1.3"],
        ["1.2", "1.3"],
      ]) {
        const options = {
          minVersion: "TLSv1",
          secureOptions: off(disabled),
          ciphers,
        };
        const literal = `{ minVersion: 'TLSv1', secureOptions: ${options.secureOptions} }`;
        const open = { minVersion: "TLSv1", maxVersion: "TLSv1.3", ciphers };
        const accepted = [];
        const offered = [];
        for (const [version, name] of NAMES) {
          const only = { minVersion: name, maxVersion: name, ciphers };
          if (await handshake({ ...identity, ...options }, only)) {
            accepted.push(version);
          }
          if (await handshake({ ...identity, ...only }, options)) {
            offered.push(version);
          }
        }
        assert.ok(await handshake({ ...identity, ...open }, open));
        assert.deepStrictEqual(
          versionsOf(`tls.createServer(${literal});`),
          [accepted.join(",")],
          `server ${disabled}`,
        );
        assert.deepStrictEqual(
          versionsOf(`tls.connect(${literal});`),
          [offered.join(",")],
          `client ${disabled}`,
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// The settings of the files of a project, by file, as a scan reads them.
const scanned = async (files) => {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-"));
  try {
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(join(dir, name, ".."), { recursive: true });
      writeFileSync(join(dir, name), text);
    }
    const { components } = await collectSourceCryptoComponents(dir, {
      specVersion: 1.7,
    });
    const value = (component, name) =>
      component.properties.find((property) => property.name === name)?.value;
    return components
      .filter(
        (component) => component.cryptoProperties.assetType === "protocol",
      )
      .map((component) =>
        value(component, "cdx:crypto:tls:settingUnknown")
          ? "unknown"
          : value(component, "cdx:crypto:tls:minVersion"),
      )
      .sort();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

describe("then callbacks and class methods (#4962)", () => {
  it("follows the module a then callback receives", () => {
    for (const code of [
      "import('node:tls').then((t) => t.createServer({ minVersion: 'TLSv1' }));",
      "import('tls').then(({ connect }) => connect({ minVersion: 'TLSv1' }));",
      "import('https').then(function (h) { h.createServer({ minVersion: 'TLSv1' }); });",
    ]) {
      assert.deepStrictEqual(versionsOf(code), ["1.0-"], code);
    }
    for (const code of [
      "load('tls').then((t) => t.createServer({ minVersion: 'TLSv1' }));",
      "import('tls').catch((t) => t.createServer({ minVersion: 'TLSv1' }));",
      "import('./own').then((t) => t.createServer({ minVersion: 'TLSv1' }));",
    ]) {
      assert.deepStrictEqual(settingsOf(code), [], code);
    }
  });

  it("reads the constant callers of methods and constructors", () => {
    const serve = "serve(v) { tls.createServer({ minVersion: v }); }";
    for (const code of [
      `class S { ${serve} } new S().serve('TLSv1');`,
      `class S { ${serve} } const s = new S(); s.serve('TLSv1'); s.other();`,
      `class S { ${serve} start() { this.serve('TLSv1'); } } new S().start();`,
      `class S { static ${serve} } S.serve('TLSv1');`,
      `class S { #serve(v) { tls.createServer({ minVersion: v }); } start() { this.#serve('TLSv1'); } }`,
      "class S { constructor(v) { tls.createServer({ minVersion: v }); } } new S('TLSv1');",
    ]) {
      assert.deepStrictEqual(versionsOf(code), ["1.0-"], code);
    }
  });

  it("reports a method or function it cannot see every call of", () => {
    const serve = "serve(v) { tls.createServer({ minVersion: v }); }";
    for (const code of [
      `class S { ${serve} } const s = new S(); s.serve('TLSv1'); register(s);`,
      `class S { ${serve} } const s = new S(); on('x', s.serve);`,
      `class S extends Base { ${serve} } new S().serve('TLSv1');`,
      `export class S { ${serve} } new S().serve('TLSv1');`,
      "function start(v) { tls.createServer({ minVersion: v }); } list.forEach(start);",
      "setup(function (v) { tls.createServer({ minVersion: v }); });",
      "function start(o) { tls.createServer(o); } start({ minVersion: 'TLSv1' }); list.forEach(start);",
    ]) {
      const [setting] = settingsOf(code);
      assert.ok(setting?.unknownReason, code);
      assert.strictEqual(setting.minVersion, undefined, code);
    }
    // No TLS option is in play, or the option the site writes is readable.
    for (const code of [
      "function start(o) { tls.createServer(o); } list.forEach(start);",
      "function get(u) { https.get(u, { minVersion: 'TLSv1' }); } list.forEach(get);",
    ]) {
      assert.ok(
        settingsOf(code).every((setting) => !setting.unknownReason),
        code,
      );
    }
  });
});

describe("callers in other files (#4962)", () => {
  const PRIVATE = { "package.json": '{"name":"app","private":true}' };
  const lib =
    "const tls = require('tls');\nexports.start = (v) => tls.createServer({ minVersion: v });\n";

  it("reads them when every import is found", async () => {
    for (const files of [
      {
        "lib.js": lib,
        "main.js": "const { start } = require('./lib');\nstart('TLSv1.1');\n",
      },
      {
        "lib.js": lib,
        "main.js": "const l = require('./lib');\nl.start('TLSv1.1');\n",
      },
      {
        "lib.js": lib,
        "main.js": "require('./lib').start('TLSv1.1');\n",
      },
      {
        "src/lib.ts":
          "import tls from 'node:tls';\nexport function start(v: any) { tls.createServer({ minVersion: v }); }\n",
        "src/main.ts":
          "import { start as go } from './lib.js';\ngo('TLSv1.1');\n",
      },
      {
        "lib.js":
          "const tls = require('tls');\nmodule.exports = function (v) { tls.createServer({ minVersion: v }); };\nfunction start(v) { tls.createServer({ minVersion: v }); }\nmodule.exports = start;\n",
        "main.js": "const start = require('./lib');\nstart('TLSv1.1');\n",
      },
    ]) {
      const found = await scanned({ ...PRIVATE, ...files });
      assert.ok(found.includes("1.1"), JSON.stringify(files));
    }
    // Nothing calls it here, so whatever loads the module may.
    assert.deepStrictEqual(
      await scanned({
        ...PRIVATE,
        "lib.js":
          "const tls = require('tls');\nexports.start = (v = 'TLSv1.1') => tls.createServer({ minVersion: v });\n",
      }),
      ["unknown"],
    );
  });

  it("reports unknown when an import or a call may be missing", async () => {
    const main = "const { start } = require('./lib');\nstart('TLSv1.1');\n";
    const cases = {
      "no package.json": { "lib.js": lib, "main.js": main },
      "a published package": {
        "package.json": '{"name":"app"}',
        "lib.js": lib,
        "main.js": main,
      },
      "a computed require": {
        ...PRIVATE,
        "lib.js": lib,
        "main.js": main,
        "plugins.js": "module.exports = (n) => require(n);\n",
      },
      "the function passed on": {
        ...PRIVATE,
        "lib.js": lib,
        "main.js": "const { start } = require('./lib');\nlist.map(start);\n",
      },
      "the module passed on": {
        ...PRIVATE,
        "lib.js": lib,
        "main.js": "register(require('./lib'));\n",
      },
      "a re-export": {
        ...PRIVATE,
        "lib.js": lib,
        "main.js": main,
        "index.mjs": "export * from './lib.js';\n",
      },
      "a directory with its own manifest": {
        ...PRIVATE,
        "pkg/package.json": '{"name":"inner","private":true,"main":"lib.js"}',
        "pkg/lib.js": lib,
        "main.js": "const { start } = require('./pkg');\nstart('TLSv1.1');\n",
      },
      "a path alias": {
        ...PRIVATE,
        "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
        "lib.js": lib,
        "main.js": main,
      },
      "a component file": {
        ...PRIVATE,
        "lib.js": lib,
        "App.vue": "<script>import { start } from './lib';</script>\n",
      },
    };
    for (const [name, files] of Object.entries(cases)) {
      const found = await scanned(files);
      assert.deepStrictEqual(found, ["unknown"], name);
    }
  });

  it("reads no file through a link that leaves the project", () => {
    if (process.platform === "win32") {
      console.log("Skipped: making a link needs a privilege on Windows.");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-tls-link-"));
    try {
      const root = join(dir, "project");
      mkdirSync(root);
      writeFileSync(join(dir, "outer.js"), "require('./lib');\n");
      writeFileSync(join(dir, "outer.json"), '{"private":true}');
      writeFileSync(join(root, "package.json"), PRIVATE["package.json"]);
      writeFileSync(join(root, "lib.js"), lib);
      writeFileSync(join(root, "main.js"), "require('./lib');\n");
      const importers = () =>
        createProjectImports(root)
          .importersOf(join(root, "lib.js"), {})
          ?.map(({ file }) => file);
      assert.deepStrictEqual(importers(), [join(root, "main.js")]);

      const files = createProjectFiles(root);
      assert.strictEqual(files.read(join(root, "lib.js"), 4096), lib);
      assert.strictEqual(files.read(join(root, "lib.js"), 4), undefined);
      assert.strictEqual(files.read(join(dir, "outer.js"), 4096), undefined);
      assert.strictEqual(files.has(join(dir, "outer.js")), false);

      // A link inside the project is read, one that leaves it is not.
      symlinkSync(join(root, "lib.js"), join(root, "same.js"));
      assert.strictEqual(files.read(join(root, "same.js"), 4096), lib);
      rmSync(join(root, "same.js"));
      symlinkSync(join(dir, "outer.js"), join(root, "linked.js"));
      assert.strictEqual(files.has(join(root, "linked.js")), true);
      assert.strictEqual(files.read(join(root, "linked.js"), 4096), undefined);
      assert.strictEqual(importers(), undefined);
      rmSync(join(root, "linked.js"));

      rmSync(join(root, "package.json"));
      symlinkSync(join(dir, "outer.json"), join(root, "package.json"));
      assert.strictEqual(importers(), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("states nothing for another caller that is unknown", async () => {
    assert.deepStrictEqual(
      await scanned({
        ...PRIVATE,
        "lib.js": lib,
        "main.js":
          "const { start } = require('./lib');\nstart('TLSv1.1');\nstart(input);\n",
      }),
      [],
    );
  });
});
