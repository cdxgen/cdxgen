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

import { assert, describe, it } from "poku";

import { applyPqcComponentProperties } from "../inventory/pqcMigration.js";
import { evaluateRules, loadRules } from "../stages/postgen/ruleEngine.js";
import { createCryptoCertsBom } from "./managedBom.js";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const FIXTURES_DIR = join(
  __dirname,
  "..",
  "..",
  "test",
  "data",
  "cbom-tls-groups",
);

const property = (component, name) =>
  component.properties?.find((p) => p.name === name)?.value;

// The whole fixture tree, scanned the way the cbom command scans a folder.
const bom = await createCryptoCertsBom(FIXTURES_DIR, {
  multiProject: true,
  specVersion: 1.7,
});

const configComponents = bom.bomJson.components.filter(
  (component) =>
    component.cryptoProperties?.assetType === "protocol" &&
    component.properties?.some((p) => p.name === "cdx:crypto:tls:configSource"),
);

const byLocation = new Map(
  configComponents.map((component) => [
    property(component, "cdx:crypto:sourceLocation"),
    component,
  ]),
);

const toPosix = (value) => value.split("\\").join("/");

describe("createCryptoCertsBom on the TLS group configuration fixtures", () => {
  it("reads one component per file with an explicit setting", () => {
    // Eight files carry a setting; nginx/commented.conf, nginx.conf (auto),
    // openssl-unreferenced/openssl.cnf and random.conf carry none.
    const expected = [
      ["nginx/hybrid.conf", "nginx", "X25519MLKEM768,x25519,secp256r1", "true"],
      ["nginx/classical.conf", "nginx", "secp256r1,secp384r1", "false"],
      [
        "apache2/hybrid.conf",
        "apache",
        "X25519MLKEM768,x25519,secp256r1",
        "true",
      ],
      ["apache2/classical.conf", "apache", "secp384r1,x25519", "false"],
      [
        "openssl-hybrid/openssl.cnf",
        "openssl-cnf",
        "X25519MLKEM768,x25519",
        "true",
      ],
      [
        "openssl-classical/openssl.cnf",
        "openssl-cnf",
        "secp256r1,secp384r1",
        "false",
      ],
      [
        "java-hybrid/java.security",
        "java-security",
        "X25519MLKEM768,x25519,secp256r1,secp384r1",
        "true",
      ],
      [
        "java-classical/java.security",
        "java-security",
        "secp256r1,secp384r1",
        "false",
      ],
    ];
    assert.equal(configComponents.length, expected.length);
    for (const [location, source, groups, hybridPq] of expected) {
      // sourceLocation is "<path>:<line>" relative to the scan root, and the
      // path itself carries a colon only as a Windows drive letter, so the
      // last colon splits and the path compares equal to the fixture path.
      const component = [...byLocation.entries()].find(
        ([key]) =>
          toPosix(key.slice(0, key.lastIndexOf(":"))) === toPosix(location),
      )?.[1];
      assert.ok(component, `a component for ${location}`);
      assert.equal(
        property(component, "cdx:crypto:tls:configSource"),
        source,
        location,
      );
      assert.equal(
        property(component, "cdx:crypto:tls:configuredGroups"),
        groups,
        location,
      );
      assert.equal(
        property(component, "cdx:crypto:tls:configuredHybridPq"),
        hybridPq,
        location,
      );
      assert.equal(component.cryptoProperties.assetType, "protocol", location);
      assert.equal(
        component.cryptoProperties.protocolProperties.type,
        "tls",
        location,
      );
      // The bom-ref is built from the tree-relative path, without a host
      // path.
      assert.ok(
        !toPosix(component["bom-ref"]).includes(toPosix(FIXTURES_DIR)),
        `${location}: bom-ref carries a host path`,
      );
    }
  });

  it("leaves files without an explicit setting out", () => {
    for (const location of [
      "nginx/commented.conf",
      "nginx.conf",
      "openssl-unreferenced/openssl.cnf",
      "random.conf",
    ]) {
      const found = [...byLocation.keys()].some(
        (key) =>
          toPosix(key.slice(0, key.lastIndexOf(":"))) === toPosix(location),
      );
      assert.ok(!found, `${location} produced a component`);
    }
  });

  it("keeps the certificates and other crypto assets the folder would not have", () => {
    // The fixtures carry no certificates, so beside the protocol components
    // there are only the algorithms of the groups they list.
    const named = new Set(
      configComponents.flatMap((component) =>
        (
          component.cryptoProperties.protocolProperties
            .relatedCryptographicAssets || []
        ).map((asset) => asset.ref),
      ),
    );
    const others = bom.bomJson.components.filter(
      (component) =>
        component.type === "cryptographic-asset" &&
        component.cryptoProperties?.assetType !== "protocol",
    );
    assert.ok(others.length);
    for (const component of others) {
      assert.equal(component.cryptoProperties.assetType, "algorithm");
    }
    for (const ref of named) {
      assert.ok(
        others.some((component) => component["bom-ref"] === ref),
        ref,
      );
    }
  });
});

describe("CBS-007 fires on the scanned fixtures", () => {
  it("has both positive and negative cases in the tree", () => {
    const classical = [...byLocation.values()].filter(
      (component) =>
        property(component, "cdx:crypto:tls:configuredHybridPq") === "false",
    );
    const hybrid = [...byLocation.values()].filter(
      (component) =>
        property(component, "cdx:crypto:tls:configuredHybridPq") === "true",
    );
    assert.equal(classical.length, 4);
    assert.equal(hybrid.length, 4);
  });
});

// The rule the fixtures feed; the findings themselves are covered in
// auditBom.poku.js.
const RULE = (() => {
  const rules = readFileSync(
    join(__dirname, "..", "..", "data", "rules", "cbom-security.yaml"),
    "utf-8",
  );
  const start = rules.indexOf("- id: CBS-007");
  const end = rules.indexOf("- id: CBS-008");
  assert.ok(start > 0 && end > start, "CBS-007 exists in cbom-security.yaml");
  return rules.slice(start, end);
})();

describe("CBS-007 rule shape", () => {
  it("fires on configuredHybridPq false with the groups in its message", () => {
    assert.match(RULE, /configuredHybridPq.*'false'/s);
    assert.match(RULE, /cryptoProperties\.assetType = 'protocol'/s);
    assert.match(RULE, /X25519MLKEM768/s, "names the group to add first");
    assert.match(RULE, /1,500-byte packet/, "mentions the ClientHello size");
  });
});

describe("createCryptoCertsBom TLS group search", () => {
  it("finds nested configuration files when multiProject is off, as a container scan runs", async () => {
    const containerStyle = await createCryptoCertsBom(FIXTURES_DIR, {
      specVersion: 1.7,
    });
    const found = containerStyle.bomJson.components.filter(
      (component) =>
        component.cryptoProperties?.assetType === "protocol" &&
        component.properties?.some(
          (p) => p.name === "cdx:crypto:tls:configSource",
        ),
    );
    assert.equal(found.length, configComponents.length);
  });
});

describe("hybrid groups in configuration files (#4962)", () => {
  const PQC_RULES = join(__dirname, "..", "..", "data", "rules");

  // A scan of files written to a directory, with the PQC-001 findings.
  const audit = async (files) => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-hybrid-"));
    try {
      for (const [name, text] of Object.entries(files)) {
        mkdirSync(join(dir, name, ".."), { recursive: true });
        writeFileSync(join(dir, name), text);
      }
      const { bomJson, dependencies } = await createCryptoCertsBom(dir, {
        specVersion: 1.7,
        multiProject: true,
      });
      const bom = {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: bomJson.components,
        dependencies,
      };
      applyPqcComponentProperties(bom);
      const findings = await evaluateRules(await loadRules(PQC_RULES), bom);
      return {
        bom,
        flagged: findings
          .filter((finding) => finding.ruleId === "PQC-001")
          .map((finding) => finding.location?.bomRef),
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };

  const SERVERS = {
    nginx: ["nginx/site.conf", (groups) => `ssl_ecdh_curve ${groups};\n`],
    apache: [
      "apache2/ssl.conf",
      (groups) => `SSLOpenSSLConfCmd Groups ${groups}\n`,
    ],
    haproxy: [
      "haproxy/haproxy.cfg",
      (groups) => `global\n  ssl-default-bind-curves ${groups}\n`,
    ],
    openssl: [
      "openssl.cnf",
      (groups) =>
        `openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = tls\n[tls]\nGroups = ${groups}\n`,
    ],
    javascript: [
      "server.js",
      (groups) =>
        `const tls = require('tls');\ntls.createServer({ ecdhCurve: '${groups}' });\n`,
    ],
  };
  const HYBRIDS = [
    ["X25519MLKEM768", "x25519", "ML-KEM-768"],
    ["SecP256r1MLKEM768", "secp256r1", "ML-KEM-768"],
    ["SecP384r1MLKEM1024", "secp384r1", "ML-KEM-1024"],
  ];

  for (const [server, [file, write]] of Object.entries(SERVERS)) {
    it(`marks the classical half of a hybrid group in ${server}`, async () => {
      for (const [hybrid, classical, kem] of HYBRIDS) {
        const alone = await audit({ [file]: write(hybrid) });
        const combiner = alone.bom.components.find(
          (component) => component.name === hybrid,
        );
        assert.equal(
          combiner?.cryptoProperties.algorithmProperties.primitive,
          "combiner",
          hybrid,
        );
        assert.ok(
          alone.bom.components.some((component) => component.name === kem),
          `${hybrid} names ${kem}`,
        );
        assert.deepEqual(alone.flagged, [], hybrid);
        const both = await audit({ [file]: write(`${hybrid}:${classical}`) });
        assert.equal(both.flagged.length, 1, `${hybrid}:${classical}`);
      }
    });
  }

  it("still flags a half the code generates on its own", async () => {
    const found = await audit({
      "server.js": [
        "const tls = require('tls');",
        "const crypto = require('crypto');",
        "tls.createServer({ ecdhCurve: 'X25519MLKEM768' });",
        "crypto.generateKeyPairSync('x25519');",
      ].join("\n"),
    });
    assert.deepEqual(found.flagged, ["crypto/algorithm/x25519@1.3.101.110"]);
  });
});
