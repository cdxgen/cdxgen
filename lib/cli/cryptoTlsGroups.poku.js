import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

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

const configComponents = bom.bomJson.components.filter((component) =>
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
    // The fixtures carry no certificates, so every component is a protocol
    // configuration component.
    const nonProtocol = bom.bomJson.components.filter(
      (component) =>
        component.type === "cryptographic-asset" &&
        component.cryptoProperties?.assetType !== "protocol",
    );
    assert.deepEqual(nonProtocol, []);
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
    const found = containerStyle.bomJson.components.filter((component) =>
      component.properties?.some(
        (p) => p.name === "cdx:crypto:tls:configSource",
      ),
    );
    assert.equal(found.length, configComponents.length);
  });
});
