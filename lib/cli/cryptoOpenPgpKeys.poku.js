// The keys of keyrings, secret key exports and inline apt keys (issue 4964). The expected values are
// those of test/data/cbom-openpgp-keys/README.md, which records them from
// gpg.

import { resolve } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { safeSpawnSync as realSafeSpawnSync } from "../core/fs.js";
import { getOSPackages } from "../managers/binary.js";

const ROOT = resolve("test", "data", "cbom-openpgp-keys", "r");

const time = (seconds) =>
  new Date(seconds * 1000).toISOString().replace(".000Z", "Z");
const prop = (component, name) =>
  component?.properties?.find((p) => p.name === name)?.value;
const material = (component) =>
  component.cryptoProperties.relatedCryptoMaterialProperties;

// The facts gpg states, by key id.
const KEYS = {
  "91CEEE7D03D12D26": [2048, 1798052715, 1861124715],
  "9FB862D3620E3653": [2048, 1798052716, 1829588716],
  "43FC06454AB738CB": [256, 1798052716, 1955732716],
  "19F5C7F7025EAB1A": [256, 1798052716, undefined],
  BEF23598524C57C9: [256, 1798052717, undefined],
};

async function scan({ options = {}, plugins = {}, spawn } = {}) {
  const mocks = {
    "../inventory/plugins.js": {
      resolvePluginBinary: () => undefined,
      getPluginToolComponents: () => [],
      trustInspectorSpawnEnv: () => undefined,
      ...plugins,
    },
  };
  if (spawn) {
    mocks["../core/fs.js"] = { safeSpawnSync: spawn };
  }
  const { createCryptoCertsBom } = await esmock("./managedBom.js", mocks);
  return createCryptoCertsBom(ROOT, {
    multiProject: true,
    includeCrypto: true,
    specVersion: 1.7,
    ...options,
  });
}

function keyOf(bom, keyId, type = "public-key") {
  const found = bom.bomJson.components.filter(
    (c) => c.name === keyId && material(c)?.type === type,
  );
  assert.equal(found.length, 1, `one ${type} ${keyId}`);
  return found[0];
}

function assertFacts(component, keyId) {
  const [size, created, expires] = KEYS[keyId];
  assert.equal(material(component).size, size, `${keyId} size`);
  assert.equal(prop(component, "cdx:crypto:createdAt"), time(created));
  assert.equal(
    prop(component, "cdx:crypto:expiresAt"),
    expires ? time(expires) : undefined,
    `${keyId} expiry`,
  );
}

const sourceDependsOn = (bom, host) =>
  (bom.dependencies || []).find((d) => d.ref.includes(`/${host}/`))
    ?.dependsOn || [];

describe("every key of an OpenPGP file (issue 4964)", () => {
  it("lists each primary key and subkey of a keyring with its own facts", async () => {
    const bom = await scan();
    for (const keyId of [
      "91CEEE7D03D12D26",
      "9FB862D3620E3653",
      "43FC06454AB738CB",
      "19F5C7F7025EAB1A",
    ]) {
      assertFacts(keyOf(bom, keyId), keyId);
    }
    assert.equal(
      prop(keyOf(bom, "9FB862D3620E3653"), "cdx:crypto:primaryKeyId"),
      "91CEEE7D03D12D26",
    );
    const agreement = keyOf(bom, "19F5C7F7025EAB1A");
    assert.equal(prop(agreement, "cdx:crypto:algorithm"), "ECDH");
    assert.equal(
      material(agreement).algorithmRef,
      "crypto/algorithm/x25519@1.3.101.110",
    );
    // A repository names the primary keys of its keyring, not the subkeys.
    assert.deepEqual(
      sourceDependsOn(bom, "two.example.test"),
      [
        keyOf(bom, "43FC06454AB738CB")["bom-ref"],
        keyOf(bom, "91CEEE7D03D12D26")["bom-ref"],
      ].sort(),
    );
  });

  it("reads an inline Signed-By key and links its source to it", async () => {
    const bom = await scan();
    const inline = keyOf(bom, "BEF23598524C57C9");
    assertFacts(inline, "BEF23598524C57C9");
    assert.equal(prop(inline, "cdx:crypto:trustDomain"), "apt");
    assert.deepEqual(sourceDependsOn(bom, "inline.example.test"), [
      inline["bom-ref"],
    ]);
    const refs = new Set(bom.bomJson.components.map((c) => c["bom-ref"]));
    assert.ok(refs.has(material(inline).algorithmRef));
  });

  it("records a secret key export as private keys", async () => {
    const bom = await scan();
    for (const keyId of ["43FC06454AB738CB", "19F5C7F7025EAB1A"]) {
      const secret = keyOf(bom, keyId, "private-key");
      assertFacts(secret, keyId);
      assert.equal(prop(secret, "cdx:crypto:keyEncrypted"), "false");
      assert.deepEqual(secret.evidence.occurrences, [
        { location: "backup/ed-secret.gpg" },
      ]);
    }
  });

  it("reads the same keys from a root filesystem", async () => {
    const result = await getOSPackages(ROOT, { Env: [] }, {});
    const bom = {
      bomJson: { components: result.osPackages },
      dependencies: result.dependenciesList,
    };
    for (const keyId of Object.keys(KEYS)) {
      assertFacts(keyOf(bom, keyId), keyId);
    }
    assert.equal(sourceDependsOn(bom, "inline.example.test").length, 1);
    assert.equal(sourceDependsOn(bom, "two.example.test").length, 2);
  });
});

describe("key files of the Node reader (issue 4964)", () => {
  it("sizes X25519 and states how a traditional PEM key is encrypted", async () => {
    const bom = await scan();
    const byName = (name) =>
      bom.bomJson.components.find((c) => c.name === name);
    assert.equal(material(byName("x25519.pem")).size, 256);
    const encrypted = byName("encrypted.pem");
    assert.equal(material(encrypted).format, "PKCS1");
    assert.equal(prop(encrypted, "cdx:crypto:keyEncrypted"), "true");
    assert.equal(prop(encrypted, "cdx:crypto:cipher"), "aes-256-cbc");
    assert.ok(!JSON.stringify(bom).includes("fixture-pass"));
  });

  it("hands a PKCS#12 store without an extension to the plugin", async () => {
    const inputs = [];
    await scan({
      plugins: {
        resolvePluginBinary: (name) =>
          name === "trustinspector" ? "/stand-in/trustinspector" : undefined,
      },
      spawn: (command, args, options) => {
        if (command !== "/stand-in/trustinspector") {
          return realSafeSpawnSync(command, args, options);
        }
        inputs.push(...options.input.split("\n"));
        return { status: 1, stdout: "", stderr: "" };
      },
    });
    assert.ok(
      inputs.includes(resolve(ROOT, "keystores", "noextension")),
      inputs.join("\n"),
    );
  });
});
