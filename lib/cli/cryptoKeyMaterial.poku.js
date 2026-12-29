// The key-material views of createCryptoCertsBom over the adversarial
// fixture test/data/cbom-key-material (issue 4964). Every asserted value
// comes from the README of that fixture, which records it from the oracles
// (ssh-keygen, openssl, keytool and gpg), never from cdxgen output. The
// plugin is absent in these runs, so the facts are the Node reader's; the
// plugin-backed behaviour has its own tests.

import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { safeSpawnSync as realSafeSpawnSync } from "../core/fs.js";
import { postProcess } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";

const FIXTURE = resolve("test", "data", "cbom-key-material");
const ROOT = join(FIXTURE, "r");

const prop = (component, name) =>
  component.properties?.find((p) => p.name === name)?.value;
const propsOf = (component, name) =>
  (component.properties || [])
    .filter((p) => p.name === name)
    .map((p) => p.value);

// Scans without the plugin: resolvePluginBinary answers undefined, so every
// fact in the BOM comes from the Node reader.
async function scanNoPlugin(root, options = {}) {
  const { createCryptoCertsBom } = await esmock("./managedBom.js", {
    "../inventory/plugins.js": {
      resolvePluginBinary: () => undefined,
      getPluginToolComponents: () => [],
    },
  });
  return createCryptoCertsBom(root, {
    multiProject: true,
    deep: true,
    includeCrypto: true,
    specVersion: 1.7,
    ...options,
  });
}

// The crypto components whose evidence or source file names the given path:
// outside rootfs mode relative to the scan root, in rootfs mode the in-image
// absolute path.
function componentsAt(bom, relativePath) {
  const forms = [relativePath, `/${relativePath}`];
  return bom.bomJson.components.filter(
    (c) =>
      (c.evidence?.occurrences || []).some((o) => forms.includes(o.location)) ||
      forms.includes(prop(c, "internal:SrcFile")),
  );
}

function oneAt(bom, relativePath, assetType) {
  const found = componentsAt(bom, relativePath).filter(
    (c) => c.cryptoProperties?.assetType === assetType,
  );
  assert.equal(
    found.length,
    1,
    `one ${assetType} component at ${relativePath}, got ${found.length}: ${found.map((c) => c["bom-ref"]).join(", ")}`,
  );
  return found[0];
}

describe("the link from a private key to its certificate", () => {
  // priv-then-validcert.pem holds a key and the certificate of that key.
  const root = resolve("test", "data", "cbom-key-bundles");
  for (const specVersion of [1.6, 1.7]) {
    it(`is in the finished BOM at ${specVersion}, with refs that resolve`, async () => {
      const options = { specVersion };
      const scan = await scanNoPlugin(root, options);
      const { bomJson } = await postProcess(
        {
          bomJson: {
            metadata: {},
            components: scan.bomJson.components,
            dependencies: scan.dependencies,
          },
        },
        options,
        root,
      );
      const byRef = new Map(bomJson.components.map((c) => [c["bom-ref"], c]));
      const linked = bomJson.dependencies.filter(({ ref, dependsOn }) => {
        const related =
          byRef.get(ref)?.cryptoProperties?.relatedCryptoMaterialProperties;
        return related?.type === "private-key" && dependsOn?.length;
      });
      const certificateLinks = linked.filter(({ dependsOn }) =>
        dependsOn.some(
          (ref) =>
            byRef.get(ref)?.cryptoProperties?.assetType === "certificate",
        ),
      );
      assert.ok(certificateLinks.length, "a key is linked to a certificate");
      for (const { ref, dependsOn } of linked) {
        const hash = prop(byRef.get(ref), "cdx:crypto:spkiSha256");
        assert.match(hash, /^[0-9a-f]{64}$/);
        for (const target of dependsOn) {
          assert.equal(prop(byRef.get(target), "cdx:crypto:spkiSha256"), hash);
        }
      }
    });
  }
});

describe("finite-field Diffie-Hellman key files", () => {
  // The prime is a run of set bits: only its length is read, so the files
  // hold no usable key.
  const tlv = (tag, ...parts) => {
    const content = Buffer.concat(parts);
    const { length } = content;
    const head = length < 0x80 ? [length] : [0x82, length >> 8, length & 0xff];
    return Buffer.concat([Buffer.from([tag, ...head]), content]);
  };
  const prime = (bits) =>
    tlv(0x02, Buffer.alloc(1), Buffer.alloc(bits / 8, 0xff));
  const three = tlv(0x02, Buffer.from([3]));
  const algorithm = (bits, x942) =>
    x942
      ? tlv(
          0x30,
          Buffer.from("06072a8648ce3e0201", "hex"),
          tlv(0x30, prime(bits), three, three),
        )
      : tlv(
          0x30,
          Buffer.from("06092a864886f70d010301", "hex"),
          tlv(0x30, prime(bits), three),
        );
  const pem = (label, der) =>
    `-----BEGIN ${label}-----\n${der.toString("base64").replace(/.{1,64}/g, "$&\n")}-----END ${label}-----\n`;

  for (const specVersion of [1.6, 1.7]) {
    it(`carry the length of the prime in a valid BOM at ${specVersion}`, async () => {
      const root = mkdtempSync(join(tmpdir(), "cdxgen-dh-keys-"));
      try {
        for (const [name, x942] of [
          ["pkcs3", false],
          ["x942", true],
        ]) {
          for (const bits of [1024, 2048]) {
            const identifier = algorithm(bits, x942);
            const version = tlv(0x02, Buffer.alloc(1));
            const secret = tlv(
              0x30,
              version,
              identifier,
              tlv(0x04, tlv(0x02, Buffer.from([bits / 1024 + 4]))),
            );
            const spki = tlv(
              0x30,
              identifier,
              tlv(0x03, Buffer.alloc(1), three),
            );
            writeFileSync(
              join(root, `${name}-${bits}.key`),
              pem("PRIVATE KEY", secret),
            );
            writeFileSync(
              join(root, `${name}-${bits}.pub.pem`),
              pem("PUBLIC KEY", spki),
            );
          }
        }
        const options = { specVersion };
        const scan = await scanNoPlugin(root, options);
        const { bomJson } = await postProcess(
          {
            bomJson: {
              bomFormat: "CycloneDX",
              specVersion: String(specVersion),
              version: 1,
              metadata: {},
              components: scan.bomJson.components,
              dependencies: scan.dependencies,
            },
          },
          options,
          root,
        );
        const byRef = new Map(bomJson.components.map((c) => [c["bom-ref"], c]));
        for (const name of ["pkcs3", "x942"]) {
          for (const [bits, level] of [
            [1024, 80],
            [2048, 112],
          ]) {
            for (const file of [
              `${name}-${bits}.key`,
              `${name}-${bits}.pub.pem`,
            ]) {
              const material = oneAt(
                { bomJson },
                file,
                "related-crypto-material",
              ).cryptoProperties.relatedCryptoMaterialProperties;
              assert.equal(material.size, bits, file);
              const linked = byRef.get(material.algorithmRef);
              assert.equal(linked.name, `FFDH-${bits}`, file);
              assert.equal(
                linked.cryptoProperties.algorithmProperties
                  .classicalSecurityLevel,
                level,
                file,
              );
            }
          }
        }
        assert.ok(await validateBom(bomJson, { deep: false }));
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  }
});

describe("content-based key finding in cbom mode", () => {
  it("finds the ssh private keys that carry no extension", async () => {
    const bom = await scanNoPlugin(ROOT);
    for (const keyPath of [
      "etc/ssh/ssh_host_rsa_key",
      "etc/ssh/ssh_host_ecdsa_key",
      "home/u/.ssh/id_ed25519",
      "home/u/.ssh/id_enc_ed25519",
      "app/.ssh/deploy.key",
    ]) {
      const key = oneAt(bom, keyPath, "related-crypto-material");
      assert.equal(
        key.cryptoProperties.relatedCryptoMaterialProperties.type,
        "private-key",
        keyPath,
      );
      assert.ok(
        [keyPath, `/${keyPath}`].includes(prop(key, "internal:SrcFile")),
        `source file of ${keyPath}: ${prop(key, "internal:SrcFile")}`,
      );
    }
  });

  it("reads the OpenSSH container of each ssh key for its public facts", async () => {
    const bom = await scanNoPlugin(ROOT);
    // The README oracles: RSA 2048, ECDSA P-384, Ed25519 256, and the
    // passphrase-protected key records its cipher and KDF.
    const rows = new Map([
      ["etc/ssh/ssh_host_rsa_key", { size: 2048, encrypted: false }],
      ["etc/ssh/ssh_host_ecdsa_key", { size: 384, encrypted: false }],
      ["home/u/.ssh/id_ed25519", { size: 256, encrypted: false }],
      ["home/u/.ssh/id_enc_ed25519", { size: 256, encrypted: true }],
    ]);
    for (const [keyPath, row] of rows) {
      const key = oneAt(bom, keyPath, "related-crypto-material");
      const related = key.cryptoProperties.relatedCryptoMaterialProperties;
      assert.ok(related.algorithmRef, `algorithmRef of ${keyPath}`);
      assert.equal(related.size, row.size, `size of ${keyPath}`);
      assert.equal(
        prop(key, "cdx:crypto:keyEncrypted"),
        row.encrypted ? "true" : "false",
        `keyEncrypted of ${keyPath}`,
      );
      assert.equal(
        prop(key, "cdx:crypto:kdf"),
        row.encrypted ? "bcrypt" : "none",
        `kdf of ${keyPath}`,
      );
    }
    const encrypted = oneAt(
      bom,
      "home/u/.ssh/id_enc_ed25519",
      "related-crypto-material",
    );
    assert.equal(
      prop(encrypted, "cdx:crypto:cipher"),
      "aes256-ctr",
      "the cipher the container header names",
    );
    assert.ok(
      !JSON.stringify(bom).includes(
        readFileSync(join(ROOT, "home/u/.ssh/id_enc_ed25519"), "latin1")
          .split(/\r?\n/)
          .slice(1, -1)
          .join("")
          .slice(0, 64),
      ),
      "the container bytes, KDF options and salt included, are never emitted",
    );
  });

  it("finds the extensionless PKCS#1 key under deploy", async () => {
    const bom = await scanNoPlugin(ROOT);
    const key = oneAt(bom, "deploy/legacy_rsa", "related-crypto-material");
    assert.equal(
      key.cryptoProperties.relatedCryptoMaterialProperties.type,
      "private-key",
    );
    assert.equal(
      prop(key, "cdx:crypto:keyAlgorithmOid"),
      "1.2.840.113549.1.1.1",
      "the RSA OID the PEM header names",
    );
  });

  it("finds the armoured and binary OpenPGP keys wherever they live", async () => {
    const bom = await scanNoPlugin(ROOT);
    for (const keyPath of [
      "etc/apt/trusted.gpg.d/probe.asc",
      "etc/apt/trusted.gpg.d/probe.gpg",
      "etc/pki/rpm-gpg/RPM-GPG-KEY-probe",
      "usr/share/keyrings/probe-ed-archive-keyring.gpg",
    ]) {
      const key = oneAt(bom, keyPath, "related-crypto-material");
      assert.equal(
        key.cryptoProperties.relatedCryptoMaterialProperties.format,
        "OpenPGP",
        keyPath,
      );
    }
  });

  it("merges the copies of one signing key into one component with both paths", async () => {
    const bom = await scanNoPlugin(ROOT);
    const key = oneAt(
      bom,
      "etc/apt/trusted.gpg.d/probe.asc",
      "related-crypto-material",
    );
    // gpg --show-keys: 3072 bits, keyid AE515739D4892A8E, created
    // 1796995502, one year of validity.
    assert.equal(key.name, "AE515739D4892A8E");
    const related = key.cryptoProperties.relatedCryptoMaterialProperties;
    assert.equal(related.size, 3072);
    assert.equal(related.id, "AE515739D4892A8E");
    assert.ok(related.algorithmRef, "the RSA-3072 algorithm identity");
    const occurrences = (key.evidence?.occurrences || []).map(
      (o) => o.location,
    );
    assert.ok(
      occurrences.includes("etc/apt/trusted.gpg.d/probe.asc") &&
        occurrences.includes("etc/apt/trusted.gpg.d/probe.gpg") &&
        occurrences.includes("etc/pki/rpm-gpg/RPM-GPG-KEY-probe"),
      `both paths and the rpm copy: ${occurrences.join(", ")}`,
    );
    assert.deepEqual(propsOf(key, "cdx:crypto:keyId"), ["AE515739D4892A8E"]);
    assert.equal(
      prop(key, "cdx:crypto:algorithm"),
      "RSA",
      "the algorithm the key packet names, never ALGO-1",
    );
    assert.deepEqual(propsOf(key, "cdx:crypto:createdAt"), [
      "2026-12-11T13:25:02Z",
    ]);
    assert.deepEqual(propsOf(key, "cdx:crypto:expiresAt"), [
      "2027-12-11T13:25:02Z",
    ]);
    // Every trust domain the key is trusted in stays on the component.
    assert.deepEqual(propsOf(key, "cdx:crypto:trustDomain").sort(), [
      "apt",
      "rpm",
    ]);
  });

  it("records the same private keys in the rootfs view with in-image paths", async () => {
    const bom = await scanNoPlugin(ROOT, { allLayersExplodedDir: ROOT });
    for (const keyPath of [
      "/etc/ssh/ssh_host_rsa_key",
      "/home/u/.ssh/id_enc_ed25519",
      "/app/.ssh/deploy.key",
      "/deploy/legacy_rsa",
    ]) {
      const key = bom.bomJson.components.find(
        (c) =>
          c.cryptoProperties?.assetType === "related-crypto-material" &&
          c.cryptoProperties.relatedCryptoMaterialProperties.type ===
            "private-key" &&
          (c.evidence?.occurrences || []).some((o) => o.location === keyPath),
      );
      assert.ok(key, `a private-key component at ${keyPath}`);
    }
  });

  it("keeps the private key's size and algorithm in cert+key PEM bundles (#4964)", async () => {
    const bundleRoot = resolve("test", "data", "cbom-key-bundles");
    for (const options of [{}, { allLayersExplodedDir: bundleRoot }]) {
      const bom = await scanNoPlugin(bundleRoot, options);
      const rootfs = Boolean(options.allLayersExplodedDir);
      const at = (rel) =>
        bom.bomJson.components.find(
          (c) =>
            c.cryptoProperties?.assetType === "related-crypto-material" &&
            c.cryptoProperties.relatedCryptoMaterialProperties.type ===
              "private-key" &&
            (c.evidence?.occurrences || []).some((o) =>
              [rel, `/${rel}`].includes(o.location),
            ),
        );
      for (const bundle of [
        "deploy/priv-then-validcert.pem",
        "deploy/priv-then-badcert.pem",
        "deploy/badcert-then-priv.pem",
      ]) {
        const key = at(bundle);
        assert.ok(key, `${bundle} private key (${rootfs ? "rootfs" : "cbom"})`);
        assert.strictEqual(
          key.cryptoProperties.relatedCryptoMaterialProperties.size,
          2048,
          `${bundle} size`,
        );
        assert.ok(
          key.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef,
          `${bundle} algorithmRef`,
        );
      }
      // No bogus unreadable-certificate component from the truncated blocks.
      assert.ok(
        !bom.bomJson.components.some(
          (c) =>
            prop(c, "cdx:crypto:certificateReadable") === "false" &&
            (c.evidence?.occurrences || []).some((o) =>
              o.location.includes("badcert"),
            ),
        ),
        "no merged unreadable cert from the badcert bundles",
      );
      // Extensionless DER keys classify by content in both modes.
      const pkcs8 = at("deploy/der-pkcs8-noext");
      assert.ok(pkcs8, "extensionless PKCS#8 DER");
      assert.strictEqual(
        pkcs8.cryptoProperties.relatedCryptoMaterialProperties.format,
        "PKCS8",
      );
      assert.strictEqual(
        pkcs8.cryptoProperties.relatedCryptoMaterialProperties.size,
        2048,
      );
      const pkcs1 = at("deploy/der-pkcs1-noext");
      assert.ok(pkcs1, "extensionless PKCS#1 DER");
      assert.strictEqual(
        pkcs1.cryptoProperties.relatedCryptoMaterialProperties.format,
        "PKCS1",
      );
      const sec1 = at("deploy/der-sec1-noext");
      assert.ok(sec1, "extensionless SEC1 DER");
      assert.strictEqual(
        sec1.cryptoProperties.relatedCryptoMaterialProperties.size,
        384,
      );
    }
  });

  it("still reads no key material into the BOM", async () => {
    const bom = await scanNoPlugin(ROOT, { allLayersExplodedDir: ROOT });
    const json = JSON.stringify(bom);
    assert.ok(!json.includes("PRIVATE KEY"), "no PEM header is emitted");
  });

  it("depends the repository sources on the keys they name", async () => {
    // The fixture's apt source names the keyring with signed-by and the yum
    // repo names the rpm key with gpgkey; the same dependencies rootfs mode
    // produces exist in a source scan too.
    const bom = await scanNoPlugin(ROOT);
    const refsByRef = new Map(
      bom.bomJson.components.map((c) => [c["bom-ref"], c]),
    );
    const edges = bom.dependencies.filter((d) =>
      d.ref.startsWith("pkg:generic/os-repository/"),
    );
    assert.equal(
      edges.length,
      2,
      `apt and yum repositories: ${JSON.stringify(bom.dependencies)}`,
    );
    for (const edge of edges) {
      const repository = refsByRef.get(edge.ref);
      assert.ok(repository, "the repository component exists");
      assert.equal(repository.type, "data");
      for (const ref of edge.dependsOn) {
        assert.ok(
          refsByRef.get(ref)?.type === "cryptographic-asset",
          `the dependency ${ref} resolves to a component`,
        );
      }
    }
    assert.ok(
      edges.some((edge) =>
        edge.dependsOn.includes(
          "crypto/related-crypto-material/public-key/8AEDA0B632FD7948@pgp-fingerprint:b24104660fab76c3c0fbfd268aeda0b632fd7948",
        ),
      ),
      "the apt source depends on the keyring its signed-by names",
    );
    assert.ok(
      edges.some((edge) =>
        edge.dependsOn.includes(
          "crypto/related-crypto-material/public-key/AE515739D4892A8E@pgp-fingerprint:11c68b0a89c808ee3a77109cae515739d4892a8e",
        ),
      ),
      "the yum repo depends on the key its gpgkey names",
    );
  });

  it("produces the same BOM for a relative scan path as for an absolute one", async () => {
    // `cdxgen r -t rootfs` hands the exploded tree over as a relative
    // path; the scan root is resolved once, so no location and no bom-ref
    // carries the host path and every key is recorded once.
    const hostRoot = resolve(ROOT);
    // The poku run starts at the repository root, so the scan argument
    // reaches the builders as a relative path the way a CLI argument does.
    const relativeRoot = relative(process.cwd(), ROOT);
    assert.ok(relativeRoot && !relativeRoot.startsWith("/"));
    const bom = await scanNoPlugin(ROOT, {
      allLayersExplodedDir: relativeRoot,
    });
    const hostHits = [];
    const names = new Map();
    for (const component of bom.bomJson.components) {
      if (component.type !== "cryptographic-asset") {
        continue;
      }
      assert.ok(
        !component["bom-ref"].includes(hostRoot),
        `bom-ref of ${component.name} carries the host path`,
      );
      for (const occurrence of component.evidence?.occurrences || []) {
        assert.ok(
          !occurrence.location.includes(hostRoot),
          `location of ${component.name} carries the host path: ${occurrence.location}`,
        );
        hostHits.push(occurrence.location);
      }
      const srcFile = (component.properties || []).find(
        (p) => p.name === "internal:SrcFile",
      )?.value;
      if (srcFile) {
        assert.ok(
          !srcFile.includes(hostRoot),
          `source file of ${component.name} carries the host path: ${srcFile}`,
        );
        hostHits.push(srcFile);
      }
      if (
        component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
        "private-key"
      ) {
        const srcFileValue = srcFile || "";
        names.set(srcFileValue, (names.get(srcFileValue) || 0) + 1);
      }
    }
    assert.ok(hostHits.length > 0, "the scan records locations");
    for (const [srcFile, count] of names) {
      assert.equal(count, 1, `one private-key component at ${srcFile}`);
    }
  });

  it("produces a schema-valid BOM in both views", async () => {
    // A property value is a string in CycloneDX, every algorithmRef
    // resolves inside the same BOM, and a numeric value or a dangling
    // reference fails validation and a --fail-on-error scan dies on it.
    const { validateBom } = await import("../validator/bomValidator.js");
    for (const [label, options] of [
      ["source scan", {}],
      ["rootfs scan", { allLayersExplodedDir: ROOT }],
    ]) {
      const bom = await scanNoPlugin(ROOT, options);
      for (const component of bom.bomJson.components) {
        for (const property of component.properties || []) {
          assert.strictEqual(
            typeof property.value,
            "string",
            `${component.name}/${property.name} in the ${label}`,
          );
        }
      }
      assert.ok(
        await validateBom({
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          version: 1,
          components: bom.bomJson.components,
          dependencies: bom.dependencies,
        }),
        `the ${label} validates against the CycloneDX schema`,
      );
    }
  });

  it("carries one location form per BOM", async () => {
    // Outside rootfs mode every location is relative to the scan root, in
    // rootfs mode every location is the in-image absolute path, and a
    // trustinspector-reported path is normalised like a Node-read one.
    for (const [options, prefix] of [
      [{}, ""],
      [{ allLayersExplodedDir: ROOT }, "/"],
    ]) {
      const bom = await scanNoPlugin(ROOT, options);
      const locations = [];
      for (const component of bom.bomJson.components) {
        if (component.type !== "cryptographic-asset") {
          continue;
        }
        locations.push(
          ...(component.evidence?.occurrences || []).map((o) => o.location),
        );
        const srcFile = (component.properties || []).find(
          (p) => p.name === "internal:SrcFile",
        )?.value;
        if (srcFile) {
          locations.push(srcFile);
        }
      }
      assert.ok(locations.length > 0);
      const wrongForm = locations.filter(
        (location) =>
          location.startsWith("/") !== (prefix === "/") ||
          location.includes("/Users/") ||
          location.includes(ROOT),
      );
      assert.deepEqual(
        wrongForm,
        [],
        `locations in one form: ${wrongForm.join(", ")}`,
      );
    }
  });

  it("pairs the JKS private-key entry with its certificate by alias, naming it by the certificate digest", async () => {
    // keytool -list -v on the store: one PrivateKeyEntry, alias probe.
    // The Node reader pairs it with the certificate it read from the same
    // store, without opening the key.
    const bom = await scanNoPlugin(ROOT);
    const keystore = bom.bomJson.components.find(
      (c) =>
        c.cryptoProperties?.assetType === "related-crypto-material" &&
        c.cryptoProperties.relatedCryptoMaterialProperties.format === "JKS",
    );
    assert.ok(keystore, "the keystore component of keystore.jks");
    assert.equal(prop(keystore, "cdx:crypto:privateKeyEntries"), "1");
    const entries = propsOf(keystore, "cdx:crypto:privateKeyEntry");
    assert.equal(entries.length, 1);
    assert.ok(entries[0].startsWith("sha256:"), entries[0]);
    const digest = entries[0].slice("sha256:".length);
    assert.ok(
      bom.bomJson.components.some(
        (c) =>
          c.cryptoProperties?.assetType === "certificate" &&
          c.version === digest &&
          (c.evidence?.occurrences || []).some((o) =>
            ["keystores/keystore.jks", "/keystores/keystore.jks"].includes(
              o.location,
            ),
          ),
      ),
      "the entry pairs with the certificate read from the same store",
    );
    const json = JSON.stringify(bom);
    assert.ok(
      !json.includes("changeit"),
      "no store password appears in the BOM",
    );
  });
});

describe("the rootfs fallback walk (collectRootfsCertificates)", () => {
  it("records the ssh private keys and the deployed keys of the tree", async () => {
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    const out = collectRootfsCertificates(ROOT, {});
    const locations = (kind, path) =>
      out.components.filter(
        (c) =>
          c.cryptoProperties?.assetType === "related-crypto-material" &&
          c.cryptoProperties.relatedCryptoMaterialProperties.type === kind &&
          (c.evidence?.occurrences || []).some(
            (o) => o.location === `/${path}`,
          ),
      );
    assert.equal(
      locations("private-key", "etc/ssh/ssh_host_rsa_key").length,
      1,
    );
    assert.equal(locations("private-key", "home/u/.ssh/id_ed25519").length, 1);
    assert.equal(locations("private-key", "deploy/legacy_rsa").length, 1);
    assert.equal(locations("private-key", "app/.ssh/deploy.key").length, 1);
    // One component per file, however many candidate rows cover it.
    const refs = out.components.map((c) => c["bom-ref"]);
    assert.equal(new Set(refs).size, refs.length, "no duplicate bom-refs");
  });
});

// A hand-built report-2 that pins the contract between the plugin and the
// reader: the JSON fields `materials[].kind`, `path`, `format`,
// `privateKeyEntries`, `keyPairings` (`alias`, `localKeyId`, `certSha256`),
// `secretKeyEntries`, `secretKeyAlgorithm` and `secretKeySize` of a keystore
// the plugin opened with a configured password. The facts are the ones the fixture README records
// from keytool, with paths in the in-image form a --root run reports. The
// tests below do not run the plugin.
const KEYSTORE_REPORT = () => ({
  schema: "trustinspector/report-2",
  tool: "trustinspector",
  toolVersion: "test",
  materials: [
    {
      kind: "keystore",
      path: "/keystores/keystore.p12",
      paths: ["/keystores/keystore.p12"],
      name: "keystore.p12",
      format: "PKCS12",
      sourceType: "generic",
      sourceTypes: ["generic"],
      properties: [
        { name: "cdx:crypto:keystoreReadable", value: "true" },
        { name: "cdx:crypto:sourceType", value: "generic" },
      ],
      privateKeyEntries: 1,
      keyPairings: [
        {
          localKeyId: "54696d652031373936393935353031353033",
          alias: "probe",
          certSha256:
            "762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
        },
      ],
    },
    {
      kind: "certificate",
      path: "/keystores/keystore.p12",
      paths: ["/keystores/keystore.p12"],
      name: "probe",
      certSha256:
        "762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
      subject: "CN=probe",
    },
    {
      kind: "keystore",
      path: "/keystores/secret.p12",
      paths: ["/keystores/secret.p12"],
      name: "secret.p12",
      format: "PKCS12",
      sourceType: "generic",
      sourceTypes: ["generic"],
      properties: [
        { name: "cdx:crypto:keystoreReadable", value: "true" },
        { name: "cdx:crypto:sourceType", value: "generic" },
      ],
      secretKeyEntries: 1,
      secretKeyAlgorithm: "AES",
      secretKeySize: 256,
    },
    {
      kind: "keystore",
      path: "/keystores/custom.pfx",
      paths: ["/keystores/custom.pfx"],
      name: "custom.pfx",
      format: "PKCS12",
      sourceType: "generic",
      sourceTypes: ["generic"],
      properties: [
        { name: "cdx:crypto:keystoreReadable", value: "false" },
        { name: "cdx:crypto:sourceType", value: "generic" },
      ],
    },
  ],
  warnings: [
    "PKCS#12 file /keystores/custom.pfx: no default or configured password opens it",
  ],
});

// A scratch tree holding copies of fixture files at the given paths, and
// extra files written from text, removed after `run`.
async function withTree(copies, run, writes = {}) {
  const dir = mkdtempSync(join(tmpdir(), "key-tree-"));
  try {
    for (const [target, source] of Object.entries(copies)) {
      mkdirSync(dirname(join(dir, target)), { recursive: true });
      copyFileSync(join(ROOT, source), join(dir, target));
    }
    for (const [target, content] of Object.entries(writes)) {
      mkdirSync(dirname(join(dir, target)), { recursive: true });
      writeFileSync(join(dir, target), content);
    }
    return await run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const privateKeysOf = (components) =>
  components.filter(
    (c) =>
      c.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      "private-key",
  );

describe("the rootfs sweep over unusual trees", () => {
  it("skips a file it may not open and still writes the other keys", async () => {
    if (process.platform === "win32" || process.getuid?.() === 0) {
      return;
    }
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    await withTree(
      { "app/server.key": "deploy/server.key" },
      (dir) => {
        chmodSync(join(dir, "locked", "locked.key"), 0o000);
        chmodSync(join(dir, "locked", "id_rsa"), 0o000);
        const out = collectRootfsCertificates(dir);
        assert.deepEqual(
          privateKeysOf(out.components).map(
            (c) => c.evidence.occurrences[0].location,
          ),
          ["/app/server.key"],
        );
        chmodSync(join(dir, "locked", "locked.key"), 0o600);
        chmodSync(join(dir, "locked", "id_rsa"), 0o600);
      },
      {
        "locked/locked.key": "-----BEGIN PRIVATE KEY-----\nAAAA\n",
        "locked/id_rsa": "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n",
      },
    );
  });

  it("reads a PKCS#8 key under etc/ssl/private in both modes", async () => {
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    await withTree(
      { "etc/ssl/private/server.key": "deploy/server.key" },
      async (dir) => {
        const rootfs = collectRootfsCertificates(dir);
        const rootfsKeys = privateKeysOf(rootfs.components);
        assert.equal(rootfsKeys.length, 1, "rootfs mode reads the key");
        assert.equal(
          rootfsKeys[0].cryptoProperties.relatedCryptoMaterialProperties.format,
          "PKCS8",
        );
        const cbom = await scanNoPlugin(dir);
        const cbomKey = oneAt(
          cbom,
          "etc/ssl/private/server.key",
          "related-crypto-material",
        );
        assert.equal(
          cbomKey.cryptoProperties.relatedCryptoMaterialProperties.format,
          "PKCS8",
        );
        assert.equal(
          cbomKey.cryptoProperties.relatedCryptoMaterialProperties.size,
          rootfsKeys[0].cryptoProperties.relatedCryptoMaterialProperties.size,
        );
        // Only the head names the file; no key byte reaches either BOM.
        const keyBody = readFileSync(
          join(dir, "etc/ssl/private/server.key"),
          "latin1",
        ).split("\n")[1];
        assert.ok(!JSON.stringify(rootfs).includes(keyBody));
        assert.ok(!JSON.stringify(cbom).includes(keyBody));
      },
    );
  });

  it("reads the certificate, keys and store of one directory", async () => {
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    const certificate = resolve(
      "test",
      "data",
      "cbom-pq-mixed",
      "slh-dsa",
      "slh-dsa-sha2-128f-same-cert",
      "slh-dsa-sha2-128f.crt",
    );
    await withTree(
      {
        "opt/app/server.key": "deploy/server.key",
        "opt/app/legacy": "deploy/legacy_rsa",
        "opt/app/key.asc": "etc/apt/trusted.gpg.d/probe.asc",
        "opt/app/store.jks": "keystores/keystore.jks",
        "opt/app/id_ed25519": "home/u/.ssh/id_ed25519",
      },
      (dir) => {
        copyFileSync(certificate, join(dir, "opt/app/server.crt"));
        const countsOf = (components) => ({
          privateKeys: privateKeysOf(components).length,
          openPgp: components.filter(
            (c) =>
              c.cryptoProperties?.relatedCryptoMaterialProperties?.format ===
              "OpenPGP",
          ).length,
          keystores: components.filter(
            (c) =>
              c.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
              "other",
          ).length,
        });
        const { components } = collectRootfsCertificates(dir);
        const counts = countsOf(components);
        assert.ok(
          components.some(
            (c) =>
              c.cryptoProperties?.assetType === "certificate" &&
              (c.evidence?.occurrences || []).some(
                (o) => o.location === "/opt/app/server.crt",
              ),
          ),
          "the sweep reads the certificate",
        );
        assert.ok(counts.privateKeys >= 3);
        assert.equal(counts.openPgp, 1);
        assert.equal(counts.keystores, 1);
      },
    );
  });

  it("gives the sweep its own file budget", async () => {
    const { collectRootfsCertificates } = await import(
      "../inventory/rootfsCerts.js"
    );
    // Files that start like a PEM and hold no key use up the reads of the
    // sweep; the Android pin file, read by a later pass, is still read.
    const writes = {
      "app/res/xml/network_security_config.xml": `<?xml version="1.0"?>
        <network-security-config><pin-set>
          <pin digest="SHA-256">${Buffer.alloc(32).fill(1).toString("base64")}</pin>
        </pin-set></network-security-config>`,
    };
    for (const name of ["a", "b", "c", "d"]) {
      writes[`opt/${name}`] =
        "-----BEGIN NOTHING-----\nAAAA\n-----END NOTHING-----\n";
    }
    await withTree(
      {},
      (dir) => {
        const out = collectRootfsCertificates(dir, { maxFiles: 2 });
        assert.ok(
          out.components.some(
            (c) =>
              c.cryptoProperties?.assetType === "related-crypto-material" &&
              c.cryptoProperties.relatedCryptoMaterialProperties.type !==
                "private-key",
          ),
          "the pin of the Android file is read",
        );
      },
      writes,
    );
  });
});

describe("no secret of the fixture reaches a BOM or a log line", () => {
  // The passwords the fixture README lists, and the base64 body of every
  // private key and keystore: a hit for any of them in a produced BOM or a
  // log line fails the run.
  const secretValues = () => {
    const values = ["secretpass", "s3cretpw", "changeit", "PRIVATE KEY"];
    const privateFiles = [
      "etc/ssh/ssh_host_rsa_key",
      "etc/ssh/ssh_host_ecdsa_key",
      "home/u/.ssh/id_ed25519",
      "home/u/.ssh/id_enc_ed25519",
      "app/.ssh/deploy.key",
      "deploy/legacy_rsa",
      "deploy/server.key",
      "deploy/server.der",
      "deploy/ec-pkcs8.pem",
      "deploy/ec-sec1.pem",
      "deploy/ed448.pem",
      "deploy/mldsa65.pem",
      "deploy/mlkem768.pem",
    ];
    for (const relativePath of privateFiles) {
      const content = readFileSync(join(ROOT, relativePath), "latin1");
      const body = content.includes("-----BEGIN")
        ? content
            .split(/\r?\n/)
            .filter((line) => !line.startsWith("-----") && !line.includes(":"))
            .join("")
        : Buffer.from(content, "latin1").toString("base64");
      values.push(body.slice(0, 64));
    }
    for (const relativePath of [
      "keystores/keystore.p12",
      "keystores/keystore.jks",
      "keystores/secret.p12",
      "keystores/legacy-rc2.p12",
      "keystores/custom.pfx",
    ]) {
      values.push(
        Buffer.from(readFileSync(join(ROOT, relativePath), "latin1"), "latin1")
          .toString("base64")
          .slice(0, 64),
      );
    }
    return values;
  };

  const run = async (options) => {
    const lines = [];
    const originalLog = console.log;
    const originalWarn = console.warn;
    const originalError = console.error;
    console.log = (...args) => lines.push(args.join(" "));
    console.warn = (...args) => lines.push(args.join(" "));
    console.error = (...args) => lines.push(args.join(" "));
    try {
      const bom = await scanNoPlugin(ROOT, options);
      return { bom, lines };
    } finally {
      console.log = originalLog;
      console.warn = originalWarn;
      console.error = originalError;
    }
  };

  it("both modes leak none of the passwords or key bytes", async () => {
    const secrets = secretValues();
    assert.ok(secrets.length > 15, "the fixture's private values are read");
    for (const [label, options] of [
      ["source scan", {}],
      ["rootfs scan", { allLayersExplodedDir: ROOT }],
    ]) {
      const { bom, lines } = await run(options);
      const output = [
        JSON.stringify(bom.bomJson),
        JSON.stringify(bom.dependencies),
        JSON.stringify(bom.metadataProperties),
        ...lines,
      ].join("\n");
      for (const secret of secrets) {
        assert.ok(
          !output.includes(secret),
          `${label} leaks ${secret.slice(0, 24)}`,
        );
      }
      // The configured keystore passwords are consulted by the scan and
      // named nowhere.
      assert.ok(!output.includes("CDXGEN_KEYSTORE_PASSWORDS"));
    }
  });
});

describe("keystore entries with a report-2 plugin", () => {
  // Runs the scan with a stand-in for the plugin binary that prints the
  // given report and records what the spawn was given, so the tests can
  // check that keystore passwords reach the child environment and nothing
  // else.
  async function scanWithPlugin({ root }, report) {
    const calls = [];
    const { createCryptoCertsBom } = await esmock("./managedBom.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: (name) =>
          name === "trustinspector" ? "/stand-in/trustinspector" : undefined,
        getPluginToolComponents: () => [],
        trustInspectorSpawnEnv: () => ({
          ...process.env,
          CDXGEN_KEYSTORE_PASSWORDS: "s3cretpw",
        }),
      },
      "../core/fs.js": {
        safeSpawnSync: (command, args, options) => {
          if (command !== "/stand-in/trustinspector") {
            return realSafeSpawnSync(command, args, options);
          }
          calls.push({ args, env: options?.env, input: options?.input });
          return { status: 0, stdout: JSON.stringify(report), stderr: "" };
        },
      },
    });
    const bom = await createCryptoCertsBom(root, {
      multiProject: true,
      deep: true,
      includeCrypto: true,
      specVersion: 1.7,
      allLayersExplodedDir: root,
    });
    return { bom, calls };
  }

  it("describes each private-key entry through its paired certificate", async () => {
    const { bom, calls } = await scanWithPlugin(
      { root: ROOT },
      KEYSTORE_REPORT(),
    );
    const keystore = oneAt(
      bom,
      "/keystores/keystore.p12",
      "related-crypto-material",
    );
    assert.deepEqual(
      propsOf(keystore, "cdx:crypto:privateKeyEntry"),
      [
        "sha256:762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
      ],
      "the digest of the certificate the report pairs, and no alias",
    );
    // The paired certificate exists and the keystore depends on it.
    assert.ok(
      bom.bomJson.components.some(
        (c) =>
          c.cryptoProperties?.assetType === "certificate" &&
          c.version ===
            "762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
      ),
    );
    assert.ok(
      bom.dependencies.some(
        (d) =>
          d.ref === keystore["bom-ref"] &&
          d.dependsOn.includes(
            "crypto/certificate/probe@sha256:762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
          ),
      ),
    );
    // The password reached the child environment, never the command line.
    assert.equal(calls.length, 1);
    assert.equal(calls[0].env.CDXGEN_KEYSTORE_PASSWORDS, "s3cretpw");
    assert.ok(
      !JSON.stringify(calls[0].args).includes("s3cretpw"),
      "the password never travels in the argument list",
    );
    assert.ok(
      !JSON.stringify(bom).includes("s3cretpw"),
      "the password never reaches the BOM",
    );
  });

  it("describes the secret-key entries with algorithm and size", async () => {
    const { bom } = await scanWithPlugin({ root: ROOT }, KEYSTORE_REPORT());
    const keystore = oneAt(
      bom,
      "/keystores/secret.p12",
      "related-crypto-material",
    );
    assert.equal(prop(keystore, "cdx:crypto:secretKeyEntries"), "1");
    assert.equal(prop(keystore, "cdx:crypto:secretKeyAlgorithm"), "AES");
    assert.equal(prop(keystore, "cdx:crypto:secretKeySize"), "256");
    assert.equal(
      prop(keystore, "cdx:crypto:keystoreReadable"),
      "true",
      "the readable store no longer reads as unreadable",
    );
  });

  it("merges the Node JKS pairing into the plugin's keystore component", async () => {
    // The plugin reports the JKS without keyPairings; the Node reader
    // pairs the entry with its certificate by alias, and the component the
    // plugin built states it.
    const report = KEYSTORE_REPORT();
    report.materials.push({
      kind: "keystore",
      path: "/keystores/keystore.jks",
      name: "keystore.jks",
      format: "JKS",
      sourceType: "java-truststore",
      properties: [{ name: "cdx:crypto:keystoreReadable", value: "true" }],
      privateKeyEntries: 1,
    });
    const { bom } = await scanWithPlugin({ root: ROOT }, report);
    const keystore = bom.bomJson.components.find(
      (c) =>
        c.cryptoProperties?.relatedCryptoMaterialProperties?.format === "JKS",
    );
    assert.ok(keystore, "the JKS keystore component");
    assert.strictEqual(
      keystore.properties.find((p) => p.name === "cdx:crypto:privateKeyEntry")
        ?.value,
      "sha256:41cfa10feabbd711a9a7de597d9d622b089f734c7c4840103f36533b740ee4c7",
      "the certificate pairing the Node reader read, and no alias",
    );
  });

  it("states every key entry of a JKS the plugin reported without pairings", async () => {
    const u32 = (value) => {
      const bytes = Buffer.alloc(4);
      bytes.writeUInt32BE(value);
      return bytes;
    };
    const utf = (text) =>
      Buffer.concat([Buffer.from([0, text.length]), Buffer.from(text)]);
    const keyEntry = (alias, der) =>
      Buffer.concat([
        u32(1),
        utf(alias),
        Buffer.alloc(8),
        u32(4),
        Buffer.alloc(4),
        u32(1),
        utf("X.509"),
        u32(der.length),
        der,
      ]);
    const certificates = ["rsa-exp-1.der", "serial-negative.der"].map((name) =>
      readFileSync(
        resolve("test", "data", "cbom-nonconformant", "single", name),
      ),
    );
    const root = mkdtempSync(join(tmpdir(), "cdxgen-two-keys-"));
    try {
      mkdirSync(join(root, "keystores"));
      writeFileSync(
        join(root, "keystores", "two.jks"),
        Buffer.concat([
          u32(0xfeedfeed),
          u32(2),
          u32(2),
          keyEntry("one", certificates[0]),
          keyEntry("two", certificates[1]),
          Buffer.alloc(20),
        ]),
      );
      const { bom } = await scanWithPlugin(
        { root },
        {
          schema: "trustinspector/report-2",
          tool: "trustinspector",
          toolVersion: "test",
          materials: [
            {
              kind: "keystore",
              path: "/keystores/two.jks",
              name: "two.jks",
              format: "JKS",
              sourceType: "java-truststore",
              properties: [
                { name: "cdx:crypto:keystoreReadable", value: "true" },
              ],
              privateKeyEntries: 2,
            },
          ],
          warnings: [],
        },
      );
      const keystore = bom.bomJson.components.find(
        (c) =>
          c.cryptoProperties?.relatedCryptoMaterialProperties?.format === "JKS",
      );
      assert.deepEqual(
        propsOf(keystore, "cdx:crypto:privateKeyEntry").sort(),
        certificates
          .map(
            (der) => `sha256:${createHash("sha256").update(der).digest("hex")}`,
          )
          .sort(),
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps the unreadable store a warning when no password opens it", async () => {
    const { bom } = await scanWithPlugin({ root: ROOT }, KEYSTORE_REPORT());
    const keystore = oneAt(
      bom,
      "/keystores/custom.pfx",
      "related-crypto-material",
    );
    assert.equal(prop(keystore, "cdx:crypto:keystoreReadable"), "false");
    assert.equal(
      bom.bomJson.components.filter((c) =>
        (c.evidence?.occurrences || []).some(
          (o) => o.location === "/keystores/custom.pfx",
        ),
      ).length,
      1,
      "one component for the store, no certificate",
    );
  });
});
