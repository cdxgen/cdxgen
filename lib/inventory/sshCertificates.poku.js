import { spawnSync } from "node:child_process";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from "node:crypto";
import {
  cpSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { createCryptoCertsBom } from "../cli/managedBom.js";
import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
import {
  classifyCryptoFile,
  linkPrivateKeysToCertificates,
} from "./certificates.js";
import { looksLikeKeyMaterial, readOpenSshContainer } from "./keyMaterial.js";
import { readPublicKeyEntries } from "./publicKeys.js";
import { collectRootfsCertificates } from "./rootfsCerts.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const FIXTURES = join(REPO, "test", "data", "ssh-certs");
const fixture = (...parts) => readFileSync(join(FIXTURES, ...parts), "utf-8");
const blobOf = (line) =>
  Buffer.from(/ (AAAA[A-Za-z0-9+/=]+)/.exec(line)[1], "base64");

// What ssh-keygen -L reads out of the certificates it signed: the ground
// truth for every certificate fact.
const listed = fixture("ssh-keygen-L.txt")
  .split(/^(?=certs\/)/m)
  .filter(Boolean)
  .map((block) => {
    const value = (label) =>
      new RegExp(`${label}: (.*)`).exec(block)?.[1].trim();
    const valid = value("Valid");
    const at = (word) =>
      new RegExp(`${word} (\\S+)`).exec(valid)?.[1].concat("Z");
    return {
      file: block.slice(0, block.indexOf(":\n")),
      type: value("Type").split(" ")[0],
      role: value("Type").split(" ")[1],
      key: value("Public key").split(" ")[1],
      signer: value("Signing CA").split(" ")[1],
      signatureFormat: /\(using (.*)\)/.exec(value("Signing CA"))[1],
      from: at("from") || at("after"),
      to: at("to") || at("before"),
      keyId: value("Key ID").replaceAll('"', ""),
      serial: value("Serial"),
    };
  });
const fingerprintFiles = new Map(
  fixture("fingerprints.txt")
    .trim()
    .split("\n")
    .map((line) => line.split(" ").reverse()),
);
const SIGNATURE_NAMES = {
  "ssh-ed25519": "Ed25519",
  "ssh-rsa": "SHA1-RSA",
  "rsa-sha2-256": "SHA256-RSA",
  "rsa-sha2-512": "SHA512-RSA",
  "ssh-dss": "DSA-SHA1",
  "ecdsa-sha2-nistp256": "ECDSA-SHA256",
  "ecdsa-sha2-nistp384": "ECDSA-SHA384",
  "ecdsa-sha2-nistp521": "ECDSA-SHA512",
};
const { keys, secrets } = JSON.parse(fixture("facts.json"));

// Whether the crypto module of the runtime knows a key type: Bun has no DSA
// and Deno no ML-DSA. A signature that cannot be checked leaves the CA key
// named as unverified, and the certificate without a link to it.
function canCheck(type, options) {
  try {
    const { publicKey, privateKey } = generateKeyPairSync(type, options);
    const data = Buffer.from("probe");
    const hash = type === "dsa" ? "sha1" : null;
    return verify(hash, data, publicKey, sign(hash, data, privateKey));
  } catch {
    return false;
  }
}
const CHECKS_DSA = canCheck("dsa", { modulusLength: 1024, divisorLength: 160 });
const CHECKS_ML_DSA = canCheck("ml-dsa-44");
if (!process.versions.bun && !process.versions.deno) {
  assert.ok(CHECKS_DSA && CHECKS_ML_DSA, "Node.js checks both key types");
}
// Everything that names a person or a host: principals, key ids, options,
// comments and the private sections, plus the serial numbers of the listing.
const forbidden = [
  ...secrets,
  ...listed.flatMap(({ keyId, serial }) => [keyId, serial]),
  "515100001",
];

function assertNothingNamed(text, context) {
  for (const value of forbidden) {
    assert.ok(!text.includes(value), `${context} holds ${value.slice(0, 40)}`);
  }
}

const locations = (component) =>
  component.evidence.occurrences.map(({ location }) => location);
const prop = (component, name) =>
  component.properties.find((entry) => entry.name === name)?.value;
const certificatesOf = (components) =>
  components.filter(
    (component) => component.cryptoProperties?.assetType === "certificate",
  );
const materialOf = (components, type) =>
  components.filter(
    (component) =>
      component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      type,
  );
const at = (components, location) =>
  components.find((component) => locations(component).includes(location));

async function scan(dir) {
  const { bomJson, dependencies } = await createCryptoCertsBom(dir, {
    specVersion: 1.7,
    includeCrypto: true,
    multiProject: true,
  });
  return linkPrivateKeysToCertificates({
    components: bomJson.components,
    dependencies,
  });
}

const bom = await scan(FIXTURES);
const dependsOn = (ref) =>
  bom.dependencies.find((entry) => entry.ref === ref)?.dependsOn || [];

await describe("OpenSSH certificates", async () => {
  await it("reads every fact ssh-keygen -L lists", () => {
    assert.strictEqual(listed.length, 14);
    const certificates = certificatesOf(bom.components);
    const publicKeys = materialOf(bom.components, "public-key");
    for (const expected of listed) {
      const found = certificates.filter((component) =>
        locations(component).includes(expected.file),
      );
      assert.strictEqual(found.length, 1, expected.file);
      const [certificate] = found;
      const properties = certificate.cryptoProperties.certificateProperties;
      assert.strictEqual(certificate.name, expected.type, expected.file);
      assert.strictEqual(properties.certificateFormat, "OpenSSH");
      assert.strictEqual(
        prop(certificate, "cdx:crypto:ssh:certificateType"),
        expected.role,
        expected.file,
      );
      assert.strictEqual(properties.notValidBefore, expected.from);
      assert.strictEqual(properties.notValidAfter, expected.to);
      assert.strictEqual(
        prop(certificate, "cdx:crypto:ssh:certificateNeverExpires"),
        expected.to ? undefined : "true",
        expected.file,
      );
      assert.strictEqual(
        prop(certificate, "cdx:crypto:signatureAlgorithm"),
        SIGNATURE_NAMES[expected.signatureFormat],
        expected.file,
      );
      assert.strictEqual(properties.subjectName, undefined);
      assert.strictEqual(properties.issuerName, undefined);
      assert.strictEqual(properties.serialNumber, undefined);
      assert.strictEqual(
        prop(certificate, "cdx:crypto:parseIssues"),
        undefined,
      );
      // The certified key and the CA key are the components of their own
      // .pub files, whose fingerprints ssh-keygen names.
      const subject = at(publicKeys, fingerprintFiles.get(expected.key));
      const signer = at(publicKeys, fingerprintFiles.get(expected.signer));
      assert.ok(
        properties.relatedCryptographicAssets.some(
          (asset) =>
            asset.type === "publicKey" && asset.ref === subject["bom-ref"],
        ),
        expected.file,
      );
      const checked = expected.signatureFormat !== "ssh-dss" || CHECKS_DSA;
      assert.deepStrictEqual(
        dependsOn(certificate["bom-ref"]),
        checked ? [signer["bom-ref"]] : [],
        expected.file,
      );
      const signerHash = prop(signer, "cdx:crypto:spkiSha256");
      assert.strictEqual(
        prop(certificate, "cdx:crypto:issuerSpkiSha256"),
        checked ? signerHash : undefined,
        expected.file,
      );
      assert.strictEqual(
        prop(certificate, "cdx:crypto:unverifiedIssuerSpkiSha256"),
        checked ? undefined : signerHash,
        expected.file,
      );
    }
  });

  await it("reads the ML-DSA, composite and security-key certificates", () => {
    const certificates = certificatesOf(bom.components);
    const mlDsaIssuer = CHECKS_ML_DSA
      ? "issuerSpkiSha256"
      : "unverifiedIssuerSpkiSha256";
    const expected = {
      "mldsa44-by-mldsa87": ["ML-DSA-87", mlDsaIssuer],
      "mldsa65-by-mldsa65": ["ML-DSA-65", mlDsaIssuer],
      "mldsa87-by-ed25519": ["Ed25519", "issuerSpkiSha256"],
      "composite-by-ed25519": ["Ed25519", "issuerSpkiSha256"],
      // node:crypto cannot check a composite signature.
      "ed25519-by-composite": [
        "MLDSA44-Ed25519-SHA512",
        "unverifiedIssuerKeyBlobSha256",
      ],
      "sk-ed25519-by-sk-ecdsa": ["ECDSA-SHA256", "issuerKeyBlobSha256"],
      "sk-ecdsa-by-sk-ed25519": ["Ed25519", "issuerKeyBlobSha256"],
    };
    for (const [name, [signature, issuer]] of Object.entries(expected)) {
      const certificate = at(certificates, `xcrypto/${name}-cert.pub`);
      assert.strictEqual(
        certificate.version,
        keys[`cert:${name}`].blobSha256,
        name,
      );
      assert.strictEqual(
        prop(certificate, "cdx:crypto:signatureAlgorithm"),
        signature,
        name,
      );
      assert.ok(prop(certificate, `cdx:crypto:${issuer}`), name);
      // Only a CA key whose signature verified is a dependency.
      assert.strictEqual(
        dependsOn(certificate["bom-ref"]).length,
        issuer.startsWith("unverified") ? 0 : 1,
        name,
      );
      assert.strictEqual(
        prop(certificate, "cdx:crypto:parseIssues"),
        undefined,
      );
    }
  });

  await it("finds certificates of authorized_keys, known_hosts and HostCertificate paths", async () => {
    const rootfs = collectRootfsCertificates(join(FIXTURES, "rootfs"));
    const found = certificatesOf(rootfs.components).flatMap(locations).sort();
    assert.deepStrictEqual(found, [
      "/etc/pki/hostcerts/web01",
      "/etc/ssh/ssh_host_ed25519_key-cert.pub",
      "/etc/ssh/ssh_known_hosts",
      "/root/.ssh/authorized_keys",
    ]);
    // The line's @cert-authority key stays a plain key with its marker.
    assert.ok(
      materialOf(rootfs.components, "public-key").some(
        (key) =>
          prop(key, "cdx:crypto:ssh:knownHostsMarker") === "cert-authority",
      ),
    );
    assertNothingNamed(JSON.stringify(rootfs), "rootfs result");
  });

  it("reads nothing from a KRL", () => {
    const krl = readFileSync(
      join(FIXTURES, "rootfs", "etc", "ssh", "revoked_keys"),
    );
    assert.strictEqual(krl.toString("latin1", 0, 6), "SSHKRL");
    assert.deepStrictEqual(readPublicKeyEntries(krl), []);
    assert.strictEqual(classifyCryptoFile(krl).kind, "unknown");
    assert.ok(
      !bom.components.some((component) =>
        locations(component).some((path) => path.endsWith("revoked_keys")),
      ),
    );
  });

  it("refuses truncated, oversized and nested certificates", () => {
    const line = fixture("certs", "user-valid-cert.pub");
    const [type] = line.split(" ");
    const blob = blobOf(line);
    const read = (bytes) =>
      readPublicKeyEntries(
        Buffer.from(`${type} ${bytes.toString("base64")}\n`),
      );
    assert.strictEqual(read(blob).length, 1);
    for (let end = 0; end < blob.length; end++) {
      assert.deepStrictEqual(read(blob.subarray(0, end)), [], `cut at ${end}`);
    }
    assert.deepStrictEqual(read(Buffer.concat([blob, Buffer.alloc(1)])), []);
    // A length field that points past the end.
    const oversized = Buffer.from(blob);
    oversized.writeUInt32BE(0xffffffff, 4 + type.length);
    assert.deepStrictEqual(read(oversized), []);
    // A CA key that is itself a certificate: the signer field of the
    // certificate is replaced by the certificate.
    const fields = [];
    for (let offset = 0; offset < blob.length; ) {
      fields.push(offset);
      const step =
        fields.length === 4 || fields.length === 7 || fields.length === 8
          ? 0
          : 4;
      // serial, type and the two times are fixed; the rest are strings.
      offset += step
        ? 4 + blob.readUInt32BE(offset)
        : fields.length === 7
          ? 8
          : fields.length === 4
            ? 8
            : 8;
    }
    const signature = blob.length - 4 - 83;
    const signerStart = signature - 4 - 51;
    assert.strictEqual(blob.readUInt32BE(signerStart), 51);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(blob.length);
    const nested = Buffer.concat([
      blob.subarray(0, signerStart),
      length,
      blob,
      blob.subarray(signature),
    ]);
    assert.deepStrictEqual(read(nested), []);
    // A type in the line that is not the blob's.
    assert.deepStrictEqual(
      readPublicKeyEntries(
        Buffer.from(
          `ssh-rsa-cert-v01@openssh.com ${blob.toString("base64")}\n`,
        ),
      ),
      [],
    );
  });

  it("keeps a certificate with a signature that does not verify, unlinked", () => {
    const line = fixture("certs", "user-valid-cert.pub");
    const blob = Buffer.from(blobOf(line));
    blob[blob.length - 1] ^= 1;
    const [entry] = readPublicKeyEntries(
      Buffer.from(
        `ssh-ed25519-cert-v01@openssh.com ${blob.toString("base64")}`,
      ),
    );
    assert.strictEqual(entry.certificate.signatureVerified, false);
  });

  it("is found by its first line under any name", () => {
    for (const name of readdirSync(join(FIXTURES, "certs"))) {
      const head = readFileSync(join(FIXTURES, "certs", name));
      assert.strictEqual(
        looksLikeKeyMaterial(head),
        name.endsWith("-cert.pub"),
        name,
      );
    }
  });
});

await describe("OpenSSH private key files", async () => {
  const names = [
    "id_ed25519",
    "id_rsa",
    "id_mldsa44",
    "id_mldsa65",
    "id_mldsa87",
    "id_mldsa44_ed25519",
    "id_ed25519_sk",
    "id_ecdsa_sk",
  ];
  const algorithms = {
    id_ed25519: ["Ed25519", 256],
    id_rsa: ["RSA-3072", 3072],
    id_mldsa44: ["ML-DSA-44", 1312 * 8],
    id_mldsa65: ["ML-DSA-65", 1952 * 8],
    id_mldsa87: ["ML-DSA-87", 2592 * 8],
    id_mldsa44_ed25519: ["MLDSA44-Ed25519-SHA512", undefined],
    id_ed25519_sk: ["Ed25519", 256],
    id_ecdsa_sk: ["EC-P256", 256],
  };

  await it("names the algorithm and links the .pub, encrypted or not", () => {
    const privateKeys = materialOf(bom.components, "private-key");
    const publicKeys = materialOf(bom.components, "public-key");
    for (const dir of ["rootfs/home/dev/.ssh", "encrypted"]) {
      for (const name of names) {
        const key = at(privateKeys, `${dir}/${name}`);
        const material = key.cryptoProperties.relatedCryptoMaterialProperties;
        const [algorithm, size] = algorithms[name];
        assert.ok(
          material.algorithmRef.startsWith(`crypto/algorithm/${algorithm}@`),
          `${dir}/${name} ${material.algorithmRef}`,
        );
        assert.strictEqual(material.size, size, name);
        assert.strictEqual(
          prop(key, "cdx:crypto:keyEncrypted"),
          String(dir === "encrypted"),
          name,
        );
        const publicKey = at(publicKeys, `${dir}/${name}.pub`);
        assert.strictEqual(
          publicKey.cryptoProperties.relatedCryptoMaterialProperties
            .algorithmRef,
          material.algorithmRef,
          name,
        );
        assert.ok(
          dependsOn(key["bom-ref"]).includes(publicKey["bom-ref"]),
          `${dir}/${name} links its public key`,
        );
        const fact = keys[name];
        assert.strictEqual(
          prop(
            key,
            fact.spkiSha256
              ? "cdx:crypto:spkiSha256"
              : "cdx:crypto:keyBlobSha256",
          ),
          fact.spkiSha256 || fact.blobSha256,
          name,
        );
      }
    }
  });

  it("claims no algorithm for a public section that is not whole", () => {
    const text = fixture("rootfs", "home", "dev", ".ssh", "id_mldsa44");
    const container = Buffer.from(
      text.replace(/-----[^-]+-----|\s/g, ""),
      "base64",
    );
    assert.ok(readOpenSshContainer(container).keyAlgorithmOid);
    for (const end of [20, 40, 60, 200, 1000]) {
      assert.strictEqual(
        readOpenSshContainer(container.subarray(0, end)).keyAlgorithmOid,
        undefined,
        `cut at ${end}`,
      );
    }
  });
});

await describe("the command on SSH certificates and private keys", async () => {
  await it("names nobody at 1.6, 1.7 and 2.0 and validates", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-ssh-certs-"));
    try {
      const project = join(work, "project");
      for (const part of ["rootfs", "certs", "ca", "xcrypto", "encrypted"]) {
        cpSync(join(FIXTURES, part), join(project, part), { recursive: true });
      }
      for (const version of ["1.6", "1.7", "2.0"]) {
        const output = join(work, `bom-${version}.json`);
        const thoughtLogFile = join(work, `thoughts-${version}.log`);
        const run = spawnSync(
          process.execPath,
          [
            join(REPO, "bin", "cdxgen.js"),
            "-t",
            "cbom",
            "--include-crypto",
            "--evidence",
            "--no-install-deps",
            "--fail-on-error",
            "--spec-version",
            version,
            "-o",
            output,
            project,
          ],
          {
            encoding: "utf-8",
            env: {
              ...process.env,
              CDXGEN_DEBUG_MODE: "debug",
              CDXGEN_THOUGHT_LOG: thoughtLogFile,
            },
            maxBuffer: 64 * 1024 * 1024,
          },
        );
        assert.strictEqual(run.status, 0, run.stderr);
        const text = readFileSync(output, "utf-8");
        const parsed = JSON.parse(text);
        const components = parsed.components ?? parsed.definitions.components;
        assert.ok(certificatesOf(components).length >= 21, version);
        assert.ok(!/Schema validation failed|invalid \(/i.test(run.stdout));
        assertNothingNamed(text, `BOM ${version}`);
        assertNothingNamed(run.stdout + run.stderr, `log ${version}`);
        assertNothingNamed(
          readFileSync(thoughtLogFile, "utf-8"),
          `thought log ${version}`,
        );
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

await describe("audit rules on SSH certificates", async () => {
  const rules = await loadRules(join(REPO, "data", "rules"));
  const flagged = async (id) => {
    const findings = await evaluateRule(
      rules.find((rule) => rule.id === id),
      { ...bom, serialNumber: "urn:uuid:ssh-certs" },
    );
    const refs = new Set(findings.map((finding) => finding.location?.bomRef));
    return certificatesOf(bom.components)
      .filter((component) => refs.has(component["bom-ref"]))
      .flatMap(locations)
      .filter((path) => path.startsWith("certs/"))
      .sort();
  };

  await it("reports only the expired certificate as expired", async () => {
    assert.deepStrictEqual(await flagged("CBC-001"), [
      "certs/user-expired-cert.pub",
    ]);
    assert.deepStrictEqual(await flagged("CBC-002"), []);
    assert.deepStrictEqual(await flagged("CBC-007"), []);
    assert.deepStrictEqual(await flagged("CBC-009"), []);
  });

  await it("counts a certificate that never expires as long-lived", async () => {
    const longLived = await flagged("PQC-007");
    for (const name of ["host-forever", "user-forever", "user-from-only"]) {
      assert.ok(longLived.includes(`certs/${name}-cert.pub`), name);
    }
    assert.ok(!longLived.includes("certs/user-expired-cert.pub"));
  });
});

// The test reads the private section of the hand-built ML-DSA fixtures so
// that their layout is checked against node:crypto. cdxgen itself never does.
await describe("ML-DSA private key fixtures and FIPS 204", async () => {
  // The object identifiers 2.16.840.1.101.3.4.3.17 to .19 end in these.
  const sets = { 44: 0x11, 65: 0x12, 87: 0x13 };
  const fieldsOf = (buffer) => {
    let offset = 0;
    return () => {
      const length = buffer.readUInt32BE(offset);
      offset += 4 + length;
      return buffer.subarray(offset - length, offset);
    };
  };
  // PKCS#8 with the seed form of RFC 9881 section 6.
  const keyFromSeed = (arc, seed) =>
    createPrivateKey({
      key: Buffer.concat([
        Buffer.from("3034020100300b060960864801650304", "hex"),
        Buffer.from([0x03, arc, 0x04, 0x22, 0x80, 0x20]),
        seed,
      ]),
      format: "der",
      type: "pkcs8",
    });
  let supported = true;
  try {
    keyFromSeed(sets[44], Buffer.alloc(32));
  } catch {
    supported = false;
  }

  for (const [set, arc] of Object.entries(sets)) {
    it(`signs with the seed of id_mldsa${set}`, () => {
      const file = fixture("rootfs", "home", "dev", ".ssh", `id_mldsa${set}`);
      const blob = Buffer.from(
        file.replace(/-----[^-]+-----|\s/g, ""),
        "base64",
      );
      assert.strictEqual(blob.subarray(0, 15).toString(), "openssh-key-v1\0");
      const rest = blob.subarray(15);
      const header = fieldsOf(rest);
      assert.strictEqual(header().toString(), "none");
      assert.strictEqual(header().toString(), "none");
      header();
      // Three length-prefixed strings, "none", "none" and no options, then
      // the number of keys.
      const count = 8 + 8 + 4;
      assert.strictEqual(rest.readUInt32BE(count), 1);
      const body = fieldsOf(rest.subarray(count + 4));
      const publicBlob = body();
      const section = body();
      assert.strictEqual(section.readUInt32BE(0), section.readUInt32BE(4));
      const inner = fieldsOf(section.subarray(8));
      const keyType = inner().toString();
      assert.strictEqual(keyType, `ssh-mldsa-${set}`);
      const publicKey = inner();
      const seed = inner();
      const outer = fieldsOf(publicBlob);
      assert.strictEqual(outer().toString(), keyType);
      assert.ok(outer().equals(publicKey));
      assert.strictEqual(seed.length, 32);
      if (!supported) {
        return;
      }
      const privateKey = keyFromSeed(arc, seed);
      const derived = createPublicKey(privateKey);
      const spki = derived.export({ format: "der", type: "spki" });
      assert.ok(
        spki.subarray(spki.length - publicKey.length).equals(publicKey),
      );
      const data = Buffer.from("cdxgen fixture");
      assert.ok(verify(null, data, derived, sign(null, data, privateKey)));
    });
  }
});
