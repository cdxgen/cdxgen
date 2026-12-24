import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, X509Certificate } from "node:crypto";
import {
  cpSync,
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

import { createCryptoCertsBom } from "../cli/managedBom.js";
import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
import {
  CertificateCollector,
  classifyCryptoFile,
  publicKeyRecordsFromEntries,
  recordsFromEntries,
} from "./certificates.js";
import { readPublicKeyEntries } from "./publicKeys.js";
import { collectRootfsCertificates } from "./rootfsCerts.js";
import {
  parseProtocolConfigSettings,
  protocolConfigAlgorithmComponents,
  protocolConfigComponent,
} from "./tlsGroupConfig.js";

const REPO = fileURLToPath(new URL("../../", import.meta.url));
const FIXTURES = join(REPO, "test", "data", "ssh-mldsa");
const ROOTFS = join(FIXTURES, "rootfs");
// Written by the generator from x/crypto v0.60.0, which is the ground truth
// for the key types, blobs and SPKI hashes.
const { keys, secrets } = JSON.parse(
  readFileSync(join(FIXTURES, "facts.json"), "utf-8"),
);

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const blobOf = (name) => Buffer.from(keys[name].line.split(" ")[1], "base64");
const read = (text) => readPublicKeyEntries(Buffer.from(text));
const fixture = (...parts) => readFileSync(join(FIXTURES, ...parts));

function sshString(bytes) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return Buffer.concat([length, bytes]);
}

const keyLine = (type, ...fields) =>
  `${type} ${Buffer.concat([
    sshString(Buffer.from(type)),
    ...fields.map(sshString),
  ]).toString("base64")}`;

// The public key of a blob: the string after the type.
function keyBytes(name) {
  const blob = blobOf(name);
  const typeLength = blob.readUInt32BE(0);
  return blob.subarray(8 + typeLength);
}

function assertNoSecrets(text, label) {
  for (const secret of secrets) {
    // A bare port number also occurs inside hashes, so it is searched with
    // the colon it has in a known_hosts host field.
    const needle = secret === "2222" ? ":2222" : secret;
    assert.ok(!text.includes(needle), `${label} carries ${needle}`);
  }
}

const publicKeys = (components) =>
  components.filter(
    (component) =>
      component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      "public-key",
  );
const propertyValues = (component, name) =>
  (component.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);
const byName = (components, name) =>
  publicKeys(components).filter((component) => component.name === name);
const locations = (component) =>
  component.evidence.occurrences.map((occurrence) => occurrence.location);

function assertFixtureKeys(components, prefix) {
  assert.deepStrictEqual(
    publicKeys(components)
      .map((component) => component.name)
      .sort(),
    [
      "ECDSA-P256",
      "Ed25519",
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
      "ssh-mldsa44-ed25519",
    ],
  );
  const hashOf = (name) => byName(components, name)[0].version;
  assert.strictEqual(hashOf("ML-DSA-44"), keys.mldsa44.spkiSha256);
  assert.strictEqual(hashOf("ML-DSA-65"), keys.mldsa65.spkiSha256);
  assert.strictEqual(hashOf("ML-DSA-87"), keys.mldsa87.spkiSha256);
  assert.strictEqual(hashOf("Ed25519"), keys.ed25519.spkiSha256);
  assert.strictEqual(hashOf("ECDSA-P256"), keys.ecdsa.spkiSha256);
  assert.strictEqual(hashOf("ssh-mldsa44-ed25519"), keys.composite.blobSha256);
  const composite = byName(components, "ssh-mldsa44-ed25519")[0];
  assert.deepStrictEqual(
    propertyValues(composite, "cdx:crypto:keyBlobSha256"),
    [keys.composite.blobSha256],
  );
  // 1.6 names the algorithm in algorithmRef; later versions list it in
  // relatedCryptographicAssets.
  assert.ok(
    JSON.stringify(
      composite.cryptoProperties.relatedCryptoMaterialProperties,
    ).includes("crypto/algorithm/MLDSA44-Ed25519-SHA512@"),
  );
  assert.strictEqual(
    composite.cryptoProperties.relatedCryptoMaterialProperties.size,
    undefined,
  );
  // One component for the composite host key, listed in three files.
  assert.deepStrictEqual(
    locations(composite),
    [
      "etc/ssh/ssh_host_mldsa44_ed25519_key.pub",
      "etc/ssh/ssh_known_hosts",
      "home/builder/.ssh/known_hosts",
    ].map((location) => `${prefix}${location}`),
  );
  assert.deepStrictEqual(
    propertyValues(
      byName(components, "ML-DSA-87")[0],
      "cdx:crypto:ssh:knownHostsMarker",
    ),
    ["cert-authority"],
  );
  assert.deepStrictEqual(
    propertyValues(
      byName(components, "ECDSA-P256")[0],
      "cdx:crypto:ssh:knownHostsMarker",
    ),
    ["revoked"],
  );
  assert.deepStrictEqual(
    propertyValues(
      byName(components, "ML-DSA-44")[0],
      "cdx:crypto:ssh:knownHostsMarker",
    ),
    [],
  );
}

// Deno's crypto module does not know ML-DSA, so there the hashes the generator
// wrote are the only check of the keys.
const KNOWS_ML_DSA = !process.versions.deno;

describe("SSH ML-DSA public keys", () => {
  it("reads each new type as the SPKI x/crypto and node:crypto give", () => {
    for (const name of ["mldsa44", "mldsa65", "mldsa87"]) {
      const [entry] = read(`${keys[name].line}\n`);
      assert.strictEqual(sha256(entry.spkiDer), keys[name].spkiSha256, name);
      if (KNOWS_ML_DSA) {
        assert.strictEqual(
          createPublicKey({
            key: entry.spkiDer,
            format: "der",
            type: "spki",
          }).asymmetricKeyType,
          keys[name].type.replace("ssh-mldsa-", "ml-dsa-"),
        );
      }
    }
    const [composite] = read(`${keys.composite.line}\n`);
    assert.strictEqual(composite.composite.name, "ssh-mldsa44-ed25519");
    assert.strictEqual(composite.blobSha256, keys.composite.blobSha256);
    assert.strictEqual(composite.spkiDer, undefined);
  });

  it("gives a standalone key the component of the certificate and SPKI file", () => {
    if (KNOWS_ML_DSA) {
      const certificate = new X509Certificate(
        fixture("same-key", "mldsa44.crt"),
      );
      assert.strictEqual(
        sha256(certificate.publicKey.export({ type: "spki", format: "der" })),
        keys.mldsa44.spkiSha256,
      );
    }
    const collector = new CertificateCollector();
    const crt = classifyCryptoFile(fixture("same-key", "mldsa44.crt"));
    collector.addRecords(
      recordsFromEntries(crt.entries, { location: "mldsa44.crt" }),
    );
    for (const [location, bytes] of [
      ["mldsa44.spki.pem", fixture("same-key", "mldsa44.spki.pem")],
      ["known_hosts", Buffer.from(`host ${keys.mldsa44.line}\n`)],
    ]) {
      for (const record of publicKeyRecordsFromEntries(
        readPublicKeyEntries(bytes),
        { location },
      )) {
        collector.addPublicKey(record);
      }
    }
    const found = publicKeys(collector.build().components);
    assert.strictEqual(found.length, 1);
    assert.strictEqual(found[0].version, keys.mldsa44.spkiSha256);
    assert.deepStrictEqual(locations(found[0]), [
      "known_hosts",
      "mldsa44.crt",
      "mldsa44.spki.pem",
    ]);
  });

  it("refuses truncated blobs, wrong lengths and mismatched types", () => {
    for (const name of ["mldsa44", "mldsa65", "mldsa87", "composite"]) {
      const { type } = keys[name];
      const blob = blobOf(name);
      const key = keyBytes(name);
      for (const end of [0, 3, 4, 4 + type.length, 8 + type.length, 100]) {
        const cut = blob.subarray(0, end).toString("base64");
        assert.deepStrictEqual(read(`${type} ${cut}\n`), [], `${name} ${end}`);
      }
      for (const wrong of [
        blob.subarray(0, blob.length - 1),
        Buffer.concat([blob, Buffer.from([0])]),
      ]) {
        assert.deepStrictEqual(
          read(`${type} ${wrong.toString("base64")}\n`),
          [],
        );
      }
      assert.deepStrictEqual(read(keyLine(type, key.subarray(1))), []);
      assert.deepStrictEqual(
        read(keyLine(type, Buffer.concat([key, Buffer.from([1])]))),
        [],
      );
      assert.deepStrictEqual(read(keyLine(type, key, key)), []);
    }
    // The type written in the line and the type in the blob differ.
    const blob65 = keys.mldsa65.line.split(" ")[1];
    assert.deepStrictEqual(read(`ssh-mldsa-87 ${blob65}\n`), []);
    assert.deepStrictEqual(read(`ssh-ed25519 ${blob65}\n`), []);
    // A blob whose own type does not match its length.
    assert.deepStrictEqual(
      read(keyLine("ssh-mldsa-87", keyBytes("mldsa65"))),
      [],
    );
  });

  it("reads CRLF, comments, options, markers and long lines", () => {
    const { line } = keys.mldsa65;
    assert.strictEqual(
      read(`# ${line}\r\n\r\n   # indented\r\n${line} note\r\n`).length,
      1,
    );
    assert.strictEqual(
      read(`command="echo ssh-mldsa-87 AAAA",environment="A=b c" ${line}\n`)
        .length,
      1,
    );
    assert.strictEqual(
      read(`${"x".repeat(100000)} ${line}\n${line}\n`).length,
      1,
    );
    assert.strictEqual(
      read(`@revoked host ${line}\r\n`)[0].knownHostsMarker,
      "revoked",
    );
    assert.strictEqual(
      read(`@cert-authority *.host ${line}\n`)[0].knownHostsMarker,
      "cert-authority",
    );
    // An unknown marker, and a marker with no host field, are not lines
    // sshd accepts.
    assert.deepStrictEqual(read(`@other host ${line}\n`), []);
    assert.deepStrictEqual(read(`@revoked ${line}\n`), []);
    // "0" is the DER SEQUENCE byte; an address may start with it.
    assert.strictEqual(read(`0.0.0.0 ${line}\n`).length, 1);
    // A security key type that is not known stays unread.
    assert.deepStrictEqual(read(`ssh-mldsa-99 ${line.split(" ")[1]}\n`), []);
  });

  it("finds the keys of a rootfs and keeps every host out", () => {
    const result = collectRootfsCertificates(ROOTFS);
    assertFixtureKeys(result.components, "/");
    assertNoSecrets(JSON.stringify(result), "rootfs result");
  });

  it("reads known_hosts files of a rootfs and a directory anywhere", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-known-hosts-"));
    try {
      mkdirSync(join(dir, "var", "lib", "ci", ".ssh"), { recursive: true });
      mkdirSync(join(dir, "ansible"));
      for (const [index, name] of [
        "var/lib/ci/.ssh/known_hosts",
        "ansible/known_hosts2",
        "ansible/ssh_known_hosts2",
        "ansible/ssh_known_hosts",
      ].entries()) {
        const key = ["mldsa44", "mldsa65", "mldsa87", "composite"][index];
        writeFileSync(join(dir, name), `${secrets[0]} ${keys[key].line}\r\n`);
      }
      const rootfs = collectRootfsCertificates(dir);
      assert.strictEqual(publicKeys(rootfs.components).length, 4);
      const bom = await createCryptoCertsBom(dir, {
        specVersion: 1.7,
        includeCrypto: true,
      });
      assert.strictEqual(publicKeys(bom.bomJson.components).length, 4);
      assertNoSecrets(JSON.stringify([rootfs, bom]), "rootfs and source");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps hosts out of the BOM and logs of the command at 1.6, 1.7 and 2.0", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-ssh-cli-"));
    try {
      const project = join(work, "project");
      cpSync(ROOTFS, project, { recursive: true });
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
        const bom = readFileSync(output, "utf-8");
        const parsed = JSON.parse(bom);
        // CycloneDX 2.0 lists the components under definitions.
        assertFixtureKeys(
          parsed.components ?? parsed.definitions.components,
          "",
        );
        assertNoSecrets(bom, `BOM ${version}`);
        assertNoSecrets(run.stdout + run.stderr, `log ${version}`);
        const thoughts = readFileSync(thoughtLogFile, "utf-8");
        assert.ok(thoughts.length, "the thought log is written");
        assertNoSecrets(thoughts, `thought log ${version}`);
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

await describe("audit rules on SSH ML-DSA keys", async () => {
  const rules = await loadRules(join(REPO, "data", "rules"));
  const ruleOf = (id) => rules.find((rule) => rule.id === id);
  const bomOf = (components) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    serialNumber: "urn:uuid:ssh-mldsa",
    components,
  });

  await it("PQC-009 fires on a classical host key and is quiet on ML-DSA", async () => {
    const config = (hostKeyAlgorithms) =>
      protocolConfigComponent("openssh", "etc/ssh/sshd_config", {
        protocolType: "ssh",
        hostKeyAlgorithms,
      });
    const findings = async (algorithms) =>
      (await evaluateRule(ruleOf("PQC-009"), bomOf([config(algorithms)])))
        .length;
    assert.strictEqual(
      await findings([
        "ssh-mldsa44-ed25519",
        "ssh-mldsa-44",
        "ssh-mldsa-65",
        "ssh-mldsa-87",
      ]),
      0,
    );
    assert.strictEqual(
      await findings(["ssh-mldsa44-ed25519", "ssh-ed25519"]),
      1,
    );
  });

  await it("OBOM-LNX-022 fires on ssh-rsa and is quiet on ML-DSA", async () => {
    const entry = (algorithm) => ({
      "bom-ref": `pkg:generic/operator@${algorithm}`,
      type: "data",
      name: "operator",
      version: algorithm,
      properties: [
        { name: "cdx:osquery:category", value: "authorized_keys_snapshot" },
      ],
    });
    const findings = async (algorithm) =>
      (await evaluateRule(ruleOf("OBOM-LNX-022"), bomOf([entry(algorithm)])))
        .length;
    assert.strictEqual(await findings("ssh-rsa"), 1);
    for (const algorithm of [
      "ssh-mldsa-44",
      "ssh-mldsa-65",
      "ssh-mldsa-87",
      "ssh-mldsa44-ed25519",
    ]) {
      assert.strictEqual(await findings(algorithm), 0, algorithm);
    }
  });
});

await describe("SSH configuration signature algorithm lists", async () => {
  const rules = await loadRules(join(REPO, "data", "rules"));
  const rule = rules.find((entry) => entry.id === "PQC-009");
  const parse = (text) => parseProtocolConfigSettings("openssh", text);
  const names = (text) =>
    protocolConfigAlgorithmComponents("openssh", "ssh_config", parse(text))
      .map((component) => component.name)
      .sort();

  it("creates the algorithm of every name in every list", () => {
    for (const keyword of [
      "HostKeyAlgorithms",
      "PubkeyAcceptedAlgorithms",
      "PubkeyAcceptedKeyTypes",
      "CASignatureAlgorithms",
      "HostbasedAcceptedAlgorithms",
      "HostbasedAcceptedKeyTypes",
    ]) {
      assert.deepStrictEqual(
        names(
          `${keyword} ssh-mldsa-44,ssh-mldsa-65,ssh-mldsa-87,ssh-mldsa44-ed25519\n`,
        ),
        ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "MLDSA44-Ed25519-SHA512"],
        keyword,
      );
      assert.deepStrictEqual(
        names(`${keyword} ssh-ed25519,rsa-sha2-512\n`),
        ["Ed25519", "RSA"],
        keyword,
      );
    }
    assert.deepStrictEqual(
      names(
        "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519-cert,ssh-mldsa-65-cert-v01@golang.org\n",
      ),
      ["ML-DSA-65", "MLDSA44-Ed25519-SHA512"],
    );
    // A pattern, a longer name and a comment name no algorithm.
    assert.deepStrictEqual(
      names(
        "PubkeyAcceptedAlgorithms ssh-mldsa*,ssh-mldsa-441,ssh-mldsa44-ed25519x # ssh-mldsa-87\n",
      ),
      [],
    );
    // Removed names are not offered.
    assert.deepStrictEqual(names("CASignatureAlgorithms -ssh-mldsa-87\n"), []);
  });

  await it("PQC-009 still judges the host key list only", async () => {
    const count = async (text) =>
      (
        await evaluateRule(rule, {
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          serialNumber: "urn:uuid:ssh-lists",
          components: [
            protocolConfigComponent("openssh", "sshd_config", parse(text)),
          ],
        })
      ).length;
    assert.strictEqual(
      await count("HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-rsa\n"),
      1,
    );
    assert.strictEqual(
      await count(
        "HostKeyAlgorithms ssh-mldsa44-ed25519\nPubkeyAcceptedAlgorithms ssh-rsa\n",
      ),
      0,
    );
  });
});

await describe("weak SSH signature algorithms (CBS-011)", async () => {
  const rules = await loadRules(join(REPO, "data", "rules"));
  const rule = rules.find((entry) => entry.id === "CBS-011");
  const count = async (text) =>
    (
      await evaluateRule(rule, {
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        serialNumber: "urn:uuid:ssh-weak",
        components: [
          protocolConfigComponent(
            "openssh",
            "sshd_config",
            parseProtocolConfigSettings("openssh", text),
          ),
        ],
      })
    ).length;
  const keywords = [
    "HostKeyAlgorithms",
    "PubkeyAcceptedAlgorithms",
    "PubkeyAcceptedKeyTypes",
    "CASignatureAlgorithms",
    "HostbasedAcceptedAlgorithms",
  ];

  await it("fires on ssh-dss and ssh-rsa in every list", async () => {
    for (const keyword of keywords) {
      for (const value of [
        "ssh-rsa",
        "ssh-dss",
        "+ssh-rsa",
        "^ssh-dss",
        "rsa-sha2-512,ssh-rsa-cert-v01@openssh.com",
        "ssh-ed25519,ssh-dss-cert-v01@openssh.com",
      ]) {
        assert.strictEqual(
          await count(`${keyword} ${value}\n`),
          1,
          `${keyword} ${value}`,
        );
      }
    }
  });

  await it("is quiet on SHA-2, on removals and on longer names", async () => {
    for (const keyword of keywords) {
      for (const value of [
        "rsa-sha2-256,rsa-sha2-512,ssh-ed25519",
        "rsa-sha2-512-cert-v01@openssh.com",
        "-ssh-rsa",
        "-ssh-dss,ssh-rsa",
        "+rsa-sha2-256",
        "ssh-rsa-sha256@ssh.com",
      ]) {
        assert.strictEqual(
          await count(`${keyword} ${value}\n`),
          0,
          `${keyword} ${value}`,
        );
      }
    }
  });
});
