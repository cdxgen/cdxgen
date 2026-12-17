/**
 * End-to-end checks over BOMs cdxgen generates from the SSH fixtures under
 * test/data/crypto-pq-readiness/ (issue #5083): Include handling, the
 * default OpenSSH resolution and the PQC-009 and PQC-002 findings, on BOMs
 * the CLI writes, offline and with the crypto collectors enabled.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { auditBom } from "../stages/postgen/auditBom.js";

const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..");
const FIXTURE_DIR = join("test", "data", "crypto-pq-readiness");
const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-ssh-readiness-"));
process.on("exit", () => {
  rmSync(tmpDir, { recursive: true, force: true });
});

const generateBom = (fixture, projectTypes) => {
  const output = join(
    tmpDir,
    `${fixture.replaceAll("/", "_")}-${projectTypes.join("_")}.json`,
  );
  const result = spawnSync(
    "node",
    [
      join(repoRoot, "bin", "cdxgen.js"),
      ...projectTypes.flatMap((type) => ["-t", type]),
      "--include-crypto",
      "--offline",
      "-o",
      output,
      join(repoRoot, FIXTURE_DIR, fixture),
    ],
    { cwd: tmpDir, encoding: "utf-8", timeout: 120000 },
  );
  assert.equal(
    result.status,
    0,
    `cdxgen ${projectTypes.join(",")} on ${fixture} exits cleanly: ${result.stderr?.slice(-400)}`,
  );
  return JSON.parse(readFileSync(output, "utf-8"));
};

const propertyValues = (component, name) =>
  (component?.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

const sshAssets = (bomJson) =>
  (bomJson.components || []).filter(
    (component) =>
      component?.cryptoProperties?.assetType === "protocol" &&
      component.cryptoProperties.protocolProperties?.type === "ssh",
  );

const pqcFindings = async (bomJson, ruleId) =>
  (
    await auditBom(structuredClone(bomJson), {
      bomAuditCategories: "cbom-pqc",
      bomAuditPolicy: "nist-ir-8547",
      bomAuditMinSeverity: "info",
    })
  ).filter((finding) => finding.ruleId === ruleId);

describe("sshd_config Include on generated BOMs (#5083)", () => {
  it("resolves one effective list from the include, in a root file system", async () => {
    const bomJson = generateBom("ssh-rootfs/include", ["rootfs"]);
    const assets = sshAssets(bomJson);
    assert.equal(assets.length, 1, "the included drop-ins are not assets");
    const [ssh] = assets;
    assert.deepEqual(propertyValues(ssh, "cdx:crypto:ssh:kexAlgorithms"), [
      "mlkem768x25519-sha256,curve25519-sha256",
    ]);
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveKeyExchange"),
      ["hybrid-pq"],
    );
    assert.match(
      propertyValues(ssh, "cdx:crypto:sourceLocation")[0],
      /10-pq\.conf:1$/,
    );
    assert.equal((await pqcFindings(bomJson, "PQC-009")).length, 0);
  });

  it("resolves the same include in a source tree", () => {
    const bomJson = generateBom("ssh-rootfs/include", ["universal"]);
    const assets = sshAssets(bomJson);
    assert.equal(assets.length, 1);
    assert.deepEqual(
      propertyValues(assets[0], "cdx:crypto:ssh:effectiveKeyExchange"),
      ["hybrid-pq"],
    );
    assert.deepEqual(
      propertyValues(assets[0], "cdx:crypto:ssh:defaultUnknown"),
      [],
    );
  });
});

describe("PQC-009 on generated BOMs (#5083)", () => {
  it("fires on the host keys of the openssh-defaults fixture", async () => {
    const bomJson = generateBom("openssh-defaults", ["universal"]);
    const findings = await pqcFindings(bomJson, "PQC-009");
    assert.equal(findings.length, 1);
    assert.equal(
      findings[0].message,
      "SSH host key ssh-ed25519,rsa-sha2-512 is a quantum-vulnerable algorithm",
    );
  });

  it("fires on the classical list of the openssh fixture, kex only", async () => {
    const findings = await pqcFindings(
      generateBom("openssh", ["universal"]),
      "PQC-009",
    );
    assert.equal(findings.length, 1);
    assert.match(findings[0].message, /^SSH key exchange offers .* without/);
    assert.doesNotMatch(findings[0].message, /host key/);
  });

  it("stays quiet on a hybrid list and a non-vulnerable host key", async () => {
    const findings = await pqcFindings(
      generateBom("ssh-rootfs/hybrid", ["rootfs"]),
      "PQC-009",
    );
    assert.equal(findings.length, 0);
  });

  it("stays quiet on a + list when the OpenSSH 9.6 default is a hybrid", async () => {
    const bomJson = generateBom("ssh-rootfs/modifier-96", ["rootfs"]);
    assert.deepEqual(
      propertyValues(
        sshAssets(bomJson)[0],
        "cdx:crypto:ssh:effectiveKeyExchange",
      ),
      ["hybrid-pq"],
    );
    assert.equal((await pqcFindings(bomJson, "PQC-009")).length, 0);
  });

  it("fires on a + list when the OpenSSH 8.4 default is classical", async () => {
    const bomJson = generateBom("ssh-rootfs/modifier-84", ["rootfs"]);
    assert.deepEqual(
      propertyValues(
        sshAssets(bomJson)[0],
        "cdx:crypto:ssh:effectiveKeyExchange",
      ),
      ["classical"],
    );
    const findings = await pqcFindings(bomJson, "PQC-009");
    assert.equal(findings.length, 1);
    assert.match(findings[0].message, /modified with append/);
  });
});

describe("PQC-002 on a generated Go BOM (#5083)", () => {
  it("fires once on the subject, also when components[] lists it", async () => {
    const bomJson = generateBom("go-1.22", ["go"]);
    assert.equal((await pqcFindings(bomJson, "PQC-002")).length, 1);
    const listed = structuredClone(bomJson);
    listed.components = [
      ...(listed.components || []),
      structuredClone(listed.metadata.component),
    ];
    assert.equal(
      (await pqcFindings(listed, "PQC-002")).length,
      1,
      "a subject listed in components[] too is one finding",
    );
  });
});
