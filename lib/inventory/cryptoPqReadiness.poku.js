/**
 * End-to-end checks over BOMs cdxgen generates from the
 * post-quantum-readiness fixtures under test/data/crypto-pq-readiness/
 * (issue #5083): the facts a consumer reads, on BOMs the CLI actually
 * writes, offline and with the crypto collectors enabled.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { pqcMigrationGroups } from "./pqcView.js";

const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..");
const FIXTURE_DIR = join("test", "data", "crypto-pq-readiness");
const tmpDir = mkdtempSync(join(tmpdir(), "cdxgen-pq-readiness-"));
process.on("exit", () => {
  rmSync(tmpDir, { recursive: true, force: true });
});

const propertyValues = (component, name) =>
  (component?.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

/**
 * Generates one BOM with the CLI, the way the readiness readers consume it.
 *
 * @param {string} fixture Fixture directory under test/data/crypto-pq-readiness
 * @param {string[]} projectTypes The -t values of the scan
 * @returns {Object} The parsed bomJson
 */
const generateBom = (fixture, projectTypes) => {
  const output = join(tmpDir, `${fixture}-${projectTypes.join("_")}.json`);
  const args = [
    join(repoRoot, "bin", "cdxgen.js"),
    ...projectTypes.flatMap((type) => ["-t", type]),
    "--include-crypto",
    "--offline",
    "-o",
    output,
    join(repoRoot, FIXTURE_DIR, fixture),
  ];
  const result = spawnSync("node", args, {
    cwd: tmpDir,
    encoding: "utf-8",
    timeout: 120000,
  });
  assert.equal(
    result.status,
    0,
    `cdxgen ${projectTypes.join(",")} on ${fixture} exits cleanly: ${result.stderr?.slice(-400)}`,
  );
  return JSON.parse(readFileSync(output, "utf-8"));
};

const componentByPurl = (bomJson, purlPrefix) =>
  (bomJson?.components || []).find((component) =>
    String(component?.purl || "").startsWith(purlPrefix),
  );

const protocolComponents = (bomJson, type) =>
  (bomJson?.components || []).filter(
    (component) =>
      component?.cryptoProperties?.assetType === "protocol" &&
      component?.cryptoProperties?.protocolProperties?.type === type,
  );

describe("crypto-pq-readiness fixtures (#5083)", () => {
  it("a PyPI openssh-server gains no SSH implementation defaults", () => {
    const bomJson = generateBom("openssh-pypi", ["python"]);
    const component = componentByPurl(bomJson, "pkg:pypi/openssh-server@");
    assert.ok(component, "the requirements.txt names one openssh-server");
    for (const name of [
      "cdx:crypto:ssh:defaultKeyExchange",
      "cdx:crypto:ssh:defaultHybridPq",
      "cdx:crypto:ssh:defaultSource",
    ]) {
      assert.deepEqual(
        propertyValues(component, name),
        [],
        `${name} stays off a PyPI package`,
      );
    }
  });

  // #5083: a lone sshd_config invents no implementation component, and its
  // effective key exchange is either the configured list or an unknown
  // default that says why.
  it("a configured sshd_config resolves to the configured class", () => {
    const bomJson = generateBom("openssh", ["universal"]);
    const [ssh] = protocolComponents(bomJson, "ssh");
    assert.ok(ssh, "the fixture's sshd_config is one ssh protocol asset");
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveKeyExchange"),
      ["classical"],
    );
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveSource"),
      ["configured"],
    );
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:defaultUnknown"),
      [],
    );
    assert.equal(
      (bomJson.components || []).filter(
        (component) => component?.name === "openssh-server",
      ).length,
      0,
      "no implementation component is invented",
    );
  });

  it("a bare sshd_config names why its default is unknown", () => {
    const bomJson = generateBom("openssh-defaults", ["universal"]);
    const [ssh] = protocolComponents(bomJson, "ssh");
    assert.ok(ssh);
    assert.deepEqual(
      propertyValues(ssh, "cdx:crypto:ssh:effectiveKeyExchange"),
      [],
      "the unknown default is never written as a value",
    );
    assert.match(
      propertyValues(ssh, "cdx:crypto:ssh:defaultUnknown")[0] || "",
      /states no KexAlgorithms/,
    );
    assert.equal(
      (bomJson.components || []).filter(
        (component) => component?.name === "openssh-server",
      ).length,
      0,
      "no implementation component is invented",
    );
  });

  // #5083: the classical TLS default lives on the metadata component, and
  // the migration view reads it there.
  const actionNames = (bomJson, actionId) => {
    const group = pqcMigrationGroups(bomJson).find(
      (group) => group.id === actionId,
    );
    return (group?.items || []).map((item) => item.name);
  };

  it("the migration view lists a Go 1.22 module under tls", () => {
    const bomJson = generateBom("go-1.22", ["go"]);
    assert.ok(actionNames(bomJson, "tls").includes("example.com/x"));
  });

  it("the migration view keeps a Go 1.24 module out of tls", () => {
    const bomJson = generateBom("go-1.24", ["go"]);
    assert.deepEqual(actionNames(bomJson, "tls"), []);
  });
});
