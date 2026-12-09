// A CA certificate read from a host trust store without the plugin must
// land in CBC-012 at low severity, not CBC-011 at high (issue 4977). The
// plugin derives cdx:crypto:trustDomain from the path; the Node reader
// does not, but it marks the host CA directories with cdx:crypto:sourceType
// ca-store, which the rules treat as the same trust store. A deployed
// chain, a file a server was configured with, keeps the high severity: the
// rules keep a ca-store certificate in CBC-011 when a tls:// occurrence
// shows a server presenting it, or when its file holds a leaf. The scan
// runs in a child process with TRUSTINSPECTOR_CMD pointing at a missing
// binary, the way a real run without the plugin resolves it.

import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";

const GENERATED = resolve("test", "data", "cbom-certs", "generated");
const P256_BUNDLE = join(GENERATED, "prime256v1.crt");
const P256_ROOT = join(GENERATED, "p256-rootA.pem");
const MANAGED_BOM = pathToFileURL(resolve("lib/cli/managedBom.js")).href;
const RULES_DIR = resolve("data", "rules");

// Scans a rootfs whose crypto files are the given {relativePath, sourceFile}
// pairs, without the plugin, and returns the BOM components.
function scanRootfs(files) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-ca-store-"));
  try {
    const root = join(dir, "root");
    for (const { relativePath, sourceFile } of files) {
      const target = join(root, relativePath);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(sourceFile, target);
    }
    const env = { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") };
    env.TRUSTINSPECTOR_CMD = join(dir, "nonexistent");
    const options = { multiProject: true, allLayersExplodedDir: root };
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { createCryptoCertsBom } from ${JSON.stringify(MANAGED_BOM)};
const bom = await createCryptoCertsBom(${JSON.stringify(root)}, ${JSON.stringify(options)});
console.log("@@" + JSON.stringify({ components: bom.bomJson.components }));
`,
    );
    const result = spawnSync(process.execPath, [script], {
      cwd: process.cwd(),
      encoding: "utf-8",
      env,
      maxBuffer: 512 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    if (!line) {
      throw new Error(result.stderr || result.stdout);
    }
    return JSON.parse(line.slice(2)).components;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function documentOf(components) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    version: 1,
    components,
  };
}

async function ruleOf(rules, id) {
  return rules.find((rule) => rule.id === id);
}

// Runs a plain source scan of a project holding one certificate at the
// given relative path, with the plugin disabled the way the in-process
// stand-in resolves it.
async function scanProjectCertificate(relativePath, sourceFile) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-ca-store-project-"));
  try {
    const target = join(dir, "project", relativePath);
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(sourceFile, target);
    const { createCryptoCertsBom } = await esmock("./managedBom.js", {
      "../inventory/plugins.js": {
        resolvePluginBinary: () => undefined,
        getPluginToolComponents: () => [],
      },
    });
    const bom = await createCryptoCertsBom(join(dir, "project"), {
      multiProject: true,
    });
    return bom.bomJson.components;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("a CA read from a ca-store without the plugin (#4977)", () => {
  it("reports a host trust store CA at low severity, not a presented one", async () => {
    const components = scanRootfs([
      {
        relativePath: "etc/ssl/certs/ca-certificates.crt",
        sourceFile: P256_BUNDLE,
      },
    ]);
    const certificate = components.find(
      (c) => c.cryptoProperties?.assetType === "certificate",
    );
    assert.ok(certificate, "the scan reads the P-256 CA from the bundle");
    assert.ok(
      components.some((c) => c.name === "ECDSA-P256"),
      "the scan reads the bundle's P-256 key",
    );
    const rules = await loadRules(RULES_DIR);
    const presented = await evaluateRule(
      await ruleOf(rules, "CBC-011"),
      documentOf(components),
    );
    assert.strictEqual(
      presented.length,
      0,
      `CBC-011 fired for ${presented.map((f) => f._match.name)}`,
    );
    const trustStore = await evaluateRule(
      await ruleOf(rules, "CBC-012"),
      documentOf(components),
    );
    assert.strictEqual(
      trustStore.length,
      1,
      `CBC-012 findings: ${trustStore.map((f) => f._match.name)}`,
    );
    assert.strictEqual(trustStore[0].severity, "low");
    assert.strictEqual(trustStore[0]._match.name, certificate.name);
  });

  it("keeps a CA of a deployed chain at high severity", async () => {
    // fullchain.pem is the file a server was configured with: the leaf and
    // its issuing P-256 intermediate together, read from a ca-store
    // directory because of where it sits, not because it ships trust.
    const components = scanRootfs([
      {
        relativePath: "etc/ssl/certs/fullchain.pem",
        sourceFile: join(GENERATED, "p256-chainA.pem"),
      },
    ]);
    const names = components
      .filter((c) => c.cryptoProperties?.assetType === "certificate")
      .map((c) => c.name);
    assert.ok(
      names.includes("shop.example.test") &&
        names.includes("Repro P-256 Intermediate A"),
      `the scan reads the chain: ${names}`,
    );
    const rules = await loadRules(RULES_DIR);
    const presented = await evaluateRule(
      await ruleOf(rules, "CBC-011"),
      documentOf(components),
    );
    assert.deepEqual(
      presented.map((f) => f._match.name).sort(),
      ["Repro P-256 Intermediate A"],
      "the intermediate stays at the severity of a presented CA",
    );
    assert.strictEqual(presented[0].severity, "high");
    const trustStore = await evaluateRule(
      await ruleOf(rules, "CBC-012"),
      documentOf(components),
    );
    assert.strictEqual(
      trustStore.length,
      0,
      `CBC-012 findings: ${trustStore.map((f) => f._match.name)}`,
    );
    const issuances = await evaluateRule(
      await ruleOf(rules, "CBC-013"),
      documentOf(components),
    );
    assert.deepEqual(
      issuances.map((f) => f._match.name).sort(),
      ["shop.example.test"],
      "the leaf the chain deploys is reported too",
    );
  });
});

describe("a CA read by a plain source scan (#4977)", () => {
  const certificateOf = (components) =>
    components.find((c) => c.cryptoProperties?.assetType === "certificate");
  const sourceTypesOf = (component) =>
    (component.properties || [])
      .filter((p) => p.name === "cdx:crypto:sourceType")
      .map((p) => p.value);

  it("does not call a project directory a ca-store", async () => {
    const components = await scanProjectCertificate(
      join("deploy", "ca-certificates", "ca.pem"),
      P256_ROOT,
    );
    const certificate = certificateOf(components);
    assert.ok(certificate, "the scan reads the P-256 CA");
    assert.ok(
      (certificate.evidence?.occurrences || []).some((o) =>
        o.location.endsWith("deploy/ca-certificates/ca.pem"),
      ),
      `occurrences: ${JSON.stringify(certificate.evidence?.occurrences)}`,
    );
    assert.deepEqual(
      sourceTypesOf(certificate),
      ["generic"],
      `sourceTypes: ${sourceTypesOf(certificate)}`,
    );
  });

  it("does not call a project directory a language-bundle", async () => {
    // certifi and botocore match as whole directory names: a project's own
    // certifi-bundle or ca-certificates directory is neither.
    for (const layout of [
      join("deploy", "certifi-bundle", "ca.pem"),
      join("deploy", "ca-certificates", "bundle.pem"),
    ]) {
      const components = await scanProjectCertificate(layout, P256_ROOT);
      const certificate = certificateOf(components);
      assert.ok(certificate, `the scan of ${layout} reads the P-256 CA`);
      assert.ok(
        (certificate.evidence?.occurrences || []).some((o) =>
          o.location.endsWith(layout.split("\\").join("/")),
        ),
        `occurrences: ${JSON.stringify(certificate.evidence?.occurrences)}`,
      );
      assert.deepEqual(
        sourceTypesOf(certificate),
        ["generic"],
        `sourceTypes for ${layout}: ${sourceTypesOf(certificate)}`,
      );
    }
  });

  it("still reads a certifi directory as a language-bundle", async () => {
    for (const layout of [
      join("site-packages", "certifi", "cacert.pem"),
      join("pip", "_vendor", "certifi", "cacert.pem"),
    ]) {
      const components = await scanProjectCertificate(layout, P256_ROOT);
      const certificate = certificateOf(components);
      assert.ok(certificate, `the scan of ${layout} reads the P-256 CA`);
      assert.ok(
        (certificate.evidence?.occurrences || []).some((o) =>
          o.location.endsWith(layout.split("\\").join("/")),
        ),
        `occurrences: ${JSON.stringify(certificate.evidence?.occurrences)}`,
      );
      assert.deepEqual(
        sourceTypesOf(certificate),
        ["language-bundle"],
        `sourceTypes for ${layout}: ${sourceTypesOf(certificate)}`,
      );
    }
  });

  it("still reads a system CA directory inside the scanned tree as a ca-store", async () => {
    const components = await scanProjectCertificate(
      join("etc", "ssl", "certs", "ca.pem"),
      P256_ROOT,
    );
    const certificate = certificateOf(components);
    assert.ok(certificate, "the scan reads the P-256 CA");
    assert.ok(
      (certificate.evidence?.occurrences || []).some((o) =>
        o.location.endsWith("etc/ssl/certs/ca.pem"),
      ),
      `occurrences: ${JSON.stringify(certificate.evidence?.occurrences)}`,
    );
    assert.deepEqual(
      sourceTypesOf(certificate),
      ["ca-store"],
      `sourceTypes: ${sourceTypesOf(certificate)}`,
    );
  });
});
