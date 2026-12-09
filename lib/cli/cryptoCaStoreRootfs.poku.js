// A CA certificate read from a host trust store without the plugin must
// land in CBC-012 at low severity, not CBC-011 at high (issue 4977). The
// plugin derives cdx:crypto:trustDomain from the path; the Node reader
// does not, but it marks the host CA directories with cdx:crypto:sourceType
// ca-store, which the rules treat as the same trust store. The scan runs in
// a child process with TRUSTINSPECTOR_CMD pointing at a missing binary, the
// way a real run without the plugin resolves it.

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";

const P256_BUNDLE = resolve(
  "test",
  "data",
  "cbom-certs",
  "generated",
  "prime256v1.crt",
);
const MANAGED_BOM = pathToFileURL(resolve("lib/cli/managedBom.js")).href;
const RULES_DIR = resolve("data", "rules");

// Scans a rootfs whose only crypto file is the host CA bundle, without the
// plugin, and returns the BOM components.
function scanCaStoreRootfs() {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-ca-store-"));
  try {
    const root = join(dir, "root");
    mkdirSync(join(root, "etc", "ssl", "certs"), { recursive: true });
    cpSync(
      P256_BUNDLE,
      join(root, "etc", "ssl", "certs", "ca-certificates.crt"),
    );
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

describe("a CA read from a ca-store without the plugin (#4977)", () => {
  it("reports a host trust store CA at low severity, not a presented one", async () => {
    const components = scanCaStoreRootfs();
    const certificate = components.find(
      (c) => c.cryptoProperties?.assetType === "certificate",
    );
    assert.ok(certificate, "the scan reads the P-256 CA from the bundle");
    assert.ok(
      components.some((c) => c.name === "ECDSA-P256"),
      "the scan reads the bundle's P-256 key",
    );
    const document = {
      bomFormat: "CycloneDX",
      specVersion: "1.7",
      version: 1,
      components,
    };
    const rules = await loadRules(RULES_DIR);
    const presented = await evaluateRule(
      rules.find((rule) => rule.id === "CBC-011"),
      document,
    );
    assert.strictEqual(
      presented.length,
      0,
      `CBC-011 fired for ${presented.map((f) => f._match.name)}`,
    );
    const trustStore = await evaluateRule(
      rules.find((rule) => rule.id === "CBC-012"),
      document,
    );
    assert.strictEqual(
      trustStore.length,
      1,
      `CBC-012 findings: ${trustStore.map((f) => f._match.name)}`,
    );
    assert.strictEqual(trustStore[0].severity, "low");
    assert.strictEqual(trustStore[0]._match.name, certificate.name);
  });
});
