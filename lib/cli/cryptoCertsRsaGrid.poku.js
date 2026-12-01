// createCryptoCertsBom over the RSA grid (issue 4929): 16 RSA public keys,
// each written 8 ways in its SubjectPublicKeyInfo, each put in 8 kinds of
// file. test/data/cbom-rsa-grid/manifest.json has one entry per file with what
// a CBOM must contain; every entry is checked in two runs, one with the Node
// reader only and one with a stand-in plugin that prints a report recorded
// from a real trustinspector build. The scan runs in a child process so the
// plugin is resolved from the environment the way a real run resolves it.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import { validateBom } from "../validator/bomValidator.js";

const GRID = resolve("test", "data", "cbom-rsa-grid");
const MANIFEST = JSON.parse(readFileSync(join(GRID, "manifest.json"), "utf-8"));
const REPORT = join(GRID, "plugin-reports", "trustinspector-fix.json");
const RULES_DIR = resolve("data", "rules");
const MANAGED_BOM = pathToFileURL(resolve("lib/cli/managedBom.js")).href;
const KIND_DIRS = [
  "ca",
  "crt",
  "der",
  "chain",
  "p7b",
  "p12",
  "jks",
  "spki",
  "openssh",
];

const prop = (component, name) =>
  component.properties?.find((p) => p.name === name)?.value;

// The plugin is spawned directly, not through a shell, and Node refuses to
// spawn a .cmd or .bat file without one, so on Windows only a native
// executable could stand in for it. The test that needs the stand-in reports
// that it is skipped; the Node-only run works everywhere.
function scan(report) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-rsa-grid-"));
  try {
    const root = join(dir, "root");
    mkdirSync(root, { recursive: true });
    for (const kind of KIND_DIRS) {
      cpSync(join(GRID, kind), join(root, kind), { recursive: true });
    }
    const env = { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") };
    if (report) {
      const plugin = join(dir, "trustinspector");
      writeFileSync(
        plugin,
        `#!/bin/sh\ncat >/dev/null\ncat "${report.replace(/"/g, '\\"')}"\n`,
      );
      chmodSync(plugin, 0o755);
      env.TRUSTINSPECTOR_CMD = plugin;
    } else {
      env.TRUSTINSPECTOR_CMD = join(dir, "nonexistent");
    }
    const options = { multiProject: true, allLayersExplodedDir: root };
    // The child is a module file rather than `-e` code, so the same call
    // works under Node, Bun and Deno. Deno needs `run`, permissions and the
    // repository config: the script sits outside the repository and would
    // otherwise not resolve the npm imports of the modules it loads.
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { createCryptoCertsBom } from ${JSON.stringify(MANAGED_BOM)};
const bom = await createCryptoCertsBom(${JSON.stringify(root)}, ${JSON.stringify(options)});
console.log("@@" + JSON.stringify({ components: bom.bomJson.components, dependencies: bom.dependencies }));
`,
    );
    const result = spawnSync(
      process.execPath,
      globalThis.Deno
        ? ["run", "--allow-all", "--config", resolve("deno.json"), script]
        : [script],
      {
        cwd: process.cwd(),
        encoding: "utf-8",
        env,
        maxBuffer: 512 * 1024 * 1024,
      },
    );
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    if (!line) {
      throw new Error(result.stderr || result.stdout);
    }
    return JSON.parse(line.slice(2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const isCertificate = (c) => c.cryptoProperties?.assetType === "certificate";
const isKey = (c) => c["bom-ref"].startsWith("crypto/public-key/");
const occursAt = (component, location) =>
  (component.evidence?.occurrences || []).some((o) => o.location === location);

// Check every manifest entry against one BOM. Returns the number of entries
// checked. `nodeOnly` selects the expectations of a run without the plugin.
async function checkGrid(bom, { nodeOnly }) {
  // Mismatches are collected and reported together: a check per entry and
  // field would otherwise print tens of thousands of lines.
  const problems = [];
  const same = (actual, expected, message) => {
    if (actual !== expected) {
      problems.push(`${message}: got ${actual}, expected ${expected}`);
    }
  };
  const sameList = (actual, expected, message) => {
    if (JSON.stringify(actual) !== JSON.stringify(expected)) {
      problems.push(`${message}: got ${actual}, expected ${expected}`);
    }
  };
  const ok = (condition, message) => {
    if (!condition) {
      problems.push(message);
    }
  };
  const rules = await loadRules(RULES_DIR);
  const document = {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    version: 1,
    components: bom.components,
    dependencies: bom.dependencies,
  };
  const flaggedKeys = new Set(
    (
      await evaluateRule(
        rules.find((rule) => rule.id === "CBC-008"),
        document,
      )
    ).map((finding) => finding._match["bom-ref"]),
  );
  const flaggedCertificates = new Set(
    (
      await evaluateRule(
        rules.find((rule) => rule.id === "CBC-009"),
        document,
      )
    ).map((finding) => finding._match["bom-ref"]),
  );
  const byRef = new Map(bom.components.map((c) => [c["bom-ref"], c]));
  const dependsOn = new Map(bom.dependencies.map((d) => [d.ref, d.dependsOn]));
  const caRef = bom.components.find(
    (c) => isCertificate(c) && c.name === "grid-ca",
  )?.["bom-ref"];
  ok(caRef, "the grid CA is listed");

  for (const entry of MANIFEST.cases) {
    const location = `/${entry.file}`;
    const expect =
      nodeOnly && entry.expect.nodeOnly ? entry.expect.nodeOnly : entry.expect;
    const where = `${entry.file} (${nodeOnly ? "Node reader" : "plugin"})`;
    const certificates = bom.components.filter(
      (c) => isCertificate(c) && occursAt(c, location),
    );
    sameList(
      certificates.map((c) => c.name).sort(),
      expect.certificates.map((c) => c.name).sort(),
      `${where}: certificates`,
    );
    for (const wanted of expect.certificates) {
      const found = certificates.find((c) => c.name === wanted.name);
      const issues = prop(found, "cdx:crypto:parseIssues");
      same(
        issues,
        wanted.parseIssues.length ? wanted.parseIssues.join(",") : undefined,
        `${where}: parse issues of ${wanted.name}`,
      );
      same(
        prop(found, "cdx:crypto:certificateReadable"),
        undefined,
        `${where}: ${wanted.name} is readable`,
      );
      const keyRef =
        found.cryptoProperties.certificateProperties?.relatedCryptographicAssets?.find(
          (asset) => asset.type === "publicKey",
        )?.ref;
      same(
        byRef.get(keyRef)?.name,
        wanted.keyName,
        `${where}: key name of ${wanted.name}`,
      );
      same(
        flaggedCertificates.has(found["bom-ref"]),
        wanted.cbc009,
        `${where}: CBC-009 for ${wanted.name}`,
      );
      if (wanted.issuer) {
        ok(
          (dependsOn.get(found["bom-ref"]) || []).includes(caRef),
          `${where}: ${wanted.name} is linked to ${wanted.issuer}`,
        );
      }
    }
    for (const wanted of expect.publicKeys) {
      const found = byRef.get(wanted.bomRef);
      ok(found, `${where}: ${wanted.bomRef} is listed`);
      ok(occursAt(found, location), `${where}: the key occurs here`);
      const material = found.cryptoProperties.relatedCryptoMaterialProperties;
      same(found.name, wanted.keyName, `${where}: key name`);
      same(material.size, wanted.size ?? undefined, `${where}: key size`);
      same(
        prop(found, "cdx:crypto:rsaPublicExponent"),
        wanted.exponent ?? undefined,
        `${where}: exponent`,
      );
      same(material.format, wanted.format, `${where}: format`);
      same(flaggedKeys.has(wanted.bomRef), wanted.cbc008, `${where}: CBC-008`);
      if (wanted.keyFileFormat) {
        ok(
          prop(found, "cdx:crypto:keyFileFormats")
            ?.split(",")
            .includes(wanted.keyFileFormat),
          `${where}: encoding ${wanted.keyFileFormat}`,
        );
      }
      if (wanted.parseIssues) {
        same(
          prop(found, "cdx:crypto:parseIssues"),
          wanted.parseIssues.length ? wanted.parseIssues.join(",") : undefined,
          `${where}: key parse issues`,
        );
      }
    }
    const keystore = bom.components.find(
      (c) =>
        c["bom-ref"] ===
        `crypto/related-crypto-material/keystore/${encodeURIComponent(location)}`,
    );
    if (expect.keystore) {
      ok(keystore, `${where}: has a keystore component`);
      same(
        prop(keystore, "cdx:crypto:keystoreReadable"),
        expect.keystore.keystoreReadable ?? undefined,
        `${where}: keystore state`,
      );
      // The keystore depends on the certificates read from it.
      for (const wanted of expect.certificates) {
        const found = certificates.find((c) => c.name === wanted.name);
        ok(
          (dependsOn.get(keystore["bom-ref"]) || []).includes(found["bom-ref"]),
          `${where}: the keystore depends on ${wanted.name}`,
        );
      }
    } else {
      same(keystore, undefined, `${where}: no keystore`);
    }
    for (const code of expect.mustNot ?? entry.expect.mustNot) {
      if (code === "unreadable-certificate") {
        ok(
          !certificates.some(
            (c) => prop(c, "cdx:crypto:certificateReadable") === "false",
          ),
          `${where}: no unreadable certificate`,
        );
      } else if (code === "code-rejected") {
        ok(
          !certificates.some((c) =>
            prop(c, "cdx:crypto:parseIssues")?.split(",").includes("rejected"),
          ),
          `${where}: no rejected code`,
        );
      } else if (code === "key-size") {
        ok(
          expect.publicKeys
            .map((wanted) => byRef.get(wanted.bomRef))
            .every(
              (c) =>
                c.cryptoProperties.relatedCryptoMaterialProperties.size ===
                undefined,
            ),
          `${where}: no key size`,
        );
      } else if (code === "key-exponent") {
        ok(
          expect.publicKeys
            .map((wanted) => byRef.get(wanted.bomRef))
            .every((c) => !prop(c, "cdx:crypto:rsaPublicExponent")),
          `${where}: no key exponent`,
        );
      } else if (code === "file-hash-key-component") {
        ok(
          !bom.components.some(
            (c) =>
              c["bom-ref"].startsWith(
                "crypto/related-crypto-material/public-key/",
              ) && occursAt(c, location),
          ),
          `${where}: no file hash component`,
        );
      } else {
        problems.push(`unknown mustNot code ${code}`);
      }
    }
  }
  assert.deepStrictEqual(problems.slice(0, 20), []);
  return MANIFEST.cases.length;
}

describe("createCryptoCertsBom over the RSA grid", () => {
  it("has one manifest entry per file and says what it left out", () => {
    // 16 keys x 8 ways x 7 kinds, 3 of the 8 ways in the OpenSSH kind, the 2
    // certificates of ca/, less what keytool refused.
    const skipped = MANIFEST.skipped.length;
    assert.strictEqual(MANIFEST.keys.length, 16);
    assert.strictEqual(MANIFEST.ways.length, 8);
    assert.strictEqual(MANIFEST.kinds.length, 8);
    assert.strictEqual(
      MANIFEST.cases.length,
      16 * 8 * 7 + 16 * 3 + 2 - skipped,
    );
    assert.deepStrictEqual(
      MANIFEST.notApplicable[0].ways.sort(),
      [
        "ber-length",
        "params-absent",
        "params-oid",
        "pss-oid",
        "unused-bits",
      ].sort(),
    );
    assert.strictEqual(
      new Set(MANIFEST.cases.map((c) => c.file)).size,
      MANIFEST.cases.length,
    );
  });

  it("reads every file of the grid with the Node reader alone", async () => {
    const bom = scan(undefined);
    assert.strictEqual(
      new Set(bom.components.map((c) => c["bom-ref"])).size,
      bom.components.length,
    );
    const checked = await checkGrid(bom, { nodeOnly: true });
    assert.strictEqual(checked, MANIFEST.cases.length);
    assert.strictEqual(bom.components.filter(isCertificate).length, 130);
  });

  it("reads every file of the grid with the plugin's report", async () => {
    if (process.platform === "win32") {
      console.log(
        "skipped on Windows: this test needs a stand-in plugin, which has to be a shell script",
      );
      return;
    }
    const bom = scan(REPORT);
    assert.strictEqual(
      new Set(bom.components.map((c) => c["bom-ref"])).size,
      bom.components.length,
    );
    const checked = await checkGrid(bom, { nodeOnly: false });
    assert.strictEqual(checked, MANIFEST.cases.length);
    // The plugin and the Node reader describe the certificates and keys
    // alike: the two runs differ only in the PKCS #12 keystores.
    const bare = scan(undefined);
    const asset = (b) =>
      b.components
        .filter((c) => isCertificate(c) || isKey(c))
        .map((c) => [
          c["bom-ref"],
          c.cryptoProperties.relatedCryptoMaterialProperties?.size,
          prop(c, "cdx:crypto:rsaPublicExponent"),
          prop(c, "cdx:crypto:parseIssues"),
        ])
        .sort((a, b) => a[0].localeCompare(b[0]));
    assert.deepStrictEqual(asset(bom), asset(bare));
    for (const specVersion of ["1.6", "1.7"]) {
      const valid = applySpecVersionCompatibility(
        structuredClone({
          bomFormat: "CycloneDX",
          specVersion: "1.7",
          serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
          version: 1,
          components: bom.components,
          dependencies: bom.dependencies,
        }),
        { specVersion },
      );
      assert.strictEqual(await validateBom(valid), true, specVersion);
    }
  });
});
