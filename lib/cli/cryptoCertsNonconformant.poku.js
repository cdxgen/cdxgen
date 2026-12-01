// createCryptoCertsBom over the nonconformant lab (issue 4929), end to end in
// a child process so the plugin is resolved from the environment the way a
// real run resolves it. The stand-in plugin is a shell script that prints a
// report recorded from a real trustinspector build: the one from main (the
// 4.4.0 line, which drops every certificate Go refuses) and the one from the
// fix, which lists them all.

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

import { applySpecVersionCompatibility } from "../stages/postgen/specVersionCompat.js";
import { validateBom } from "../validator/bomValidator.js";

const FIXTURES = resolve("test", "data", "cbom-nonconformant");
const REPORTS = join(FIXTURES, "plugin-reports");
const OLD_REPORT = join(REPORTS, "trustinspector-main-188189ff.json");
const NEW_REPORT = join(REPORTS, "trustinspector-fix-d09da133.json");
const MANAGED_BOM = pathToFileURL(resolve("lib/cli/managedBom.js")).href;

const skipOnWindows = () => process.platform === "win32";

const prop = (component, name) =>
  component.properties?.find((p) => p.name === name)?.value;

// Runs createCryptoCertsBom in a child process. `report` is a path to a
// recorded report for the stand-in plugin, or undefined to run without the
// plugin. `relative` scans "." from inside the root, the way `cdxgen .` does.
function scan({ report, relative = false, extra = (root) => root }) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-nonconformant-"));
  try {
    const root = join(dir, "root");
    mkdirSync(root, { recursive: true });
    cpSync(join(FIXTURES, "single"), join(root, "single"), { recursive: true });
    cpSync(join(FIXTURES, "containers"), join(root, "containers"), {
      recursive: true,
    });
    extra(root);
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
    const options = relative
      ? { multiProject: true }
      : { multiProject: true, allLayersExplodedDir: root };
    const code = `
      import { createCryptoCertsBom } from ${JSON.stringify(MANAGED_BOM)};
      const bom = await createCryptoCertsBom(${relative ? '"."' : JSON.stringify(root)}, ${JSON.stringify(options)});
      console.log("@@" + JSON.stringify({ components: bom.bomJson.components, dependencies: bom.dependencies }));
    `;
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", code],
      {
        cwd: relative ? root : process.cwd(),
        encoding: "utf-8",
        env,
        maxBuffer: 256 * 1024 * 1024,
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

const certificates = (bom) =>
  bom.components.filter((c) => c.cryptoProperties?.assetType === "certificate");
const shas = (bom) => certificates(bom).map((c) => c.version);
const refs = (bom) => bom.components.map((c) => c["bom-ref"]);

describe("createCryptoCertsBom over the nonconformant lab", () => {
  it("lists every certificate the Node reader can read when no plugin runs", () => {
    if (skipOnWindows()) {
      return;
    }
    const bom = scan({ report: undefined });
    assert.strictEqual(new Set(refs(bom)).size, refs(bom).length);
    const names = certificates(bom).map((c) => c.name);
    for (const name of [
      "good-rsa",
      "rsa-no-null",
      "ec-brainpoolP256r1",
      "ec-secp256k1",
      "rsa-exp-2p64plus1",
      "ext-san-empty-seq",
      "corrupt-middle.pem#2",
    ]) {
      assert.ok(names.includes(name), `${name} is listed`);
    }
    // PKCS#12 stays unreadable to the Node reader: one keystore component
    // each, reported as not readable.
    const p12 = bom.components.filter((c) =>
      /keystore\/.*\.p12$/.test(decodeURIComponent(c["bom-ref"])),
    );
    assert.ok(p12.length >= 8);
    for (const component of p12) {
      assert.strictEqual(
        prop(component, "cdx:crypto:keystoreReadable"),
        "false",
      );
    }
  });

  it("with a 4.4.0-style report adds the certificates the plugin dropped, without duplicates", () => {
    if (skipOnWindows()) {
      return;
    }
    const bare = scan({ report: undefined });
    const merged = scan({ report: OLD_REPORT });
    assert.strictEqual(new Set(refs(merged)).size, refs(merged).length);
    assert.strictEqual(new Set(shas(merged)).size, shas(merged).length);
    // Everything the Node reader reads is listed once the plugin's own
    // certificates are merged in.
    assert.deepStrictEqual(
      [...new Set(shas(merged))].sort(),
      [...new Set(shas(bare))].sort(),
    );
    const old = JSON.parse(readFileSync(OLD_REPORT, "utf-8"));
    const reported = new Set(
      old.materials
        .filter((m) => m.kind === "certificate")
        .map((m) => m.certSha256),
    );
    const added = certificates(merged).filter((c) => !reported.has(c.version));
    assert.ok(added.length >= 40, `the Node reader added ${added.length}`);
    assert.ok(
      added.every(
        (c) =>
          prop(c, "cdx:crypto:parseIssues") ||
          prop(c, "cdx:crypto:certificateReadable"),
      ),
      "what the plugin dropped is a certificate a strict parser refuses",
    );
  });

  it("with the fixed plugin the Node reader adds nothing", () => {
    if (skipOnWindows()) {
      return;
    }
    const bom = scan({ report: NEW_REPORT });
    const fixed = JSON.parse(readFileSync(NEW_REPORT, "utf-8"));
    const reported = new Set(
      fixed.materials
        .filter((m) => m.kind === "certificate")
        .map((m) => m.certSha256),
    );
    assert.deepStrictEqual(
      [...new Set(shas(bom))].sort(),
      [...reported].sort(),
    );
    assert.strictEqual(new Set(refs(bom)).size, refs(bom).length);
    // The plugin's certificates carry the same codes the Node reader gives.
    const bare = scan({ report: undefined });
    const issues = (b) =>
      Object.fromEntries(
        certificates(b).map((c) => [
          c.version,
          prop(c, "cdx:crypto:parseIssues"),
        ]),
      );
    assert.deepStrictEqual(issues(bom), issues(bare));
  });

  it("links every keystore to the certificates read from it, the partial one included", () => {
    if (skipOnWindows()) {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-nonconformant-report-"));
    try {
      const report = JSON.parse(readFileSync(OLD_REPORT, "utf-8"));
      report.materials.push({
        kind: "keystore",
        path: "/containers/truststore.jks",
        format: "JKS",
        properties: [{ name: "cdx:crypto:keystoreReadable", value: "partial" }],
      });
      const reportFile = join(dir, "report.json");
      writeFileSync(reportFile, JSON.stringify(report));
      const bom = scan({ report: reportFile });
      for (const file of [
        "truststore.jks",
        "truststore.jceks",
        "truststore-control.p12",
      ]) {
        const keystore = bom.components.find(
          (c) =>
            c["bom-ref"] ===
            `crypto/related-crypto-material/keystore/${encodeURIComponent(`/containers/${file}`)}`,
        );
        assert.ok(keystore, `${file} has a component`);
        const edge = bom.dependencies.find(
          (d) => d.ref === keystore["bom-ref"],
        );
        assert.ok(
          edge?.dependsOn.length >= 2,
          `${file} depends on its certificates`,
        );
      }
      const partial = bom.components.find(
        (c) =>
          c["bom-ref"] ===
          `crypto/related-crypto-material/keystore/${encodeURIComponent("/containers/truststore.jks")}`,
      );
      assert.strictEqual(
        prop(partial, "cdx:crypto:keystoreReadable"),
        "partial",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("keeps the host path out of bom-refs when the scan path is relative", () => {
    if (skipOnWindows()) {
      return;
    }
    const bom = scan({ report: undefined, relative: true });
    const keystores = bom.components.filter((c) =>
      c["bom-ref"].startsWith("crypto/related-crypto-material/"),
    );
    assert.ok(keystores.length > 0);
    for (const component of keystores) {
      const decoded = decodeURIComponent(component["bom-ref"]);
      assert.ok(
        decoded.includes("/containers/truststore") ||
          decoded.includes("/containers/") ||
          decoded.includes("/single/"),
        decoded,
      );
      assert.ok(!decoded.includes(tmpdir()), `${decoded} has no host path`);
      assert.ok(!decoded.includes("cdxgen-nonconformant-"), decoded);
    }
  });

  it("survives a Kubernetes TLS Secret that Node cannot format", () => {
    if (skipOnWindows()) {
      return;
    }
    const secret = (root) => {
      const pem = readFileSync(join(root, "single", "ext-san-empty-seq.crt"));
      writeFileSync(
        join(root, "secret.yaml"),
        `apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nmetadata:\n  name: tls\ndata:\n  tls.crt: ${pem.toString("base64")}\n`,
      );
    };
    for (const report of [OLD_REPORT, undefined]) {
      const bom = scan({ report, extra: secret });
      assert.ok(
        certificates(bom).some(
          (c) =>
            c.name === "ext-san-empty-seq" &&
            c.evidence.occurrences.some((o) =>
              o.location.includes("secret.yaml"),
            ),
        ),
      );
    }
  });

  it("builds a document that validates at CycloneDX 1.6 and 1.7", async () => {
    if (skipOnWindows()) {
      return;
    }
    const bom = scan({ report: NEW_REPORT });
    for (const specVersion of ["1.6", "1.7"]) {
      // The same reshaping the generator applies before it writes a 1.6 BOM.
      const document = applySpecVersionCompatibility(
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
      assert.strictEqual(await validateBom(document), true, specVersion);
    }
    // An unreadable entry keeps its digest in `hashes` and no certificate
    // fields it does not know.
    const unreadable = certificates(bom).find(
      (c) => prop(c, "cdx:crypto:certificateReadable") === "false",
    );
    assert.ok(unreadable);
    assert.strictEqual(unreadable.cryptoProperties.assetType, "certificate");
    assert.deepStrictEqual(unreadable.hashes, [
      { alg: "SHA-256", content: unreadable.version },
    ]);
    assert.strictEqual(
      prop(unreadable, "cdx:crypto:parseIssues"),
      "malformed-encoding",
    );
    assert.strictEqual(
      unreadable.cryptoProperties.certificateProperties.subjectName,
      undefined,
    );
  });
});
