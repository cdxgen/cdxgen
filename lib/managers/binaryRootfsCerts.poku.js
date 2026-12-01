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

const FIXTURES = resolve("test", "data", "cbom-certs");
const KEYSTORE_LOCATION = "/usr/lib/jvm/java-21/lib/security/cacerts";

// Runs getOSPackages over a rootfs in a child process, so the plugin binary
// is resolved from the environment the way a real run resolves it. The
// stand-in plugin is a shell script that prints the committed report.
function scan({ reportName, report, withPlugin }) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-binrootfs-"));
  try {
    const root = join(dir, "root");
    const keystoreDir = join(root, "usr/lib/jvm/java-21/lib/security");
    mkdirSync(keystoreDir, { recursive: true });
    cpSync(
      join(FIXTURES, "generated", "cacerts.p12"),
      join(keystoreDir, "cacerts"),
    );
    cpSync(join(FIXTURES, "rootfs"), root, { recursive: true });
    // A keystore beside the root, which a hostile report tries to reach.
    cpSync(
      join(FIXTURES, "generated", "cacerts.p12"),
      join(dir, "outside-cacerts"),
    );
    const env = { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") };
    delete env.TRUSTINSPECTOR_CMD;
    if (withPlugin) {
      const plugin = join(dir, "trustinspector");
      let reportFile = join(FIXTURES, reportName || "");
      if (report) {
        reportFile = join(dir, "report.json");
        writeFileSync(reportFile, JSON.stringify(report));
      }
      writeFileSync(plugin, `#!/bin/sh\ncat "${reportFile}"\n`);
      chmodSync(plugin, 0o755);
      env.TRUSTINSPECTOR_CMD = plugin;
    }
    const code = `
      import { getOSPackages } from ${JSON.stringify(pathToFileURL(resolve("lib/managers/binary.js")).href)};
      const r = await getOSPackages(${JSON.stringify(root)}, { Env: [] }, {});
      console.log("@@" + JSON.stringify({ components: r.osPackages.filter(c => c.type === "cryptographic-asset"), dependencies: r.dependenciesList }));
    `;
    const result = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", code],
      { encoding: "utf-8", env, maxBuffer: 64 * 1024 * 1024 },
    );
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    assert.ok(line, result.stderr || result.stdout);
    return JSON.parse(line.slice(2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const names = (data, assetType) =>
  data.components
    .filter((c) => c.cryptoProperties?.assetType === assetType)
    .map((c) => c.name)
    .sort();

describe("getOSPackages() certificate inventory of a rootfs", () => {
  it("without the plugin walks the rootfs in JavaScript", () => {
    if (process.platform === "win32") {
      return;
    }
    const data = scan({ withPlugin: false });
    assert.ok(names(data, "certificate").includes("Demo Root A"));
    assert.ok(names(data, "certificate").includes("api.example.test"));
    assert.ok(
      data.components.some((c) =>
        c["bom-ref"].startsWith("crypto/related-crypto-material/keystore/"),
      ),
    );
  });

  // The committed report is plugin 4.4.0 output: no `features`. A newer
  // plugin names `certificate-parse-issues`.
  const reportWithFeatures = () => ({
    ...JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    ),
    features: ["certificate-parse-issues"],
  });

  it("with a plugin that reports certificate-parse-issues the plugin report is the only certificate producer", () => {
    if (process.platform === "win32") {
      return;
    }
    const data = scan({ withPlugin: true, report: reportWithFeatures() });
    const refs = data.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length, "no duplicate refs");
    // Only what the report lists: the rootfs holds a k8s secret the plugin
    // does not parse, and the Node reader must not run beside the plugin.
    assert.ok(!JSON.stringify(data).includes("tls-secret.yaml"));
    const keystore = data.components.find(
      (c) =>
        c["bom-ref"] ===
        `crypto/related-crypto-material/keystore/${encodeURIComponent(KEYSTORE_LOCATION)}`,
    );
    assert.ok(keystore, "readable keystore gets a component");
    const edge = data.dependencies.find((d) => d.ref === keystore["bom-ref"]);
    assert.ok(edge?.dependsOn.length > 0);
  });

  it("with a plugin that lacks the feature the Node reader adds only what the report misses", () => {
    if (process.platform === "win32") {
      return;
    }
    const complete = scan({
      withPlugin: true,
      reportName: "report-2-rootfs.json",
    });
    const refs = complete.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length, "no duplicate refs");
    // Every certificate of the report is known, so the Node reader adds no
    // certificate of its own.
    assert.deepStrictEqual(
      names(complete, "certificate"),
      names(
        scan({ withPlugin: true, report: reportWithFeatures() }),
        "certificate",
      ),
    );
    // A certificate the report leaves out (the secret's) is added.
    const partial = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    partial.materials = partial.materials.filter(
      (m) => !(m.certSha256 || "").startsWith("c81d6761"),
    );
    const merged = scan({ withPlugin: true, report: partial });
    assert.ok(names(merged, "certificate").includes("api.example.test"));
    const mergedRefs = merged.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(mergedRefs).size, mergedRefs.length);
    const withFeature = scan({
      withPlugin: true,
      report: { ...partial, features: ["certificate-parse-issues"] },
    });
    assert.ok(!names(withFeature, "certificate").includes("api.example.test"));
  });

  it("with a report-1 plugin the Node reader still reads the rootfs", () => {
    if (process.platform === "win32") {
      return;
    }
    const data = scan({ withPlugin: true, reportName: "report-1-rootfs.json" });
    assert.ok(names(data, "certificate").length > 0);
    const refs = data.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length);
  });

  it("never reads a path outside the root that a plugin report names", () => {
    if (process.platform === "win32") {
      return;
    }
    // Synthesized from the committed report: one certificate material gets a
    // path that climbs out of the root. This input is not plugin output.
    const report = JSON.parse(
      readFileSync(join(FIXTURES, "report-2-rootfs.json"), "utf-8"),
    );
    const template = report.materials.find((m) => m.kind === "certificate");
    report.materials.push({
      ...template,
      path: "/../outside-cacerts",
      paths: ["/../outside-cacerts"],
    });
    const data = scan({ withPlugin: true, report });
    assert.ok(
      !data.components.some(
        (c) =>
          c["bom-ref"].startsWith("crypto/related-crypto-material/keystore/") &&
          c["bom-ref"].includes("outside-cacerts"),
      ),
    );
  });
});
