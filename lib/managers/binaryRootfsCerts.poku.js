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
// The plugin is spawned directly, not through a shell, so on Windows only a
// native executable could stand in for it; the tests that need a stand-in say
// so when they are skipped, and the test without a plugin runs everywhere.
const skipStubOnWindows = (title) => {
  if (process.platform !== "win32") {
    return false;
  }
  console.log(
    `skipped on Windows: ${title} needs a stand-in plugin, which has to be a shell script`,
  );
  return true;
};

const LAB = resolve("test", "data", "cbom-nonconformant");
const KEYSTORE_LOCATION = "/usr/lib/jvm/java-21/lib/security/cacerts";

// Runs getOSPackages over a rootfs in a child process, so the plugin binary
// is resolved from the environment the way a real run resolves it. The
// stand-in plugin is a shell script that prints the committed report.
function scan({ reportName, report, withPlugin, extra }) {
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
    extra?.(root);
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
    // A module file rather than `-e` code, so the same call works under
    // Node, Bun and Deno; Deno also needs `run`, permissions and the
    // repository config to resolve npm imports from outside the repository.
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { getOSPackages } from ${JSON.stringify(pathToFileURL(resolve("lib/managers/binary.js")).href)};
const r = await getOSPackages(${JSON.stringify(root)}, { Env: [] }, {});
console.log("@@" + JSON.stringify({ components: r.osPackages.filter(c => c.type === "cryptographic-asset"), dependencies: r.dependenciesList }));
`,
    );
    const result = spawnSync(
      process.execPath,
      globalThis.Deno
        ? ["run", "--allow-all", "--config", resolve("deno.json"), script]
        : [script],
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
    if (
      skipStubOnWindows(
        "with a plugin that reports certificate-parse-issues the plugin report is the only certificate producer",
      )
    ) {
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
    if (
      skipStubOnWindows(
        "with a plugin that lacks the feature the Node reader adds only what the report misses",
      )
    ) {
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
    if (
      skipStubOnWindows(
        "with a report-1 plugin the Node reader still reads the rootfs",
      )
    ) {
      return;
    }
    const data = scan({ withPlugin: true, reportName: "report-1-rootfs.json" });
    assert.ok(names(data, "certificate").length > 0);
    const refs = data.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length);
  });

  it("never reads a path outside the root that a plugin report names", () => {
    if (
      skipStubOnWindows(
        "never reads a path outside the root that a plugin report names",
      )
    ) {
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

  // A 4.4.0 plugin reports a JKS store as partial and drops the certificates
  // Go refuses. The Node reader adds those, and what it learns must reach the
  // plugin's own components: the edges from the plugin's keystore to the
  // certificates it added, and the files that hold a certificate the plugin
  // knows from one file only.
  it("merges edges and occurrences into the components of a 4.4.0 plugin", () => {
    if (
      skipStubOnWindows(
        "merges edges and occurrences into the components of a 4.4.0 plugin",
      )
    ) {
      return;
    }
    const recorded = JSON.parse(
      readFileSync(
        join(LAB, "plugin-reports", "trustinspector-main-188189ff.json"),
        "utf-8",
      ),
    );
    const store = "/etc/pki/java/truststore.jks";
    const onlyInStore = (material) => ({
      ...material,
      path: store,
      paths: [store],
    });
    const report = {
      ...recorded,
      materials: [
        ...recorded.materials
          .filter(
            (material) =>
              material.kind === "certificate" &&
              ["good-rsa", "ec-p256"].includes(material.name),
          )
          .map(onlyInStore),
        ...recorded.materials
          .filter(
            (material) =>
              material.kind === "keystore" &&
              material.path === "/containers/truststore.jks",
          )
          .map(onlyInStore),
      ],
    };
    assert.strictEqual(report.materials.length, 3);
    const data = scan({
      withPlugin: true,
      report,
      extra: (root) => {
        for (const directory of [
          "etc/pki/java",
          "etc/ssl/certs",
          "usr/local/share/ca-certificates",
        ]) {
          mkdirSync(join(root, directory), { recursive: true });
        }
        cpSync(
          join(LAB, "containers", "truststore.jks"),
          join(root, "etc/pki/java/truststore.jks"),
        );
        cpSync(
          join(LAB, "single", "good-rsa.crt"),
          join(root, "etc/ssl/certs/good-rsa.crt"),
        );
        cpSync(
          join(LAB, "single", "good-rsa.crt"),
          join(root, "usr/local/share/ca-certificates/good-rsa-copy.crt"),
        );
      },
    });
    const refs = data.components.map((c) => c["bom-ref"]);
    assert.strictEqual(new Set(refs).size, refs.length, "no duplicate refs");
    const certificate = (name) =>
      data.components.find(
        (c) =>
          c.cryptoProperties?.assetType === "certificate" && c.name === name,
      );
    // The three certificates the plugin dropped are added.
    for (const name of [
      "rsa-exp-2p64plus1",
      "ec-brainpoolP256r1",
      "rsa-no-null",
    ]) {
      assert.ok(certificate(name), `${name} is added`);
    }
    // The keystore is the plugin's, and it depends on all five certificates.
    const keystore = data.components.find(
      (c) =>
        c["bom-ref"] ===
        `crypto/related-crypto-material/keystore/${encodeURIComponent(store)}`,
    );
    assert.ok(keystore, "the plugin's keystore component");
    const entries = data.dependencies.filter(
      (d) => d.ref === keystore["bom-ref"],
    );
    assert.strictEqual(entries.length, 1, "one dependency entry per keystore");
    for (const name of [
      "good-rsa",
      "ec-p256",
      "rsa-exp-2p64plus1",
      "ec-brainpoolP256r1",
      "rsa-no-null",
    ]) {
      assert.ok(
        entries[0].dependsOn.includes(certificate(name)["bom-ref"]),
        `the keystore depends on ${name}`,
      );
    }
    // The plugin knew good-rsa from the keystore only; the Node reader finds
    // it in two more files.
    const locations = certificate("good-rsa").evidence.occurrences.map(
      (occurrence) => occurrence.location,
    );
    for (const location of [
      store,
      "/etc/ssl/certs/good-rsa.crt",
      "/usr/local/share/ca-certificates/good-rsa-copy.crt",
    ]) {
      assert.ok(locations.includes(location), `${location} in ${locations}`);
    }
  });
});
