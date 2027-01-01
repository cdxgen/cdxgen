import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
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
import { dirname, join, resolve } from "node:path";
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

// The arguments that run a module script in a child of the current runtime.
// Deno also needs `run`, permissions and the repository config to resolve npm
// imports from outside the repository.
const scriptArgs = (script) =>
  globalThis.Deno
    ? ["run", "--allow-all", "--config", resolve("deno.json"), script]
    : [script];

// Runs getOSPackages over a rootfs in a child process, so the plugin binary
// is resolved from the environment the way a real run resolves it. The
// stand-in plugin is a shell script that prints the committed report.
function scan({
  reportName,
  report,
  certsReport,
  withPlugin,
  extra,
  environment,
}) {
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
    const env = {
      ...process.env,
      CDXGEN_PLUGINS_DIR: join(dir, "no-plugins"),
      ...environment,
    };
    delete env.TRUSTINSPECTOR_CMD;
    if (withPlugin) {
      const plugin = join(dir, "trustinspector");
      let reportFile = join(FIXTURES, reportName || "");
      if (report) {
        reportFile = join(dir, "report.json");
        writeFileSync(reportFile, JSON.stringify(report));
      }
      let command = `cat "${reportFile}"`;
      if (certsReport) {
        // The certs mode reads the store paths from stdin before it answers.
        const certsFile = join(dir, "certs.json");
        writeFileSync(certsFile, JSON.stringify(certsReport));
        command = `if [ "$1" = "certs" ]; then cat > /dev/null; cat "${certsFile}"; else ${command}; fi`;
      }
      writeFileSync(plugin, `#!/bin/sh\n${command}\n`);
      chmodSync(plugin, 0o755);
      env.TRUSTINSPECTOR_CMD = plugin;
    } else {
      env.TRUSTINSPECTOR_CMD = join(dir, "no-trustinspector");
    }
    // A module file rather than `-e` code, so the same call works under
    // Node, Bun and Deno.
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { getOSPackages } from ${JSON.stringify(pathToFileURL(resolve("lib/managers/binary.js")).href)};
const r = await getOSPackages(${JSON.stringify(root)}, { Env: [] }, {});
console.log("@@" + JSON.stringify({ components: r.osPackages.filter(c => c.type === "cryptographic-asset" || c.type === "data"), dependencies: r.dependenciesList }));
`,
    );
    const result = spawnSync(process.execPath, scriptArgs(script), {
      encoding: "utf-8",
      env,
      maxBuffer: 64 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    assert.ok(line, result.stderr || result.stdout);
    return {
      ...JSON.parse(line.slice(2)),
      output: `${result.stdout}\n${result.stderr}`,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const locationsOf = (component) =>
  (component?.evidence?.occurrences || []).map(
    (occurrence) => occurrence.location,
  );

const valuesOf = (component, name) =>
  (component?.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

// The rule of the merge: whatever a scan without the plugin lists, a scan
// with it lists too, at the same locations and with no fact missing, once
// each and with every reference resolving.
function assertKeepsEverything(without, merged) {
  const idOf = (component) =>
    component.cryptoProperties?.assetType === "certificate"
      ? component.version
      : component["bom-ref"];
  const byId = new Map(merged.components.map((c) => [idOf(c), c]));
  for (const component of without.components) {
    const other = byId.get(idOf(component));
    assert.ok(other, `${component["bom-ref"]} is listed`);
    for (const location of locationsOf(component)) {
      assert.ok(
        locationsOf(other).includes(location),
        `${component["bom-ref"]} keeps ${location}`,
      );
    }
    for (const { name } of component.properties || []) {
      // A store the plugin read completely carries no readability mark.
      if (name !== "cdx:crypto:keystoreReadable") {
        assert.ok(
          valuesOf(other, name).length,
          `${component["bom-ref"]} keeps ${name}`,
        );
      }
    }
  }
  const refs = merged.components.map((c) => c["bom-ref"]);
  assert.strictEqual(new Set(refs).size, refs.length, "no duplicate refs");
  for (const component of merged.components) {
    const locations = locationsOf(component);
    assert.strictEqual(
      new Set(locations).size,
      locations.length,
      `${component["bom-ref"]} names each location once`,
    );
    for (const ref of [
      component.cryptoProperties?.relatedCryptoMaterialProperties?.algorithmRef,
      ...(
        component.cryptoProperties?.certificateProperties
          ?.relatedCryptographicAssets || []
      ).map((asset) => asset.ref),
    ]) {
      assert.ok(!ref || refs.includes(ref), `${ref} resolves`);
    }
  }
  for (const dependency of merged.dependencies) {
    for (const ref of dependency.dependsOn) {
      assert.ok(refs.includes(ref), `${ref} resolves`);
    }
  }
}

const names = (data, assetType) =>
  data.components
    .filter((c) => c.cryptoProperties?.assetType === assetType)
    .map((c) => c.name)
    .sort();

describe("getOSPackages() trusted package keys of a rootfs", () => {
  it("states the OpenPGP facts of the signing keys and the repo dependency", async () => {
    const KEY_MATERIAL = resolve("test", "data", "cbom-key-material", "r");
    const data = scan({
      withPlugin: false,
      extra: (root) => {
        for (const relativePath of [
          "etc/apt/trusted.gpg.d/probe.asc",
          "etc/apt/trusted.gpg.d/probe.gpg",
          "etc/pki/rpm-gpg/RPM-GPG-KEY-probe",
          "usr/share/keyrings/probe-ed-archive-keyring.gpg",
          "etc/apt/sources.list.d/probe.list",
        ]) {
          const target = join(root, relativePath);
          mkdirSync(dirname(target), { recursive: true });
          cpSync(join(KEY_MATERIAL, relativePath), target);
        }
      },
    });
    const signingKey = data.components.find(
      (c) => c.name === "AE515739D4892A8E",
    );
    assert.ok(signingKey, "the signing key is named by its key id");
    const related = signingKey.cryptoProperties.relatedCryptoMaterialProperties;
    assert.equal(related.format, "OpenPGP");
    assert.equal(related.size, 3072);
    assert.equal(related.id, "AE515739D4892A8E");
    assert.ok(related.algorithmRef, "the RSA-3072 algorithm identity");
    const properties = Object.fromEntries(
      (signingKey.properties || []).map((p) => [p.name, p.value]),
    );
    assert.equal(properties["cdx:crypto:algorithm"], "RSA");
    // strictEqual: a property value is a string, and the loose equal would
    // let the number 3072 through and fail schema validation.
    assert.strictEqual(properties["cdx:crypto:keyStrength"], "3072");
    assert.strictEqual(properties["cdx:crypto:algorithm"], "RSA");
    assert.strictEqual(
      properties["cdx:crypto:createdAt"],
      "2026-12-11T13:25:02Z",
    );
    assert.strictEqual(
      properties["cdx:crypto:expiresAt"],
      "2027-12-11T13:25:02Z",
    );
    for (const component of data.components) {
      for (const property of component.properties || []) {
        assert.strictEqual(
          typeof property.value,
          "string",
          `${component.name}/${property.name}`,
        );
      }
    }
    const paths = (signingKey.evidence?.occurrences || []).map(
      (o) => o.location,
    );
    assert.ok(
      paths.includes("/etc/apt/trusted.gpg.d/probe.asc") &&
        paths.includes("/etc/apt/trusted.gpg.d/probe.gpg") &&
        paths.includes("/etc/pki/rpm-gpg/RPM-GPG-KEY-probe"),
      `the binary and armoured copies share one component: ${paths.join(", ")}`,
    );
    const keyring = data.components.find((c) => c.name === "8AEDA0B632FD7948");
    assert.ok(keyring, "the Ed25519 keyring is named by its key id");
    const keyringProperties = Object.fromEntries(
      (keyring.properties || []).map((p) => [p.name, p.value]),
    );
    assert.equal(keyringProperties["cdx:crypto:trustDomain"], "apt");
    // The apt source that names the keyring by signed-by depends on it.
    const repo = data.components.find((c) => c.type === "data");
    assert.ok(repo, "the apt repository source is inventoried");
    const edge = data.dependencies.find((d) => d.ref === repo["bom-ref"]);
    assert.ok(
      edge?.dependsOn.includes(keyring["bom-ref"]),
      `the repository depends on its signing key: ${JSON.stringify(edge)}`,
    );
    // The rootfs view must produce a schema-valid BOM: a numeric property
    // fails validation and a --fail-on-error scan dies on it.
    const { validateBom } = await import("../validator/bomValidator.js");
    assert.ok(
      await validateBom({
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components: data.components,
        dependencies: data.dependencies,
      }),
      "the rootfs inventory validates against the CycloneDX schema",
    );
  });

  it("depends the yum repository on a signing key merged across apt and rpm copies", () => {
    // Issue 4964 (R5): the same OpenPGP key installed under apt and rpm
    // trust paths is one component whose internal:SrcFile names only the
    // first occurrence. The yum gpgkey names the rpm copy, so the edge
    // must resolve through every occurrence the merged key carries.
    const KEY_MATERIAL = resolve("test", "data", "cbom-key-material", "r");
    const data = scan({
      withPlugin: false,
      extra: (root) => {
        for (const relativePath of [
          "etc/apt/trusted.gpg.d/probe.asc",
          "etc/apt/trusted.gpg.d/probe.gpg",
          "etc/pki/rpm-gpg/RPM-GPG-KEY-probe",
          "usr/share/keyrings/probe-ed-archive-keyring.gpg",
          "etc/apt/sources.list.d/probe.list",
          "etc/yum.repos.d/probe.repo",
        ]) {
          const target = join(root, relativePath);
          mkdirSync(dirname(target), { recursive: true });
          cpSync(join(KEY_MATERIAL, relativePath), target);
        }
      },
    });
    const signingKey = data.components.find(
      (c) => c.name === "AE515739D4892A8E",
    );
    assert.ok(signingKey, "the merged signing key is one component");
    const paths = (signingKey.evidence?.occurrences || []).map(
      (o) => o.location,
    );
    assert.ok(
      paths.includes("/etc/apt/trusted.gpg.d/probe.asc") &&
        paths.includes("/etc/pki/rpm-gpg/RPM-GPG-KEY-probe"),
      `the merged key keeps apt and rpm occurrences: ${paths.join(", ")}`,
    );
    const repoProperty = (component, name) =>
      (component.properties || []).find((p) => p.name === name)?.value;
    const yumRepo = data.components.find(
      (c) =>
        c.type === "data" &&
        repoProperty(c, "cdx:os:repo:type") === "yum-source",
    );
    assert.ok(yumRepo, "the yum repository source is inventoried");
    assert.strictEqual(
      repoProperty(yumRepo, "cdx:os:repo:gpgkey"),
      "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-probe",
    );
    const yumEdge = data.dependencies.find((d) => d.ref === yumRepo["bom-ref"]);
    assert.ok(
      yumEdge?.dependsOn.includes(signingKey["bom-ref"]),
      `the yum repository depends on the merged key through its rpm copy: ${JSON.stringify(yumEdge)}`,
    );
    // The apt edge to the single-copy Ed25519 keyring still resolves to
    // the key, not to the algorithm component that shares its path.
    const keyring = data.components.find((c) => c.name === "8AEDA0B632FD7948");
    const aptRepo = data.components.find(
      (c) =>
        c.type === "data" &&
        repoProperty(c, "cdx:os:repo:type") === "apt-source",
    );
    assert.ok(aptRepo, "the apt repository source is inventoried");
    const aptEdge = data.dependencies.find((d) => d.ref === aptRepo["bom-ref"]);
    assert.ok(
      aptEdge?.dependsOn.includes(keyring["bom-ref"]),
      `the apt repository depends on its signing key: ${JSON.stringify(aptEdge)}`,
    );
  });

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

  const OUTSIDE = "/usr/local/app/certs/outside.crt";
  const PRIVATE_KEY = "/etc/nginx/ssl/privkey.pem";
  // A certificate in a directory the plugin has no row for, and the private
  // key the report names.
  const outsideTheTable = (root) => {
    for (const [path, content] of [
      [OUTSIDE, readFileSync(join(LAB, "single", "good-rsa.crt"))],
      [
        PRIVATE_KEY,
        generateKeyPairSync("rsa", {
          modulusLength: 2048,
          publicKeyEncoding: { type: "spki", format: "pem" },
          privateKeyEncoding: { type: "pkcs8", format: "pem" },
        }).privateKey,
      ],
    ]) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), content);
    }
  };

  it("lists beside the plugin whatever it lists without it", () => {
    const title = "lists beside the plugin whatever it lists without it";
    if (skipStubOnWindows(title)) {
      return;
    }
    // The key is made once, so both scans read the same file.
    const key = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    }).privateKey;
    const extra = (root) => {
      outsideTheTable(root);
      writeFileSync(join(root, PRIVATE_KEY), key);
    };
    const without = scan({ withPlugin: false, extra });
    const data = scan({
      withPlugin: true,
      report: reportWithFeatures(),
      extra,
    });
    assertKeepsEverything(without, data);
  });

  it("adds a certificate outside the plugin's directories and a Kubernetes secret", () => {
    const title =
      "adds a certificate outside the plugin's directories and a Kubernetes secret";
    if (skipStubOnWindows(title)) {
      return;
    }
    const data = scan({
      withPlugin: true,
      report: reportWithFeatures(),
      extra: outsideTheTable,
    });
    const certificates = data.components.filter(
      (c) => c.cryptoProperties?.assetType === "certificate",
    );
    const all = certificates.flatMap(locationsOf);
    assert.ok(all.includes(OUTSIDE), `${OUTSIDE} in ${all}`);
    assert.ok(
      all.some((location) =>
        location.startsWith("/var/run/secrets/tls/tls-secret.yaml#"),
      ),
      `the secret in ${all}`,
    );
  });

  it("gives the shared algorithm components the locations of both readers", () => {
    const title =
      "gives the shared algorithm components the locations of both readers";
    if (skipStubOnWindows(title)) {
      return;
    }
    const data = scan({
      withPlugin: true,
      report: reportWithFeatures(),
      extra: outsideTheTable,
    });
    const locations = data.components
      .filter((c) => c.name === "SHA256-RSA")
      .flatMap(locationsOf);
    for (const location of [
      // Listed by the report.
      "/etc/nginx/ssl/fullchain.pem",
      // Read by the Node reader alone.
      "/var/run/secrets/tls/tls-secret.yaml#data.tls.crt",
    ]) {
      assert.ok(locations.includes(location), `${location} in ${locations}`);
    }
  });

  it("gives the plugin's private key the facts the Node reader read", () => {
    const title =
      "gives the plugin's private key the facts the Node reader read";
    if (skipStubOnWindows(title)) {
      return;
    }
    // A sourceType that differs from the one the Node reader derives from
    // the path, to show which of the two is kept.
    const report = reportWithFeatures();
    for (const material of report.materials) {
      if (material.kind === "private-key") {
        material.sourceType = "language-bundle";
      }
    }
    const data = scan({ withPlugin: true, report, extra: outsideTheTable });
    const key = data.components.find(
      (c) =>
        c["bom-ref"] ===
        `crypto/related-crypto-material/private-key/${encodeURIComponent(PRIVATE_KEY)}`,
    );
    const related = key.cryptoProperties.relatedCryptoMaterialProperties;
    assert.strictEqual(related.size, 2048);
    assert.ok(
      data.components.some((c) => c["bom-ref"] === related.algorithmRef),
      "the algorithm link resolves",
    );
    assert.deepStrictEqual(valuesOf(key, "cdx:crypto:keyAlgorithmOid"), [
      "1.2.840.113549.1.1.1",
    ]);
    // The plugin's own answer stands alone.
    assert.deepStrictEqual(valuesOf(key, "cdx:crypto:sourceType"), [
      "language-bundle",
    ]);
  });

  const keystoreOf = (data, location) =>
    data.components.find(
      (c) =>
        c["bom-ref"] ===
        `crypto/related-crypto-material/keystore/${encodeURIComponent(location)}`,
    );

  it("keeps the plugin's answer for a PKCS#12 store it read", () => {
    const title = "keeps the plugin's answer for a PKCS#12 store it read";
    if (skipStubOnWindows(title)) {
      return;
    }
    // The report lists the store's certificate and no keystore: it read the
    // store completely. The Node reader cannot open it. The certs mode says
    // nothing here, so the answer of the rootfs report stands alone.
    const certsReport = { schema: "trustinspector/report-2", materials: [] };
    const listed = scan({
      withPlugin: true,
      report: reportWithFeatures(),
      certsReport,
    });
    assert.deepStrictEqual(
      valuesOf(
        keystoreOf(listed, KEYSTORE_LOCATION),
        "cdx:crypto:keystoreReadable",
      ),
      [],
    );
    // The certificate is named first in another file, as for one that several
    // files hold.
    const shared = reportWithFeatures();
    for (const material of shared.materials) {
      if (material.path === KEYSTORE_LOCATION) {
        material.paths = ["/etc/ssl/certs/shared.crt", KEYSTORE_LOCATION];
        material.path = material.paths[0];
      }
    }
    const data = scan({ withPlugin: true, report: shared, certsReport });
    const keystore = keystoreOf(data, KEYSTORE_LOCATION);
    assert.deepStrictEqual(
      valuesOf(keystore, "cdx:crypto:keystoreReadable"),
      [],
    );
    assert.ok(
      data.dependencies.find((d) => d.ref === keystore["bom-ref"])?.dependsOn
        .length,
      "the store depends on its certificate",
    );
    // A store the report describes keeps the description.
    const described = reportWithFeatures();
    described.materials.push({
      kind: "keystore",
      path: KEYSTORE_LOCATION,
      format: "PKCS12",
      sourceType: "java-truststore",
      properties: [{ name: "cdx:crypto:keystoreReadable", value: "true" }],
      privateKeyEntries: 1,
    });
    const read = keystoreOf(
      scan({ withPlugin: true, report: described, certsReport }),
      KEYSTORE_LOCATION,
    );
    assert.deepStrictEqual(valuesOf(read, "cdx:crypto:keystoreReadable"), [
      "true",
    ]);
    assert.deepStrictEqual(valuesOf(read, "cdx:crypto:privateKeyEntries"), [
      "1",
    ]);
  });

  it("escapes the control characters of warnings and reports a limit", () => {
    const title =
      "escapes the control characters of warnings and reports a limit";
    if (skipStubOnWindows(title)) {
      return;
    }
    const data = scan({
      withPlugin: true,
      report: {
        ...reportWithFeatures(),
        warnings: ["cannot read /etc/\u001b[2Jforged"],
      },
      environment: { CDXGEN_DEBUG_MODE: "debug", CDXGEN_THINK_MODE: "true" },
      // A file over the size limit, named by the image.
      extra: (root) => {
        writeFileSync(
          join(root, "etc/ssl/certs/big\u001b[2J\nforged.pem"),
          Buffer.alloc(16 * 1024 * 1024 + 1),
        );
      },
    });
    const lines = data.output.split("\n");
    const plugin = lines.find((line) => line.startsWith("trustinspector: "));
    assert.ok(plugin?.includes("\\u001b[2Jforged"), plugin);
    const node = lines.find(
      (line) =>
        line.startsWith("rootfs certificates: ") && line.includes("big"),
    );
    assert.ok(node?.includes("big\\u001b[2J\\u000aforged.pem"), node);
    assert.ok(data.output.includes("may be incomplete"));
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
    // A plugin that names the feature lists no more than its report, so the
    // certificate is added beside it too.
    const withFeature = scan({
      withPlugin: true,
      report: { ...partial, features: ["certificate-parse-issues"] },
    });
    assert.ok(names(withFeature, "certificate").includes("api.example.test"));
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

describe("getOSPackages() keystores of a rootfs", () => {
  const KEY_MATERIAL = resolve("test", "data", "cbom-key-material", "r");

  // Copies the fixture keystores into a rootfs and scans it with a stand-in
  // plugin whose certs mode answers with the given report (the facts the
  // fixture README records from keytool) and whose rootfs mode answers with
  // an empty report, so the walk finds the stores. The stand-in records the
  // arguments and the environment it was called with, so the test can
  // check that the passwords travel in the environment only. The certs mode
  // reads the store paths from stdin, so the stand-in drains it before it
  // answers: a child that exits with its input unread can close the pipe
  // before the parent has written, and the spawn then fails with EPIPE.
  function scanKeystores({ withPlugin, certsReport }) {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-keystores-"));
    try {
      const root = join(dir, "root");
      cpSync(join(KEY_MATERIAL, "keystores"), join(root, "keystores"), {
        recursive: true,
      });
      const env = {
        ...process.env,
        CDXGEN_PLUGINS_DIR: join(dir, "no-plugins"),
      };
      env.CDXGEN_KEYSTORE_PASSWORDS = "changeit,s3cretpw";
      delete env.TRUSTINSPECTOR_CMD;
      if (withPlugin) {
        const plugin = join(dir, "trustinspector");
        const certsReportFile = join(dir, "certs-report.json");
        writeFileSync(certsReportFile, JSON.stringify(certsReport));
        writeFileSync(
          plugin,
          `#!/bin/sh\nif [ "$1" = "certs" ]; then\n  cat > /dev/null\n  printf '%s\\n' "$@" > ${join(dir, "args.txt")}\n  printf '%s' "$CDXGEN_KEYSTORE_PASSWORDS" > ${join(dir, "passwords.txt")}\n  cat "${certsReportFile}"\nelse\n  echo '{"schema":"trustinspector/report-2","tool":"trustinspector","toolVersion":"test","materials":[]}'\nfi\n`,
        );
        chmodSync(plugin, 0o755);
        env.TRUSTINSPECTOR_CMD = plugin;
      }
      const script = join(dir, "scan.mjs");
      writeFileSync(
        script,
        `import { getOSPackages } from ${JSON.stringify(pathToFileURL(resolve("lib/managers/binary.js")).href)};
const r = await getOSPackages(${JSON.stringify(root)}, { Env: [] }, {});
console.log("@@" + JSON.stringify({ components: (r.osPackages || []).filter(c => c.type === "cryptographic-asset") }));
`,
      );
      const result = spawnSync(process.execPath, scriptArgs(script), {
        encoding: "utf-8",
        env,
        maxBuffer: 64 * 1024 * 1024,
      });
      const line = (result.stdout || "")
        .split("\n")
        .find((l) => l.startsWith("@@"));
      assert.ok(line, result.stderr || result.stdout);
      const data = JSON.parse(line.slice(2));
      const byName = new Map(data.components.map((c) => [c.name, c]));
      const propsOf = (name) =>
        Object.fromEntries(
          (byName.get(name)?.properties || []).map((p) => [p.name, p.value]),
        );
      return {
        byName,
        propsOf,
        args: withPlugin
          ? readFileSync(join(dir, "args.txt"), "utf-8")
          : undefined,
        passwords: withPlugin
          ? readFileSync(join(dir, "passwords.txt"), "utf-8")
          : undefined,
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("takes a PKCS#12 store the helper lists only certificates for as read", () => {
    const title =
      "takes a PKCS#12 store the helper lists only certificates for as read";
    if (skipStubOnWindows(title)) {
      return;
    }
    const { propsOf } = scanKeystores({
      withPlugin: true,
      certsReport: {
        schema: "trustinspector/report-2",
        tool: "trustinspector",
        toolVersion: "test",
        materials: [
          {
            kind: "certificate",
            path: "/keystores/keystore.p12",
            name: "probe",
            certSha256:
              "762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
          },
        ],
        warnings: [],
      },
    });
    assert.strictEqual(
      propsOf("keystore.p12")["cdx:crypto:keystoreReadable"],
      undefined,
    );
    assert.strictEqual(
      propsOf("secret.p12")["cdx:crypto:keystoreReadable"],
      "false",
    );
  });

  it("reads the JKS pairing and leaves the PKCS#12 stores unreadable without the plugin", () => {
    const { propsOf } = scanKeystores({ withPlugin: false });
    const jks = propsOf("keystore.jks");
    assert.strictEqual(
      jks["cdx:crypto:privateKeyEntry"],
      "sha256:41cfa10feabbd711a9a7de597d9d622b089f734c7c4840103f36533b740ee4c7",
    );
    assert.strictEqual(
      propsOf("keystore.p12")["cdx:crypto:keystoreReadable"],
      "false",
    );
    assert.strictEqual(
      propsOf("secret.p12")["cdx:crypto:keystoreReadable"],
      "false",
    );
  });

  it("describes the stores through the certs-mode helper with the passwords", async () => {
    if (
      skipStubOnWindows(
        "describes the stores through the certs-mode helper with the passwords",
      )
    ) {
      return;
    }
    const certsReport = {
      schema: "trustinspector/report-2",
      tool: "trustinspector",
      toolVersion: "test",
      materials: [
        {
          kind: "keystore",
          path: "/keystores/keystore.p12",
          name: "keystore.p12",
          format: "PKCS12",
          sourceType: "java-truststore",
          properties: [{ name: "cdx:crypto:keystoreReadable", value: "true" }],
          privateKeyEntries: 1,
          keyPairings: [
            {
              localKeyId: "54696d652031373936393935353031353033",
              alias: "probe",
              certSha256:
                "762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
            },
          ],
        },
        {
          kind: "keystore",
          path: "/keystores/secret.p12",
          name: "secret.p12",
          format: "PKCS12",
          sourceType: "java-truststore",
          properties: [{ name: "cdx:crypto:keystoreReadable", value: "true" }],
          secretKeyEntries: 1,
          secretKeyAlgorithm: "AES",
          secretKeySize: 256,
        },
        {
          kind: "keystore",
          path: "/keystores/custom.pfx",
          name: "custom.pfx",
          format: "PKCS12",
          sourceType: "java-truststore",
          properties: [{ name: "cdx:crypto:keystoreReadable", value: "false" }],
        },
      ],
      warnings: [],
    };
    const { propsOf, args, passwords, components } = scanKeystores({
      withPlugin: true,
      certsReport,
    });
    assert.strictEqual(
      propsOf("keystore.p12")["cdx:crypto:privateKeyEntry"],
      "sha256:762d99faf4a6c4fb4694e16df9739f7ccafee32f1242c6457a094700e9e0d0a5",
      "the entry the report pairs",
    );
    assert.strictEqual(
      propsOf("secret.p12")["cdx:crypto:secretKeySize"],
      "256",
    );
    assert.strictEqual(
      propsOf("secret.p12")["cdx:crypto:secretKeyAlgorithm"],
      "AES",
    );
    assert.strictEqual(
      propsOf("custom.pfx")["cdx:crypto:keystoreReadable"],
      "false",
      "the report leaves the store the report cannot open unreadable",
    );
    assert.ok(
      passwords.includes("changeit,s3cretpw"),
      "the passwords reach the child environment",
    );
    assert.ok(
      !args.includes("s3cretpw"),
      "the passwords never travel in the arguments",
    );
    const { validateBom } = await import("../validator/bomValidator.js");
    assert.ok(
      await validateBom({
        bomFormat: "CycloneDX",
        specVersion: "1.7",
        version: 1,
        components,
        dependencies: [],
      }),
      "the keystore inventory validates against the CycloneDX schema",
    );
  });
});

describe("keystores of a rootfs scan and of a directory scan", () => {
  // The facts of each keystore component: what was read from it, which
  // private-key entries it holds and the certificates it depends on, named
  // by their SHA-256 so the in-image path of one scan and the relative path
  // of the other do not matter.
  const SCRIPT = `import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
const root = resolve("test", "data", "cbom-key-material", "r");
const { resolvePluginBinary } = await import(pathToFileURL(resolve("lib/inventory/plugins.js")).href);
const { getOSPackages } = await import(pathToFileURL(resolve("lib/managers/binary.js")).href);
const { createCryptoCertsBom } = await import(pathToFileURL(resolve("lib/cli/managedBom.js")).href);
const facts = (components, dependencies) => {
  const byRef = new Map(components.map((c) => [c["bom-ref"], c]));
  const result = {};
  for (const c of components) {
    if (c.cryptoProperties?.relatedCryptoMaterialProperties?.type !== "other") continue;
    const props = (name) => (c.properties || []).filter((p) => p.name === name).map((p) => p.value).sort();
    const entry = dependencies.find((d) => d.ref === c["bom-ref"]);
    result[c.name] = {
      keystoreReadable: props("cdx:crypto:keystoreReadable"),
      privateKeyEntries: props("cdx:crypto:privateKeyEntries"),
      privateKeyEntry: props("cdx:crypto:privateKeyEntry"),
      certificates: (entry?.dependsOn || []).map((ref) => byRef.get(ref)?.version).sort(),
    };
  }
  return result;
};
const rootfs = await getOSPackages(root, { Env: [] }, {});
const directory = await createCryptoCertsBom(root, { multiProject: true, deep: true, includeCrypto: true, specVersion: 1.7 });
console.log("@@" + JSON.stringify({
  plugin: Boolean(resolvePluginBinary("trustinspector")),
  rootfs: facts(rootfs.osPackages.filter((c) => c.type === "cryptographic-asset"), rootfs.dependenciesList),
  directory: facts(directory.bomJson.components, directory.dependencies),
}));
`;

  it("report the same readability, entries and certificates for every store", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-keystore-parity-"));
    try {
      const script = join(dir, "parity.mjs");
      writeFileSync(script, SCRIPT);
      const env = { ...process.env };
      delete env.TRUSTINSPECTOR_CMD;
      delete env.CDXGEN_KEYSTORE_PASSWORDS;
      const result = spawnSync(process.execPath, scriptArgs(script), {
        cwd: resolve("."),
        encoding: "utf-8",
        env,
        maxBuffer: 64 * 1024 * 1024,
      });
      const line = (result.stdout || "")
        .split("\n")
        .find((l) => l.startsWith("@@"));
      assert.ok(line, result.stderr || result.stdout);
      const { plugin, rootfs, directory } = JSON.parse(line.slice(2));
      if (!plugin) {
        console.log(
          "skipped: the installed trustinspector is needed to read PKCS#12 stores",
        );
        return;
      }
      assert.deepStrictEqual(rootfs, directory);
      for (const name of ["keystore.jks", "keystore.p12", "legacy-rc2.p12"]) {
        assert.strictEqual(
          directory[name].certificates.length,
          1,
          `${name} depends on the certificate read from it`,
        );
        assert.deepStrictEqual(directory[name].keystoreReadable, ["true"]);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("getOSPackages() merged signing keys state one fact each", () => {
  it("keeps one fingerprint form and one algorithm name per merged key", async () => {
    // The report names the key in its own spellings (uppercase
    // fingerprint, the generic EdDSA); the packet-level reader names the
    // fingerprint lowercase and the algorithm Ed25519, and the merged
    // component keeps one of each (issue 4964).
    const KEY_MATERIAL = resolve("test", "data", "cbom-key-material", "r");
    const report = {
      schema: "trustinspector/report-2",
      tool: "trustinspector",
      toolVersion: "test",
      features: ["certificate-parse-issues"],
      materials: [
        {
          kind: "public-key",
          path: "/usr/share/keyrings/probe-ed-archive-keyring.gpg",
          paths: ["/usr/share/keyrings/probe-ed-archive-keyring.gpg"],
          name: "probe-ed-archive-keyring.gpg",
          sourceType: "repository-keyring",
          sourceTypes: ["repository-keyring"],
          trustDomain: "apt",
          algorithm: "EdDSA",
          keyStrength: 256,
          keyId: "8AEDA0B632FD7948",
          fingerprint: "B24104660FAB76C3C0FBFD268AEDA0B632FD7948",
          userIds: ["Probe Ed <probe2@example.invalid>"],
        },
      ],
      warnings: [],
    };
    const data = scan({
      withPlugin: true,
      report,
      extra: (root) => {
        const target = join(
          root,
          "usr/share/keyrings/probe-ed-archive-keyring.gpg",
        );
        mkdirSync(dirname(target), { recursive: true });
        cpSync(
          join(KEY_MATERIAL, "usr/share/keyrings/probe-ed-archive-keyring.gpg"),
          target,
        );
      },
    });
    const key = data.components.find((c) => c.name === "8AEDA0B632FD7948");
    assert.ok(key, "the merged key component");
    const fingerprints = (key.properties || []).filter(
      (p) => p.name === "cdx:crypto:fingerprint",
    );
    assert.equal(fingerprints.length, 1, "one fingerprint value");
    assert.equal(
      fingerprints[0].value,
      fingerprints[0].value.toLowerCase(),
      "the fingerprint in lowercase hex",
    );
    const algorithms = (key.properties || []).filter(
      (p) => p.name === "cdx:crypto:algorithm",
    );
    assert.deepEqual(
      algorithms.map((p) => p.value),
      ["Ed25519"],
      "the more specific algorithm name",
    );
    const occurrences = (key.evidence?.occurrences || []).map(
      (o) => o.location,
    );
    assert.ok(
      occurrences.includes("/usr/share/keyrings/probe-ed-archive-keyring.gpg"),
      "every occurrence stays on the merged component",
    );
  });

  it("states an expired key that only the plugin reads as deactivated", () => {
    if (
      skipStubOnWindows(
        "states an expired key that only the plugin reads as deactivated",
      )
    ) {
      return;
    }
    const expired = {
      kind: "public-key",
      path: "/usr/share/keyrings/other.gpg",
      name: "other.gpg",
      trustDomain: "apt",
      algorithm: "RSA",
      keyStrength: 2048,
      keyId: "0A3B614236CA98F3",
      fingerprint: "0F8A1F54CB8BF69B34DB847F0A3B614236CA98F3",
      expiresAt: "2010-03-30T17:25:56Z",
    };
    const data = scan({
      withPlugin: true,
      report: {
        schema: "trustinspector/report-2",
        tool: "trustinspector",
        toolVersion: "test",
        materials: [expired],
        warnings: [],
      },
    });
    const key = data.components.find((c) => c.name === "other.gpg");
    // CycloneDX takes the key states of NIST SP 800-57, which has no
    // "expired".
    assert.equal(
      key.cryptoProperties.relatedCryptoMaterialProperties.state,
      "deactivated",
    );
  });

  it("names a key only the plugin reads as the native readers name it", () => {
    if (
      skipStubOnWindows(
        "names a key only the plugin reads as the native readers name it",
      )
    ) {
      return;
    }
    const path = "/usr/lib/alt-gpgkeys/pubring.gpg";
    const keyOf = (keyId) => ({
      kind: "public-key",
      path,
      paths: [path],
      name: "pubring.gpg",
      sha256: "ab".repeat(32),
      trustDomain: "rpm",
      algorithm: "RSA",
      keyId,
      fingerprint: `0F8A1F54CB8BF69B34DB847F${keyId}`,
      userIds: [`Owner of ${keyId}`],
    });
    const keyIds = ["0A3B614236CA98F3", "1A3B614236CA98F4", "2A3B614236CA98F5"];
    const data = scan({
      withPlugin: true,
      report: {
        schema: "trustinspector/report-2",
        materials: keyIds.map(keyOf),
        warnings: [],
      },
    });
    const keys = data.components.filter((c) =>
      valuesOf(c, "cdx:crypto:keyPath").includes(path),
    );
    assert.deepEqual(
      keys.map((c) => c["bom-ref"]).sort(),
      keyIds.map(
        (keyId) =>
          `crypto/related-crypto-material/public-key/${keyId}@pgp-fingerprint:0f8a1f54cb8bf69b34db847f${keyId.toLowerCase()}`,
      ),
      "one component for each key of the file",
    );
    for (const key of keys) {
      assert.equal(valuesOf(key, "cdx:crypto:userId").length, 1);
      assert.deepEqual(valuesOf(key, "cdx:crypto:trustDomain"), ["rpm"]);
      assert.deepEqual(locationsOf(key), [path]);
    }
  });

  it("lists a package key that both readers find once, in every location", () => {
    if (
      skipStubOnWindows(
        "lists a package key that both readers find once, in every location",
      )
    ) {
      return;
    }
    const KEY_MATERIAL = resolve("test", "data", "cbom-key-material", "r");
    const copies = (root) => {
      const pgp = join(
        KEY_MATERIAL,
        "usr/share/keyrings/probe-ed-archive-keyring.gpg",
      );
      const apk = join(KEY_MATERIAL, "etc/apk/keys/probe-1.rsa.pub");
      for (const [source, rel] of [
        [pgp, "usr/lib/rpm/gnupg/keys/a.gpg"],
        [pgp, "usr/share/pki/rpm-gpg/RPM-GPG-KEY-a"],
        [pgp, "etc/pacman.d/gnupg/pubring.gpg"],
        [apk, "usr/share/apk/keys/x86_64/probe.rsa.pub"],
      ]) {
        mkdirSync(dirname(join(root, rel)), { recursive: true });
        cpSync(source, join(root, rel));
      }
      const note = join(root, "usr/lib/alt-gpgkeys/README");
      mkdirSync(dirname(note), { recursive: true });
      writeFileSync(note, "The keys of the maintainers.\n");
    };
    const without = scan({ withPlugin: false, extra: copies });
    const spki = without.components.find((c) =>
      locationsOf(c).includes("/usr/share/apk/keys/x86_64/probe.rsa.pub"),
    );
    assert.deepEqual(valuesOf(spki, "cdx:crypto:trustDomain"), ["apk"]);
    assert.ok(
      !JSON.stringify(without.components).includes("alt-gpgkeys/README"),
      "a file without a key is not listed",
    );
    const fingerprint = "B24104660FAB76C3C0FBFD268AEDA0B632FD7948";
    const merged = scan({
      withPlugin: true,
      extra: copies,
      report: {
        schema: "trustinspector/report-2",
        materials: [
          {
            kind: "public-key",
            path: "/usr/lib/rpm/gnupg/keys/a.gpg",
            paths: [
              "/usr/lib/rpm/gnupg/keys/a.gpg",
              "/usr/share/pki/rpm-gpg/RPM-GPG-KEY-a",
            ],
            name: "a.gpg",
            sha256: "ab".repeat(32),
            trustDomain: "rpm",
            algorithm: "EdDSA",
            keyId: fingerprint.slice(-16),
            fingerprint,
          },
          {
            kind: "public-key",
            path: "/usr/share/apk/keys/x86_64/probe.rsa.pub",
            paths: ["/usr/share/apk/keys/x86_64/probe.rsa.pub"],
            name: "probe.rsa.pub",
            sha256: "cd".repeat(32),
            trustDomain: "apk",
            format: "SPKI",
            keyName: spki.name,
            spkiSha256: spki.version,
          },
        ],
        warnings: [],
      },
    });
    assertKeepsEverything(without, merged);
    const isKey = (c) =>
      c.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      "public-key";
    assert.deepEqual(
      merged.components
        .filter(isKey)
        .map((c) => c["bom-ref"])
        .sort(),
      without.components
        .filter(isKey)
        .map((c) => c["bom-ref"])
        .sort(),
      "the plugin adds no second component",
    );
    const key = merged.components.find((c) =>
      valuesOf(c, "cdx:crypto:fingerprint").includes(fingerprint.toLowerCase()),
    );
    assert.deepEqual(valuesOf(key, "cdx:crypto:trustDomain").sort(), [
      "pacman",
      "rpm",
    ]);
  });

  it("describes an xbps key with its algorithm and its signer", () => {
    if (
      skipStubOnWindows(
        "describes an xbps key with its algorithm and its signer",
      )
    ) {
      return;
    }
    const path = "/var/db/xbps/keys/aa:bb.plist";
    const spkiSha256 = "12".repeat(32);
    const data = scan({
      withPlugin: true,
      report: {
        schema: "trustinspector/report-2",
        materials: [
          {
            kind: "public-key",
            path,
            paths: [path],
            name: "aa:bb.plist",
            sha256: "ab".repeat(32),
            sourceType: "repository-keyring",
            trustDomain: "xbps",
            format: "SPKI",
            algorithm: "RSA",
            keyName: "RSA-4096",
            keyBits: 4096,
            keyAlgorithmOid: "1.2.840.113549.1.1.1",
            spkiSha256,
            userIds: ["Void Linux"],
          },
        ],
        warnings: [],
      },
    });
    const keys = data.components.filter((c) => locationsOf(c).includes(path));
    const key = keys.find((c) => c.version === spkiSha256);
    assert.equal(
      key["bom-ref"],
      `crypto/public-key/RSA-4096@spki-sha256:${spkiSha256}`,
    );
    const { algorithmRef, size } =
      key.cryptoProperties.relatedCryptoMaterialProperties;
    assert.equal(size, 4096);
    assert.ok(
      data.components.some((c) => c["bom-ref"] === algorithmRef),
      "the algorithm of the key is listed",
    );
    assert.deepEqual(valuesOf(key, "cdx:crypto:trustDomain"), ["xbps"]);
    assert.deepEqual(valuesOf(key, "cdx:crypto:userId"), ["Void Linux"]);
  });
});

describe("getOSPackages() CA certificates the store does not trust", () => {
  const bundle = "/etc/ssl/certs/ca-certificates.crt";
  const scanWith = (label) => {
    const without = scan({ withPlugin: false });
    const root = without.components.find((c) => c.name === "Demo Root A");
    const merged = scan({
      withPlugin: true,
      report: {
        schema: "trustinspector/report-2",
        features: ["certificate-parse-issues"],
        materials: [
          {
            kind: "certificate",
            path: bundle,
            paths: locationsOf(root),
            name: "Demo Root A",
            certSha256: root.version,
            ...label,
          },
        ],
        warnings: [],
      },
    });
    return merged.components.find((c) => c.version === root.version);
  };

  it("keeps the plugin's answer over the label the path gives", () => {
    if (
      skipStubOnWindows(
        "keeps the plugin's answer over the label the path gives",
      )
    ) {
      return;
    }
    for (const [sourceType, trustDomain] of [
      ["ca-deselected", "generic"],
      ["ca-blocklist", "ca-distrusted"],
    ]) {
      const component = scanWith({
        sourceType,
        sourceTypes: [sourceType],
        trustDomain,
      });
      assert.deepEqual(valuesOf(component, "cdx:crypto:trustDomain"), [
        trustDomain,
      ]);
      assert.ok(
        !valuesOf(component, "cdx:crypto:sourceType").includes("ca-store"),
        sourceType,
      );
    }
  });

  it("keeps a CA store the plugin did not read", () => {
    if (skipStubOnWindows("keeps a CA store the plugin did not read")) {
      return;
    }
    const component = scanWith({
      path: "/opt/other.pem",
      paths: ["/opt/other.pem"],
      sourceType: "ca-deselected",
      sourceTypes: ["ca-deselected"],
      trustDomain: "generic",
    });
    assert.ok(
      valuesOf(component, "cdx:crypto:sourceType").includes("ca-store"),
    );
  });
});
