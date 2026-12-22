/**
 * Self-hosted PHP applications in a BOM: identity, version, subject and edges
 * (issue #5125).
 */

import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { validateBom } from "../validator/bomValidator.js";
import { createBom } from "./index.js";

const PHP = "<?php\n";
const FRESHRSS = "pkg:github/freshrss/freshrss@1.26.1";
const NEXTCLOUD = "pkg:github/nextcloud/server@34.0.0";

const nextcloudVersion = (version = "34.0.0") =>
  `${PHP}$OC_Version = array(34,0,0,12);\n$OC_VersionString = '${version}';\n$vendor = 'nextcloud';\n`;

const lock = (packages = []) =>
  JSON.stringify({ packages, "packages-dev": [] });

const moduleFiles = (dir, name, dependency) => ({
  [`${dir}/composer.json`]: JSON.stringify({
    name,
    require: { [dependency]: "^1.0" },
  }),
  [`${dir}/composer.lock`]: lock([{ name: dependency, version: "1.0.0" }]),
});

// Nextcloud 34.0.0 reduced to the files that name it and hold its versions,
// with two bundled apps that neither of them requires.
const nextcloudFiles = () => ({
  "package.json": JSON.stringify({
    name: "nextcloud",
    version: "1.0.0",
    private: true,
  }),
  "package-lock.json": JSON.stringify({
    name: "nextcloud",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: { "": { name: "nextcloud", version: "1.0.0" } },
  }),
  "version.php": nextcloudVersion(),
  "composer.json": JSON.stringify({ require: { "psr/clock": "^1.0" } }),
  "composer.lock": lock([{ name: "psr/clock", version: "1.0.0" }]),
  ...moduleFiles("apps/viewer", "nextcloud/viewer", "psr/log"),
  ...moduleFiles("apps/text", "nextcloud/text", "psr/cache"),
});

const freshrssFiles = (version = "1.26.1") => ({
  "composer.json": JSON.stringify({
    name: "freshrss.org/freshrss",
    require: { "psr/log": "^3.0" },
  }),
  "composer.lock": lock([{ name: "psr/log", version: "3.0.2" }]),
  "constants.php": `${PHP}const FRESHRSS_VERSION = '${version}';\n`,
});

const under = (prefix, files) =>
  Object.fromEntries(
    Object.entries(files).map(([file, content]) => [
      `${prefix}/${file}`,
      content,
    ]),
  );

function writeTree(files, parent = tmpdir(), name = "cdxgen-phpapp-") {
  const root = mkdtempSync(join(parent, name));
  for (const [file, content] of Object.entries(files)) {
    const target = join(root, ...file.split("/"));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
  return root;
}

async function assertBomIntegrity(bomJson) {
  const refs = [];
  const collect = (component) => {
    if (!component) {
      return;
    }
    refs.push(component["bom-ref"]);
    (component.components || []).forEach(collect);
  };
  collect(bomJson.metadata.component);
  const inMetadata = new Set(refs);
  for (const component of bomJson.components) {
    // A module is listed both as a sub-component and, at times, as a component.
    if (!inMetadata.has(component["bom-ref"])) {
      collect(component);
    }
  }
  assert.strictEqual(new Set(refs).size, refs.length, "bom-refs are unique");
  const known = new Set(refs);
  for (const dependency of bomJson.dependencies || []) {
    for (const ref of [dependency.ref, ...(dependency.dependsOn || [])]) {
      assert.ok(known.has(ref), `${ref} has no component`);
    }
  }
  assert.strictEqual(await validateBom(bomJson), true);
}

async function scan(files, options = {}, bom = createBom) {
  const root = typeof files === "string" ? files : writeTree(files);
  try {
    const { bomJson } = await bom(root, {
      installDeps: false,
      multiProject: true,
      specVersion: 1.7,
      ...options,
    });
    await assertBomIntegrity(bomJson);
    return { bomJson, root };
  } finally {
    if (typeof files !== "string") {
      rmSync(root, { recursive: true, force: true });
    }
  }
}

// A rootfs scan without the OS packages, which need the plugins.
const createRootfsBom = async (root, options) => {
  const { createBom: mocked } = await esmock("./index.js", {
    "../managers/binary.js": {
      getOSPackages: sinon.stub().resolves({
        allTypes: [],
        binPaths: [],
        bundledRuntimes: [],
        bundledSdks: [],
        dependenciesList: [],
        executables: [],
        osPackages: [],
        sharedLibs: [],
      }),
    },
  });
  return mocked(root, { ...options, projectType: ["rootfs"] });
};

const purls = (components) => (components || []).map((c) => c.purl);
const dependsOn = (bomJson, ref) =>
  bomJson.dependencies.find((d) => d.ref === ref)?.dependsOn || [];
const componentFor = (bomJson, purl) =>
  bomJson.components.find((c) => c.purl === purl);
const root = (bomJson) => bomJson.metadata.component;
const propertyValues = (component, name) =>
  (component?.properties || [])
    .filter((p) => p.name === name)
    .map((p) => p.value)
    .sort();
const sources = (component) =>
  propertyValues(component, "cdx:php:appVersionSource");

function assertApplication(bomJson, purl, versionSources) {
  const app = componentFor(bomJson, purl);
  assert.ok(app, `${purl} is not in components`);
  assert.strictEqual(app.type, "application");
  assert.strictEqual(app["bom-ref"], purl);
  assert.deepStrictEqual(sources(app), versionSources);
  assert.deepStrictEqual(
    app.evidence.identity[0].methods.map((m) => m.value).sort(),
    versionSources,
  );
  assert.ok(app.externalReferences.some((r) => r.type === "vcs"));
  assert.ok(dependsOn(bomJson, root(bomJson)["bom-ref"]).includes(purl));
}

const assertNoPlaceholders = (bomJson) => {
  const text = JSON.stringify(bomJson);
  assert.ok(!text.includes("nextcloud@1.0.0"), "placeholder version");
  assert.ok(
    !/pkg:generic\/[^"]*@latest/.test(text),
    "invented directory subject",
  );
};

await describe("FreshRSS", async () => {
  for (const projectType of [["php"], undefined]) {
    await it(`is named with its version, with -t ${projectType || "nothing"} (D1, D7)`, async () => {
      const { bomJson } = await scan(freshrssFiles(), { projectType });
      const purl = "pkg:composer/freshrss.org/freshrss@1.26.1";
      assert.strictEqual(root(bomJson).purl, purl);
      assert.strictEqual(root(bomJson)["bom-ref"], purl);
      assertApplication(bomJson, FRESHRSS, ["constants.php"]);
      assert.ok(
        dependsOn(bomJson, purl).includes("pkg:composer/psr/log@3.0.2"),
      );
    });
  }

  await it("keeps the version its composer.json declares", async () => {
    const files = freshrssFiles();
    files["composer.json"] = JSON.stringify({
      name: "freshrss.org/freshrss",
      version: "1.0.0",
    });
    const { bomJson } = await scan(files, { projectType: ["php"] });
    assert.strictEqual(
      root(bomJson).purl,
      "pkg:composer/freshrss.org/freshrss@1.0.0",
    );
    assertApplication(bomJson, FRESHRSS, ["constants.php"]);
  });

  await it("is listed for a release that ships no Composer file", async () => {
    const { bomJson } = await scan(
      { "constants.php": `${PHP}const FRESHRSS_VERSION = '1.26.1';\n` },
      { projectType: ["php"] },
    );
    assert.strictEqual(root(bomJson).purl, "pkg:generic/freshrss@1.26.1");
    assertApplication(bomJson, FRESHRSS, ["constants.php"]);
  });

  await it("is listed in an untyped scan without recursion", async () => {
    const { bomJson } = await scan(
      { "constants.php": `${PHP}const FRESHRSS_VERSION = '1.26.1';\n` },
      { multiProject: false },
    );
    assert.strictEqual(root(bomJson).purl, "pkg:generic/freshrss@1.26.1");
    assertApplication(bomJson, FRESHRSS, ["constants.php"]);
  });
});

await describe("Nextcloud with an unnamed root and bundled apps", async () => {
  const bundled = [
    "pkg:composer/nextcloud/text",
    "pkg:composer/nextcloud/viewer",
  ];
  const cases = [
    [["php"], "pkg:generic/nextcloud@34.0.0"],
    [["php", "js"], "pkg:npm/nextcloud@34.0.0"],
    [undefined, "pkg:npm/nextcloud@34.0.0"],
  ];
  for (const [projectType, rootPurl] of cases) {
    await it(`has the server as its subject, with -t ${projectType || "nothing"} (D2 to D5)`, async () => {
      const { bomJson } = await scan(nextcloudFiles(), { projectType });
      assert.strictEqual(root(bomJson).purl, rootPurl);
      assert.strictEqual(root(bomJson)["bom-ref"], rootPurl);
      assertApplication(bomJson, NEXTCLOUD, ["version.php"]);
      const subPurls = purls(root(bomJson).components);
      for (const purl of bundled) {
        assert.ok(subPurls.includes(purl), `${purl} is a sub-component`);
        assert.ok(!dependsOn(bomJson, purl).some((r) => bundled.includes(r)));
      }
      assert.ok(
        dependsOn(bomJson, rootPurl).includes("pkg:composer/psr/clock@1.0.0"),
        "the direct requirement of the root lock hangs from the subject",
      );
      assert.ok(!JSON.stringify(bomJson).includes("nextcloud@1.0.0"));
    });
  }

  await it("only has its version corrected with -t js (D2)", async () => {
    const { bomJson } = await scan(nextcloudFiles(), { projectType: ["js"] });
    assert.strictEqual(root(bomJson).purl, "pkg:npm/nextcloud@34.0.0");
    assert.ok(!JSON.stringify(bomJson).includes("pkg:github/nextcloud"));
    assert.ok(!JSON.stringify(bomJson).includes("nextcloud@1.0.0"));
  });

  await it("keeps the version of an unrelated private package.json", async () => {
    const { bomJson } = await scan(
      {
        "package.json": JSON.stringify({
          name: "build-tool",
          version: "1.0.0",
          private: true,
        }),
        "version.php": nextcloudVersion(),
      },
      {},
    );
    assert.strictEqual(root(bomJson).purl, "pkg:npm/build-tool@1.0.0");
    assertApplication(bomJson, NEXTCLOUD, ["version.php"]);
  });

  await it("keeps the version of a public package.json", async () => {
    const { bomJson } = await scan(
      {
        "package.json": JSON.stringify({ name: "nextcloud", version: "2.0.0" }),
        "version.php": nextcloudVersion(),
      },
      {},
    );
    assert.strictEqual(root(bomJson).purl, "pkg:npm/nextcloud@2.0.0");
    assertApplication(bomJson, NEXTCLOUD, ["version.php"]);
  });

  await it("names the subject after the application, not after the directory name the command line fills in", async () => {
    const dir = writeTree(nextcloudFiles());
    try {
      const { bomJson } = await scan(dir, {
        projectType: ["php"],
        projectName: basename(dir),
      });
      assert.strictEqual(root(bomJson).purl, "pkg:generic/nextcloud@34.0.0");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  await it("keeps --project-name and --project-version", async () => {
    const { bomJson } = await scan(nextcloudFiles(), {
      projectType: ["php"],
      projectName: "my-cloud",
      projectVersion: "9.9.9",
    });
    assert.strictEqual(root(bomJson).name, "my-cloud");
    assert.strictEqual(root(bomJson).version, "9.9.9");
    assertApplication(bomJson, NEXTCLOUD, ["version.php"]);
  });
});

await describe("a project whose root composer.json names nothing", async () => {
  await it("has a subject when there are no modules (D6)", async () => {
    for (const projectType of [["php"], undefined]) {
      const dir = writeTree({
        "composer.json": JSON.stringify({ require: { "psr/log": "^3.0" } }),
        "composer.lock": lock([{ name: "psr/log", version: "3.0.2" }]),
      });
      try {
        const { bomJson } = await scan(dir, { projectType });
        const subject = `pkg:generic/${basename(dir)}@latest`;
        assert.strictEqual(root(bomJson).purl, subject);
        assert.deepStrictEqual(dependsOn(bomJson, subject), [
          "pkg:composer/psr/log@3.0.2",
        ]);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  await it("keeps promoting a lone module when there is no root manifest", async () => {
    for (const projectType of [["php"], undefined]) {
      const { bomJson } = await scan(
        moduleFiles("app", "acme/app", "psr/log"),
        { projectType },
      );
      assert.strictEqual(root(bomJson).purl, "pkg:composer/acme/app");
    }
  });

  await it("promotes neither of two modules when there is no root manifest (D3, D4)", async () => {
    for (const projectType of [["php"], undefined]) {
      const dir = writeTree({
        ...moduleFiles("one", "acme/one", "psr/log"),
        ...moduleFiles("two", "acme/two", "psr/cache"),
      });
      try {
        const { bomJson } = await scan(dir, { projectType });
        assert.strictEqual(
          root(bomJson).purl,
          `pkg:generic/${basename(dir)}@latest`,
        );
        assert.deepStrictEqual(purls(root(bomJson).components).sort(), [
          "pkg:composer/acme/one",
          "pkg:composer/acme/two",
        ]);
        assert.ok(
          !dependsOn(bomJson, "pkg:composer/acme/one").includes(
            "pkg:composer/acme/two",
          ),
        );
        assert.ok(
          !dependsOn(bomJson, "pkg:composer/acme/two").includes(
            "pkg:composer/acme/one",
          ),
        );
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  await it("does not give an application's subject to its lone module (D11)", async () => {
    for (const projectType of [["php"], undefined]) {
      const { bomJson } = await scan(
        {
          "version.php": nextcloudVersion(),
          ...moduleFiles("apps/viewer", "nextcloud/viewer", "psr/log"),
        },
        { projectType },
      );
      assert.strictEqual(root(bomJson).purl, "pkg:generic/nextcloud@34.0.0");
      assertApplication(bomJson, NEXTCLOUD, ["version.php"]);
    }
  });
});

await describe("a composer.json that cannot be used (D9)", async () => {
  const manifests = {
    truncated: '{"name": "a/b",',
    "numeric name": '{"name": 5}',
    "numeric version": '{"name":"a/b","version":7}',
  };
  for (const [label, manifest] of Object.entries(manifests)) {
    for (const nested of [false, true]) {
      await it(`does not end the scan: ${label}, ${nested ? "nested" : "root"}`, async () => {
        const prefix = nested ? "lib/" : "";
        for (const projectType of [["php"], undefined]) {
          const { bomJson } = await scan(
            {
              [`${prefix}composer.json`]: manifest,
              [`${prefix}composer.lock`]: lock([
                { name: "psr/log", version: "3.0.2" },
              ]),
            },
            { projectType },
          );
          assert.ok(componentFor(bomJson, "pkg:composer/psr/log@3.0.2"));
        }
      });
    }
  }

  await it("records that a manifest did not parse", async () => {
    const previous = process.env.CDXGEN_INTROSPECT;
    process.env.CDXGEN_INTROSPECT = "1";
    resetLedgerEvents();
    try {
      await scan(
        { "composer.json": "{", "composer.lock": lock() },
        { projectType: ["php"] },
      );
      assert.ok(
        getLedgerEvents().some(
          (event) => event.remediationId === "php.composer.manifest-unreadable",
        ),
      );
    } finally {
      resetLedgerEvents();
      if (previous === undefined) {
        delete process.env.CDXGEN_INTROSPECT;
      } else {
        process.env.CDXGEN_INTROSPECT = previous;
      }
    }
  });
});

await describe("an application in a root filesystem", async () => {
  const osRelease = { "etc/os-release": 'ID=debian\nVERSION_ID="13"\n' };
  const rootfs = async (files) =>
    (await scan({ ...osRelease, ...files }, {}, createRootfsBom)).bomJson;

  await it("is found in /var/www/html and corrected there", async () => {
    const files = freshrssFiles();
    files["package.json"] = JSON.stringify({ name: "freshrss", private: true });
    const bomJson = await rootfs(under("var/www/html", files));
    assert.strictEqual(root(bomJson).type, "container");
    assertApplication(bomJson, FRESHRSS, ["var/www/html/constants.php"]);
    const listed = [
      ...purls(bomJson.components),
      ...purls(root(bomJson).components),
    ];
    assert.ok(listed.includes("pkg:composer/freshrss.org/freshrss@1.26.1"));
    assert.ok(listed.includes("pkg:npm/freshrss@1.26.1"));
    assert.ok(!listed.includes("pkg:npm/freshrss"));
    assert.ok(!listed.includes("pkg:composer/freshrss.org/freshrss"));
    assertNoPlaceholders(bomJson);
  });

  await it("is found below /usr/src, and its package.json placeholder is not kept (D2)", async () => {
    const bomJson = await rootfs(under("usr/src/nextcloud", nextcloudFiles()));
    assertApplication(bomJson, NEXTCLOUD, ["usr/src/nextcloud/version.php"]);
    assert.ok(
      purls(bomJson.components).includes("pkg:npm/nextcloud@34.0.0") ||
        purls(root(bomJson).components).includes("pkg:npm/nextcloud@34.0.0"),
    );
    assertNoPlaceholders(bomJson);
  });

  await it("is one component when two places hold the same version", async () => {
    const bomJson = await rootfs({
      ...under("usr/src/nextcloud", nextcloudFiles()),
      ...under("var/www/html", nextcloudFiles()),
    });
    assertApplication(bomJson, NEXTCLOUD, [
      "usr/src/nextcloud/version.php",
      "var/www/html/version.php",
    ]);
    assert.strictEqual(
      componentFor(bomJson, NEXTCLOUD).evidence.occurrences.length,
      2,
    );
    assertNoPlaceholders(bomJson);
  });

  await it("is two components when two places hold two versions", async () => {
    const files = nextcloudFiles();
    files["version.php"] = nextcloudVersion("33.0.1");
    const bomJson = await rootfs({
      ...under("usr/src/nextcloud", files),
      ...under("var/www/html", nextcloudFiles()),
    });
    assertApplication(bomJson, NEXTCLOUD, ["var/www/html/version.php"]);
    assertApplication(bomJson, "pkg:github/nextcloud/server@33.0.1", [
      "usr/src/nextcloud/version.php",
    ]);
    assertNoPlaceholders(bomJson);
  });

  await it("is read inside the root filesystem only, not through a link out of it", async () => {
    const outside = writeTree({
      "constants.php": `${PHP}const FRESHRSS_VERSION = '6.6.6';\n`,
    });
    const image = writeTree({
      ...osRelease,
      "var/www/html/index.php": PHP,
      "usr/src/freshrss/constants.php": `${PHP}const FRESHRSS_VERSION = '1.26.1';\n`,
    });
    try {
      try {
        symlinkSync(
          join(outside, "constants.php"),
          join(image, "var", "www", "html", "constants.php"),
        );
      } catch (_err) {
        return; // Windows without the right to create links
      }
      const { bomJson } = await scan(image, {}, createRootfsBom);
      assert.ok(!JSON.stringify(bomJson).includes("6.6.6"));
      assertApplication(bomJson, FRESHRSS, ["usr/src/freshrss/constants.php"]);
    } finally {
      rmSync(outside, { recursive: true, force: true });
      rmSync(image, { recursive: true, force: true });
    }
  });
});
