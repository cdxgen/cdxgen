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

const snipeItFiles = () => ({
  "composer.json": JSON.stringify({
    name: "grokability/snipe-it",
    require: { "psr/log": "^3.0" },
  }),
  "composer.lock": lock([{ name: "psr/log", version: "3.0.2" }]),
  "config/version.php": `${PHP}return array (\n  'app_version' => 'v8.6.1',\n  'hash_version' => 'gcfa8069953',\n);\n`,
});

// phpIPAM 1.8.1 has no composer.json, and its only lock is below functions/.
const phpipamFiles = () => ({
  "functions/composer.lock": lock([{ name: "psr/log", version: "3.0.2" }]),
  "functions/version.php": `${PHP}define("VERSION", "1.81");\ndefine("VERSION_VISIBLE", "1.8.1");\ndefine("LAST_POSSIBLE", "1.4");\n`,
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

await describe("Snipe-IT and phpIPAM in a directory", async () => {
  await it("gives Snipe-IT its version on the subject its composer.json names", async () => {
    const { bomJson } = await scan(snipeItFiles(), { projectType: ["php"] });
    assert.strictEqual(
      root(bomJson).purl,
      "pkg:composer/grokability/snipe-it@8.6.1",
    );
    assertApplication(bomJson, "pkg:github/grokability/snipe-it@8.6.1", [
      "config/version.php",
    ]);
  });

  await it("names phpIPAM as the subject when its only lock is in functions/", async () => {
    for (const projectType of [["php"], undefined]) {
      const { bomJson } = await scan(phpipamFiles(), { projectType });
      assert.strictEqual(root(bomJson).purl, "pkg:generic/phpipam@1.8.1");
      assertApplication(bomJson, "pkg:github/phpipam/phpipam@1.8.1", [
        "functions/version.php",
      ]);
    }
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

  await it("is found below /usr/src when its version file is in a subdirectory", async () => {
    const bomJson = await rootfs({
      ...under("usr/src/nextcloud", nextcloudFiles()),
      ...under("usr/src/snipe-it", snipeItFiles()),
      ...under("usr/src/phpipam", phpipamFiles()),
    });
    assertApplication(bomJson, "pkg:github/grokability/snipe-it@8.6.1", [
      "usr/src/snipe-it/config/version.php",
    ]);
    assertApplication(bomJson, "pkg:github/phpipam/phpipam@1.8.1", [
      "usr/src/phpipam/functions/version.php",
    ]);
    assertApplication(bomJson, NEXTCLOUD, ["usr/src/nextcloud/version.php"]);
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

const wpVersion = (version) => `${PHP}$wp_version = '${version}';\n`;
const wpPlugin = (name, version) =>
  `${PHP}/*\n * Plugin Name: ${name}\n * Version: ${version}\n */\n`;
const wpTheme = (name, version) =>
  `/*\nTheme Name: ${name}\nVersion: ${version}\n*/\n`;

const wpContent = (content = "wp-content") => ({
  [`${content}/plugins/akismet/akismet.php`]: wpPlugin("Akismet", "5.3"),
  [`${content}/plugins/astra/astra.php`]: wpPlugin("Astra", "1.0"),
  [`${content}/plugins/single.php`]: wpPlugin("Single", "0.1"),
  [`${content}/plugins/hello.php`]: wpPlugin("Hello Dolly", "1.7.2"),
  [`${content}/mu-plugins/loader.php`]: wpPlugin("Loader", "2.0"),
  [`${content}/themes/astra/style.css`]: wpTheme("Astra", "4.6.3"),
});

const wpSite = (version = "6.4.2") => ({
  "wp-includes/version.php": wpVersion(version),
  "wp-config.php": `${PHP}define( 'DB_PASSWORD', 'hunter2-secret' );\n`,
  ...wpContent(),
});

const WP_ROOT = "pkg:generic/wordpress@6.4.2";
const WP_CORE = "pkg:generic/wordpress/wordpress@6.4.2";
const WP_EXTENSIONS = [
  "pkg:generic/wordpress/plugin/akismet@5.3",
  "pkg:generic/wordpress/plugin/astra@1.0",
  "pkg:generic/wordpress/plugin/hello-dolly@1.7.2",
  "pkg:generic/wordpress/plugin/loader@2.0",
  "pkg:generic/wordpress/plugin/single@0.1",
  "pkg:generic/wordpress/theme/astra@4.6.3",
];
const WP_ALL = [WP_CORE, ...WP_EXTENSIONS].sort();

const genericWordPress = (bomJson) =>
  purls(bomJson.components)
    .filter((purl) => purl.startsWith("pkg:generic/wordpress/"))
    .sort();

function assertWordPressRules(bomJson) {
  const text = JSON.stringify(bomJson);
  assert.ok(!text.includes("pkg:wordpress/"));
  assert.ok(!text.includes("hunter2-secret"));
  assert.ok(!text.includes("wp-config"));
  for (const component of bomJson.components) {
    if (component.purl.startsWith("pkg:generic/wordpress/")) {
      assert.deepStrictEqual(
        propertyValues(component, "cdx:purl:proposedType"),
        ["wordpress"],
      );
      assert.strictEqual(component["bom-ref"], component.purl);
      assert.deepStrictEqual(dependsOn(bomJson, component.purl), []);
    }
  }
}

const WP_TYPES = [["php"], ["wordpress"], undefined];

await describe("a WordPress site (D10)", async () => {
  for (const projectType of WP_TYPES) {
    await it(`lists core, plugins and themes, with -t ${projectType || "nothing"}`, async () => {
      const { bomJson } = await scan(wpSite(), { projectType });
      assert.strictEqual(root(bomJson).purl, WP_ROOT);
      assert.strictEqual(root(bomJson)["bom-ref"], WP_ROOT);
      assert.deepStrictEqual(genericWordPress(bomJson), WP_ALL);
      assert.deepStrictEqual([...dependsOn(bomJson, WP_ROOT)].sort(), WP_ALL);
      assert.strictEqual(componentFor(bomJson, WP_CORE).type, "application");
      assert.deepStrictEqual(sources(componentFor(bomJson, WP_CORE)), [
        "wp-includes/version.php",
      ]);
      assert.deepStrictEqual(sources(componentFor(bomJson, WP_EXTENSIONS[0])), [
        "wp-content/plugins/akismet/akismet.php",
      ]);
      assertWordPressRules(bomJson);
    });
  }

  await it("keeps --project-name and --project-version", async () => {
    const { bomJson } = await scan(wpSite(), {
      projectType: ["php"],
      projectName: "blog",
      projectVersion: "7",
    });
    assert.strictEqual(root(bomJson).name, "blog");
    assert.strictEqual(root(bomJson).version, "7");
    assert.deepStrictEqual(genericWordPress(bomJson), WP_ALL);
  });

  await it("has the directory as its subject when only wp-content is there", async () => {
    for (const projectType of WP_TYPES) {
      const dir = writeTree(wpContent());
      try {
        const { bomJson } = await scan(dir, { projectType });
        const subject = `pkg:generic/${basename(dir)}@latest`;
        assert.strictEqual(root(bomJson).purl, subject);
        assert.deepStrictEqual(genericWordPress(bomJson), WP_EXTENSIONS);
        assert.deepStrictEqual(
          [...dependsOn(bomJson, subject)].sort(),
          WP_EXTENSIONS,
        );
        assertWordPressRules(bomJson);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });
});

await describe("a WordPress plugin that ships Composer files (D11)", async () => {
  const module = moduleFiles(
    "wp-content/plugins/akismet",
    "acme/akismet",
    "psr/log",
  );
  for (const projectType of WP_TYPES) {
    await it(`is a sub-component and not the subject, with -t ${projectType || "nothing"}`, async () => {
      const { bomJson } = await scan(
        { ...wpSite(), ...module },
        { projectType },
      );
      assert.strictEqual(root(bomJson).purl, WP_ROOT);
      assert.ok(
        purls(root(bomJson).components).includes("pkg:composer/acme/akismet"),
      );
      assert.ok(
        componentFor(bomJson, "pkg:generic/wordpress/plugin/akismet@5.3"),
      );
      assert.deepStrictEqual(dependsOn(bomJson, "pkg:composer/acme/akismet"), [
        "pkg:composer/psr/log@1.0.0",
      ]);
    });

    await it(`is not the subject of a wp-content without core either, with -t ${projectType || "nothing"}`, async () => {
      const dir = writeTree({ ...wpContent(), ...module });
      try {
        const { bomJson } = await scan(dir, { projectType });
        assert.strictEqual(
          root(bomJson).purl,
          `pkg:generic/${basename(dir)}@latest`,
        );
        assert.ok(
          purls(root(bomJson).components).includes("pkg:composer/acme/akismet"),
        );
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  }
});

const bedrock = (akismet, core) => ({
  "composer.json": JSON.stringify({ name: "roots/bedrock" }),
  "composer.lock": lock([
    {
      name: "roots/wordpress-no-content",
      type: "wordpress-core",
      version: core,
    },
    {
      name: "wpackagist-plugin/akismet",
      type: "wordpress-plugin",
      version: akismet,
    },
    {
      name: "wpackagist-theme/astra",
      type: "wordpress-theme",
      version: "v4.6.3",
    },
  ]),
  "web/wp/wp-includes/version.php": wpVersion("6.4"),
  "web/app/plugins/akismet/akismet.php": wpPlugin("Akismet", "5.3"),
  "web/app/themes/astra/style.css": wpTheme("Astra", "4.6.3"),
});

await describe("a Composer managed WordPress site", async () => {
  const composerPurls = [
    "pkg:composer/roots/wordpress-no-content@6.4.0",
    "pkg:composer/wpackagist-plugin/akismet@5.3",
    "pkg:composer/wpackagist-theme/astra@v4.6.3",
  ];

  for (const projectType of WP_TYPES) {
    await it(`keeps the Composer components when the disk matches the lock, with -t ${projectType || "nothing"}`, async () => {
      const { bomJson } = await scan(bedrock("5.3", "6.4.0"), {
        projectType,
      });
      assert.strictEqual(root(bomJson).purl, "pkg:composer/roots/bedrock");
      assert.deepStrictEqual(genericWordPress(bomJson), []);
      for (const purl of composerPurls) {
        const component = componentFor(bomJson, purl);
        assert.ok(component, purl);
        assert.deepStrictEqual(
          propertyValues(component, "cdx:purl:proposedType"),
          [],
        );
        assert.ok(
          component.evidence.occurrences.some((o) =>
            o.location.startsWith("web/"),
          ),
          `${purl} names the directory on disk`,
        );
        assert.ok(dependsOn(bomJson, root(bomJson)["bom-ref"]).includes(purl));
      }
      assertWordPressRules(bomJson);
    });

    await it(`lists both when the versions differ, with -t ${projectType || "nothing"}`, async () => {
      const { bomJson } = await scan(bedrock("5.0", "6.3"), { projectType });
      assert.deepStrictEqual(genericWordPress(bomJson), [
        "pkg:generic/wordpress/plugin/akismet@5.3",
        "pkg:generic/wordpress/wordpress@6.4",
      ]);
      assert.ok(
        componentFor(bomJson, "pkg:composer/wpackagist-plugin/akismet@5.0"),
      );
      assertWordPressRules(bomJson);
    });
  }
});

await describe("WordPress in a root filesystem", async () => {
  const osRelease = { "etc/os-release": 'ID=debian\nVERSION_ID="13"\n' };
  const rootfs = async (files) =>
    (await scan({ ...osRelease, ...files }, {}, createRootfsBom)).bomJson;

  await it("is listed once for the copies in /usr/src and /var/www/html", async () => {
    const bomJson = await rootfs({
      ...under("usr/src/wordpress", wpSite()),
      ...under("var/www/html", wpSite()),
    });
    assert.strictEqual(root(bomJson).type, "container");
    assert.deepStrictEqual(genericWordPress(bomJson), WP_ALL);
    assert.deepStrictEqual(sources(componentFor(bomJson, WP_CORE)), [
      "usr/src/wordpress/wp-includes/version.php",
      "var/www/html/wp-includes/version.php",
    ]);
    assert.strictEqual(
      componentFor(bomJson, WP_CORE).evidence.occurrences.length,
      2,
    );
    const containerEdges = dependsOn(bomJson, root(bomJson)["bom-ref"]);
    for (const purl of WP_ALL) {
      assert.ok(containerEdges.includes(purl), purl);
    }
    assertWordPressRules(bomJson);
    assertNoPlaceholders(bomJson);
  });

  await it("is found in /var/www itself", async () => {
    const bomJson = await rootfs(under("var/www", wpSite()));
    assert.deepStrictEqual(genericWordPress(bomJson), WP_ALL);
    assert.deepStrictEqual(sources(componentFor(bomJson, WP_CORE)), [
      "var/www/wp-includes/version.php",
    ]);
    assertWordPressRules(bomJson);
    assertNoPlaceholders(bomJson);
  });

  for (const home of ["var/www/site", "var/www/html"]) {
    await it(`keeps the Composer components of a Bedrock site in /${home}`, async () => {
      const bomJson = await rootfs(
        under(home, {
          ...bedrock("5.3", "6.4.0"),
          "vendor/autoload.php": "<?php",
        }),
      );
      assert.deepStrictEqual(genericWordPress(bomJson), []);
      assert.deepStrictEqual(
        sources(
          componentFor(
            bomJson,
            "pkg:composer/roots/wordpress-no-content@6.4.0",
          ),
        ),
        [`${home}/web/wp/wp-includes/version.php`],
      );
      assertWordPressRules(bomJson);
    });
  }

  await it("does not let one site's lock take another site's plugin", async () => {
    const bomJson = await rootfs({
      ...under("var/www/html", {
        ...wpSite(),
        "composer.json": JSON.stringify({ name: "acme/site" }),
        "vendor/autoload.php": "<?php",
        "composer.lock": lock([
          {
            name: "wpackagist-plugin/akismet",
            type: "wordpress-plugin",
            version: "5.3",
          },
        ]),
      }),
      ...under("var/www/blog", wpSite()),
    });
    const generic = componentFor(
      bomJson,
      "pkg:generic/wordpress/plugin/akismet@5.3",
    );
    assert.deepStrictEqual(sources(generic), [
      "var/www/blog/wp-content/plugins/akismet/akismet.php",
    ]);
    const composer = componentFor(
      bomJson,
      "pkg:composer/wpackagist-plugin/akismet@5.3",
    );
    assert.deepStrictEqual(sources(composer), [
      "var/www/html/wp-content/plugins/akismet/akismet.php",
    ]);
    assertWordPressRules(bomJson);
  });
});

await describe("an application directly below a web root (D8)", async () => {
  const osRelease = { "etc/os-release": 'ID=debian\nVERSION_ID="13"\n' };
  for (const prefix of ["var/www/FreshRSS", "var/www", "srv/www/FreshRSS"]) {
    await it(`is found in /${prefix}`, async () => {
      const { bomJson } = await scan(
        { ...osRelease, ...under(prefix, freshrssFiles()) },
        {},
        createRootfsBom,
      );
      assertApplication(bomJson, FRESHRSS, [`${prefix}/constants.php`]);
      assert.ok(
        [
          ...purls(bomJson.components),
          ...purls(root(bomJson).components),
        ].includes("pkg:composer/freshrss.org/freshrss@1.26.1"),
      );
      assertNoPlaceholders(bomJson);
    });
  }
});
