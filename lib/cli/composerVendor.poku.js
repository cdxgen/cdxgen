/**
 * Composer packages read from a vendor directory's composer/installed.json.
 */
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { createBom } from "./index.js";
import { createPHPBom } from "./managedBom.js";

const pluginHeader = (name, version) =>
  `<?php\n/*\nPlugin Name: ${name}\nVersion: ${version}\n*/\n`;

const pkg = (name, version, extra = {}) => ({ name, version, ...extra });

const installed = (packages, devNames = []) =>
  JSON.stringify({
    packages,
    dev: devNames.length > 0,
    "dev-package-names": devNames,
  });

const lock = (packages) => JSON.stringify({ packages, "packages-dev": [] });

const OPTIONS = {
  installDeps: false,
  multiProject: true,
  projectType: ["php"],
  specVersion: 1.7,
};

function withProject(files, run) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-composer-vendor-"));
  const cleanup = () => rmSync(dir, { force: true, recursive: true });
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), content);
  }
  let result;
  try {
    result = run(dir);
  } catch (err) {
    cleanup();
    throw err;
  }
  if (result?.then) {
    return result.finally(cleanup);
  }
  cleanup();
  return result;
}

const purls = (bomData) =>
  (bomData.bomJson?.components || []).map((c) => c.purl).sort();

const dependsOn = (bomData, ref) =>
  bomData.bomJson.dependencies.find((d) => d.ref === ref)?.dependsOn;

const PLUGIN = "wp-content/plugins/demo-forms";

describe("createPHPBom() Composer vendor directories", () => {
  it("lists installed.json packages, their edges and their scope", () => {
    withProject(
      {
        [`${PLUGIN}/demo-forms.php`]: pluginHeader("Demo Forms", "1.2.3"),
        [`${PLUGIN}/vendor/composer/installed.json`]: installed(
          [
            pkg("monolog/monolog", "3.5.0", {
              require: { "psr/log": "^3.0", php: ">=8.1" },
              license: ["MIT"],
              authors: [{ name: "Jordi", email: "j.boggiano@seld.be" }],
              autoload: { "psr-4": { "Monolog\\": "src/Monolog" } },
              dist: { url: "https://example.org/%version%.zip" },
            }),
            pkg("psr/log", "3.0.2"),
            pkg("phpunit/phpunit", "10.0.0"),
          ],
          ["phpunit/phpunit"],
        ),
      },
      (dir) => {
        const bomData = createPHPBom(dir, OPTIONS);
        assert.deepStrictEqual(
          purls(bomData).filter((p) => p.startsWith("pkg:composer/")),
          [
            "pkg:composer/monolog/monolog@3.5.0",
            "pkg:composer/phpunit/phpunit@10.0.0",
            "pkg:composer/psr/log@3.0.2",
          ],
        );
        const monolog = bomData.bomJson.components.find(
          (c) => c.name === "monolog",
        );
        assert.strictEqual(monolog.scope, "required");
        assert.strictEqual(monolog.licenses[0].license.id, "MIT");
        assert.strictEqual(monolog.authors[0].name, "Jordi");
        const source = monolog.properties.find(
          (p) => p.name === "internal:SrcFile",
        );
        // internal: properties are stripped by post-processing, not here.
        assert.ok(source.value.endsWith("installed.json"));
        assert.ok(
          [monolog.evidence.identity]
            .flat()[0]
            .methods[0].value.endsWith("installed.json"),
        );
        assert.strictEqual(
          bomData.bomJson.components.find((c) => c.name === "phpunit").scope,
          "optional",
        );
        assert.deepStrictEqual(dependsOn(bomData, monolog["bom-ref"]), [
          "pkg:composer/psr/log@3.0.2",
        ]);
        assert.deepStrictEqual(
          dependsOn(bomData, "pkg:generic/wordpress/plugin/demo-forms@1.2.3"),
          [
            "pkg:composer/monolog/monolog@3.5.0",
            "pkg:composer/phpunit/phpunit@10.0.0",
          ],
        );
      },
    );
  });

  it("reads the Composer 1 array in a vendor directory with any name", () => {
    withProject(
      {
        "composer.json": JSON.stringify({
          name: "acme/app",
          require: { "psr/log": "^1.0" },
          config: { "vendor-dir": "lib/packages" },
        }),
        "lib/packages/composer/installed.json": JSON.stringify([
          pkg("psr/log", "1.1.4"),
        ]),
      },
      (dir) => {
        const bomData = createPHPBom(dir, OPTIONS);
        assert.deepStrictEqual(purls(bomData), ["pkg:composer/psr/log@1.1.4"]);
        assert.strictEqual(
          bomData.bomJson.metadata.component.purl,
          "pkg:composer/acme/app",
        );
        assert.deepStrictEqual(dependsOn(bomData, "pkg:composer/acme/app"), [
          "pkg:composer/psr/log@1.1.4",
        ]);
        // Without multiProject only the root project's vendor is read.
        assert.deepStrictEqual(
          purls(createPHPBom(dir, { ...OPTIONS, multiProject: false })),
          ["pkg:composer/psr/log@1.1.4"],
        );
      },
    );
  });

  it("prefers the lock beside a vendor directory, one directory at a time", () => {
    withProject(
      {
        "composer.lock": lock([pkg("acme/locked", "1.0.0")]),
        "vendor/composer/installed.json": installed([
          pkg("acme/stale", "0.1.0"),
        ]),
        "plugins/a/vendor/composer/installed.json": installed([
          pkg("psr/log", "1.1.4"),
        ]),
        "plugins/b/vendor/composer/installed.json": installed([
          pkg("psr/log", "3.0.2"),
        ]),
      },
      (dir) => {
        assert.deepStrictEqual(purls(createPHPBom(dir, OPTIONS)), [
          "pkg:composer/acme/locked@1.0.0",
          "pkg:composer/psr/log@1.1.4",
          "pkg:composer/psr/log@3.0.2",
        ]);
        assert.deepStrictEqual(
          purls(createPHPBom(dir, { ...OPTIONS, exclude: ["plugins/b/**"] })),
          ["pkg:composer/acme/locked@1.0.0", "pkg:composer/psr/log@1.1.4"],
        );
      },
    );
  });

  it("leaves out the private copies an installed package bundles", () => {
    const tool = "vendor/rector/rector";
    const files = {
      "composer.json": JSON.stringify({ name: "acme/app" }),
      "vendor/composer/installed.json": installed(
        [pkg("rector/rector", "2.0.0")],
        ["rector/rector"],
      ),
      [`${tool}/composer.json`]: JSON.stringify({ name: "rector/rector" }),
      [`${tool}/vendor/composer/installed.json`]: installed([
        pkg("psr/log", "1.0.0"),
      ]),
    };
    const expected = ["pkg:composer/rector/rector@2.0.0"];
    withProject(files, (dir) => {
      assert.deepStrictEqual(purls(createPHPBom(dir, OPTIONS)), expected);
    });
    files["composer.lock"] = lock([pkg("rector/rector", "2.0.0")]);
    withProject(files, (dir) => {
      const bomData = createPHPBom(dir, OPTIONS);
      assert.deepStrictEqual(purls(bomData), expected);
      assert.strictEqual(
        bomData.bomJson.metadata.component.components,
        undefined,
      );
    });
  });

  it("keeps the other packages of a damaged installed.json", () => {
    withProject(
      {
        "a/vendor/composer/installed.json": `{"packages":[null,7,"x",{"name":["a/b"],"version":"1"},{"name":"a/array-version","version":[1]},{"name":"__proto__","version":"1"},{"name":"acme/odd","version":"1.0.0","require":["psr/log"],"autoload":{"psr-4":null},"authors":"me","keywords":"x","license":{"__proto__":1},"replace":"all","provide":{"__proto__":"1"}},{"name":"acme/str","version":"2.0.0","require":"constructor"},{"name":"constructor/constructor","version":"1.0.0","require":{"__proto__":"*","constructor":"*"}}]}`,
        "b/vendor/composer/installed.json": "{not json",
        "c/composer/installed.json": JSON.stringify({
          packages: [{ id: 1 }],
        }),
      },
      (dir) => {
        const previous = process.env.CDXGEN_INTROSPECT;
        process.env.CDXGEN_INTROSPECT = "true";
        resetLedgerEvents();
        try {
          const bomData = createPHPBom(dir, OPTIONS);
          assert.deepStrictEqual(purls(bomData), [
            "pkg:composer/acme/odd@1.0.0",
            "pkg:composer/acme/str@2.0.0",
            "pkg:composer/constructor/constructor@1.0.0",
          ]);
          // Only a package that stands in for a required name gets an edge.
          assert.deepStrictEqual(
            dependsOn(bomData, "pkg:composer/constructor/constructor@1.0.0"),
            ["pkg:composer/acme/odd@1.0.0"],
          );
          assert.deepStrictEqual(
            getLedgerEvents()
              .filter(
                (e) => e.remediationId === "php.composer.installed-unreadable",
              )
              .map((e) => relative(dir, e.path).replaceAll("\\", "/")),
            ["b/vendor/composer/installed.json"],
          );
        } finally {
          if (previous === undefined) {
            delete process.env.CDXGEN_INTROSPECT;
          } else {
            process.env.CDXGEN_INTROSPECT = previous;
          }
          resetLedgerEvents();
        }
      },
    );
  });

  it("does not repeat a plugin that the site's installed.json lists", () => {
    withProject(
      {
        "vendor/composer/installed.json": installed([
          pkg("wpackagist-plugin/demo-forms", "1.2.3"),
        ]),
        [`${PLUGIN}/demo-forms.php`]: pluginHeader("Demo Forms", "1.2.3"),
      },
      (dir) => {
        assert.deepStrictEqual(purls(createPHPBom(dir, OPTIONS)), [
          "pkg:composer/wpackagist-plugin/demo-forms@1.2.3",
        ]);
      },
    );
  });

  it("is found without a project type, and dev packages can be left out", async () => {
    await withProject(
      {
        "vendor/composer/installed.json": installed(
          [pkg("psr/log", "3.0.2"), pkg("acme/dev", "1.0.0")],
          ["acme/dev"],
        ),
      },
      async (dir) => {
        const bomData = await createBom(dir, {
          installDeps: false,
          multiProject: true,
          specVersion: 1.7,
        });
        assert.ok(purls(bomData).includes("pkg:composer/psr/log@3.0.2"));
      },
    );
  });
});

describe("createPHPBom() Composer declared names", () => {
  const manifest = JSON.stringify({
    name: "acme/app",
    config: { "vendor-dir": "lib/deps" },
  });
  const legacy = pkg("acme/legacy", "1.0.0", {
    autoload: { classmap: ["src/"] },
  });
  const declaredProperties = (bomData) =>
    bomData.bomJson.components
      .find((c) => c.name === "legacy")
      .properties.filter((p) => /DeclaredNames|namesFrom/.test(p.name))
      .map((p) => `${p.name}=${p.value}`);
  const installedNames = [
    "internal:DeclaredNames=Legacy_Thing",
    "cdx:composer:namesFrom=installed-files",
  ];

  it("reads the configured vendor directory of a lock", () => {
    withProject(
      {
        "composer.json": manifest,
        "composer.lock": lock([legacy]),
        "lib/deps/acme/legacy/src/x.php": "<?php class Legacy_Thing {}",
      },
      (dir) => {
        assert.deepStrictEqual(
          declaredProperties(createPHPBom(dir, OPTIONS)),
          installedNames,
        );
      },
    );
  });

  it("reads the packages of an installed.json without a lock", () => {
    withProject(
      {
        "vendor/composer/installed.json": installed([legacy]),
        "vendor/acme/legacy/src/x.php": "<?php class Legacy_Thing {}",
      },
      (dir) => {
        assert.deepStrictEqual(
          declaredProperties(createPHPBom(dir, OPTIONS)),
          installedNames,
        );
      },
    );
  });
});

describe("createPHPBom() composer lock generation", () => {
  const runs = async (files) => {
    const directories = [];
    const { createPHPBom: build } = await esmock("./managedBom.js", {
      "../core/fs.js": {
        safeSpawnSync: (command, args, options) => {
          if (command === "composer" && args[0] !== "--version") {
            directories.push(options.cwd);
          }
          return { status: 0, stdout: "Composer version 2.8.0", stderr: "" };
        },
      },
    });
    return withProject(files, (dir) => {
      build(dir, { ...OPTIONS, installDeps: true });
      // Nothing is written into the scanned tree by cdxgen itself.
      assert.ok(!existsSync(join(dir, "composer.lock")));
      return directories
        .map((d) => relative(dir, d).replaceAll("\\", "/"))
        .sort();
    });
  };
  const manifest = (name, extra = {}) =>
    JSON.stringify({ name, require: { "psr/log": "^3.0" }, ...extra });

  it("runs only for projects with neither a lock nor installed packages", async () => {
    assert.deepStrictEqual(
      await runs({
        "locked/composer.json": manifest("acme/locked"),
        "locked/composer.lock": lock([pkg("acme/path-repo", "1.0.0")]),
        "locked/nested/composer.json": manifest("acme/nested"),
        "path-repo/composer.json": manifest("acme/path-repo"),
        "installed/composer.json": manifest("acme/installed"),
        "installed/vendor/composer/installed.json": installed([
          pkg("psr/log", "3.0.2"),
        ]),
        "installed/vendor/psr/log/composer.json": manifest("psr/log"),
        "stripped/vendor/acme/x/composer.json": manifest("acme/x"),
        "custom/composer.json": manifest("acme/custom", {
          config: { "vendor-dir": "deps" },
        }),
        "custom/deps/composer/installed.json": installed([
          pkg("psr/log", "3.0.2"),
        ]),
        "custom/deps/psr/log/composer.json": manifest("psr/log"),
        "unlocked/composer.json": manifest("acme/unlocked"),
      }),
      ["unlocked"],
    );
  });
});
