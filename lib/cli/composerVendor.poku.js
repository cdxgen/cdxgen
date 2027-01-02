/**
 * Composer packages read from a vendor directory's composer/installed.json.
 */
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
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

describe("createPHPBom() locks in an image", () => {
  const locked = JSON.stringify({
    packages: [
      pkg("acme/used", "1.0.0", { require: { "acme/gone": "^1" } }),
      pkg("acme/gone", "1.0.0"),
      pkg("acme/meta", "1.0.0", { type: "metapackage" }),
    ],
    "packages-dev": [
      pkg("acme/tests", "2.0.0"),
      pkg("acme/dev-meta", "2.0.0", { type: "metapackage" }),
      pkg("../../etc", "1.0.0"),
    ],
  });
  const scan = (files, projectType = ["oci"]) =>
    withProject({ "app/composer.lock": locked, ...files }, (dir) => {
      const bom = createPHPBom(dir, { ...OPTIONS, projectType });
      return {
        names: (bom.bomJson?.components || [])
          .map(({ group, name }) => `${group}/${name}`)
          .filter((name) => name.startsWith("acme/"))
          .sort(),
        edges: dependsOn(bom, "pkg:composer/acme/used@1.0.0"),
      };
    });

  it("lists nothing from a lock that nobody installed", () => {
    assert.deepStrictEqual(scan({}).names, []);
    // Another project in the image has one of the packages.
    assert.deepStrictEqual(
      scan({
        "other/vendor/composer/installed.json": installed([
          pkg("acme/tests", "9.0.0"),
        ]),
      }).names,
      ["acme/tests"],
    );
  });

  it("follows the installed.json, also with another vendor directory", () => {
    const record = installed([pkg("Acme/used", "1.0.0")]);
    for (const files of [
      { "app/vendor/composer/installed.json": record },
      { "app/3rdparty/composer/installed.json": record },
      {
        "app/composer.json": '{"config":{"vendor-dir":"lib/php"}}',
        "app/lib/php/composer/installed.json": record,
      },
    ]) {
      const { names, edges } = scan(files);
      assert.deepStrictEqual(names, ["acme/used"], Object.keys(files)[0]);
      assert.ok(!edges?.length);
    }
  });

  it("looks at the directories where there is no installed.json", () => {
    assert.deepStrictEqual(
      scan({
        "app/vendor/acme/used/a.php": "<?php",
        "app/vendor/acme/tests/a.php": "<?php",
      }).names,
      ["acme/meta", "acme/tests", "acme/used"],
    );
  });

  it("lists an extension of another system when its project was installed", () => {
    const lock = {
      "app/composer.lock": JSON.stringify({
        packages: [
          pkg("acme/installers", "1.0.0", { type: "composer-installer" }),
          pkg("acme/extension", "1.0.0", { type: "mediawiki-extension" }),
        ],
      }),
    };
    // A lock in the tests of a program
    assert.deepStrictEqual(scan(lock).names, []);
    assert.deepStrictEqual(
      scan({ ...lock, "app/vendor/acme/installers/a.php": "<?php" }).names,
      ["acme/extension", "acme/installers"],
    );
  });

  it("lists the whole lock of a project", () => {
    assert.strictEqual(scan({}, ["php"]).names.length, 5);
  });
});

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
          // The ledger writes a path below the home directory as `~/...`, so
          // only the part inside the project is compared.
          const unreadable = getLedgerEvents().filter(
            (e) => e.remediationId === "php.composer.installed-unreadable",
          );
          assert.strictEqual(unreadable.length, 1);
          assert.ok(
            unreadable[0].path
              .replaceAll("\\", "/")
              .endsWith("/b/vendor/composer/installed.json"),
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

describe("createPHPBom() Composer projects that install into their own directory", () => {
  const mailer = pkg("symfony/mailer", "6.4.31");
  const MAILER = "pkg:composer/symfony/mailer@6.4.31";
  const LOCKED = "pkg:composer/acme/locked@1.0.0";
  const manifest = (vendorDir, extra = {}) =>
    JSON.stringify({
      name: "acme/3rdparty",
      config: { "vendor-dir": vendorDir },
      ...extra,
    });
  const outer = {
    "composer.json": JSON.stringify({ name: "acme/app" }),
    "composer.lock": lock([pkg("acme/locked", "1.0.0")]),
  };
  // Below `at`: the project, a development lock of the library, and a sloppy
  // library that claims to install into its own directory too.
  const inner = (at, { vendorDir = ".", withLock = true } = {}) => ({
    [`${at}composer.json`]: manifest(vendorDir),
    ...(withLock ? { [`${at}composer.lock`]: lock([mailer]) } : {}),
    [`${at}composer/installed.json`]: installed([mailer]),
    [`${at}symfony/mailer/composer.lock`]: lock([pkg("acme/dev-tool", "1")]),
    [`${at}symfony/mailer/composer.json`]: manifest("."),
    [`${at}symfony/mailer/composer/installed.json`]: installed([
      pkg("acme/nested", "1.0.0"),
    ]),
    [`${at}symfony/mailer/vendor/composer/installed.json`]: installed([
      pkg("acme/private", "1.0.0"),
    ]),
  });
  const expectPurls = (files, expected, options = {}) =>
    withProject(files, (dir) => {
      assert.deepStrictEqual(
        purls(createPHPBom(dir, { ...OPTIONS, ...options })),
        expected,
      );
    });

  it("reads its lock and installed.json below a locked project", () => {
    for (const vendorDir of [".", "", "./"]) {
      for (const withLock of [true, false]) {
        expectPurls(
          { ...outer, ...inner("3rdparty/", { vendorDir, withLock }) },
          [LOCKED, MAILER],
        );
      }
    }
    withProject(outer, (dir) => {
      const files = inner("3rdparty/", {
        vendorDir: `${join(dir, "3rdparty")}/`,
      });
      for (const [file, content] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, file)), { recursive: true });
        writeFileSync(join(dir, file), content);
      }
      assert.deepStrictEqual(purls(createPHPBom(dir, OPTIONS)), [
        LOCKED,
        MAILER,
      ]);
    });
    // Two levels down, and in an exploded image layer.
    const deep = { ...outer, ...inner("apps/files/") };
    expectPurls(deep, [LOCKED, MAILER]);
    withProject(deep, (dir) => {
      assert.deepStrictEqual(
        purls(createPHPBom(dir, { ...OPTIONS, allLayersExplodedDir: dir })),
        [LOCKED, MAILER],
      );
    });
  });

  it("keeps the module and its direct dependency in the tree", () => {
    const files = { ...outer, ...inner("3rdparty/") };
    files["3rdparty/composer.json"] = manifest(".", {
      require: { "symfony/mailer": "^6.4" },
    });
    withProject(files, (dir) => {
      const bomData = createPHPBom(dir, OPTIONS);
      assert.deepStrictEqual(
        bomData.bomJson.metadata.component.components.map((c) => c.purl),
        ["pkg:composer/acme/3rdparty"],
      );
      assert.deepStrictEqual(dependsOn(bomData, "pkg:composer/acme/3rdparty"), [
        MAILER,
      ]);
      assert.ok(
        dependsOn(bomData, "pkg:composer/acme/app").includes(
          "pkg:composer/acme/3rdparty",
        ),
      );
    });
  });

  it("reads one shipped without a readable composer.json", () => {
    for (const content of [undefined, "{not json"]) {
      const files = { ...outer, ...inner("3rdparty/") };
      delete files["3rdparty/composer.json"];
      if (content) {
        files["3rdparty/composer.json"] = content;
      }
      expectPurls(files, [LOCKED, MAILER]);
    }
  });

  it("prefers its lock to installed.json, and survives damaged files", () => {
    const stale = installed([pkg("acme/stale", "0.1.0")]);
    for (const content of [stale, "{not json"]) {
      expectPurls(
        {
          ...outer,
          ...inner("3rdparty/"),
          "3rdparty/composer/installed.json": content,
        },
        [LOCKED, MAILER],
      );
    }
    // A damaged lock is treated as the lock of a vendor/ project is.
    expectPurls(
      { ...outer, ...inner("3rdparty/"), "3rdparty/composer.lock": "{" },
      [LOCKED],
    );
    expectPurls(
      {
        ...outer,
        ...inner("3rdparty/", { withLock: false }),
        "3rdparty/composer/installed.json": JSON.stringify([mailer]),
      },
      [LOCKED, MAILER],
    );
  });

  it("marks its development packages optional", () => {
    for (const withLock of [true, false]) {
      const files = { ...outer, ...inner("3rdparty/", { withLock }) };
      const dev = pkg("acme/dev", "1.0.0");
      files["3rdparty/composer/installed.json"] = installed(
        [mailer, dev],
        ["acme/dev"],
      );
      if (withLock) {
        files["3rdparty/composer.lock"] = JSON.stringify({
          packages: [mailer],
          "packages-dev": [dev],
        });
      }
      withProject(files, (dir) => {
        const found = createPHPBom(dir, OPTIONS).bomJson.components.find(
          (c) => c.name === "dev",
        );
        assert.strictEqual(found.scope, "optional");
      });
    }
  });

  it("reads the scanned directory, and leaves out its libraries' locks", () => {
    for (const withLock of [true, false]) {
      for (const multiProject of [true, false]) {
        expectPurls(inner("", { withLock }), [MAILER], { multiProject });
      }
    }
  });

  it("leaves out its libraries' locks without an installed.json", () => {
    const files = { ...outer, ...inner("3rdparty/") };
    delete files["3rdparty/composer/installed.json"];
    delete files["3rdparty/symfony/mailer/composer/installed.json"];
    delete files["3rdparty/symfony/mailer/vendor/composer/installed.json"];
    expectPurls(files, [LOCKED, MAILER]);
  });

  it("is a separate project for a scan that does not recurse", () => {
    for (const withLock of [true, false]) {
      const files = inner("3rdparty/", { withLock });
      withProject(files, (dir) => {
        assert.deepStrictEqual(
          purls(createPHPBom(dir, { ...OPTIONS, multiProject: false })),
          [],
        );
      });
    }
  });

  it("is not looked for inside another vendor directory", () => {
    const files = {
      ...outer,
      ...inner("3rdparty/"),
      "vendor/composer/installed.json": installed([pkg("acme/tool", "1.0.0")]),
      ...inner("vendor/acme/tool/"),
    };
    // Only the one outside vendor/ is a project.
    expectPurls(files, [LOCKED, MAILER]);
    // Also in a vendor directory with another name.
    expectPurls(
      {
        "composer.json": JSON.stringify({
          name: "acme/app",
          config: { "vendor-dir": "deps" },
        }),
        "deps/composer/installed.json": installed([pkg("acme/tool", "1.0.0")]),
        ...inner("deps/acme/tool/"),
        ...inner("3rdparty/"),
      },
      [MAILER, "pkg:composer/acme/tool@1.0.0"].sort(),
    );
  });

  it("does not take its copy for what the outer project requires", () => {
    const files = {
      "composer.json": JSON.stringify({
        name: "acme/app",
        require: { "symfony/mailer": "^7.0" },
      }),
      ...inner("3rdparty/", { withLock: false }),
    };
    withProject(files, (dir) => {
      const bomData = createPHPBom(dir, OPTIONS);
      assert.deepStrictEqual(purls(bomData), [
        "pkg:composer/symfony/mailer",
        MAILER,
      ]);
      assert.ok(!dependsOn(bomData, "pkg:composer/acme/app").includes(MAILER));
    });
  });

  it("keeps the locks of subprojects that are not its libraries", () => {
    const sub = {
      "apps/files/composer.json": JSON.stringify({ name: "acme/files" }),
      "apps/files/composer.lock": lock([pkg("acme/sub", "2.0.0")]),
    };
    for (const withLock of [true, false]) {
      expectPurls({ ...inner("", { withLock }), ...sub }, [
        "pkg:composer/acme/sub@2.0.0",
        MAILER,
      ]);
    }
  });

  it("reads nothing outside the scanned directory", () => {
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-composer-outside-"));
    try {
      const secret = pkg("acme/outside", "6.6.6");
      writeFileSync(join(outside, "composer.lock"), lock([secret]));
      writeFileSync(join(outside, "installed.json"), installed([secret]));
      writeFileSync(join(outside, "composer.json"), manifest("."));
      mkdirSync(join(outside, "composer"));
      writeFileSync(
        join(outside, "composer", "installed.json"),
        installed([secret]),
      );
      const files = {
        ...outer,
        ...inner("3rdparty/"),
        "escape/composer.json": manifest("../.."),
        "linked/composer/.keep": "",
        "sibling/composer.json": manifest("../shared"),
      };
      withProject(files, (dir) => {
        symlinkSync(outside, join(dir, "dirlink"), "junction");
        if (process.platform !== "win32") {
          for (const [from, to] of [
            ["composer.json", "linked/composer.json"],
            ["composer.lock", "linked/composer.lock"],
            ["installed.json", "linked/composer/installed.json"],
          ]) {
            symlinkSync(join(outside, from), join(dir, to));
          }
        }
        assert.deepStrictEqual(purls(createPHPBom(dir, OPTIONS)), [
          LOCKED,
          MAILER,
        ]);
      });
    } finally {
      rmSync(outside, { force: true, recursive: true });
    }
  });

  it("is found in an image scan without a project type", async () => {
    await withProject(
      {
        "var/www/composer.lock": outer["composer.lock"],
        ...inner("var/www/3rdparty/", { withLock: false }),
      },
      async (dir) => {
        const bomData = await createBom(dir, {
          allLayersExplodedDir: dir,
          installDeps: false,
          multiProject: true,
          specVersion: 1.7,
        });
        const found = purls(bomData).filter((p) => p.includes("mailer"));
        assert.deepStrictEqual(found, [MAILER]);
        assert.ok(!purls(bomData).some((p) => p.includes("acme/private")));
      },
    );
  });
});
