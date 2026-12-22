import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import {
  detectWordPressApplication,
  findWordPressDirectories,
  MAX_WORDPRESS_DIRECTORIES,
  readWordPressCoreVersion,
  readWordPressHeader,
} from "./wordpress.js";

const isWindows = process.platform === "win32";

function writeTree(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const file = join(root, ...name.split("/"));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
  }
}

function withTree(files, fn) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-wordpress-"));
  try {
    writeTree(root, files);
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const versionFile = (version) =>
  [
    "<?php",
    "/**",
    " * @global string $wp_version",
    " */",
    "// $wp_version = '1.0';",
    "$wp_db_version = 56657;",
    "$tinymce_version = '49110-20201110';",
    "$required_php_version = '7.0.0';",
    `$wp_version = '${version}';`,
    "",
  ].join("\n");

const plugin = (name, version) =>
  `<?php\n/**\n * Plugin Name: ${name}\n${version ? ` * Version: ${version}\n` : ""} */\n`;

const theme = (name, version) =>
  `/*\nTheme Name: ${name}\n${version ? `Version: ${version}\n` : ""}*/\n`;

const siteFiles = (prefix = "") => ({
  [`${prefix}wp-includes/version.php`]: versionFile("6.4.2"),
  [`${prefix}wp-content/plugins/index.php`]: "<?php\n// Silence is golden.\n",
  [`${prefix}wp-content/plugins/akismet/akismet.php`]: plugin("Akismet", "5.3"),
  [`${prefix}wp-content/plugins/akismet/class.akismet.php`]: "<?php\n",
  [`${prefix}wp-content/plugins/Single.php`]: plugin("Single File", "0.1"),
  [`${prefix}wp-content/plugins/hello.php`]: plugin("Hello Dolly", "1.7.2"),
  [`${prefix}wp-content/plugins/astra/astra.php`]: plugin(
    "Astra Plugin",
    "1.0",
  ),
  [`${prefix}wp-content/mu-plugins/loader.php`]: plugin("Loader", "2.0"),
  [`${prefix}wp-content/mu-plugins/loader-dir/deep.php`]: plugin("Deep", "1"),
  [`${prefix}wp-content/themes/astra/style.css`]: theme("Astra", "4.6.3"),
});

const SITE_PURLS = [
  "pkg:generic/wordpress/wordpress@6.4.2",
  "pkg:generic/wordpress/plugin/akismet@5.3",
  "pkg:generic/wordpress/plugin/astra@1.0",
  "pkg:generic/wordpress/plugin/hello-dolly@1.7.2",
  "pkg:generic/wordpress/plugin/loader@2.0",
  "pkg:generic/wordpress/plugin/single@0.1",
  "pkg:generic/wordpress/theme/astra@4.6.3",
];

const find = (directory, rootDir = directory) =>
  detectWordPressApplication(directory, rootDir)?.components || [];

const purls = (components) => components.map((c) => c.purl);

const sortedPurls = (components) => purls(components).sort();

const property = (component, name) =>
  component.properties.filter((p) => p.name === name).map((p) => p.value);

await describe("readWordPressHeader()", async () => {
  await it("reads headers as get_file_data() does", () => {
    const cases = [
      ["<?php\r/*\r * Plugin Name: CR only\r", "CR only"],
      ["<?php // plugin name: Lower\n", "Lower"],
      [" * PLUGIN NAME: Upper */\n", "Upper"],
      ["<?php Plugin Name: Inline ?>", "Inline"],
      ["\t# @ Plugin Name:  Marked  \r\n", "Marked"],
      ["Plugin Name:\nPlugin Name: Second\n", ""],
      ["My Plugin Name: not a header\n", ""],
      ["Plugin Name : spaced\n", ""],
    ];
    for (const [text, expected] of cases) {
      assert.strictEqual(
        readWordPressHeader(text, "Plugin Name"),
        expected,
        JSON.stringify(text),
      );
    }
    assert.strictEqual(
      readWordPressHeader(" * @version 1.7.2\n", "Version"),
      "",
    );
  });
});

await describe("readWordPressCoreVersion()", async () => {
  await it("reads only $wp_version and rejects odd values", () => {
    assert.strictEqual(
      readWordPressCoreVersion(versionFile("6.4.2-src")),
      "6.4.2-src",
    );
    assert.strictEqual(
      readWordPressCoreVersion('<?php\r\n$wp_version="6.5";\r\n'),
      "6.5",
    );
    for (const value of ["<b>6.4</b>", "v6.4", "6.4 beta", "1".repeat(65)]) {
      assert.strictEqual(
        readWordPressCoreVersion(versionFile(value)),
        undefined,
        value,
      );
    }
  });
});

await describe("detectWordPressApplication()", async () => {
  await it("finds core, plugins and themes of a site", () => {
    withTree(siteFiles(), (root) => {
      const application = detectWordPressApplication(root, root);
      const { components } = application;
      assert.strictEqual(
        application.rootComponent.purl,
        "pkg:generic/wordpress@6.4.2",
      );
      assert.deepStrictEqual(sortedPurls(components), [...SITE_PURLS].sort());
      for (const component of components) {
        assert.strictEqual(component["bom-ref"], component.purl);
        assert.deepStrictEqual(property(component, "cdx:purl:proposedType"), [
          "wordpress",
        ]);
        assert.ok(!component["bom-ref"].includes("%2F"));
      }
      const byPurl = Object.fromEntries(components.map((c) => [c.purl, c]));
      const core = byPurl["pkg:generic/wordpress/wordpress@6.4.2"];
      assert.deepStrictEqual(
        [core.group, core.name, core.version, core.type],
        ["wordpress", "wordpress", "6.4.2", "application"],
      );
      assert.deepStrictEqual(property(core, "cdx:php:appVersionSource"), [
        "wp-includes/version.php",
      ]);
      const akismet = byPurl["pkg:generic/wordpress/plugin/akismet@5.3"];
      assert.deepStrictEqual(
        [akismet.group, akismet.name, akismet.type, akismet.description],
        ["wordpress/plugin", "akismet", "library", "Akismet"],
      );
      assert.deepStrictEqual(property(akismet, "cdx:php:appVersionSource"), [
        "wp-content/plugins/akismet/akismet.php",
      ]);
      assert.strictEqual(
        akismet.evidence.identity[0].methods[0].value,
        "wp-content/plugins/akismet/akismet.php",
      );
      assert.ok(akismet.sameAs.includes("pkg:composer/wp-plugin/akismet@5.3"));
      assert.ok(
        core.sameAs.includes("pkg:composer/johnpbloch/wordpress-core@v6.4.2"),
      );
      assert.strictEqual(
        byPurl["pkg:generic/wordpress/theme/astra@4.6.3"].group,
        "wordpress/theme",
      );
    });
  });

  await it("prefers <slug>.php, then the first file by name", () => {
    withTree(
      {
        "wp-content/plugins/named/aaa.php": plugin("Other", "9.0"),
        "wp-content/plugins/named/named.php": plugin("Named", "1.0"),
        "wp-content/plugins/unnamed/zeta.php": plugin("Zeta", "2.0"),
        "wp-content/plugins/unnamed/beta.php": plugin("Beta", "3.0"),
        "wp-content/plugins/unnamed/alpha.php": "<?php\n",
      },
      (root) => {
        assert.deepStrictEqual(sortedPurls(find(root)), [
          "pkg:generic/wordpress/plugin/named@1.0",
          "pkg:generic/wordpress/plugin/unnamed@3.0",
        ]);
      },
    );
  });

  await it("lists an installed plugin without a usable version", () => {
    withTree(
      {
        "wp-includes/version.php": versionFile("<script>"),
        "wp-content/plugins/bare/bare.php": plugin("Bare"),
        "wp-content/plugins/odd/odd.php": plugin("Odd", "<b>1</b>"),
        "wp-content/plugins/late/late.php": `<?php\n/* Plugin Name: Late\n${" ".repeat(9000)}\nVersion: 1.0 */\n`,
        "wp-content/plugins/big/big.php": `${plugin("Big", "1.2")}${"x".repeat(100000)}`,
        "wp-content/plugins/noheader/noheader.php": "<?php\n// @version 1.0\n",
        "wp-content/plugins/bad slug/a.php": plugin("Bad", "1"),
        "wp-content/plugins/-dash/a.php": plugin("Dash", "1"),
        "wp-content/plugins/wp-config.php": plugin("Secret", "1"),
        "wp-content/themes/plain/style.css": "body {}\n",
      },
      (root) => {
        const components = find(root);
        assert.deepStrictEqual(sortedPurls(components), [
          "pkg:generic/wordpress/plugin/bare",
          "pkg:generic/wordpress/plugin/big@1.2",
          "pkg:generic/wordpress/plugin/late",
          "pkg:generic/wordpress/plugin/odd",
        ]);
        for (const component of components) {
          if (component.name !== "big") {
            assert.strictEqual(component.version, undefined);
            assert.deepStrictEqual(
              property(component, "cdx:php:appVersionSource"),
              [],
            );
          }
        }
        assert.ok(!JSON.stringify(components).includes("<b>"));
      },
    );
  });

  await it("finds a wp-content without core, also when it is the scanned directory", () => {
    withTree(
      {
        "srv/wp-content/plugins/akismet/akismet.php": plugin("Akismet", "5.3"),
        "srv/wp-content/plugins/akismet/wp-content/plugins/nested.php": plugin(
          "Nested",
          "1",
        ),
      },
      (root) => {
        for (const scanned of ["srv", "srv/wp-content"]) {
          const application = detectWordPressApplication(
            join(root, ...scanned.split("/")),
            root,
          );
          assert.strictEqual(application.rootComponent, undefined);
          assert.deepStrictEqual(purls(application.components), [
            "pkg:generic/wordpress/plugin/akismet@5.3",
          ]);
        }
      },
    );
  });

  await it("reads a Bedrock site, and app/ only beside wp/", () => {
    withTree(
      {
        "web/wp/wp-includes/version.php": versionFile("6.5"),
        "web/app/plugins/akismet/akismet.php": plugin("Akismet", "5.3"),
        "web/app/mu-plugins/loader.php": plugin("Loader", "2.0"),
        "web/app/themes/astra/style.css": theme("Astra", "4.6.3"),
        "other/app/plugins/nope/nope.php": plugin("Nope", "1"),
      },
      (root) => {
        for (const scanned of [root, join(root, "web")]) {
          assert.deepStrictEqual(sortedPurls(find(scanned, root)), [
            "pkg:generic/wordpress/plugin/akismet@5.3",
            "pkg:generic/wordpress/plugin/loader@2.0",
            "pkg:generic/wordpress/theme/astra@4.6.3",
            "pkg:generic/wordpress/wordpress@6.5",
          ]);
        }
        assert.strictEqual(
          detectWordPressApplication(join(root, "other"), root),
          undefined,
        );
      },
    );
  });

  await it("looks two levels below an image path for a site", () => {
    withTree(
      {
        "usr/src/wordpress/wp-includes/version.php": versionFile("6.4.2"),
        "usr/lib/site/wp-content/themes/astra/style.css": theme("Astra", "1"),
        "usr/share/a/b/wp-includes/version.php": versionFile("1.0"),
        "usr/share/vendor/x/wp-includes/version.php": versionFile("1.0"),
      },
      (root) => {
        assert.deepStrictEqual(
          findWordPressDirectories(join(root, "usr"), {}).sort(),
          [
            join(root, "usr", "lib", "site"),
            join(root, "usr", "src", "wordpress"),
          ],
        );
      },
    );
  });

  await it("never reads wp-config.php or a file linked from outside", () => {
    if (isWindows) {
      return;
    }
    const outside = mkdtempSync(join(tmpdir(), "cdxgen-wordpress-outside-"));
    try {
      writeTree(outside, {
        "leak/leak.php": plugin("Leak", "1.0"),
        "version.php": versionFile("1.2.3"),
        "style.css": theme("Leak", "1.0"),
      });
      withTree(
        {
          "wp-config.php": plugin("hunter2", "1.0"),
          "wp-content/plugins/peek/.keep": "",
          "wp-content/themes/leak/.keep": "",
          "wp-includes/.keep": "",
        },
        (root) => {
          symlinkSync(
            join(root, "wp-config.php"),
            join(root, "wp-content", "plugins", "peek", "peek.php"),
          );
          symlinkSync(
            join(outside, "leak"),
            join(root, "wp-content", "plugins", "leak"),
          );
          symlinkSync(
            join(outside, "style.css"),
            join(root, "wp-content", "themes", "leak", "style.css"),
          );
          symlinkSync(
            join(outside, "version.php"),
            join(root, "wp-includes", "version.php"),
          );
          // A FIFO would block a reader that opened it.
          execFileSync("mkfifo", [
            join(root, "wp-content", "plugins", "pipe.php"),
          ]);
          assert.strictEqual(detectWordPressApplication(root, root), undefined);
        },
      );
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  await it(`reads at most ${MAX_WORDPRESS_DIRECTORIES} directories per site and records the rest`, async () => {
    const recordDegradation = sinon.stub();
    const mocked = await esmock("./wordpress.js", {
      "../core/buildLedger.js": { recordDegradation },
    });
    const root = mkdtempSync(join(tmpdir(), "cdxgen-wordpress-"));
    try {
      writeTree(root, {
        "wp-content/plugins/aaa/aaa.php": plugin("First", "1"),
        "wp-content/plugins/zzz/zzz.php": plugin("Last", "1"),
      });
      for (let i = 0; i < MAX_WORDPRESS_DIRECTORIES - 1; i++) {
        const dir = join(root, "wp-content", "plugins", `p${i}`);
        mkdirSync(dir);
        writeFileSync(join(dir, "a.php"), "");
      }
      assert.deepStrictEqual(
        purls(mocked.detectWordPressApplication(root, root).components),
        ["pkg:generic/wordpress/plugin/aaa@1"],
      );
      assert.strictEqual(recordDegradation.callCount, 1);
      assert.strictEqual(
        recordDegradation.firstCall.args[0],
        "php.wordpress.budget-exhausted",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
