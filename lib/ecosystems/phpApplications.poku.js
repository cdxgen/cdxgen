import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createApplicationComponent } from "./phpApplicationFiles.js";
import {
  applyPhpApplications,
  detectPhpApplications,
} from "./phpApplications.js";

const PHP = "<?php\n";

function detect(files) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-phpdetect-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      const target = join(root, ...file.split("/"));
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, content);
    }
    return detectPhpApplications(root, {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const purls = (files) => detect(files).map((app) => app.purl);

await describe("detectPhpApplications()", async () => {
  const rows = [
    [
      "freshrss",
      {
        "constants.php": `${PHP}const FRESHRSS_MIN_PHP_VERSION = '8.1.0';\nconst FRESHRSS_VERSION = '1.26.1';\n`,
      },
      "pkg:github/freshrss/freshrss@1.26.1",
    ],
    [
      "nextcloud",
      {
        "version.php": `${PHP}$OC_VersionString = '34.0.0';\n$vendor = 'nextcloud';\n`,
      },
      "pkg:github/nextcloud/server@34.0.0",
    ],
    [
      "owncloud",
      {
        "version.php": `${PHP}$OC_VersionString = "11.1.0";\n$vendor = "owncloud";\n`,
      },
      "pkg:github/owncloud/core@11.1.0",
    ],
    [
      "matomo",
      {
        "core/Version.php": `${PHP}namespace Piwik;\nfinal class Version\n{\n    public const VERSION = '5.14.5-alpha';\n}\n`,
      },
      "pkg:github/matomo-org/matomo@5.14.5-alpha",
    ],
    [
      "mediawiki",
      {
        "includes/Defines.php": `${PHP}define( 'MW_VERSION', '1.48.0-alpha' );\n`,
      },
      "pkg:github/wikimedia/mediawiki@1.48.0-alpha",
    ],
    [
      "roundcube",
      {
        "program/include/iniset.php": `${PHP}define('RCMAIL_VERSION', '1.8-git');\n`,
      },
      "pkg:github/roundcube/roundcubemail@1.8-git",
    ],
    [
      "bookstack",
      {
        version: "v26.12.1\n",
        "composer.json": '{"name":"bookstackapp/bookstack"}',
      },
      "pkg:github/bookstackapp/bookstack@26.12.1",
    ],
  ];
  for (const [name, files, purl] of rows) {
    await it(`reads the version of ${name}`, () => {
      const [app, ...rest] = detect(files);
      assert.strictEqual(app.name, name);
      assert.strictEqual(app.purl, purl);
      assert.strictEqual(app.component["bom-ref"], purl);
      assert.strictEqual(rest.length, 0);
    });
  }

  await it("reads the define() of older FreshRSS releases", () => {
    assert.deepStrictEqual(
      purls({
        "constants.php": `${PHP}define('FRESHRSS_VERSION', '1.15.3');\n`,
      }),
      ["pkg:github/freshrss/freshrss@1.15.3"],
    );
  });

  await it("reads $wgVersion of MediaWiki before 1.35 from a large file", () => {
    assert.deepStrictEqual(
      purls({
        "includes/DefaultSettings.php": `${PHP}/** docs */\n$wgVersion = '1.31.0';\n//${"x".repeat(100000)}\n`,
      }),
      ["pkg:github/wikimedia/mediawiki@1.31.0"],
    );
    assert.deepStrictEqual(
      purls({
        "includes/Defines.php": `${PHP}define( 'MW_VERSION', '1.35.0' );\n`,
        "includes/DefaultSettings.php": `${PHP}$wgVersion = MW_VERSION;\n`,
      }),
      ["pkg:github/wikimedia/mediawiki@1.35.0"],
    );
  });

  await it("joins a pre-release written after a space to its version", () => {
    for (const [declared, version] of [
      ["36.0.0 dev", "36.0.0-dev"],
      ["32.0.0 RC3", "32.0.0-RC3"],
      ["30.0.0 beta 1", "30.0.0-beta1"],
    ]) {
      assert.deepStrictEqual(
        purls({
          "version.php": `${PHP}$OC_VersionString = '${declared}';\n$vendor = 'nextcloud';\n`,
        }),
        [`pkg:github/nextcloud/server@${version}`],
      );
    }
  });

  await it("trims the space Roundcube 1.3.0 leaves after its version", () => {
    assert.deepStrictEqual(
      purls({
        "program/include/iniset.php": `${PHP}define('RCMAIL_VERSION', '1.3.0 ');\n`,
      }),
      ["pkg:github/roundcube/roundcubemail@1.3.0"],
    );
  });

  await it("skips commented lines and reads CRLF files", () => {
    assert.deepStrictEqual(
      purls({
        "constants.php": [
          "<?php",
          "// const FRESHRSS_VERSION = '0.1';",
          "# const FRESHRSS_VERSION = '0.2';",
          "/*",
          "const FRESHRSS_VERSION = '0.3';",
          " */",
          'const FRESHRSS_VERSION = "1.26.1";',
          "",
        ].join("\r\n"),
      }),
      ["pkg:github/freshrss/freshrss@1.26.1"],
    );
  });

  await it("gives no application for text that is not a version", () => {
    for (const value of ["<b>1</b>", "v1.2", "1 2", `1${"0".repeat(64)}`]) {
      assert.deepStrictEqual(
        detect({
          "constants.php": `${PHP}const FRESHRSS_VERSION = '${value}';\n`,
        }),
        [],
      );
    }
  });

  await it("does not read a file over 64 KB", () => {
    assert.deepStrictEqual(
      detect({
        "constants.php": `${PHP}const FRESHRSS_VERSION = '1.26.1';\n//${"x".repeat(65536)}\n`,
      }),
      [],
    );
  });

  await it("ignores a version.php of neither Nextcloud nor ownCloud", () => {
    assert.deepStrictEqual(
      detect({
        "version.php": `${PHP}$OC_VersionString = '1.0';\n$vendor = 'acme';\n`,
      }),
      [],
    );
  });

  await it("reads Matomo beside the composer.json of its Piwik releases", () => {
    const [app] = detect({
      "core/Version.php": `${PHP}namespace Piwik;\nconst VERSION = '3.11.0';\n`,
      "composer.json": '{"name":"piwik/piwik"}',
    });
    assert.strictEqual(app.purl, "pkg:github/matomo-org/matomo@3.11.0");
    assert.ok(app.manifestNames.composer.includes("piwik/piwik"));
  });

  await it("needs the Piwik namespace for Matomo and the composer.json name for BookStack", () => {
    assert.deepStrictEqual(
      detect({
        "core/Version.php": `${PHP}namespace Acme;\nconst VERSION = '1.0';\n`,
        version: "v1.0",
        "composer.json": '{"name":"acme/thing"}',
      }),
      [],
    );
  });
});

await describe("a version inside a comment opened at the end of a code line", async () => {
  await it("is not read", () => {
    const freshrss = `${PHP}$a = 1; /* earlier:\nconst FRESHRSS_VERSION = '0.9.0';\n*/ $b = '/*';\nconst FRESHRSS_VERSION = '1.26.1'; // current\n`;
    assert.deepStrictEqual(purls({ "constants.php": freshrss }), [
      "pkg:github/freshrss/freshrss@1.26.1",
    ]);
  });
});

await describe("applyPhpApplications()", async () => {
  await it("adds evidence to a listed component an entry is the same as", () => {
    const listed = {
      purl: "pkg:composer/wpackagist-plugin/akismet@5.3",
      "bom-ref": "pkg:composer/wpackagist-plugin/akismet@5.3",
    };
    const entry = createApplicationComponent({
      purl: "pkg:generic/wordpress/plugin/akismet@5.3",
      name: "akismet",
      type: "library",
      versionSource: "wp-content/plugins/akismet/akismet.php",
    });
    const { components, dependencies } = applyPhpApplications(
      [{ components: [{ ...entry, sameAs: [listed.purl] }] }],
      { components: [listed], parentComponent: { "bom-ref": "root" } },
      { specVersion: 1.7 },
      { scanPath: ".", addComponents: true },
    );
    assert.strictEqual(components.length, 1);
    assert.deepStrictEqual(components[0].evidence.occurrences, [
      { location: "wp-content/plugins/akismet/akismet.php" },
    ]);
    assert.deepStrictEqual(dependencies, [
      { ref: "root", dependsOn: [listed["bom-ref"]] },
    ]);
  });
});
