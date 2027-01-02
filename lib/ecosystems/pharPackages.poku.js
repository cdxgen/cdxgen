import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { deflateRawSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";
import { listRootfsFiles } from "../core/rootfsFiles.js";
import { collectPharPackages } from "./pharPackages.js";

const DEFLATED = 0x1000;
const BZIP2 = 0x2000;
const int32 = (value) => {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32LE(value);
  return buffer;
};
const sized = (text) =>
  Buffer.concat([int32(Buffer.byteLength(text)), Buffer.from(text)]);

function pharOf(
  files,
  { stub = "#!/usr/bin/env php\n<?php\n", flags = 0 } = {},
) {
  const stored = Object.entries(files).map(([name, text]) => [
    name,
    Buffer.byteLength(text),
    flags === DEFLATED ? deflateRawSync(text) : Buffer.from(text),
  ]);
  const body = Buffer.concat([
    int32(stored.length),
    // The version and the flags of the archive
    Buffer.from([0x11, 0, 0, 0, 0, 0]),
    sized("app.phar"),
    sized(""),
    ...stored.map(([name, size, data]) =>
      Buffer.concat([
        sized(name),
        int32(size),
        int32(0),
        int32(data.length),
        int32(0),
        int32(flags | 0o644),
        int32(0),
      ]),
    ),
  ]);
  return Buffer.concat([
    Buffer.from(`${stub}__HALT_COMPILER(); ?>\r\n`),
    int32(body.length),
    body,
    ...stored.map(([, , data]) => data),
  ]);
}

function tarOf(files) {
  const parts = Object.entries(files).map(([name, text]) => {
    const header = Buffer.alloc(512);
    header.write(name, 0);
    header.write(Buffer.byteLength(text).toString(8).padStart(11, "0"), 124);
    header.write("ustar", 257);
    const data = Buffer.alloc(Math.ceil(Buffer.byteLength(text) / 512) * 512);
    data.write(text);
    return Buffer.concat([header, data]);
  });
  return Buffer.concat([...parts, Buffer.alloc(1024)]);
}

const INSTALLED = {
  "vendor/composer/installed.json": JSON.stringify({
    packages: [
      {
        name: "symfony/console",
        version: "v5.4.55",
        license: ["MIT"],
        require: { php: ">=7.2.5", "psr/log": "^1" },
      },
      { name: "psr/log", version: "1.1.4", license: ["MIT"] },
      { name: "acme/left-out", version: "1.0.0" },
      { name: "phpunit/phpunit", version: "9.0.0" },
    ],
    "dev-package-names": ["phpunit/phpunit"],
  }),
  "vendor/composer/installed.php": `<?php return array(
    'root' => array('name' => 'composer/composer', 'pretty_version' => '2.11.4', 'install_path' => __DIR__ . '/../../'),
    'versions' => array(
        'composer/composer' => array('pretty_version' => '2.11.4', 'dev_requirement' => false),
        'psr/log' => array('pretty_version' => '1.1.4', 'dev_requirement' => false),
        'psr/log-implementation' => array('dev_requirement' => false, 'provided' => array('1.0')),
        'acme/left-out' => array('pretty_version' => '1.0.0', 'dev_requirement' => false),
    ),
);
`,
  "vendor/symfony/console/Application.php": "<?php",
  "vendor/psr/log/Psr/Log/LoggerInterface.php": "<?php",
  "src/Composer/Composer.php": "<?php",
};
const CONSOLE = "pkg:composer/symfony/console@v5.4.55";
const LOG = "pkg:composer/psr/log@1.1.4";
const COMPOSER = "pkg:composer/composer/composer@2.11.4";

async function collect(files) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-phar-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    return await collectPharPackages(root, listRootfsFiles(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
const purls = ({ components }) => components.map((c) => c.purl).sort();

describe("collectPharPackages()", () => {
  it("lists the program, its packages and their edges", async () => {
    const found = await collect({
      "usr/local/bin/composer.phar": pharOf(INSTALLED),
      // The same program without the extension, and a script that is no archive
      "usr/bin/composer": pharOf(INSTALLED),
      "usr/bin/tool": "#!/usr/bin/env php\n<?php echo 1;",
    });
    assert.deepStrictEqual(purls(found), [COMPOSER, LOG, CONSOLE]);
    const byPurl = Object.fromEntries(found.components.map((c) => [c.purl, c]));
    assert.strictEqual(byPurl[COMPOSER].type, "application");
    assert.deepStrictEqual(byPurl[CONSOLE].license, ["MIT"]);
    assert.deepStrictEqual(byPurl[CONSOLE].evidence.occurrences, [
      { location: "/usr/bin/composer" },
      { location: "/usr/local/bin/composer.phar" },
    ]);
    assert.deepStrictEqual(
      Object.fromEntries(
        found.dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]),
      ),
      { [COMPOSER]: [CONSOLE], [CONSOLE]: [LOG], [LOG]: [] },
    );
  });

  it("reads each form of an archive, and a long stub", async () => {
    for (const [form, content] of Object.entries({
      deflated: pharOf(INSTALLED, { flags: DEFLATED }),
      stub: pharOf(INSTALLED, { stub: `<?php //${"x".repeat(400_000)}\n` }),
      tar: tarOf(INSTALLED),
      zip: zipOf(INSTALLED),
    })) {
      assert.deepStrictEqual(
        purls(await collect({ "opt/app.phar": content })),
        [COMPOSER, LOG, CONSOLE],
        form,
      );
    }
  });

  it("uses installed.php when installed.json was left out", async () => {
    const { "vendor/composer/installed.json": _, ...files } = INSTALLED;
    assert.deepStrictEqual(
      purls(await collect({ "opt/phpstan.phar": pharOf(files) })),
      [COMPOSER, LOG],
    );
  });

  it("lists the packages when the program has an array for a name or version", async () => {
    for (const root of [
      "'name' => array(), 'pretty_version' => '2.11.4'",
      "'name' => 'composer/composer', 'pretty_version' => array()",
    ]) {
      const found = await collect({
        "opt/app.phar": pharOf({
          "vendor/composer/installed.php": `<?php return array('root' => array(${root}), 'versions' => array('psr/log' => array('pretty_version' => '1.1.4')));`,
          "vendor/psr/log/LoggerInterface.php": "<?php",
        }),
      });
      assert.deepStrictEqual(purls(found), [LOG], root);
    }
  });

  it("uses the lock file and the package list of PHPUnit", async () => {
    const found = await collect({
      "usr/local/bin/phpunit": pharOf({
        "manifest.txt": "phpunit/phpunit: 12.5.52\nphar-io/version: 3.2.1\n",
        "composer.lock": JSON.stringify({
          packages: [{ name: "phar-io/version", version: "3.2.1" }],
          "packages-dev": [{ name: "acme/dev", version: "1.0.0" }],
        }),
      }),
    });
    const program = "pkg:composer/phpunit/phpunit@12.5.52";
    const version = "pkg:composer/phar-io/version@3.2.1";
    assert.deepStrictEqual(purls(found), [version, program]);
    assert.deepStrictEqual(
      found.dependencies.find(({ ref }) => ref === program).dependsOn,
      [version],
    );
  });

  it("lists nothing for archives it cannot read", async () => {
    const good = pharOf(INSTALLED);
    const manifestAt = good.indexOf("?>\r\n") + 4;
    const wrongLength = Buffer.from(good);
    wrongLength.writeUInt32LE(0xffffffff, manifestAt);
    const wrongCount = Buffer.from(good);
    wrongCount.writeUInt32LE(0xffffffff, manifestAt + 4);
    for (const [name, content] of Object.entries({
      empty: "",
      stub: "<?php __HALT_COMPILER(); ?>\r\n",
      truncated: good.subarray(0, manifestAt + 40),
      wrongLength,
      wrongCount,
      bzip2: pharOf(INSTALLED, { flags: BZIP2 }),
      nothing: pharOf({ "index.php": "<?php" }),
      json: pharOf({ "vendor/composer/installed.json": "{" }),
      // The record of a package, not of the program
      nested: pharOf({
        "a/b/c/d/composer/installed.json":
          INSTALLED["vendor/composer/installed.json"],
      }),
    })) {
      assert.deepStrictEqual(
        await collect({ "opt/app.phar": content }),
        { components: [], dependencies: [] },
        name,
      );
    }
  });
});
