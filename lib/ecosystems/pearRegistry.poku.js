import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { listRootfsFiles } from "../core/rootfsFiles.js";
import {
  collectPearPackages,
  findUnnamedPhpExtensions,
} from "./pearRegistry.js";

// What PHP's serialize() writes for strings and arrays
const serialize = (value) =>
  typeof value === "object"
    ? `a:${Object.keys(value).length}:{${Object.entries(value)
        .map(([key, item]) => serialize(key) + serialize(item))
        .join("")}}`
    : `s:${Buffer.byteLength(value)}:"${value}";`;

const entry = (name, release, extra = {}) =>
  serialize({
    name,
    channel: "pear.php.net",
    summary: `${name} package`,
    version: { release, api: "1.0" },
    license: { attribs: { uri: "http://example.com" }, _content: "PHP-3.01" },
    ...extra,
  });

function collect(files) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-pear-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    return collectPearPackages(root, listRootfsFiles(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("collectPearPackages()", () => {
  it("lists the packages of a registry and what they require", () => {
    const { components, dependencies } = collect({
      "usr/lib/php/.registry/pear.reg": entry("PEAR", "1.10.18", {
        dependencies: {
          required: {
            package: [
              { name: "archive_tar", channel: "pear.php.net" },
              { name: "XML_Util", channel: "pear.php.net" },
              { name: "Missing", channel: "pear.php.net" },
            ],
          },
          optional: { package: { name: "redis", channel: "pecl.php.net" } },
        },
      }),
      "usr/lib/php/.registry/archive_tar.reg": entry("Archive_Tar", "1.6.0", {
        dependencies: {
          required: { package: { name: "PEAR", channel: "pear.php.net" } },
        },
      }),
      // Version 1.0 of package.xml, in the older form of the registry
      "usr/lib/php/.registry/xml_util.reg": serialize({
        package: "XML_Util",
        version: "1.4.5",
        release_license: "BSD-3-Clause",
      }),
      "usr/lib/php/.registry/.channel.pecl.php.net/redis.reg": entry(
        "redis",
        "6.3.0",
        { channel: "pecl.php.net" },
      ),
      // Another installation does not resolve the first one's requirements
      "opt/php/.registry/missing.reg": entry("Missing", "1.0.0"),
      // The list of channels is no package
      "usr/lib/php/.channels/pear.php.net.reg": entry("Channel", "1.0"),
    });
    const ref = (name) => `pkg:generic/pear.php.net/${name}`;
    assert.deepStrictEqual(components.map((c) => c.purl).sort(), [
      ref("Archive_Tar@1.6.0"),
      ref("Missing@1.0.0"),
      ref("PEAR@1.10.18"),
      ref("XML_Util@1.4.5"),
      "pkg:generic/pecl.php.net/redis@6.3.0",
    ]);
    const pear = components.find((c) => c.name === "PEAR");
    assert.strictEqual(pear.license, "PHP-3.01");
    assert.strictEqual(pear.description, "PEAR package");
    assert.deepStrictEqual(pear.properties, [
      {
        name: "internal:SrcFile",
        value: "/usr/lib/php/.registry/pear.reg",
      },
      { name: "cdx:purl:proposedType", value: "pear" },
    ]);
    assert.deepStrictEqual(
      dependencies.filter((row) => row.dependsOn.length),
      [
        { ref: ref("Archive_Tar@1.6.0"), dependsOn: [ref("PEAR@1.10.18")] },
        {
          ref: ref("PEAR@1.10.18"),
          dependsOn: [ref("Archive_Tar@1.6.0"), ref("XML_Util@1.4.5")],
        },
      ],
    );
  });

  it("skips a requirement whose name or channel is an array", () => {
    const { components, dependencies } = collect({
      "usr/lib/php/.registry/a.reg": entry("A", "1.0", {
        dependencies: {
          required: {
            package: [
              { name: ["B"], channel: "pear.php.net" },
              { name: "B", channel: ["pear.php.net"] },
              { name: "B" },
            ],
          },
        },
      }),
      "usr/lib/php/.registry/b.reg": entry("B", "1.0"),
    });
    assert.strictEqual(components.length, 2);
    assert.deepStrictEqual(dependencies[0].dependsOn, [
      "pkg:generic/pear.php.net/B@1.0",
    ]);
  });

  it("leaves out files that describe no package", () => {
    const at = (name) => `usr/lib/php/.registry/${name}.reg`;
    assert.deepStrictEqual(
      collect({
        [at("empty")]: "",
        [at("object")]: 'O:8:"stdClass":0:{}',
        [at("text")]: serialize("PEAR"),
        [at("noversion")]: serialize({ name: "A" }),
        [at("name")]: entry("../../etc", "1.0"),
        [at("version")]: entry("A", "1.0 \u001b[31m"),
        [at("channel")]: entry("A", "1.0", { channel: "a/b" }),
      }),
      { components: [], dependencies: [], extensions: [] },
    );
  });
});

describe("findUnnamedPhpExtensions()", () => {
  const dir = "usr/local/lib/php/extensions/no-debug-non-zts-20250925";

  it("leaves out the extensions that a registry names", () => {
    const { extensions } = collect({
      "usr/local/lib/php/.registry/.channel.pecl.php.net/redis.reg": entry(
        "redis",
        "6.3.0",
        {
          channel: "pecl.php.net",
          filelist: {
            "redis.so": { role: "ext", installed_as: `/${dir}/redis.so` },
            "redis.c": { role: "src" },
            bad: { role: "ext", installed_as: ["x"] },
            program: { role: "ext", installed_as: "/usr/bin/other" },
            text: "ext",
          },
        },
      ),
      "usr/local/lib/php/.registry/.channel.pecl.php.net/a.reg": entry(
        "a",
        "1.0",
        { channel: "pecl.php.net", filelist: "a.so" },
      ),
    });
    assert.deepStrictEqual(extensions, [`${dir}/redis.so`]);
    assert.deepStrictEqual(
      findUnnamedPhpExtensions(
        [`${dir}/apcu.so`, `${dir}/redis.so`, `${dir}/zip.so`],
        [...extensions, `/${dir}/zip.so`],
      ),
      [`${dir}/apcu.so`],
    );
  });

  it("knows the directories that PHP loads extensions from", () => {
    const found = [
      "opt/bitnami/php/lib/php/extensions/debug-zts-20230831/a.so",
      "usr/lib/php/20240924/a.so",
      "usr/lib/php84/modules/a.so",
      "usr/lib64/php/modules/a.so",
    ];
    assert.deepStrictEqual(
      findUnnamedPhpExtensions(
        [
          ...found,
          "usr/lib/php/extensions/a.so",
          "usr/lib/php/20240924/a.so.bak",
          "usr/lib/php/20240924/build/a.so",
          "usr/lib/httpd/modules/a.so",
          "srv/extensions/20240924/a.so",
        ],
        [],
      ),
      found,
    );
  });
});
