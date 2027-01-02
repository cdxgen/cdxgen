// What a scan of a root file system reports for packages that several parts of
// cdxgen have to agree on. The scan runs in a child process without plugins.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";

// The script is outside the project, where Deno does not find its import map.
const DENO_ARGS = globalThis.Deno
  ? ["run", "-A", "--config", resolve("deno.json")]
  : [];
const INDEX = pathToFileURL(resolve("lib/cli/index.js")).href;

function scanRootfs(files) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-rootfs-packages-"));
  try {
    const root = join(dir, "root");
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content, {
        mode: file.includes("/bin/") ? 0o755 : 0o644,
      });
    }
    const script = join(dir, "scan.mjs");
    writeFileSync(
      script,
      `import { createBom } from ${JSON.stringify(INDEX)};
const bom = await createBom(${JSON.stringify(root)}, ${JSON.stringify({
        projectType: ["rootfs"],
        multiProject: true,
        installDeps: false,
        specVersion: 1.7,
      })});
console.log("@@" + JSON.stringify(bom.bomJson));
`,
    );
    const result = spawnSync(process.execPath, [...DENO_ARGS, script], {
      cwd: process.cwd(),
      encoding: "utf-8",
      env: { ...process.env, CDXGEN_PLUGINS_DIR: join(dir, "no-plugins") },
      maxBuffer: 64 * 1024 * 1024,
    });
    const line = result.stdout.split("\n").find((l) => l.startsWith("@@"));
    if (!line) {
      throw new Error(result.stderr || result.stdout);
    }
    return JSON.parse(line.slice(2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const gemspec = (name, version, dependency) => `Gem::Specification.new do |s|
  s.name = "${name}".freeze
  s.version = "${version}"
  ${dependency ? `s.add_runtime_dependency(%q<${dependency}>.freeze, [">= 1".freeze])` : ""}
end
`;

const PHP_EXTENSIONS = "php/extensions/no-debug-non-zts-20250925";
const text = (value) => `s:${value.length}:"${value}";`;
const pecl = (file) =>
  `a:4:{${text("name")}${text("redis")}${text("channel")}${text("pecl.php.net")}${text("version")}a:1:{${text("release")}${text("6.3.0")}}${text("filelist")}a:1:{${text("redis.so")}a:2:{${text("role")}${text("ext")}${text("installed_as")}${text(file)}}}}`;

describe("packages of a root file system", () => {
  const bom = scanRootfs({
    "etc/os-release": "ID=alpine\nVERSION_ID=3.22.0\n",
    "usr/lib/dotnet/templates/10.0.1/acme.templates.10.0.1.nupkg": zipOf({
      "Acme.Templates.nuspec": `<?xml version="1.0"?>
<package><metadata><id>Acme.Templates</id><version>10.0.1</version></metadata></package>`,
    }),
    "app/bundle/specifications/serverengine-2.4.0.gemspec": gemspec(
      "serverengine",
      "2.4.0",
      "logger",
    ),
    "usr/lib/ruby/gems/3.4.0/specifications/default/logger-1.6.4.gemspec":
      gemspec("logger", "1.6.4"),
    "srv/bundle/specifications/stud-0.0.23.gemspec": gemspec("stud", "0.0.23"),
    // A bundle without the test tool that its lockfile has as well
    "srv/Gemfile.lock": `PATH
  remote: core
  specs:
    core (9.6.0-java)
      stud (~> 0.0.19)

GEM
  remote: https://rubygems.org/
  specs:
    rspec (3.13.2)
    stud (0.0.23)

DEPENDENCIES
  core!
  rspec

BUNDLED WITH
   2.7.2
`,
    "srv/core/core.gemspec": `require "core/version"
Gem::Specification.new do |s|
  s.name = "core"
  s.version = CORE_VERSION
  s.platform = "java"
end
`,
    "srv/bundle/gems/stud-0.0.23/pom.xml": `<project>
<modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version>
<dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.86</version></dependency></dependencies>
</project>`,
    // Manifests that an installed package was developed with
    "srv/node_modules/foo/Gemfile.lock":
      "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nDEPENDENCIES\n  rake\n",
    "srv/node_modules/foo/requirements.txt": "requests==2.0.0\n",
    "srv/node_modules/foo/go.mod":
      "module example.com/a\n\ngo 1.22\n\nrequire example.com/b v1.8.0\n",
    "srv/node_modules/foo/Cargo.lock":
      '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    "srv/node_modules/foo/composer.lock":
      '{"packages":[{"name":"psr/log","version":"1.0.0"}]}',
    "srv/node_modules/foo/a.csproj":
      '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1"/></ItemGroup></Project>',
    // A Perl built from source, with a distribution from CPAN
    "usr/local/bin/perl": "\x7fELF",
    "usr/local/lib/perl5/5.44.0/x86_64-linux/Config.pm":
      "tie %Config, 'Config', {\n    version => '5.44.0',\n};\n",
    "usr/local/lib/perl5/site_perl/5.44.0/x86_64-linux/auto/Foo/Bar/.packlist":
      "/usr/local/lib/perl5/site_perl/5.44.0/Foo/Bar.pm\n",
    "usr/local/lib/perl5/site_perl/5.44.0/Foo/Bar.pm":
      "package Foo::Bar;\nour $VERSION = '1.02';\n",
    // A Python built from source, and a package in the store of LuaRocks
    "usr/local/bin/python3.13": "\x7fELF",
    "usr/local/include/python3.13/patchlevel.h":
      '#define PY_VERSION      "3.13.18"\n',
    "usr/local/lib/luarocks/rocks-5.4/penlight/1.15.0-1/rock_manifest":
      "rock_manifest = {}\n",
    // An application without a name or a version of its own
    "usr/share/logstash/Gemfile.lock":
      "GEM\n  remote: https://rubygems.org/\n  specs:\n    stud (0.0.23)\n\nDEPENDENCIES\n  stud\n",
    "usr/share/logstash/vendor/specifications/stud-0.0.23.gemspec": gemspec(
      "stud",
      "0.0.23",
    ),
    // Wheels of pip for new environments, an escript, and PHP extensions
    "usr/share/python-wheels/pip-26.3.1-py3-none-any.whl": zipOf({
      "pip-26.3.1.dist-info/METADATA":
        "Metadata-Version: 2.1\nName: pip\nVersion: 26.3.1\n\n",
      "pip/_vendor/vendor.txt": "urllib3==2.8.0\nremoved==1.0\n",
      "pip/_vendor/urllib3/__init__.py": "",
    }),
    "usr/local/bin/democtl": Buffer.concat([
      Buffer.from("#!/usr/bin/env escript\n%%!\n"),
      zipOf({
        "demo/ebin/demo.app": '{application,demo,[{vsn,"4.4.2"}]}.\n',
      }),
    ]),
    [`usr/lib/${PHP_EXTENSIONS}/apcu.so`]: "apcu",
    [`usr/local/lib/${PHP_EXTENSIONS}/apcu.so`]: "apcu",
    [`usr/lib/${PHP_EXTENSIONS}/redis.so`]: "redis",
    [`usr/local/lib/${PHP_EXTENSIONS}/redis.so`]: "redis",
    "usr/lib/php/.registry/.channel.pecl.php.net/redis.reg": pecl(
      `/usr/lib/${PHP_EXTENSIONS}/redis.so`,
    ),
    "usr/local/lib/php/.registry/.channel.pecl.php.net/redis.reg": pecl(
      `/usr/local/lib/${PHP_EXTENSIONS}/redis.so`,
    ),
    "usr/share/php/.registry/xml_util.reg":
      'a:3:{s:4:"name";s:8:"XML_Util";s:7:"version";a:1:{s:7:"release";s:5:"1.4.5";}s:7:"license";s:12:"BSD-3-Clause";}',
  });
  const refs = bom.components.map((component) => component["bom-ref"]);
  const dependsOn = (ref) =>
    bom.dependencies.find((row) => row.ref === ref)?.dependsOn;

  it("lists runtimes that were built from source and packages of stores", () => {
    const python = "pkg:generic/python@3.13.18";
    assert.ok(refs.includes(python));
    assert.ok(refs.includes("pkg:luarocks/penlight@1.15.0-1"));
  });

  it("does not take a scanned directory for a package", () => {
    assert.ok(!refs.some((ref) => ref.endsWith("@latest")), refs.join("\n"));
    assert.ok(refs.includes("pkg:nuget/Acme.Templates@10.0.1"));
    assert.deepStrictEqual(
      refs.filter((ref) => ref.startsWith("pkg:nuget/")),
      ["pkg:nuget/Acme.Templates@10.0.1"],
    );
    const known = new Set([...refs, bom.metadata.component["bom-ref"]]);
    for (const row of bom.dependencies) {
      for (const ref of [row.ref, ...(row.dependsOn || [])]) {
        assert.ok(known.has(ref), ref);
      }
    }
  });

  it("links a gem to one that another directory holds", () => {
    assert.deepStrictEqual(dependsOn("pkg:gem/serverengine@2.4.0"), [
      "pkg:gem/logger@1.6.4",
    ]);
  });

  it("lists the gems of a lockfile that are installed or in the project", () => {
    assert.deepStrictEqual(
      refs.filter((ref) => ref.startsWith("pkg:gem/")).sort(),
      [
        "pkg:gem/core@9.6.0?platform=java",
        "pkg:gem/logger@1.6.4",
        "pkg:gem/serverengine@2.4.0",
        "pkg:gem/stud@0.0.23",
      ],
    );
  });

  it("does not read the manifests inside installed packages", () => {
    assert.deepStrictEqual(
      refs.filter((ref) =>
        /^pkg:(?:maven|pypi|golang|cargo|composer)\/|Newtonsoft/.test(ref),
      ),
      // These two are in a wheel.
      ["pkg:pypi/pip@26.3.1", "pkg:pypi/urllib3@2.8.0"],
    );
  });

  it("lists what the archives of other package systems hold", () => {
    assert.ok(refs.includes("pkg:otp/demo@4.4.2"));
  });

  it("lists PHP extensions without a name as files, each once", () => {
    const found = bom.components.filter(({ name }) => name.endsWith(".so"));
    assert.deepStrictEqual(found.map((component) => component.purl).sort(), [
      `pkg:generic/apcu.so#usr/lib/${PHP_EXTENSIONS}/apcu.so`,
      `pkg:generic/apcu.so#usr/local/lib/${PHP_EXTENSIONS}/apcu.so`,
    ]);
    for (const component of found) {
      assert.strictEqual(component.type, "file");
      assert.strictEqual(component.version, undefined);
      assert.deepStrictEqual(
        component.hashes.map(({ alg }) => alg),
        ["MD5", "SHA-1", "SHA-256"],
      );
    }
    assert.strictEqual(
      refs.filter((ref) => ref === "pkg:generic/pecl.php.net/redis@6.3.0")
        .length,
      1,
    );
  });

  it("names an unpackaged Perl and what CPAN installed for it", () => {
    const find = (ref) => bom.components.find((c) => c["bom-ref"] === ref);
    assert.strictEqual(
      find("pkg:cpan/Foo-Bar@1.02").purl,
      "pkg:cpan/Foo-Bar@1.02",
    );
    // Windows has no executable bit, by which the interpreter is found
    if (process.platform !== "win32") {
      const ref = "pkg:generic/perl@5.44.0";
      assert.strictEqual(
        find(ref).cpe,
        "cpe:2.3:a:perl:perl:5.44.0:*:*:*:*:*:*:*",
      );
      assert.ok(bom.dependencies.some((row) => row.dependsOn?.includes(ref)));
    }
  });

  it("describes a PEAR package as any other component", () => {
    const component = bom.components.find(({ name }) => name === "XML_Util");
    assert.strictEqual(
      component.purl,
      "pkg:generic/pear.php.net/XML_Util@1.4.5",
    );
    assert.strictEqual(component.licenses[0].license.id, "BSD-3-Clause");
    assert.ok(
      component.properties.some(
        ({ name, value }) =>
          name === "cdx:purl:proposedType" && value === "pear",
      ),
    );
  });
});
