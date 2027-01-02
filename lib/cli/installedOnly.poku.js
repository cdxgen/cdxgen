// Lock files and project files in an image tell what something was built or
// developed with. What is installed has records or files of its own.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { createBom } from "./index.js";

const gemspec = (name, version) =>
  `Gem::Specification.new do |s|\n  s.name = "${name}"\n  s.version = ${version}\nend\n`;

const PROJECTS = {
  ruby: {
    "srv/rb/Gemfile.lock":
      "GEM\n  remote: https://rubygems.org/\n  specs:\n    stud (0.0.23)\n\nDEPENDENCIES\n  stud\n\nBUNDLED WITH\n   2.5.0\n",
  },
  go: {
    "srv/go/go.mod":
      "module example.com/m\ngo 1.24\nrequire github.com/pkg/errors v0.9.1\n",
  },
  rust: {
    "srv/rs/Cargo.toml": '[package]\nname = "rsapp"\nversion = "0.1.0"\n',
    "srv/rs/Cargo.lock":
      'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
  },
  py: {
    "srv/pipenv/Pipfile.lock": '{"default":{"docutils":{"version":"==0.19"}}}',
    "srv/req/requirements.txt": "requests==2.31.0\n",
    "srv/poetry/poetry.lock":
      '[[package]]\nname = "flask"\nversion = "3.0.0"\noptional = false\npython-versions = ">=3.8"\nfiles = []\n\n[metadata]\nlock-version = "2.0"\n',
  },
  csharp: {
    "srv/net/a.csproj":
      '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1"/></ItemGroup></Project>',
    "srv/net/packages.config":
      '<packages><package id="NUnit" version="3.13.0"/></packages>',
  },
  dart: {
    "srv/dart/pubspec.lock":
      'packages:\n  http:\n    dependency: "direct main"\n    source: hosted\n    version: "1.1.0"\n',
  },
  elixir: {
    "srv/ex/mix.lock":
      '%{\n  "jason": {:hex, :jason, "1.4.0", "e855", [:mix], [], "hexpm", "79a3"},\n}\n',
  },
  haskell: {
    "srv/hs/cabal.project.freeze": "constraints: any.aeson ==2.1.0.0\n",
  },
  swift: {
    "srv/swift/Package.resolved":
      '{"pins":[{"identity":"swift-log","kind":"remoteSourceControl","location":"https://github.com/apple/swift-log.git","state":{"version":"1.5.0"}}],"version":2}',
  },
};

/** The purls of what a scan lists, without the files of the system. */
async function scan(files, projectType = ["oci"]) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-installed-only-"));
  try {
    for (const [file, text] of Object.entries({
      "etc/os-release": 'ID=debian\nVERSION_ID="13"\n',
      ...files,
    })) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), text);
    }
    const { bomJson } = await createBom(root, {
      projectType,
      multiProject: true,
      installDeps: false,
    });
    return (bomJson?.components ?? [])
      .map(({ purl }) => purl)
      .filter((purl) => purl && !purl.startsWith("pkg:generic/"))
      .sort();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("projects in an image", () => {
  it("list nothing that is not installed", async () => {
    assert.deepStrictEqual(
      await scan(Object.assign({}, ...Object.values(PROJECTS))),
      [],
    );
  });

  it("are read for the types that were asked for", async () => {
    const files = Object.assign({}, ...Object.values(PROJECTS));
    const purls = await scan(files, ["oci", "ruby", "rust", "py"]);
    for (const purl of [
      "pkg:gem/stud@0.0.23",
      "pkg:cargo/serde@1.0.0",
      "pkg:pypi/docutils@0.19",
      "pkg:pypi/flask@3.0.0",
    ]) {
      assert.ok(purls.includes(purl), `${purl} is not in ${purls.join()}`);
    }
    assert.ok(!purls.some((purl) => /^pkg:(?:golang|nuget|pub)/.test(purl)));
  });

  it("list the Go modules whose source is there", async () => {
    const vendor = "usr/lib/go/src/cmd/vendor";
    assert.deepStrictEqual(
      await scan({
        "usr/lib/go/src/cmd/go.mod":
          "module cmd\ngo 1.26\nrequire golang.org/x/arch v0.23.0\n",
        [`${vendor}/modules.txt`]:
          "# golang.org/x/arch v0.23.0\n## explicit; go 1.25\ngolang.org/x/arch/arm\n# golang.org/x/gone v0.1.0\n## explicit; go 1.25\ngolang.org/x/gone\n# ../../../../etc v0.1.0\n## explicit\n../../../../etc\n",
        [`${vendor}/golang.org/x/arch/arm/arm.go`]: "package arm\n",
      }),
      ["pkg:golang/golang.org/x/arch@v0.23.0"],
    );
  });

  it("list the installed gems, and those used from a directory", async () => {
    const store = "srv/app/vendor/bundle/ruby/3.3.0/specifications";
    assert.deepStrictEqual(
      await scan({
        "srv/app/Gemfile.lock":
          "PATH\n  remote: gems/local\n  specs:\n    local (0.2.0)\n\nPATH\n  remote: gems/gone\n  specs:\n    gone (0.3.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0)\n    rspec (3.13.0)\n\nDEPENDENCIES\n  gone!\n  local!\n  rack\n  rspec\n",
        "srv/app/gems/gone/README.md": "",
        "srv/app/gems/local/local.gemspec": gemspec("local", "Local::VERSION"),
        // How that gem is developed
        "srv/app/gems/local/Gemfile.lock":
          "PATH\n  remote: .\n  specs:\n    local (0.2.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.0)\n\nDEPENDENCIES\n  local!\n  rack\n",
        [`${store}/rack-3.1.0.gemspec`]: gemspec("rack", '"3.1.0"'),
      }),
      ["pkg:gem/local@0.2.0", "pkg:gem/rack@3.1.0"],
    );
  });
});
