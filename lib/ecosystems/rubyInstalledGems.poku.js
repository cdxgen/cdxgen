import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  installedGemHome,
  keepInstalledGems,
  linkInstalledGems,
  listInstalledGems,
  parseGemfileLockData,
  parseGemspecDeclaredDependencies,
  parseGemspecRuntimeDependencies,
  satisfiesRubyRequirements,
} from "./rubyutils.js";

describe("Gem::Requirement matching", () => {
  // The expected values are what Gem::Requirement#satisfied_by? answers
  const CASES = [
    ["1.0", "1.0.0", true],
    ["1.0.0", "= 1", true],
    ["1.a", "= 1.0.a", true],
    ["1.0.1", "!= 1.0.1", false],
    ["1.0.1", "> 1.0", true],
    ["1.0", "< 1.0", false],
    ["1.0", "<= 1.0.0", true],
    ["1.9", "~> 1", true],
    ["2.0", "~> 1", false],
    ["1.2.4", "~> 1.2.3", true],
    ["1.3", "~> 1.2.3", false],
    ["1.2", "~> 1.2.3", false],
    ["1.0.0", "~> 1.0.a", true],
    ["1.0.b", "~> 1.0.a", true],
    ["2.0.0.pre", "~> 1.0", false],
    ["2.0.0.pre", "< 2.0.0", true],
    ["1.0.0.pre10", "> 1.0.0.pre2", true],
    ["1.0.0.rc1", "> 1.0.0.beta", true],
    ["1.0.0.rc1", "< 1.0.0", true],
    ["1.0-rc1", "= 1.0.pre.rc1", true],
    ["1.01", "= 1.1", true],
    ["0.a", ">= 0", false],
  ];

  it("orders versions as Gem::Version does", () => {
    for (const [version, requirement, expected] of CASES) {
      assert.strictEqual(
        satisfiesRubyRequirements(version, [requirement]),
        expected,
        `${version} ${requirement}`,
      );
    }
    assert.strictEqual(
      satisfiesRubyRequirements("1.5", [">= 1", "< 2", "!= 1.4"]),
      true,
    );
    assert.strictEqual(satisfiesRubyRequirements("0.a", []), false);
  });

  it("answers nothing for what it cannot read", () => {
    for (const [version, requirement] of [
      ["1.0", "=> 1.0"],
      ["1.0", "== 1.0"],
      ["1.0", ">= 1, < 2"],
      ["1.0", "~> 1."],
      ["1a", ">= 0"],
      [undefined, ">= 0"],
      ["10000000000000001", "= 10000000000000000"],
    ]) {
      assert.strictEqual(
        satisfiesRubyRequirements(version, [requirement]),
        undefined,
        `${version} ${requirement}`,
      );
    }
  });
});

describe("runtime dependencies of an installed gemspec", () => {
  it("reads what RubyGems writes", () => {
    assert.deepStrictEqual(
      parseGemspecRuntimeDependencies(
        [
          '  s.add_runtime_dependency(%q<a>.freeze, ["= 1.0.0".freeze])',
          '  s.add_runtime_dependency(%q<b>.freeze, [">= 1".freeze, "< 3".freeze])',
          '  s.add_runtime_dependency(%q<c>.freeze, [">= 0".freeze])',
          '  s.add_development_dependency(%q<d>.freeze, [">= 0".freeze])',
          "  s.add_dependency 'e', '~> 1.0', '!= 1.1'",
          '  s.add_dependency("f")',
          '  s.add_runtime_dependency(%q<g>, Gem::Requirement.new([">= 2"])) # old',
        ].join("\n"),
      ),
      [
        { name: "a", requirements: ["= 1.0.0"] },
        { name: "b", requirements: [">= 1", "< 3"] },
        { name: "c", requirements: [">= 0"] },
        { name: "e", requirements: ["~> 1.0", "!= 1.1"] },
        { name: "f", requirements: [] },
        { name: "g", requirements: [">= 2"] },
      ],
    );
  });

  it("does not take a development dependency from the branches for old RubyGems", () => {
    const gemspec = `
  if s.respond_to? :specification_version then
    s.specification_version = 4
    if Gem::Version.new(Gem::VERSION) >= Gem::Version.new('1.2.0') then
      s.add_runtime_dependency(%q<a>, ["~> 1.0"])
      s.add_development_dependency(%q<dev>, [">= 0"])
      s.add_runtime_dependency(%q<both>, [">= 1"])
      s.add_development_dependency(%q<both>, [">= 2"])
    else
      s.add_dependency(%q<a>, ["~> 1.0"])
      s.add_dependency(%q<dev>, [">= 0"])
      s.add_dependency(%q<both>, [">= 1"])
    end
  else
    s.add_dependency(%q<a>, ["~> 1.0"])
    s.add_dependency(%q<dev>, [">= 0"])
  end
`;
    assert.deepStrictEqual(parseGemspecRuntimeDependencies(gemspec), [
      { name: "a", requirements: ["~> 1.0"] },
      { name: "both", requirements: [">= 1"] },
    ]);
  });

  it("marks a requirement that is not made of string literals", () => {
    for (const args of [
      '"a", VERSION',
      '"a", ">= #{v}"',
      '"a",',
      '"a", ["1", OTHER]',
      '"a", ["1",',
      '"a" + suffix',
      '"a", "1" if RUBY_PLATFORM',
      `"a", [${'"1", '.repeat(100)}]`,
    ]) {
      const [dependency] = parseGemspecRuntimeDependencies(
        `  s.add_dependency ${args}`,
      );
      assert.strictEqual(dependency.requirements, undefined, args);
    }
  });

  it("ignores a declaration quoted inside another statement", () => {
    assert.deepStrictEqual(
      parseGemspecRuntimeDependencies(
        "  s.description = \"call s.add_dependency 'a'\"\n  # s.add_dependency 'b'",
      ),
      [],
    );
  });

  it("reads hostile lines", () => {
    const dependencies = parseGemspecRuntimeDependencies(
      [
        `s.add_dependency "a"${".freeze".repeat(200000)}`,
        `s.add_dependency "b", [${'"1",'.repeat(200000)}`,
        `s.add_dependency "c"${" ".repeat(500000)}x`,
        `s.add_dependency "d", "1.${"1.".repeat(200000)}-"`,
        `${"s".repeat(500000)}.add_dependenc`,
      ].join("\n"),
    );
    assert.deepStrictEqual(
      dependencies.map((d) => [d.name, d.requirements?.length]),
      [
        ["a", 0],
        ["b", undefined],
        ["c", undefined],
        ["d", 1],
      ],
    );
  });

  it("is read by the declared dependencies too, arrays included", () => {
    const { components } = parseGemspecDeclaredDependencies(
      '  s.add_runtime_dependency(%q<a>.freeze, [">= 1".freeze, "< 3".freeze])',
    );
    assert.deepStrictEqual(components[0].properties, [
      { name: "cdx:gem:declaredVersionRange", value: ">= 1, < 3" },
    ]);
  });
});

describe("keepInstalledGems()", () => {
  const LOCK = `GIT
  remote: https://github.com/acme/forked.git
  revision: 0123456789abcdef0123456789abcdef01234567
  specs:
    forked (0.1.0)

PATH
  remote: engine
  specs:
    engine (9.6.0-java)
      rack (~> 3)

PATH
  remote: gone
  specs:
    gone (1.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    json (2.9.1)
    nokogiri (1.18.0-aarch64-linux-gnu)
    nokogiri (1.18.0-aarch64-linux-musl)
    nokogiri (1.18.0-arm-linux-gnu)
    nokogiri (1.18.0-arm64-darwin)
    nokogiri (1.18.0-x86_64-darwin)
    nokogiri (1.18.0-x86_64-linux)
    rack (3.1.0)
    rspec (3.13.2)
      rack (>= 1)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  engine!
  forked!
  nokogiri
  rspec
`;
  const read = async (files, installedOnly) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-image-gems-"));
    try {
      for (const file of ["app/engine/engine.gemspec", ...files]) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), "");
      }
      const lockFile = join(root, "app/Gemfile.lock");
      return keepInstalledGems(
        await parseGemfileLockData(LOCK, lockFile),
        lockFile,
        root,
        listInstalledGems(root),
        installedOnly,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const at = (name) => `usr/local/bundle/specifications/${name}.gemspec`;

  it("lists the gems of a lockfile that the image holds", async () => {
    const { locked, isInstalled } = await read([
      at("rack-3.1.0"),
      at("nokogiri-1.18.0-x86_64-linux"),
      "usr/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec",
      "usr/local/bundle/bundler/gems/forked-0123456789ab/gem/forked.gemspec",
    ]);
    assert.strictEqual(isInstalled, true);
    assert.deepStrictEqual(locked.pkgList.map((pkg) => pkg["bom-ref"]).sort(), [
      "pkg:gem/engine@9.6.0?platform=java",
      "pkg:gem/forked@0.1.0",
      "pkg:gem/json@2.9.1",
      "pkg:gem/nokogiri@1.18.0?platform=x86_64-linux",
      "pkg:gem/rack@3.1.0",
    ]);
    assert.ok(!JSON.stringify(locked.dependenciesList).includes("rspec"));
    assert.ok(locked.rootList.every((ref) => !ref.includes("rspec")));
    assert.ok(
      locked.dependenciesList.some(
        ({ ref, dependsOn }) =>
          ref.includes("engine") && dependsOn.includes("pkg:gem/rack@3.1.0"),
      ),
    );
  });

  it("links to the build of a gem that the image holds", async () => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-image-gems-"));
    try {
      const lockFile = join(root, "Gemfile.lock");
      const lock =
        "PATH\n  remote: gems/local\n  specs:\n    local (0.2.0)\n      nokogiri (~> 1.20)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.20.0)\n    nokogiri (1.20.0-arm64-darwin)\n    nokogiri (1.20.0-x86_64-linux-gnu)\n\nDEPENDENCIES\n  local!\n  nokogiri\n";
      for (const file of [
        "gems/local/local.gemspec",
        at("nokogiri-1.20.0-x86_64-linux-gnu"),
      ]) {
        mkdirSync(dirname(join(root, file)), { recursive: true });
        writeFileSync(join(root, file), "");
      }
      const { locked } = keepInstalledGems(
        await parseGemfileLockData(lock, lockFile),
        lockFile,
        root,
        listInstalledGems(root),
      );
      const installed = "pkg:gem/nokogiri@1.20.0?platform=x86_64-linux-gnu";
      assert.deepStrictEqual(
        locked.dependenciesList.find(({ ref }) => ref.includes("local"))
          .dependsOn,
        [installed],
      );
      assert.ok(locked.rootList.includes(installed));
      assert.strictEqual(locked.pkgList.length, 2);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps a lockfile whose bundle is not in the image only when asked to", async () => {
    for (const files of [
      [],
      // Ruby brings this one
      ["usr/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec"],
      // One that matches by chance
      [at("rack-3.1.0")],
      [at("rack-3.0.0"), at("rspec-3.13.1")],
    ]) {
      const { locked, isInstalled } = await read(files, false);
      assert.strictEqual(isInstalled, false);
      assert.strictEqual(locked.pkgList.length, 12);
      assert.ok((await read(files)).locked.pkgList.length <= 2);
    }
  });
});

describe("linking installed gems", () => {
  const gem = (home, name, version, dependencies, ref) => ({
    home,
    name,
    version,
    ref: ref || `${name}@${version}`,
    dependencies: Object.entries(dependencies || {}).map(
      ([dname, requirement]) => ({
        name: dname,
        requirements: [requirement],
      }),
    ),
  });
  const link = (gems) =>
    Object.fromEntries(
      linkInstalledGems(gems).map((d) => [d.ref, d.dependsOn]),
    );

  it("links only a single match in the same home", () => {
    assert.deepStrictEqual(
      link([
        gem("h", "app", "1", { one: ">= 1", two: ">= 1", other: ">= 0" }),
        gem("h", "one", "1.0"),
        gem("h", "two", "1.0"),
        gem("h", "two", "2.0"),
        gem("elsewhere", "other", "1.0"),
      ]),
      { "app@1": ["one@1.0"] },
    );
  });

  it("finds the gems that come with the interpreter after those of the home", () => {
    const ofRuby = (home, name, version, dependencies) => ({
      ...gem(home, name, version, dependencies),
      isDefault: true,
    });
    const app = gem("/app/bundle", "app", "1", {
      logger: ">= 1",
      json: ">= 2",
      uri: "~> 0.1",
      base64: ">= 0",
      other: ">= 0",
    });
    const gems = [
      app,
      gem("/app/bundle", "json", "3.3.2"),
      ofRuby("/usr/lib/ruby/gems/3.4.0", "logger", "1.6.4", { app: ">= 0" }),
      ofRuby("/usr/lib/ruby/gems/3.4.0", "json", "2.9.1"),
      ofRuby("/usr/lib/ruby/gems/3.4.0", "uri", "1.0.4"),
      // A bundled gem is in the home of the interpreter, but no default gem
      gem("/usr/lib/ruby/gems/3.4.0", "base64", "0.2.0"),
      gem("/srv/bundle", "other", "1.0"),
    ];
    const edges = { "app@1": ["base64@0.2.0", "json@3.3.2", "logger@1.6.4"] };
    assert.deepStrictEqual(link(gems), edges);
    // With a second interpreter, only the name of the home tells which is used
    gems.push(ofRuby("/opt/ruby/gems/3.3.0", "logger", "1.6.0"));
    assert.deepStrictEqual(link(gems), {
      "app@1": ["base64@0.2.0", "json@3.3.2"],
    });
    app.home = "/app/vendor/bundle/ruby/3.4.0";
    gems[1].home = app.home;
    assert.deepStrictEqual(link(gems), edges);
  });

  it("links a gem of the interpreter to the one home for it", () => {
    const irb = {
      ...gem("/jruby/gems/shared", "irb", "1", { reline: ">= 0" }),
      isDefault: true,
    };
    const gems = [irb, gem("/app/bundle/3.4.0", "reline", "0.7.0")];
    assert.deepStrictEqual(link(gems), { "irb@1": ["reline@0.7.0"] });
    // Nothing tells which of two programs runs it
    gems.push(gem("/srv/bundle/3.4.0", "other", "1.0"));
    assert.deepStrictEqual(link(gems), {});
  });

  it("skips prereleases unless the requirement names one", () => {
    const gems = (requirement) => [
      gem("h", "app", "1", { lib: requirement }),
      gem("h", "lib", "1.0"),
      gem("h", "lib", "2.0.0.rc1"),
    ];
    assert.deepStrictEqual(link(gems(">= 1")), { "app@1": ["lib@1.0"] });
    assert.deepStrictEqual(link(gems(">= 2.0.0.a")), {
      "app@1": ["lib@2.0.0.rc1"],
    });
    assert.deepStrictEqual(link(gems(">= 1.0.0.a")), {});
    assert.deepStrictEqual(link(gems("~> 2.0")), {});
  });

  it("treats platform builds of one version as two targets", () => {
    const gems = [
      gem("h", "app", "1", { nat: "= 1" }),
      gem("h", "nat", "1", {}, "nat@1?platform=x86_64-linux"),
    ];
    assert.deepStrictEqual(link(gems), {
      "app@1": ["nat@1?platform=x86_64-linux"],
    });
    assert.deepStrictEqual(
      link([...gems, gem("h", "nat", "1", {}, "nat@1?platform=arm-linux")]),
      {},
    );
    // The same gem sighted twice is one target
    assert.deepStrictEqual(link([...gems, gems[1]]), {
      "app@1": ["nat@1?platform=x86_64-linux"],
    });
  });

  it("gives no edge when a candidate has no readable version", () => {
    assert.deepStrictEqual(
      link([
        gem("h", "app", "1", { lib: ">= 0" }),
        gem("h", "lib", "1.0"),
        gem("h", "lib", undefined, {}, "lib"),
      ]),
      {},
    );
  });

  it("keeps cycles, drops self dependencies and takes any name", () => {
    assert.deepStrictEqual(
      link([
        gem("h", "constructor", "1", { toString: ">= 0" }),
        gem("h", "toString", "1", { constructor: ">= 0", __proto: ">= 0" }),
        gem("h", "self", "1", { self: ">= 0" }),
        gem("h", "self", "2"),
      ]),
      { "constructor@1": ["toString@1"], "toString@1": ["constructor@1"] },
    );
  });

  it("unites the edges of one component installed in two homes", () => {
    assert.deepStrictEqual(
      link([
        gem("a", "app", "1", { lib: ">= 1" }),
        gem("a", "lib", "1"),
        gem("b", "app", "1", { lib: ">= 1" }),
        gem("b", "lib", "2"),
      ]),
      { "app@1": ["lib@1", "lib@2"] },
    );
  });

  it("finds the gem home of an installed gemspec", () => {
    // The home is an absolute path, which starts with a drive on Windows.
    const home = resolve("/h");
    assert.strictEqual(installedGemHome("/h/specifications/a-1.gemspec"), home);
    assert.strictEqual(
      installedGemHome("/h/specifications/default/a-1.gemspec"),
      home,
    );
    assert.strictEqual(installedGemHome("/h/a.gemspec"), undefined);
    assert.strictEqual(
      installedGemHome("/h/bundler/gems/a-abc/a.gemspec"),
      undefined,
    );
  });
});
