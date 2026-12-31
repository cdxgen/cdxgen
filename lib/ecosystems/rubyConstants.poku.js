import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { createRubyBom } from "../cli/index.js";
import {
  collectGemConstants,
  readGemConstants,
  readProjectConstants,
  scanRubyConstants,
  trackFrames,
} from "./rubyConstants.js";

// Declarations as `scope > path`
const scan = (...lines) =>
  scanRubyConstants(lines.join("\n")).map(({ scope, path, absolute }) =>
    [...scope, `${absolute ? "::" : ""}${path}`].join(" > "),
  );

async function inDirectory(run) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-ruby-constants-"));
  try {
    return await run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function writeFiles(root, files) {
  for (const [file, content] of Object.entries(files)) {
    const target = join(root, ...file.split("/"));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
}

const gem = (name, version = "1.0.0", extra = {}) => ({
  name,
  version,
  purl: `pkg:gem/${name}@${version}`,
  ...extra,
});

// The names collected for each gem of a home written from `files`
const collected = (files, gems, homes = (root) => [root]) =>
  inDirectory((root) => {
    writeFiles(root, files);
    return Object.fromEntries(
      [...collectGemConstants(gems, homes(root))].map(([component, names]) => [
        component.name,
        names,
      ]),
    );
  });

describe("scanRubyConstants()", () => {
  it("follows nesting, paths and one-line definitions", () => {
    assert.deepStrictEqual(
      scan(
        "module A; module B; class C < D; end; end; end",
        "class A::E < ::F::G",
        "  class ::H; end",
        "  module I",
        "    def run(x = {}) = x",
        "    class J; def k; end end",
        "  end",
        "end",
        "class L; end",
      ),
      [
        "A",
        "A > B",
        "A > B > C",
        "A::E",
        "A::E > ::H",
        "A::E > I",
        "A::E > I > J",
        "L",
      ],
    );
  });

  it("reads constants assigned a new class or module", () => {
    assert.deepStrictEqual(
      scan(
        "module A",
        "  B = Struct.new(:x) do",
        "    def y; end",
        "  end",
        "  C ||= Class.new(StandardError)",
        "  D =",
        "    Module.new",
        "  E = Data.define(:z)",
        '  VERSION = "1.0"',
        "  F = OtherStruct.new",
        "  G == Struct.new",
        "end",
        "H = Struct.new(:x)",
      ),
      ["A", "A > B", "A > C", "A > D", "A > E", "H"],
    );
  });

  it("skips comments, strings, heredocs, regular expressions and data", () => {
    assert.deepStrictEqual(
      scan(
        "=begin",
        "module InBlockComment; end",
        "=end",
        "# module InComment",
        "module A",
        '  X = "module InString; end #{[1].map { |v| "}#{v}" }} class Y"',
        "  Y = 'class InQuotes",
        "class StillQuoted; end'",
        "  Z = %q(module InPercent; (nested) end)",
        "  W = %w[module class end do]",
        "  R = /module InRegex; end \\/ [\"']/",
        "  foo(<<~ONE, <<-'TWO')",
        "    class InHeredoc; end",
        "  ONE",
        "    class InSecondHeredoc; end",
        "    TWO",
        '  q = ?\' ; s = :"class" ; t = { class: 1, end: 2, :module => 3 }',
        "  u = 10 / 2 ; v = u /2",
        "  class B; end",
        "end",
        "__END__",
        "module InData; end",
      ),
      ["A", "A > B"],
    );
  });

  it("keeps the scope across keywords that open no block", () => {
    assert.deepStrictEqual(
      scan(
        "module A",
        "  class << self",
        "    class Hidden; end",
        "    def class; self.class.end; end",
        "  end",
        "  def m(a) @a = a end",
        "  def n= v",
        "  end",
        "  def end?; return if @a unless @b; end",
        "  while x do y end",
        "  for i in 1..2 do; end",
        "  z = if a then b else c end",
        "  z += 1 while z < 3",
        "  begin; w; end until w",
        "  alias end class",
        "  undef begin",
        "  case q when 1 then 2 end",
        "  list.each do |e| puts e if e end",
        "  obj&.if&.end",
        "  if defined?(B)",
        "    class C; end",
        "  end",
        "  class D; end",
        "end",
        "class E; end",
      ),
      ["A", "A > C", "A > D", "E"],
    );
  });

  it("closes nothing for a closer that has no opener", () => {
    assert.deepStrictEqual(
      scan(
        "module A",
        "  ( [ ) ] } ) end",
        '  "#{ [ ) end { }',
        '  }" ',
        "end",
        "module B; end",
      ),
      // The `end` in the first line closes A, the one in the literal nothing
      ["A", "B"],
    );
  });

  it("answers an unmatched closer without looking through the frames", () => {
    let reads = 0;
    const frames = trackFrames(
      new Proxy([], {
        get(target, key, receiver) {
          reads++;
          return Reflect.get(target, key, receiver);
        },
      }),
    );
    for (let i = 0; i < 499; i++) {
      frames.push({ type: "{" });
    }
    reads = 0;
    for (let i = 0; i < 100000; i++) {
      assert.strictEqual(frames.close("block"), undefined);
    }
    assert.strictEqual(reads, 0);
  });

  it("closes the innermost frame inside the innermost literal", () => {
    const list = [];
    const frames = trackFrames(list);
    const types = () => list.map(({ type }) => type).join(" ");
    for (const type of ["block", "{", "interpolation", "(", "["]) {
      frames.push({ type });
    }
    assert.strictEqual(frames.close("block"), undefined);
    assert.strictEqual(frames.close("(").type, "(");
    assert.strictEqual(types(), "block { interpolation");
    assert.strictEqual(
      frames.close("{", "interpolation").type,
      "interpolation",
    );
    assert.strictEqual(frames.close("{", "interpolation").type, "{");
    assert.strictEqual(frames.close("{", "interpolation"), undefined);
    assert.strictEqual(frames.close("block").type, "block");
    assert.strictEqual(types(), "");
    assert.strictEqual(frames.pop(), undefined);
  });

  it("stays fast on hostile input", () => {
    const size = 1024 * 1024;
    const inputs = [
      "module A;",
      "x <<A\n",
      "<<A\n A\n",
      "a /b ",
      '"#{',
      "a %(",
      "end ",
      "A::",
      "<<'",
      "class << ",
    ].map((part) => part.repeat(Math.floor(size / part.length)));
    inputs.push("(".repeat(size / 2) + "}".repeat(size / 2));
    const started = performance.now();
    for (const input of inputs) {
      assert.ok(scanRubyConstants(input).length < 100);
    }
    assert.ok(performance.now() - started < 20000);
  });
});

describe("collectGemConstants()", () => {
  it("credits a reopened constant to the gem that defines it", async () => {
    assert.deepStrictEqual(
      await collected(
        {
          "gems/railties-1.0.0/lib/rails.rb":
            "module Rails; class Engine; end; end",
          "gems/rails-1.0.0/README.md": "",
          "gems/jbuilder-1.0.0/lib/jbuilder.rb":
            "class Jbuilder; end\nmodule Rails; module Jb; end; end",
          "gems/activesupport-1.0.0/lib/active_support.rb":
            "module ActiveSupport; end\nclass String; class X; end; end\nmodule JSON; module Gen; end; end\nmodule Digest; module UUID; end; end\nmodule Kernel; end",
          "gems/rack-1.0.0/lib/rack.rb": "module Rack; end",
          "gems/rack-attack-1.0.0/lib/rack/attack.rb":
            "module Rack; class Attack; class Store; end; end; end",
          "gems/net-ssh-1.0.0/lib/net/ssh.rb":
            "module Net; module SSH; end; end",
          "gems/one-1.0.0/lib/one.rb": "module Shared; end; module One; end",
          "gems/two-1.0.0/lib/two.rb": "module Shared; end; module Two; end",
        },
        [
          "railties",
          "rails",
          "jbuilder",
          "activesupport",
          "rack",
          "rack-attack",
          "net-ssh",
          "one",
          "two",
        ].map((name) => gem(name)),
      ),
      {
        railties: ["Rails"],
        jbuilder: ["Jbuilder", "Rails::Jb"],
        activesupport: ["ActiveSupport", "Digest::UUID"],
        rack: ["Rack"],
        "rack-attack": ["Rack::Attack"],
        "net-ssh": ["Net::SSH"],
        one: ["One"],
        two: ["Two"],
      },
    );
  });

  it("leaves a constant to the gem of its name that is not installed", async () => {
    const files = {
      "gems/rack-attack-1.0.0/lib/rack/attack.rb":
        "module Rack; class Attack; end; end",
    };
    assert.deepStrictEqual(
      await collected(files, [gem("rack-attack"), gem("rack")]),
      { "rack-attack": ["Rack::Attack"] },
    );
  });

  it("resolves a path in the enclosing module only when it is there", async () => {
    assert.deepStrictEqual(
      await collected(
        {
          "gems/a-1.0.0/lib/a.rb":
            "module A\n  class B; end\n  class B::C; end\n  class Other::D; end\nend",
        },
        [gem("a")],
      ),
      { a: ["A", "Other::D"] },
    );
  });

  it("finds gems by platform, require path, git checkout and Bundler path", async () => {
    const files = {
      "a/gems/native-1.0.0-arm64-darwin/lib/native.rb": "module Native; end",
      "a/gems/native-1.0.0-rc/lib/native.rb": "module Wrong; end",
      "a/gems/moved-1.0.0/src/moved.rb": "module Moved; end",
      "a/gems/moved-1.0.0/lib/moved.rb": "module NotLoaded; end",
      "a/specifications/moved-1.0.0.gemspec":
        'Gem::Specification.new do |s|\n  s.require_paths = ["src".freeze, "../../../outside".freeze]\nend',
      "a/outside/x.rb": "module Outside; end",
      "b/ruby/3.4.0/gems/bundled-1.0.0/lib/bundled.rb": "module Bundled; end",
      "b/ruby/3.4.0/bundler/gems/mono-0123456789ab/pkg/pkg.gemspec":
        's.require_path = "code"',
      "b/ruby/3.4.0/bundler/gems/mono-0123456789ab/pkg/code/pkg.rb":
        "module Pkg; end",
    };
    const git = gem("pkg", "1.0.0", {
      properties: [
        { name: "cdx:gem:remote", value: "https://git.example/x/mono.git" },
        {
          name: "cdx:gem:remoteRevision",
          value: "0123456789abcdef0123456789abcdef01234567",
        },
      ],
    });
    assert.deepStrictEqual(
      await collected(
        files,
        [gem("native"), gem("moved"), gem("bundled"), git, gem("../x")],
        (root) => [`${join(root, "a")}${delimiter}${join(root, "b")}`],
      ),
      {
        native: ["Native"],
        moved: ["Moved"],
        bundled: ["Bundled"],
        pkg: ["Pkg"],
      },
    );
  });

  it("does not read through links, templates, oversized or odd files", async () => {
    await inDirectory((root) => {
      writeFiles(root, {
        "outside/secret.rb": "module Secret; end",
        "home/gems/g-1.0.0/lib/g.rb": "module G; end",
        "home/gems/g-1.0.0/lib/big.rb": `module Big; end\n${"#".repeat(2 * 1024 * 1024)}`,
        "home/gems/g-1.0.0/lib/generators/templates/t.rb":
          "class CreateThings; end",
        "home/gems/g-1.0.0/lib/latin.rb": Buffer.from([
          0x23,
          0xff,
          0xfe,
          0x0a,
          ...Buffer.from("module Latin; end"),
        ]),
      });
      const lib = join(root, "home", "gems", "g-1.0.0", "lib");
      mkdirSync(join(lib, "directory.rb"));
      try {
        symlinkSync(join(root, "outside"), join(lib, "linked"), "dir");
        symlinkSync(join(root, "outside", "secret.rb"), join(lib, "s.rb"));
        symlinkSync(
          join(root, "outside"),
          join(root, "home", "gems", "linked-1.0.0"),
          "dir",
        );
      } catch {
        // Windows without the right to create links
      }
      if (process.platform !== "win32") {
        // Reading a FIFO would never end
        execFileSync("mkfifo", [join(lib, "pipe.rb")]);
      }
      assert.deepStrictEqual(
        [
          ...readGemConstants({
            directory: join(root, "home", "gems", "g-1.0.0"),
            requirePaths: ["lib", "missing"],
          }).keys(),
        ].sort(),
        ["G", "Latin"],
      );
      const linked = gem("linked");
      assert.strictEqual(
        collectGemConstants([linked], [join(root, "home")]).size,
        0,
      );
    });
  });
});

it("collectGemConstants() stops at its limit for all gems together", async () => {
  await inDirectory((root) => {
    const names = ["a", "b", "c", "d"];
    const source = (name) =>
      `module ${name.toUpperCase()}; end`.padEnd(1000, "#");
    writeFiles(
      root,
      Object.fromEntries(
        names.map((name) => [
          `gems/${name}-1.0.0/lib/${name}.rb`,
          source(name),
        ]),
      ),
    );
    const gems = names.map((name) => gem(name));
    const read = (...limit) =>
      [...collectGemConstants(gems, [root], ...limit).keys()].map(
        ({ name }) => name,
      );
    assert.deepStrictEqual(read(), names);
    assert.deepStrictEqual(read(4001), names);
    // The third gem does not fit in the 500 bytes left for it
    assert.deepStrictEqual(read(2500), ["a", "b"]);
    assert.deepStrictEqual(read(2000), ["a", "b"]);
  });
});

it("readProjectConstants() leaves out tests and installed gems", async () => {
  await inDirectory((root) => {
    writeFiles(root, {
      "app/models/user.rb": "class User\n  if a then )\nend",
      "app/x.rb": "module Admin\n  class X; end\nend",
      "app/empty.rb": "1",
      "spec/support/rack.rb": "module Rack; end",
      "vendor/bundle/ruby/3.4.0/gems/a-1/lib/a.rb": "module A; end",
    });
    assert.deepStrictEqual(Object.fromEntries(readProjectConstants(root)), {
      "app/models/user.rb": ["User"],
      "app/x.rb": ["Admin", "Admin::X"],
    });
    assert.strictEqual(readProjectConstants(join(root, "none")).size, 0);
  });
});

it("a deep scan lists the constants of gems without running Ruby", async () => {
  await inDirectory(async (root) => {
    writeFiles(root, {
      "Gemfile.lock":
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0)\n    rack-attack (6.7.0)\n      rack\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack-attack\n",
      "vendor/bundle/ruby/3.4.0/gems/rack-3.1.0/lib/rack.rb":
        "module Rack; end; module Rackish; end",
    });
    const properties = async (deep) => {
      const { bomJson } = await createRubyBom(root, {
        projectType: ["ruby"],
        multiProject: true,
        installDeps: false,
        specVersion: 1.6,
        deep,
      });
      return bomJson.components
        .filter((component) => component.name.startsWith("rack"))
        .map((component) =>
          (component.properties || [])
            .filter((p) =>
              ["internal:Namespaces", "cdx:gem:namesFrom"].includes(p.name),
            )
            .map((p) => p.value)
            .sort(),
        );
    };
    assert.deepStrictEqual(await properties(true), [
      ["Rack,Rackish", "installed-files"],
      [],
    ]);
    assert.deepStrictEqual(await properties(false), [[], []]);
  });
});
