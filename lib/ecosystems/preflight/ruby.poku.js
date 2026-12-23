import { assert, describe, it } from "poku";

import "./ruby.js";
import { preflight } from "./nativeTestKit.poku.js";

const PUB = 'source "https://rubygems.org"\n';
const block = (body) =>
  `source "https://registry.corp.invalid/gems" do\n  ${body}\nend\n`;
const mirror = (url) => `---\nBUNDLE_MIRROR__ALL: "${url}"\n`;
const TRUSTED_MIRROR = "https://registry.corp.invalid/gems/";

const LOCKED = [
  "GEM",
  "  remote: https://registry.corp.invalid/gems/",
  "  specs:",
  "    cdxcanary-lib (1.0.0)",
  "",
  "DEPENDENCIES",
  "  cdxcanary-lib!",
  "",
].join("\n");

const CASES = [
  ["a public gemfile", { Gemfile: `${PUB}gem "rails", "~> 7"\n` }, "safe"],
  [
    "an internal gem outside a block",
    { Gemfile: `${PUB}gem "cdxcanary-lib"\n` },
    "unsafe",
  ],
  // Bundler asks the global source for a dependency the block source lacks.
  [
    "an internal gem in a trusted block without a lock file",
    { Gemfile: PUB + block('gem "cdxcanary-lib"') },
    "unsafe",
  ],
  [
    "an internal gem in a trusted block with a lock file",
    { Gemfile: PUB + block('gem "cdxcanary-lib"'), "Gemfile.lock": LOCKED },
    "safe",
  ],
  [
    "an internal gem with a trusted source and a lock file",
    {
      Gemfile: `${PUB}gem "cdxcanary-lib", source: "https://registry.corp.invalid/gems"\n`,
      "Gemfile.lock": LOCKED,
    },
    "safe",
  ],
  [
    "a lock file that does not list every gem",
    {
      Gemfile: `${PUB}gem "rails"\n${block('gem "cdxcanary-lib"')}`,
      "Gemfile.lock": LOCKED,
    },
    "unsafe",
  ],
  [
    "a gemspec below a path source",
    {
      Gemfile: `${PUB}gem "a", path: "vendor"\n`,
      "vendor/a/a.gemspec": 's.add_dependency "cdxcanary-lib"\n',
    },
    "unsafe",
  ],
  [
    "a git gem of the organization without a lock file",
    {
      Gemfile: `${PUB}gem "tools", git: "https://registry.corp.invalid/r/tools"\n`,
    },
    "unsafe",
  ],
  [
    "a public git gem",
    { Gemfile: `${PUB}gem "tools", github: "acme/tools"\n` },
    "safe",
  ],
  [
    "local configuration that the environment turns off",
    {
      Gemfile: `${PUB}gem "cdxcanary-lib"\n`,
      ".bundle/config": mirror(TRUSTED_MIRROR),
    },
    "safe",
  ],
  [
    "a trusted global source",
    {
      Gemfile:
        'source "https://registry.corp.invalid/gems"\ngem "cdxcanary-lib"\n',
    },
    "safe",
  ],
  [
    "several global sources",
    { Gemfile: `${PUB}source "https://registry.corp.invalid/gems"\n` },
    "unsafe",
  ],
  [
    "the usual Rails preamble",
    {
      Gemfile: `# frozen_string_literal: true\n${PUB}git_source(:github) { |repo| "https://github.com/#{repo}.git" }\nruby File.read(".ruby-version").strip\ngroup :development, :test do\n  gem "rspec", require: false,\n    platforms: %i[mri windows]\nend\n`,
    },
    "safe",
  ],
  ["a Gemfile with code", { Gemfile: `${PUB}gem ENV["NAME"]\n` }, "unsafe"],
  [
    "a Gemfile that reads another",
    { Gemfile: `${PUB}eval_gemfile "x"\n` },
    "unsafe",
  ],
  [
    "every kind of literal",
    {
      Gemfile: `${PUB}gem("rails", "~> 7.0", '>= 7.0.1', :require => false, group: [:test, :ci_only], platforms: %w[mri], opts: { a: nil, b: true, n: -1.5 })\n`,
    },
    "safe",
  ],
  [
    "a word list that runs code",
    { Gemfile: `${PUB}gem "rails", platforms: %W[#{name}]\n` },
    "unsafe",
  ],
  ["a constant", { Gemfile: `${PUB}gem "rails", Some::NAME\n` }, "unsafe"],
  ["a condition", { Gemfile: `${PUB}gem "rails" if ENV["X"]\n` }, "unsafe"],
  [
    "a gemspec that depends on an internal gem",
    {
      Gemfile: `${PUB}gemspec\n`,
      "app.gemspec": 's.add_dependency "cdxcanary-lib"\n',
    },
    "unsafe",
  ],
  [
    "a path gem that depends on an internal gem",
    {
      Gemfile: `${PUB}gem "a", path: "a"\n`,
      "a/a.gemspec": 's.add_dependency("cdxcanary-lib")\n',
    },
    "unsafe",
  ],
  [
    "a lock file that takes an internal gem from a public remote",
    {
      Gemfile: PUB + block('gem "cdxcanary-lib"'),
      "Gemfile.lock":
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    cdxcanary-lib (1.0.0)\n",
    },
    "unsafe",
  ],
  [
    "a trusted mirror of everything, whatever the Gemfile does",
    {
      Gemfile: `${PUB}gem ENV["NAME"]\n`,
      ".bundle/config": mirror(TRUSTED_MIRROR),
    },
    "safe",
  ],
  [
    "a mirror that may fall back",
    {
      Gemfile: `${PUB}gem "cdxcanary-lib"\n`,
      ".bundle/config": `${mirror(TRUSTED_MIRROR)}BUNDLE_MIRROR__ALL__FALLBACK_TIMEOUT: "1"\n`,
    },
    "unsafe",
  ],
];

describe("bundle pre-flight", () => {
  for (const [label, text] of [
    ["digits", `gem "a", ${"0".repeat(200_000)}!`],
    ["dotted numbers", `gem "a", 0.${"000.".repeat(50_000)}!`],
    ["symbols", `gem "a", :${"_nil:".repeat(50_000)}!`],
    ["joined words", `gem "a", ${"true".repeat(50_000)}!`],
    ["continued lines", `gem "a",\n${'"b",\n'.repeat(200_000)}!`],
  ]) {
    it(`refuses a long run of ${label} without delay`, () => {
      const started = performance.now();
      assert.strictEqual(
        preflight("bundle", ["install"], {
          project: { Gemfile: `${PUB}${text}\n` },
        }).verdict,
        "unsafe",
      );
      assert.ok(performance.now() - started < 5000);
    });
  }

  for (const [label, project, expected] of CASES) {
    it(label, () => {
      assert.strictEqual(
        preflight("bundle", ["install"], { project }).verdict,
        expected,
      );
    });
  }

  it("lets the application configuration win over the environment", () => {
    const { verdict } = preflight("bundle", ["install"], {
      project: {
        Gemfile: `${PUB}gem "cdxcanary-lib"\n`,
        ".bundle/config": mirror("https://rubygems.org/"),
      },
      env: { BUNDLE_MIRROR__ALL: TRUSTED_MIRROR },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("lets the environment win over the user configuration", () => {
    const { verdict } = preflight("bundle", ["install"], {
      project: { Gemfile: `${PUB}gem "cdxcanary-lib"\n` },
      home: { ".bundle/config": mirror("https://rubygems.org/") },
      env: { BUNDLE_MIRROR__ALL: TRUSTED_MIRROR },
    });
    assert.strictEqual(verdict, "safe");
  });

  it("ignores the configuration files when bundler is told to", () => {
    const { verdict } = preflight("bundle", ["install"], {
      project: {
        Gemfile: `${PUB}gem "cdxcanary-lib"\n`,
        ".bundle/config": mirror(TRUSTED_MIRROR),
      },
      env: { BUNDLE_IGNORE_CONFIG: "1" },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("turns automatic installs off for bundle exec", () => {
    const args = ["exec", "ruby", "-e", "puts 1"];
    assert.strictEqual(preflight("bundle", args).verdict, "safe");
    const auto = preflight("bundle", args, {
      env: { BUNDLE_AUTO_INSTALL: "true" },
    });
    assert.strictEqual(auto.verdict, "made-safe");
    assert.strictEqual(auto.env.BUNDLE_AUTO_INSTALL, "false");
    assert.strictEqual(preflight("bundle", ["exec", "rake"]).verdict, "unsafe");
  });
});

describe("gem pre-flight", () => {
  it("allows installing bundler and nothing internal", () => {
    for (const [args, options, expected] of [
      [["install", "bundler", "-v", "2.4.0"], {}, "safe"],
      [["install", "cdxcanary-lib"], {}, "unsafe"],
      [["install", "rails"], {}, "unsafe"],
      [["install", "rails", "--ignore-dependencies"], {}, "safe"],
      [
        [
          "install",
          "cdxcanary-lib",
          "--clear-sources",
          "-s",
          "https://registry.corp.invalid",
        ],
        {},
        "safe",
      ],
      [
        ["install", "cdxcanary-lib"],
        {
          home: {
            ".gemrc": "---\n:sources:\n- https://registry.corp.invalid/\n",
          },
        },
        "safe",
      ],
    ]) {
      assert.strictEqual(
        preflight("gem", args, options).verdict,
        expected,
        args.join(" "),
      );
    }
  });

  it("reads the gemrc that gem reads, with the arguments it adds", () => {
    const trusted = "---\n:sources:\n- https://registry.corp.invalid/\n";
    const open = "---\n:sources:\n- https://rubygems.org/\n";
    const extra = `${trusted}gem: "--source https://rubygems.org/"\n`;
    for (const home of [
      { ".gemrc": open, ".config/gem/gemrc": trusted },
      { ".gemrc": extra },
    ]) {
      assert.strictEqual(
        preflight("gem", ["install", "cdxcanary-lib"], { home }).verdict,
        "unsafe",
      );
    }
  });
});
