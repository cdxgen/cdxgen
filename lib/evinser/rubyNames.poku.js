import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { attributeCallsites, initFromSbom } from "./evinser.js";
import { recordGemNamesFrom } from "./rubyNames.js";

const component = (
  name,
  { version = "1.0.0", namespaces, properties } = {},
) => ({
  name,
  purl: `pkg:gem/${name}@${version}`,
  evidence: { identity: [{ field: "purl", confidence: 1 }] },
  properties: [
    ...(namespaces ? [{ name: "internal:Namespaces", value: namespaces }] : []),
    ...(properties || []),
  ],
});

const RUBY = { name: "ruby", purl: "pkg:generic/ruby@3.4.1" };

// The names of the components each module is credited to, and the counts
async function credit(
  components,
  modules,
  { declared = [], records, projectDir = "app-without-sources" } = {},
) {
  const bom = [RUBY, ...components];
  const { purlImportsMap } = initFromSbom(bom, "ruby");
  const purlLocationMap = {};
  const gemNamesFrom = {};
  const list =
    records ||
    modules.map((module) => (typeof module === "string" ? { module } : module));
  const stats = await attributeCallsites(
    {
      callsites: list.map((record, i) => ({
        file: "app/a.rb",
        line: i + 1,
        col: 0,
        ...record,
      })),
    },
    "ruby",
    bom,
    purlImportsMap,
    purlLocationMap,
    {},
    undefined,
    projectDir,
    {},
    {
      gemNamesFrom,
      userDefinedTypesMap: Object.fromEntries(
        declared.map((name) => [`app/a.rb:<main>.${name}`, true]),
      ),
    },
  );
  const credited = list.map((_, i) =>
    Object.entries(purlLocationMap)
      .filter(([, keys]) => keys.has(`app/a.rb:${i + 1}:0`))
      .map(([purl]) => purl.replace(/^pkg:(gem|generic)\//, "").split("@")[0])
      .sort()
      .join("+"),
  );
  return { credited, stats, gemNamesFrom };
}

describe("Ruby callsites without installed gems", () => {
  it("matches the name of a gem without case and separators", async () => {
    const { credited, stats, gemNamesFrom } = await credit(
      [
        "aasm",
        "rack",
        "rack-mini-profiler",
        "actionpack",
        "railties",
        "rails",
        "sentry-ruby",
        "sentry-rails",
        "turbo-rails",
        "constructor",
      ].map((name) => component(name)),
      [
        "AASM",
        "Rack::ETag",
        "Rack::MiniProfiler",
        "::Rack",
        "RackAttack",
        "ActionController::Base",
        "ActionDispatch::Http",
        "Rails::Application",
        "Sentry",
        "Sentry::Rails::Job",
        "Turbo::StreamsChannel",
        "Unknown",
      ],
    );
    assert.deepStrictEqual(credited, [
      "aasm",
      "rack",
      "rack-mini-profiler",
      "rack",
      "",
      "actionpack",
      "actionpack",
      // railties defines Rails; the rails gem has no code
      "railties",
      "sentry-ruby",
      "sentry-rails",
      "turbo-rails",
      "",
    ]);
    assert.strictEqual(stats.byEcosystem, 10);
    assert.strictEqual(stats.byConvention, 7);
    assert.strictEqual(stats.unattributed, 2);
    assert.deepStrictEqual(
      [...gemNamesFrom["pkg:gem/railties@1.0.0"]],
      ["known-modules"],
    );
    assert.deepStrictEqual(
      [...gemNamesFrom["pkg:gem/aasm@1.0.0"]],
      ["naming-convention"],
    );
  });

  it("leaves a constant two gems stand for unattributed", async () => {
    const { credited } = await credit(
      [component("foo_bar"), component("foobar"), component("foo-bar")],
      ["Foo::Bar::X", "FooBar", "Foobar", "FOOBAR"],
    );
    assert.deepStrictEqual(credited, ["foo-bar", "foo_bar", "foobar", ""]);
  });

  it("does not guess for a constant the project declares", async () => {
    const { credited } = await credit(
      [component("balance"), component("faraday"), component("activesupport")],
      [
        "Balance::Trend",
        "Faraday::Patch::X",
        "Faraday::Connection",
        "ActiveSupport::Concern",
      ],
      { declared: ["Balance", "Faraday.Patch", "ActiveSupport"] },
    );
    assert.deepStrictEqual(credited, ["", "", "faraday", "activesupport"]);
  });

  it("does not guess for a constant in a file atom did not list", async () => {
    const projectDir = mkdtempSync(join(tmpdir(), "cdxgen-ruby-names-"));
    try {
      mkdirSync(join(projectDir, "app"));
      for (const [file, text] of Object.entries({
        "user.rb": "class User\n  if a then )\nend",
        "order.rb": "module Admin\n  class Order; end\nend",
        // Opened as one path, so Ruby does not look for constants in Provider
        "stripe.rb": "class Provider::Stripe; end",
        // The file of the records
        "a.rb": "module Admin\n  class X; end\nend\nclass Provider::Y; end",
      })) {
        writeFileSync(join(projectDir, "app", file), text);
      }
      const { credited } = await credit(
        ["user", "order", "stripe", "ledger"].map((name) => component(name)),
        ["User", "Order::Line", "Stripe::Customer", "Ledger"],
        { projectDir },
      );
      assert.deepStrictEqual(credited, ["", "", "stripe", "ledger"]);
      const { credited: facts } = await credit(
        [component("user", { namespaces: "User" })],
        ["User"],
        { projectDir },
      );
      assert.deepStrictEqual(facts, ["user"]);
    } finally {
      rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it("prefers atom's purl and the constants read from the gem", async () => {
    const { credited, stats, gemNamesFrom } = await credit(
      [
        component("rack", { namespaces: "Rack" }),
        component("stripe"),
        // Its constants are known, so its name is not used
        component("ruby-vips", { namespaces: "Vips" }),
      ],
      [
        { module: "Rack::X", purl: "pkg:gem/stripe@1.0.0" },
        "Rack::X",
        "Vips::Image",
        "RubyVips::Y",
        // Collected names are compared as written
        "RACK",
      ],
    );
    assert.deepStrictEqual(credited, ["stripe", "rack", "ruby-vips", "", ""]);
    assert.strictEqual(stats.byPurl, 1);
    assert.strictEqual(stats.byConvention, 0);
    assert.strictEqual(gemNamesFrom["pkg:gem/stripe@1.0.0"], undefined);
  });

  it("credits a runtime library to the gem that replaces it", async () => {
    const builtin = (module) => ({ module, builtin: true });
    const modules = [
      "Date::Error",
      "JSON",
      "URI::MailTo::EMAIL_REGEXP",
      "YAML",
      "Time",
      "String",
      "OpenSSL::Cipher",
      "constructor",
    ].map(builtin);
    const gems = ["date", "json", "uri", "psych", "time", "string"];
    const { credited, stats } = await credit(
      gems.map((name) => component(name)),
      modules,
    );
    assert.deepStrictEqual(credited, [
      "date",
      "json",
      "uri",
      "psych",
      "ruby",
      "ruby",
      "ruby",
      "ruby",
    ]);
    assert.strictEqual(stats.byEcosystem, 4);
    assert.strictEqual(stats.byConvention, 0);
    assert.strictEqual(stats.byRuntime, 4);
    // The gems that come with the Ruby installation are the runtime
    const { credited: defaults } = await credit(
      gems.map((name) =>
        component(name, {
          properties: [{ name: "cdx:gem:defaultGem", value: "true" }],
        }),
      ),
      modules,
    );
    assert.deepStrictEqual([...new Set(defaults)], ["ruby"]);
  });

  it("ignores case only for Ruby", async () => {
    const purlLocationMap = {};
    await attributeCallsites(
      { callsites: [{ file: "a.py", line: 1, col: 0, module: "Requests" }] },
      "python",
      [{ name: "requests", purl: "pkg:pypi/requests@1" }],
      { "pkg:pypi/requests@1": ["requests"] },
      purlLocationMap,
      {},
      undefined,
      ".",
    );
    assert.deepStrictEqual(purlLocationMap, {});
  });
});

it("recordGemNamesFrom adds to the sources of an earlier run", () => {
  const gem = component("rack");
  recordGemNamesFrom(gem, undefined);
  assert.deepStrictEqual(gem.properties, []);
  recordGemNamesFrom(gem, new Set(["naming-convention"]));
  recordGemNamesFrom(gem, new Set(["installed-files", "naming-convention"]));
  assert.deepStrictEqual(gem.properties, [
    { name: "cdx:gem:namesFrom", value: "installed-files,naming-convention" },
  ]);
});
