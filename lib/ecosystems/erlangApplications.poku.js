import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";
import {
  collectErlangApplications,
  parseErlangApp,
} from "./erlangApplications.js";

const COWBOY = `%% coding: utf-8
{application, 'cowboy', [
	{description, "Small, fast, modern HTTP server."},
	{vsn, "2.22.0"},
	{modules, ['cowboy','cowboy_app']},
	{registered, [cowboy_sup]},
	{applications, [kernel,stdlib,ranch]},
	{env, []}
]}.`;
const app = (name, version, applications = []) =>
  `{application,${name},[{vsn,"${version}"},{applications,[${applications}]}]}.\n`;

async function withRoot(files, run) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-erlang-"));
  try {
    for (const [file, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content);
    }
    await run(collectErlangApplications(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const edgesOf = ({ dependencies }, ref) =>
  dependencies.find((entry) => entry.ref === ref)?.dependsOn;

describe("parseErlangApp()", () => {
  it("reads an application resource file", () => {
    assert.deepStrictEqual(parseErlangApp(COWBOY), {
      name: "cowboy",
      version: "2.22.0",
      description: "Small, fast, modern HTTP server.",
      applications: ["kernel", "stdlib", "ranch"],
    });
  });

  it("passes over terms that only the runtime understands", () => {
    const parsed = parseErlangApp(`{application, demo, [
      {env, [{a, #{k => 1.0e-3}}, {b, $}}, {c, $\\}}, {d, 16#FF}, {e, "]}\\"]}"},
             {vsn, "9.9"}, {f, fun m:f/1}, {g, '}'}]}, % {vsn, "8.8"}
      {vsn,"1.2.3"},
      {vsn,"7.7"}]}.`);
    assert.strictEqual(parsed.version, "1.2.3");
    assert.deepStrictEqual(parsed.applications, []);
  });

  it("refuses what is no application or has no version", () => {
    for (const text of [
      "",
      "{",
      "}}}}",
      "not erlang",
      '{release, demo, [{vsn, "1"}]}.',
      "{application, demo, []}.",
      '{application, demo, [{vsn, "%VSN%"}]}.',
      "{application, demo, [{vsn, git}]}.",
      '{application, demo, [{vsn, "1.0',
    ]) {
      assert.strictEqual(parseErlangApp(text), undefined, text);
    }
  });

  it("reads hostile text in time linear in its length", () => {
    const started = Date.now();
    for (const text of [
      "{".repeat(1_000_000),
      `{application,a,[${"{vsn,".repeat(200_000)}`,
      `{application,a,[${"{vsn  ".repeat(200_000)}`,
      `{application,a,[{${" ".repeat(1_000_000)}`,
      `{application,a,[${"{},".repeat(300_000)}`,
      `{application,a,[${"%\n".repeat(500_000)}`,
      `{application,a,[${'"'.repeat(1_000_001)}`,
      `{application,a,[{description,${'"a",'.repeat(200_000)}`,
    ]) {
      assert.strictEqual(parseErlangApp(text), undefined);
    }
    assert.ok(Date.now() - started < 5000);
  });
});

describe("collectErlangApplications()", () => {
  it("gives a component only keys that the schema has", () =>
    withRoot(
      { "lib/kernel-10.2/ebin/kernel.app": app("kernel", "10.2") },
      ({ components }) => {
        assert.strictEqual(components.length, 1);
        assert.ok(!("license" in components[0]));
      },
    ));

  it("lists applications, Erlang/OTP and what they need", () =>
    withRoot(
      {
        "usr/lib/erlang/releases/27/OTP_VERSION": "27.3.4.21**\n",
        "usr/lib/erlang/lib/kernel-10.2/ebin/kernel.app": app("kernel", "10.2"),
        "usr/lib/erlang/lib/stdlib-6.2/ebin/stdlib.app": app("stdlib", "6.2", [
          "kernel",
        ]),
        // Not compiled, and no part of the installation
        "usr/lib/erlang/lib/kernel-10.2/examples/src/uds.app": app("uds", "1"),
        "plugins/cowboy-2.22.0/ebin/cowboy.app": COWBOY,
        "plugins/ranch-2.5.0/ebin/ranch.app": app("ranch", "2.5.0"),
        "other/ranch-1.8.0/ebin/ranch.app": app("ranch", "1.8.0"),
        "other/plug/ebin/plug.app": app("plug", "1.0.0", ["cowboy", "gone"]),
        // The runtime does not load a file with the name of another one.
        "plugins/x/ebin/renamed.app": app("x", "1.0.0"),
        "plugins/y/ebin/y.app": "broken",
      },
      (found) => {
        assert.deepStrictEqual(
          found.components.map(({ type, purl }) => [type, purl]),
          [
            ["library", "pkg:otp/plug@1.0.0"],
            ["library", "pkg:otp/ranch@1.8.0"],
            ["library", "pkg:otp/cowboy@2.22.0"],
            ["library", "pkg:otp/ranch@2.5.0"],
            ["library", "pkg:otp/kernel@10.2"],
            ["library", "pkg:otp/stdlib@6.2"],
            ["platform", "pkg:generic/erlang@27.3.4.21"],
          ],
        );
        assert.deepStrictEqual(edgesOf(found, "pkg:otp/cowboy@2.22.0"), [
          "pkg:otp/kernel@10.2",
          "pkg:otp/ranch@2.5.0",
          "pkg:otp/stdlib@6.2",
        ]);
        assert.deepStrictEqual(edgesOf(found, "pkg:otp/plug@1.0.0"), [
          "pkg:otp/cowboy@2.22.0",
        ]);
        assert.deepStrictEqual(edgesOf(found, "pkg:generic/erlang@27.3.4.21"), [
          "pkg:otp/kernel@10.2",
          "pkg:otp/stdlib@6.2",
        ]);
        const erlang = found.components.at(-1);
        assert.strictEqual(
          erlang.cpe,
          "cpe:2.3:a:erlang:erlang\\/otp:27.3.4.21:*:*:*:*:*:*:*",
        );
        assert.deepStrictEqual(found.components[2].evidence.occurrences, [
          { location: "/plugins/cowboy-2.22.0/ebin/cowboy.app" },
        ]);
      },
    ));

  it("guesses no dependency between several versions", () =>
    withRoot(
      {
        "a/ranch/ebin/ranch.app": app("ranch", "1.8.0"),
        "b/ranch/ebin/ranch.app": app("ranch", "2.5.0"),
        "c/plug/ebin/plug.app": app("plug", "1.0.0", ["ranch"]),
      },
      (found) => {
        assert.deepStrictEqual(edgesOf(found, "pkg:otp/plug@1.0.0"), []);
      },
    ));

  it("uses the hex type only with the metadata of the Hex package", () => {
    const metadata = (version) =>
      `{<<"app">>,<<"ranch">>}.\n{<<"name">>,<<"ranch_hex">>}.\n{<<"version">>,<<"${version}">>}.\n`;
    return withRoot(
      {
        "lib/ranch/ebin/ranch.app": app("ranch", "2.5.0"),
        "lib/ranch/hex_metadata.config": metadata("2.5.0"),
        "old/ranch/ebin/ranch.app": app("ranch", "1.0.0"),
        "old/ranch/hex_metadata.config": metadata("1.0.1"),
      },
      (found) => {
        assert.deepStrictEqual(
          found.components.map(({ purl }) => purl),
          ["pkg:hex/ranch_hex@2.5.0", "pkg:otp/ranch@1.0.0"],
        );
      },
    );
  });

  it("reads the applications in .ez archives", () =>
    withRoot(
      {
        "plugins/cowboy-2.22.0.ez": zipOf({
          "cowboy-2.22.0/ebin/cowboy.app": COWBOY,
          "cowboy-2.22.0/priv/other.app": app("other", "1.0.0"),
        }),
        "plugins/ranch-2.5.0.ez": zipOf({
          "ranch-2.5.0/ebin/ranch.app": app("ranch", "2.5.0"),
        }),
        "plugins/broken.ez": "no archive",
      },
      (found) => {
        assert.deepStrictEqual(
          found.components.map(({ purl }) => purl),
          ["pkg:otp/cowboy@2.22.0", "pkg:otp/ranch@2.5.0"],
        );
        assert.deepStrictEqual(found.components[0].evidence.occurrences, [
          { location: "/plugins/cowboy-2.22.0.ez" },
        ]);
        assert.deepStrictEqual(edgesOf(found, "pkg:otp/cowboy@2.22.0"), [
          "pkg:otp/ranch@2.5.0",
        ]);
      },
    ));

  it("lists the applications in escripts once, with every place", () => {
    const escript = Buffer.concat([
      Buffer.from("#!/usr/bin/env escript\n%%! -escript main demo -hidden\n"),
      zipOf({
        "elixir/ebin/elixir.app": app("elixir", "1.18.4", ["kernel"]),
        "demo/ebin/demo.app": app("demo", "4.4.2", ["elixir"]),
        "demo/ebin/demo.beam": "FOR1",
        "demo/ebin/other.app": app("renamed", "1.0.0"),
        "broken/ebin/broken.app": "broken",
        "large/ebin/large.app": app("large", "1.0.0").padEnd(1024 * 1024 + 1),
      }),
    ]);
    return withRoot(
      {
        "usr/lib/demo/escript/democtl": escript,
        "usr/lib/demo/escript/demo-plugins": escript,
        "usr/local/bin/rebar3": escript,
        "opt/elixir/ebin/elixir.app": app("elixir", "1.17.0"),
        // No escript, an escript of source text, and a damaged one
        "usr/local/bin/tool": escript.subarray(23),
        "usr/local/bin/source": "#!/usr/bin/env escript\nmain(_) -> ok.\n",
        "usr/local/bin/damaged": escript.subarray(0, escript.length - 9),
      },
      (found) => {
        const places = [
          "/usr/lib/demo/escript/demo-plugins",
          "/usr/lib/demo/escript/democtl",
          "/usr/local/bin/rebar3",
        ].map((location) => ({ location }));
        assert.deepStrictEqual(
          found.components.map(({ purl, evidence }) => [
            purl,
            evidence.occurrences,
          ]),
          [
            [
              "pkg:otp/elixir@1.17.0",
              [{ location: "/opt/elixir/ebin/elixir.app" }],
            ],
            ["pkg:otp/elixir@1.18.4", places],
            ["pkg:otp/demo@4.4.2", places],
          ],
        );
        assert.deepStrictEqual(edgesOf(found, "pkg:otp/demo@4.4.2"), [
          "pkg:otp/elixir@1.18.4",
        ]);
      },
    );
  });
});
