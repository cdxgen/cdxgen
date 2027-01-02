import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { listRootfsFiles } from "../core/rootfsFiles.js";
import { collectLanguageStores } from "./languageStores.js";

const collect = (files) => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-stores-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(
        join(root, name),
        typeof content === "string" ? content : JSON.stringify(content),
      );
    }
    return collectLanguageStores(root, listRootfsFiles(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};
// Each component with what it depends on, and the licences of some
const graph = (files) =>
  Object.fromEntries(
    collect(files).dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]),
  );
const licenses = (files) =>
  collect(files).components.map(({ license }) => [license].flat().join());

const R_LIB = "usr/local/lib/R/site-library";
const rPackage = (name, fields = "") =>
  `Package: ${name}\nVersion: 1.2-3\n${fields}Built: R 4.6.2; ; 2026-12-01 10:00:00 UTC; unix\n`;
const ROCKS = "usr/local/lib/luarocks/rocks-5.4";
const JULIA = "root/.julia/packages";
const UUIDS = [
  "682c06a0-de6a-54ab-a142-c8b1cf79cde6",
  "69de0a69-1ddd-5017-9359-2bf0b02dc9f0",
];
const julia = (name, uuid, rest = "", version = "1.2.3") =>
  `name = "${name}"\nuuid = "${uuid}"\nversion = "${version}"\n${rest}`;
const PUB = "root/.pub-cache/hosted/pub.dev";
const GHC = "opt/ghc/lib/package.conf.d";
const haskell = (name, rest = "") =>
  `name: ${name}\nversion: 1.2.3\nid: ${name}-1.2.3-ab\nlicense: BSD-3-Clause\n${rest}`;
const SWITCH = "home/opam/.opam/5.5/.opam-switch";
const DENO = "deno-dir/npm/registry.npmjs.org";

const ROS = "opt/ros/jazzy";
const ROS_INDEX = `${ROS}/share/ament_index/resource_index/packages`;
const ros = (name, rest = "", version = "1.2.3") =>
  `<?xml version="1.0"?>\n<package format="3">\n<name>${name}</name>\n<version>${version}</version>\n${rest}</package>\n`;

describe("collectLanguageStores()", () => {
  it("lists the packages of a ROS 2 installation", () => {
    const files = {
      [`${ROS_INDEX}/rclcpp`]: "",
      [`${ROS}/share/rclcpp/package.xml`]: ros(
        "rclcpp",
        '<description>The <b>ROS</b> client\n  library.</description>\n<license>Apache License 2.0</license><license file="LICENSE">MIT</license>\n<depend>rcl</depend><exec_depend version_gte="0.2">urdfdom</exec_depend><exec_depend>python3-yaml</exec_depend>\n<build_depend>ament_cmake</build_depend><test_depend>test_msgs</test_depend>\n',
      ),
      [`${ROS}/share/rcl/package.xml`]: ros("rcl", "<license>BSD</license>"),
      // Neither of these is needed to run rclcpp.
      [`${ROS}/share/ament_cmake/package.xml`]: ros("ament_cmake"),
      [`${ROS}/share/test_msgs/package.xml`]: ros("test_msgs"),
      // Only uses CMake and is not in the index
      [`${ROS}/share/urdfdom/package.xml`]: ros("urdfdom"),
      // A package in the wrong directory, one without a version, and no XML
      [`${ROS}/share/other/package.xml`]: ros("foo"),
      [`${ROS}/share/empty/package.xml`]: ros("empty", "", ""),
      [`${ROS}/share/broken/package.xml`]: "<package><name>broken",
      // Source code
      "src/share/demo/package.xml": ros("demo"),
    };
    const purl = (name) => `pkg:generic/ros/${name}@1.2.3`;
    assert.deepEqual(graph(files), {
      [purl("ament_cmake")]: [],
      [purl("rcl")]: [],
      [purl("rclcpp")]: [purl("rcl"), purl("urdfdom")],
      [purl("test_msgs")]: [],
      [purl("urdfdom")]: [],
    });
    const found = collect(files).components.find(
      ({ name }) => name === "rclcpp",
    );
    assert.equal(found.group, "ros");
    assert.equal(found.description, "The client library.");
    assert.deepEqual(found.license, ["Apache-2.0", "MIT"]);
    assert.deepEqual(found.properties.at(-1), {
      name: "cdx:purl:proposedType",
      value: "ros",
    });
  });

  it("lists the packages of ROS 1 and of a colcon workspace", () => {
    assert.deepEqual(
      graph({
        "opt/ros/noetic/.catkin": "",
        "opt/ros/noetic/share/roscpp/package.xml": ros(
          "roscpp",
          "<run_depend>rostime</run_depend>",
        ),
        "opt/ros/noetic/share/rostime/package.xml": ros("rostime"),
        "ws/install/mine/share/colcon-core/packages/mine": "rclcpp",
        "ws/install/mine/share/mine/package.xml": ros("mine"),
      }),
      {
        "pkg:generic/ros/mine@1.2.3": [],
        "pkg:generic/ros/roscpp@1.2.3": ["pkg:generic/ros/rostime@1.2.3"],
        "pkg:generic/ros/rostime@1.2.3": [],
      },
    );
  });

  it("lists the packages of R libraries without the base packages", () => {
    const files = {
      [`${R_LIB}/httr2/DESCRIPTION`]: rPackage(
        "httr2",
        "Title: HTTP\nLicense: MIT + file LICENSE\nDepends: R (>= 4.1)\nImports: cli (>= 3.0.0), methods,\n    R6,\n\tnotInstalled\nSuggests: knitr\n",
      ),
      [`${R_LIB}/cli/DESCRIPTION`]: rPackage(
        "cli",
        "License: GPL-2 | GPL (>= 3)\n",
      ),
      [`${R_LIB}/R6/DESCRIPTION`]: rPackage("R6", "License: BSD_3_clause\n"),
      [`${R_LIB}/knitr/DESCRIPTION`]: rPackage("knitr"),
      "usr/local/lib/R/library/methods/DESCRIPTION": rPackage(
        "methods",
        "Priority: base\n",
      ),
      // The source of a package, and a package in the wrong directory
      "src/foo/DESCRIPTION": "Package: foo\nVersion: 1.0\n",
      [`${R_LIB}/other/DESCRIPTION`]: rPackage("foo"),
    };
    assert.deepStrictEqual(graph(files), {
      "pkg:cran/R6@1.2-3": [],
      "pkg:cran/cli@1.2-3": [],
      "pkg:cran/httr2@1.2-3": ["pkg:cran/R6@1.2-3", "pkg:cran/cli@1.2-3"],
      "pkg:cran/knitr@1.2-3": [],
    });
    const found = Object.fromEntries(
      collect(files).components.map(({ name, license }) => [name, license]),
    );
    assert.deepStrictEqual(found.httr2, ["MIT"]);
    assert.deepStrictEqual(found.cli, ["GPL-2.0-only", "GPL-3.0-or-later"]);
    assert.deepStrictEqual(found.R6, ["BSD-3-Clause"]);
  });

  it("lists the rocks of LuaRocks trees", () => {
    const files = {
      [`${ROCKS}/penlight/1.15.0-1/rock_manifest`]: "rock_manifest = {}\n",
      [`${ROCKS}/penlight/1.15.0-1/penlight-1.15.0-1.rockspec`]: `package = "penlight"
description = {
   summary = "Lua utility libraries",
   license = "MIT/X11",
}
dependencies = {
   "lua >= 5.1",
   "LuaFileSystem >= 1.8", -- "luasec"
   -- "luasocket",
   --[[ "luaposix",
   ]]
}
build = { "copied" }
`,
      [`${ROCKS}/luafilesystem/1.9.0-1/rock_manifest`]: "",
      ...Object.fromEntries(
        ["luasec", "luasocket", "luaposix"].map((name) => [
          `${ROCKS}/${name}/1.0-1/rock_manifest`,
          "",
        ]),
      ),
      [`${ROCKS}/luafilesystem/1.9.0-1/rock_namespace`]: "lunarmodules\n",
      // Only the source of a rock
      "src/foo/foo-1.0-1.rockspec": 'package = "foo"\nversion = "1.0-1"\n',
    };
    const lfs = "pkg:luarocks/lunarmodules/luafilesystem@1.9.0-1";
    assert.deepStrictEqual(graph(files), {
      [lfs]: [],
      "pkg:luarocks/luaposix@1.0-1": [],
      "pkg:luarocks/luasec@1.0-1": [],
      "pkg:luarocks/luasocket@1.0-1": [],
      "pkg:luarocks/penlight@1.15.0-1": [lfs],
    });
    assert.ok(licenses(files).includes("MIT"));
  });

  it("lists the packages of a Julia depot and of its standard library", () => {
    const files = {
      [`${JULIA}/JSON/93Ea8/Project.toml`]: julia(
        "JSON",
        UUIDS[0],
        `[deps]\nParsers = "${UUIDS[1]}"\nDates = "ade2ca70-3891-5945-98fb-dc099432e06a"\n`,
      ),
      [`${JULIA}/Parsers/X2dpU/Project.toml`]: julia("Parsers", UUIDS[1]),
      "usr/local/julia/share/julia/stdlib/v1.11/Dates/Project.toml": julia(
        "Dates",
        "ade2ca70-3891-5945-98fb-dc099432e06a",
      ),
      "root/.julia/environments/v1.11/Project.toml": `[deps]\nHTTP = "${UUIDS[0]}"\n`,
    };
    const dates =
      "pkg:julia/Dates@1.2.3?uuid=ade2ca70-3891-5945-98fb-dc099432e06a";
    const parsers = `pkg:julia/Parsers@1.2.3?uuid=${UUIDS[1]}`;
    assert.deepStrictEqual(graph(files), {
      [dates]: [],
      [`pkg:julia/JSON@1.2.3?uuid=${UUIDS[0]}`]: [dates, parsers],
      [parsers]: [],
    });
  });

  it("lists the packages of a pub cache", () => {
    assert.deepStrictEqual(
      graph({
        [`${PUB}/webdev-5.0.0/pubspec.yaml`]:
          "name: webdev\nversion: 5.0.0\ndependencies:\n  http_parser: ^4.0.0\n  sky:\n    sdk: flutter\ndev_dependencies:\n  lints: any\n",
        [`${PUB}/http_parser-4.1.2/pubspec.yaml`]:
          "name: http_parser\nversion: 4.1.2\n",
        [`${PUB}/http_parser-3.0.0/pubspec.yaml`]:
          "name: http_parser\nversion: 3.0.0\n",
        [`${PUB}/lints-6.0.0/pubspec.yaml`]: "name: lints\nversion: 6.0.0\n",
        [`${PUB}/webdev-5.0.0/example/pubspec.yaml`]:
          "name: example\nversion: 1.0.0\n",
      }),
      {
        "pkg:pub/http_parser@3.0.0": [],
        "pkg:pub/http_parser@4.1.2": [],
        "pkg:pub/lints@6.0.0": [],
        "pkg:pub/webdev@5.0.0": ["pkg:pub/http_parser@4.1.2"],
      },
    );
  });

  it("links the packages that GHC brings to it", () => {
    const store = "root/.cabal/store/ghc-9.14.1-ab/package.db";
    const files = {
      [`${GHC}/ghc-1.2.3.conf`]: haskell(
        "ghc",
        "depends:\n    base-1.2.3-ab\n    rts-1.0\n",
      ),
      [`${GHC}/base-1.2.3.conf`]: haskell("base", "synopsis: Core\n"),
      [`${GHC}/rts-1.0.conf`]: haskell("rts"),
      [`${store}/aeson.conf`]: haskell(
        "aeson",
        "depends: base-1.2.3-ab\n         not-there-1\n",
      ),
      "etc/sysctl.d/99.conf": haskell("foo"),
    };
    assert.deepStrictEqual(graph(files), {
      "pkg:hackage/aeson@1.2.3": ["pkg:hackage/base@1.2.3"],
      "pkg:hackage/base@1.2.3": [],
      "pkg:hackage/ghc@1.2.3": ["pkg:hackage/base@1.2.3"],
      "pkg:generic/ghc@1.2.3": [
        "pkg:hackage/base@1.2.3",
        "pkg:hackage/ghc@1.2.3",
      ],
    });
  });

  it("lists the installed packages of an opam switch", () => {
    const url = 'url {\n  src: "https://example.com/a.tbz"\n}\n';
    assert.deepStrictEqual(
      graph({
        [`${SWITCH}/switch-state`]:
          'compiler: ["ocaml-base-compiler.5.5.2"]\nroots: ["fmt.0.11.0" "gone.1"]\ninstalled: [\n  "base-unix.base" "ocaml.5.5.2"\n  "fmt.0.11.0"\n  "dune.3.20.2"\n "alcotest.1.9.0" "ocaml-base-compiler.5.5.2"\n]\npinned: "dune.3.20.2"\n',
        [`${SWITCH}/packages/fmt.0.11.0/opam`]: `license: ["ISC"]\ndepends: [\n  "ocaml" {>= "4.08.0"}\n  "dune" {>= "3.0" & build}\n  "base-unix"\n  "alcotest" {with-test | with-doc & >= "1"}\n]\n${url}`,
        [`${SWITCH}/packages/dune.3.20.2/opam`]: `license: "MIT"\nsynopsis: "Build"\ndepends: ["fmt" {post}]\n${url}`,
        [`${SWITCH}/packages/alcotest.1.9.0/opam`]: url,
        [`${SWITCH}/packages/ocaml-base-compiler.5.5.2/opam`]: url,
        [`${SWITCH}/packages/ocaml.5.5.2/opam`]: 'synopsis: "Virtual"\n',
      }),
      {
        "pkg:opam/alcotest@1.9.0": [],
        "pkg:opam/dune@3.20.2": [],
        "pkg:opam/fmt@0.11.0": [
          "pkg:opam/dune@3.20.2",
          "pkg:opam/ocaml-base-compiler@5.5.2",
        ],
        "pkg:opam/ocaml-base-compiler@5.5.2": [],
      },
    );
  });

  it("lists the npm packages in the cache of Deno", () => {
    const manifest = (name, version, rest) => ({ name, version, ...rest });
    const files = {
      [`${DENO}/@scope/app/1.0.0_1/package.json`]: manifest(
        "@scope/app",
        "1.0.0",
        { dependencies: { chalk: "^4.0.0" }, license: { type: "ISC" } },
      ),
      [`${DENO}/chalk/4.1.2/package.json`]: manifest("chalk", "4.1.2"),
      [`${DENO}/chalk/5.6.2/package.json`]: manifest("chalk", "5.6.2"),
      [`${DENO}/chalk/5.6.2/node_modules/x/package.json`]: manifest("x", "1.0"),
      [`${DENO}/chalk/registry.json`]: { versions: { "3.0.0": {} } },
    };
    assert.deepStrictEqual(graph(files), {
      "pkg:npm/@scope/app@1.0.0": ["pkg:npm/chalk@4.1.2"],
      "pkg:npm/chalk@4.1.2": [],
      "pkg:npm/chalk@5.6.2": [],
    });
    const [app] = collect(files).components;
    assert.deepStrictEqual([app.group, app.name], ["@scope", "app"]);
    assert.strictEqual(app.license, "ISC");
  });

  it("does not stumble over malformed records", () => {
    const values = ["x5", "true", "[1, 2]", "null", "{a = 1}", '""'];
    for (const value of values) {
      const yaml = value.replace(" = ", ": ");
      const files = {
        [`${R_LIB}/a/DESCRIPTION`]: `Package: a\nVersion: ${value}\nBuilt: R\n`,
        [`${ROCKS}/a/${value.replaceAll('"', "") || "x"}/rock_manifest`]: value,
        [`${JULIA}/A/abcde/Project.toml`]: `name = ${value}\nuuid = ${value}\nversion = ${value}\n`,
        [`${JULIA}/B/abcde/Project.toml`]: `name = "B"\nuuid = ${value}\nversion = "1.0.0"\n`,
        [`${PUB}/a-1.0.0/pubspec.yaml`]: `name: ${yaml}\nversion: 1.0.0\n`,
        [`${PUB}/b-1.0.0/pubspec.yaml`]: `name: b\nversion: ${yaml}\n`,
        [`${GHC}/a.conf`]: `name: a\nversion: ${value}\nid: a\n`,
        [`${SWITCH}/switch-state`]: `installed: ${value} ["a" ".." "b." ".1" "../../x.1"`,
      };
      assert.deepStrictEqual(graph(files), {}, value);
    }
    for (const value of [5, true, null, [1], { a: 1 }, ""]) {
      const files = {
        [`${DENO}/a/1.0.0/package.json`]: { name: value, version: "1.0.0" },
        [`${DENO}/b/1.0.0/package.json`]: { name: "b", version: value },
        [`${DENO}/c/1.0.0/package.json`]: {
          name: "c",
          version: "1.0.0",
          description: value,
          license: value,
          dependencies: value,
          optionalDependencies: { c: value },
          peerDependencies: { d: value },
        },
        [`${DENO}/d/1.0.0/package.json`]: value,
      };
      assert.deepStrictEqual(Object.keys(graph(files)), ["pkg:npm/c@1.0.0"]);
    }
  });

  it("keeps a package whose optional fields are malformed", () => {
    const rest = "[deps]\na = 5\nb = [1]\n";
    assert.deepStrictEqual(
      Object.keys(
        graph({
          [`${JULIA}/A/abcde/Project.toml`]: julia("A", UUIDS[0], rest),
          [`${PUB}/a-1.0.0/pubspec.yaml`]:
            "name: a\nversion: 1.0.0\ndescription: [1]\ndependencies: [b, 5]\n",
        }),
      ),
      [`pkg:julia/A@1.2.3?uuid=${UUIDS[0]}`, "pkg:pub/a@1.0.0"],
    );
  });

  it("reads large hostile records in linear time", () => {
    const start = Date.now();
    const size = 500_000;
    collect({
      [`${R_LIB}/a/DESCRIPTION`]: `Package: a\nVersion: 1\nBuilt: R\nImports: ${"a,\n ".repeat(size / 4)}`,
      [`${ROCKS}/a/1-1/rock_manifest`]: "",
      [`${ROCKS}/a/1-1/a-1-1.rockspec`]: `dependencies = {${'"a" '.repeat(size / 4)}\n${" ".repeat(size)}`,
      [`${GHC}/a.conf`]: `name: a\nversion: 1\nid: a\ndepends:${" \n".repeat(size / 2)}`,
      [`${SWITCH}/switch-state`]: `installed: [${'"a.1" {'.repeat(size / 8)}`,
      [`${PUB}/a-1/pubspec.yaml`]: `name: a\nversion: ${"1".repeat(size)}\n`,
    });
    assert.ok(Date.now() - start < 5000);
  });

  it("lists the libraries that MediaWiki ships", () => {
    const lib = "usr/share/mediawiki/resources/lib";
    const files = {
      [`${lib}/foreign-resources.yaml`]: `vue:
  license: MIT
  version: 3.5.13
  purl: pkg:npm/vue@3.5.13
  type: multi-file
codex-icons:
  purl: pkg:npm/%40wikimedia/codex-icons@2.0.0
gone:
  purl: pkg:npm/gone@1.0.0
../vue:
  purl: pkg:npm/outside@1.0.0
unnamed:
  version: 1.0.0
other:
  purl: pkg:github/a/other@1.0.0
`,
      [`${lib}/vue/vue.js`]: "",
      [`${lib}/codex-icons/icons.json`]: "",
      [`${lib}/unnamed/x.js`]: "",
      [`${lib}/other/x.js`]: "",
    };
    assert.deepStrictEqual(graph(files), {
      "pkg:npm/@wikimedia/codex-icons@2.0.0": [],
      "pkg:npm/vue@3.5.13": [],
    });
    assert.ok(licenses(files).includes("MIT"));
  });
});
