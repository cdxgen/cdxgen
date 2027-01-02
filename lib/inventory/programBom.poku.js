import { assert, describe, it } from "poku";

import {
  blintComponent,
  buildGoProgram,
  buildProgram,
} from "../../test/helpers/bundledFixtures.js";
import { twoRustPrograms } from "../../test/helpers/rustFixtures.js";
import { readProgramBom } from "./programBom.js";

const bomOf = (program) => JSON.parse(program.subarray(8).toString("utf8"));
const read = (components, facts) =>
  readProgramBom(bomOf(buildProgram(components, facts)));
const internal = (name, value) => ({
  properties: [{ name: `internal:${name}`, value }],
});

describe("readProgramBom()", () => {
  it("leaves out what the program only refers to", () => {
    const { components } = read([
      blintComponent("pkg:file/libSystem.B.dylib@1.0.0"),
      blintComponent(
        "pkg:generic/openssl@3.6.0?package_manager=homebrew",
        internal("libPath", "/opt/homebrew/lib/libssl.dylib"),
      ),
      blintComponent(
        "pkg:nuget/System.Runtime@10.0.0.0",
        internal("version_source", "assembly_version"),
      ),
      blintComponent("pkg:generic/self@1.0", internal("binary_type", "PE")),
      { type: "cryptographic-asset", name: "AES", "bom-ref": "crypto/AES" },
      blintComponent("pkg:cargo/no-version", { version: undefined }),
      blintComponent(
        "pkg:nuget/Newtonsoft.Json@13.0.3",
        internal("version_source", "package_version"),
      ),
      blintComponent("pkg:generic/zlib@1.3.1", {
        evidence: { identity: [{ field: "purl", confidence: 0.5 }] },
      }),
    ]);
    assert.deepStrictEqual(
      components.map(({ purl, _evidence }) => [purl, _evidence.confidence]),
      [
        ["pkg:nuget/Newtonsoft.Json@13.0.3", 1],
        ["pkg:generic/zlib@1.3.1", 0.5],
      ],
    );
  });

  it("gives no purl to a crate that is not from crates.io", () => {
    const { components } = read([
      blintComponent("pkg:cargo/serde@1.0.0"),
      blintComponent("pkg:cargo/fork@1.0.0?repository=git"),
      blintComponent("pkg:cargo/mine@1.0.0?repository=local"),
    ]);
    assert.deepStrictEqual(
      components.map(({ name, purl }) => [name, purl]),
      [
        ["serde", "pkg:cargo/serde@1.0.0"],
        ["fork", undefined],
      ],
    );
  });

  it("reads the crates of a list that cargo auditable embedded", () => {
    const listed = (technique, confidence) => ({
      evidence: {
        identity: {
          field: "purl",
          confidence,
          methods: [{ technique, confidence }],
        },
      },
    });
    const { components } = read([
      blintComponent(
        "pkg:cargo/serde@1.0.228",
        listed("manifest-analysis", 0.9),
      ),
      blintComponent("pkg:cargo/memchr@2.7.5", listed("binary-analysis", 0.6)),
      blintComponent("pkg:cargo/cc@1.2.0", {
        scope: "excluded",
        ...internal("rust_dependency_kind", "build"),
      }),
      {
        type: "library",
        name: "fork",
        version: "1.0.0",
        "bom-ref": "cargo-git/fork@1.0.0",
      },
      {
        type: "library",
        name: "mine",
        version: "1.0.0",
        "bom-ref": "cargo-local/mine@1.0.0",
      },
    ]);
    assert.deepStrictEqual(
      components.map(({ name, purl, _evidence }) => [
        name,
        purl,
        _evidence.technique,
        _evidence.confidence,
      ]),
      [
        ["serde", "pkg:cargo/serde@1.0.228", "manifest-analysis", 0.9],
        ["memchr", "pkg:cargo/memchr@2.7.5", "binary-analysis", 0.6],
        ["fork", undefined, "binary-analysis", 0.5],
      ],
    );
  });

  it("names the standard library and the modules of a Go program", () => {
    const program = readProgramBom(
      bomOf(
        buildGoProgram(
          "go1.25.11 X:jsonv2",
          "x.org/m@v1.0.0+incompatible",
          "x.org/checkout@(devel)",
        ),
      ),
    );
    assert.deepStrictEqual(
      program.components.map(({ purl }) => purl),
      ["pkg:golang/stdlib@1.25.11", "pkg:golang/x.org/m@v1.0.0%2Bincompatible"],
    );
    assert.ok(program.isGo);
    assert.ok(program.goModules.has("pkg:golang/x.org/main"));
    // A program from before Go 1.18 states its toolchain only.
    const old = read([], { go_version: "go1.17.1" });
    assert.ok(old.isGo);
    assert.strictEqual(old.goModules, undefined);
  });

  it("tells a program it can read from one that may be packed", () => {
    const loaded = blintComponent("pkg:file/libc.so.6@1");
    assert.strictEqual(read([]).isReadable, false);
    assert.strictEqual(read([loaded]).isReadable, true);
    assert.strictEqual(read([loaded], { binary_type: "PE" }).isReadable, false);
  });

  it("reads a hostile document without failing", () => {
    for (const bom of [
      undefined,
      null,
      [],
      "x",
      {},
      { metadata: null, components: null },
      { metadata: { component: [] }, components: [null, 1, "x", []] },
      {
        components: [
          { purl: 1, version: {} },
          { purl: "pkg:", version: "1" },
        ],
      },
      { metadata: { component: { properties: "x", components: 5 } } },
      { metadata: { component: { properties: [null, { name: 1 }] } } },
    ]) {
      assert.deepStrictEqual(
        readProgramBom(bom).components.filter(({ purl }) => purl),
        [],
      );
    }
    const { components } = read([
      blintComponent("pkg:cargo/constructor@1.0.0", {
        name: "constructor",
        hashes: "x",
        cpe: 5,
        evidence: { identity: [{ confidence: 99 }] },
        properties: [{ name: "cdx:npm:bundledIn", value: "pkg:npm/forged@1" }],
      }),
    ]);
    assert.strictEqual(components[0].name, "constructor");
    assert.strictEqual(components[0].hashes, undefined);
    assert.strictEqual(components[0].cpe, undefined);
    assert.strictEqual(components[0]._evidence.confidence, 0.5);
    assert.ok(!JSON.stringify(components).includes("forged"));
  });
});

describe("readProgramBom() edges", () => {
  it("keeps those between crates and none to what is left out", () => {
    const { dependencies, components } = readProgramBom(twoRustPrograms());
    assert.deepStrictEqual(Object.fromEntries(dependencies), {
      "library:fork:2.0.0": ["pkg:cargo/memchr@2.7.6"],
    });
    assert.ok(!components.some(({ name }) => name === "server-core"));
  });
});
