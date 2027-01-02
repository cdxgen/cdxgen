import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  rustBom,
  rustCrate,
  twoRustPrograms,
} from "../../test/helpers/rustFixtures.js";
import { readRustPrograms } from "./programBom.js";
import { describeRustPrograms, findRustPrograms } from "./rustPrograms.js";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const ELF = Buffer.from("7f454c4602010100", "hex");
const programOf = (text, magic = ELF) =>
  Buffer.concat([magic, Buffer.from(text)]);

function withRoot(files, run) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-rust-programs-"));
  try {
    for (const [file, { content, mode = 0o755 }] of Object.entries(files)) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), content, { mode });
    }
    return run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
const find = (files, limits) =>
  withRoot(files, (root) => {
    // Windows does not keep the modes that the files above have
    const known = new Set(
      Object.keys(files).filter((file) => files[file].mode === undefined),
    );
    const { programs, unread } = findRustPrograms(
      root,
      Object.keys(files).sort(),
      known,
      { hasModes: true, ...limits },
    );
    return {
      paths: programs.flatMap((program) => program.paths),
      unread: Object.fromEntries(unread),
    };
  });

describe("findRustPrograms()", () => {
  it("finds programs by what the Rust compiler leaves in them", () => {
    const { paths, unread } = find({
      "app/auditable": { content: programOf("x\0.dep-v0\0y") },
      "app/commit": { content: programOf(`/rustc/${COMMIT}/library/a.rs`) },
      "app/core.so": {
        content: programOf("library/core/src/fmt/mod.rs"),
        mode: 0o644,
      },
      "app/mac": {
        content: programOf(
          "/src/index.crates.io-1949cf8c6b5b557f/itoa-1.0.0/src/lib.rs",
          Buffer.from("cffaedfe", "hex"),
        ),
      },
      "app/tool.exe": {
        content: programOf(`/rustc/${COMMIT}\\library`, Buffer.from("MZ")),
      },
      "app/go-and-rust": {
        content: programOf(
          "\xff Go buildinf:\0/src/index.crates.io-1949cf8c6b5b557f/itoa-1.0.0/src/lib.rs",
        ),
      },
      // Not Rust, or only its standard library in a Go program
      "app/go": {
        content: Buffer.concat([
          ELF,
          Buffer.from(
            `\xff Go buildinf:\0/rustc/${COMMIT}/library/a.rs`,
            "latin1",
          ),
        ]),
      },
      "app/c": { content: programOf("hello") },
      "app/scanner": { content: programOf("looks for .dep-v0 in /rustc/ x") },
      // Not a program
      "app/run.sh": { content: "#!/bin/sh\n# library/std/src/\n" },
      "app/notes": { content: programOf("library/std/src/"), mode: 0o644 },
      "app/empty": { content: "" },
    });
    assert.deepStrictEqual(paths, [
      "/app/auditable",
      "/app/commit",
      "/app/core.so",
      "/app/go-and-rust",
      "/app/mac",
      "/app/tool.exe",
    ]);
    assert.deepStrictEqual(unread, {});
  });

  it("finds programs on a host that keeps no modes", () => {
    const content = programOf("library/std/src/");
    const files = {
      "app/server": { content, mode: 0o644 },
      "app/notes.txt": { content, mode: 0o644 },
      "app/text": { content: "library/std/src/", mode: 0o644 },
    };
    assert.deepStrictEqual(find(files).paths, []);
    assert.deepStrictEqual(find(files, { hasModes: false }).paths, [
      "/app/server",
    ]);
  });

  it("stops at its bounds and says how much it left out", () => {
    const content = programOf("library/std/src/");
    const files = { a: { content }, b: { content }, c: { content } };
    assert.deepStrictEqual(find(files, { programs: 1 }), {
      paths: ["/a"],
      unread: { "too many programs": 2 },
    });
    assert.deepStrictEqual(find(files, { bytes: content.length }).unread, {
      "too many programs": 2,
    });
  });

  it("reads a file with two names once and follows no symbolic link", () => {
    if (process.platform === "win32") {
      return;
    }
    withRoot(
      { "bin/cargo": { content: programOf("library/std/src/") } },
      (root) => {
        linkSync(join(root, "bin/cargo"), join(root, "bin/rustc"));
        symlinkSync("cargo", join(root, "bin/link"));
        const { programs } = findRustPrograms(root, [
          "bin/cargo",
          "bin/gone",
          "bin/link",
          "bin/rustc",
        ]);
        assert.deepStrictEqual(
          programs.map(({ paths }) => paths),
          [["/bin/cargo", "/bin/rustc"]],
        );
      },
    );
  });
});

const PROGRAMS = [
  { paths: ["/usr/bin/server"] },
  { paths: ["/app/tool", "/app/tool-copy"] },
];
const describeWith = (bom) =>
  describeRustPrograms(PROGRAMS, bom, (_program, index) => `p${index}`);

describe("describeRustPrograms()", () => {
  it("keeps apart two programs that share crates", () => {
    const { components, dependencies, programs, unreadCount } = describeWith(
      twoRustPrograms(),
    );
    assert.strictEqual(unreadCount, 0);
    assert.deepStrictEqual(
      components.map((component) => [
        component["bom-ref"],
        component.evidence.occurrences.map(({ location }) => location),
        component.evidence.identity[0].confidence,
        component.properties.map(({ name, value }) => `${name}=${value}`),
      ]),
      [
        [
          "library:fork:2.0.0",
          ["/usr/bin/server"],
          0.9,
          ["cdx:cargo:crateList=embedded", "cdx:cargo:sourceKind=git"],
        ],
        [
          "pkg:cargo/gimli@0.32.3",
          ["/app/tool", "/app/tool-copy"],
          0.6,
          ["cdx:cargo:crateList=partial", "cdx:cargo:standardLibrary=true"],
        ],
        [
          "pkg:cargo/itoa@1.0.15",
          ["/app/tool", "/app/tool-copy"],
          0.6,
          ["cdx:cargo:crateList=partial"],
        ],
        [
          "pkg:cargo/memchr@2.7.6",
          ["/app/tool", "/app/tool-copy", "/usr/bin/server"],
          0.9,
          ["cdx:cargo:crateList=embedded"],
        ],
        [
          "pkg:cargo/serde@1.0.228",
          ["/usr/bin/server"],
          0.9,
          ["cdx:cargo:crateList=embedded"],
        ],
      ],
    );
    assert.strictEqual(components[0].purl, undefined);
    assert.deepStrictEqual(components[2].evidence.identity[0].methods, [
      { technique: "binary-analysis", confidence: 0.6 },
    ]);
    // The program's own crate is left out, and its edges lead to what it uses.
    const tool = ["pkg:cargo/itoa@1.0.15", "pkg:cargo/memchr@2.7.6"];
    assert.deepStrictEqual(programs, [
      {
        path: "/usr/bin/server",
        crateList: "embedded",
        dependsOn: ["library:fork:2.0.0", "pkg:cargo/serde@1.0.228"],
      },
      { path: "/app/tool", crateList: "partial", dependsOn: tool },
      { path: "/app/tool-copy", crateList: "partial", dependsOn: tool },
    ]);
    assert.deepStrictEqual(
      dependencies.filter(({ dependsOn }) => dependsOn.length),
      [{ ref: "library:fork:2.0.0", dependsOn: ["pkg:cargo/memchr@2.7.6"] }],
    );
  });

  it("reads a document with a single program, which is its root", () => {
    const bom = rustBom(
      { p0: "embedded" },
      [rustCrate("serde@1.0.0", ["p0"])],
      { "pkg:generic/p0": ["pkg:cargo/serde@1.0.0"] },
    );
    bom.metadata.component = bom.metadata.component.components[0];
    const { components, programs } = describeRustPrograms(
      PROGRAMS.slice(0, 1),
      bom,
      () => "p0",
    );
    assert.strictEqual(components.length, 1);
    assert.deepStrictEqual(programs, [
      {
        path: "/usr/bin/server",
        crateList: "embedded",
        dependsOn: ["pkg:cargo/serde@1.0.0"],
      },
    ]);
  });

  it("says so when blint does not tell how it knows the crates", () => {
    const bom = twoRustPrograms();
    for (const component of bom.components) {
      component.properties = [];
      delete component.evidence.occurrences;
    }
    for (const program of bom.metadata.component.components) {
      program.properties = [];
    }
    const { components, programs } = describeWith(bom);
    assert.ok(components.length);
    assert.ok(programs.every(({ crateList }) => crateList === "unknown"));
    for (const { properties, evidence } of components) {
      assert.strictEqual(properties[0].value, "unknown");
      assert.strictEqual(evidence.identity[0].methods[0].value, undefined);
    }
    // The program is known by its edge to the crate.
    const itoa = components.find(({ name }) => name === "itoa");
    assert.deepStrictEqual(itoa.evidence.occurrences, [
      { location: "/app/tool" },
      { location: "/app/tool-copy" },
    ]);
  });

  it("calls a list embedded only for the crates of that program", () => {
    const { components } = describeWith(
      rustBom(
        { p0: "embedded", p1: undefined },
        [rustCrate("serde@1.0.0", ["p0"]), rustCrate("ryu@1.0.0", ["p1"])],
        {},
      ),
    );
    assert.deepStrictEqual(
      components.map(({ name, properties, evidence }) => [
        name,
        properties[0].value,
        evidence.identity[0].methods[0].value,
      ]),
      [
        ["ryu", "unknown", undefined],
        ["serde", "embedded", ".dep-v0"],
      ],
    );
  });

  it("lists a crate without a usable place", () => {
    const { components } = describeWith(
      rustBom(
        { p0: undefined },
        [
          { ...rustCrate("a@1.0.0", []), evidence: 3 },
          {
            ...rustCrate("b@1.0.0", []),
            evidence: {
              occurrences: [null, { location: {} }, { location: "p9" }],
            },
          },
        ],
        {},
      ),
    );
    assert.deepStrictEqual(
      components.map(({ name, evidence }) => [name, evidence.occurrences]),
      [
        ["a", []],
        ["b", []],
      ],
    );
  });

  it("marks a program in which blint saw no crate", () => {
    const { unreadCount, programs } = describeWith(
      rustBom({ p0: "embedded" }, [rustCrate("serde@1.0.0", ["p0"])], {}),
    );
    assert.strictEqual(unreadCount, 1);
    assert.deepStrictEqual(
      programs.map(({ crateList }) => crateList),
      ["embedded", "unknown", "unknown"],
    );
  });

  it("takes nothing from a malformed document", () => {
    for (const bom of [
      undefined,
      null,
      7,
      [],
      { components: "x", metadata: 3, dependencies: {} },
      {
        metadata: {
          component: {
            components: [null, { name: 4 }, { name: "p0", properties: "x" }],
          },
        },
        components: [
          null,
          {},
          { ...rustCrate("b@1", ["p0"]), "bom-ref": {} },
          { ...rustCrate("c@1", ["p0"]), version: 3 },
        ],
        dependencies: [
          null,
          { ref: 3 },
          { ref: "pkg:generic/p0", dependsOn: [{}, 4] },
        ],
      },
    ]) {
      assert.deepStrictEqual(describeWith(bom).components, []);
    }
  });

  it("follows a long tangle of local crates in bounded time", () => {
    const local = Array.from({ length: 4000 }, (_, i) => `l${i}@1.0.0`);
    const published = Array.from({ length: 4000 }, (_, i) => `c${i}@1.0.0`);
    const edges = { "pkg:generic/p0": [`cargo-local/${local[0]}`] };
    local.forEach((crate, i) => {
      edges[`cargo-local/${crate}`] = [
        `cargo-local/${local[i + 1] ?? local[0]}`,
      ];
    });
    for (const crate of published) {
      edges[`pkg:cargo/${crate}`] = [`cargo-local/${local[0]}`];
    }
    const startedAt = performance.now();
    const { crates } = readRustPrograms(
      rustBom(
        { p0: "embedded" },
        [
          ...local.map((crate) =>
            rustCrate(crate, ["p0"], { source: "local" }),
          ),
          ...published.map((crate) => rustCrate(crate, ["p0"])),
        ],
        edges,
      ),
    );
    assert.strictEqual(crates.length, 4000);
    assert.ok(performance.now() - startedAt < 10000);
  });
});
