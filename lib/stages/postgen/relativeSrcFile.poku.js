// A scan given a relative directory keeps internal:SrcFile paths that are
// already relative to that directory (issue 4964).

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { applyMetadata } from "./postgen.js";

describe("source file paths of a relative scan (issue 4964)", () => {
  const srcFileAfter = (value, scanned) =>
    applyMetadata(
      {
        components: [
          {
            name: "k",
            type: "cryptographic-asset",
            properties: [{ name: "internal:SrcFile", value }],
          },
        ],
        metadata: { properties: [] },
      },
      {},
      scanned,
    ).components[0].properties[0].value;

  it("keeps a path that is already relative to the scanned directory", () => {
    const parent = mkdtempSync(join(tmpdir(), "cdxgen-srcfile-"));
    const tree = join(parent, "r");
    mkdirSync(join(tree, "keystores"), { recursive: true });
    writeFileSync(join(tree, "keystores", "noextension"), "");
    const previous = process.cwd();
    process.chdir(parent);
    try {
      for (const scanned of ["r", tree]) {
        assert.equal(
          srcFileAfter("keystores/noextension", scanned),
          "keystores/noextension",
        );
      }
      // A path relative to the working directory is still made relative to
      // the scanned directory.
      assert.equal(
        srcFileAfter("r/keystores/noextension", "r"),
        join("keystores", "noextension"),
      );
    } finally {
      process.chdir(previous);
      rmSync(parent, { recursive: true, force: true });
    }
  });
});

describe("nested components that become equal", () => {
  it("merges one file recorded by absolute and relative path and keeps the evidence of both", () => {
    const tree = mkdtempSync(join(tmpdir(), "cdxgen-nested-"));
    for (const directory of ["src", "other"]) {
      mkdirSync(join(tree, directory));
      writeFileSync(join(tree, directory, "lib.rs"), "");
    }
    const file = (path, evidence, extra = {}) => ({
      type: "file",
      name: "lib.rs",
      properties: [{ name: "internal:SrcFile", value: path }],
      ...(evidence ? { evidence } : {}),
      ...extra,
    });
    const identity = (value) => ({
      identity: {
        field: "name",
        confidence: 1,
        methods: [{ technique: "filename", confidence: 1, value }],
      },
    });
    const hashes = (content) => ({ hashes: [{ alg: "MD5", content }] });
    const previous = process.cwd();
    process.chdir(tree);
    try {
      const [component] = applyMetadata(
        {
          components: [
            {
              type: "library",
              name: "demo",
              components: [
                file(join("src", "lib.rs"), identity("first build")),
                file(join("other", "lib.rs")),
                file(join(tree, "src", "lib.rs"), identity("second build")),
                file(join(tree, "src", "lib.rs"), undefined, hashes("a")),
                file(join("src", "lib.rs"), undefined, { "bom-ref": "kept" }),
              ],
            },
          ],
          metadata: { properties: [] },
        },
        {},
        tree,
      ).components;
      assert.deepStrictEqual(
        component.components.map((nested) => [
          nested.properties[0].value,
          nested.hashes?.[0].content,
          nested["bom-ref"],
        ]),
        [
          [join("src", "lib.rs"), undefined, undefined],
          [join("other", "lib.rs"), undefined, undefined],
          [join("src", "lib.rs"), "a", undefined],
          [join("src", "lib.rs"), undefined, "kept"],
        ],
      );
      assert.deepStrictEqual(
        component.components[0].evidence.identity.methods.map(
          (method) => method.value,
        ),
        ["first build", "second build"],
      );
    } finally {
      process.chdir(previous);
      rmSync(tree, { recursive: true, force: true });
    }
  });
});
