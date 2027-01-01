import { assert, describe, it } from "poku";

import { maskSource } from "./aiSourceMask.js";
import { createSourceStructure } from "./aiSourceStructure.js";

const structureOf = (source, language) =>
  createSourceStructure(maskSource(source, language), language);

describe("createSourceStructure", () => {
  it("pairs brackets and ignores those in strings", () => {
    const source = 'f("(", [1, 2], {"a": (3)})\n';
    const structure = structureOf(source, "python");
    assert.strictEqual(structure.partnerOf(1), source.length - 2);
    assert.deepStrictEqual(
      structure.splitItems(1).map((item) => source.slice(item.start, item.end)),
      ['"("', "[1, 2]", '{"a": (3)}'],
    );
    assert.strictEqual(structure.partnerOf(0), -1);
  });

  it("finds the assignments that reach a use", () => {
    const source = "m = 1\nif a:\n    m = 2\nuse(m)\n";
    const structure = structureOf(source, "python");
    const { complete, found } = structure.definitionsAt(
      "m",
      source.indexOf("use"),
    );
    assert.strictEqual(complete, true);
    assert.deepStrictEqual(
      found.map(({ value }) => source.slice(...value).trim()).sort(),
      ["1", "2"],
    );
    assert.strictEqual(structure.definitionsAt("other", 0), undefined);
  });

  it("reads what a function returns", () => {
    const source =
      "const a = () => b;\nfunction c() { if (x) { return d; } return e; }\n";
    const structure = structureOf(source, "javascript");
    const returned = (name) =>
      structure
        .returnsOf(structure.namedBlocks().get(name)[0])
        .map(([start, end]) => source.slice(start, end).trim());
    assert.deepStrictEqual(returned("a"), ["b"]);
    assert.deepStrictEqual(returned("c"), ["d", "e"]);
  });

  it("reads deep nesting and long chains in linear time", () => {
    const sources = [
      ["a=>".repeat(200_000), "javascript"],
      ["(".repeat(200_000), "javascript"],
      ["{".repeat(200_000) + "}".repeat(200_000), "javascript"],
      [`x = ${"[".repeat(200_000)}`, "python"],
      [
        Array.from({ length: 50_000 }, (_, i) => `m = f(${i})\n`).join(""),
        "python",
      ],
    ];
    for (const [source, language] of sources) {
      const started = performance.now();
      structureOf(source, language).definitionsAt("m", source.length);
      assert.ok(performance.now() - started < 5000, source.slice(0, 10));
    }
  });
});
