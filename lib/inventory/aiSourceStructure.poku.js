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

  // The values that `name` can hold at the last `use` of a source.
  const valuesAt = (source, language, name) => {
    const found = structureOf(source, language).definitionsAt(
      name,
      source.lastIndexOf("use"),
    );
    return found?.found.map(({ value }) =>
      value ? source.slice(...value).trim() : undefined,
    );
  };

  it("reads the logical lines of Python", () => {
    for (const [source, name, value] of [
      ["m = 1 + \\\n  2\nuse(m)\n", "m", "1 + \\\n  2"],
      // A backslash before blank lines goes on past all of them.
      ["m = 1 + \\\n\n  \n  2\nuse(m)\n", "m", "1 + \\\n\n  \n  2"],
      ['m = 1 + \\\n  "a"\nn = 2\nuse(m)\n', "m", '1 + \\\n  "a"'],
      ['m = 1 + \\\n  "a"\nn = 2\nuse(n)\n', "n", "2"],
      ["a = 1; b = c = 2; c += 1; d: int = 3; use()\n", "a", "1"],
      ["a = 1; b = c = 2; c += 1; d: int = 3; use()\n", "b", "2"],
      ["a = 1; b = c = 2; c += 1; d: int = 3; use()\n", "c", undefined],
      ["if x: a = 1; b = 2\nuse()\n", "b", "2"],
      ["f = lambda a=1, b=2: a\nuse()\n", "f", "lambda a=1, b=2: a"],
    ]) {
      assert.deepStrictEqual(valuesAt(source, "python", name), [value], source);
    }
  });

  it("reads the targets of loops and comprehensions", () => {
    const note = `  # ${"note ".repeat(80)}`;
    for (const source of [
      "x = [use(m) for m in names if m]\n",
      `x = [\n  use(m)\n  for m${note}\n  in names${note}\n  if m\n]\n`,
      "x = {k: use(m) for (k, m) in names}\n",
      "x = [use(m) async for m in names]\n",
      "for m in names:\n    use(m)\n",
      "async  for  k, m  in  names :\n    use(m)\n",
    ]) {
      const { found } = structureOf(source, "python").definitionsAt(
        "m",
        source.indexOf("use(m") + 4,
      );
      const { iterated } = found[0];
      const single = !/k, m/u.test(source);
      assert.strictEqual(
        iterated &&
          source
            .slice(...iterated)
            .trim()
            .split(/\s/u)[0],
        single ? "names" : undefined,
        source,
      );
    }
  });

  it("keeps the parentheses of a later line out of a header", () => {
    const source = "class A:\n    def f(self): pass\ndef g: pass\nh(1)\n";
    const named = structureOf(source, "python").namedBlocks();
    assert.strictEqual(named.get("A")[0].parametersOpen, -1);
    assert.strictEqual(named.get("g")[0].parametersOpen, -1);
    assert.strictEqual(named.get("g")[0].returns, "");
    assert.strictEqual(source[named.get("f")[0].parametersOpen], "(");
  });

  it("finds the bracket around an offset after deep nesting", () => {
    const nested = "[".repeat(300) + "]".repeat(300);
    const source = `f(${nested}, a, {b: ( c}`;
    const structure = structureOf(source, "javascript");
    assert.strictEqual(structure.enclosingOpen(source.indexOf("a")), 1);
    assert.strictEqual(
      structure.enclosingOpen(source.indexOf("c")),
      source.lastIndexOf("("),
    );
    assert.strictEqual(structure.enclosingOpen(1), -1);
  });

  it("names the classes and functions of JavaScript", () => {
    for (const [source, name, bases] of [
      ["class A extends B {}", "A", ["B"]],
      ["export default class A extends B implements C {}", "A", ["B"]],
      ["class A<T extends C> {}", "A", []],
      ["enum A {}", "A", undefined],
      ["const a = async function () {}", "a", undefined],
      ["const a = async (b) => b", "a", undefined],
    ]) {
      const found = structureOf(source, "javascript").namedBlocks().get(name);
      if (source.startsWith("enum")) {
        assert.strictEqual(found, undefined);
      } else {
        assert.deepStrictEqual(found[0].bases, bases, source);
      }
    }
  });

  it("tells JSX attributes from assignments", () => {
    assert.strictEqual(
      valuesAt('x = <Chat a={b} n="x" m="y" />; use()', "javascript", "m"),
      undefined,
    );
    assert.deepStrictEqual(valuesAt("a = m = 1; use()", "javascript", "m"), [
      "1",
    ]);
  });

  it("gives every branch of a long chain, and no answer past the limit", () => {
    const branches = (arms, depth, indent = "") =>
      depth
        ? Array.from(
            { length: arms },
            (_, arm) =>
              `${indent}${arm ? (arm === arms - 1 ? "else" : "elif a") : "if a"}:\n${branches(arms, depth - 1, `${indent} `)}`,
          ).join("")
        : `${indent}m = 1\n`;
    assert.strictEqual(
      valuesAt(`${branches(60, 1)}use(m)\n`, "python", "m").length,
      60,
    );
    // Unknown rather than an error for too many arguments in a call.
    const unknown = valuesAt(`${branches(60, 3)}use(m)\n`, "python", "m");
    assert.ok(unknown.length <= 60);
    assert.ok(unknown.every((value) => value === undefined));
  });

  it("reads lists that are longer than the arguments of a call can be", () => {
    const targets = `(${"a, ".repeat(200_000)}m) = b\nuse(m)\n`;
    assert.deepStrictEqual(valuesAt(targets, "python", "m"), ["b"]);
    const labels = `let m = 1; switch (a) { ${"case 1: ".repeat(200_000)} } use(m)`;
    assert.deepStrictEqual(valuesAt(labels, "javascript", "m"), ["1"]);
  });

  it("reads hostile sources in linear time", () => {
    const blanks = " ".repeat(200_000);
    const nested = (header, depth) =>
      Array.from(
        { length: depth },
        (_, level) => `${" ".repeat(level)}${header}\n`,
      ).join("");
    const python = [
      `x = ${"[".repeat(200_000)}`,
      "m = f(1)\n".repeat(50_000),
      `x = 1\\${"\n".repeat(200_000)}`,
      `f(a=1\\${"\n".repeat(200_000)}`,
      `[x for${blanks}]`,
      `(${"for a in b+".repeat(40_000)})`,
      `for${" ".repeat(290)}x:\n pass\n`.repeat(2000),
      "a=1;".repeat(100_000),
      "class A:pass\n".repeat(200_000),
      `x = ${"lambda:".repeat(5000)}"${blanks}${blanks}"`,
      `x = ${"lambda:".repeat(5000)}${blanks}${blanks}1`,
      `a = ${blanks}+ = 1`,
      `${nested("if a:", 230)}${" ".repeat(230)}${"m=1;".repeat(20_000)}\n${"use(m)\n".repeat(20_000)}`,
    ];
    const javascript = [
      "a=>".repeat(200_000),
      "(".repeat(200_000),
      "{".repeat(200_000) + "}".repeat(200_000),
      `x = ${"async ".repeat(100_000)}(a) => b`,
      `class ${"class ".repeat(45)}=x{}`.repeat(4000),
      `class a ${"extends b ".repeat(28)}=x{}`.repeat(4000),
      `${"a=".repeat(3000)}\`${blanks}${blanks}\``,
      "a=".repeat(200_000),
      `b:${"let a:".repeat(48)},`.repeat(1500),
    ];
    for (const [language, sources] of Object.entries({ javascript, python })) {
      for (const source of sources) {
        const started = performance.now();
        const structure = structureOf(source, language);
        structure.definitionsAt("m", source.length);
        for (const use of source.matchAll(/use/gu)) {
          structure.definitionsAt("m", use.index);
        }
        assert.ok(performance.now() - started < 5000, source.slice(0, 40));
      }
    }
  });
});
