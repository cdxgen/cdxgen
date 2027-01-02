import process from "node:process";

import { assert, describe, it } from "poku";

import { createModelReferenceResolver } from "./aiModelReferences.js";
import { maskSource } from "./aiSourceMask.js";
import { createSourceStructure } from "./aiSourceStructure.js";

// The strings that the arguments of calls of `use(...)` can be, or that a
// member of them can, with how each was found.
const stringsAt = (source, offsets, language, key) => {
  const masked = maskSource(source, language);
  const structure = createSourceStructure(masked, language);
  const resolver = createModelReferenceResolver(structure, new Map());
  return offsets
    .flatMap((offset) => {
      const [argument] = resolver.items(offset + 3);
      return key
        ? resolver.stringsOfMember(argument.start, argument.end, key)
        : resolver.stringsOf(argument.start, argument.end);
    })
    .map((string) => `${string.value} ${string.source}`)
    .sort();
};
const resolve = (source, language = "python") =>
  stringsAt(source, [source.lastIndexOf("use(")], language);
const resolveAll = (source, language = "python", key = undefined) =>
  stringsAt(
    source,
    [...source.matchAll(/use\(/gu)].map((match) => match.index),
    language,
    key,
  );
const times = (count, line) =>
  Array.from({ length: count }, (_, i) => line(i)).join("");
const js = (source) => resolve(source, "javascript");

describe("createModelReferenceResolver", () => {
  it("follows constants, members and chains", () => {
    assert.deepStrictEqual(resolve('A = "m-1"\nB = A\nuse(B)\n'), [
      "m-1 constant",
    ]);
    assert.deepStrictEqual(resolve('class C:\n    M = "m-1"\n\nuse(C.M)\n'), [
      "m-1 constant",
    ]);
    assert.deepStrictEqual(
      js('const M = Object.freeze({ a: { id: "m-1" } });\nuse(M.a.id);\n'),
      ["m-1 constant"],
    );
    assert.deepStrictEqual(js('enum M { Mini = "m-1" }\nuse(M.Mini);\n'), [
      "m-1 constant",
    ]);
  });

  it("tells defaults by where they can be replaced", () => {
    assert.deepStrictEqual(resolve('import os\nuse(os.getenv("M", "m-1"))\n'), [
      "m-1 environment-default",
    ]);
    assert.deepStrictEqual(
      resolve('import os\nuse(os.getenv("M", "").strip() or "m-1")\n'),
      ["m-1 environment-default"],
    );
    assert.deepStrictEqual(js('use(process.env.M ?? "m-1");\n'), [
      "m-1 environment-default",
    ]);
    assert.deepStrictEqual(resolve('def f(m="m-1"):\n    use(m)\n'), [
      "m-1 parameter-default",
    ]);
    assert.deepStrictEqual(
      resolve(
        'p.add_argument("--the-model", default="m-1")\nargs = p.parse_args()\nuse(args.the_model)\n',
      ),
      ["m-1 argument-default"],
    );
    assert.deepStrictEqual(
      resolve(
        'class Settings(BaseSettings):\n    m: str = "m-1"\n\ns = Settings()\nuse(s.m)\n',
      ),
      ["m-1 environment-default"],
    );
  });

  it("respects scope and order", () => {
    assert.deepStrictEqual(resolve('M = "m-1"\ndef f(M):\n    use(M)\n'), []);
    assert.deepStrictEqual(resolve('def g():\n    M = "m-1"\n\nuse(M)\n'), []);
    assert.deepStrictEqual(resolve('M = "m-1"\nM = "m-2"\nuse(M)\n'), [
      "m-2 constant",
    ]);
    assert.deepStrictEqual(
      resolve('if a:\n    M = "m-1"\nelse:\n    M = "m-2"\nuse(M)\n'),
      ["m-1 constant", "m-2 constant"],
    );
    assert.deepStrictEqual(js('function f() { use(M); }\nconst M = "m-1";\n'), [
      "m-1 constant",
    ]);
  });

  it("follows functions and their arguments", () => {
    assert.deepStrictEqual(
      resolve('def f():\n    return "m-1"\n\nuse(f())\n'),
      ["m-1 constant"],
    );
    assert.deepStrictEqual(
      resolve(
        'f(1, "m-1")\npool.submit(f, 2, m="m-2")\ndef f(a, m):\n    use(m)\n',
      ),
      ["m-1 constant", "m-2 constant"],
    );
    assert.deepStrictEqual(
      resolve(
        'class A:\n    def __init__(self, m="m-1"):\n        self.m = m\n    def f(self):\n        use(self.m)\n',
      ),
      ["m-1 parameter-default"],
    );
  });

  it("lists a small table that is read with an unknown key", () => {
    assert.deepStrictEqual(
      resolve('T = {"a": "m-1", "b": "m-2"}\nuse(T[key])\n'),
      ["m-1 constant", "m-2 constant"],
    );
    assert.deepStrictEqual(
      resolve('T = ["m-1", "m-2"]\nfor m in T:\n    use(m)\n'),
      ["m-1 constant", "m-2 constant"],
    );
    assert.deepStrictEqual(
      resolve('T = {"a": "m-1", "b": other()}\nuse(T[key])\n'),
      [],
    );
    const long = Array.from({ length: 65 }, (_, i) => `"k${i}": "m-${i}"`);
    assert.deepStrictEqual(resolve(`T = {${long}}\nuse(T[key])\n`), []);
  });

  it("gives nothing for a computed value or a cycle", () => {
    for (const value of [
      'f"gpt-{size}"',
      '"gpt-" + size',
      '"gpt-4".lower()',
      "load()",
      'os.environ["M"]',
    ]) {
      assert.deepStrictEqual(resolve(`M = ${value}\nuse(M)\n`), [], value);
    }
    // biome-ignore lint/suspicious/noTemplateCurlyInString: source under test
    assert.deepStrictEqual(js("const M = `gpt-${size}`;\nuse(M);\n"), []);
    assert.deepStrictEqual(resolve("A = B\nB = A\nuse(A)\n"), []);
  });

  it("finds the members that a class inherits", () => {
    const base = 'class A:\n    M = "m-1"\n\n';
    assert.deepStrictEqual(
      resolve(
        `${base}class B(A):\n    pass\n\nclass C(A):\n    pass\n\nclass D(B, C):\n    pass\n\nuse(D.M)\n`,
      ),
      ["m-1 constant"],
    );
    // The first class of each way up counts.
    assert.deepStrictEqual(
      resolve(
        `${base}class B(A):\n    M = "m-2"\n\nclass C(B, A):\n    pass\n\nuse(C().M)\n`,
      ),
      ["m-1 constant", "m-2 constant"],
    );
    const levels = times(12, (i) => `class C${i + 1}(C${i}):\n    pass\n`);
    assert.deepStrictEqual(
      resolve(`class C0:\n    M = "m-1"\n\n${levels}use(C12.M)\n`),
      ["m-1 constant"],
    );
    // The same classes are asked again for another member, and for one that
    // only an instance has.
    assert.deepStrictEqual(
      resolve(
        'class A:\n    K = "m-1"\n    def __init__(self):\n        self.m = "m-2"\n\nclass B(A, A):\n    pass\n\nuse([B.K, B.m, B().m][i])\n',
      ),
      [],
    );
    assert.deepStrictEqual(
      resolve(
        'class A:\n    K = "m-1"\n    def __init__(self):\n        self.m = "m-2"\n\nclass B(A, A):\n    pass\n\nuse(B.m or B.K or B().m)\n',
      ),
      ["m-1 fallback", "m-2 fallback"],
    );
    assert.deepStrictEqual(
      resolve(
        "class B:\n    M = 'm-1'\n\nclass A(B, Generic[T], metaclass=Meta):\n    pass\n\nuse(A.M)\n",
      ),
      ["m-1 constant"],
    );
  });

  it("lets later entries of an object win", () => {
    for (const [object, model] of [
      ['{ ...a, model: "m-2" }', "m-2 constant"],
      ['{ model: "m-2", ...a }', "m-1 constant"],
      ['{ model: "m-2", ...b }', "m-2 constant"],
      ["{ ...a, ...a, ...b }", "m-1 constant"],
    ]) {
      assert.deepStrictEqual(
        js(
          `const a = { model: "m-1" };\nconst b = { size: 1 };\nconst c = ${object};\nuse(c.model);\n`,
        ),
        [model],
        object,
      );
    }
  });

  it("reads every alternative and every call", () => {
    assert.deepStrictEqual(resolve('use(a or b or "m-1")\n'), ["m-1 fallback"]);
    assert.deepStrictEqual(js('use(a || b || a || "m-1");\n'), [
      "m-1 fallback",
    ]);
    assert.deepStrictEqual(
      resolve(
        'class A:\n    def f(self, n, m):\n        use(m)\n\na = A()\na.f(1, "m-1")\na.f(1, m="m-2")\nother.f(1, "m-3")\n',
      ),
      ["m-1 constant", "m-2 constant"],
    );
    assert.deepStrictEqual(
      resolve(
        '@click.command()\n@click.option("--the-model", "-m", default="m-1")\ndef f(the_model):\n    use(the_model)\n',
      ),
      ["m-1 argument-default"],
    );
  });
});

describe("the work spent on a hostile source", () => {
  // Seconds of processor time, which other tests do not add to.
  const LIMIT = 2;
  const secondsSince = (start) => {
    const { system, user } = process.cpuUsage(start);
    return (system + user) / 1e6;
  };
  const layers = times(20, (l) =>
    times(4, (i) => {
      const bases = times(4, (j) => `L${l - 1}_${j},`);
      return `class L${l}_${i}${l ? `(${bases})` : ""}:\n    pass\n`;
    }),
  );
  const spreads = (count, rest) =>
    times(count, (i) => `const a${i + 1} = {${`...a${i},`.repeat(8)}};\n`) +
    rest;
  // Uses of one value, each of which starts a new search for it.
  const uses = (value, count = 20_000) => `use(${value})\n`.repeat(count);
  const shapes = {
    "a long chain of `or`": `use(${"a or ".repeat(50_000)}a)\n`,
    "a long chain of `or` with values": `x = (${times(20_000, (i) => `f("${i}") or `)}a)\n${uses("x", 5)}`,
    "a method that calls itself": `class A:\n    def f(self, a):\n${times(20, (i) => `        self.f(a.x${i})\n        a.f(a)\n`)}        use(a)\n`,
    "a parameter with a long blank type": `def f(m: A${" ".repeat(100_000)}x):\n    use(m)\n`,
    "a wide class with one base many times": `class A:\n    pass\nclass B(${"A,".repeat(50_000)}):\n    pass\n${uses("B.M")}`,
    "a wide object": `X = {${'"a": 1,'.repeat(150_000)}}\n${uses('X["z"]')}`,
    "an object with many spreads": `a = {}\nX = {${"**a,".repeat(50_000)}}\n${uses('X["z"]')}`,
    "bases that repeat": `class A0:\n    pass\n${times(30, (i) => `class A${i + 1}(A${i}, A${i}, A${i}, A${i}):\n    pass\n`)}use(A30.M)\n`,
    "functions of one name": `${"def f(): pass\n".repeat(50_000)}${uses("f()", 30_000)}`,
    "many parameters": `def f(${times(80_000, (i) => `p${i},`)}):\n${times(10_000, (i) => `    use(p${79_999 - i})\n`)}f(${"1,".repeat(80_000)})\n`,
    "layers of classes": `${layers}${uses("L19_0.M", 5000)}`,
  };
  for (const [name, source] of Object.entries(shapes)) {
    it(name, () => {
      const started = process.cpuUsage();
      assert.deepStrictEqual(resolveAll(source), []);
      const taken = secondsSince(started);
      assert.ok(taken < LIMIT, `${name}: ${taken} s`);
    });
  }

  const scripts = {
    "a long chain of `||`": `use(${"a || ".repeat(50_000)}a);\n`,
    "a long chain of `??`": `use(${"a ?? ".repeat(50_000)}a);\n`,
    "objects that hold each other": `const a = {${"...b,".repeat(8)}};\nconst b = {${"...a,".repeat(8)}};\nfunction f() {\n${uses("{ ...a }")}}\n`,
    "spreads that repeat": spreads(14, "use({ ...a14 });\n"),
  };
  for (const [name, source] of Object.entries(scripts)) {
    it(name, () => {
      const started = process.cpuUsage();
      assert.deepStrictEqual(resolveAll(source, "javascript", "model"), []);
      const taken = secondsSince(started);
      assert.ok(taken < LIMIT, `${name}: ${taken} s`);
    });
  }

  it("still resolves the other arguments of the file", () => {
    const long = `x = (${"a or ".repeat(210_000)}a)\n`;
    assert.deepStrictEqual(
      resolveAll(`${long}M = "m-1"\n${uses("x", 3)}use(M)\n`),
      ["m-1 constant"],
    );
  });
});
