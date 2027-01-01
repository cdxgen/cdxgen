import { assert, describe, it } from "poku";

import { createModelReferenceResolver } from "./aiModelReferences.js";
import { maskSource } from "./aiSourceMask.js";
import { createSourceStructure } from "./aiSourceStructure.js";

// The strings that the argument of `use(...)` can be, with how each was found.
const resolve = (source, language = "python", bindings = new Map()) => {
  const masked = maskSource(source, language);
  const structure = createSourceStructure(masked, language);
  const resolver = createModelReferenceResolver(structure, bindings);
  const open = source.lastIndexOf("use(") + 3;
  const [argument] = resolver.items(open);
  return resolver
    .stringsOf(argument.start, argument.end)
    .map((string) => `${string.value} ${string.source}`)
    .sort();
};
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
});
