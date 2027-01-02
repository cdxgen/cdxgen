import { posix } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { createModelReferenceResolver } from "./aiModelReferences.js";
import { createProjectImports } from "./aiProjectImports.js";
import { maskSource } from "./aiSourceMask.js";
import { createSourceStructure } from "./aiSourceStructure.js";

const times = (count, line) =>
  Array.from({ length: count }, (_, i) => line(i)).join("");

// The names that `from b import x, y` and `import { x, y } from "b"` bind.
const bindingsOf = (source) =>
  new Map(
    [
      ...source.matchAll(/^from (\S+) import (.+)$/gmu),
      ...[...source.matchAll(/^import \{(.+)\} from "(.+)";$/gmu)].map(
        ([all, names, module]) => [all, module, names],
      ),
    ].flatMap(([, module, names]) =>
      names
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean)
        .map((name) => [name, { imported: name, local: name, module }]),
    ),
  );

// The strings that the calls of `use(...)` in the first file are given.
const resolve = (files) => {
  const load = (filePath) => {
    const language =
      posix.extname(filePath) === ".py" ? "python" : "javascript";
    const source = files[filePath];
    return {
      bindings: bindingsOf(source),
      filePath,
      structure: createSourceStructure(maskSource(source, language), language),
    };
  };
  const [first] = Object.keys(files);
  const { bindings, structure } = load(first);
  const resolver = createModelReferenceResolver(
    structure,
    bindings,
    createProjectImports(Object.keys(files), load).importerOf(
      first,
      structure.language,
    ),
  );
  return [...files[first].matchAll(/use\(/gu)].flatMap((match) => {
    const [argument] = resolver.items(match.index + 3);
    return resolver
      .stringsOf(argument.start, argument.end)
      .map((string) => `${string.value} ${string.source}`);
  });
};

describe("createProjectImports", () => {
  it("follows names, classes and functions of other files", () => {
    const b =
      'M = "m-1"\nclass A:\n    M = "m-2"\n\nclass B(A):\n    pass\n\nclass C(A):\n    pass\n\nclass D(B, C):\n    pass\n\nT = {"k": "m-3"}\ndef f():\n    return "m-4"\n';
    assert.deepStrictEqual(
      resolve({
        "a.py":
          'from b import M, D, T, f\nuse(M)\nuse(D.M)\nuse(T["k"])\nuse(f())\n',
        "b.py": b,
      }),
      ["m-1 constant", "m-2 constant", "m-3 constant", "m-4 constant"],
    );
    assert.deepStrictEqual(
      resolve({
        "src/a.ts":
          'import { base } from "./b";\nuse({ ...base }.model);\nconst o = { ...base };\nuse(o.model);\n',
        "src/b.ts": 'export const base = { model: "m-1" };\n',
      }).slice(-1),
      ["m-1 constant"],
    );
  });

  // Each of these asks the same hostile questions many times.
  const within = (files) => {
    const started = process.cpuUsage();
    const found = resolve(files);
    const { system, user } = process.cpuUsage(started);
    const taken = (system + user) / 1e6;
    assert.ok(taken < 2, `${taken} s of processor time`);
    return found;
  };

  it("bounds the work for layers of classes in another file", () => {
    const layers = times(20, (l) =>
      times(4, (i) => {
        const bases = times(4, (j) => `L${l - 1}_${j},`);
        return `class L${l}_${i}${l ? `(${bases})` : ""}:\n    pass\n`;
      }),
    );
    assert.deepStrictEqual(
      within({
        "a.py": `from b import L19_0, M\nuse(M)\n${"use(L19_0.M)\n".repeat(2000)}`,
        "b.py": `${layers}M = "m-1"\n`,
      }),
      ["m-1 constant"],
    );
  });

  it("bounds the work for files that import each other", () => {
    const names = (prefix) => times(200, (i) => `${prefix}${i},`);
    const file = (own, other, module) =>
      `from ${module} import ${names(other)}\n${times(200, (i) => {
        const at = (step) => `${other}${(i + step) % 200}`;
        return `${own}${i} = {"k": ${at(3)}["k"] or ${at(1)}["j"], **${at(1)}, **${at(2)}}\n`;
      })}`;
    assert.deepStrictEqual(
      within({
        "a.py": `${file("x", "y", "b")}${'use(x0["k"])\nuse(x0["z"])\n'.repeat(200)}`,
        "b.py": file("y", "x", "a"),
      }),
      [],
    );
  });

  it("bounds the chain of files that wait for each other", () => {
    const file = (own, other, module) =>
      `from ${module} import ${other}\nclass ${own}:\n${times(3000, (i) => `    m${i} = ${other}.m${i + 1}\n`)}`;
    assert.deepStrictEqual(
      within({
        "a.py": `${file("X", "Y", "b")}use(X.m0)\n`,
        "b.py": file("Y", "X", "a"),
      }),
      [],
    );
  });

  it("bounds the lookup of modules", () => {
    const directory = "x/".repeat(39);
    const imports = times(
      20_000,
      (i) => `import { a${i} } from "~/q${i}/models";\n`,
    );
    assert.deepStrictEqual(
      within({
        [`${directory}a.ts`]: `${imports}${times(20_000, (i) => `use(a${i});\n`)}`,
        "models.ts": "",
      }),
      [],
    );
    const dots = ".".repeat(300_000);
    assert.deepStrictEqual(
      within({
        "a.py": `from ${dots} import ${times(20_000, (i) => `a${i},`)}\n${times(20_000, (i) => `use(a${i})\n`)}`,
        "b.py": "",
      }),
      [],
    );
  });
});
