import { assert, describe, it } from "poku";

import {
  isDeclaredInConfig,
  modelsInMappings,
  textSourcesOf,
} from "./aiEmbeddedSource.js";

const notebook = (cells, metadata = {}) =>
  JSON.stringify({ cells, metadata, nbformat: 4, nbformat_minor: 5 }, null, 1);
const codeCell = (source, metadata = {}) => ({
  cell_type: "code",
  metadata,
  outputs: [],
  source,
});
const read = (raw) => textSourcesOf("a.ipynb", raw);
const languagesOf = (sources) => sources.map((source) => source.language);

const assertAligned = ({ masked }) => {
  assert.strictEqual(masked.code.length, masked.raw.length);
  assert.strictEqual(masked.skeleton.length, masked.raw.length);
};

const elapsed = (run) => {
  const start = performance.now();
  run();
  return performance.now() - start;
};

describe("notebook sources", () => {
  it("joins the cells of the kernel in order", () => {
    const sources = read(
      notebook([codeCell(["a = 1\n", "b = 2"]), codeCell("c = a\nd = b")]),
    );
    assert.strictEqual(sources.length, 1);
    assertAligned(sources[0]);
    assert.strictEqual(sources[0].language, "python");
    assert.strictEqual(sources[0].masked.code, "a = 1\nb = 2\nc = a\nd = b\n");
  });

  it("maps offsets to the lines of the file", () => {
    const raw = notebook([
      codeCell(['x = "\\"quoted\\\\"\n', "second = 1\n"]),
      codeCell("third = 1\nfourth = 1"),
    ]);
    const [source] = read(raw);
    const lines = raw.split("\n");
    for (const name of ["second", "third", "fourth"]) {
      const line = source.lineAt(source.masked.code.indexOf(name));
      assert.ok(lines[line - 1].includes(name), `${name} at ${line}`);
    }
    const [minified] = read(JSON.stringify(JSON.parse(raw)));
    assert.strictEqual(
      minified.lineAt(minified.masked.code.indexOf("third")),
      1,
    );
  });

  it("takes the language from the kernel and the cell", () => {
    const languageFor = (metadata) =>
      read(notebook([codeCell("x")], metadata))[0].language;
    assert.strictEqual(languageFor({}), "python");
    assert.strictEqual(
      languageFor({ kernelspec: { name: "my-project-env" } }),
      "python",
    );
    assert.strictEqual(
      languageFor({ language_info: { name: "javascript" } }),
      "javascript",
    );
    assert.strictEqual(
      languageFor({ kernelspec: { language: "typescript", name: "deno" } }),
      "javascript",
    );
    assert.strictEqual(languageFor({ kernelspec: { name: "ir" } }), "r");
    assert.strictEqual(
      languageFor({ kernelspec: { name: "julia-1.9" } }),
      "julia",
    );
    const mixed = read(
      notebook([
        codeCell("const a = 1; // note", {
          vscode: { languageId: "javascript" },
        }),
        codeCell("select model from t", { vscode: { languageId: "sql" } }),
        codeCell("b = 1"),
      ]),
    );
    assert.deepStrictEqual(languagesOf(mixed), ["python", "javascript"]);
    assert.ok(mixed[1].masked.code.startsWith("const a = 1;"));
    assert.ok(!mixed[1].masked.code.includes("note"));
  });

  it("reads each cell magic as the language it names", () => {
    const sources = read(
      notebook([
        codeCell("%%capture\n%%bash\ncurl x"),
        codeCell("%%html\n<b>never</b>"),
        codeCell("%%script false --no-raise-error\nnever = 1"),
        codeCell("%%ai openai-chat:gpt-4o\nnever"),
        codeCell("%%time\nkept = 1"),
        codeCell("%%writefile notes.txt\nnever"),
        codeCell("%%writefile -a 'src/app.ts'\nconst written = 1;"),
        codeCell("%sql\nselect never"),
        codeCell("%%python\napart = 1"),
      ]),
    );
    assert.deepStrictEqual(languagesOf(sources), [
      "python",
      undefined,
      "javascript",
      "python",
    ]);
    assert.ok(sources[0].masked.code.includes("kept = 1"));
    assert.ok(!sources[0].masked.code.includes("apart"));
    for (const { masked } of sources) {
      assert.ok(!masked.code.includes("never"), masked.code);
      assert.ok(!masked.code.includes("%%"));
    }
  });

  it("tells line magics from the modulo operator", () => {
    const [python, shell] = read(
      notebook([
        codeCell(
          [
            "%pip install hidden",
            "!curl first \\",
            "  second",
            "%time shown(1)",
            'text = """',
            '%(name)s""" % values',
            "total = (a",
            "  %b",
            "  != c)",
            "last = 1",
          ].join("\n"),
        ),
      ]),
    );
    assertAligned(python);
    assertAligned(shell);
    const { code } = python.masked;
    assert.ok(!code.includes("hidden"));
    assert.ok(!code.includes("first"));
    assert.ok(!code.includes("second"));
    for (const kept of ["shown(1)", "% values", "  %b", "  != c)", "last"]) {
      assert.ok(code.includes(kept), kept);
    }
    assert.ok(shell.masked.code.includes("curl first"));
    assert.ok(shell.masked.code.includes("second"));
    assert.ok(!shell.masked.code.includes("shown"));
  });

  it("gives an empty text for a notebook without code", () => {
    for (const raw of [
      "",
      "not json",
      "null",
      "[]",
      '{"cells": 3}',
      '{"cells": [null, 1, {"cell_type": "code"}]}',
      notebook([]),
    ]) {
      const sources = read(raw);
      assert.strictEqual(sources.length, 1, raw);
      assert.strictEqual(sources[0].masked.code.trim(), "", raw);
      assert.strictEqual(sources[0].lineAt(0), 1, raw);
    }
  });

  it("reads a notebook that starts with a byte order mark", () => {
    const [source] = read(`\uFEFF${notebook([codeCell("a = 1")])}`);
    assert.ok(source.masked.code.startsWith("a = 1"));
  });

  it("keeps the lines and the models of a notebook with many parts", () => {
    const count = 500;
    const raw = notebook([
      ...Array.from({ length: count }, (_, index) =>
        codeCell(["%%python\n", "", `m${index} = 1\n`]),
      ),
      ...Array.from({ length: count }, (_, index) =>
        codeCell(`k${index} = 1`, {
          vscode: { languageId: `lang${"x".repeat(index)}` },
        }),
      ),
    ]);
    const sources = read(raw);
    assert.ok(sources.length < 250, `${sources.length} texts`);
    const lines = raw.split("\n");
    for (let index = 0; index < count; index += 1) {
      for (const name of [`m${index} = 1`, `k${index} = 1`]) {
        const source = sources.find(({ masked }) => masked.code.includes(name));
        const line = source.lineAt(source.masked.code.indexOf(name));
        assert.ok(lines[line - 1].includes(name), `${name} at ${line}`);
      }
    }
  });

  it("splits the code of a notebook at the size of the largest file", () => {
    const cell = `m = 1\n${"#".repeat(3 * 1024 * 1024)}`;
    const sources = read(
      notebook(
        [cell, cell, cell, `${cell}${cell}${cell}`, "n = 1"].map((source) =>
          codeCell(source),
        ),
      ),
    );
    assert.deepStrictEqual(
      sources.map(({ masked }) => masked.code.match(/\w = 1/gu)),
      [
        ["m = 1", "m = 1"],
        ["m = 1", "n = 1"],
      ],
    );
  });

  it("reads runs of carriage returns once", () => {
    const returns = "\r".repeat(200_000);
    assert.ok(elapsed(() => read(notebook([codeCell(returns)]))) < 3000);
    assert.ok(elapsed(() => textSourcesOf("a.yaml", returns)) < 3000);
    const keys = "model:\r\r".repeat(300_000);
    assert.ok(elapsed(() => modelsInMappings("a.yaml", keys)) < 3000);
    const { masked } = textSourcesOf(
      "a.yaml",
      "a: 1\r\n  # b\r\nc: 2 # d\r\n",
    )[0];
    assert.strictEqual(masked.code, "a: 1\r\n     \r\nc: 2 # d\r\n");
  });

  it("stays linear on large outputs and hostile input", () => {
    const withOutput = JSON.parse(notebook([codeCell("a = 1")]));
    withOutput.cells[0].outputs = [
      { data: { "image/png": "A".repeat(2e7) }, text: ["\\".repeat(1e6)] },
    ];
    withOutput.cells.push(codeCell("z = 1"));
    const raw = JSON.stringify(withOutput);
    assert.ok(elapsed(() => read(raw)) < 5000);
    for (const text of [
      "%".repeat(2e5),
      "!\n".repeat(2e5),
      "%%time\n".repeat(1e5),
      " ".repeat(1e6),
      "(\n".repeat(2e5),
      `!${"\\\n".repeat(2e5)}`,
    ]) {
      const hostile = notebook([codeCell(text)]);
      const time = elapsed(() => read(hostile));
      assert.ok(time < 5000, `${JSON.stringify(text.slice(0, 8))} ${time}`);
    }
    const deep = `{"a":${"[".repeat(1e5)}${"]".repeat(1e5)},"cells":[]}`;
    assert.ok(elapsed(() => read(deep)) < 5000);
  });
});

describe("component sources", () => {
  const code = (raw, name = "a.vue") => {
    const [source] = textSourcesOf(name, raw);
    assertAligned(source);
    assert.strictEqual(source.masked.raw, raw);
    return source.masked.code;
  };

  it("keeps script code at its offsets", () => {
    const raw = [
      "<p>\u0130 \u{1F680} text</p>",
      '<SCRIPT setup generic="T extends A<B>">',
      "one();",
      "</SCRIPT>",
      "<script>",
      "two();",
    ].join("\r\n");
    const scripts = code(raw);
    assert.strictEqual(scripts.indexOf("one();"), raw.indexOf("one();"));
    assert.strictEqual(scripts.indexOf("two();"), raw.indexOf("two();"));
    assert.ok(!scripts.includes("text"));
  });

  it("ends a script where the compilers end it", () => {
    const scripts = code(
      '<script>a("</script>"); never();</p><script>b("<\\/script>"); c();</script>',
    );
    assert.ok(!scripts.includes("never"));
    assert.ok(scripts.includes("c();"));
  });

  it("does not take comments or data blocks for scripts", () => {
    const scripts = code(
      '<!-- <script>never()</script> "https://a.example" --><script type="application/json">never()</script><script>s = "<!--"; a();</script><i/><!-- <script>never() -->',
      "a.svelte",
    );
    assert.ok(!scripts.includes("never"));
    assert.ok(!scripts.includes("a.example"));
    assert.ok(scripts.includes("a();"));
  });

  it("keeps the quoted URLs of markup out of the skeleton", () => {
    const raw =
      '<a href="https://a.example/v1">b https://c.example</a><script>d()</script>';
    const [{ masked }] = textSourcesOf("a.svelte", raw);
    const index = raw.indexOf("https");
    assert.strictEqual(masked.code.indexOf("https://a.example/v1"), index);
    assert.ok(!masked.code.includes("c.example"));
    assert.strictEqual(masked.skeleton[index], " ");
  });

  it("stays linear on hostile markup", () => {
    for (const piece of [
      "<!--",
      "<script",
      "<script>",
      "<script></script>",
      "<!-- -->",
      "<scripted>",
      '"https://',
      "<script a='",
    ]) {
      const raw = piece.repeat(1e5);
      const time = elapsed(() => textSourcesOf("a.vue", raw));
      assert.ok(time < 5000, `${piece} ${time}`);
    }
  });
});

describe("models in configuration", () => {
  const declared = (text, value, file = "a.md") => {
    const valueIndex = text.indexOf(value);
    return isDeclaredInConfig(file, text, {
      index: text.indexOf("model"),
      value,
      valueIndex,
    });
  };

  it("keeps a value that is the whole entry of a key", () => {
    assert.ok(declared("model: gpt-4o", "gpt-4o"));
    assert.ok(declared("a: b\r\n  - model: opus[1m]  # note\r\n", "opus"));
    assert.ok(declared("small-model: m/claude@2025\n", "m/claude"));
    assert.ok(declared('so model="gpt-4o" is set', "gpt-4o"));
    assert.ok(declared("{ a: 1, model: gpt-4o }", "gpt-4o", "a.yml"));
  });

  it("rejects types, schema properties and prose", () => {
    assert.ok(!declared("model: string\n", "string"));
    assert.ok(!declared('model: "string"\n', "string"));
    assert.ok(!declared("model: inherit\n", "inherit"));
    assert.ok(!declared("model:\n  type: object", "type"));
    assert.ok(!declared("our threat model: what we do", "what"));
    assert.ok(!declared("model: the name of it", "the"));
    assert.ok(!declared("model: Item;", "Item"));
    assert.ok(!declared("const a = { model: picked };", "picked"));
    assert.ok(!declared(`${" ".repeat(1000)}model: late`, "late"));
  });
});

describe("modelsInMappings", () => {
  const namesIn = (text, filePath = "a.yaml") =>
    modelsInMappings(filePath, text).map((model) => {
      assert.ok(text.startsWith(model.value, model.valueIndex));
      return model.value;
    });

  it("reads the name below a model key", () => {
    assert.deepStrictEqual(namesIn("model:\n  name: org/m\n"), ["org/m"]);
    assert.deepStrictEqual(namesIn("model:\n  name: gpt-4o\n"), ["gpt-4o"]);
    assert.deepStrictEqual(
      namesIn(
        "a:\r\n  - model:\r\n\r\n      temperature: 0\r\n      id: 'my-tune' # x\r\n",
      ),
      ["my-tune"],
    );
    assert.deepStrictEqual(
      namesIn("model:\n  options:\n    name: org/no\n  name: org/yes\n"),
      ["org/yes"],
    );
  });

  it("leaves out names of other things", () => {
    for (const text of [
      "model:\n  name: Corolla\n  year: 2020\n",
      "model:\n  name: string\n  type: object\n",
      "model:\n  name: configs/base.yaml\n",
      "model:\nname: org/m\n",
      "model:\n  options:\n    name: org/m\n",
      "data_model:\n  name: org/m\n",
      "model:\n  name:\n  temperature: 1\n",
    ]) {
      assert.deepStrictEqual(namesIn(text), [], text);
    }
    assert.deepStrictEqual(namesIn("model:\n  name: org/m\n", "a.sh"), []);
  });
});
