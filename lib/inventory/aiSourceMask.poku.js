import { assert, describe, it } from "poku";

import { isCodeAt, maskLanguageForPath, maskSource } from "./aiSourceMask.js";

describe("aiSourceMask", () => {
  it("keeps offsets and line breaks in every view", () => {
    const python = 'x = 1  # note\ny = """a\nb"""\nz = "q"\n';
    const masked = maskSource(python, "python");
    assert.strictEqual(masked.code.length, python.length);
    assert.strictEqual(masked.skeleton.length, python.length);
    assert.strictEqual(
      masked.code.split("\n").length,
      python.split("\n").length,
    );
    assert.ok(!masked.code.includes("note"));
    assert.ok(!masked.code.includes("a\nb"), "a docstring is blanked");
    assert.ok(masked.code.includes('"q"'), "a one-line literal is readable");
    assert.ok(!masked.skeleton.includes("q"), "string contents are blanked");
  });

  it("reads JavaScript comments, templates and regular expressions", () => {
    const templateOpen = "$" + "{";
    const source = [
      '// model: "a"',
      '/* model: "b" */',
      'const re = /model: "c"/u;',
      `const t = \`x ${templateOpen}y(\`z\`)} model: "d"\`;`,
      'const real = { model: "e" };',
    ].join("\n");
    const masked = maskSource(source, "javascript");
    for (const hidden of ['"a"', '"b"', '"c"', '"d"']) {
      assert.ok(!masked.skeleton.includes(hidden), hidden);
    }
    assert.ok(masked.code.includes('model: "e"'));
    const index = masked.code.indexOf('"e"');
    assert.ok(isCodeAt(masked, index), "the opening quote is code");
    assert.ok(!isCodeAt(masked, masked.code.indexOf("e", index + 1)));
  });

  it("masks only Python and JavaScript sources", () => {
    assert.strictEqual(maskLanguageForPath("a/b.py"), "python");
    assert.strictEqual(maskLanguageForPath("a/b.TSX"), "javascript");
    assert.strictEqual(maskLanguageForPath("a/b.vue"), undefined);
    assert.strictEqual(maskLanguageForPath("a/b.ipynb"), undefined);
    const text = "# kept\n";
    assert.strictEqual(maskSource(text, undefined).code, text);
  });
});
