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

  it("keeps offsets after an emoji in a string or a comment", () => {
    const text = 'print("\u{1F680}")  # \u{1F680}\nask(model="m-1")\n';
    const masked = maskSource(text, "python");
    assert.strictEqual(masked.code.length, text.length);
    assert.strictEqual(masked.skeleton.length, text.length);
    assert.ok(isCodeAt(masked, text.indexOf('"m-1"')));
  });

  it("reads templates nested to any depth", () => {
    const open = "$" + "{";
    const depth = 50_000;
    const text = `const t = ${`\`${open}`.repeat(depth)}1${"}`".repeat(depth)};\nask({ model: "m-1" });\n`;
    const masked = maskSource(text, "javascript");
    assert.ok(isCodeAt(masked, text.indexOf('"m-1"')));
  });

  it("finds the end of a template after braces, strings and escapes", () => {
    const open = "$" + "{";
    for (const template of [
      `\`a ${open}{ b: { c: \`d\` } }} e\``,
      `\`\\\` \\${open} } {\``,
      `\`${open}f(\`${open}g}\`)}${open}h}\``,
    ]) {
      const text = `x = ${template}; ask("m-1"); y = \`open`;
      const masked = maskSource(text, "javascript");
      assert.ok(isCodeAt(masked, text.indexOf('"m-1"')), template);
      assert.ok(!isCodeAt(masked, text.indexOf("open", 20)), template);
    }
  });

  it("reads a line of open regular expressions once", () => {
    for (const unit of ["x = /[a-z(", "x = /[a]b[("]) {
      const text = unit.repeat(40_000);
      const startedAt = performance.now();
      maskSource(text, "javascript");
      // A new read of the line for every slash takes more than ten seconds.
      assert.ok(performance.now() - startedAt < 3000, unit);
    }
  });

  it("reads runs of blanks and open literals once", () => {
    const blanks = " ".repeat(50);
    for (const [language, unit] of [
      ["javascript", `${blanks}/`],
      ["javascript", "\n /"],
      ["javascript", "`${"],
      ["javascript", "'\\\n"],
      ["python", "'\n"],
      ["python", '"""a'],
    ]) {
      const text = `x${unit.repeat(400_000 / unit.length)}`;
      const startedAt = performance.now();
      const { skeleton } = maskSource(text, language);
      assert.strictEqual(skeleton.length, text.length);
      assert.ok(performance.now() - startedAt < 3000, unit);
    }
  });

  it("still blanks a regular expression after one that is open", () => {
    const text = 'a = /[b(\nc = /[/"]d[\\]"]/u; ask("m-1");\n';
    const masked = maskSource(text, "javascript");
    assert.ok(isCodeAt(masked, text.indexOf('"m-1"')));
    assert.ok(!isCodeAt(masked, text.indexOf("d[")));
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
