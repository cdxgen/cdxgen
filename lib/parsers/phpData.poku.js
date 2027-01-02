import { assert, describe, it } from "poku";

import { parsePhpArrayFile, parseSerializedPhp } from "./phpData.js";

const plain = (value) => JSON.parse(JSON.stringify(value ?? null));
const unserialize = (text) => parseSerializedPhp(Buffer.from(text));

describe("parseSerializedPhp()", () => {
  it("reads each kind of value", () => {
    assert.deepStrictEqual(
      plain(
        unserialize(
          'a:6:{s:4:"name";s:7:"a";b"é";i:0;i:-3;s:1:"f";d:1.5;s:1:"t";b:1;s:1:"n";N;s:1:"l";a:1:{i:0;b:0;}}',
        ),
      ),
      { name: 'a";b"é', 0: -3, f: 1.5, t: true, n: null, l: { 0: false } },
    );
  });

  it("gives an array no prototype", () => {
    const value = unserialize('a:1:{s:9:"__proto__";a:1:{s:1:"x";i:1;}}');
    assert.strictEqual(Object.getPrototypeOf(value), null);
    assert.strictEqual({}.x, undefined);
    assert.strictEqual(
      Object.getOwnPropertyDescriptor(value, "__proto__").value.x,
      1,
    );
  });

  it("refuses objects, references and damaged data", () => {
    for (const text of [
      "",
      "a",
      "x:1;",
      'O:8:"stdClass":0:{}',
      'C:1:"A":0:{}',
      "a:1:{i:0;R:1;}",
      'a:1:{s:1:"a";}',
      'a:99999999999:{s:1:"a";i:1;}',
      's:5:"abc";',
      's:99999999999999999999:"abc";',
      's:-1:"";',
      `i:${"1".repeat(1000)};`,
      "a:1:{a:0:{}i:1;}",
      "a:1:{i:0;".repeat(100),
    ]) {
      assert.strictEqual(unserialize(text), undefined, text.slice(0, 40));
    }
  });
});

describe("parsePhpArrayFile()", () => {
  it("reads the file Composer writes", () => {
    const text = `<?php return array(
    'root' => array(
        'name' => 'acme/it\\'s',
        'pretty_version' => '2.0.0',
        'reference' => null,
        'install_path' => __DIR__ . '/../../',
        'aliases' => array(),
        'dev' => false,
    ),
    'list' => ['a', 1, TRUE,],
);
`;
    assert.deepStrictEqual(plain(parsePhpArrayFile(text)), {
      root: {
        name: "acme/it's",
        pretty_version: "2.0.0",
        reference: null,
        install_path: null,
        aliases: {},
        dev: false,
      },
      list: { 0: "a", 1: 1, 2: true },
    });
  });

  it("evaluates nothing and refuses what is not an array literal", () => {
    for (const text of [
      "",
      "<?php echo 1;",
      "<?php return 1;",
      "<?php return array('a' => system('id'));",
      "<?php return array('a' => \"$b\");",
      "<?php return array('a' => `id`);",
      "<?php return array('a'",
      "<?php return array('a' 'b');",
      `<?php return ${"array(".repeat(100)}`,
    ]) {
      assert.strictEqual(parsePhpArrayFile(text), undefined, text.slice(0, 50));
    }
  });

  it("reads hostile text in linear time", () => {
    const start = Date.now();
    for (const text of [
      `<?php${" ".repeat(2_000_000)}`,
      `<?php return '${"\\a".repeat(1_000_000)}`,
      `<?php return array(${"'a',".repeat(300_000)}`,
      `<?php return ${"a".repeat(2_000_000)}`,
    ]) {
      assert.strictEqual(parsePhpArrayFile(text), undefined);
    }
    assert.ok(Date.now() - start < 5000);
  });
});
