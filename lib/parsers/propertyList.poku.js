import { assert, describe, it } from "poku";

import { parsePropertyList } from "./propertyList.js";

const plain = (value) => JSON.parse(JSON.stringify(value));
const plist = (body) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n${body}\n</plist>\n`;

describe("parsePropertyList()", () => {
  it("reads dictionaries, arrays, texts and truth values", () => {
    const { value, isComplete } = parsePropertyList(
      plist(
        "<dict><key>a</key><string>x &lt;y&gt; &amp;amp; &#65;&#x42;</string><key>n</key><integer>12</integer><key>t</key><true/><key>f</key><false/><key>l</key><array><string>1</string><dict><key>k</key><string/></dict></array><key>d</key><data>AAAA</data><key>e</key><array/></dict>",
      ),
    );
    assert.strictEqual(isComplete, true);
    assert.deepStrictEqual(plain(value), {
      a: "x <y> &amp; AB",
      n: "12",
      t: true,
      f: false,
      l: ["1", { k: "" }],
      e: [],
    });
  });

  it("defines no entities and skips the document type", () => {
    const { value } = parsePropertyList(
      '<!DOCTYPE plist [<!ENTITY a "aaaaaaaa"><!ENTITY b "&a;&a;"><!ENTITY x SYSTEM "file:///etc/passwd">]><plist><dict><key>k</key><string>&b;&x;&#x110000;</string></dict></plist>',
    );
    assert.deepStrictEqual(plain(value), { k: "&b;&x;&#x110000;" });
  });

  it("keeps the entries before the place where a list is cut off", () => {
    const text = plist(
      "<dict><key>a</key><dict><key>v</key><string>1</string></dict><key>b</key><dict><key>v</key><string>2</string></dict></dict>",
    );
    const { value, isComplete } = parsePropertyList(
      text.slice(0, text.indexOf("<string>2")),
    );
    assert.strictEqual(isComplete, false);
    assert.deepStrictEqual(plain(value), { a: { v: "1" } });
  });

  it("keeps the other entries when an element inside one is not closed", () => {
    const { value } = parsePropertyList(
      plist(
        "<dict><key>a</key><dict><key>l</key><array><string>1</string></dict><key>b</key><dict><key>v</key><string>2</string></dict></array></dict>",
      ),
    );
    assert.strictEqual(value.b.v, "2");
  });

  it("does not let a key reach the prototype", () => {
    const { value } = parsePropertyList(
      plist(
        "<dict><key>__proto__</key><dict><key>polluted</key><true/></dict></dict>",
      ),
    );
    assert.strictEqual(Object.getPrototypeOf(value), null);
    assert.strictEqual({}.polluted, undefined);
  });

  it("stops at its limits", () => {
    const deep = parsePropertyList("<array>".repeat(100000));
    assert.strictEqual(deep.isComplete, false);
    const many = parsePropertyList(
      plist(`<array>${"<string>x</string>".repeat(100)}</array>`),
      { maxValues: 11 },
    );
    assert.strictEqual(many.isComplete, false);
    assert.strictEqual(many.value.length, 10);
  });

  it("gives nothing for a text that is no property list", () => {
    for (const text of ["", "<", "<!--", "<!DOCTYPE a [", "</dict>", "x"]) {
      assert.strictEqual(parsePropertyList(text).value, undefined, text);
    }
  });
});
