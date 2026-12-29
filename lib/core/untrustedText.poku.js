import { assert, describe, it } from "poku";

import {
  boundUntrustedName,
  decodeUntrustedName,
  MAX_UNTRUSTED_NAME_CHARS,
} from "./untrustedText.js";

describe("boundUntrustedName()", () => {
  it("keeps the names that certificates usually carry", () => {
    for (const name of [
      "alice@example.com",
      "*.example.org",
      "DOMAIN\\alice",
      "2001:db8::1",
      "Zoë Müller",
      "山田",
      "x {{ name }} $&",
    ]) {
      assert.strictEqual(boundUntrustedName(name), name);
    }
    assert.strictEqual(boundUntrustedName(undefined), "");
  });

  it("escapes what is invisible or changes how text is displayed", () => {
    assert.strictEqual(
      boundUntrustedName("a\u001b[2J\u0000\r\n\u009b"),
      "a\\u001b[2J\\u0000\\u000d\\u000a\\u009b",
    );
    for (const codePoint of [
      0x00a0, 0x00ad, 0x034f, 0x061c, 0x115f, 0x200b, 0x200f, 0x2028, 0x202e,
      0x2066, 0x2800, 0x3164, 0xd800, 0xe000, 0xfe0f, 0xfeff, 0xe0041,
    ]) {
      const bounded = boundUntrustedName(
        `a${String.fromCodePoint(codePoint)}b`,
      );
      assert.ok(/^a(\\u[0-9a-f]{4}){1,2}b$/.test(bounded), bounded);
    }
  });

  it("redacts credentials", () => {
    assert.strictEqual(
      boundUntrustedName(`id ghp_${"a1B2".repeat(9)}`),
      "id [redacted]",
    );
    assert.strictEqual(
      boundUntrustedName("https://user:pass@ci.example.com/run?token=abc"),
      "https://ci.example.com/run",
    );
  });

  it("marks a cut, leaves no half character and is stable", () => {
    const whole = "n".repeat(MAX_UNTRUSTED_NAME_CHARS);
    assert.strictEqual(boundUntrustedName(whole), whole);
    for (const name of [
      `${whole}n`,
      "n".repeat(1_000_000),
      `${"n".repeat(MAX_UNTRUSTED_NAME_CHARS - 1)}\u{1f600}`,
      `${"n".repeat(MAX_UNTRUSTED_NAME_CHARS - 3)}\u001b`,
      "\u202e".repeat(500),
    ]) {
      const bounded = boundUntrustedName(name);
      assert.ok(
        /^n+... \(truncated\)$|^(\\u202e)+... \(truncated\)$/.test(bounded),
      );
      assert.ok(bounded.length <= MAX_UNTRUSTED_NAME_CHARS + 15);
      assert.strictEqual(boundUntrustedName(bounded), bounded);
    }
  });
});

describe("decodeUntrustedName()", () => {
  it("reads UTF-8 and writes other bytes as escapes", () => {
    assert.strictEqual(decodeUntrustedName(Buffer.from("Zoë")), "Zoë");
    assert.strictEqual(decodeUntrustedName(Buffer.from("\ufeffa")), "\ufeffa");
    assert.strictEqual(
      decodeUntrustedName(Buffer.from([0x61, 0xff, 0xc3])),
      "a\\xff\\xc3",
    );
  });
});
