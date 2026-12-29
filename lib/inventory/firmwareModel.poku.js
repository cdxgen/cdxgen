import { assert, describe, it } from "poku";

import {
  addFirmwareProperty,
  firmwareImageRef,
  firmwarePartRef,
  firmwarePropertyValue,
  firmwareText,
} from "./firmwareModel.js";

describe("firmware model", () => {
  it("names an image and its parts by the hash and the path", () => {
    assert.strictEqual(firmwareImageRef("ABCD"), "firmware:abcd");
    assert.strictEqual(firmwarePartRef("abcd", "0.1.2"), "firmware:abcd#0.1.2");
  });

  it("removes control characters and bounds the length", () => {
    assert.strictEqual(firmwareText("a\u0000\u001b[31mb\u202ec"), "a [31mb c");
    assert.strictEqual(firmwareText("x".repeat(50), 10), "xxxxxxx...");
    assert.strictEqual(firmwareText(undefined), "");
  });

  it("keeps a repeated property once per value", () => {
    const component = {};
    addFirmwareProperty(component, "diagnostic", "a: b");
    addFirmwareProperty(component, "diagnostic", "a: b");
    addFirmwareProperty(component, "diagnostic", "c: d");
    addFirmwareProperty(component, "size", undefined);
    addFirmwareProperty(component, "offset", 0);
    assert.deepStrictEqual(component.properties, [
      { name: "cdx:firmware:diagnostic", value: "a: b" },
      { name: "cdx:firmware:diagnostic", value: "c: d" },
      { name: "cdx:firmware:offset", value: "0" },
    ]);
    assert.strictEqual(firmwarePropertyValue(component, "offset"), "0");
  });
});
