import { assert, describe, it } from "poku";

import { stringWidth, stripAnsi } from "./text.js";
import {
  fitText,
  formatCount,
  formatDuration,
  renderBar,
  renderShareBar,
  resolveTheme,
} from "./theme.js";

const ESC = String.fromCharCode(27);
const unicode = resolveTheme({ color: false, unicode: true });
const ascii = resolveTheme({ color: false, unicode: false });

/**
 * The RGB value of an xterm 256 colour index from the colour cube or the grey
 * ramp.
 *
 * @param {number} index Colour index, 16 or above
 * @returns {number[]} Red, green and blue
 */
function xtermRgb(index) {
  if (index >= 232) {
    const grey = 8 + (index - 232) * 10;
    return [grey, grey, grey];
  }
  const cube = index - 16;
  return [Math.floor(cube / 36), Math.floor(cube / 6) % 6, cube % 6].map(
    (step) => (step === 0 ? 0 : 55 + step * 40),
  );
}

/**
 * WCAG relative luminance.
 *
 * @param {number[]} rgb Colour
 * @returns {number} Luminance from 0 to 1
 */
function luminance(rgb) {
  const [r, g, b] = rgb.map((value) => {
    const s = value / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

await describe("resolveTheme", async () => {
  await it("returns text unchanged without colour", () => {
    for (const style of [
      "success",
      "warning",
      "failure",
      "muted",
      "accent",
      "strong",
    ]) {
      assert.strictEqual(unicode[style]("x"), "x");
    }
    assert.strictEqual(unicode.barStyle(2, "x"), "x");
  });

  await it("gives every state and bar part its own character", () => {
    for (const theme of [unicode, ascii]) {
      const { success, warning, failure, skipped, note } = theme.symbols;
      assert.strictEqual(
        new Set([success, warning, failure, skipped, note]).size,
        5,
      );
      assert.strictEqual(new Set(theme.barParts).size, 6);
    }
    for (const value of [
      ...Object.values(ascii.symbols).flat(),
      ...ascii.barParts,
    ]) {
      assert.ok(
        [...value].every((char) => char.codePointAt(0) < 127),
        value,
      );
    }
  });

  await it("uses 256 colours that show on black and on white", () => {
    const theme = resolveTheme({ color: true, depth: 256 });
    const styled = [
      theme.success("x"),
      theme.warning("x"),
      theme.failure("x"),
      theme.muted("x"),
      theme.accent("x"),
      ...theme.barParts.map((_part, index) => theme.barStyle(index, "x")),
    ];
    for (const text of styled) {
      const index = Number(text.split("38;5;")[1].split("m")[0]);
      const level = luminance(xtermRgb(index));
      assert.ok((level + 0.05) / 0.05 >= 3, `${index} on black`);
      assert.ok(1.05 / (level + 0.05) >= 3, `${index} on white`);
    }
  });

  await it("uses the terminal's palette with 16 colours", () => {
    const theme = resolveTheme({ color: true, depth: 16 });
    assert.strictEqual(theme.success("x"), `${ESC}[32mx${ESC}[39m`);
    assert.strictEqual(theme.muted("x"), `${ESC}[2mx${ESC}[22m`);
  });
});

await describe("bars", async () => {
  await it("draws eighths of a cell and pads to the width", () => {
    assert.strictEqual(renderBar(unicode, 1, 2, 4), "██  ");
    assert.strictEqual(renderBar(unicode, 9, 64, 8), "█▏      ");
    assert.strictEqual(renderBar(unicode, 1, 100000, 4), "▏   ");
    assert.strictEqual(renderBar(ascii, 1, 2, 4), "##  ");
    assert.strictEqual(renderBar(ascii, 0, 2, 4), "    ");
    assert.strictEqual(renderBar(ascii, 5, 0, 4), "    ");
    assert.strictEqual(renderBar(ascii, 9, 3, 4), "####");
  });

  await it("shares exactly the width, with a cell for every part", () => {
    const parts = [{ value: 5000 }, { value: 1 }, { value: 1 }, { value: 0 }];
    assert.strictEqual(renderShareBar(ascii, parts, 10), "########=+");
    for (const width of [1, 2, 7, 40, 119]) {
      assert.strictEqual(
        stringWidth(renderShareBar(unicode, parts, width)),
        width,
      );
    }
    assert.strictEqual(renderShareBar(ascii, [], 3), "   ");
  });
});

await describe("text", async () => {
  await it("cuts with an ellipsis and keeps escapes whole", () => {
    assert.strictEqual(fitText("abcdef", 6, unicode), "abcdef");
    assert.strictEqual(fitText("abcdef", 4, unicode), "abc…");
    assert.strictEqual(fitText("abcdef", 4, ascii), "a...");
    assert.strictEqual(fitText("abcdef", 2, ascii), "..");
    const cut = fitText(`${ESC}[31mabcdef${ESC}[39m`, 4, unicode);
    assert.strictEqual(stripAnsi(cut), "abc…");
    assert.ok(cut.endsWith(`${ESC}[0m`));
    const linked = `${ESC}]8;;https://x.test/${ESC}\\abcdef${ESC}]8;;${ESC}\\`;
    assert.ok(fitText(linked, 4, unicode).endsWith(`…${ESC}]8;;${ESC}\\`));
  });

  await it("groups counts and writes durations", () => {
    assert.strictEqual(formatCount(6921), "6,921");
    assert.strictEqual(formatCount(1234567), "1,234,567");
    assert.strictEqual(formatCount(undefined), "0");
    assert.strictEqual(formatDuration(400), "0.4s");
    assert.strictEqual(formatDuration(7300), "7.3s");
    assert.strictEqual(formatDuration(59_990), "1m 00s");
    assert.strictEqual(formatDuration(125_000), "2m 05s");
    assert.strictEqual(formatDuration(3_720_000), "1h 02m");
  });
});
