import { assert, describe, it } from "poku";

import { resolveTheme } from "./theme.js";

// The levels of the 6x6x6 colour cube of the 256 colour palette.
const CUBE = [0, 95, 135, 175, 215, 255];

function rgb(index) {
  if (index >= 232) {
    const grey = 8 + (index - 232) * 10;
    return [grey, grey, grey];
  }
  const n = index - 16;
  return [CUBE[Math.floor(n / 36)], CUBE[Math.floor(n / 6) % 6], CUBE[n % 6]];
}

// Relative luminance and contrast ratio as WCAG 2 defines them.
function luminance(index) {
  const [r, g, b] = rgb(index).map((value) => {
    const c = value / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

const contrast = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);

await describe("256 colour indices of the theme", async () => {
  await it("have a contrast of at least 3:1 on black and on white", () => {
    const theme = resolveTheme({ color: true, depth: 256 });
    const styles = [
      theme.success,
      theme.warning,
      theme.failure,
      theme.muted,
      theme.accent,
      ...theme.barParts.map((_part, i) => (s) => theme.barStyle(i, s)),
    ];
    for (const style of styles) {
      const match = style("x").match(/\[38;5;(\d+)m/);
      assert.ok(match, JSON.stringify(style("x")));
      const index = Number(match[1]);
      assert.ok(index >= 16, `${index} follows the terminal palette`);
      const value = luminance(index);
      for (const [name, background] of [
        ["black", 0],
        ["white", 1],
      ]) {
        const ratio = contrast(value, background);
        assert.ok(ratio >= 3, `${index} on ${name}: ${ratio.toFixed(2)}:1`);
      }
    }
  });
});
