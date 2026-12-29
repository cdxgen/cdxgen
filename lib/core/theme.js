/**
 * Colours, symbols and bar glyphs for terminal output, named by meaning.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import { ANSI_PATTERN, stringWidth } from "./text.js";

// Parameters for the SGR sequence of each meaning. The 16 colour values follow
// the palette of the terminal, so their contrast is the choice of its theme.
// The 256 colour indices are fixed and have a contrast of at least 3:1 against
// both black and white.
const PALETTES = {
  16: {
    success: "32",
    warning: "33",
    failure: "31",
    accent: "35",
    muted: null,
    bars: ["34", "32", "33", "35", "36", "31"],
  },
  256: {
    success: "38;5;28",
    warning: "38;5;136",
    failure: "38;5;160",
    accent: "38;5;32",
    muted: "38;5;243",
    bars: ["38;5;32", "38;5;28", "38;5;136", "38;5;133", "38;5;30", "38;5;166"],
  },
};

// Every state has its own character, so colour is never the only signal.
const UNICODE_SYMBOLS = Object.freeze({
  success: "✔",
  warning: "!",
  failure: "✖",
  skipped: "→",
  note: "•",
  bullet: "·",
  ellipsis: "…",
  separator: "·",
  times: "×",
  frames: Object.freeze(["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
});

const ASCII_SYMBOLS = Object.freeze({
  success: "+",
  warning: "!",
  failure: "x",
  skipped: "~",
  note: "*",
  bullet: "-",
  ellipsis: "...",
  separator: "|",
  times: "x",
  frames: Object.freeze(["-", "\\", "|", "/"]),
});

const UNICODE_BAR_PARTS = Object.freeze(["█", "▓", "▒", "░", "▚", "▞"]);
const ASCII_BAR_PARTS = Object.freeze(["#", "=", "+", "-", ":", "."]);
const EIGHTHS = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];

// An SGR or other CSI sequence, or an OSC sequence such as a hyperlink. Both
// take no cell on screen.
const ESCAPE_PATTERN = `${ANSI_PATTERN}|\\u001B\\][^\\u0007\\u001B]*(?:\\u0007|\\u001B\\\\)`;

/**
 * @typedef {object} Theme
 * @property {boolean} color Whether the style functions add colour
 * @property {boolean} unicode Whether the symbols are unicode
 * @property {(s: string) => string} success Style for a good outcome
 * @property {(s: string) => string} warning Style for something to check
 * @property {(s: string) => string} failure Style for a failure
 * @property {(s: string) => string} muted Style for secondary text
 * @property {(s: string) => string} accent Style for highlights
 * @property {(s: string) => string} strong Style for emphasis
 * @property {{success: string, warning: string, failure: string, skipped: string, note: string, bullet: string, ellipsis: string, separator: string, times: string, frames: readonly string[]}} symbols Characters by meaning
 * @property {readonly string[]} barParts Six distinct fill characters
 * @property {(index: number, s: string) => string} barStyle Style for the bar part at an index
 */

/**
 * Build a theme. Without colour every style function returns its input.
 *
 * @param {object} [options] Theme inputs
 * @param {boolean} [options.color] Add colour and bold
 * @param {boolean} [options.unicode] Use unicode symbols
 * @param {16|256} [options.depth] Number of colours the terminal has
 * @returns {Theme} Theme
 */
export function resolveTheme({
  color = false,
  unicode = true,
  depth = 16,
} = {}) {
  const palette = PALETTES[depth === 256 ? 256 : 16];
  const paint = (open, close) =>
    color ? (s) => `\x1b[${open}m${s}\x1b[${close}m` : (s) => `${s}`;
  const foreground = (code) => paint(code, "39");
  const muted = palette.muted ? foreground(palette.muted) : paint("2", "22");
  const bars = palette.bars.map(foreground);
  return {
    color: !!color,
    unicode: !!unicode,
    success: foreground(palette.success),
    warning: foreground(palette.warning),
    failure: foreground(palette.failure),
    muted,
    accent: foreground(palette.accent),
    strong: paint("1", "22"),
    symbols: unicode ? UNICODE_SYMBOLS : ASCII_SYMBOLS,
    barParts: unicode ? UNICODE_BAR_PARTS : ASCII_BAR_PARTS,
    barStyle: (index, s) => bars[Math.abs(index) % bars.length](s),
  };
}

/**
 * Draw one bar for a value out of a maximum, padded to the width. Unicode bars
 * are exact to an eighth of a cell. A value above zero always shows something.
 *
 * @param {Theme} theme Theme
 * @param {number} value Value to draw
 * @param {number} max Value that fills the whole width
 * @param {number} width Width in cells
 * @returns {string} Bar of exactly `width` cells
 */
export function renderBar(theme, value, max, width) {
  const cells = Math.max(0, Math.floor(width));
  const ratio =
    max > 0 && value > 0 ? Math.min(1, Number(value) / Number(max)) : 0;
  let bar = "";
  if (ratio > 0 && theme.unicode) {
    const eighths = Math.max(1, Math.round(ratio * cells * 8));
    bar = "█".repeat(Math.floor(eighths / 8)) + EIGHTHS[eighths % 8];
  } else if (ratio > 0) {
    bar = "#".repeat(Math.max(1, Math.round(ratio * cells)));
  }
  const drawn = [...bar].slice(0, cells);
  return drawn.join("") + " ".repeat(cells - drawn.length);
}

/**
 * Draw one bar divided in proportion to several values. Every value above zero
 * gets at least one cell; when there are more such values than cells, the
 * smallest are left out.
 *
 * @param {Theme} theme Theme
 * @param {{value: number, tone?: string}[]} parts Values, in drawing order. A
 *   tone names the role of the theme to draw with instead of a bar colour
 * @param {number} width Width in cells
 * @returns {string} Bar of exactly `width` cells
 */
export function renderShareBar(theme, parts, width) {
  const cells = Math.max(0, Math.floor(width));
  const shown = parts
    .map((part, index) => ({
      index,
      value: Number(part?.value) || 0,
      tone: part?.tone,
    }))
    .filter((part) => part.value > 0)
    .sort((a, b) => b.value - a.value)
    .slice(0, cells);
  if (shown.length === 0) {
    return " ".repeat(cells);
  }
  const total = shown.reduce((sum, part) => sum + part.value, 0);
  // In proportion, with one cell as the least. The largest part takes up what
  // the rounding left over or used too much.
  let used = 0;
  for (const part of shown) {
    part.cells = Math.max(1, Math.floor((part.value / total) * cells));
    used += part.cells;
  }
  while (used < cells) {
    shown[0].cells += 1;
    used += 1;
  }
  while (used > cells) {
    const widest = shown.reduce((a, b) => (b.cells > a.cells ? b : a));
    widest.cells -= 1;
    used -= 1;
  }
  return shown
    .sort((a, b) => a.index - b.index)
    .map((part) => partStyle(theme, part, part.index, part.cells))
    .join("");
}

/**
 * Cells of one part of a share bar, also used as its mark in the legend.
 *
 * @param {Theme} theme Theme
 * @param {{tone?: string}} part Part
 * @param {number} index Position of the part in the bar
 * @param {number} [cells=1] Number of cells
 * @returns {string} Styled cells
 */
export function partStyle(theme, part, index, cells = 1) {
  const text = theme.barParts[index % theme.barParts.length].repeat(cells);
  return part.tone ? theme[part.tone](text) : theme.barStyle(index, text);
}

/**
 * Cut text to a width, ending in the ellipsis when something was removed.
 * Escape sequences take no width and are kept whole.
 *
 * @param {string} text Text of a single line
 * @param {number} width Width in cells
 * @param {Theme} theme Theme that names the ellipsis
 * @returns {string} Text no wider than `width`
 */
export function fitText(text, width, theme) {
  const input = `${text ?? ""}`;
  const limit = Math.max(0, Math.floor(width));
  const escapes = new RegExp(ESCAPE_PATTERN, "g");
  if (stringWidth(input.replace(escapes, "")) <= limit) {
    return input;
  }
  let ellipsis = theme.symbols.ellipsis;
  if (stringWidth(ellipsis) > limit) {
    ellipsis = ellipsis.slice(0, limit);
  }
  const room = limit - stringWidth(ellipsis);
  let used = 0;
  let full = false;
  let out = "";
  let styled = false;
  let linked = false;
  let cursor = 0;
  const addText = (chunk) => {
    for (const char of chunk) {
      const size = stringWidth(char);
      full ||= used + size > room;
      if (full) {
        return;
      }
      used += size;
      out += char;
    }
  };
  for (const match of input.matchAll(escapes)) {
    addText(input.slice(cursor, match.index));
    cursor = match.index + match[0].length;
    if (!full) {
      out += match[0];
      if (match[0].startsWith("\x1b]8;;")) {
        linked = match[0] !== "\x1b]8;;\x1b\\";
      } else if (match[0].endsWith("m")) {
        styled = true;
      }
    }
  }
  addText(input.slice(cursor));
  return `${out}${ellipsis}${linked ? "\x1b]8;;\x1b\\" : ""}${styled ? "\x1b[0m" : ""}`;
}

/**
 * Write a count with commas between the thousands.
 *
 * @param {number} n Count
 * @returns {string} Grouped digits, "0" for a value that is not a number
 */
export function formatCount(n) {
  const value = Math.round(Number(n));
  return Number.isFinite(value)
    ? `${value}`.replace(/\B(?=(\d{3})+(?!\d))/g, ",")
    : "0";
}

/**
 * Write a duration as `0.4s`, `7.3s`, `2m 05s` or `1h 02m`.
 *
 * @param {number} ms Milliseconds
 * @returns {string} Short duration
 */
export function formatDuration(ms) {
  const value = Math.max(0, Number(ms) || 0);
  if (value < 59_950) {
    return `${(value / 1000).toFixed(1)}s`;
  }
  const seconds = Math.round(value / 1000);
  const pad = (n) => `${n}`.padStart(2, "0");
  if (seconds < 3600) {
    return `${Math.floor(seconds / 60)}m ${pad(seconds % 60)}s`;
  }
  return `${Math.floor(seconds / 3600)}h ${pad(Math.floor((seconds % 3600) / 60))}m`;
}
