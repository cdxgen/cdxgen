/**
 * A small model of a terminal screen, enough for what cdxgen writes, and
 * helpers that judge a recording. A recording is a list of chunks,
 * `{ at: milliseconds, data: Buffer|Uint8Array|string }`.
 */

const DEFAULT_SIZE = { columns: 80, rows: 24 };

const WIDE_RANGES = [
  [0x1100, 0x115f],
  [0x2e80, 0x303e],
  [0x3041, 0x33ff],
  [0x3400, 0x4dbf],
  [0x4e00, 0x9fff],
  [0xa000, 0xa4cf],
  [0xac00, 0xd7a3],
  [0xf900, 0xfaff],
  [0xfe30, 0xfe4f],
  [0xff00, 0xff60],
  [0xffe0, 0xffe6],
  [0x20000, 0x3fffd],
];

/**
 * Cells a character takes on screen.
 *
 * @param {string} char One code point
 * @returns {0|1|2} Width
 */
export function charWidth(char) {
  if (/\p{Mn}|\p{Me}|[\u200b-\u200f]|[\ufe00-\ufe0f]/u.test(char)) {
    return 0;
  }
  const code = char.codePointAt(0);
  if (
    /\p{Emoji_Presentation}/u.test(char) ||
    WIDE_RANGES.some(([low, high]) => code >= low && code <= high)
  ) {
    return 2;
  }
  return 1;
}

const SGR_ON = {
  1: "bold",
  2: "dim",
  3: "italic",
  4: "underline",
  7: "inverse",
};
// Colours are kept as 0 to 255 in the xterm palette, or as "#rrggbb".
const SGR_OFF = {
  22: ["bold", "dim"],
  23: ["italic"],
  24: ["underline"],
  27: ["inverse"],
  39: ["color"],
  49: ["background"],
};

const PLAIN = Object.freeze({});
const blankCell = () => ({ char: " ", style: PLAIN });

/**
 * The screen, fed with text as a terminal would be.
 *
 * `unknown` collects every sequence the model does not understand. `progress`
 * holds the OSC 9;4 reports, `links` the targets of OSC 8 links and `bells`
 * counts BEL characters outside of sequences.
 */
export class Screen {
  /**
   * @param {{columns?: number, rows?: number}} [size] Terminal size
   */
  constructor(size = {}) {
    this.columns = size.columns ?? DEFAULT_SIZE.columns;
    this.height = size.rows ?? DEFAULT_SIZE.rows;
    this.grid = Array.from({ length: this.height }, () => this.blankRow());
    this.history = [];
    this.row = 0;
    this.column = 0;
    this.wrapPending = false;
    this.cursorVisible = true;
    this.style = PLAIN;
    this.unknown = [];
    this.progress = [];
    this.links = [];
    this.bells = 0;
    this.held = null;
    this.pending = "";
    this.decoder = new TextDecoder("utf-8");
  }

  blankRow() {
    return Array.from({ length: this.columns }, blankCell);
  }

  /** Whether a synchronized update is open, so nothing new is shown yet. */
  get syncing() {
    return this.held !== null;
  }

  /** @returns {object[][]} Cells a viewer sees */
  visibleCells() {
    return this.held ?? this.grid;
  }

  /** @returns {string[]} Visible rows as text, without trailing blanks */
  rows() {
    return this.visibleCells().map(rowText);
  }

  /** @returns {string[]} Rows that scrolled off the top, oldest first */
  scrollback() {
    return this.history.map(rowText);
  }

  /** @returns {string} Scrollback and visible rows, trailing blank rows removed */
  text() {
    return [...this.scrollback(), ...this.rows()].join("\n").trimEnd();
  }

  /** @returns {{row: number, column: number, visible: boolean}} Cursor */
  cursor() {
    return {
      row: this.row,
      column: this.column,
      visible: this.cursorVisible,
    };
  }

  /**
   * Feed output of the terminal. Sequences and UTF-8 characters may be split
   * between calls.
   *
   * @param {Buffer|Uint8Array|string} data Output
   * @returns {this} This screen
   */
  write(data) {
    this.pending +=
      typeof data === "string"
        ? data
        : this.decoder.decode(data, { stream: true });
    let index = 0;
    while (index < this.pending.length) {
      const used = this.consume(this.pending, index);
      if (used === 0) {
        break;
      }
      index += used;
    }
    this.pending = this.pending.slice(index);
    return this;
  }

  // Returns the number of UTF-16 units used, or 0 to wait for more input.
  consume(text, index) {
    const code = text.codePointAt(index);
    if (code === 0x1b) {
      return this.escape(text, index);
    }
    if (code === 0x0d) {
      this.moveTo(this.row, 0);
    } else if (code === 0x0a) {
      this.lineFeed();
    } else if (code === 0x08) {
      this.moveTo(this.row, this.column - 1);
    } else if (code === 0x09) {
      this.moveTo(this.row, (Math.floor(this.column / 8) + 1) * 8);
    } else if (code === 0x07) {
      this.bells += 1;
    } else if (code < 0x20 || (code >= 0x7f && code < 0xa0)) {
      this.unknown.push(JSON.stringify(String.fromCodePoint(code)));
    } else {
      this.put(String.fromCodePoint(code));
      return code > 0xffff ? 2 : 1;
    }
    return 1;
  }

  escape(text, index) {
    const kind = text[index + 1];
    if (kind === undefined) {
      return 0;
    }
    if (kind === "[") {
      let end = index + 2;
      while (end < text.length && /[\x20-\x3f]/.test(text[end])) {
        end += 1;
      }
      if (end >= text.length) {
        return 0;
      }
      this.csi(text.slice(index + 2, end), text[end]);
      return end - index + 1;
    }
    if (kind === "]") {
      for (let end = index + 2; end < text.length; end += 1) {
        if (text[end] === "\x07") {
          this.osc(text.slice(index + 2, end));
          return end - index + 1;
        }
        if (text[end] === "\x1b") {
          if (text[end + 1] === undefined) {
            return 0;
          }
          if (text[end + 1] === "\\") {
            this.osc(text.slice(index + 2, end));
            return end - index + 2;
          }
          this.unknown.push(JSON.stringify(text.slice(index, end)));
          return end - index;
        }
      }
      return 0;
    }
    this.unknown.push(JSON.stringify(`\x1b${kind}`));
    return 2;
  }

  csi(body, final) {
    const sequence = () =>
      this.unknown.push(JSON.stringify(`\x1b[${body}${final}`));
    if (body.startsWith("?")) {
      const on = final === "h";
      if ((on || final === "l") && body === "?25") {
        this.cursorVisible = on;
      } else if ((on || final === "l") && body === "?2026") {
        this.held = on ? this.grid.map((row) => [...row]) : null;
      } else {
        sequence();
      }
      return;
    }
    if (!/^[\d;:]*$/.test(body)) {
      sequence();
      return;
    }
    const numbers = body.split(/[;:]/).map(Number);
    const first = numbers[0] || 0;
    const count = first || 1;
    switch (final) {
      case "A":
        this.moveTo(this.row - count, this.column);
        break;
      case "B":
        this.moveTo(this.row + count, this.column);
        break;
      case "C":
        this.moveTo(this.row, this.column + count);
        break;
      case "D":
        this.moveTo(this.row, this.column - count);
        break;
      case "G":
        this.moveTo(this.row, count - 1);
        break;
      case "H":
        this.moveTo(count - 1, (numbers[1] || 1) - 1);
        break;
      case "J":
        this.eraseScreen(first);
        break;
      case "K":
        this.eraseLine(first);
        break;
      case "m":
        this.style = applySgr(this.style, body);
        break;
      default:
        sequence();
    }
  }

  osc(body) {
    const parts = body.split(";");
    if (parts[0] === "8" && parts.length >= 3) {
      const uri = parts.slice(2).join(";");
      if (uri) {
        this.links.push(uri);
      }
    } else if (parts[0] === "9" && parts[1] === "4") {
      this.progress.push({
        state: Number(parts[2] ?? 0),
        percent: parts[3] === undefined ? undefined : Number(parts[3]),
      });
    } else {
      this.unknown.push(JSON.stringify(`\x1b]${body}`));
    }
  }

  moveTo(row, column) {
    this.row = Math.max(0, Math.min(this.height - 1, row));
    this.column = Math.max(0, Math.min(this.columns - 1, column));
    this.wrapPending = false;
  }

  lineFeed() {
    this.wrapPending = false;
    if (this.row < this.height - 1) {
      this.row += 1;
      return;
    }
    this.history.push(this.grid.shift());
    this.grid.push(this.blankRow());
  }

  put(char) {
    const width = charWidth(char);
    if (width === 0) {
      let at = this.wrapPending ? this.column : this.column - 1;
      if (this.grid[this.row][at]?.char === "") {
        at -= 1;
      }
      const cell = this.grid[this.row][at];
      if (cell) {
        this.grid[this.row][at] = { ...cell, char: cell.char + char };
      }
      return;
    }
    if (this.wrapPending || this.column + width > this.columns) {
      this.column = 0;
      this.lineFeed();
    }
    this.erase(this.row, this.column, this.column + width);
    this.grid[this.row][this.column] = { char, style: this.style };
    if (width === 2) {
      this.grid[this.row][this.column + 1] = { char: "", style: this.style };
    }
    if (this.column + width >= this.columns) {
      this.column = this.columns - 1;
      this.wrapPending = true;
    } else {
      this.column += width;
    }
  }

  // Blank the cells from start to end, with both halves of a wide character.
  erase(row, start, end) {
    const cells = this.grid[row];
    const from = cells[start]?.char === "" ? start - 1 : start;
    const to = cells[end]?.char === "" ? end + 1 : end;
    for (let i = from; i < Math.min(to, this.columns); i += 1) {
      cells[i] = blankCell();
    }
  }

  eraseLine(mode) {
    this.wrapPending = false;
    const start = mode === 0 ? this.column : 0;
    const end = mode === 1 ? this.column + 1 : this.columns;
    this.erase(this.row, start, end);
  }

  eraseScreen(mode) {
    if (mode === 3) {
      this.history = [];
      return;
    }
    this.eraseLine(mode === 2 ? 2 : mode);
    for (let row = 0; row < this.height; row += 1) {
      if (
        (mode === 0 && row > this.row) ||
        (mode === 1 && row < this.row) ||
        mode === 2
      ) {
        this.grid[row] = this.blankRow();
      }
    }
  }
}

function rowText(cells) {
  return cells
    .map((cell) => cell.char)
    .join("")
    .trimEnd();
}

function applySgr(style, body) {
  const next = { ...style };
  const codes = body.split(/[;:]/).map(Number);
  for (let i = 0; i < codes.length; i += 1) {
    const code = codes[i];
    if (code === 0) {
      for (const key of Object.keys(next)) {
        delete next[key];
      }
    } else if (SGR_ON[code]) {
      next[SGR_ON[code]] = true;
    } else if (SGR_OFF[code]) {
      for (const key of SGR_OFF[code]) {
        delete next[key];
      }
    } else if ((code >= 30 && code <= 37) || (code >= 90 && code <= 97)) {
      next.color = code >= 90 ? code - 82 : code - 30;
    } else if ((code >= 40 && code <= 47) || (code >= 100 && code <= 107)) {
      next.background = code >= 100 ? code - 92 : code - 40;
    } else if (code === 38 || code === 48) {
      const key = code === 38 ? "color" : "background";
      if (codes[i + 1] === 5) {
        next[key] = codes[i + 2];
        i += 2;
      } else if (codes[i + 1] === 2) {
        next[key] = hexColor(codes[i + 2], codes[i + 3], codes[i + 4]);
        i += 4;
      }
    }
  }
  return next;
}

/**
 * Format colour channels as "#rrggbb".
 *
 * @param {number} red Red, 0 to 255
 * @param {number} green Green, 0 to 255
 * @param {number} blue Blue, 0 to 255
 * @returns {string} Colour
 */
export function hexColor(red, green, blue) {
  return `#${[red, green, blue]
    .map((value) => (value || 0).toString(16).padStart(2, "0").slice(-2))
    .join("")}`;
}

/**
 * The screen after everything written up to a moment.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {number} ms Moment, in milliseconds from the start
 * @param {{columns?: number, rows?: number}} [size] Terminal size
 * @returns {Screen} Screen at that moment
 */
export function screenAt(chunks, ms, size) {
  const screen = new Screen(size);
  for (const chunk of chunks) {
    if (chunk.at > ms) {
      break;
    }
    screen.write(chunk.data);
  }
  return screen;
}

/**
 * The screen after the whole recording.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{columns?: number, rows?: number}} [size] Terminal size
 * @returns {Screen} Final screen
 */
export function finalScreen(chunks, size) {
  return screenAt(chunks, Number.POSITIVE_INFINITY, size);
}

/**
 * Group writes into frames. Writes closer together than `gapMs`, and all
 * writes of one synchronized update, belong to the same frame.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{gapMs?: number}} [options] Grouping options
 * @returns {{at: number, end: number, chunks: {at: number, data: Buffer|string}[]}[]} Frames
 */
export function frames(chunks, { gapMs = 5 } = {}) {
  const result = [];
  const screen = new Screen();
  let current;
  for (const chunk of chunks) {
    if (current && (screen.syncing || chunk.at - current.end <= gapMs)) {
      current.chunks.push(chunk);
      current.end = chunk.at;
    } else {
      current = { at: chunk.at, end: chunk.at, chunks: [chunk] };
      result.push(current);
    }
    screen.write(chunk.data);
  }
  return result;
}

/**
 * The longest time without a write. With `from` or `to`, the time between that
 * moment and the nearest write inside the window counts too.
 *
 * @param {{at: number}[]} chunks Recording
 * @param {{from?: number, to?: number}} [window] Part of the recording to judge
 * @returns {number} Milliseconds
 */
export function longestPause(chunks, { from, to } = {}) {
  const times = chunks
    .map((chunk) => chunk.at)
    .filter(
      (at) =>
        at >= (from ?? Number.NEGATIVE_INFINITY) &&
        at <= (to ?? Number.POSITIVE_INFINITY),
    );
  if (from !== undefined) {
    times.unshift(from);
  }
  if (to !== undefined) {
    times.push(to);
  }
  let longest = 0;
  for (let i = 1; i < times.length; i += 1) {
    longest = Math.max(longest, times[i] - times[i - 1]);
  }
  return longest;
}

/**
 * Whether the recording leaves the cursor hidden.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @returns {boolean} True when hidden
 */
export function cursorHiddenAtEnd(chunks) {
  return !finalScreen(chunks).cursorVisible;
}

/**
 * Whether the recording leaves a progress indicator on the terminal tab.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @returns {boolean} True when the last OSC 9;4 report is not "none"
 */
export function tabProgressLeftOn(chunks) {
  const last = finalScreen(chunks).progress.at(-1);
  return last !== undefined && last.state !== 0;
}
