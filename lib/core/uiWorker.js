/**
 * Drawing of the live region, shared by the main thread and a worker thread.
 *
 * A timer on the main thread cannot fire while a synchronous child process
 * runs, so a worker animates the region meanwhile. Both sides build frames
 * with the functions here, and a word of shared memory says which of the two
 * may write:
 *
 * - The main thread owns the terminal at start. It writes only while it holds
 *   the word as MAIN_BUSY, and posts every state of the region to the worker.
 * - The worker takes ownership on a timer tick once it runs. A worker that
 *   fails to start never does, and the main thread simply keeps drawing.
 * - While the worker owns the terminal, the main thread posts its permanent
 *   lines and waits for the worker to acknowledge each one.
 * - The main thread takes ownership back with {@link reclaim}, which raises the
 *   epoch. The worker only writes for a state or line of the current epoch, so
 *   nothing queued before can be drawn afterwards. The next posted state
 *   carries the new epoch and hands the terminal to the worker again.
 *
 * The height of the region on screen is in the shared memory too, so either
 * side can redraw or clear what the other drew.
 *
 * Layer 0: imports nothing outside `lib/core`. In the worker it must stay free
 * of modules that open log files.
 */

import { Buffer } from "node:buffer";
import { writeSync } from "node:fs";
import process from "node:process";
import { WriteStream } from "node:tty";
import { isMainThread, parentPort, workerData } from "node:worker_threads";

import { renderBoard } from "./board.js";
import { beginSync, endSync, tabProgress } from "./terminalFeatures.js";
import { sanitizeTerminalText, stringWidth, wrapLineByWords } from "./text.js";
import { fitText, formatDuration, renderBar, resolveTheme } from "./theme.js";

/** Milliseconds between two frames. */
export const REFRESH_MS = 80;

/** Indices into the shared control words. */
export const CONTROL = Object.freeze({
  owner: 0,
  epoch: 1,
  height: 2,
  ack: 3,
  tab: 4,
  broken: 5,
  size: 6,
});

const MAIN = 0;
const MAIN_BUSY = 1;
const WORKER = 2;
const WORKER_BUSY = 3;

// How long the main thread waits for a write of the worker to end before it
// takes the terminal anyway.
const RECLAIM_TIMEOUT_MS = 2000;
// How long an acknowledgement of a line may take.
const ACK_TIMEOUT_MS = 1000;

const CLEAR_LINE = "\r\x1b[2K";
const CURSOR_UP_CLEAR = "\x1b[1A\x1b[2K";

/**
 * Take the terminal for one write from the main thread.
 *
 * @param {Int32Array} control Shared control words
 * @returns {boolean} False while the worker owns the terminal
 */
export function acquireMain(control) {
  return (
    Atomics.compareExchange(control, CONTROL.owner, MAIN, MAIN_BUSY) === MAIN
  );
}

/**
 * End a write started with {@link acquireMain}.
 *
 * @param {Int32Array} control Shared control words
 */
export function releaseMain(control) {
  Atomics.store(control, CONTROL.owner, MAIN);
}

/**
 * Take the terminal back from the worker, waiting for a write in progress. A
 * worker that does not finish in time loses it regardless.
 *
 * @param {Int32Array} control Shared control words
 */
export function reclaim(control) {
  Atomics.add(control, CONTROL.epoch, 1);
  const deadline = Date.now() + RECLAIM_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const owner = Atomics.compareExchange(control, CONTROL.owner, WORKER, MAIN);
    if (owner !== WORKER_BUSY) {
      return;
    }
    Atomics.wait(control, CONTROL.owner, WORKER_BUSY, 50);
  }
  Atomics.store(control, CONTROL.owner, MAIN);
}

/**
 * Wait until the worker has written the line with a sequence number.
 *
 * @param {Int32Array} control Shared control words
 * @param {number} seq Sequence number of the line
 * @returns {boolean} False when the worker gave up or did not answer in time
 */
export function awaitAck(control, seq) {
  const deadline = Date.now() + ACK_TIMEOUT_MS;
  for (;;) {
    const acked = Atomics.load(control, CONTROL.ack);
    if (acked === seq) {
      return true;
    }
    if (Atomics.load(control, CONTROL.broken) || Date.now() >= deadline) {
      return false;
    }
    Atomics.wait(control, CONTROL.ack, acked, 50);
  }
}

/**
 * Cut the head off a text, keeping the tail, which is what tells two paths
 * apart.
 *
 * @param {string} text Input text
 * @param {number} maxWidth Maximum display width
 * @param {string} ellipsis Marker for the removed head
 * @returns {string} Text fitting within maxWidth
 */
function truncateHead(text, maxWidth, ellipsis) {
  if (stringWidth(text) <= maxWidth) {
    return text;
  }
  const budget = maxWidth - stringWidth(ellipsis);
  const chars = [...text];
  let width = 0;
  let start = chars.length;
  while (start > 0) {
    const charWidth = stringWidth(chars[start - 1]);
    if (width + charWidth > budget) {
      break;
    }
    width += charWidth;
    start -= 1;
  }
  return `${ellipsis}${chars.slice(start).join("")}`;
}

const oneLine = (text) => sanitizeTerminalText(text).replace(/[\n\t]+/g, " ");

/**
 * The row of one running phase.
 *
 * @param {object} phase Phase snapshot
 * @param {import("./theme.js").Theme} theme Theme
 * @param {number} columns Terminal width
 * @param {number} now Current timestamp
 * @returns {string} Row
 */
function phaseRow(phase, theme, columns, now) {
  const { frames, ellipsis } = theme.symbols;
  const elapsed = Math.max(0, now - phase.startedAt);
  const frame = frames[Math.floor(elapsed / REFRESH_MS) % frames.length];
  let row = `${theme.accent(frame)} ${oneLine(phase.label)}`;
  if (phase.total > 0) {
    const done = Math.max(0, Math.min(phase.total, phase.done));
    const count = phase.countText
      ? oneLine(phase.countText)
      : `${done}/${phase.total}`;
    const room = columns - stringWidth(row) - stringWidth(count) - 4;
    const width = Math.min(20, Math.max(6, room));
    const bar = renderBar(theme, done, phase.total, Math.max(4, width - 2));
    row += ` [${theme.accent(bar)}] ${count}`;
  } else if (phase.countText) {
    row += `  ${oneLine(phase.countText)}`;
  }
  if (phase.elapsed && elapsed >= 1000) {
    row += `  ${theme.muted(`for ${formatDuration(elapsed)}`)}`;
  }
  if (phase.detail) {
    const separator = theme.unicode ? " — " : " - ";
    const room = Math.max(
      8,
      columns - stringWidth(row) - stringWidth(separator),
    );
    row += `${separator}${truncateHead(oneLine(phase.detail), room, ellipsis)}`;
  }
  return row;
}

/**
 * What a phase says once it has run for longer than it was expected to.
 *
 * @param {object} phase Phase snapshot
 * @param {import("./theme.js").Theme} theme Theme
 * @param {number} columns Terminal width
 * @param {number} now Current timestamp
 * @returns {string[]} At most three rows
 */
function hintRows(phase, theme, columns, now) {
  if (!phase.hint || now - phase.startedAt < phase.hint.afterMs) {
    return [];
  }
  return wrapLineByWords(oneLine(phase.hint.text), Math.max(10, columns - 2))
    .slice(0, 3)
    .map((line) => `  ${theme.muted(line)}`);
}

/**
 * The lines of the live region. They never exceed the height or width of the
 * terminal: a region that scrolls or wraps cannot be rewound.
 *
 * @param {object} state Region snapshot: phases, board, columns, rows, theme inputs
 * @param {number} now Current timestamp
 * @returns {string[]} Lines
 */
export function buildFrame(state, now) {
  const theme = resolveTheme(state.theme);
  const { columns, rows } = state;
  const lines = state.board
    ? [...renderBoard(state.board, { theme, columns, rows, now })]
    : [];
  for (const phase of state.phases) {
    lines.push(phaseRow(phase, theme, columns, now));
    lines.push(...hintRows(phase, theme, columns, now));
  }
  const maxLines = Math.max(1, rows - 1);
  let shown = lines;
  if (lines.length > maxLines) {
    shown = lines.slice(0, Math.max(1, maxLines - 1));
    shown.push(
      `${theme.symbols.ellipsis} and ${lines.length - shown.length} more`,
    );
  }
  return shown.map((line) => fitText(line, columns, theme));
}

/**
 * The tab progress that matches a state: a percentage when a single phase
 * counts its work, otherwise indeterminate.
 *
 * @param {object} state Region snapshot
 * @returns {string} Sequence, or "" when the feature is off
 */
function tabFor(state) {
  const [phase] = state.phases;
  return !state.board && state.phases.length === 1 && phase.total > 0
    ? tabProgress(state.features, "normal", (100 * phase.done) / phase.total)
    : tabProgress(state.features, "indeterminate");
}

/**
 * One write that replaces the region on screen: rewind over it, print a
 * permanent line if there is one, and draw the new frame.
 *
 * @param {object} state Region snapshot
 * @param {object} options Inputs
 * @param {number} options.height Lines of the region on screen
 * @param {string} [options.line] Permanent line to print above the region
 * @param {number} options.now Current timestamp
 * @returns {{text: string, height: number, tab: boolean}} Bytes to write, the new height, and whether tab progress was set
 */
export function composeWrite(state, { height, line, now }) {
  const lines = buildFrame(state, now);
  // The cursor sits on the last line of the region, so move up height-1 times.
  const rewind =
    height > 0 ? `${CLEAR_LINE}${CURSOR_UP_CLEAR.repeat(height - 1)}` : "";
  const printed = line === undefined ? "" : `${line}\n`;
  const tab = lines.length > 0 ? tabFor(state) : "";
  let text = `${rewind}${printed}${lines.join("\n")}${tab}`;
  if (text) {
    text = `${beginSync(state.features)}${text}${endSync(state.features)}`;
  }
  return { text, height: lines.length, tab: tab !== "" };
}

/**
 * Write everything to a file descriptor, retrying briefly while it is busy.
 *
 * @param {number} fd Descriptor
 * @param {string} text Text
 * @returns {boolean} False when the descriptor cannot be written
 */
function writeAll(fd, text) {
  const bytes = Buffer.from(text);
  const idle = new Int32Array(new SharedArrayBuffer(4));
  let offset = 0;
  let stalls = 0;
  while (offset < bytes.length) {
    try {
      offset += writeSync(fd, bytes, offset, bytes.length - offset);
      stalls = 0;
    } catch (error) {
      if (error?.code !== "EAGAIN" || ++stalls > 100) {
        return false;
      }
      Atomics.wait(idle, 0, 0, 5);
    }
  }
  return true;
}

/**
 * How the worker writes. The stream objects of `process` are of no use here,
 * since a worker forwards them through the main thread. A Windows console
 * needs the terminal stream to read the bytes as UTF-8.
 *
 * @param {number} fd Descriptor of the diagnostic stream
 * @returns {(text: string) => boolean} Writer
 */
function workerWriter(fd) {
  if (process.platform !== "win32") {
    return (text) => writeAll(fd, text);
  }
  const stream = new WriteStream(fd);
  stream.on("error", () => {
    // Reported by `destroyed` below.
  });
  stream.unref?.();
  return (text) => {
    stream.write(text);
    return !stream.destroyed;
  };
}

/**
 * Run the drawing loop of the worker.
 *
 * @param {{fd: number, control: Int32Array}} region Descriptor and shared words
 * @param {import("node:worker_threads").MessagePort} port Port to the main thread
 */
function serve({ fd, control }, port) {
  const write = workerWriter(fd);
  let state = null;
  let epoch = -1;

  function giveUp() {
    Atomics.store(control, CONTROL.broken, 1);
    Atomics.store(control, CONTROL.owner, MAIN);
    Atomics.notify(control, CONTROL.owner);
    Atomics.notify(control, CONTROL.ack);
  }

  function release(owner) {
    Atomics.store(control, CONTROL.owner, owner);
    Atomics.notify(control, CONTROL.owner);
  }

  // Returns true when the write happened.
  function draw(forEpoch, line) {
    if (
      !state ||
      Atomics.load(control, CONTROL.broken) ||
      forEpoch !== Atomics.load(control, CONTROL.epoch)
    ) {
      return false;
    }
    let owner = WORKER;
    if (
      Atomics.compareExchange(control, CONTROL.owner, WORKER, WORKER_BUSY) !==
      WORKER
    ) {
      owner = MAIN;
      if (
        Atomics.compareExchange(control, CONTROL.owner, MAIN, WORKER_BUSY) !==
        MAIN
      ) {
        return false;
      }
    }
    if (forEpoch !== Atomics.load(control, CONTROL.epoch)) {
      release(owner);
      return false;
    }
    try {
      const frame = composeWrite(state, {
        height: Atomics.load(control, CONTROL.height),
        line,
        now: Date.now(),
      });
      if (frame.text && !write(frame.text)) {
        giveUp();
        return false;
      }
      Atomics.store(control, CONTROL.height, frame.height);
      if (frame.tab) {
        Atomics.store(control, CONTROL.tab, 1);
      }
    } catch {
      giveUp();
      return false;
    }
    release(WORKER);
    return true;
  }

  port.on("message", (message) => {
    state = message.state;
    epoch = message.epoch;
    if (message.line !== undefined && draw(epoch, message.line)) {
      Atomics.store(control, CONTROL.ack, message.seq);
      Atomics.notify(control, CONTROL.ack);
    }
  });
  setInterval(() => {
    if (state && (state.board || state.phases.length > 0)) {
      draw(epoch);
    }
  }, REFRESH_MS);
}

if (!isMainThread && workerData?.cdxgenUiRegion) {
  serve(workerData.cdxgenUiRegion, parentPort);
}
