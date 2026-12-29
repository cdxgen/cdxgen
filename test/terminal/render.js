/**
 * Draws recordings as SVG pictures for the documentation: one moment, the
 * whole recording as an animation that plays wherever an SVG image is shown,
 * or one picture per frame for conversion to a video.
 *
 * node test/terminal/render.js --columns 100 --rows 30 --out file.svg
 *   [--animate] [--frames dir] [--speed 2] [--max-pause ms] [--at last|ms]
 *   [--timeout ms] -- command args
 *
 * ffmpeg cannot read SVG, so a video is made from the pictures of --frames,
 * converted with rsvg-convert. The tool prints the commands to run.
 */
import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

import { record, terminalEnv } from "./recorder.js";
import { charWidth, hexColor, Screen, screenAt } from "./screen.js";

const CELL_WIDTH = 8.4;
const CELL_HEIGHT = 18;
const PADDING = 12;
const BACKGROUND = "#1e1e2e";
const FOREGROUND = "#cdd6f4";
const BASE_COLORS = [
  "#45475a",
  "#f38ba8",
  "#a6e3a1",
  "#f9e2af",
  "#89b4fa",
  "#f5c2e7",
  "#94e2d5",
  "#bac2de",
  "#585b70",
  "#f38ba8",
  "#a6e3a1",
  "#f9e2af",
  "#89b4fa",
  "#f5c2e7",
  "#94e2d5",
  "#a6adc8",
];
// At most ten frames a second.
const FRAME_MS = 100;
const HOLD_MS = 3000;

const ENTITIES = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&apos;",
};

/**
 * Escape text for use inside SVG.
 *
 * @param {string} text Text
 * @returns {string} Escaped text
 */
export function escapeXml(text) {
  return text
    .replace(/[&<>"']/g, (char) => ENTITIES[char])
    .replace(/[\ufffe\uffff]|\p{Surrogate}/gu, "\ufffd");
}

/**
 * The names of this machine and its user that a picture must not show.
 *
 * @returns {{home: string[], user: string, host: string}} Values to replace
 */
export function localIdentity() {
  const home = homedir();
  let realHome = home;
  try {
    realHome = realpathSync(home);
  } catch {
    // The home directory need not exist.
  }
  let user = process.env.USER || "";
  try {
    user = userInfo().username;
  } catch {
    // Some containers have no entry for the user.
  }
  return { home: [...new Set([realHome, home])], user, host: hostname() };
}

function replacements({ home = [], user = "", host = "" }) {
  const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const word = (text) =>
    new RegExp(`(?<![A-Za-z0-9])${literal(text)}(?![A-Za-z0-9])`, "g");
  const rules = [home]
    .flat()
    .filter((path) => path.length > 1)
    .sort((a, b) => b.length - a.length)
    .map((path) => [new RegExp(literal(path), "g"), "/home/user"]);
  for (const name of new Set([host, host.split(".")[0]])) {
    if (name.length > 1 && name !== "localhost") {
      rules.push([word(name), "host"]);
    }
  }
  if (user.length > 1 && user !== "user") {
    rules.push([word(user), "user"]);
  }
  return rules;
}

/**
 * Replace the home directory, user name and host name in a recording. A value
 * split between two writes is replaced too.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{home?: string|string[], user?: string, host?: string}} [identity] Values to replace, by default those of this machine
 * @returns {{at: number, data: string}[]} New recording
 */
export function neutralise(chunks, identity = localIdentity()) {
  const decoder = new TextDecoder("utf-8");
  let parts = chunks.map(({ at, data }) => ({
    at,
    data:
      typeof data === "string" ? data : decoder.decode(data, { stream: true }),
  }));
  for (const [pattern, value] of replacements(identity)) {
    const whole = parts.map((part) => part.data).join("");
    const matches = [...whole.matchAll(pattern)];
    let start = 0;
    parts = parts.map(({ at, data }) => {
      const end = start + data.length;
      let text = "";
      let from = start;
      for (const match of matches) {
        const matchEnd = match.index + match[0].length;
        if (matchEnd <= start || match.index >= end) {
          continue;
        }
        // The replacement goes where the match starts.
        if (match.index >= start) {
          text += data.slice(from - start, match.index - start) + value;
        }
        from = Math.min(matchEnd, end);
      }
      text += data.slice(from - start);
      start = end;
      return { at, data: text };
    });
  }
  return parts;
}

function colorOf(value, fallback) {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value === "string") {
    return value;
  }
  if (value < 16) {
    return BASE_COLORS[value];
  }
  if (value >= 232) {
    const grey = 8 + (value - 232) * 10;
    return hexColor(grey, grey, grey);
  }
  const level = (step) => (step === 0 ? 0 : 55 + step * 40);
  const cube = value - 16;
  return hexColor(
    level(Math.floor(cube / 36)),
    level(Math.floor(cube / 6) % 6),
    level(cube % 6),
  );
}

function look(style) {
  let color = colorOf(style.color, FOREGROUND);
  let background = colorOf(style.background, "");
  if (style.inverse) {
    [color, background] = [background || BACKGROUND, color];
  }
  const attributes = [
    color === FOREGROUND ? "" : ` fill="${color}"`,
    style.bold ? ' font-weight="bold"' : "",
    style.italic ? ' font-style="italic"' : "",
    style.underline ? ' text-decoration="underline"' : "",
    style.dim ? ' opacity="0.6"' : "",
  ].join("");
  return { attributes, background };
}

// Cells of one look form a run that is placed on the cell grid, so that a font
// whose glyphs are not exactly one cell wide cannot shift the columns. A wide
// character is a run of its own.
function rowRuns(cells) {
  const runs = [];
  cells.forEach((cell, column) => {
    if (cell.char === "") {
      return;
    }
    const wide = charWidth(cell.char) === 2;
    const { attributes, background } = look(cell.style);
    const last = runs.at(-1);
    if (
      last &&
      !wide &&
      !last.wide &&
      last.attributes === attributes &&
      last.background === background
    ) {
      last.chars.push(cell.char);
    } else {
      runs.push({
        column,
        chars: [cell.char],
        attributes,
        background,
        wide,
      });
    }
  });
  return runs;
}

const xOf = (column) => Number((column * CELL_WIDTH).toFixed(1));

// SVG of one row whose top is at y 0, or "" for a blank row.
function rowSvg(cells) {
  const out = [];
  for (const run of rowRuns(cells)) {
    if (run.background) {
      const width = run.wide ? 2 : run.chars.length;
      out.push(
        `<rect x="${xOf(run.column)}" width="${xOf(width)}" height="${CELL_HEIGHT}" fill="${run.background}"/>`,
      );
    }
    // Blanks at either end are not drawn.
    let first = 0;
    let end = run.chars.length;
    while (first < end && run.chars[first] === " ") {
      first += 1;
    }
    while (end > first && run.chars[end - 1] === " ") {
      end -= 1;
    }
    if (first === end) {
      continue;
    }
    const length = run.wide ? 2 : end - first;
    out.push(
      `<text x="${xOf(run.column + first)}" y="14" textLength="${xOf(length)}"${run.attributes}>${escapeXml(run.chars.slice(first, end).join("")).replaceAll(" ", "\u00a0")}</text>`,
    );
  }
  return out.join("");
}

function cursorSvg({ row, column, visible }) {
  return visible
    ? `<rect x="${xOf(column)}" y="${row * CELL_HEIGHT}" width="${CELL_WIDTH}" height="${CELL_HEIGHT}" fill="${FOREGROUND}" opacity="0.5"/>`
    : "";
}

function svgDocument(columns, rows, body, css = "") {
  const width = Math.ceil(xOf(columns)) + 2 * PADDING;
  const height = rows * CELL_HEIGHT + 2 * PADDING;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
    `<style>text{white-space:pre}${css}</style>`,
    `<rect width="100%" height="100%" rx="6" fill="${BACKGROUND}"/>`,
    `<g font-family="ui-monospace, Menlo, Consolas, monospace" font-size="14" fill="${FOREGROUND}">`,
    ...body,
    "</g>",
    "</svg>",
    "",
  ].join("\n");
}

// SVG of a whole picture from the SVG of its rows and cursor.
function pictureSvg(columns, rows, cursor) {
  const body = [`<g transform="translate(${PADDING},${PADDING})">`];
  rows.forEach((content, row) => {
    if (content) {
      body.push(
        `<g transform="translate(0,${row * CELL_HEIGHT})">${content}</g>`,
      );
    }
  });
  body.push(cursor, "</g>");
  return svgDocument(columns, rows.length, body);
}

/**
 * Picture of a screen. The text is taken as it is, so pass a recording through
 * {@link neutralise} before building the screen.
 *
 * @param {Screen} screen Screen model
 * @returns {string} SVG document
 */
export function screenToSvg(screen) {
  return pictureSvg(
    screen.columns,
    screen.visibleCells().map(rowSvg),
    cursorSvg(screen.cursor()),
  );
}

/**
 * The pictures of an animation: at most one for every tenth of a second, and
 * none equal to the one before it.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{columns?: number, rows?: number, speed?: number, maxPauseMs?: number}} [options] Terminal size, speed factor and longest pause in the animation
 * @returns {{frames: {at: number, rows: string[], cursor: string}[], durationMs: number, columns: number, rows: number}} Frames, with times in the animation
 */
export function animationFrames(chunks, options = {}) {
  const speed = options.speed > 0 ? options.speed : 1;
  const maxPause = options.maxPauseMs ?? Number.POSITIVE_INFINITY;
  const screen = new Screen(options);
  const slots = new Map();
  let time = 0;
  let previous = 0;
  for (const chunk of chunks) {
    time += Math.min((chunk.at - previous) / speed, maxPause);
    previous = chunk.at;
    screen.write(chunk.data);
    if (!screen.syncing) {
      slots.set(Math.floor(time / FRAME_MS), {
        rows: screen.visibleCells().map(rowSvg),
        cursor: cursorSvg(screen.cursor()),
      });
    }
  }
  const frames = [];
  let shown;
  for (const [slot, picture] of slots) {
    const key = `${picture.rows.join("\n")}\n${picture.cursor}`;
    if (key !== shown) {
      frames.push({ at: slot * FRAME_MS, ...picture });
      shown = key;
    }
  }
  return {
    frames,
    durationMs: (frames.at(-1)?.at ?? 0) + HOLD_MS,
    columns: screen.columns,
    rows: screen.height,
  };
}

/**
 * Animated picture of a recording, using CSS keyframes only. The frames are
 * stacked into a strip that moves past a window, and each distinct row is
 * drawn once. The last frame is held for three seconds, then it loops.
 *
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{columns?: number, rows?: number, speed?: number, maxPauseMs?: number}} [options] As for {@link animationFrames}
 * @returns {string} SVG document
 */
export function animatedSvg(chunks, options = {}) {
  const { frames, durationMs, columns, rows } = animationFrames(
    chunks,
    options,
  );
  const frameHeight = rows * CELL_HEIGHT;
  const ids = new Map();
  const defs = [];
  const strip = frames.map((frame, index) => {
    const uses = frame.rows.map((content, row) => {
      if (!content) {
        return "";
      }
      let id = ids.get(content);
      if (id === undefined) {
        id = `r${ids.size}`;
        ids.set(content, id);
        defs.push(`<g id="${id}">${content}</g>`);
      }
      return `<use href="#${id}" y="${row * CELL_HEIGHT}"/>`;
    });
    return `<g transform="translate(0,${index * frameHeight})">${uses.join("")}${frame.cursor}</g>`;
  });
  const shift = (index) => `{transform:translateY(-${index * frameHeight}px)}`;
  const stops = frames.map(
    (frame, index) =>
      `${((frame.at / durationMs) * 100).toFixed(3)}%${shift(index)}`,
  );
  stops.push(`100%${shift(Math.max(0, frames.length - 1))}`);
  const css = `.strip{animation:play ${(durationMs / 1000).toFixed(2)}s step-end infinite}@keyframes play{${stops.join("")}}`;
  return svgDocument(
    columns,
    rows,
    [
      `<defs>${defs.join("\n")}</defs>`,
      `<svg x="${PADDING}" y="${PADDING}" width="${xOf(columns)}" height="${frameHeight}">`,
      '<g class="strip">',
      ...strip,
      "</g>",
      "</svg>",
    ],
    css,
  );
}

/**
 * Write a recording to an SVG file, after replacing the names of this machine
 * and its user.
 *
 * @param {string} path Output file
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{at?: number, animate?: boolean, columns?: number, rows?: number, speed?: number, maxPauseMs?: number, identity?: object}} [options] A moment (default the end) or an animation, the size and the values to replace
 */
export function writeSvg(path, chunks, options = {}) {
  const clean = neutralise(chunks, options.identity);
  const svg = options.animate
    ? animatedSvg(clean, options)
    : screenToSvg(
        screenAt(clean, options.at ?? Number.POSITIVE_INFINITY, options),
      );
  writeFileSync(path, svg);
}

/**
 * Write one SVG picture per frame of the animation, and `frames.txt`, a list
 * for the concat input of ffmpeg that names the PNG made from each picture.
 *
 * @param {string} directory Output directory
 * @param {{at: number, data: Buffer|string}[]} chunks Recording
 * @param {{columns?: number, rows?: number, speed?: number, maxPauseMs?: number, identity?: object}} [options] As for {@link writeSvg}
 * @returns {number} Length of the animation in milliseconds
 */
export function writeFrames(directory, chunks, options = {}) {
  const { frames, durationMs, columns } = animationFrames(
    neutralise(chunks, options.identity),
    options,
  );
  mkdirSync(directory, { recursive: true });
  const list = ["ffconcat version 1.0"];
  let name;
  frames.forEach((frame, index) => {
    name = `frame-${String(index).padStart(5, "0")}`;
    writeFileSync(
      join(directory, `${name}.svg`),
      pictureSvg(columns, frame.rows, frame.cursor),
    );
    const next = frames[index + 1]?.at ?? durationMs;
    list.push(
      `file ${name}.png`,
      `duration ${((next - frame.at) / 1000).toFixed(3)}`,
    );
  });
  // ffmpeg honours the last duration only when another file follows it.
  if (name) {
    list.push(`file ${name}.png`);
  }
  writeFileSync(join(directory, "frames.txt"), `${list.join("\n")}\n`);
  return durationMs;
}

/**
 * Shell commands that turn the pictures of {@link writeFrames} into an mp4 and
 * a gif.
 *
 * @param {string} directory Directory of the pictures
 * @param {number} durationMs Length of the animation
 * @returns {string[]} Commands
 */
export function videoCommands(directory, durationMs) {
  const quoted = `'${directory.replaceAll("'", "'\\''")}'`;
  const input = `ffmpeg -f concat -i ${quoted}/frames.txt`;
  return [
    `for f in ${quoted}/frame-*.svg; do rsvg-convert -z 2 "$f" -o "\${f%.svg}.png"; done`,
    // The list names the last picture twice, which makes an mp4 too long.
    `${input} -vf "fps=10,scale=trunc(iw/2)*2:trunc(ih/2)*2" -c:v libx264 -pix_fmt yuv420p -movflags +faststart -t ${(durationMs / 1000).toFixed(1)} out.mp4`,
    `${input} -vf "scale=iw/2:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" -fps_mode vfr -loop 0 out.gif`,
  ];
}

async function main(argv) {
  const split = argv.indexOf("--");
  const [command, ...args] = split < 0 ? [] : argv.slice(split + 1);
  const { values } = parseArgs({
    args: split < 0 ? argv : argv.slice(0, split),
    options: {
      columns: { type: "string", default: "100" },
      rows: { type: "string", default: "30" },
      out: { type: "string" },
      animate: { type: "boolean", default: false },
      frames: { type: "string" },
      speed: { type: "string", default: "1" },
      "max-pause": { type: "string" },
      at: { type: "string", default: "last" },
      timeout: { type: "string", default: "600000" },
    },
  });
  const number = (name) => {
    if (values[name] === undefined) {
      return undefined;
    }
    const value = Number(values[name]);
    if (!(value >= 0)) {
      throw new Error(`--${name} needs a number, not ${values[name]}`);
    }
    return value;
  };
  if (!command || !(values.out || values.frames)) {
    throw new Error(
      "usage: render.js --out file.svg [--columns n] [--rows n] [--animate] [--frames dir] [--speed n] [--max-pause ms] [--at last|ms] [--timeout ms] -- command args",
    );
  }
  const options = {
    columns: number("columns"),
    rows: number("rows"),
    animate: values.animate,
    speed: number("speed"),
    maxPauseMs: number("max-pause"),
    at: values.at === "last" ? undefined : number("at"),
  };
  // The settings of the caller that change how cdxgen draws are kept.
  const drawing = Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) =>
        name.startsWith("CDXGEN_") ||
        name === "NO_COLOR" ||
        name === "FORCE_COLOR",
    ),
  );
  const recording = await record(command, args, {
    columns: options.columns,
    rows: options.rows,
    env: terminalEnv(homedir(), drawing),
    timeoutMs: number("timeout"),
  });
  if (!recording.available) {
    throw new Error("recording needs python3 with pty support");
  }
  if (values.out) {
    writeSvg(values.out, recording.chunks, options);
  }
  let durationMs;
  if (values.frames) {
    durationMs = writeFrames(values.frames, recording.chunks, options);
  }
  const ended = recording.timedOut
    ? "was stopped at the time limit"
    : `ended with ${recording.signal ?? recording.status}`;
  process.stderr.write(
    `Wrote ${[values.out, values.frames].filter(Boolean).join(" and ")}; the command ${ended}.\n`,
  );
  if (values.frames) {
    process.stderr.write(
      `To make a video:\n${videoCommands(values.frames, durationMs).join("\n")}\n`,
    );
  }
  if (recording.timedOut) {
    process.exitCode = 1;
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href
) {
  await main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  });
}
