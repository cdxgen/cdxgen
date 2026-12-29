import process from "node:process";

import { readEnvironmentVariable } from "../core/activity.js";
import { TABLE_BORDER_STYLE } from "../core/env.js";
import { diagnosticStream } from "../core/logger.js";
import {
  alignText,
  sanitizeTerminalText,
  stringWidth,
  wrapLineByChars,
  wrapLineByWords,
} from "../core/text.js";
import { ui } from "../core/ui.js";

// A column is not narrowed below this many cells.
const MIN_COLUMN_WIDTH = 10;
// At this terminal width and below, a table that does not fit becomes a list.
const LIST_COLUMNS = 60;
// The characters that indent a line, including those that draw a tree.
const INDENT_PATTERN = /^[\s│├└─|`+-]*/;

let tableStream = null;

/**
 * Name the stream that rendered tables are written to, when it is not the
 * stream of the UI. Its width decides how `table()` fits them.
 *
 * @param {Object|null} stream Writable stream, or null for the UI stream
 * @returns {void}
 */
export function setTableStream(stream) {
  tableStream = stream ?? null;
}

// The width of the terminal that receives the stream, or 0 without one.
const terminalColumns = (stream) => {
  if (!stream?.isTTY) {
    return 0;
  }
  if (stream === ui.stream) {
    return ui.columns();
  }
  return Number(stream.columns) > 0 ? Number(stream.columns) : 80;
};

// Wrap a line by words and keep what indents it.
const wrapIndented = (line, width) => {
  if (stringWidth(line) <= width) {
    return [line];
  }
  const indent = line.match(INDENT_PATTERN)[0];
  const room = width - stringWidth(indent);
  if (!indent || room < MIN_COLUMN_WIDTH) {
    return wrapLineByWords(line, width);
  }
  const padding = " ".repeat(stringWidth(indent));
  return wrapLineByWords(line.slice(indent.length), room).map(
    (part, index) => `${index ? padding : indent}${part}`,
  );
};

const BORDER_STYLES = {
  ascii: {
    bottomJoin: "+",
    bottomLeft: "+",
    bottomRight: "+",
    horizontal: "-",
    midJoin: "+",
    midLeft: "+",
    midRight: "+",
    topJoin: "+",
    topLeft: "+",
    topRight: "+",
    vertical: "|",
  },
  unicode: {
    bottomJoin: "┴",
    bottomLeft: "└",
    bottomRight: "┘",
    horizontal: "─",
    midJoin: "┼",
    midLeft: "├",
    midRight: "┤",
    topJoin: "┬",
    topLeft: "┌",
    topRight: "┐",
    vertical: "│",
  },
};

const wrapCellText = (text, width, wrapWord, fitted) => {
  const normalized = sanitizeTerminalText(text);
  const lines = normalized.split("\n");
  const wrapped = [];
  for (const line of lines) {
    if (fitted) {
      wrapped.push(...wrapIndented(line, width));
    } else if (wrapWord) {
      wrapped.push(...wrapLineByChars(line, width));
    } else {
      wrapped.push(...wrapLineByWords(line, width));
    }
  }
  return wrapped.length ? wrapped : [""];
};

const getColumnCount = (rows, config = {}) => {
  let maxCols = 0;
  for (const row of rows) {
    if (Array.isArray(row)) {
      maxCols = Math.max(maxCols, row.length);
    }
  }
  if (Array.isArray(config.columns)) {
    maxCols = Math.max(maxCols, config.columns.length);
  }
  if (config.columnCount) {
    maxCols = Math.max(maxCols, config.columnCount);
  }
  return maxCols;
};

const inferColumnWidth = (rows, columnIndex) => {
  let maxWidth = 3;
  for (const row of rows) {
    const cell = row?.[columnIndex];
    if (cell === undefined || cell === null) {
      continue;
    }
    const lines = sanitizeTerminalText(cell).split("\n");
    for (const line of lines) {
      maxWidth = Math.max(maxWidth, stringWidth(line));
    }
  }
  return Math.min(maxWidth, 120);
};

const buildColumns = (rows, config = {}) => {
  const columnDefault = config.columnDefault || {};
  const columns = Array.isArray(config.columns) ? config.columns : [];
  const count = getColumnCount(rows, config);
  const built = [];
  for (let i = 0; i < count; i++) {
    const explicit = columns[i] || {};
    const inferredWidth = inferColumnWidth(rows, i);
    built.push({
      alignment: explicit.alignment || columnDefault.alignment || "left",
      width: Math.max(
        1,
        explicit.width || columnDefault.width || inferredWidth,
      ),
      wrapWord: explicit.wrapWord ?? columnDefault.wrapWord ?? false,
    });
  }
  return built;
};

const resolveBorderStyle = (config = {}) => {
  const configBorderStyle = `${config.borderStyle || ""}`.toLowerCase();
  if (configBorderStyle === "ascii" || configBorderStyle === "unicode") {
    return configBorderStyle;
  }
  if (TABLE_BORDER_STYLE === "ascii" || TABLE_BORDER_STYLE === "unicode") {
    return TABLE_BORDER_STYLE;
  }
  const inCI =
    `${readEnvironmentVariable("CI") || ""}`.toLowerCase() === "true";
  return process.stdout?.isTTY && !inCI ? "unicode" : "ascii";
};

const resolveBorderChars = (config = {}) => {
  return BORDER_STYLES[resolveBorderStyle(config)] || BORDER_STYLES.ascii;
};

const drawBorder = (columns, borderChars, position = "mid") => {
  const left =
    position === "top"
      ? borderChars.topLeft
      : position === "bottom"
        ? borderChars.bottomLeft
        : borderChars.midLeft;
  const join =
    position === "top"
      ? borderChars.topJoin
      : position === "bottom"
        ? borderChars.bottomJoin
        : borderChars.midJoin;
  const right =
    position === "top"
      ? borderChars.topRight
      : position === "bottom"
        ? borderChars.bottomRight
        : borderChars.midRight;
  return `${left}${columns.map((c) => borderChars.horizontal.repeat(c.width + 2)).join(join)}${right}`;
};

const sum = (values) => values.reduce((total, value) => total + value, 0);

/**
 * Fit the columns into a terminal, narrowing the widest first.
 *
 * @param {Object[]} columns Columns as built from the rows and configuration
 * @param {Array[]|null} rows Rows, when all of them are known
 * @param {number} terminal Width of the terminal, or 0 without one
 * @returns {{columns: Object[], list: boolean}} Columns to draw, or `list`
 *   when the rows cannot be read as a table at this width
 */
const fitColumns = (columns, rows, terminal) => {
  // Each column takes a border and two spaces, and the table one more border.
  const available = terminal - columns.length * 3 - 1;
  if (!terminal || sum(columns.map((column) => column.width)) <= available) {
    return { columns, list: false };
  }
  // Padding that no content fills goes first.
  const widths = columns.map((column, index) =>
    rows ? Math.min(column.width, inferColumnWidth(rows, index)) : column.width,
  );
  const floors = widths.map((width) => Math.min(width, MIN_COLUMN_WIDTH));
  if (columns.length === 1) {
    widths[0] = Math.min(widths[0], Math.max(1, available));
  } else if (
    sum(widths) > available &&
    (terminal <= LIST_COLUMNS || sum(floors) > available)
  ) {
    return { columns, list: true };
  }
  for (let excess = sum(widths) - available; excess > 0; excess--) {
    let widest = -1;
    for (let i = 0; i < widths.length; i++) {
      if (
        widths[i] > floors[i] &&
        (widest === -1 || widths[i] > widths[widest])
      ) {
        widest = i;
      }
    }
    if (widest === -1) {
      break;
    }
    widths[widest] -= 1;
  }
  return {
    columns: columns.map((column, index) => ({
      ...column,
      width: widths[index],
      fitted: true,
    })),
    list: false,
  };
};

const listHeader = (header, width) =>
  header?.content
    ? sanitizeTerminalText(header.content)
        .split("\n")
        .flatMap((line) => wrapIndented(line, width))
        .map(endStyle)
    : [];

// One row as labelled lines. Without a header row, the first of two cells
// labels the second.
const listRow = (row, labels, width) => {
  const cells = (Array.isArray(row) ? row : [row]).map((cell) =>
    sanitizeTerminalText(cell ?? ""),
  );
  const paired = !labels && cells.length === 2;
  const lines = [];
  for (let index = paired ? 1 : 0; index < cells.length; index++) {
    const value = cells[index];
    if (!value) {
      continue;
    }
    const name = paired ? cells[0] : labels?.[index];
    const label = name ? `${name}:` : "";
    const oneLine = label ? `${label} ${value}` : value;
    if (!value.includes("\n") && stringWidth(oneLine) <= width) {
      lines.push(endStyle(oneLine));
      continue;
    }
    const indent = label ? "  " : "";
    if (label) {
      lines.push(...wrapIndented(label, width).map(endStyle));
    }
    for (const line of value.split("\n")) {
      lines.push(
        ...wrapIndented(line, width - indent.length).map(
          (part) => `${indent}${endStyle(part)}`,
        ),
      );
    }
  }
  return lines;
};

const labelsOf = (row) =>
  (Array.isArray(row) ? row : [row]).map((cell) =>
    sanitizeTerminalText(cell ?? "").replace(/\s+/g, " "),
  );

const formatList = (rows, config, width) => {
  const headerRow = config.headerRow !== false;
  const labels = headerRow ? labelsOf(rows[0]) : null;
  const blocks = [listHeader(config.header, width)];
  for (const row of headerRow ? rows.slice(1) : rows) {
    blocks.push(listRow(row, labels, width));
  }
  return blocks
    .filter((block) => block.length)
    .map((block) => block.join("\n"))
    .join("\n\n");
};

// A cell that leaves a style open closes it before the border that follows.
const endStyle = (cell) => {
  const lastEscape = cell.lastIndexOf("\u001B[");
  if (lastEscape === -1) {
    return cell;
  }
  const sequence = cell.slice(lastEscape, cell.indexOf("m", lastEscape) + 1);
  return sequence === "\u001B[0m" || sequence === "\u001B[m"
    ? cell
    : `${cell}\u001B[0m`;
};

const renderRow = (row, columns, borderChars) => {
  const wrappedColumns = columns.map((column, index) => {
    return wrapCellText(
      row?.[index] ?? "",
      column.width,
      column.wrapWord,
      column.fitted,
    );
  });
  let maxHeight = 1;
  for (const lines of wrappedColumns) {
    maxHeight = Math.max(maxHeight, lines.length);
  }
  const rendered = [];
  for (let lineIndex = 0; lineIndex < maxHeight; lineIndex++) {
    const columnSeparator = ` ${borderChars.vertical} `;
    const line = columns
      .map((column, columnIndex) => {
        const raw = wrappedColumns[columnIndex][lineIndex] ?? "";
        return endStyle(alignText(raw, column.width, column.alignment));
      })
      .join(columnSeparator);
    rendered.push(`${borderChars.vertical} ${line} ${borderChars.vertical}`);
  }
  return rendered;
};

const renderHeader = (header, columns, borderChars) => {
  if (!header?.content) {
    return [];
  }
  const contentAlignment = header.alignment || "left";
  const totalWidth =
    columns.reduce((sum, c) => sum + c.width, 0) + (columns.length - 1) * 3;
  const headerLines = sanitizeTerminalText(header.content).split("\n");
  const rendered = [];
  for (const line of headerLines) {
    const wrapped = columns.some((column) => column.fitted)
      ? wrapIndented(line, totalWidth)
      : wrapLineByChars(line, totalWidth);
    for (const wrappedLine of wrapped) {
      rendered.push(
        `${borderChars.vertical} ${endStyle(alignText(wrappedLine, totalWidth, contentAlignment))} ${borderChars.vertical}`,
      );
    }
  }
  return rendered;
};

const formatTable = (rows, config = {}) => {
  if (!rows?.length) {
    return "";
  }
  const terminal = terminalColumns(tableStream ?? ui.stream);
  const { columns, list } = fitColumns(
    buildColumns(rows, config),
    rows,
    terminal,
  );
  if (list) {
    return formatList(rows, config, terminal);
  }
  const borderChars = resolveBorderChars(config);
  const topBorder = drawBorder(columns, borderChars, "top");
  const middleBorder = drawBorder(columns, borderChars, "mid");
  const bottomBorder = drawBorder(columns, borderChars, "bottom");
  const output = [topBorder];
  const headerLines = renderHeader(config.header, columns, borderChars);
  if (headerLines.length) {
    output.push(...headerLines);
    output.push(middleBorder);
  }
  for (let i = 0; i < rows.length; i++) {
    output.push(...renderRow(rows[i], columns, borderChars));
    output.push(i < rows.length - 1 ? middleBorder : bottomBorder);
  }
  return output.join("\n");
};

/**
 * Render rows as a bordered text table. For a terminal the columns are
 * narrowed to its width, and on a narrow one the table becomes a list of
 * labelled lines. Without a terminal the widths stay as configured.
 *
 * @param {Array[]} rows Table rows
 * @param {Object} [config={}] Table configuration (header, columns, border style,
 *   and `headerRow: false` when the first row does not name the columns)
 * @returns {string} Rendered table, or an empty string when there are no rows
 */
export function table(rows, config = {}) {
  return formatTable(rows, config);
}

/**
 * Create a streaming table writer that renders rows incrementally.
 *
 * Rows go to the diagnostic stream: a rendered table is human-readable output,
 * and writing it to stdout corrupted the BOM document under `-o -`.
 *
 * @param {Object} [config={}] Table configuration (header, columns, border style)
 * @returns {{write(row: *): void, end(): void}} Writer whose `end()` emits the bottom border
 */
export function createStream(config = {}) {
  let columns;
  let middleBorder;
  let bottomBorder;
  let hasRows = false;
  let closed = false;
  const borderChars = resolveBorderChars(config);
  let terminal = 0;
  let list = false;
  let labels = null;
  const writeItem = (row) => {
    const lines = listRow(row, labels, terminal);
    diagnosticStream.write(`${lines.join("\n")}\n\n`);
  };

  return {
    write(row) {
      if (closed) {
        return;
      }
      if (list) {
        writeItem(row);
        return;
      }
      if (!columns) {
        const seedRows = Array.isArray(row) ? [row] : [[row]];
        terminal = terminalColumns(diagnosticStream);
        ({ columns, list } = fitColumns(
          buildColumns(seedRows, config),
          null,
          terminal,
        ));
        if (list) {
          const title = listHeader(config.header, terminal);
          if (title.length) {
            diagnosticStream.write(`${title.join("\n")}\n\n`);
          }
          if (config.headerRow === false) {
            writeItem(row);
          } else {
            labels = labelsOf(row);
          }
          return;
        }
        const topBorder = drawBorder(columns, borderChars, "top");
        middleBorder = drawBorder(columns, borderChars, "mid");
        bottomBorder = drawBorder(columns, borderChars, "bottom");
        diagnosticStream.write(`${topBorder}\n`);
      }
      if (hasRows) {
        diagnosticStream.write(`${middleBorder}\n`);
      }
      const safeRow = Array.isArray(row) ? row : [row];
      const rendered = renderRow(safeRow, columns, borderChars);
      diagnosticStream.write(`${rendered.join("\n")}\n`);
      hasRows = true;
    },
    end() {
      if (!columns || closed || list) {
        return;
      }
      diagnosticStream.write(`${bottomBorder}\n`);
      closed = true;
    },
  };
}
