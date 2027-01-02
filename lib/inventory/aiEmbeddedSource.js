// The texts the AI collector scans for one file. Most files are one text. A
// notebook is JSON that holds the source of its cells, and a Vue or Svelte
// component is markup that holds script blocks, so their code is taken out of
// the container and masked as the language it is written in. Every text comes
// with a way to turn an offset back into a line of the file.

import { maskLanguageForPath, maskSource } from "./aiSourceMask.js";
import { scanTagBlocks } from "./svelteUtils.js";

/**
 * One text to scan.
 *
 * @typedef {Object} AiTextSource
 * @property {string|undefined} language Language of the code; undefined for
 *   configuration, prose and shell text, where a model may be unquoted
 * @property {{code: string, raw: string, skeleton: string}} masked Views of
 *   the text, as maskSource returns them
 * @property {(index: number) => number} [lineAt] Line of the file an offset of
 *   the views stands for; absent when the offsets are those of the file
 */

/**
 * A model found in configuration, in the shape the collector gives to a match.
 *
 * @typedef {{index: number, kind: string, value: string, valueIndex: number}} ConfigModel
 */

const extensionOf = (filePath) => {
  const name = String(filePath || "").toLowerCase();
  const dot = name.lastIndexOf(".");
  return dot === -1 ? "" : name.slice(dot + 1);
};

// Blanks for every UTF-16 unit but the line breaks, so offsets stay.
const blankText = (text) => text.replaceAll(/[^\r\n]/g, " ");

/**
 * Keep the given ranges of a text and blank the rest.
 *
 * @param {string} text Text
 * @param {number[][]} ranges Sorted [start, end] pairs that do not overlap
 * @returns {string} Text of the same length
 */
const keepRanges = (text, ranges) => {
  const pieces = [];
  let cursor = 0;
  for (const [start, end] of ranges) {
    pieces.push(blankText(text.slice(cursor, start)), text.slice(start, end));
    cursor = end;
  }
  pieces.push(blankText(text.slice(cursor)));
  return pieces.join("");
};

// -----------------------------------------------------------------------------
// Section: languages
// -----------------------------------------------------------------------------

// Shell and configuration text. It is scanned with no language, which lets a
// model be unquoted.
const CONFIG = "config";
// Prose, markup and queries: cells in these languages are not read.
const TEXT = "text";

const LANGUAGE_ALIASES = new Map([
  ...[
    "cython",
    "ipython",
    "pypy",
    "pyspark",
    "python",
    "sage",
    "sagemath",
    "xpython",
  ].map((name) => [name, "python"]),
  ...[
    "deno",
    "ijavascript",
    "javascript",
    "javascriptreact",
    "js",
    "jslab",
    "jsx",
    "node",
    "nodejs",
    "ts",
    "tslab",
    "tsx",
    "typescript",
    "typescriptreact",
  ].map((name) => [name, "javascript"]),
  ...[
    "bash",
    "cmd",
    "json",
    "jsonc",
    "powershell",
    "pwsh",
    "sh",
    "shell",
    "shellscript",
    "sx",
    "system",
    "toml",
    "yaml",
    "yml",
    "zsh",
  ].map((name) => [name, CONFIG]),
  ...[
    "ai",
    "bigquery",
    "configure",
    "css",
    "fs",
    "html",
    "latex",
    "markdown",
    "md",
    "mermaid",
    "plaintext",
    "raw",
    "skip",
    "sql",
    "svg",
    "text",
  ].map((name) => [name, TEXT]),
  ["ir", "r"],
  ["polyglot-notebook", "csharp"],
]);

// Other languages are masked by the comment marker they use, which also
// matches how they quote strings closely enough for the scans.
const SLASH_COMMENT_LANGUAGES = new Set([
  "c",
  "c#",
  "c++",
  "cpp",
  "csharp",
  "f#",
  "fsharp",
  "go",
  "groovy",
  "java",
  "kotlin",
  "php",
  "rust",
  "scala",
  "swift",
]);
const HASH_COMMENT_LANGUAGES = new Set([
  "elixir",
  "julia",
  "perl",
  "python",
  "r",
  "ruby",
]);

// The canonical name of a language or kernel: `python3` is python and
// `julia-1.9` is julia. A name the tables do not hold is returned in lower
// case.
const normalizeLanguage = (name) => {
  const lower = String(name || "")
    .slice(0, 64)
    .trim()
    .toLowerCase();
  const base = lower.replace(/^([^\d.]+?)[ -]?\d[\d.]*$/u, "$1");
  return LANGUAGE_ALIASES.get(base) ?? base;
};

const isKnownLanguage = (language) =>
  language === "javascript" ||
  language === CONFIG ||
  language === TEXT ||
  SLASH_COMMENT_LANGUAGES.has(language) ||
  HASH_COMMENT_LANGUAGES.has(language);

// Blank the comment lines of shell scripts, YAML and TOML. A marker later in a
// line may be part of a value, so it is kept. The blanks in front of a marker
// hold no character that `^` takes for a line end, or a run of carriage
// returns would be read again from each of them.
const maskConfig = (text) => {
  const code = text.replaceAll(/^[^\S\n\r\u2028\u2029]*#[^\n]*/gmu, blankText);
  return { code, raw: text, skeleton: code };
};

const maskAs = (text, language) => {
  if (language === CONFIG) {
    return maskConfig(text);
  }
  return maskSource(
    text,
    language === "javascript" || SLASH_COMMENT_LANGUAGES.has(language)
      ? "javascript"
      : "python",
  );
};

// -----------------------------------------------------------------------------
// Section: notebooks
// -----------------------------------------------------------------------------

// A JSON string ends at the first quote after an even run of backslashes.
const jsonStringEnd = (raw, start) => {
  let quote = raw.indexOf('"', start + 1);
  while (quote !== -1) {
    let backslash = quote - 1;
    while (raw[backslash] === "\\") {
      backslash -= 1;
    }
    if ((quote - backslash) % 2 === 1) {
      return quote + 1;
    }
    quote = raw.indexOf('"', quote + 1);
  }
  return raw.length;
};

// Deepest place a cell source is found at: worksheets, worksheet, cells,
// cell, input and its list of lines, below the document itself.
const MAX_SOURCE_DEPTH = 6;
const SOURCE_KEYS = new Set(["input", "source"]);
// Most code that is joined into one text, and the longest cell that is read.
// It is the size up to which the collector reads a source file.
const MAX_TEXT_CHARS = 8 * 1024 * 1024;
// Most texts of one notebook that keep a cell or a language apart. Cells
// after that are joined by language.
const MAX_SEPARATE_TEXTS = 200;

const pathKey = (segments) => segments.join("/");

/**
 * Find where the strings of the cell sources start in a notebook. JSON.parse
 * gives the values without their places, so this walks the tokens of text
 * that JSON.parse accepted. Strings of outputs are stepped over whole.
 *
 * @param {string} raw Notebook JSON
 * @returns {Map<string, number[]>} Offsets by the path of the source, such as
 *   `cells/0/source`: one for each item of a list, or the one of a string
 */
const sourceStringOffsets = (raw) => {
  const offsets = new Map();
  const stack = [];
  // Objects and lists that are open below the deepest place of a source.
  let deeper = 0;
  const open = (isList) => {
    if (stack.length >= MAX_SOURCE_DEPTH) {
      deeper += 1;
      return;
    }
    const frame = {
      isList,
      offsets: undefined,
      segment: isList ? 0 : undefined,
    };
    if (isList && SOURCE_KEYS.has(stack.at(-1)?.segment)) {
      frame.offsets = [];
      offsets.set(pathKey(stack.map(({ segment }) => segment)), frame.offsets);
    }
    stack.push(frame);
  };
  let index = 0;
  while (index < raw.length) {
    const char = raw[index];
    const top = deeper ? undefined : stack.at(-1);
    if (char === '"') {
      const end = jsonStringEnd(raw, index);
      if (!top) {
        index = end;
        continue;
      }
      if (!top.isList && top.segment === undefined) {
        // Only short keys matter, and an escaped one is decoded.
        top.segment = end - index > 64 ? "" : JSON.parse(raw.slice(index, end));
      } else if (top.offsets) {
        top.offsets[top.segment] = index;
      } else if (SOURCE_KEYS.has(top.segment)) {
        offsets.set(pathKey(stack.map(({ segment }) => segment)), [index]);
      }
      index = end;
      continue;
    }
    if (char === "{" || char === "[") {
      open(char === "[");
    } else if (char === "}" || char === "]") {
      if (deeper) {
        deeper -= 1;
      } else {
        stack.pop();
      }
    } else if (char === "," && top) {
      top.segment = top.isList ? top.segment + 1 : undefined;
    }
    index += 1;
  }
  return offsets;
};

const listOf = (value) => (Array.isArray(value) ? value : []);

/**
 * The cells of a notebook with the path of each source. Format 4 keeps them in
 * `cells`; format 3 keeps them in `worksheets`, with the code under `input`.
 *
 * @param {Object} notebook Parsed notebook
 * @returns {{cell: Object, path: string, source: unknown}[]} Code cells
 */
const codeCells = (notebook) => {
  const cells = [];
  const collect = (list, prefix, sourceKey) => {
    for (const [index, cell] of listOf(list).entries()) {
      if (cell?.cell_type === "code") {
        cells.push({
          cell,
          path: pathKey([...prefix, index, sourceKey]),
          source: cell[sourceKey],
        });
      }
    }
  };
  collect(notebook?.cells, ["cells"], "source");
  for (const [index, sheet] of listOf(notebook?.worksheets).entries()) {
    collect(sheet?.cells, ["worksheets", index, "cells"], "input");
  }
  return cells;
};

const firstText = (...values) =>
  values.find((value) => typeof value === "string" && value.trim());

const notebookLanguage = (metadata) => {
  const declared = firstText(
    metadata?.language_info?.name,
    metadata?.kernelspec?.language,
  );
  if (declared) {
    return normalizeLanguage(declared);
  }
  // A kernel is often named after a Python environment, so an unknown kernel
  // name is Python.
  const named = normalizeLanguage(metadata?.kernelspec?.name);
  return isKnownLanguage(named) ? named : "python";
};

const cellLanguage = (cell, kernelLanguage) => {
  const declared = firstText(
    cell.metadata?.vscode?.languageId,
    cell.metadata?.polyglot_notebook?.kernelName,
    cell.metadata?.dotnet_interactive?.language,
    cell.language,
  );
  return declared ? normalizeLanguage(declared) : kernelLanguage;
};

/**
 * The text of a cell, with the line of the file each of its strings is on.
 *
 * @param {{path: string, source: unknown}} entry Cell from codeCells
 * @param {Map<string, number[]>} offsets Offsets from sourceStringOffsets
 * @param {(offset: number) => number} lineOf Line of a file offset
 * @returns {{text: string, marks: {start: number, line: number}[]}} Cell text
 */
const cellText = ({ path, source }, offsets, lineOf) => {
  const starts = offsets.get(path) ?? [];
  const marks = [];
  const pieces = [];
  let start = 0;
  for (const [index, piece] of (Array.isArray(source)
    ? source
    : [source]
  ).entries()) {
    if (typeof piece !== "string") {
      continue;
    }
    const line = lineOf(starts[index] ?? 0);
    if (line !== marks.at(-1)?.line) {
      marks.push({ line, start });
    }
    pieces.push(piece);
    start += piece.length;
  }
  return { marks, text: pieces.join("") };
};

// Magics that run their cell apart from the names of the notebook.
const SEPARATE_PYTHON_MAGICS = new Set(["cython", "pypy", "python", "python3"]);
// Databricks names the language of a cell with a single percent sign on a
// line of its own.
const DATABRICKS_MAGICS = new Set([
  "fs",
  "md",
  "python",
  "r",
  "scala",
  "sh",
  "sql",
]);
const CELL_MAGIC_PATTERN = /(%%?)([A-Za-z_]\w*|!)([^\n]*)/uy;

const writtenFileLanguage = (args) => {
  const path = args
    .split(/\s+/u)
    .filter((part) => part && !part.startsWith("-"))
    .at(-1)
    ?.replaceAll(/["']/gu, "");
  const extension = extensionOf(path);
  const language = maskLanguageForPath(path) ?? LANGUAGE_ALIASES.get(extension);
  return language ?? TEXT;
};

/**
 * What a cell magic does to the rest of the cell.
 *
 * @param {string} marker `%%`, or `%` for a Databricks language line
 * @param {string} name Magic name
 * @param {string} args Rest of its line
 * @returns {{language: string, separate: boolean}|undefined} Language of the
 *   rest; undefined when it stays code of the kernel, as after `%%time`
 */
const cellMagicEffect = (marker, name, args) => {
  if (name === "writefile" || name === "file") {
    return { language: writtenFileLanguage(args), separate: true };
  }
  if (name === "!") {
    return { language: CONFIG, separate: false };
  }
  if (name === "script") {
    const program = args
      .split(/\s+/u)
      .find((part) => part && !part.startsWith("-"));
    const language = normalizeLanguage(program?.split("/").at(-1));
    // `%%script false` and `%%script echo` are ways to switch a cell off.
    return {
      language: isKnownLanguage(language) ? language : TEXT,
      separate: true,
    };
  }
  const language = normalizeLanguage(name);
  return isKnownLanguage(language)
    ? {
        language,
        separate: marker === "%%" && SEPARATE_PYTHON_MAGICS.has(name),
      }
    : undefined;
};

/**
 * Read the magics at the top of a cell. `%%capture` and the like can be
 * followed by another magic, so they are read until one names a language or
 * the code starts. The lines read are blanked.
 *
 * @param {string} text Cell text
 * @param {string} language Language of the cell
 * @returns {{text: string, language: string, separate: boolean}} Cell to read
 */
const applyCellMagics = (text, language) => {
  let cursor = 0;
  const rest = (effect) => ({
    language: effect?.language ?? language,
    separate: effect?.separate ?? false,
    text: cursor ? blankText(text.slice(0, cursor)) + text.slice(cursor) : text,
  });
  while (cursor < text.length) {
    let start = cursor;
    while (/[ \t\r\n]/u.test(text[start] ?? "")) {
      start += 1;
    }
    CELL_MAGIC_PATTERN.lastIndex = start;
    const match = CELL_MAGIC_PATTERN.exec(text);
    if (!match) {
      break;
    }
    const [line, marker, name, args] = match;
    if (
      marker === "%" &&
      !(DATABRICKS_MAGICS.has(name) && (name === "md" || !args.trim()))
    ) {
      break;
    }
    cursor = start + line.length;
    const effect = cellMagicEffect(marker, name, args);
    if (effect) {
      return rest(effect);
    }
  }
  return rest();
};

// `%time` and the like run the Python statement that follows them.
const STATEMENT_MAGIC_PATTERN = /%(?:time|timeit|prun|memit|debug)(?=\s)/uy;
const SHELL_MAGIC_PATTERN = /!!?|%(?:sx|system)(?=\s)/uy;
const LINE_MAGIC_PATTERN = /!(?!=)|%%?[A-Za-z_]/uy;

const matchesAt = (pattern, text, index) => {
  pattern.lastIndex = index;
  return pattern.exec(text)?.[0].length ?? 0;
};

const lineEndFrom = (text, index) => {
  const newline = text.indexOf("\n", index);
  return newline === -1 ? text.length : newline;
};

// A magic goes on to the next line after a backslash.
const magicEnd = (text, index) => {
  let end = lineEndFrom(text, index);
  while (text[end - 1] === "\\" && end < text.length) {
    end = lineEndFrom(text, end + 1);
  }
  return end;
};

const bracketBalance = (line) => {
  let balance = 0;
  for (const char of line) {
    if (char === "(" || char === "[" || char === "{") {
      balance += 1;
    } else if (char === ")" || char === "]" || char === "}") {
      balance -= 1;
    }
  }
  return balance;
};

/**
 * Split the line magics of a Python cell from its code. A percent sign that
 * starts a line inside brackets, a string or a continued statement is not a
 * magic. Both texts keep the offsets of the cell.
 *
 * @param {string} text Cell text
 * @returns {{code: string, shell: string|undefined}} The Python code, and the
 *   commands given to the shell when there are any
 */
const separateLineMagics = (text) => {
  if (!/^[^\S\n\r\u2028\u2029]*[!%]/mu.test(text)) {
    return { code: text, shell: undefined };
  }
  const { skeleton } = maskSource(text, "python");
  const codeRanges = [];
  const shellRanges = [];
  let depth = 0;
  let continued = false;
  let lineStart = 0;
  while (lineStart < text.length) {
    let end = lineEndFrom(text, lineStart);
    let start = lineStart;
    while (start < end && /\s/u.test(text[start])) {
      start += 1;
    }
    const isMagic =
      depth === 0 &&
      !continued &&
      skeleton[start] === text[start] &&
      matchesAt(LINE_MAGIC_PATTERN, text, start) > 0;
    if (!isMagic) {
      codeRanges.push([lineStart, end]);
      const line = skeleton.slice(lineStart, end);
      depth = Math.max(0, depth + bracketBalance(line));
      continued = line.endsWith("\\");
    } else {
      const shellMarker = matchesAt(SHELL_MAGIC_PATTERN, text, start);
      const statementMarker = matchesAt(STATEMENT_MAGIC_PATTERN, text, start);
      if (shellMarker) {
        end = magicEnd(text, start);
        shellRanges.push([start + shellMarker, end]);
      } else if (statementMarker) {
        codeRanges.push([start + statementMarker, end]);
      } else {
        end = magicEnd(text, start);
      }
    }
    lineStart = end + 1;
  }
  return {
    code: keepRanges(text, codeRanges),
    shell: shellRanges.length ? keepRanges(text, shellRanges) : undefined,
  };
};

// Index of the last entry whose start is not after the offset.
const lastStartBefore = (startAt, length, offset) => {
  let low = 0;
  let high = length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if (startAt(middle) <= offset) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  return low;
};

const lineFinder = (raw) => {
  const starts = [0];
  let newline = raw.indexOf("\n");
  while (newline !== -1) {
    starts.push(newline + 1);
    newline = raw.indexOf("\n", newline + 1);
  }
  return (offset) =>
    lastStartBefore((index) => starts[index], starts.length, offset) + 1;
};

// Joins cells of one language into one text. Each cell is masked on its own,
// so a string one cell leaves open does not hide the cells after it.
const createCellJoiner = (language) => {
  const marks = [];
  const views = { code: [], raw: [], skeleton: [] };
  let length = 0;
  return {
    hasRoomFor: (text) => length + text.length <= MAX_TEXT_CHARS,
    add(text, cellMarks) {
      const masked = maskAs(text, language);
      for (const view of Object.keys(views)) {
        views[view].push(masked[view], "\n");
      }
      for (const mark of cellMarks) {
        marks.push({ line: mark.line, start: mark.start + length });
      }
      length += text.length + 1;
    },
    source: () => ({
      language: language === CONFIG ? undefined : language,
      lineAt: (index) =>
        marks.length
          ? marks[lastStartBefore((at) => marks[at].start, marks.length, index)]
              .line
          : 1,
      masked: {
        code: views.code.join(""),
        raw: views.raw.join(""),
        skeleton: views.skeleton.join(""),
      },
    }),
  };
};

const parseNotebook = (raw) => {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
};

/**
 * The code of a notebook: one text for the cells the kernel runs, and one more
 * for each other language and for each file a cell writes. Markdown cells and
 * outputs are not read, and a notebook that is not valid JSON gives no code.
 *
 * @param {string} text Notebook JSON
 * @returns {AiTextSource[]} Texts, the kernel's first even when it is empty
 */
const notebookSources = (text) => {
  // A byte order mark is not JSON.
  const raw = text.startsWith("\uFEFF") ? ` ${text.slice(1)}` : text;
  const notebook = parseNotebook(raw);
  const kernelLanguage = notebookLanguage(notebook?.metadata);
  // Every text, and the one that each kind of cell is added to.
  const joiners = [createCellJoiner(kernelLanguage)];
  const current = new Map([[kernelLanguage, joiners[0]]]);
  const addCell = (name, language, code, marks) => {
    let key = name;
    if (!current.has(key) && current.size >= MAX_SEPARATE_TEXTS) {
      key = isKnownLanguage(language) ? `more ${language}` : "more";
    }
    let joiner = current.get(key);
    if (!joiner?.hasRoomFor(code)) {
      joiner = createCellJoiner(language);
      joiners.push(joiner);
      current.set(key, joiner);
    }
    joiner.add(code, marks);
  };
  const cells = codeCells(notebook);
  const offsets = cells.length ? sourceStringOffsets(raw) : new Map();
  const lineOf = lineFinder(raw);
  for (const entry of cells) {
    const { marks, text: whole } = cellText(entry, offsets, lineOf);
    const cell = applyCellMagics(
      whole,
      cellLanguage(entry.cell, kernelLanguage),
    );
    if (cell.language === TEXT || cell.text.length > MAX_TEXT_CHARS) {
      continue;
    }
    if (cell.separate || cell.language !== "python") {
      const key = cell.separate ? entry.path : cell.language;
      addCell(key, cell.language, cell.text, marks);
      continue;
    }
    const { code, shell } = separateLineMagics(cell.text);
    addCell("python", "python", code, marks);
    if (shell) {
      addCell(CONFIG, CONFIG, shell, marks);
    }
  }
  return joiners.map((joiner) => joiner.source());
};

// -----------------------------------------------------------------------------
// Section: Vue and Svelte components
// -----------------------------------------------------------------------------

const SCRIPT_TYPE_PATTERN =
  /^(?:module|(?:text|application)\/(?:x-)?(?:java|ecma|type)script|text\/babel)$/iu;
const SCRIPT_LANGUAGE_PATTERN =
  /^(?:js|jsx|ts|tsx|javascript|typescript|babel)$/iu;

const isScriptCode = ({ attributes }) => {
  const { lang, type } = attributes;
  return (
    (typeof type !== "string" || !type || SCRIPT_TYPE_PATTERN.test(type)) &&
    (typeof lang !== "string" || !lang || SCRIPT_LANGUAGE_PATTERN.test(lang))
  );
};

// A URL that starts a quoted value of the markup, such as an attribute.
const QUOTED_URL_PATTERN = /(?<=["'`])https?:\/\/[^\s"'`<>]+/giu;

const markupUrlRanges = (markup) =>
  Array.from(markup.matchAll(QUOTED_URL_PATTERN), (match) => [
    match.index,
    match.index + match[0].length,
  ]);

const blankRanges = (text, ranges) => {
  const shown = [];
  let cursor = 0;
  for (const [start, end] of ranges) {
    shown.push([cursor, start]);
    cursor = end;
  }
  shown.push([cursor, text.length]);
  return keepRanges(text, shown);
};

/**
 * The script blocks of a component at their offsets in the file, with the
 * rest blanked.
 *
 * The markup is not read for models. An expression such as `:model="form"` or
 * `{model}` names a variable whose value is in the script, and the same
 * attribute holds form state far more often than an AI model. A URL that
 * starts a quoted value is kept in the code view, as in JSX, because a form
 * or a fetch in the markup can reach a provider. HTML comments are not read.
 *
 * @param {string} raw Component source
 * @returns {AiTextSource} Text to scan
 */
const componentSource = (raw) => {
  const comments = [];
  const blocks = scanTagBlocks(raw, "script", comments);
  const visible = blankRanges(raw, comments);
  const code = [];
  const skeleton = [];
  let cursor = 0;
  const addMarkup = (end) => {
    const markup = visible.slice(cursor, end);
    code.push(keepRanges(markup, markupUrlRanges(markup)));
    skeleton.push(blankText(markup));
  };
  for (const block of blocks.filter(isScriptCode)) {
    addMarkup(block.contentStart);
    const masked = maskAs(
      raw.slice(block.contentStart, block.contentEnd),
      "javascript",
    );
    code.push(masked.code);
    skeleton.push(masked.skeleton);
    cursor = block.contentEnd;
  }
  addMarkup(raw.length);
  return {
    language: "javascript",
    masked: { code: code.join(""), raw, skeleton: skeleton.join("") },
  };
};

// -----------------------------------------------------------------------------
// Section: public functions
// -----------------------------------------------------------------------------

const HASH_COMMENT_EXTENSIONS = new Set([
  "bash",
  "command",
  "sh",
  "toml",
  "yaml",
  "yml",
  "zsh",
]);

/**
 * The texts to scan for a file, masked and ready for the collector.
 *
 * @param {string} filePath Path of the file, whose extension decides
 * @param {string} raw Content of the file
 * @returns {AiTextSource[]} At least one text
 */
export const textSourcesOf = (filePath, raw) => {
  const extension = extensionOf(filePath);
  if (extension === "ipynb") {
    return notebookSources(raw);
  }
  if (extension === "vue" || extension === "svelte") {
    return [componentSource(raw)];
  }
  const language = maskLanguageForPath(filePath);
  return [
    {
      language,
      masked: HASH_COMMENT_EXTENSIONS.has(extension)
        ? maskConfig(raw)
        : maskSource(raw, language),
    },
  ];
};

// Values of a `model` key that say what type it has, that it is empty, or
// that it is the model of the caller.
const NOT_A_MODEL_VALUES = new Set([
  "any",
  "array",
  "bool",
  "boolean",
  "dict",
  "enum",
  "false",
  "float",
  "inherit",
  "int",
  "integer",
  "list",
  "none",
  "null",
  "number",
  "object",
  "optional",
  "required",
  "str",
  "string",
  "true",
  "undefined",
  "unknown",
]);
// The longest start of a line that is read ahead of a `model` key.
const MAX_KEY_PREFIX = 200;
const BLOCK_KEY_PREFIX = /^[ \t]*(?:-[ \t]+)?[\w.-]*$/u;
const FLOW_KEY_PREFIX = /^[^{]*\{(?:[^}]*,)?[ \t]*[\w.-]*$/u;
const BLOCK_VALUE_END = /[\w.@+[\]-]*[ \t\r]*(?:#[^\n]*)?(?:\n|$)/uy;
const FLOW_VALUE_END = /[ \t]*[,}]/uy;

/**
 * Whether a model read from configuration, prose or shell text is declared
 * there. A quoted value is. An unquoted one is when it is the whole value of a
 * key that starts its line, or an entry of a YAML flow mapping, and not when
 * the key is a word in a sentence, a type annotation or a schema property.
 *
 * @param {string} filePath Path of the file
 * @param {string} text Text the match was found in
 * @param {{index: number, value: string, valueIndex: number}} match Model
 *   found by the collector
 * @returns {boolean} true when the text declares the model
 */
export const isDeclaredInConfig = (filePath, text, match) => {
  if (NOT_A_MODEL_VALUES.has(match.value.trim().toLowerCase())) {
    return false;
  }
  if (/["'`]/u.test(text[match.valueIndex - 1] ?? "")) {
    return true;
  }
  const windowStart = Math.max(0, match.index - MAX_KEY_PREFIX);
  const before = text.slice(windowStart, match.index);
  const newline = before.lastIndexOf("\n");
  if (
    (newline === -1 && windowStart > 0) ||
    text.slice(match.index, match.valueIndex).includes("\n")
  ) {
    return false;
  }
  const prefix = before.slice(newline + 1);
  const valueEnd = match.valueIndex + match.value.length;
  if (BLOCK_KEY_PREFIX.test(prefix)) {
    return (
      matchesAt(BLOCK_VALUE_END, text, valueEnd) > 0 || valueEnd === text.length
    );
  }
  return (
    /^ya?ml$/u.test(extensionOf(filePath)) &&
    FLOW_KEY_PREFIX.test(prefix) &&
    matchesAt(FLOW_VALUE_END, text, valueEnd) > 0
  );
};

// The mapping starts after the next line feed, so a carriage return alone does
// not end the line here.
const MODEL_MAPPING_PATTERN =
  /^([ \t]*(?:-[ \t]+)?)model:[ \t\r]*(?:#[^\n]*)?(?![^\n])/gmu;
const MAPPING_ENTRY_PATTERN =
  /^([ \t]*)([\w-]+):(?:[ \t]+(["']?)([^\s"'#]+)\3)?[ \t]*(?:#.*)?$/u;
// Most lines of one mapping that are read.
const MAX_MAPPING_LINES = 50;
const MODEL_NAME_KEYS = new Set(["id", "model_id", "model_name", "name"]);
// Keys that stand next to the name of an AI model and not next to that of a
// car or a database table.
const INFERENCE_KEYS = new Set([
  "api_base",
  "api_key",
  "base_url",
  "context_window",
  "max_new_tokens",
  "max_tokens",
  "maxtokens",
  "provider",
  "quantization",
  "temperature",
  "top_p",
  "trust_remote_code",
]);
const HUB_ID_PATTERN = /^[\w-][\w.-]*\/[\w-][\w.-]*$/u;
const MODEL_FAMILY_PATTERN =
  /^(?:claude|deepseek|gemini|gemma|gpt|llama|mistral|mixtral|qwen)[-\d]/iu;
const FILE_NAME_PATTERN = /\.(?:csv|jsonl?|py|sql|toml|txt|xml|ya?ml)$/iu;

const isNamedModel = (value, keys) =>
  !FILE_NAME_PATTERN.test(value) &&
  (HUB_ID_PATTERN.test(value) ||
    MODEL_FAMILY_PATTERN.test(value) ||
    keys.some((key) => INFERENCE_KEYS.has(key)));

// The entries of the block mapping that starts at an offset. Lines further in
// belong to the values of the entries and are passed over.
const mappingEntries = (text, start, parentIndent) => {
  const entries = [];
  let indent;
  let lineStart = start;
  for (let count = 0; count < MAX_MAPPING_LINES; count += 1) {
    if (lineStart >= text.length) {
      break;
    }
    const lineEnd = lineEndFrom(text, lineStart);
    const line = text
      .slice(lineStart, Math.min(lineEnd, lineStart + 400))
      .trimEnd();
    const blanks = line.length - line.trimStart().length;
    if (line) {
      if (blanks <= parentIndent || (indent !== undefined && blanks < indent)) {
        break;
      }
      indent ??= blanks;
      const match = blanks === indent && MAPPING_ENTRY_PATTERN.exec(line);
      if (match) {
        const [, , key, , value] = match;
        entries.push({
          index: lineStart + blanks,
          key: key.toLowerCase(),
          value,
          valueIndex:
            lineStart +
            (value ? line.indexOf(value, blanks + key.length + 1) : 0),
        });
      }
    }
    lineStart = lineEnd + 1;
  }
  return entries;
};

/**
 * The models that YAML gives as a mapping, `model:` with a `name` or `id`
 * below it. The value counts when it has the form of a Hub id, when it
 * starts with the name of a known family or when a setting of an inference
 * call stands next to it, since `model:` also heads
 * the description of cars and database tables.
 *
 * @param {string} filePath Path of the file
 * @param {string} text Text of the file with its comments blanked
 * @returns {ConfigModel[]} Models found
 */
export const modelsInMappings = (filePath, text) => {
  if (!/^ya?ml$/u.test(extensionOf(filePath))) {
    return [];
  }
  const models = [];
  for (const match of text.matchAll(MODEL_MAPPING_PATTERN)) {
    const entries = mappingEntries(
      text,
      match.index + match[0].length + 1,
      match[1].length,
    );
    const named = entries.find(
      (entry) => MODEL_NAME_KEYS.has(entry.key) && entry.value,
    );
    if (
      named &&
      isNamedModel(
        named.value,
        entries.map((entry) => entry.key),
      )
    ) {
      models.push({
        index: named.index,
        kind: "assignment",
        value: named.value,
        valueIndex: named.valueIndex,
      });
    }
  }
  return models;
};
