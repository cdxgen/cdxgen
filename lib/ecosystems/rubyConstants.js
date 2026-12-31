// The Ruby constants gems define, read from the installed files of the gems
// without running Ruby. The files are third-party input: only regular files
// below a require path of the gem are read, sizes and counts are bounded, and
// nothing in them is evaluated.

import "../core/directoryOrder.js";

import { lstatSync, readdirSync } from "node:fs";
import {
  basename,
  delimiter,
  isAbsolute,
  join,
  relative,
  sep,
} from "node:path";

import { readRegularTextFile, realPathWithin } from "../core/boundedFile.js";
import { followsExternalSymlinks } from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import { splitPurlLoose } from "../inventory/purl.js";
import {
  comparableConstant,
  gemConventionNames,
  isRubyPlatform,
  isRuntimeConstant,
  readRubyStringList,
} from "./rubyutils.js";

const MAX_RUBY_FILE_BYTES = 2 * 1024 * 1024;
const MAX_GEM_BYTES = 64 * 1024 * 1024;
const MAX_GEM_FILES = 10000;
const MAX_GEM_ENTRIES = 50000;
const MAX_GEM_CONSTANTS = 50000;
// For all the gems of a BOM together. The library files of an application with
// several hundred gems take up to about 100 MiB.
const MAX_SCAN_BYTES = 512 * 1024 * 1024;
const MAX_DIRECTORY_DEPTH = 24;
const MAX_GEMSPEC_BYTES = 1024 * 1024;
const MAX_NESTING = 32;
// Blocks and brackets open at the same time
const MAX_OPEN_FRAMES = 500;
const MAX_NAME_LENGTH = 512;
const MAX_HEREDOC_NAME = 128;

const CLOSING_DELIMITERS = { "(": ")", "[": "]", "{": "}", "<": ">" };

// Keywords after which an expression starts, so that `/` begins a regular
// expression and `if` a statement rather than a modifier
const EXPRESSION_KEYWORDS = new Set(
  (
    "and or not when in then do elsif else while until case if unless begin " +
    "ensure rescue defined? return break next"
  ).split(" "),
);
// `return if done` and the like, where the condition is a modifier
const JUMP_KEYWORDS = new Set(["return", "break", "next"]);
// Keywords closed by an `end`, unless they are modifiers
const CONDITION_KEYWORDS = new Set(["if", "unless", "while", "until"]);

// Constructors whose result is a class or a module
const CLASS_BUILDERS = [
  ["Struct", "new"],
  ["Class", "new"],
  ["Module", "new"],
  ["Data", "define"],
];

const isWordChar = (c) =>
  (c >= "a" && c <= "z") ||
  (c >= "A" && c <= "Z") ||
  (c >= "0" && c <= "9") ||
  c === "_" ||
  c > "\x7f";
const isUpper = (c) => c >= "A" && c <= "Z";
const isDigit = (c) => c >= "0" && c <= "9";
const isBlank = (c) => c === " " || c === "\t" || c === "\r";

/**
 * Where the lines that can close a heredoc start, by their text. A line that
 * is indented closes only a `<<~` or `<<-` heredoc.
 *
 * @param {string} text Ruby source
 * @returns {Map<string, {all: Object[], unindented: Object[]}>} The `start` and
 *   `end` of the lines
 */
function heredocTerminators(text) {
  const terminators = new Map();
  let start = 0;
  while (start < text.length) {
    let end = text.indexOf("\n", start);
    if (end < 0) {
      end = text.length;
    }
    // The text of a longer line is never cut out of the source
    let first = start;
    while (first < end && isBlank(text[first])) {
      first++;
    }
    let last = end;
    if (last > first && text[last - 1] === "\r") {
      last--;
    }
    if (last > first && last - first <= MAX_HEREDOC_NAME) {
      const name = text.slice(first, last);
      let lines = terminators.get(name);
      if (!lines) {
        lines = { all: [], unindented: [] };
        terminators.set(name, lines);
      }
      const line = { start, end };
      lines.all.push(line);
      if (first === start) {
        lines.unindented.push(line);
      }
    }
    start = end + 1;
  }
  return terminators;
}

/**
 * The open blocks and brackets of a file, innermost last. How many of each type
 * are open is counted, so that a closer without an opener, of which a file can
 * hold any number, is answered without looking through the frames.
 *
 * @param {Object[]} frames Array that holds the frames
 * @returns {{push: Function, pop: Function, close: Function}} The operations
 *   that change `frames`
 */
export function trackFrames(frames) {
  // What is open since the innermost interpolation. A bracket or a block inside
  // `#{}` does not close one outside of the literal.
  let open = {};
  const pop = () => {
    const frame = frames.pop();
    if (frame?.type === "interpolation") {
      open = frame.enclosing;
    } else if (frame) {
      open[frame.type]--;
    }
    return frame;
  };
  return {
    push(frame) {
      if (frame.type === "interpolation") {
        frames.push({ ...frame, enclosing: open });
        open = { interpolation: 1 };
      } else {
        frames.push(frame);
        open[frame.type] = (open[frame.type] || 0) + 1;
      }
    },
    pop,
    // Close the innermost frame of the first type that is open, and what was
    // left open in it
    close(...types) {
      const type = types.find((candidate) => open[candidate]);
      if (!type) {
        return undefined;
      }
      let frame = pop();
      while (frame.type !== type) {
        frame = pop();
      }
      return frame;
    },
  };
}

/**
 * The modules and classes a Ruby source file declares, with the scope each is
 * written in: `module A; class B::C` gives `A` at the top level and `B::C`
 * inside `A`. `Name = Struct.new(...)`, `Class.new`, `Module.new` and
 * `Data.define` count as declarations. Comments, strings, heredocs, regular
 * expressions and everything after `__END__` are skipped. What a singleton
 * class or a method body holds is left out, since no constant path names it.
 *
 * This is a single pass over the text that keeps track of the open blocks,
 * not a parser, so a file with unusual syntax can yield fewer names.
 *
 * @param {string} text Ruby source
 * @returns {{scope: string[], path: string, absolute: boolean}[]} Declarations
 *   in source order, `scope` holding the path of each enclosing module, the
 *   outermost first
 */
export function scanRubyConstants(text) {
  const declarations = [];
  const length = text.length;
  // Open blocks and brackets, innermost last. `scope` is the lexical scope
  // inside the block, undefined where declarations have no constant path.
  const frames = [];
  const { push: pushFrame, pop, close } = trackFrames(frames);
  // Heredocs announced on the current line, whose bodies follow it
  let heredocs = [];
  let terminators;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  // The next token starts an expression, or a statement
  let expression = true;
  let statement = true;
  let afterSpace = false;
  // Word the previous token was, when it was one
  let word = "";
  // The previous token was `.` or `&.`, so a word is a method name
  let afterDot = false;
  // Names still to come after `alias` and `undef`
  let plainNames = 0;

  const top = () => frames[frames.length - 1];
  const scope = () => (frames.length ? top().scope : []);
  const push = (type, extra) => pushFrame({ type, scope: scope(), ...extra });
  const value = () => {
    expression = false;
    statement = false;
    afterSpace = false;
    afterDot = false;
    word = "";
  };
  const operator = () => {
    value();
    expression = true;
  };

  // Skip a quoted literal whose content starts at `from`. An interpolation
  // hands back to the main loop, which resumes the literal at its `}`.
  const skipLiteral = (from, literal) => {
    let at = from;
    while (at < length) {
      const c = text[at];
      if (c === "\\") {
        at += 2;
        continue;
      }
      if (literal.interpolated && c === "#" && text[at + 1] === "{") {
        push("interpolation", { literal });
        operator();
        return at + 2;
      }
      if (c === literal.close) {
        if (literal.depth === 0) {
          value();
          return at + 1;
        }
        literal.depth--;
      } else if (c === literal.open) {
        literal.depth++;
      }
      at++;
    }
    return length;
  };
  const startLiteral = (from, open, interpolated) => {
    const close = CLOSING_DELIMITERS[open] || open;
    return skipLiteral(from, {
      open: close === open ? undefined : open,
      close,
      depth: 0,
      interpolated,
    });
  };
  const wordAt = (from) => {
    let at = from;
    while (at < length && isWordChar(text[at])) {
      at++;
    }
    return text.slice(from, at);
  };
  const skipBlanks = (from) => {
    let at = from;
    while (at < length && isBlank(text[at])) {
      at++;
    }
    return at;
  };
  // A constant path such as `::Foo::Bar`
  const constantPathAt = (from) => {
    let at = from;
    const absolute = text.startsWith("::", at);
    if (absolute) {
      at += 2;
    }
    const names = [];
    while (isUpper(text[at] ?? "")) {
      const name = wordAt(at);
      names.push(name);
      at += name.length;
      if (!text.startsWith("::", at) || !isUpper(text[at + 2] ?? "")) {
        break;
      }
      at += 2;
    }
    return { path: names.join("::"), absolute, end: at };
  };
  const declare = (path, absolute) => {
    const outer = scope();
    if (!outer || path.length > MAX_NAME_LENGTH) {
      return undefined;
    }
    declarations.push({ scope: outer, path, absolute });
    return outer.length < MAX_NESTING
      ? [...outer, absolute ? `::${path}` : path]
      : undefined;
  };
  // The heredoc whose `<<` is at `from`, when a line closes it
  const heredocAt = (from) => {
    let at = from + 2;
    const indented = text[at] === "~" || text[at] === "-";
    if (indented) {
      at++;
    }
    let name;
    const quote = text[at];
    if (quote === '"' || quote === "'" || quote === "`") {
      const close = text.indexOf(quote, at + 1);
      if (close < 0 || close - at > MAX_HEREDOC_NAME) {
        return undefined;
      }
      name = text.slice(at + 1, close);
      at = close + 1;
    } else {
      if (!isWordChar(quote ?? "") || isDigit(quote)) {
        return undefined;
      }
      name = wordAt(at);
      at += name.length;
    }
    terminators ??= heredocTerminators(text);
    const lines = terminators.get(name)?.[indented ? "all" : "unindented"];
    return lines?.length && lines[lines.length - 1].start > at
      ? { lines, end: at }
      : undefined;
  };
  // The end of the heredoc bodies that start at `from`
  const skipHeredocs = (from) => {
    let at = from;
    for (const { lines } of heredocs) {
      // The first line at or after `at`
      let low = 0;
      let high = lines.length;
      while (low < high) {
        const middle = (low + high) >>> 1;
        if (lines[middle].start < at) {
          low = middle + 1;
        } else {
          high = middle;
        }
      }
      if (low < lines.length) {
        at = lines[low].end + 1;
      }
    }
    heredocs = [];
    return at;
  };

  let lineStart = true;
  while (i < length && frames.length <= MAX_OPEN_FRAMES) {
    const c = text[i];
    if (lineStart) {
      lineStart = false;
      if (text.startsWith("=begin", i) && !isWordChar(text[i + 6] ?? "")) {
        const end = text.indexOf("\n=end", i);
        if (end < 0) {
          break;
        }
        const next = text.indexOf("\n", end + 1);
        i = next < 0 ? length : next;
        continue;
      }
      if (
        text.startsWith("__END__", i) &&
        ["\n", "\r", undefined].includes(text[i + 7])
      ) {
        break;
      }
    }
    if (c === "\n") {
      i++;
      if (heredocs.length) {
        i = skipHeredocs(i);
      }
      const frame = top();
      if (frame) {
        frame.head = false;
        frame.awaitsDo = false;
      }
      // An expression goes on when the next line starts with a call
      operator();
      statement = true;
      plainNames = 0;
      lineStart = true;
      continue;
    }
    if (isBlank(c)) {
      afterSpace = true;
      i++;
      continue;
    }
    if (c === "\\") {
      // A line continuation joins the next line to this one
      i += text[i + 1] === "\r" ? 3 : 2;
      afterSpace = true;
      continue;
    }
    if (c === "#") {
      const end = text.indexOf("\n", i);
      i = end < 0 ? length : end;
      continue;
    }
    if (frames.length && c !== "(" && c !== "=") {
      top().head = false;
    }
    // A command call such as `puts /x/` has a space before its argument only
    const argument =
      expression ||
      (afterSpace && word !== "" && !" \t\r\n=".includes(text[i + 1] ?? "\n"));
    if (isDigit(c)) {
      while (i < length && isWordChar(text[i])) {
        i++;
      }
      value();
      continue;
    }
    if (isWordChar(c)) {
      let name = wordAt(i);
      const start = i;
      i += name.length;
      if (
        (text[i] === "?" || text[i] === "!") &&
        (text[i + 1] !== "=" || text[i + 2] === "=" || text[i + 2] === "~")
      ) {
        name += text[i];
        i++;
      }
      const isStatement = statement;
      const isExpression = expression;
      const previous = word;
      if (plainNames > 0) {
        plainNames--;
        value();
        continue;
      }
      if (afterDot) {
        value();
        word = name;
        continue;
      }
      // The key of a hash or a keyword argument
      if (text[i] === ":" && text[i + 1] !== ":" && previous !== "?") {
        operator();
        i++;
        continue;
      }
      if (EXPRESSION_KEYWORDS.has(name)) {
        operator();
      } else {
        value();
      }
      word = name;
      if (name === "module" || name === "class") {
        let at = skipBlanks(i);
        if (!isExpression || (name === "module" && !isStatement)) {
          continue;
        }
        if (name === "class" && text.startsWith("<<", at)) {
          push("block", {});
          top().scope = undefined;
          i = at + 2;
          operator();
          continue;
        }
        const constant = constantPathAt(at);
        at = constant.end;
        const inner = constant.path
          ? declare(constant.path, constant.absolute)
          : undefined;
        push("block", {});
        top().scope = inner;
        i = at;
        value();
        continue;
      }
      if (name === "def") {
        i = skipBlanks(i);
        // The name can be a keyword, an operator or have a receiver
        while (i < length) {
          const part = wordAt(i);
          i += part.length;
          if (part && (text[i] === "?" || text[i] === "!")) {
            i++;
          }
          if (part && text[i] === ".") {
            i++;
            continue;
          }
          if (!part) {
            while (i < length && "+-*/%<>=!~^&|[]`@".includes(text[i])) {
              i++;
            }
          } else if (
            // `def name= value` is a setter, `def name = value` is not
            text[i] === "=" &&
            !"=~>".includes(text[i + 1] ?? "=")
          ) {
            i++;
          }
          break;
        }
        push("block", { head: true });
        top().scope = undefined;
        value();
        continue;
      }
      if (name === "alias" || name === "undef") {
        plainNames = name === "alias" ? 2 : 1;
        continue;
      }
      if (CONDITION_KEYWORDS.has(name)) {
        if (isExpression && !JUMP_KEYWORDS.has(previous)) {
          push("block", {
            awaitsDo: name === "while" || name === "until",
          });
        }
        continue;
      }
      if (name === "for") {
        push("block", { awaitsDo: true });
        continue;
      }
      if (name === "case" || name === "begin") {
        push("block", {});
        continue;
      }
      if (name === "do") {
        if (frames.length && top().awaitsDo) {
          top().awaitsDo = false;
        } else {
          push("block", {});
        }
        statement = true;
        continue;
      }
      if (name === "end") {
        close("block");
        value();
        continue;
      }
      if (["then", "else", "ensure", "begin"].includes(name)) {
        statement = true;
      }
      if (isStatement && isUpper(c)) {
        // `Name = Struct.new(...)`
        const constant = constantPathAt(start);
        let at = skipBlanks(constant.end);
        if (text.startsWith("||=", at)) {
          at += 3;
        } else if (text[at] === "=" && !"=~>".includes(text[at + 1] ?? "=")) {
          at++;
        } else {
          continue;
        }
        at = skipBlanks(at);
        if (text[at] === "\n") {
          at = skipBlanks(at + 1);
        }
        const built = constantPathAt(at);
        if (
          CLASS_BUILDERS.some(
            ([builder, method]) =>
              built.path === builder &&
              text[built.end] === "." &&
              wordAt(built.end + 1) === method,
          )
        ) {
          declare(constant.path, constant.absolute);
        }
      }
      continue;
    }
    switch (c) {
      case '"':
      case "`":
        i = startLiteral(i + 1, c, true);
        continue;
      case "'":
        i = startLiteral(i + 1, c, false);
        continue;
      case "@":
      case "$": {
        i++;
        while (text[i] === "@") {
          i++;
        }
        const name = wordAt(i);
        // `$'`, `$"`, `$/` and the like are one more character long
        i += name.length || (c === "$" ? 1 : 0);
        if (plainNames > 0) {
          plainNames--;
        }
        value();
        continue;
      }
      case ":": {
        const next = text[i + 1] ?? "";
        if (next === ":") {
          // `Foo::Bar` goes on with a constant, `Foo::bar` with a method
          i += 2;
          const isTopLevel = expression;
          const wasStatement = statement;
          value();
          afterDot = !isUpper(text[i] ?? "") || !isTopLevel;
          expression = isTopLevel;
          statement = wasStatement && isTopLevel;
          continue;
        }
        if (next === '"' || next === "'") {
          i = startLiteral(i + 2, next, next === '"');
          continue;
        }
        if (isWordChar(next)) {
          i += 1 + wordAt(i + 1).length;
          if ("?!=".includes(text[i] ?? " ") && !"=>~".includes(text[i + 1])) {
            i++;
          }
          if (plainNames > 0) {
            plainNames--;
          }
          value();
          continue;
        }
        if (next === "@" || next === "$") {
          i++;
          continue;
        }
        if (expression && "+-*/%<>=!~^&|[`".includes(next) && next) {
          // An operator as a symbol, such as `:[]=` or `:/`
          i++;
          while (i < length && "+-*/%<>=!~^&|[]`@".includes(text[i])) {
            i++;
          }
          value();
          continue;
        }
        i++;
        operator();
        continue;
      }
      case "%": {
        if (!argument) {
          break;
        }
        const kind = text[i + 1] ?? "";
        const typed = "wWiIqQrsx".includes(kind) && kind !== "";
        const open = text[i + (typed ? 2 : 1)] ?? " ";
        if (
          isWordChar(open) ||
          " \t\r\n".includes(open) ||
          (!typed && !"([{<|!/^".includes(open))
        ) {
          break;
        }
        i = startLiteral(
          i + (typed ? 3 : 2),
          open,
          !typed || "WIQrx".includes(kind),
        );
        continue;
      }
      case "/": {
        if (!argument) {
          break;
        }
        if (!expression) {
          // `a /b` can also divide: a regular expression ends on its line
          const close = text.indexOf("/", i + 1);
          if (close < 0 || text.slice(i + 1, close).includes("\n")) {
            break;
          }
        }
        i = startLiteral(i + 1, "/", true);
        continue;
      }
      case "?":
        if (
          argument &&
          !" \t\r\n".includes(text[i + 1] ?? " ") &&
          !isWordChar(text[i + 2] ?? " ")
        ) {
          // A character literal such as `?a`
          i += text[i + 1] === "\\" ? 3 : 2;
          value();
        } else if (expression && text[i + 1] === "\\") {
          i += 3;
          value();
        } else {
          i++;
          operator();
          word = "?";
        }
        continue;
      case "<": {
        const heredoc =
          argument && text[i + 1] === "<" ? heredocAt(i) : undefined;
        if (heredoc) {
          heredocs.push(heredoc);
          i = heredoc.end;
          value();
          continue;
        }
        break;
      }
      case ".":
        i++;
        if (text[i] === ".") {
          i += text[i + 1] === "." ? 2 : 1;
          operator();
        } else {
          value();
          afterDot = true;
        }
        continue;
      case "(":
      case "[":
      case "{":
        push(c, {});
        i++;
        operator();
        statement = c !== "[";
        continue;
      case ")":
      case "]":
        close(c === ")" ? "(" : "[");
        i++;
        value();
        continue;
      case "}": {
        const closed = close("{", "interpolation");
        i++;
        if (closed?.type === "interpolation") {
          i = skipLiteral(i, closed.literal);
        } else {
          value();
        }
        continue;
      }
      case ";": {
        i++;
        const frame = top();
        if (frame) {
          frame.head = false;
          frame.awaitsDo = false;
        }
        operator();
        statement = true;
        plainNames = 0;
        continue;
      }
      case "=":
        if (
          frames.length &&
          top().head &&
          !"=~>".includes(text[i + 1] ?? "=")
        ) {
          // `def name(args) = expression` has no `end`
          pop();
        }
        break;
      default:
        break;
    }
    if (c === "&" && text[i + 1] === ".") {
      i += 2;
      value();
      afterDot = true;
      continue;
    }
    i++;
    operator();
  }
  return declarations;
}

/**
 * The full names of the declarations of one gem. Ruby looks up the first name
 * of `class A::B` in the enclosing modules before the top level, so the path
 * is placed in the innermost enclosing module that declares its first name in
 * the gem, and at the top level when none does.
 *
 * @param {{declarations: Object[]}[]} files Declarations of each file
 * @returns {string[][]} Full names by file
 */
function resolveDeclarations(files) {
  const known = new Set();
  const fullNames = [];
  const scopeNames = new Map();
  const place = (scope, path, absolute) => {
    if (absolute || !scope.length) {
      return path;
    }
    if (!path.includes("::")) {
      const outer = scopeName(scope);
      return outer && `${outer}::${path}`;
    }
    const first = path.slice(0, path.indexOf("::"));
    for (let depth = scope.length; depth > 0; depth--) {
      const outer = scopeName(scope.slice(0, depth));
      if (outer && known.has(`${outer}::${first}`)) {
        return `${outer}::${path}`;
      }
    }
    return path;
  };
  const scopeName = (scope) => {
    const key = scope.join(" ");
    let name = scopeNames.get(key);
    if (name === undefined) {
      const last = scope[scope.length - 1];
      const absolute = last.startsWith("::");
      name = place(
        scope.slice(0, -1),
        absolute ? last.slice(2) : last,
        absolute,
      );
      if (name.length > MAX_NAME_LENGTH) {
        name = "";
      }
      scopeNames.set(key, name);
    }
    return name;
  };
  // Names written without a path are placed by their scope alone, so they are
  // known before the paths that may refer to them
  for (const paths of [false, true]) {
    for (const [index, { declarations }] of files.entries()) {
      fullNames[index] ??= [];
      for (const { scope, path, absolute } of declarations) {
        if (path.includes("::") !== paths) {
          continue;
        }
        const name = place(scope, path, absolute);
        if (name && name.length <= MAX_NAME_LENGTH) {
          known.add(name);
          fullNames[index].push(name);
        }
      }
    }
    // A scope written with a path may resolve differently once more is known
    scopeNames.clear();
  }
  return fullNames;
}

/**
 * The Ruby files below a directory. Symbolic links are not followed, and the
 * templates of generators, which hold code for the application, are left out.
 *
 * @param {string} directory Directory to walk
 * @param {boolean} isGemRoot Whether the directory holds the whole gem, tests
 *   and examples included, rather than its library
 * @param {Object} budget Entries and files left for the gem
 * @returns {string[]} Paths in a stable order
 */
function rubyFilesBelow(directory, isGemRoot, budget) {
  const files = [];
  const pending = [{ directory, depth: 0 }];
  while (pending.length) {
    const current = pending.pop();
    let entries;
    try {
      entries = readdirSync(current.directory, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      if (budget.entries-- <= 0 || budget.files <= 0) {
        return files;
      }
      const path = join(current.directory, entry.name);
      if (entry.isDirectory()) {
        if (
          current.depth < MAX_DIRECTORY_DEPTH &&
          entry.name !== "templates" &&
          entry.name !== "node_modules" &&
          !entry.name.startsWith(".") &&
          !(
            isGemRoot &&
            current.depth === 0 &&
            [
              "test",
              "tests",
              "spec",
              "features",
              "examples",
              "vendor",
            ].includes(entry.name)
          )
        ) {
          pending.push({ directory: path, depth: current.depth + 1 });
        }
      } else if (entry.isFile() && entry.name.endsWith(".rb")) {
        budget.files--;
        files.push(path);
      }
    }
  }
  return files;
}

/**
 * What the Ruby files below a directory declare.
 *
 * @param {string} root Real path of the directory
 * @param {boolean} isGemRoot See `rubyFilesBelow`
 * @param {Object} budget Bytes, entries and files left, counted down
 * @returns {{path: string, declarations: Object[]}[]} The files that declare
 *   something, their paths relative to `root` and separated by `/`
 */
function readDeclarations(root, isGemRoot, budget) {
  const files = [];
  for (const file of rubyFilesBelow(root, isGemRoot, budget)) {
    if (budget.bytes <= 0) {
      break;
    }
    const text = readRegularTextFile(
      file,
      Math.min(MAX_RUBY_FILE_BYTES, budget.bytes),
      root,
    );
    if (!text) {
      continue;
    }
    budget.bytes -= text.length;
    const declarations = scanRubyConstants(text);
    if (declarations.length) {
      files.push({
        path: relative(root, file).replaceAll(sep, "/"),
        declarations,
      });
    }
  }
  return files;
}

/**
 * The constants the Ruby files of a project declare, by file. Tests, examples,
 * templates and `vendor`, where Bundler installs gems, are left out.
 *
 * @param {string} directory Project directory
 * @returns {Map<string, string[]>} Full constant names by the path of the file
 *   relative to the project
 */
export function readProjectConstants(directory) {
  const root = realPathWithin(directory, directory);
  if (!root) {
    return new Map();
  }
  const files = readDeclarations(root, true, {
    bytes: MAX_GEM_BYTES,
    entries: MAX_GEM_ENTRIES,
    files: MAX_GEM_FILES,
  });
  const names = resolveDeclarations(files);
  return new Map(files.map(({ path }, index) => [path, names[index]]));
}

/**
 * The constants the library files of an installed gem declare, the ones it
 * reopens included.
 *
 * @param {{directory: string, requirePaths: string[]}} gem Installed gem
 * @param {{bytes: number}} [scan] Bytes left for all gems, counted down
 * @returns {Map<string, {inOwnFile: boolean}>} Full constant names;
 *   `inOwnFile` when a file named after the constant declares it, such as
 *   `rack/attack.rb` for `Rack::Attack`
 */
export function readGemConstants(gem, scan = { bytes: MAX_SCAN_BYTES }) {
  const constants = new Map();
  const bytes = Math.min(MAX_GEM_BYTES, scan.bytes);
  const budget = {
    bytes,
    entries: MAX_GEM_ENTRIES,
    files: MAX_GEM_FILES,
  };
  const files = [];
  for (const requirePath of gem.requirePaths) {
    const root = realPathWithin(
      join(gem.directory, requirePath),
      gem.directory,
    );
    if (!root) {
      continue;
    }
    const isGemRoot = root === realPathWithin(gem.directory, gem.directory);
    for (const { path, declarations } of readDeclarations(
      root,
      isGemRoot,
      budget,
    )) {
      files.push({
        name: comparableConstant(path.slice(0, -".rb".length)),
        declarations,
      });
    }
  }
  scan.bytes -= bytes - budget.bytes;
  for (const [index, names] of resolveDeclarations(files).entries()) {
    for (const name of names) {
      const inOwnFile = comparableConstant(name) === files[index].name;
      const constant = constants.get(name);
      if (constant) {
        constant.inOwnFile ||= inOwnFile;
      } else if (constants.size < MAX_GEM_CONSTANTS) {
        constants.set(name, { inOwnFile });
      }
    }
  }
  return constants;
}

function isDirectory(path) {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

function subdirectories(directory) {
  try {
    return readdirSync(directory).sort();
  } catch {
    return [];
  }
}

/**
 * The directories of installed gems by their names. A gem home holds `gems`
 * and, for the gems of git sources, `bundler/gems`; a Bundler path such as
 * `vendor/bundle` holds one home per Ruby, `ruby/3.4.0`.
 *
 * @param {(string|undefined)[]} homes Gem homes or Bundler paths, the
 *   preferred ones first. One can list several, as GEM_PATH does
 * @returns {{gems: Map<string, Object>, gitGems: Map<string, Object>}}
 *   Gems by `<name>-<version>[-<platform>]` and git checkouts by
 *   `<repository>-<revision>`
 */
export function listInstalledGems(homes) {
  const gems = new Map();
  const gitGems = new Map();
  // Each home with the directory it belongs to
  const roots = new Map();
  for (const home of homes) {
    for (const base of `${home || ""}`.split(delimiter).filter(Boolean)) {
      roots.set(base, base);
      for (const engine of ["ruby", "jruby", "truffleruby"]) {
        for (const version of subdirectories(join(base, engine)).reverse()) {
          if (isDigit(version[0])) {
            roots.set(join(base, engine, version), base);
          }
        }
      }
    }
  }
  for (const [root, base] of roots) {
    for (const [directory, found] of [
      [join(root, "gems"), gems],
      [join(root, "bundler", "gems"), gitGems],
    ]) {
      if (!followsExternalSymlinks() && !realPathWithin(directory, base)) {
        continue;
      }
      for (const name of subdirectories(directory)) {
        const path = join(directory, name);
        if (
          !found.has(name) &&
          (isDirectory(path) || followsExternalSymlinks())
        ) {
          found.set(name, { directory: path, home: root, fullName: name });
        }
      }
    }
  }
  return { gems, gitGems };
}

/**
 * The require paths a gemspec sets, relative to the gem's directory. `lib` is
 * the default of RubyGems.
 *
 * @param {string} gemspecFile Gemspec
 * @param {string} root Directory the gemspec must be in
 * @returns {string[]} Require paths inside the gem
 */
function gemspecRequirePaths(gemspecFile, root) {
  const text = readRegularTextFile(gemspecFile, MAX_GEMSPEC_BYTES, root) || "";
  for (const line of text.split("\n")) {
    const attribute = line.indexOf(".require_path");
    if (attribute < 0 || line.trimStart().startsWith("#")) {
      continue;
    }
    const assignment = line.indexOf("=", attribute);
    const paths =
      assignment > 0
        ? readRubyStringList(line.slice(assignment + 1))?.values
        : undefined;
    const inside = (paths || []).filter(
      (path) => !isAbsolute(path) && !path.split(/[\\/]/).includes(".."),
    );
    if (inside.length) {
      return inside;
    }
  }
  return ["lib"];
}

function findInstalledGem(component, installed) {
  const { name, version } = component;
  const property = (key) =>
    component.properties?.find((p) => p.name === key)?.value;
  const revision = property("cdx:gem:remoteRevision");
  if (revision) {
    // Bundler checks a git source out as `<repository>-<short revision>`, and
    // a repository can hold several gems
    const repository = basename(
      `${property("cdx:gem:remote") || ""}`.replace(/\/$/, ""),
    ).replace(/\.git$/, "");
    const checkout = installed.gitGems.get(
      `${repository}-${revision.slice(0, 12)}`,
    );
    if (!checkout) {
      return undefined;
    }
    for (const directory of [
      checkout.directory,
      join(checkout.directory, name),
    ]) {
      const gemspec = join(directory, `${name}.gemspec`);
      if (realPathWithin(gemspec, checkout.directory)) {
        return {
          directory,
          requirePaths: gemspecRequirePaths(gemspec, checkout.directory),
        };
      }
    }
    return undefined;
  }
  const fullName = `${name}-${version}`;
  const platform = splitPurlLoose(component.purl)?.qualifiers?.platform;
  let gem =
    (platform && installed.gems.get(`${fullName}-${platform}`)) ||
    installed.gems.get(fullName);
  if (!gem) {
    // The build of another platform declares the same constants
    for (const [candidate, found] of installed.gems) {
      if (
        candidate.startsWith(`${fullName}-`) &&
        isRubyPlatform(candidate.slice(fullName.length + 1))
      ) {
        gem = found;
        break;
      }
    }
  }
  return (
    gem && {
      directory: gem.directory,
      requirePaths: gemspecRequirePaths(
        join(gem.home, "specifications", `${gem.fullName}.gemspec`),
        gem.home,
      ),
    }
  );
}

/**
 * The gem that defines a constant several gems write. A gem that reopens a
 * module does so in a file named after the gem, so the gem holding the file
 * named after the constant comes first, then the gem with a matching name.
 *
 * @param {Object[]} claims Gems declaring the constant
 * @returns {string|undefined} Name of the gem, undefined when it is not clear
 */
function definingGem(claims) {
  let best;
  let tied = false;
  for (const claim of claims) {
    const score = (claim.inOwnFile ? 4 : 0) + claim.nameMatch;
    if (!best || score > best.score) {
      best = { gem: claim.gem, score };
      tied = false;
    } else if (score === best.score) {
      tied = true;
    }
  }
  return tied ? undefined : best?.gem;
}

/**
 * The constants each gem of a BOM defines, read from the installed files.
 *
 * Gems reopen the modules of other gems and the classes of Ruby. A constant
 * is given to one gem only: the one that declares it, or for a constant that
 * several declare the one `definingGem` finds. One that stays unclear is given
 * to none. A constant of the Ruby runtime is only given to the gem Ruby ships
 * it as, and one named after a gem of the BOM that has no installed files is
 * left to that gem.
 *
 * Only the outermost names are returned: `Rack` stands for everything below it
 * that no other gem defines. Nested names would tell a reader nothing more, and
 * atom searches the calls of the project once for each name.
 *
 * @param {Object[]} components Gem components with name, version, purl and
 *   properties
 * @param {(string|undefined)[]} homes Gem homes or Bundler paths
 * @param {number} [maxBytes] Bytes of Ruby source to read at most. The gems
 *   after that count as not installed
 * @returns {Map<Object, string[]>} Sorted constant names by component, without
 *   the components that define none
 */
export function collectGemConstants(
  components,
  homes,
  maxBytes = MAX_SCAN_BYTES,
) {
  const result = new Map();
  const scan = { bytes: maxBytes };
  const installed = listInstalledGems(homes);
  if (!installed.gems.size && !installed.gitGems.size) {
    return result;
  }
  const constantsByComponent = new Map();
  const claimsByName = new Map();
  const addClaim = (name, claim) => {
    let claims = claimsByName.get(name);
    if (!claims) {
      claims = new Map();
      claimsByName.set(name, claims);
    }
    const existing = claims.get(claim.gem);
    if (existing) {
      existing.inOwnFile ||= claim.inOwnFile;
    } else {
      claims.set(claim.gem, claim);
    }
  };
  // The gems without files, by the constant their name stands for
  const absent = new Map();
  for (const component of components) {
    if (!component.name || !component.version) {
      continue;
    }
    const gem = findInstalledGem(component, installed);
    const constants =
      gem && scan.bytes > 0 ? readGemConstants(gem, scan) : new Map();
    const names = gemConventionNames(component.name);
    // How well a constant fits the gem's name
    const nameMatches = new Map([
      ...names.wrapped.map((name) => [comparableConstant(name), 1]),
      ...[...names.known, ...names.convention].map((name) => [
        comparableConstant(name),
        2,
      ]),
    ]);
    if (!constants.size) {
      for (const [name, nameMatch] of nameMatches) {
        if (nameMatch === 2) {
          absent.set(name, component.name);
        }
      }
      continue;
    }
    constantsByComponent.set(component, constants);
    for (const [name, { inOwnFile }] of constants) {
      addClaim(name, {
        gem: component.name,
        inOwnFile,
        nameMatch: nameMatches.get(comparableConstant(name)) ?? 0,
        isKnown: names.known.includes(name),
      });
    }
  }
  if (scan.bytes <= 0) {
    reportMessage(
      "CDX1606",
      { size: Math.round(maxBytes / 1024 / 1024) },
      { ecosystem: "ruby" },
    );
  }
  const owners = new Map();
  for (const [name, claims] of claimsByName) {
    const absentGem = absent.get(comparableConstant(name));
    if (absentGem && !claims.has(absentGem)) {
      claims.set(absentGem, {
        gem: absentGem,
        inOwnFile: false,
        nameMatch: 2,
      });
    }
    owners.set(
      name,
      definingGem(
        [...claims.values()].filter(
          (claim) =>
            claim.isKnown ||
            !isRuntimeConstant(name, claim.gem) ||
            // `Net::SSH` lives in a namespace of the runtime
            (claim.inOwnFile && name.includes("::")),
        ),
      ),
    );
  }
  // The gem that a constant falls to by the namespaces it is nested in
  const enclosingOwner = (name) => {
    for (
      let end = name.lastIndexOf("::");
      end > 0;
      end = name.lastIndexOf("::", end - 1)
    ) {
      const owner = owners.get(name.slice(0, end));
      if (owner) {
        return owner;
      }
    }
    return undefined;
  };
  for (const [component, constants] of constantsByComponent) {
    const names = [...constants.keys()]
      .filter(
        (name) =>
          owners.get(name) === component.name &&
          enclosingOwner(name) !== component.name,
      )
      .sort();
    if (names.length) {
      result.set(component, names);
    }
  }
  return result;
}
