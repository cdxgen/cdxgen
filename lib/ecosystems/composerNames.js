/**
 * The names a Composer package declares, for packages whose PSR prefixes do
 * not describe their code: `classmap`, `files`, an empty PSR prefix or no
 * autoload at all. The names are read from the installed PHP files, which are
 * never executed, or guessed from the autoload file names when the package is
 * not installed. The tree is untrusted: nothing outside the scan root is
 * read, no link inside a package is followed, and every read is capped.
 */

import "../core/directoryOrder.js";

import { lstatSync, readdirSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

import { hasDangerousUnicode } from "../core/activity.js";
import {
  isReachedWithoutLinks,
  readScanFileText,
  realPathWithin,
} from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { readDataJson } from "../core/dataFiles.js";
import { detachString } from "../core/detachedString.js";
import { isBelow, readComposerInstalled } from "./composerVendor.js";

/**
 * What one scan reads at most. `files` and `entries` are the PHP files and
 * directory entries of one package, `fileBytes` one PHP file, `lockBytes` and
 * `lockEntries` all the PHP read and entries listed for one lock, and `names`
 * the names one package gets.
 *
 * @type {{files: number, entries: number, fileBytes: number, lockBytes: number, lockEntries: number, names: number}}
 */
export const COMPOSER_NAME_LIMITS = Object.freeze({
  files: 5000,
  entries: 50000,
  fileBytes: 4 * 1024 * 1024,
  lockBytes: 128 * 1024 * 1024,
  lockEntries: 500000,
  names: 5000,
});

const MAX_NAME_LENGTH = 512;
const MAX_AUTOLOAD_ENTRIES = 1024;
const MAX_PATH_LENGTH = 1024;
const MAX_PATTERN_LENGTH = 512;
const MAX_EXCLUDE_LENGTH = 4096;
// Directories of a package read whole that hold no code the package loads.
const SKIPPED_DIRECTORIES = new Set([
  "tests",
  "test",
  "examples",
  "example",
  "docs",
  "demo",
  "vendor",
]);
// Words that name a file's role in any package, so they say nothing about the
// classes inside it.
const GENERIC_NAMES = new Set([
  "api",
  "app",
  "autoload",
  "autoloader",
  "bootstrap",
  "client",
  "common",
  "compat",
  "config",
  "constants",
  "core",
  "defines",
  "function",
  "functions",
  "globals",
  "helper",
  "helpers",
  "include",
  "includes",
  "index",
  "init",
  "lib",
  "library",
  "loader",
  "main",
  "php",
  "polyfill",
  "sdk",
  "settings",
  "setup",
  "src",
  "stubs",
  "util",
  "utils",
  "version",
]);

const PHP_NAME = /^[A-Za-z_\u0080-\uFFFF][A-Za-z0-9_\u0080-\uFFFF]*$/;

let builtinClasses;

// Whether PHP or one of its common extensions declares a class of this name,
// which a polyfill declares again for older releases.
function isBuiltinClass(name) {
  if (!builtinClasses) {
    const data = readDataJson("php-builtin-classes.json");
    builtinClasses = new Set(
      Object.values(data)
        .flat()
        .map((value) => value.toLowerCase()),
    );
  }
  return builtinClasses.has(name.toLowerCase());
}

// A name as written, without its leading backslash, or undefined for text
// that is not a PHP name.
function phpName(text) {
  // Checked first, so that a huge name is never copied
  if (text.length > MAX_NAME_LENGTH + 1) {
    return undefined;
  }
  const name = text.startsWith("\\") ? text.slice(1) : text;
  if (
    !name ||
    name.length > MAX_NAME_LENGTH ||
    name.includes("\uFFFD") ||
    hasDangerousUnicode(name) ||
    !name.split("\\").every((part) => PHP_NAME.test(part))
  ) {
    return undefined;
  }
  return name;
}

const isNameStart = (code) =>
  (code >= 65 && code <= 90) ||
  (code >= 97 && code <= 122) ||
  code === 95 ||
  code === 92 ||
  code >= 128;

const isNameChar = (code) => isNameStart(code) || (code >= 48 && code <= 57);

// Position after the closing quote of the string that opens at `at`. A double
// quoted string and a backtick one hold code between `{$` or `${` and the
// matching brace, where a quote opens a string of its own.
function endOfString(source, at, quote) {
  // The quote of each open string, and 0 for each open brace of its code
  const open = [quote];
  for (let pos = at + 1; pos < source.length; pos++) {
    const code = source.charCodeAt(pos);
    const inside = open[open.length - 1];
    if (inside) {
      if (code === 92) {
        pos++;
      } else if (code === inside) {
        open.pop();
        if (!open.length) {
          return pos + 1;
        }
      } else if (
        inside !== 39 &&
        ((code === 123 && source[pos + 1] === "$") ||
          (code === 36 && source[pos + 1] === "{"))
      ) {
        open.push(0);
        pos += code === 36 ? 1 : 0;
      }
    } else if (code === 34 || code === 39 || code === 96) {
      open.push(code);
    } else if (code === 123) {
      open.push(0);
    } else if (code === 125) {
      open.pop();
    }
  }
  return source.length + 1;
}

// Position after the closing label of the heredoc or nowdoc whose `<<<` is at
// `at`, or undefined when `<<<` does not start one.
function endOfHeredoc(source, at) {
  let pos = at + 3;
  while (source[pos] === " " || source[pos] === "\t") {
    pos++;
  }
  const quote = source[pos] === "'" || source[pos] === '"' ? source[pos] : "";
  pos += quote.length;
  const start = pos;
  while (pos < source.length && isNameChar(source.charCodeAt(pos))) {
    pos++;
  }
  const label = source.slice(start, pos);
  if (!label) {
    return undefined;
  }
  let newline = source.indexOf("\n", pos);
  while (newline !== -1) {
    let line = newline + 1;
    while (source[line] === " " || source[line] === "\t") {
      line++;
    }
    if (
      source.startsWith(label, line) &&
      !isNameChar(source.charCodeAt(line + label.length))
    ) {
      return line + label.length;
    }
    newline = source.indexOf("\n", line);
  }
  return source.length;
}

// The tokens of the PHP blocks of a file, one per call. Comments, the text of
// HTML and the content of heredocs are left out. A token is [type, value]:
// `n` a name, `v` a variable, `s` a quoted string without its quotes, `0` a
// number, and `p` punctuation. A closing tag reads as `;`.
function createLexer(source) {
  let pos = 0;
  let inPhp = false;
  const length = source.length;
  return () => {
    while (pos < length) {
      if (!inPhp) {
        const open = source.indexOf("<?", pos);
        if (open === -1) {
          break;
        }
        pos = open + 2;
        const word = source.slice(pos, pos + 3).toLowerCase();
        if (word === "xml") {
          continue;
        }
        if (word === "php") {
          pos += 3;
        } else if (source[pos] === "=") {
          pos++;
        }
        inPhp = true;
        continue;
      }
      const code = source.charCodeAt(pos);
      const next = source[pos + 1];
      if (code <= 32) {
        pos++;
        continue;
      }
      if (code === 63 && next === ">") {
        pos += 2;
        inPhp = false;
        return ["p", ";"];
      }
      // `//` and `#` end at the line or at a closing tag; `#[` is an attribute
      if ((code === 47 && next === "/") || (code === 35 && next !== "[")) {
        while (pos < length) {
          const at = source.charCodeAt(pos);
          if (
            at === 10 ||
            at === 13 ||
            (at === 63 && source[pos + 1] === ">")
          ) {
            break;
          }
          pos++;
        }
        continue;
      }
      if (code === 47 && next === "*") {
        const close = source.indexOf("*/", pos + 2);
        pos = close === -1 ? length : close + 2;
        continue;
      }
      if (code === 34 || code === 39 || code === 96) {
        const start = pos + 1;
        pos = endOfString(source, pos, code);
        return ["s", source.slice(start, pos - 1)];
      }
      if (code === 60 && next === "<" && source[pos + 2] === "<") {
        const end = endOfHeredoc(source, pos);
        if (end !== undefined) {
          pos = end;
          return ["0", ""];
        }
        pos += 3;
        continue;
      }
      if (isNameChar(code) || code === 36) {
        const start = pos;
        pos++;
        while (pos < length && isNameChar(source.charCodeAt(pos))) {
          pos++;
        }
        const type = code === 36 ? "v" : code >= 48 && code <= 57 ? "0" : "n";
        return [type, source.slice(start, pos)];
      }
      if (
        (code === 45 && next === ">") ||
        (code === 58 && next === ":") ||
        (code === 35 && next === "[")
      ) {
        pos += 2;
        return ["p", `${source[pos - 2]}${next}`];
      }
      pos++;
      return ["p", source[pos - 1]];
    }
    pos = length;
    return undefined;
  };
}

// Words that may follow `enum` when it is not a declaration.
const NOT_AN_ENUM_NAME = new Set([
  "and",
  "as",
  "extends",
  "implements",
  "instanceof",
  "insteadof",
  "or",
  "xor",
]);

/**
 * The classes, interfaces, traits, enums and functions a PHP file declares, as
 * fully qualified names in the spelling of the file. Methods, closures,
 * anonymous classes and functions declared inside another function are left
 * out. The second argument of a `class_alias` call with literal arguments is a
 * class. The file is read in one pass, so the time is linear in its length.
 *
 * @param {string} source PHP source
 * @returns {{classes: string[], functions: string[]}} Declared names
 */
export function scanPhpDeclarations(source) {
  const classes = [];
  const functions = [];
  const read = createLexer(`${source}`);
  const ahead = [];
  const peek = (index = 0) => {
    while (ahead.length <= index) {
      ahead.push(read());
    }
    return ahead[index];
  };
  const take = () => (ahead.length ? ahead.shift() : read());
  const isPunct = (token, value) => token?.[0] === "p" && token[1] === value;

  let namespace = "";
  let parens = 0;
  // What each open brace belongs to, and the braces still to come
  const braces = [];
  const pending = [];
  let classDepth = 0;
  let functionDepth = 0;
  let previous = ";";
  const declare = (list, name) => {
    const full = phpName(`${namespace}${name}`);
    if (full) {
      list.push(full);
    }
  };

  for (let token = take(); token; token = take()) {
    const [type, value] = token;
    if (type === "p") {
      if (value === "(") {
        parens++;
      } else if (value === ")") {
        parens--;
        while (pending.length && pending[pending.length - 1].parens > parens) {
          pending.pop();
        }
      } else if (value === "{") {
        let kind = "block";
        if (pending.length && pending[pending.length - 1].parens === parens) {
          kind = pending.pop().kind;
        }
        braces.push(kind);
        classDepth += kind === "class" ? 1 : 0;
        functionDepth += kind === "function" ? 1 : 0;
      } else if (value === "}") {
        const kind = braces.pop();
        classDepth -= kind === "class" ? 1 : 0;
        functionDepth -= kind === "function" ? 1 : 0;
        if (kind === "namespace") {
          namespace = "";
        }
      } else if (value === ";") {
        while (
          pending.length &&
          pending[pending.length - 1].parens === parens
        ) {
          pending.pop();
        }
      }
      previous = value;
      continue;
    }
    if (type !== "n") {
      previous = type;
      continue;
    }
    // A member name, such as `Foo::class` or `->function`
    if (previous === "->" || previous === "::") {
      previous = "n";
      continue;
    }
    const word = value.length <= 17 ? value.toLowerCase() : "";
    const before = previous;
    previous = word || "n";
    if (before === "const" || (before === "function" && word)) {
      continue;
    }
    if (word === "namespace") {
      const name = peek()?.[0] === "n" ? take()[1] : "";
      if (name || isPunct(peek(), "{")) {
        const bare = name.startsWith("\\") ? name.slice(1) : name;
        namespace = bare ? `${bare}\\` : "";
        if (isPunct(peek(), "{")) {
          pending.push({ kind: "namespace", parens });
        }
      }
    } else if (
      word === "class" ||
      word === "interface" ||
      word === "trait" ||
      word === "enum"
    ) {
      const following = peek();
      const name =
        following?.[0] === "n" &&
        !NOT_AN_ENUM_NAME.has(following[1].toLowerCase())
          ? following[1]
          : undefined;
      // `enum` is a word of its own only in front of a name
      if (name) {
        take();
        declare(classes, name);
        pending.push({ kind: "class", parens });
      } else if (
        word === "class" &&
        (following?.[0] === "n" ||
          isPunct(following, "(") ||
          isPunct(following, "{"))
      ) {
        pending.push({ kind: "class", parens });
      }
    } else if (word === "function" && before !== "use") {
      let index = isPunct(peek(), "&") ? 1 : 0;
      const name = peek(index)?.[0] === "n" ? peek(index)[1] : undefined;
      index += name ? 1 : 0;
      // A `use` group names functions without a parameter list
      if (isPunct(peek(index), "(")) {
        for (let skip = 0; skip < index; skip++) {
          take();
        }
        if (name && !classDepth && !functionDepth) {
          declare(functions, name);
        }
        pending.push({ kind: "function", parens });
      }
    } else if (
      (word === "class_alias" || word === "\\class_alias") &&
      before !== "new" &&
      isPunct(peek(), "(")
    ) {
      let comma = 2;
      let original = peek(1)?.[0] === "s";
      if (peek(1)?.[0] === "n" && isPunct(peek(2), "::")) {
        original = peek(3)?.[1]?.toLowerCase() === "class";
        comma = 4;
      }
      if (
        original &&
        isPunct(peek(comma), ",") &&
        peek(comma + 1)?.[0] === "s"
      ) {
        const alias = phpName(peek(comma + 1)[1].replaceAll("\\\\", "\\"));
        if (alias) {
          classes.push(alias);
        }
      }
    } else if (word === "__halt_compiler") {
      break;
    }
  }
  return { classes, functions };
}

const isPlainObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

// The strings of an autoload value, which is a string or a list of them.
function strings(value) {
  return [value]
    .flat()
    .filter(
      (entry) =>
        typeof entry === "string" &&
        entry.length <= MAX_PATH_LENGTH &&
        !entry.includes("\0"),
    )
    .slice(0, MAX_AUTOLOAD_ENTRIES);
}

// The parts of a package's `autoload` this module reads.
function autoloadOf(pkg) {
  const autoload = isPlainObject(pkg.autoload) ? pkg.autoload : {};
  const prefixes = [];
  const fallbackDirs = [];
  for (const style of ["psr-4", "psr-0"]) {
    if (!isPlainObject(autoload[style])) {
      continue;
    }
    for (const [key, value] of Object.entries(autoload[style])) {
      const prefix = key.trim().replace(/^\\/, "");
      if (prefix) {
        prefixes.push(prefix.toLowerCase());
      } else {
        fallbackDirs.push(...strings(value));
      }
    }
  }
  const list = (key) =>
    strings(
      isPlainObject(autoload[key])
        ? Object.values(autoload[key])
        : autoload[key],
    );
  return {
    prefixes,
    fallbackDirs,
    classmap: list("classmap"),
    files: list("files"),
    exclude: list("exclude-from-classmap"),
  };
}

// An autoload path as a path below the package, or undefined when it leaves it.
function packagePath(packageDir, entry) {
  const path = join(packageDir, entry);
  return path === packageDir || isBelow(packageDir, path) ? path : undefined;
}

// `vendor/package`, with nothing that changes which directory the name means
function isPackageName(name) {
  if (typeof name !== "string" || name.includes("\0")) {
    return false;
  }
  const parts = name.split(/[\\/]/);
  return (
    parts.length === 2 &&
    parts.every((part) => part && part !== "." && part !== "..")
  );
}

// The directory a package is installed in, as its real path, or undefined when
// it is not installed there.
function installedDirectory(pkg, installPaths, vendorDir, scanRoot) {
  if (!vendorDir || !isPackageName(pkg.name)) {
    return undefined;
  }
  const installPath = installPaths.has(pkg.name)
    ? installPaths.get(pkg.name)
    : pkg["install-path"];
  if (installPath === null) {
    return undefined;
  }
  const directory =
    typeof installPath === "string" && installPath
      ? resolve(vendorDir, "composer", installPath)
      : resolve(vendorDir, ...pkg.name.split("/"));
  // A directory that holds the vendor directory is not one package
  if (directory === vendorDir || isBelow(directory, vendorDir)) {
    return undefined;
  }
  const real = realPathWithin(directory, scanRoot);
  try {
    return real && lstatSync(real).isDirectory() && readdirSync(real).length
      ? real
      : undefined;
  } catch {
    return undefined;
  }
}

// The `install-path` Composer recorded for each package of a vendor directory
function readInstallPaths(vendorDir, scanRoot) {
  const paths = new Map();
  try {
    const installed = readComposerInstalled(
      join(vendorDir, "composer", "installed.json"),
      scanRoot,
    );
    for (const pkg of installed?.packages || []) {
      if (typeof pkg?.name === "string" && "install-path" in pkg) {
        paths.set(pkg.name, pkg["install-path"]);
      }
    }
  } catch {
    // Without it every package is at <vendor>/<name>
  }
  return paths;
}

// Whether the text matches the parts of a pattern from its start. `**` stands
// for one or more characters and `*` for one or more that are not `/`. The
// positions the pattern can have reached are tracked together, so a pattern
// with many wildcards costs no backtracking.
function matchesPattern(tokens, text) {
  let states = new Set([0]);
  for (let pos = 0; pos <= text.length; pos++) {
    if (
      states.has(tokens.length) &&
      (pos === text.length || text[pos] === "/")
    ) {
      return true;
    }
    if (pos === text.length) {
      break;
    }
    const next = new Set();
    const char = text[pos];
    for (const state of states) {
      const token = tokens[state];
      if (token === "**" || (token === "*" && char !== "/")) {
        next.add(state);
        next.add(state + 1);
      } else if (token === char) {
        next.add(state + 1);
      }
    }
    if (!next.size) {
      return false;
    }
    states = next;
  }
  return false;
}

// `exclude-from-classmap` of a package, matched below its directory as
// Composer does:
// https://github.com/composer/composer/blob/2.8.0/src/Composer/Autoload/AutoloadGenerator.php
function excluder(packageDir, entries) {
  let budget = MAX_EXCLUDE_LENGTH;
  const patterns = [];
  for (const entry of entries) {
    const pattern = entry
      .replaceAll("\\", "/")
      .split("/")
      .filter((part) => part && part !== ".")
      .join("/");
    budget -= pattern.length;
    if (pattern && pattern.length <= MAX_PATTERN_LENGTH && budget >= 0) {
      patterns.push(pattern.match(/\*\*|[\s\S]/g));
    }
  }
  return (path) => {
    if (!patterns.length) {
      return false;
    }
    const below = relative(packageDir, path).split(sep).join("/");
    return patterns.some((tokens) => matchesPattern(tokens, below));
  };
}

// Whether a directory entry matches one segment of a classmap wildcard
function matchesSegment(segment, name) {
  return (
    !name.startsWith(".") &&
    matchesPattern(
      segment.match(/\*+|[\s\S]/g).map((t) => (t[0] === "*" ? "*" : t)),
      name,
    )
  );
}

// The PHP files to read of one package, each with whether its functions count
function createFileList(packageDir, scanRoot, limits, budget) {
  const files = new Map();
  let entries = 0;
  const list = { files, cut: false };
  const entriesOf = (directory) => {
    let found = [];
    try {
      found = readdirSync(directory, { withFileTypes: true });
    } catch {
      list.cut = true;
    }
    entries += found.length;
    budget.entries -= found.length;
    if (entries > limits.entries || budget.entries < 0) {
      list.cut = true;
      return [];
    }
    return found.sort((a, b) => (a.name < b.name ? -1 : 1));
  };
  const add = (path, withFunctions) => {
    if (files.has(path)) {
      files.set(path, files.get(path) || withFunctions);
    } else if (files.size < limits.files) {
      files.set(path, withFunctions);
    } else {
      list.cut = true;
    }
  };
  const walk = (directory, withFunctions, skip) => {
    const stack = [directory];
    while (stack.length && !list.cut) {
      const current = stack.pop();
      const below = [];
      for (const entry of entriesOf(current)) {
        const path = join(current, entry.name);
        if (entry.name.startsWith(".")) {
          continue;
        }
        if (entry.isDirectory()) {
          if (!skip?.directory(entry.name)) {
            below.push(path);
          }
        } else if (
          entry.isFile() &&
          /\.(?:php|inc)$/.test(entry.name) &&
          !skip?.file(path)
        ) {
          add(path, withFunctions);
        }
      }
      stack.push(...below.reverse());
    }
  };
  // A path the autoload names, reached through no link below the package
  const statOf = (path) => {
    try {
      return realPathWithin(path, scanRoot) &&
        (path === packageDir || isReachedWithoutLinks(packageDir, path))
        ? lstatSync(path)
        : undefined;
    } catch {
      return undefined;
    }
  };
  const expand = (entry) => {
    let paths = [packageDir];
    for (const segment of entry.replaceAll("\\", "/").split("/")) {
      if (!segment || segment === ".") {
        continue;
      }
      if (!segment.includes("*")) {
        paths = paths.map((path) => join(path, segment));
        continue;
      }
      if (segment.length > MAX_PATTERN_LENGTH) {
        return [];
      }
      paths = paths.flatMap((path) =>
        statOf(path)?.isDirectory()
          ? entriesOf(path)
              .filter((child) => matchesSegment(segment, child.name))
              .map((child) => join(path, child.name))
          : [],
      );
    }
    return paths.filter(
      (path) => path === packageDir || isBelow(packageDir, path),
    );
  };
  return Object.assign(list, { add, walk, statOf, expand });
}

// The files a package's code is in, as far as PSR prefixes do not say
function filesToRead(autoload, packageDir, scanRoot, limits, budget) {
  const list = createFileList(packageDir, scanRoot, limits, budget);
  const isExcluded = excluder(packageDir, autoload.exclude);
  for (const entry of autoload.files) {
    const path = packagePath(packageDir, entry);
    if (path && list.statOf(path)?.isFile()) {
      list.add(path, true);
    }
  }
  const excluded = { directory: () => false, file: isExcluded };
  for (const entry of autoload.classmap) {
    for (const path of list.expand(entry)) {
      const stats = list.statOf(path);
      if (stats?.isDirectory()) {
        list.walk(path, false, excluded);
      } else if (
        stats?.isFile() &&
        /\.(?:php|inc)$/.test(path) &&
        !isExcluded(path)
      ) {
        list.add(path, false);
      }
    }
  }
  for (const entry of autoload.fallbackDirs) {
    const path = packagePath(packageDir, entry);
    if (path && list.statOf(path)?.isDirectory()) {
      list.walk(path, false, excluded);
    }
  }
  // With neither PSR prefixes nor a classmap, any file of the package may be
  // included by the files it loads
  if (
    !autoload.prefixes.length &&
    !autoload.fallbackDirs.length &&
    !autoload.classmap.length
  ) {
    list.walk(packageDir, true, {
      directory: (name) => SKIPPED_DIRECTORIES.has(name.toLowerCase()),
      file: () => false,
    });
  }
  return list;
}

// Lower case name -> spelling, for the names of one package
function addNames(target, names, limit) {
  for (const name of names) {
    const key = name.toLowerCase();
    if (target.has(key)) {
      continue;
    }
    if (target.size >= limit) {
      return false;
    }
    target.set(key, detachString(name));
  }
  return true;
}

// The declarations of an installed package
function readDeclarations(autoload, packageDir, scanRoot, limits, budget) {
  const list = filesToRead(autoload, packageDir, scanRoot, limits, budget);
  const classes = new Map();
  const functions = new Map();
  let cut = false;
  // Raw names are capped above the final limit, since folding shortens them
  const rawLimit = limits.names * 10;
  for (const [path, withFunctions] of list.files) {
    let size;
    try {
      size = lstatSync(path).size;
    } catch {
      cut = true;
      continue;
    }
    if (size > limits.fileBytes || size > budget.bytes) {
      cut = true;
      continue;
    }
    const text = readScanFileText(path, limits.fileBytes, scanRoot);
    if (text === undefined) {
      cut = true;
      continue;
    }
    budget.bytes -= size;
    const found = scanPhpDeclarations(text);
    if (
      !addNames(classes, found.classes, rawLimit) ||
      (withFunctions && !addNames(functions, found.functions, rawLimit))
    ) {
      cut = true;
    }
  }
  return { classes, functions, cut: cut || list.cut };
}

// Class names a package that is not installed is likely to declare
function guessedNames(packageName, autoload) {
  const bases = [`${packageName}`.split("/").pop()];
  for (const entry of [...autoload.classmap, ...autoload.files]) {
    const file = entry.split(/[\\/]/).pop();
    if (/\.(?:php|inc)$/.test(file) && !file.includes("*")) {
      bases.push(file.slice(0, file.indexOf(".")));
    }
  }
  const names = new Map();
  for (const base of bases) {
    if (
      !base.includes("\\") &&
      phpName(base) &&
      !GENERIC_NAMES.has(base.toLowerCase())
    ) {
      addNames(names, [base], MAX_AUTOLOAD_ENTRIES);
    }
  }
  return names;
}

// Whether one of the prefixes covers the name, as evinse reads them: `Foo\`
// and `Foo_` cover what they start, and `Foo` covers `Foo\A` and `Foo_A` but
// not `FooA`. Every start of the name is looked up, so the cost does not grow
// with the number of prefixes.
function isCovered(name, prefixes) {
  for (let end = 1; end <= name.length; end++) {
    const prefix = name.slice(0, end);
    if (
      prefixes.has(prefix) &&
      (end === name.length ||
        /[\\_]$/.test(prefix) ||
        name[end] === "\\" ||
        (name[end] === "_" && !prefix.includes("\\")))
    ) {
      return true;
    }
  }
  return false;
}

// The namespace of a lower case name, with its backslash, or ""
const namespaceOf = (key) => key.slice(0, key.lastIndexOf("\\") + 1);

// Every namespace at or above one, `a\b\` giving `a\` and `a\b\`
function namespaceChain(namespace) {
  const chain = [];
  let at = namespace.indexOf("\\");
  while (at !== -1) {
    chain.push(namespace.slice(0, at + 1));
    at = namespace.indexOf("\\", at + 1);
  }
  return chain;
}

// Which packages declare or claim what, to tell which namespaces only one does
function namespaceOwners(packages) {
  const atOrBelow = new Map();
  const exact = new Map();
  // PSR prefixes that stop inside a name, such as the PSR-0 `Twig_`
  const open = new Map();
  const own = (map, key, owner) => {
    const current = map.get(key);
    map.set(key, current === undefined || current === owner ? owner : null);
  };
  for (const { owner, autoload, classes } of packages) {
    const namespaces = new Set([...(classes?.keys() || [])].map(namespaceOf));
    for (const prefix of autoload.prefixes) {
      if (prefix.endsWith("\\")) {
        namespaces.add(prefix);
      } else {
        own(open, prefix, owner);
        for (const above of namespaceChain(prefix)) {
          own(atOrBelow, above, owner);
        }
      }
    }
    for (const namespace of namespaces) {
      if (!namespace) {
        continue;
      }
      own(exact, namespace, owner);
      for (const above of namespaceChain(namespace)) {
        own(atOrBelow, above, owner);
      }
    }
  }
  return (namespace, owner) => {
    const others = (map, key) => map.has(key) && map.get(key) !== owner;
    const claimedInside = () => {
      for (let end = 1; end <= namespace.length; end++) {
        if (others(open, namespace.slice(0, end))) {
          return true;
        }
      }
      return false;
    };
    return (
      !others(atOrBelow, namespace) &&
      !namespaceChain(namespace).some((above) => others(exact, above)) &&
      !claimedInside()
    );
  };
}

// The sorted entries of a package: namespaces only it declares classes in,
// the other classes, and the functions
function packageEntries(item, isOwnNamespace) {
  const { autoload, owner } = item;
  const prefixes = new Set(autoload.prefixes);
  // A PSR prefix ending in a backslash also matches the functions under it
  const namespaces = new Set(
    autoload.prefixes.filter((prefix) => prefix.endsWith("\\")),
  );
  const kept = [...item.classes].filter(
    ([key]) =>
      !isCovered(key, prefixes) && (key.includes("\\") || !isBuiltinClass(key)),
  );
  const folded = new Set();
  for (const [key] of kept) {
    const namespace = namespaceOf(key);
    if (namespace && isOwnNamespace?.(namespace, owner)) {
      folded.add(namespace);
    }
  }
  const isFolded = (namespace) =>
    namespaceChain(namespace).some((above) => folded.has(above));
  const entries = new Map();
  for (const [key, name] of kept) {
    const namespace = namespaceOf(key);
    if (!isFolded(namespace)) {
      entries.set(key, name);
    } else {
      // The shortest folded namespace covers the ones below it
      const top = namespaceChain(namespace).find((above) => folded.has(above));
      if (!entries.has(top)) {
        entries.set(top, name.slice(0, top.length));
      }
    }
  }
  const functions = [...item.functions].filter(
    ([key]) => !isCovered(key, namespaces),
  );
  return [...entries.values(), ...functions.map(([, name]) => `${name}()`)];
}

/**
 * The names each package of a lock or installed.json declares that its PSR
 * prefixes do not describe. A class is written as its name, a function with
 * `()`, and a namespace that no other package of the list declares classes in
 * or claims as the namespace with a trailing backslash. A package whose name
 * contains `polyfill` gets no names, and nor do the class names PHP declares.
 *
 * Packages that are installed are read from their files. For the others the
 * class names are guessed from the package name and the autoload file names.
 * A limit or an unreadable file that cuts the names of an installed package
 * short gives `installed-files-partial` and is recorded as a degradation.
 *
 * @param {Object[]} packages Package entries of one lock or installed.json
 * @param {Object} options Where the packages are installed
 * @param {string} options.vendorDir Vendor directory
 * @param {string} options.scanRoot Directory nothing is read outside of
 * @param {string} [options.srcFile] File the entries came from
 * @param {Object} [options.limits] Overrides of COMPOSER_NAME_LIMITS
 * @returns {Map<Object, {namesFrom: string, names: string[]}>} Result by
 *   package entry. An entry whose PSR prefixes describe it whole, or with
 *   nothing to report, is absent.
 */
export function composerDeclaredNames(packages, options) {
  const scanRoot = resolve(options.scanRoot);
  const limits = { ...COMPOSER_NAME_LIMITS, ...options.limits };
  const vendorDir = options.vendorDir && resolve(options.vendorDir);
  const installPaths = vendorDir
    ? readInstallPaths(vendorDir, scanRoot)
    : new Map();
  const budget = { bytes: limits.lockBytes, entries: limits.lockEntries };
  const truncated = [];
  const items = [];
  for (const pkg of packages) {
    if (!isPlainObject(pkg) || typeof pkg.name !== "string") {
      continue;
    }
    const autoload = autoloadOf(pkg);
    const item = {
      pkg,
      autoload,
      owner: pkg.name.toLowerCase(),
      classes: new Map(),
      functions: new Map(),
    };
    items.push(item);
    const unprefixed =
      autoload.classmap.length ||
      autoload.files.length ||
      autoload.fallbackDirs.length;
    if (
      pkg.type === "metapackage" ||
      item.owner.includes("polyfill") ||
      (!unprefixed && autoload.prefixes.length)
    ) {
      // A polyfill is still reported when it cannot be read as installed
      if (
        item.owner.includes("polyfill") &&
        unprefixed &&
        !installedDirectory(pkg, installPaths, vendorDir, scanRoot)
      ) {
        item.namesFrom = "unknown";
      }
      continue;
    }
    const directory = installedDirectory(
      pkg,
      installPaths,
      vendorDir,
      scanRoot,
    );
    if (directory) {
      const found = readDeclarations(
        autoload,
        directory,
        scanRoot,
        limits,
        budget,
      );
      item.classes = found.classes;
      item.functions = found.functions;
      item.namesFrom = "installed-files";
      if (found.cut) {
        truncated.push(item);
      }
    } else if (unprefixed) {
      item.classes = guessedNames(pkg.name, autoload);
      item.namesFrom = "file-names";
    }
  }
  // Names that were cut short may hide who else uses a namespace
  const isOwnNamespace = truncated.length ? undefined : namespaceOwners(items);
  const results = new Map();
  for (const item of items) {
    if (!item.namesFrom) {
      continue;
    }
    let names =
      item.namesFrom === "unknown"
        ? []
        : packageEntries(
            item,
            item.namesFrom === "installed-files" ? isOwnNamespace : undefined,
          ).sort();
    if (names.length > limits.names) {
      names = names.slice(0, limits.names);
      if (!truncated.includes(item)) {
        truncated.push(item);
      }
    }
    if (names.length) {
      const namesFrom = truncated.includes(item)
        ? "installed-files-partial"
        : item.namesFrom;
      results.set(item.pkg, { namesFrom, names });
    } else if (truncated.includes(item)) {
      results.set(item.pkg, { namesFrom: "installed-files-partial", names });
    } else if (item.namesFrom !== "installed-files") {
      results.set(item.pkg, { namesFrom: "unknown", names });
    }
  }
  if (truncated.length) {
    recordDegradation("php.composer.declared-names-truncated", {
      ecosystem: "php",
      tool: "composer",
      impact: "none",
      path: options.srcFile || vendorDir,
      detail: `The names declared by ${truncated.length} Composer packages are incomplete, because a limit on files, bytes or names was reached or a file could not be read: ${truncated
        .slice(0, 5)
        .map((item) => item.owner)
        .join(", ")}.`,
    });
  }
  return results;
}
