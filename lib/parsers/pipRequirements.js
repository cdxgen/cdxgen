import { readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, resolve, sep } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";

// Extensions of the archives pip unpacks and builds when a requirement names
// one directly. A wheel (.whl) is installed without a build and is not listed.
const SOURCE_ARCHIVE_EXTENSIONS = [
  ".zip",
  ".tar.gz",
  ".tgz",
  ".tar",
  ".tar.bz2",
  ".tbz",
  ".tar.xz",
  ".txz",
  ".tlz",
  ".tar.lz",
  ".tar.lzma",
];
const MAX_REQUIREMENT_FILES = 32;
const MAX_REQUIREMENT_FILE_BYTES = 4 * 1024 * 1024;
const MAX_INCLUDE_DEPTH = 4;

// Options that pip accepts in a requirements file: long name, short name,
// whether the option takes a value, and what the option means for the check.
const PIP_OPTIONS = [
  ["--index-url", "-i", true, "index"],
  ["--extra-index-url", undefined, true, "index"],
  ["--no-index", undefined, false, "index"],
  ["--find-links", "-f", true, "index"],
  ["--constraint", "-c", true, "constraint"],
  ["--requirement", "-r", true, "requirement"],
  ["--editable", "-e", true, "editable"],
  ["--no-binary", undefined, true, "no-binary"],
  ["--only-binary", undefined, true, "only-binary"],
  ["--prefer-binary", undefined, false, "other"],
  ["--require-hashes", undefined, false, "other"],
  ["--pre", undefined, false, "other"],
  ["--trusted-host", undefined, true, "other"],
  ["--use-feature", undefined, true, "other"],
  ["--hash", undefined, true, "other"],
  ["--global-option", undefined, true, "other"],
  ["--install-option", undefined, true, "other"],
  ["--config-settings", "-C", true, "other"],
];
const LONG_OPTIONS = new Map(PIP_OPTIONS.map((spec) => [spec[0], spec]));
const SHORT_OPTIONS = new Map(
  PIP_OPTIONS.filter((spec) => spec[1]).map((spec) => [spec[1], spec]),
);

/**
 * Thrown for a line or an option that the check cannot classify, so the caller
 * can refuse the file.
 */
class UnclassifiedError extends Error {}

/**
 * Whether a character is white space for Python's str.strip() and the \s
 * class of its re module, which is what pip uses on a requirements file.
 *
 * @param {string} ch Single character
 * @returns {boolean} true for white space
 */
function isPyWhitespace(ch) {
  const code = ch.codePointAt(0);
  return (
    (code >= 0x09 && code <= 0x0d) ||
    (code >= 0x1c && code <= 0x20) ||
    code === 0x85 ||
    code === 0xa0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000
  );
}

function pyStrip(text) {
  let start = 0;
  let end = text.length;
  while (start < end && isPyWhitespace(text[start])) {
    start++;
  }
  while (end > start && isPyWhitespace(text[end - 1])) {
    end--;
  }
  return text.slice(start, end);
}

/**
 * Split text at the line boundaries of Python's str.splitlines().
 *
 * @param {string} text File content
 * @returns {string[]} Lines
 */
function pySplitLines(text) {
  const lines = [];
  let current = "";
  for (let index = 0; index < text.length; index++) {
    const ch = text[index];
    if (
      ch === "\n" ||
      ch === "\r" ||
      ch === "\v" ||
      ch === "\f" ||
      ch === "\x1c" ||
      ch === "\x1d" ||
      ch === "\x1e" ||
      ch === "\x85" ||
      ch === "\u2028" ||
      ch === "\u2029"
    ) {
      if (ch === "\r" && text[index + 1] === "\n") {
        index++;
      }
      lines.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current) {
    lines.push(current);
  }
  return lines;
}

function startsWithComment(line) {
  return pyStrip(line).startsWith("#");
}

/**
 * Join the lines that end in a backslash, the way pip does: the backslashes
 * at the ends are dropped and nothing is put between the parts. A comment
 * line ends a continuation.
 *
 * @param {string[]} lines Physical lines
 * @returns {{number: number, text: string}[]} Logical lines with the number
 *   of their first physical line
 */
function joinContinuations(lines) {
  const joined = [];
  let parts = [];
  let primary = 0;
  lines.forEach((rawLine, index) => {
    const number = index + 1;
    const comment = startsWithComment(rawLine);
    if (!rawLine.endsWith("\\") || comment) {
      const line = comment ? ` ${rawLine}` : rawLine;
      if (parts.length) {
        parts.push(line);
        joined.push({ number: primary, text: parts.join("") });
        parts = [];
      } else {
        joined.push({ number, text: line });
      }
    } else {
      if (!parts.length) {
        primary = number;
      }
      let end = rawLine.length;
      while (end > 0 && rawLine[end - 1] === "\\") {
        end--;
      }
      let start = 0;
      while (start < end && rawLine[start] === "\\") {
        start++;
      }
      parts.push(rawLine.slice(start, end));
    }
  });
  if (parts.length) {
    joined.push({ number: primary, text: parts.join("") });
  }
  return joined;
}

/**
 * Remove a comment: a hash at the start of the line or after white space.
 *
 * @param {string} line Logical line
 * @returns {string} Line without the comment, stripped
 */
function stripComment(line) {
  for (let index = 0; index < line.length; index++) {
    if (
      line[index] === "#" &&
      (index === 0 || isPyWhitespace(line[index - 1]))
    ) {
      return pyStrip(line.slice(0, index));
    }
  }
  return pyStrip(line);
}

function isEnvNameChar(ch) {
  return (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch === "_";
}

/**
 * Expand ${NAME} references that name an upper case variable, in one pass.
 * A variable that is not set or is empty stays as written, as in pip.
 *
 * @param {string} line Logical line
 * @returns {string} Line with the variables expanded
 */
function expandEnvironment(line) {
  let output = "";
  let position = 0;
  while (position < line.length) {
    const start = line.indexOf("${", position);
    if (start < 0) {
      break;
    }
    const end = line.indexOf("}", start + 2);
    if (end < 0) {
      break;
    }
    const name = line.slice(start + 2, end);
    if (name && [...name].every(isEnvNameChar)) {
      const value = readEnvironmentVariable(name);
      output += line.slice(position, start);
      output += value || line.slice(start, end + 1);
      position = end + 1;
    } else {
      output += line.slice(position, start + 2);
      position = start + 2;
    }
  }
  return output + line.slice(position);
}

/**
 * Split a string into words with the rules of a POSIX shell lexer: white
 * space separates words, quotes group, and a backslash escapes.
 *
 * @param {string} text Option text
 * @returns {string[]} Words
 * @throws {UnclassifiedError} On an unterminated quote or escape
 */
function shellSplit(text) {
  const words = [];
  let current = "";
  let inWord = false;
  let quote = "";
  for (let index = 0; index < text.length; index++) {
    const ch = text[index];
    if (quote === "'") {
      if (ch === "'") {
        quote = "";
      } else {
        current += ch;
      }
    } else if (quote === '"') {
      if (ch === '"') {
        quote = "";
      } else if (ch === "\\") {
        const next = text[++index];
        if (next === undefined) {
          throw new UnclassifiedError("a trailing backslash in an option");
        }
        current += next === '"' || next === "\\" ? next : `\\${next}`;
      } else {
        current += ch;
      }
    } else if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      if (inWord) {
        words.push(current);
        current = "";
        inWord = false;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      inWord = true;
    } else if (ch === "\\") {
      const next = text[++index];
      if (next === undefined) {
        throw new UnclassifiedError("a trailing backslash in an option");
      }
      current += next;
      inWord = true;
    } else {
      current += ch;
      inWord = true;
    }
  }
  if (quote) {
    throw new UnclassifiedError("an unterminated quote in an option");
  }
  if (inWord) {
    words.push(current);
  }
  return words;
}

/**
 * Find the option table entry for a long option, accepting a unique prefix
 * the way optparse does.
 *
 * @param {string} name Long option such as --edit
 * @returns {Array} Table entry
 * @throws {UnclassifiedError} When the name matches no option or several
 */
function resolveLongOption(name) {
  if (LONG_OPTIONS.has(name)) {
    return LONG_OPTIONS.get(name);
  }
  const matches = [...LONG_OPTIONS.keys()].filter((long) =>
    long.startsWith(name),
  );
  if (matches.length !== 1) {
    throw new UnclassifiedError(`the option ${name}`);
  }
  return LONG_OPTIONS.get(matches[0]);
}

/**
 * Read the options of a line the way optparse does. A word that is not an
 * option is ignored, as pip ignores it.
 *
 * @param {string[]} words Words of the options part
 * @returns {{kind: string, option: string, value?: string}[]} Options
 * @throws {UnclassifiedError} For an option that cannot be classified
 */
function parseOptions(words) {
  const options = [];
  for (let index = 0; index < words.length; index++) {
    const word = words[index];
    if (word === "--") {
      break;
    }
    let spec;
    let value;
    if (word.startsWith("--")) {
      const equals = word.indexOf("=");
      const name = equals < 0 ? word : word.slice(0, equals);
      spec = resolveLongOption(name);
      if (spec[2]) {
        if (equals >= 0) {
          value = word.slice(equals + 1);
        } else if (index + 1 < words.length) {
          value = words[++index];
        } else {
          throw new UnclassifiedError(`the option ${spec[0]} without a value`);
        }
      } else if (equals >= 0) {
        throw new UnclassifiedError(`the option ${spec[0]} with a value`);
      }
    } else if (word.startsWith("-") && word.length > 1) {
      spec = SHORT_OPTIONS.get(word.slice(0, 2));
      if (!spec) {
        throw new UnclassifiedError(`the option ${word.slice(0, 2)}`);
      }
      if (word.length > 2) {
        value = word.slice(2);
      } else if (index + 1 < words.length) {
        value = words[++index];
      } else {
        throw new UnclassifiedError(`the option ${spec[1]} without a value`);
      }
    } else {
      continue;
    }
    options.push({ kind: spec[3], option: spec[0], value });
  }
  return options;
}

/**
 * Split a logical line into the requirement and the options, as pip does:
 * the words before the first word that starts with a dash are the
 * requirement.
 *
 * @param {string} line Logical line
 * @returns {{requirement: string, optionText: string}} The two parts
 */
function breakRequirementAndOptions(line) {
  const tokens = line.split(" ");
  let count = 0;
  while (count < tokens.length && !tokens[count].startsWith("-")) {
    count++;
  }
  return {
    requirement: tokens.slice(0, count).join(" "),
    optionText: tokens.slice(count).join(" "),
  };
}

function urlScheme(text) {
  const colon = text.indexOf(":");
  if (colon < 2) {
    return undefined;
  }
  const scheme = text.slice(0, colon).toLowerCase();
  const first = scheme[0];
  if (first < "a" || first > "z") {
    return undefined;
  }
  for (const ch of scheme) {
    if (
      !(
        (ch >= "a" && ch <= "z") ||
        (ch >= "0" && ch <= "9") ||
        "+.-".includes(ch)
      )
    ) {
      return undefined;
    }
  }
  return scheme;
}

function endsWithWheel(target) {
  const cut = target.search(/[?#]/);
  const path = cut < 0 ? target : target.slice(0, cut);
  return path.toLowerCase().endsWith(".whl");
}

function looksLikePath(text) {
  return (
    text.includes("/") ||
    text.includes("\\") ||
    text.startsWith(".") ||
    text.startsWith("~") ||
    (text.length > 1 && text[1] === ":")
  );
}

function stripExtras(text) {
  if (text.endsWith("]")) {
    const open = text.lastIndexOf("[");
    if (open >= 0) {
      return text.slice(0, open);
    }
  }
  return text;
}

function isExistingArchive(name, baseDirs) {
  const lower = name.toLowerCase();
  if (
    !SOURCE_ARCHIVE_EXTENSIONS.some((extension) => lower.endsWith(extension))
  ) {
    return false;
  }
  return baseDirs.some((dir) => {
    try {
      return Boolean(statSync(resolve(dir, name), { throwIfNoEntry: false }));
    } catch (_err) {
      return false;
    }
  });
}

/**
 * Say what, if anything, in a requirement makes pip build code.
 *
 * @param {string} text Requirement part of a line
 * @param {string[]} baseDirs Directories a bare archive name is looked up in
 * @returns {string|undefined} What was found
 */
function requirementBuildTarget(text, baseDirs) {
  let name = text;
  const markerSeparator = urlScheme(name) ? "; " : ";";
  const markerAt = name.indexOf(markerSeparator);
  if (markerAt >= 0) {
    name = name.slice(0, markerAt);
  }
  name = pyStrip(name);
  if (!name) {
    return undefined;
  }
  const scheme = urlScheme(name);
  if (scheme) {
    if (scheme.includes("+")) {
      return "a version control requirement";
    }
    return endsWithWheel(name) ? undefined : "a URL that is not a wheel";
  }
  const at = name.indexOf("@");
  const beforeAt = at < 0 ? name : name.slice(0, at);
  if (looksLikePath(beforeAt)) {
    return endsWithWheel(stripExtras(name)) ? undefined : "a local path";
  }
  if (at >= 0) {
    const target = pyStrip(name.slice(at + 1));
    if (urlScheme(target)?.includes("+")) {
      return "a version control requirement";
    }
    return endsWithWheel(target)
      ? undefined
      : "a direct reference that is not a wheel";
  }
  const first = name[0];
  if (
    !(
      (first >= "a" && first <= "z") ||
      (first >= "A" && first <= "Z") ||
      (first >= "0" && first <= "9")
    )
  ) {
    throw new UnclassifiedError("a requirement that cannot be classified");
  }
  if (isExistingArchive(stripExtras(name), baseDirs)) {
    return "a local source archive";
  }
  return undefined;
}

/**
 * Find the encoding label of a coding comment the way pip does: in the first
 * two lines of the whole buffer (split at line feeds), a comment line whose
 * text contains `coding:` or `coding=` followed by a label.
 *
 * @param {Buffer} buffer File content
 * @returns {string|undefined} Lower-case label, or undefined without a comment
 */
function findCodingLabel(buffer) {
  let start = 0;
  for (let n = 0; n < 2 && start <= buffer.length; n++) {
    let end = buffer.indexOf(0x0a, start);
    if (end < 0) {
      end = buffer.length;
    }
    const line = buffer.subarray(start, end).toString("latin1");
    start = end + 1;
    let i = 0;
    while (i < line.length && " \t\f".includes(line[i])) {
      i++;
    }
    if (line[i] !== "#") {
      continue;
    }
    let at = -1;
    let from = i;
    for (;;) {
      const found = line.indexOf("coding", from);
      if (found < 0) {
        break;
      }
      const after = line[found + 6];
      if (after === ":" || after === "=") {
        at = found + 7;
        break;
      }
      from = found + 1;
    }
    if (at < 0) {
      continue;
    }
    while (at < line.length && " \t".includes(line[at])) {
      at++;
    }
    let label = "";
    while (at < line.length && /[-\w.]/.test(line[at])) {
      label += line[at++];
    }
    if (label) {
      return label.toLowerCase();
    }
  }
  return undefined;
}

/**
 * Decode a requirements file. Only UTF-8 (with or without a byte order mark)
 * and the ASCII labels are read. A UTF-16 or UTF-32 byte order mark, or a
 * coding comment in the first two lines that names another encoding, makes
 * the file unreadable for this check, because the other encodings split lines
 * in places UTF-8 does not.
 *
 * @param {Buffer} buffer File content
 * @returns {string|undefined} Text, or undefined for an encoding the check
 *   does not read
 */
function decodeRequirementsFile(buffer) {
  if (buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    return buffer.subarray(3).toString("utf8");
  }
  if (
    (buffer[0] === 0xff && buffer[1] === 0xfe) ||
    (buffer[0] === 0xfe && buffer[1] === 0xff) ||
    (buffer[0] === 0 && buffer[1] === 0 && buffer[2] === 0xfe)
  ) {
    return undefined;
  }
  const label = findCodingLabel(buffer);
  if (label && !["utf-8", "utf8", "ascii", "us-ascii"].includes(label)) {
    return undefined;
  }
  return buffer.toString("utf8");
}

/**
 * Tell whether an `--only-binary` value contains `:none:`, the only entry that
 * undoes the command-line `--only-binary=:all:`.
 *
 * @param {string|undefined} value Option value
 * @returns {boolean} True when `:none:` is one of the comma separated entries
 */
function onlyBinaryUndoesAll(value) {
  return String(value ?? "")
    .split(",")
    .some((entry) => entry.trim().toLowerCase() === ":none:");
}

function isRemoteInclude(target) {
  const lower = target.toLowerCase();
  return (
    lower.startsWith("http:") ||
    lower.startsWith("https:") ||
    lower.startsWith("file:")
  );
}

/**
 * Find what in a requirements file would make pip build code of the scanned
 * project: an editable install, a local directory or archive, a source
 * archive or version control URL, any URL or path that is not a wheel, or an
 * option that turns off `--only-binary`. pip applies `--only-binary` to
 * requirements it looks up in an index, but it builds a directory or a source
 * archive it is given directly.
 *
 * The file is read in the order pip reads it: lines are split at the line
 * boundaries of Python, continuations are joined without a separator,
 * comments are removed, `${NAME}` references are expanded, and the options are
 * split like a shell would and matched to pip's option table, including unique
 * prefixes and joined short options. A line, an option or an included file
 * the check cannot read or classify counts as a finding, as does an include
 * that is not a local file or that resolves, through links too, outside every
 * directory in `baseDirs`.
 *
 * @param {string} requirementsFile Requirements file
 * @param {string[]} baseDirs Directories a bare archive name is looked up in,
 *   and that every included file must stay inside
 * @returns {string|undefined} What was found, with the line number, or
 *   undefined when pip would install wheels from an index only
 */
export function findPipBuildTarget(requirementsFile, baseDirs) {
  const seen = new Set();
  const roots = [];
  for (const dir of baseDirs) {
    try {
      const root = realpathSync(resolve(dir));
      roots.push(root.endsWith(sep) ? root : `${root}${sep}`);
    } catch (_err) {
      // A directory that does not exist holds no file.
    }
  }
  const visit = (file, depth, where) => {
    let realFile;
    try {
      realFile = realpathSync(resolve(file));
    } catch (_err) {
      return `an include outside the project or missing (${where})`;
    }
    if (!roots.some((root) => realFile.startsWith(root))) {
      return `an include outside the project or missing (${where})`;
    }
    if (seen.has(realFile)) {
      return undefined;
    }
    const fileName = basename(realFile);
    if (seen.size >= MAX_REQUIREMENT_FILES || depth > MAX_INCLUDE_DEPTH) {
      return `too many or too deeply nested included files (${fileName})`;
    }
    seen.add(realFile);
    let text;
    try {
      const stats = statSync(realFile, { throwIfNoEntry: false });
      if (!stats?.isFile()) {
        return `an included file that cannot be read (${fileName})`;
      }
      if (stats.size > MAX_REQUIREMENT_FILE_BYTES) {
        return `an included file that is too large (${fileName})`;
      }
      text = decodeRequirementsFile(readFileSync(realFile));
    } catch (_err) {
      return `an included file that cannot be read (${fileName})`;
    }
    if (text === undefined) {
      return `a file in an encoding that is not read (${fileName})`;
    }
    for (const { number, text: rawLine } of joinContinuations(
      pySplitLines(text),
    )) {
      const line = expandEnvironment(stripComment(rawLine));
      if (!line) {
        continue;
      }
      const where = `line ${number} of ${fileName}`;
      try {
        const { requirement, optionText } = breakRequirementAndOptions(line);
        if (requirement) {
          const found = requirementBuildTarget(requirement, baseDirs);
          if (found) {
            return `${found} (${where})`;
          }
        }
        for (const option of parseOptions(shellSplit(optionText))) {
          if (option.kind === "editable") {
            return `an editable install (${where})`;
          }
          if (option.kind === "no-binary") {
            return `the option --no-binary (${where})`;
          }
          if (
            option.kind === "only-binary" &&
            onlyBinaryUndoesAll(option.value)
          ) {
            return `an --only-binary value that includes :none: (${where})`;
          }
          if (option.kind === "requirement" || option.kind === "constraint") {
            if (!option.value || isRemoteInclude(option.value)) {
              return `an include that is not a local file (${where})`;
            }
            const nested = visit(
              resolve(dirname(realFile), option.value),
              depth + 1,
              where,
            );
            if (nested) {
              return nested;
            }
          }
        }
      } catch (err) {
        if (err instanceof UnclassifiedError) {
          return `${err.message} (${where})`;
        }
        throw err;
      }
    }
    return undefined;
  };
  return visit(requirementsFile, 0, basename(requirementsFile));
}
