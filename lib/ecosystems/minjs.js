/**
 * Reads the package a minified JavaScript file announces in its banner
 * comments.
 *
 * A wrong purl creates false vulnerabilities while a missing one is only a
 * known limit, so every step here prefers to report nothing: a comment counts
 * only when it pairs a short, npm-shaped name with a dotted version.
 */
import { Buffer } from "node:buffer";
import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { basename, join } from "node:path";

import { dirNameStr } from "../core/paths.js";

// Banner names that are not the npm name of the library, keyed in lower case.
const {
  aliases: BANNER_ALIASES,
  modules: BANNER_MODULES,
  js_names: JS_NAMES,
} = JSON.parse(
  readFileSync(join(dirNameStr, "data", "js-banner-aliases.json"), "utf-8"),
);

/** Bytes of a file that are examined; bundles larger than this are cut. */
export const MAX_MINJS_BYTES = 8 * 1024 * 1024;
const MAX_HEAD_COMMENTS = 10;
const MAX_LATER_COMMENTS = 200;
const MAX_COMMENT_CHARS = 4096;
const MAX_COMMENT_LINES = 40;
const MAX_LINE_CHARS = 500;
// A name sits in the title of a banner, so only its first lines may name one,
// unless a later line repeats a name the title already mentions.
const TITLE_LINES = 3;
const MAX_NAME_WORDS = 4;
const MAX_NAME_CHARS = 60;

const words = (text) => new Set(text.split(" "));

// A name made of any of these is a sentence, a license, a tool that processed
// the file or an environment it runs in, not the file's package.
const PROSE_WORDS = words(
  "a an the this that these of on by is are was be for to from with without in at as and or " +
    "based file files version versions ver copyright license licence licensed licenses under " +
    "requires require required depends dependency dependencies includes included include " +
    "see using uses use used built build compiled generated minified compressed bundled " +
    "date released release releases update updated last modified revision rev since " +
    "tested test compatible compatibility supports support supported portions part " +
    "author authors source original changelog docs documentation homepage repository " +
    "gpl gplv2 gplv3 lgpl agpl mit bsd isc apache mpl mozilla eclipse public cc cc0 " +
    "ecmascript es es5 es6 es2015 html html5 css css3 http https unicode rfc iso utf " +
    "ie internet explorer safari chrome firefox opera edge android ios webkit " +
    "windows linux macos java python php ruby json xml svg oauth tls ssl " +
    "node nodejs node.js npm january february march april may june july august " +
    "september october november december",
);
// Too generic to be a package on their own.
const GENERIC_NAMES = words(
  "plugin library script widget module package framework app theme template bundle " +
    "project javascript js jquery-plugin snapshot final beta alpha stable latest new " +
    "section step chapter figure table item note page part phase level stage bug " +
    "issue ticket patch fix todo example schema format protocol spec specification " +
    "standard overview description summary utilities helpers constants config " +
    "configuration settings options init " +
    "main index vendor dist min core utils util custom standalone api sdk code",
);
const ARTIFACT_TAGS = words("@license @preserve @overview @fileoverview");
const DEPENDENCY_LINE =
  /\b(requires?|required|depends|dependenc(y|ies)|prerequisites?)\b/i;
const LICENSE_LINE = /\b(licen[cs]ed?|gpl|lgpl|apache|mozilla|mpl)\b/i;

const isDigits = (text) => {
  if (!text) {
    return false;
  }
  for (const char of text) {
    if (char < "0" || char > "9") {
      return false;
    }
  }
  return true;
};
const isIdentifierList = (text) =>
  text.split(".").every((part) => /^[0-9A-Za-z-]+$/.test(part));
const isYear = (part) => part.length === 4 && part >= "1900" && part <= "2099";

const stripEnds = (text, leading, trailing) => {
  let start = 0;
  let end = text.length;
  while (start < end && leading.includes(text[start])) {
    start++;
  }
  while (end > start && trailing.includes(text[end - 1])) {
    end--;
  }
  return text.slice(start, end);
};

/**
 * Reads one word as a package version: digits with at least one dot, with an
 * optional v, pre-release and build. Dates, years and IP addresses are not
 * versions.
 *
 * @param {string} word Banner word, possibly wrapped in punctuation
 * @returns {string|null} The bare version, or null
 */
export function readBannerVersion(word) {
  let version = stripEnds(word, "([v", ".,:;)]*/|!\"'");
  if (version.startsWith("V")) {
    version = version.slice(1);
  }
  // Build metadata is not part of a version on npm.
  const plus = version.indexOf("+");
  if (plus > -1) {
    if (!isIdentifierList(version.slice(plus + 1))) {
      return null;
    }
    version = version.slice(0, plus);
  }
  let preRelease = "";
  const dash = version.indexOf("-");
  if (dash > -1) {
    preRelease = version.slice(dash + 1);
    version = version.slice(0, dash);
    if (!isIdentifierList(preRelease)) {
      return null;
    }
  }
  const parts = version.split(".");
  if (
    parts.length < 2 ||
    parts.length > 4 ||
    !parts.every((part) => isDigits(part) && part.length < 10) ||
    isYear(parts[0]) ||
    isYear(parts[parts.length - 1]) ||
    // Four small numbers are an IP address more often than a version.
    (parts.length === 4 && parts.every((part) => Number(part) < 256))
  ) {
    return null;
  }
  return preRelease ? `${version}-${preRelease}` : version;
}

// "v2.14.0" or a "v." apart from its number is no part of a name.
const VERSION_WORD = /^(?:v|ver|rev|rc)?\.?\d*(?:\.\d+)*\.?$/;
const NPM_WORD = /^[a-z0-9][a-z0-9._-]*$/;

const isNpmName = (name) => {
  if (name.length > MAX_NAME_CHARS || !/[a-z]/.test(name)) {
    return false;
  }
  const parts = name.startsWith("@") ? name.slice(1).split("/") : [name];
  return (
    parts.length === (name.startsWith("@") ? 2 : 1) &&
    parts.every((part) => NPM_WORD.test(part)) &&
    !name.endsWith(".min") &&
    !name.includes(".min.")
  );
};

/**
 * The npm name the plain rule gives the words of a banner: lower case, joined
 * by hyphens. Null when the words read as prose, and when the name ends in
 * `.js` without being known to do so on npm. `sammy.js` there is another
 * package than `sammy`, whose banner says "Sammy.js".
 *
 * @param {string[]} nameWords Words before the version
 * @param {number} maxWords Longest name accepted
 * @returns {string|null}
 */
function plainName(nameWords, maxWords) {
  if (!nameWords.length || nameWords.length > maxWords) {
    return null;
  }
  const lower = nameWords.map((word) => word.toLowerCase());
  if (
    lower.some(
      (word) =>
        PROSE_WORDS.has(word) || VERSION_WORD.test(word) || !isNpmName(word),
    )
  ) {
    return null;
  }
  const name = lower.join("-");
  if (
    GENERIC_NAMES.has(name) ||
    (lower.length > 1 && name.includes("/")) ||
    (name.endsWith(".js") && !JS_NAMES.includes(name)) ||
    !isNpmName(name)
  ) {
    return null;
  }
  return name;
}

// The artifact a banner or a file is called, without its extensions:
// "react-dom.production.min.js" is "react-dom".
const artifactStem = (fileName) => fileName.toLowerCase().split(".")[0];

// d3 and its modules put their home page where other banners put their name.
function d3Name(word) {
  const home = "https://d3js.org";
  if (word === home) {
    return "d3";
  }
  if (!word.startsWith(`${home}/`)) {
    return null;
  }
  const path = stripEnds(word.slice(home.length), "/", "/");
  if (!path) {
    return "d3";
  }
  return path.startsWith("d3-") && isNpmName(path) ? path : null;
}

/**
 * Applies the alias table to a banner name.
 *
 * @returns {{name: string|null}|null} null when the table has no entry, and a
 *   null name when the entry says the banner cannot be tied to one package
 */
function aliasName(key, version, commentLines, fileName) {
  if (!Object.hasOwn(BANNER_ALIASES, key)) {
    return null;
  }
  const alias = BANNER_ALIASES[key];
  if (alias === null || typeof alias === "string") {
    return { name: alias };
  }
  if (alias.majors) {
    const major = version.split(".")[0];
    return {
      name: Object.hasOwn(alias.majors, major)
        ? alias.majors[major]
        : alias.otherwise,
    };
  }
  // One banner shared by several packages: the artifact named in the comment
  // decides, then the name of the file.
  const listed = commentLines
    .flatMap((line) => line.split(" "))
    .find((word) => word.endsWith(".js") && !word.includes("/"));
  if (listed) {
    const stem = artifactStem(listed);
    if (Object.hasOwn(alias.files, stem)) {
      return { name: alias.files[stem] };
    }
    return { name: alias.otherFile === undefined ? null : alias.otherFile };
  }
  const stem = artifactStem(fileName);
  return {
    name: Object.hasOwn(alias.files, stem)
      ? alias.files[stem]
      : alias.otherwise,
  };
}

function resolveName(nameWords, maxWords, version, commentLines, fileName) {
  const key = nameWords.join(" ").toLowerCase();
  for (const [prefix, library] of Object.entries(BANNER_MODULES)) {
    if (
      key.startsWith(`${prefix} `) &&
      library.parts.includes(key.slice(prefix.length + 1))
    ) {
      return library.name;
    }
  }
  const alias = aliasName(key, version, commentLines, fileName);
  if (alias) {
    return alias.name;
  }
  if (nameWords.length === 1) {
    const d3 = d3Name(key);
    if (d3) {
      return d3;
    }
  }
  return plainName(nameWords, maxWords);
}

// Lines of a comment without the decoration around their text.
function commentText(body) {
  const lines = [];
  for (const raw of body.slice(0, MAX_COMMENT_CHARS).split("\n")) {
    const line = stripEnds(
      raw.slice(0, MAX_LINE_CHARS).trim(),
      "*!#/=- \t\r",
      "*=- \t\r",
    )
      .split(/\s+/)
      .join(" ");
    // Rules such as "=====" carry no text.
    if (/[A-Za-z0-9]/.test(line)) {
      lines.push(line);
    }
    if (lines.length === MAX_COMMENT_LINES) {
      break;
    }
  }
  return lines;
}

const lineWords = (line) => {
  const parts = line.split(" ");
  while (parts.length && ARTIFACT_TAGS.has(parts[0].toLowerCase())) {
    parts.shift();
  }
  return parts;
};

// The words naming what a version belongs to, without separators.
function nameBefore(parts) {
  const name = parts.slice();
  const separator = /^(-|–|—|\||:|=|,|v|ver|ver\.|version|version:|@)$/i;
  while (name.length && separator.test(name[name.length - 1])) {
    name.pop();
  }
  if (name.length) {
    name[name.length - 1] = stripEnds(name[name.length - 1], "", ":,|");
  }
  return name;
}

// "v1.7 or later" and "1.0 required" name what the file needs, not what it is.
const isRequirement = (rest) =>
  /^(\+|required\b|or (later|higher|newer|above|greater)\b|and (later|higher|newer|above|up)\b)/i.test(
    rest,
  );

/** A "name version" pair on one line. */
function pairOnLine(lines, index, fileName) {
  const parts = lineWords(lines[index]);
  for (let at = 0; at < parts.length && at <= MAX_NAME_WORDS + 3; at++) {
    let version = readBannerVersion(parts[at]);
    let name = nameBefore(parts.slice(0, at));
    if (!version) {
      // "name@1.2.3" in one word.
      const sign = parts[at].lastIndexOf("@");
      version = sign > 0 ? readBannerVersion(parts[at].slice(sign + 1)) : null;
      if (!version) {
        continue;
      }
      name = [...name, parts[at].slice(0, sign)];
    }
    if (isRequirement(parts.slice(at + 1).join(" "))) {
      return null;
    }
    if (!name.length) {
      return null;
    }
    // "Buttons 4.1.4 for DataTables" is a part of DataTables, which another
    // package called buttons has nothing to do with.
    const host = /^for (\S+)$/i.exec(parts.slice(at + 1).join(" "));
    const resolved = resolveName(
      host ? [...name, "for", host[1]] : name,
      MAX_NAME_WORDS,
      version,
      lines,
      fileName,
    );
    return resolved ? { name: resolved, version, key: name.join(" ") } : null;
  }
  return null;
}

// The version of a line that states only a version, as in "@version 1.0",
// "Version: 1.0 (2024-01-01)" or "v1.0".
function versionLine(line) {
  const parts = line.split(" ");
  const first = parts[0].toLowerCase();
  let at = 0;
  let tagged = false;
  if (/^@?(version|ver\.?)[:=]?$/.test(first)) {
    tagged = first.startsWith("@");
    at = parts[1] === ":" || parts[1] === "=" ? 2 : 1;
  } else if (!first.startsWith("v")) {
    return null;
  }
  const version = parts[at] ? readBannerVersion(parts[at]) : null;
  const rest = parts.slice(at + 1).join(" ");
  if (!version || (rest && !/^(\(|built\b|build\b|\||-)/i.test(rest))) {
    return null;
  }
  return { version, tagged };
}

// The first line of a banner that could be its title.
function titleWords(lines) {
  for (const line of lines) {
    const parts = lineWords(line);
    if (!parts.length || /^(https?:|<http)/.test(parts[0])) {
      continue;
    }
    const end = parts.findIndex((part) =>
      /^(-|–|—|\||\(|<|https?:)/.test(part),
    );
    return end === -1 ? parts : parts.slice(0, end);
  }
  return [];
}

/** A version stated on its own line, named by a tag or by the title. */
function pairAcrossLines(lines, fileName) {
  let found;
  for (let index = 0; index < lines.length; index++) {
    const candidate = versionLine(lines[index]);
    if (
      candidate &&
      (candidate.tagged || !LICENSE_LINE.test(lines[index - 1] || ""))
    ) {
      found = candidate;
      break;
    }
  }
  if (!found) {
    return null;
  }
  const tagged = ["@name ", "@package "]
    .map((tag) => lines.find((line) => line.startsWith(tag)))
    .filter(Boolean)
    .map((line) => line.split(" ").slice(1));
  // A title of several words is as often a sentence or a person as a package,
  // so unless the alias table knows it, only one word names a package here.
  for (const [name, maxWords] of [
    ...tagged.map((name) => [name, MAX_NAME_WORDS]),
    [titleWords(lines), 1],
  ]) {
    const resolved = resolveName(
      nameBefore(name),
      maxWords,
      found.version,
      lines,
      fileName,
    );
    if (resolved) {
      return {
        name: resolved,
        version: found.version,
        key: nameBefore(name).join(" "),
      };
    }
  }
  return null;
}

/**
 * The package one comment announces, if any.
 *
 * @param {string} body Comment text without its delimiters
 * @param {string} fileName Base name of the file, which may settle which of
 *   several packages sharing a banner this is
 * @returns {{name: string, version: string, key: string}|null} The npm name,
 *   and as `key` the words of the comment it was read from
 */
export function parseBannerComment(body, fileName = "") {
  const lines = commentText(body);
  // Nothing under a "Requires:" line describes this file.
  const dependencyAt = lines.findIndex(
    (line) => DEPENDENCY_LINE.test(line) && line.endsWith(":"),
  );
  const own = dependencyAt === -1 ? lines : lines.slice(0, dependencyAt);
  const title = own.slice(0, TITLE_LINES).join("\n").toLowerCase();
  for (let index = 0; index < own.length; index++) {
    const pair = pairOnLine(own, index, fileName);
    if (
      pair &&
      (index < TITLE_LINES || title.includes(pair.key.toLowerCase()))
    ) {
      return pair;
    }
  }
  return pairAcrossLines(own, fileName);
}

const isSpace = (char) =>
  char === " " ||
  char === "\n" ||
  char === "\r" ||
  char === "\t" ||
  char === "\uFEFF";

/**
 * The comments at the head of a file, after an optional byte order mark,
 * shebang and "use strict". Consecutive line comments form one comment.
 *
 * @returns {{comments: string[], end: number}}
 */
function headComments(source) {
  const comments = [];
  let at = 0;
  if (source.startsWith("#!") || source.startsWith("\uFEFF#!")) {
    const newline = source.indexOf("\n");
    at = newline === -1 ? source.length : newline + 1;
  }
  let lineGroup = [];
  const flush = () => {
    if (lineGroup.length) {
      comments.push(lineGroup.join("\n"));
      lineGroup = [];
    }
  };
  while (at < source.length && comments.length < MAX_HEAD_COMMENTS) {
    const char = source[at];
    if (
      isSpace(char) ||
      char === ";" ||
      (char === "!" && source[at + 1] === "/")
    ) {
      at++;
    } else if (source.startsWith('"use strict"', at)) {
      at += 12;
    } else if (source.startsWith("'use strict'", at)) {
      at += 12;
    } else if (source.startsWith("//", at)) {
      const newline = source.indexOf("\n", at);
      const end = newline === -1 ? source.length : newline;
      if (lineGroup.length < MAX_COMMENT_LINES) {
        lineGroup.push(source.slice(at + 2, end));
      }
      at = end;
    } else if (source.startsWith("/*", at)) {
      flush();
      const end = source.indexOf("*/", at + 2);
      if (end === -1) {
        return { comments, end: source.length };
      }
      comments.push(source.slice(at + 2, end));
      at = end + 2;
    } else {
      break;
    }
  }
  flush();
  return { comments, end: at };
}

const KEYWORDS_BEFORE_REGEX = words(
  "return typeof instanceof in of new delete void throw case do else yield await",
);
const WORD_CHAR = /[A-Za-z0-9_$]/;

/**
 * The block comments after the head that a minifier keeps on purpose: `/*!`,
 * `@license` and `@preserve`. The source is walked as tokens so that `/*`
 * inside a string, template or regular expression opens nothing. The walk is
 * linear: a quote or slash found to be unterminated is not tried again on the
 * same line.
 *
 * @param {string} source File content
 * @param {number} start Offset to read from
 * @returns {string[]} Comment bodies
 */
function keptComments(source, start) {
  const comments = [];
  let last = -1;
  for (const marker of ["/*!", "@license", "@preserve"]) {
    last = Math.max(last, source.lastIndexOf(marker));
  }
  if (last < start) {
    return comments;
  }
  const unterminatedUntil = { '"': 0, "'": 0, "/": 0 };
  // Braces opened inside each `${` of the enclosing template literals.
  const templates = [];
  let regexAllowed = true;
  let inTemplate = false;
  let at = start;
  while (at <= last && comments.length < MAX_LATER_COMMENTS) {
    const char = source[at];
    if (inTemplate) {
      if (char === "\\") {
        at += 2;
        continue;
      }
      if (char === "`") {
        inTemplate = false;
        regexAllowed = false;
      } else if (char === "$" && source[at + 1] === "{") {
        inTemplate = false;
        regexAllowed = true;
        templates.push(0);
        at++;
      }
      at++;
      continue;
    }
    const next = source[at + 1];
    if (char === "/" && next === "*") {
      const end = source.indexOf("*/", at + 2);
      if (end === -1) {
        break;
      }
      const body = source.slice(at + 2, Math.min(end, at + MAX_COMMENT_CHARS));
      if (
        source[at + 2] === "!" ||
        body.includes("@license") ||
        body.includes("@preserve")
      ) {
        comments.push(body);
      }
      at = end + 2;
    } else if (char === "/" && next === "/") {
      const newline = source.indexOf("\n", at);
      at = newline === -1 ? source.length : newline;
    } else if (char === "`") {
      inTemplate = true;
      at++;
    } else if (char === '"' || char === "'" || (char === "/" && regexAllowed)) {
      regexAllowed = false;
      if (at < unterminatedUntil[char]) {
        at++;
        continue;
      }
      let end = at + 1;
      let inClass = false;
      for (; end < source.length; end++) {
        const current = source[end];
        if (current === "\\") {
          end++;
        } else if (current === "\n") {
          break;
        } else if (char === "/" && current === "[") {
          inClass = true;
        } else if (current === "]") {
          inClass = false;
        } else if (current === char && !inClass) {
          break;
        }
      }
      if (source[end] === char) {
        at = end + 1;
      } else {
        unterminatedUntil[char] = end;
        at++;
      }
    } else if (WORD_CHAR.test(char)) {
      let end = at + 1;
      while (end < source.length && WORD_CHAR.test(source[end])) {
        end++;
      }
      regexAllowed =
        end - at < 11 && KEYWORDS_BEFORE_REGEX.has(source.slice(at, end));
      at = end;
    } else {
      if (!isSpace(char)) {
        regexAllowed = char !== ")" && char !== "]";
      }
      if (templates.length && char === "{") {
        templates[templates.length - 1]++;
      } else if (templates.length && char === "}") {
        if (templates[templates.length - 1] === 0) {
          templates.pop();
          inTemplate = true;
        } else {
          templates[templates.length - 1]--;
        }
      }
      at++;
    }
  }
  return comments;
}

/**
 * What the banner comments of a JavaScript file announce.
 *
 * @param {string} source File content
 * @param {string} [fileName] Path or name of the file
 * @returns {{name: string, version: string, key: string}[]} Results of
 *   parseBannerComment
 */
export function findBanners(source, fileName = "") {
  const fileBase = basename(fileName);
  const head = headComments(source);
  return [...head.comments, ...keptComments(source, head.end)]
    .map((body) => parseBannerComment(body, fileBase))
    .filter(Boolean);
}

/**
 * The packages the banner comments of a JavaScript file announce, without
 * repeats.
 *
 * @param {string} source File content
 * @param {string} [fileName] Path or name of the file
 * @returns {{name: string, group: string, version: string}[]}
 */
export function findBannerPackages(source, fileName = "") {
  const found = new Map();
  for (const pkg of findBanners(source, fileName)) {
    const slash = pkg.name.startsWith("@") ? pkg.name.indexOf("/") : -1;
    const group = slash === -1 ? "" : pkg.name.slice(0, slash);
    const name = pkg.name.slice(slash + 1);
    found.set(`${pkg.name}@${pkg.version}`, {
      name,
      group,
      version: pkg.version,
    });
  }
  return [...found.values()];
}

/**
 * Reads at most MAX_MINJS_BYTES of a regular file.
 *
 * @param {string} file Path of the file
 * @returns {string} Its text, or "" when it is not a regular file
 */
export function readMinJsSource(file) {
  const stats = statSync(file);
  if (!stats.isFile()) {
    return "";
  }
  const buffer = Buffer.alloc(Math.min(stats.size, MAX_MINJS_BYTES));
  const fd = openSync(file, "r");
  try {
    let read = 0;
    while (read < buffer.length) {
      const count = readSync(fd, buffer, read, buffer.length - read, read);
      if (!count) {
        break;
      }
      read += count;
    }
    return buffer.toString("utf-8", 0, read);
  } finally {
    closeSync(fd);
  }
}
