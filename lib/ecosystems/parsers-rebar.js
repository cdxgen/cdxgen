import { readFileSync } from "node:fs";

import { reportMessage } from "../core/messages.js";
import { printErrorDetail } from "../core/toolOutput.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { tryBuildPurl } from "../inventory/purl.js";
import { hexGitComponent, lockedRepositoryUrl } from "../parsers/hexGit.js";

/**
 * Erlang rebar3 parser for `rebar.lock`.
 *
 * A rebar lock holds one or two Erlang terms, each ended by a period:
 *
 *   {"1.2.0", [{<<"cowboy">>,{pkg,<<"cowboy">>,<<"2.10.0">>},0}]}.
 *   [{pkg_hash, [{<<"cowboy">>, <<"FF9F...">>}]},
 *    {pkg_hash_ext, [{<<"cowboy">>, <<"3AFD...">>}]}].
 *
 * The first term pairs the lock format version with the locked dependencies.
 * Each one is `{Application, Source, Level}`. The second term holds the
 * checksums, keyed by application name. A lock without Hex packages, and any
 * lock written before format 1.1.0, is the bare dependency list alone. rebar3
 * reads a lock of a newer format version the same way, and so does this parser.
 *
 * The first element of a source names the resource type:
 *
 *   {pkg, Package, Version}               Hex package
 *   {git, Url, {ref, Commit}}             git checkout
 *   {git_subdir, Url, {ref, Commit}, Dir} directory of a git checkout
 *   {hg, Url, {ref, Revision}}            Mercurial checkout
 *   {raw, Url, {mod_ref, git, {ref, Commit}, Options}}
 *                                         rebar_raw_resource plugin: files that
 *                                         are not an Erlang application
 *
 * Other plugins can add types of their own.
 *
 * `pkg_hash_ext` is the outer checksum of Hex, the SHA-256 of the package
 * tarball, and becomes the hash of the component. `pkg_hash` is the deprecated
 * inner checksum, which covers parts of the tarball's contents. It matches no
 * file that can be downloaded, so it is not reported.
 *
 * The lock does not say which Hex repository a package came from.
 */

/**
 * Deepest nesting of tuples and lists the reader follows. rebar3 writes about
 * six levels.
 */
const MAX_DEPTH = 64;

/** Characters that a letter after a backslash stands for in Erlang text. */
const ESCAPES = {
  b: "\b",
  d: "\x7f",
  e: String.fromCharCode(27),
  f: "\f",
  n: "\n",
  r: "\r",
  s: " ",
  t: "\t",
  v: "\v",
};

/**
 * Parse a `rebar.lock` file.
 *
 * @param {string} rebarLockFile Path to `rebar.lock`
 * @returns {{ pkgList: object[] }} Locked packages
 */
export function parseRebarLock(rebarLockFile) {
  let text;
  try {
    text = readFileSync(rebarLockFile, "utf-8");
  } catch (error) {
    reportMessage(
      "CDX1113",
      { file: rebarLockFile },
      { ecosystem: "erlang", subject: rebarLockFile },
    );
    printErrorDetail(error);
    return { pkgList: [] };
  }
  const [locks, attributes] = parseErlangTerms(text, (error) =>
    reportUnparseableFile(rebarLockFile, "erlang", error),
  );
  const checksums = tarballChecksums(attributes);
  const packages = new Map();
  for (const entry of lockedDependencies(locks)) {
    if (!Array.isArray(entry) || !isText(entry[0])) {
      continue;
    }
    const [app, source, level] = entry;
    const component = lockedComponent(app, source, checksums.get(app));
    if (packages.has(component["bom-ref"])) {
      continue;
    }
    packages.set(component["bom-ref"], {
      ...component,
      type: "library",
      scope: "required",
      properties: [
        { name: "internal:SrcFile", value: rebarLockFile },
        {
          // Level 0 holds the dependencies the project itself declares.
          name: "cdx:rebar:dependency",
          value: level === 0 ? "direct" : "transitive",
        },
      ],
    });
  }
  return { pkgList: [...packages.values()] };
}

/**
 * Check for a string that is not empty.
 *
 * @param {*} value Parsed value
 * @returns {boolean} true for text
 */
function isText(value) {
  return typeof value === "string" && value !== "";
}

/**
 * The identity of a locked dependency.
 *
 * @param {string} app Application name
 * @param {*} source Parsed source tuple
 * @param {string} [checksum] SHA-256 of the Hex package tarball
 * @returns {object} Component with `name`, `bom-ref` and what else is known
 */
function lockedComponent(app, source, checksum) {
  const [type, location, reference, directory] = Array.isArray(source)
    ? source
    : [];
  if (type === "pkg") {
    return {
      // The Hex package can have another name than the application it holds.
      ...purlComponent(
        "hex",
        isText(location) ? location : app,
        isText(reference) ? reference : undefined,
      ),
      ...(checksum ? { _integrity: `sha256-${checksum}` } : {}),
    };
  }
  const revision = lockedRevision(reference);
  if (revision && (type === "git" || type === "git_subdir")) {
    return hexGitComponent({
      name: app,
      commit: revision,
      url: location,
      subpath: type === "git_subdir" ? directory : undefined,
    });
  }
  if (revision && type === "hg") {
    return checkoutComponent(app, "hg", location, revision);
  }
  if (type === "raw" && Array.isArray(reference) && reference[1] === "git") {
    const commit = lockedRevision(reference[2]);
    if (commit) {
      return checkoutComponent(app, "git", location, commit);
    }
  }
  return purlComponent("generic", app);
}

/**
 * Read the revision out of a `{ref, Revision}` tuple.
 *
 * @param {*} reference Parsed tuple
 * @returns {string|undefined} Revision
 */
function lockedRevision(reference) {
  return Array.isArray(reference) &&
    reference[0] === "ref" &&
    isText(reference[1])
    ? reference[1]
    : undefined;
}

/**
 * Build a component from the parts of its purl.
 *
 * @param {string} type Purl type
 * @param {string} name Package name
 * @param {string} [version] Version or revision
 * @param {object} [qualifiers] Purl qualifiers
 * @returns {object} Component
 */
function purlComponent(type, name, version, qualifiers) {
  const purl = tryBuildPurl({ type, name, version, qualifiers });
  return {
    name,
    ...(version ? { version } : {}),
    ...(purl ? { purl } : {}),
    "bom-ref": purl
      ? decodeURIComponent(purl)
      : `library:${name}:${version || ""}`,
  };
}

/**
 * Build the component of a checkout that is not a Hex package kept in git.
 *
 * @param {string} name Application name
 * @param {string} vcs Version control system, `git` or `hg`
 * @param {*} url Repository URL as the lock states it
 * @param {string} revision Locked revision
 * @returns {object} Component
 */
function checkoutComponent(name, vcs, url, revision) {
  const repository = lockedRepositoryUrl(url);
  return {
    ...purlComponent(
      "generic",
      name,
      revision,
      repository ? { vcs_url: `${vcs}+${repository}@${revision}` } : undefined,
    ),
    ...(repository
      ? { externalReferences: [{ type: "vcs", url: repository }] }
      : {}),
  };
}

/**
 * Pick the dependency list out of the first term of a lock, which is either
 * `{Version, Dependencies}` or the bare list.
 *
 * @param {*} locks First term
 * @returns {Array} Dependency entries
 */
function lockedDependencies(locks) {
  if (!Array.isArray(locks)) {
    return [];
  }
  if (typeof locks[0] !== "string") {
    return locks;
  }
  return Array.isArray(locks[1]) ? locks[1] : [];
}

/**
 * Collect the outer checksums, which are in the `{pkg_hash_ext, [{Application,
 * Checksum}]}` tuple of the second term.
 *
 * @param {*} attributes Second term
 * @returns {Map<string, string>} Application name to lowercase SHA-256
 */
function tarballChecksums(attributes) {
  const checksums = new Map();
  for (const attribute of Array.isArray(attributes) ? attributes : []) {
    if (attribute?.[0] !== "pkg_hash_ext" || !Array.isArray(attribute[1])) {
      continue;
    }
    for (const pair of attribute[1]) {
      if (Array.isArray(pair) && /^[0-9a-f]{64}$/i.test(pair[1])) {
        checksums.set(pair[0], pair[1].toLowerCase());
      }
    }
  }
  return checksums;
}

/**
 * Parse the period-terminated Erlang terms of a source text into plain values:
 * tuples and lists become arrays, and binaries, strings and atoms become
 * strings. Reading stops at the first term that cannot be parsed.
 *
 * @param {string} text Source text
 * @param {(error: Error) => void} [onError] Called when reading stops early
 * @returns {Array} Parsed terms, in file order
 */
export function parseErlangTerms(text, onError) {
  const state = { text, pos: 0, depth: 0 };
  const terms = [];
  skipTrivia(state);
  while (state.pos < text.length) {
    try {
      terms.push(readValue(state));
      skipTrivia(state);
      if (text[state.pos] !== ".") {
        throw new Error(`expected a period at offset ${state.pos}`);
      }
    } catch (error) {
      onError?.(error);
      break;
    }
    state.pos += 1;
    skipTrivia(state);
  }
  return terms;
}

/**
 * Advance past whitespace and `%` line comments.
 *
 * @param {{text: string, pos: number}} state Reader state
 */
function skipTrivia(state) {
  const { text } = state;
  let { pos } = state;
  while (pos < text.length) {
    const char = text[pos];
    if (char === " " || char === "\t" || char === "\r" || char === "\n") {
      pos += 1;
    } else if (char === "%") {
      while (pos < text.length && text[pos] !== "\n") {
        pos += 1;
      }
    } else {
      break;
    }
  }
  state.pos = pos;
}

/**
 * Read one Erlang value at the cursor.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @returns {*} Parsed value
 */
function readValue(state) {
  skipTrivia(state);
  const char = state.text[state.pos];
  if (char === "{") {
    return readTupleOrList(state, "}");
  }
  if (char === "[") {
    return readTupleOrList(state, "]");
  }
  if (char === '"') {
    return readString(state, '"');
  }
  if (char === "<" && state.text[state.pos + 1] === "<") {
    return readBinary(state);
  }
  if (char === "'") {
    return readString(state, "'");
  }
  if (char === "-" || (char >= "0" && char <= "9")) {
    return readNumber(state);
  }
  return readAtom(state);
}

/**
 * Read a `{...}` tuple or `[...]` list into an array.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @param {string} closer `}` or `]`
 * @returns {Array} Elements
 */
function readTupleOrList(state, closer) {
  state.pos += 1;
  state.depth += 1;
  if (state.depth > MAX_DEPTH) {
    throw new Error(`nested too deeply at offset ${state.pos}`);
  }
  const items = [];
  skipTrivia(state);
  if (state.text[state.pos] === closer) {
    state.pos += 1;
    state.depth -= 1;
    return items;
  }
  for (;;) {
    items.push(readValue(state));
    skipTrivia(state);
    const next = state.text[state.pos];
    if (next === ",") {
      state.pos += 1;
      continue;
    }
    if (next === closer) {
      state.pos += 1;
      state.depth -= 1;
      return items;
    }
    throw new Error(`unexpected character at offset ${state.pos}`);
  }
}

/**
 * Read a quoted string, honouring Erlang escapes.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @param {string} quote Quote character
 * @returns {string} Decoded string
 */
function readString(state, quote) {
  state.pos += 1;
  let out = "";
  while (state.pos < state.text.length) {
    const char = state.text[state.pos];
    if (char === "\\") {
      out += readEscape(state);
      continue;
    }
    if (char === quote) {
      state.pos += 1;
      return out;
    }
    out += char;
    state.pos += 1;
  }
  throw new Error("unterminated string");
}

/**
 * Read an escape sequence: a letter such as `\n`, a hexadecimal or octal
 * character code, or any other character, which stands for itself.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @returns {string} Decoded character
 */
function readEscape(state) {
  const start = state.pos + 1;
  const code = state.text
    .slice(start, start + 9)
    .match(/^(?:x\{([0-9A-Fa-f]{1,6})\}|x([0-9A-Fa-f]{2})|([0-7]{1,3}))/);
  if (code) {
    state.pos = start + code[0].length;
    const hex = code[1] || code[2];
    return String.fromCodePoint(
      hex ? Number.parseInt(hex, 16) : Number.parseInt(code[3], 8),
    );
  }
  const char = state.text[start] ?? "";
  state.pos = start + 1;
  return ESCAPES[char] ?? char;
}

/**
 * Read a binary as text. Erlang writes printable ones as `<<"...">>`, or
 * `<<"..."/utf8>>`, and others as a list of bytes, `<<195,169>>`.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @returns {string} Decoded binary content
 */
function readBinary(state) {
  const { text } = state;
  state.pos += 2;
  skipTrivia(state);
  let value;
  if (text[state.pos] === '"') {
    value = readString(state, '"');
    if (text.startsWith("/utf8", state.pos)) {
      state.pos += "/utf8".length;
    }
  } else {
    const end = text.indexOf(">>", state.pos);
    const bytes = text.slice(state.pos, Math.max(end, state.pos)).trim();
    if (!/^[0-9,\s]*$/.test(bytes)) {
      throw new Error(`unsupported binary at offset ${state.pos}`);
    }
    value = Buffer.from(bytes ? bytes.split(",").map(Number) : []).toString();
    state.pos = Math.max(end, state.pos);
  }
  skipTrivia(state);
  if (!text.startsWith(">>", state.pos)) {
    throw new Error("unterminated binary");
  }
  state.pos += 2;
  return value;
}

/**
 * Read an integer or float.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @returns {number} Parsed number
 */
function readNumber(state) {
  const start = state.pos;
  if (state.text[state.pos] === "-") {
    state.pos += 1;
  }
  while (/[0-9.]/u.test(state.text[state.pos] || "")) {
    state.pos += 1;
  }
  return Number(state.text.slice(start, state.pos));
}

/**
 * Read a bare atom such as `pkg` or `git`.
 *
 * @param {{text: string, pos: number}} state Reader state
 * @returns {string} Atom name
 */
function readAtom(state) {
  const start = state.pos;
  while (/[A-Za-z0-9_@]/u.test(state.text[state.pos] || "")) {
    state.pos += 1;
  }
  if (state.pos === start) {
    throw new Error(`cannot parse token at offset ${start}`);
  }
  return state.text.slice(start, state.pos);
}
