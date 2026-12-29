import { readFileSync, statSync } from "node:fs";
import { basename, dirname, join, posix, relative, resolve } from "node:path";

import { isCredentialKeyName } from "../core/credentialNames.js";
import { isScanFile } from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import {
  hasInlineCredential,
  sanitizeBomText,
} from "../core/propertySanitizer.js";
import { printToolOutput } from "../core/toolOutput.js";
import { tryBuildPurl } from "../inventory/purl.js";
import { nixRemoteRepository } from "./parsers-misc.js";

/**
 * Blood parser for `package.blood`, `workspace.blood` and `package.lock`.
 *
 * All three files are plain Blood data: one constructor such as
 * `Package { name: "app" }` whose values are strings, booleans, lists, enum
 * variants (`.Fs`) and nested constructors. The grammar is small enough to
 * read here, so the `blood` command is never run.
 *
 * Blood has no central registry. A dependency is a directory of a Git
 * repository, pinned in `package.lock` by commit and by a BLAKE3 digest of
 * its tree. No `blood` purl type is registered, so packages are generic
 * packages with a `vcs_url` qualifier and `cdx:purl:proposedType=blood`.
 */

const MAX_MANIFEST_BYTES = 1024 * 1024;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const MAX_DEPTH = 64;
const MAX_DESCRIPTION_LENGTH = 1024;

// The repository `source: .Blood` packages come from. They are released with
// the compiler, at its version tag.
const BLOOD_REPOSITORY = "https://github.com/anomalyco/blood";

const SIMPLE_ESCAPES = {
  '"': '"',
  "'": "'",
  "\\": "\\",
  n: "\n",
  r: "\r",
  t: "\t",
  0: "\0",
};

const isWordCharacter = (character) =>
  character !== undefined && /^[A-Za-z0-9_]$/.test(character);

/**
 * Reader for one Blood data file.
 */
class BloodDataReader {
  constructor(text) {
    this.text = text;
    this.pos = 0;
  }

  fail(message) {
    const line = this.text.slice(0, this.pos).split("\n").length;
    throw new Error(`${message} at line ${line}`);
  }

  // Skip white space, commas and comments. Returns the `///` lines that
  // directly precede the next value.
  skip() {
    let doc = [];
    while (this.pos < this.text.length) {
      const character = this.text[this.pos];
      if (character === "," || character.trim() === "") {
        this.pos += 1;
      } else if (this.text.startsWith("//", this.pos)) {
        let end = this.text.indexOf("\n", this.pos);
        if (end === -1) {
          end = this.text.length;
        }
        const comment = this.text.slice(this.pos, end);
        if (comment.startsWith("///")) {
          doc.push(comment.slice(3).trim());
        } else {
          doc = [];
        }
        this.pos = end;
      } else {
        break;
      }
    }
    return doc;
  }

  word() {
    const start = this.pos;
    while (isWordCharacter(this.text[this.pos])) {
      this.pos += 1;
    }
    if (start === this.pos) {
      this.fail("Expected a name");
    }
    return this.text.slice(start, this.pos);
  }

  value(depth = 0) {
    if (depth > MAX_DEPTH) {
      this.fail("Values are nested too deeply");
    }
    this.skip();
    const character = this.text[this.pos];
    if (character === undefined) {
      this.fail("Unexpected end of file");
    }
    if (character === '"') {
      return this.text.startsWith('"""', this.pos)
        ? this.blockString()
        : this.string();
    }
    if (
      character === "r" &&
      /^r#*"/.test(this.text.slice(this.pos, this.pos + 66))
    ) {
      return this.rawString();
    }
    if (character === "[") {
      this.pos += 1;
      const items = [];
      for (this.skip(); this.text[this.pos] !== "]"; this.skip()) {
        items.push(this.value(depth + 1));
      }
      this.pos += 1;
      return items;
    }
    return this.constructorOrWord(depth);
  }

  // `true`, `42`, `.Fs`, `Cap.Fs`, `Package { .. }` or `.Git { .. }`. An enum
  // variant is a constructor without fields, named by its last segment.
  constructorOrWord(depth) {
    let implicit = false;
    if (this.text[this.pos] === ".") {
      implicit = true;
      this.pos += 1;
    }
    let tag = this.word();
    let qualified = false;
    while (this.text[this.pos] === ".") {
      this.pos += 1;
      tag = this.word();
      qualified = true;
    }
    const afterTag = this.pos;
    this.skip();
    const fields = new Map();
    if (this.text[this.pos] !== "{") {
      this.pos = afterTag;
      if (!implicit && !qualified) {
        if (tag === "true" || tag === "false") {
          return tag === "true";
        }
        if (/^\d+$/.test(tag)) {
          return Number(tag);
        }
      }
      return { tag, fields };
    }
    this.pos += 1;
    for (this.skip(); this.text[this.pos] !== "}"; this.skip()) {
      const name = this.word();
      this.skip();
      if (this.text[this.pos] !== ":") {
        this.fail("Expected a colon");
      }
      this.pos += 1;
      if (fields.has(name)) {
        this.fail("A field is written twice");
      }
      fields.set(name, this.value(depth + 1));
    }
    this.pos += 1;
    return { tag, fields };
  }

  string() {
    this.pos += 1;
    let out = "";
    while (this.text[this.pos] !== '"') {
      const character = this.text[this.pos];
      if (character === undefined || character === "\n") {
        this.fail("Unterminated string");
      }
      out += this.stringCharacter(character);
    }
    this.pos += 1;
    return out;
  }

  // One character of an interpreted string. `$$` is a literal dollar sign. An
  // interpolated value is refused, as the compiler does: a manifest is data.
  stringCharacter(character) {
    if (character === "\\") {
      return this.escape();
    }
    this.pos += 1;
    if (character === "$") {
      const next = this.text[this.pos];
      if (next === "$") {
        this.pos += 1;
      } else if (next === "{" || /^[A-Za-z_]$/.test(next || "")) {
        this.fail("Interpolated strings are not data");
      }
    }
    return character;
  }

  escape() {
    const kind = this.text[this.pos + 1];
    if (Object.hasOwn(SIMPLE_ESCAPES, kind)) {
      this.pos += 2;
      return SIMPLE_ESCAPES[kind];
    }
    const escaped = this.text.slice(this.pos, this.pos + 16);
    const match =
      /^\\x([0-7][0-9A-Fa-f])/.exec(escaped) ||
      /^\\u\{\+?([0-9A-Fa-f]{1,8})\}/.exec(escaped);
    const scalar = match ? Number.parseInt(match[1], 16) : -1;
    if (
      scalar < 0 ||
      scalar > 0x10ffff ||
      (scalar >= 0xd800 && scalar <= 0xdfff)
    ) {
      this.fail("Unknown escape");
    }
    this.pos += match[0].length;
    return String.fromCodePoint(scalar);
  }

  // `r"..."` or `r#"..."#`, taken as written.
  rawString() {
    const open = this.text.indexOf('"', this.pos);
    const close = `"${"#".repeat(open - this.pos - 1)}`;
    const end = this.text.indexOf(close, open + 1);
    if (end === -1) {
      this.fail("Unterminated string");
    }
    this.pos = end + close.length;
    return this.text.slice(open + 1, end);
  }

  // `"""` block: the text starts on the next line, without the indentation
  // its lines share.
  blockString() {
    this.pos += 3;
    let out = "";
    while (!this.text.startsWith('"""', this.pos)) {
      if (this.pos >= this.text.length) {
        this.fail("Unterminated string");
      }
      out += this.stringCharacter(this.text[this.pos]);
    }
    this.pos += 3;
    const lines = out.replaceAll("\r\n", "\n").split("\n").slice(1);
    if (lines.length && !lines.at(-1).trim()) {
      lines.pop();
    }
    const indents = lines
      .filter((line) => line.trim())
      .map((line) => line.length - line.trimStart().length);
    const indent = indents.length
      ? indents.reduce((least, width) => Math.min(least, width))
      : 0;
    return lines.map((line) => line.slice(indent)).join("\n");
  }
}

/**
 * Parse the one value a Blood data file holds.
 *
 * A constructor or enum variant becomes `{ tag, fields }`, where `fields` is a
 * Map and `tag` is the last segment of its name (`Git` for `DepSource.Git`).
 * Strings, booleans, whole numbers and lists become their JavaScript values.
 *
 * @param {string} text Content of the file
 * @returns {{ value: any, doc: string[] }} The value and the lines of the
 *   `///` comment above it
 * @throws {Error} When the text is not Blood data
 */
export function parseBloodData(text) {
  const reader = new BloodDataReader(
    text.charCodeAt(0) === 0xfeff ? text.slice(1) : text,
  );
  const doc = reader.skip();
  const value = reader.value();
  reader.skip();
  if (reader.pos < reader.text.length) {
    reader.fail("Unexpected text after the value");
  }
  return { value, doc };
}

// An optional field may be written `.Some { value: .. }` or `.None`.
function field(node, name) {
  const value = node?.fields?.get(name);
  if (value?.tag === "Some") {
    return value.fields.get("value");
  }
  return value?.tag === "None" ? undefined : value;
}

function textField(node, name) {
  const value = field(node, name);
  return typeof value === "string" && value ? value : undefined;
}

function listField(node, name) {
  const value = field(node, name);
  return Array.isArray(value) ? value : [];
}

const stringList = (node, name) =>
  listField(node, name).filter((item) => typeof item === "string" && item);

// The capabilities of a list, sorted. Undefined when the field is left out,
// which means something else than an empty list.
function capabilityList(node, name) {
  const value = field(node, name);
  if (!Array.isArray(value)) {
    return undefined;
  }
  return sortedUnique(value.map((item) => item?.tag).filter(Boolean));
}

const sortedUnique = (values) => [...new Set(values)].sort();

const isPackageName = (name) =>
  typeof name === "string" &&
  name.length <= 128 &&
  /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(name);

function rootValue(text, tag) {
  const { value, doc } = parseBloodData(text);
  if (value?.tag !== tag) {
    throw new Error(`Expected a ${tag} value`);
  }
  return { node: value, description: docDescription(doc) };
}

// The first paragraph of a `///` comment.
function docDescription(doc) {
  const end = doc.indexOf("");
  const text = (end === -1 ? doc : doc.slice(0, end)).join(" ").trim();
  return text.slice(0, MAX_DESCRIPTION_LENGTH) || undefined;
}

function parseDependencySource(node) {
  const source = field(node, "source");
  switch (source?.tag) {
    case "Blood":
      return { kind: "blood", url: BLOOD_REPOSITORY };
    case "Path":
      return { kind: "path", path: textField(source, "path") };
    case "Git":
      return {
        kind: "git",
        url: textField(source, "url"),
        rev: textField(source, "rev"),
        tag: textField(source, "tag"),
        branch: textField(source, "branch"),
        version: textField(source, "version"),
        path: textField(source, "path"),
      };
    default:
      return { kind: "workspace" };
  }
}

const parseDependencyList = (node, name) =>
  listField(node, name)
    .filter((dep) => isPackageName(textField(dep, "name")))
    .map((dep) => ({
      name: textField(dep, "name"),
      source: parseDependencySource(dep),
      caps: capabilityList(dep, "caps"),
      allowFfi: field(dep, "allow_ffi") === true,
      allowCallbacks: stringList(dep, "allow_callbacks"),
    }));

const parseGrants = (node) =>
  listField(node, "grants")
    .map((grant) => ({
      via: stringList(grant, "via"),
      caps: capabilityList(grant, "caps") || [],
      allowFfi: field(grant, "allow_ffi") === true,
    }))
    .filter((grant) => grant.via.length && grant.via.every(isPackageName));

// The sections of an `Ffi` value. `common` applies to every platform.
const LINK_SECTIONS = ["common", "macos", "linux", "windows"];

// Whether a directory is inside the package or in a system tree, the only
// places Blood lets a flag name. Any other path could name the build host.
function isFlagDirectory(dir) {
  if (!/^[A-Za-z0-9_+./-]+$/.test(dir) || dir.split("/").includes("..")) {
    return false;
  }
  return (
    !dir.startsWith("/") ||
    /^\/(?:usr\/(?:local\/)?|opt\/homebrew\/)(?:include|lib)(?:\/|$)/.test(dir)
  );
}

// A macro definition. The value of a macro is free text that can hold a
// secret, so only a plain number is kept.
function macroFlag(flag) {
  const equals = flag.indexOf("=");
  if (equals === -1) {
    return flag;
  }
  const name = flag.slice(2, equals);
  const isPlainNumber =
    /^(?:0[xX][0-9A-Fa-f]{1,8}|\d{1,10}(?:\.\d{1,5}){0,3})$/;
  return isPlainNumber.test(flag.slice(equals + 1)) && !isCredentialName(name)
    ? flag
    : `-D${name}=[redacted]`;
}

const isCredentialName = (name) =>
  isCredentialKeyName(name) ||
  /pass|pwd|secret|token|credential|auth|pin|salt/i.test(name);

/**
 * The compiler flags of the kinds Blood accepts, in the order written, which
 * matters to a compiler. Blood refuses to build with flags of other kinds, such
 * as `@file` or `-I` of an arbitrary directory, so those are left out.
 */
function safeCompilerFlags(flags) {
  return flags
    .filter((flag) => {
      if (flag.startsWith("-I")) {
        return isFlagDirectory(flag.slice(2));
      }
      return /^-(?:std=|[ODUWfgw]|pthread$)[A-Za-z0-9_+.=-]*$/.test(flag);
    })
    .map((flag) => (flag.startsWith("-D") ? macroFlag(flag) : flag))
    .filter((flag) => !hasInlineCredential(flag));
}

// The linker flags Blood accepts, under the same rule.
function safeLinkerFlags(flags) {
  return flags.filter((flag) => {
    if (hasInlineCredential(flag)) {
      return false;
    }
    if (flag.startsWith("-L")) {
      return isFlagDirectory(flag.slice(2));
    }
    if (flag.startsWith("-Wl,-rpath,")) {
      const dir = flag.slice("-Wl,-rpath,".length);
      return (
        /^@(?:loader_path|executable_path|rpath)(?:\/[A-Za-z0-9_+.-]+)*$/.test(
          dir,
        ) ||
        (dir.startsWith("/") && isFlagDirectory(dir))
      );
    }
    return (
      ["-pthread", "--export-memory", "--allow-undefined"].includes(flag) ||
      flag === "-Wl,/SUBSYSTEM:WINDOWS" ||
      /^-Wl,\/DELAYLOAD:[A-Za-z0-9_+.-]+\.dll$/i.test(flag)
    );
  });
}

// What a package reaches through FFI, over its common and per-OS sections.
function parseFfi(node) {
  const ffi = field(node, "ffi");
  if (!ffi?.fields) {
    return undefined;
  }
  const links = LINK_SECTIONS.map((section) => field(ffi, section));
  const collect = (name) =>
    sortedUnique(links.flatMap((link) => stringList(link, name)));
  return {
    symbols: sortedUnique(stringList(ffi, "symbols")),
    // `optional=name` is linked only where the library is installed.
    libs: sortedUnique(
      collect("libs").map((lib) => lib.replace(/^optional=/, "")),
    ),
    frameworks: collect("frameworks"),
    sourceCount: collect("c_sources").length,
    flags: LINK_SECTIONS.map((section, index) => ({
      section,
      compiler: safeCompilerFlags(stringList(links[index], "c_flags")),
      linker: safeLinkerFlags(stringList(links[index], "ld_flags")),
    })).filter(({ compiler, linker }) => compiler.length || linker.length),
  };
}

/**
 * Parse the content of a `package.blood` file.
 *
 * `caps` and `testCaps` are undefined when the manifest leaves them out: such
 * a package has no declared ceiling, while `caps: []` allows nothing.
 *
 * @param {string} text Content of the file
 * @returns {object} The manifest
 * @throws {Error} When the text is not a `Package` with a valid name
 */
export function parseBloodPackage(text) {
  const { node, description } = rootValue(text, "Package");
  const name = textField(node, "name");
  if (!isPackageName(name)) {
    throw new Error("Expected a package name");
  }
  const windows = field(node, "windows");
  return {
    name,
    version: textField(node, "version"),
    description: textField(windows, "description") || description,
    publisher: textField(windows, "company"),
    entry: textField(node, "entry"),
    trust: field(node, "trust")?.tag,
    toolchain: textField(node, "toolchain"),
    caps: capabilityList(node, "caps"),
    testCaps: capabilityList(node, "test_caps"),
    ffi: parseFfi(node),
    deps: parseDependencyList(node, "deps"),
    testDeps: parseDependencyList(node, "test_deps"),
    grants: parseGrants(node),
  };
}

/**
 * Parse the content of a `workspace.blood` file.
 *
 * @param {string} text Content of the file
 * @returns {{ members: string[], toolchain?: string, description?: string, grants: object[] }}
 * The workspace
 * @throws {Error} When the text is not a `Workspace`
 */
export function parseBloodWorkspace(text) {
  const { node, description } = rootValue(text, "Workspace");
  return {
    members: stringList(node, "members"),
    toolchain: textField(node, "toolchain"),
    description,
    grants: parseGrants(node),
  };
}

/**
 * Parse the content of a Blood `package.lock` file.
 *
 * @param {string} text Content of the file
 * @returns {object[]} The locked dependencies
 * @throws {Error} When the text is not a `Lock`
 */
export function parseBloodLock(text) {
  const { node } = rootValue(text, "Lock");
  return listField(node, "deps")
    .filter((dep) => isPackageName(textField(dep, "name")))
    .map((dep) => {
      const revision = textField(dep, "commit") || textField(dep, "rev");
      const digest = /^blake3:([0-9a-f]{64})$/.exec(
        textField(dep, "hash") || "",
      );
      return {
        name: textField(dep, "name"),
        url: textField(dep, "url"),
        declaredVersion: textField(dep, "version"),
        ref: textField(dep, "ref"),
        commit: isCommit(revision) ? revision : undefined,
        blake3: digest?.[1],
        path: textField(dep, "path"),
        deps: stringList(dep, "deps"),
        testOnly: field(dep, "test_only") === true,
        // A fetched package holds only what it was granted, so an absent
        // list grants nothing.
        caps: capabilityList(dep, "caps") || [],
        allowFfi: field(dep, "allow_ffi") === true,
        allowCallbacks: stringList(dep, "allow_callbacks"),
      };
    });
}

const isCommit = (revision) =>
  /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(revision || "");

// `refs/tags/v1.2.0`, `v1.2.0` and `1.2.0` all name the version 1.2.0.
function tagVersion(tag) {
  const name = tag?.replace(/^refs\/tags\//, "");
  return name && /^v\d/.test(name) ? name.slice(1) : name || undefined;
}

const lockTagVersion = (locked) =>
  locked.ref?.startsWith("refs/tags/") ? tagVersion(locked.ref) : undefined;

// The remote repository a dependency names, without credentials. A local
// path or `file://` URL gives none, so a host path stays out of the BOM.
function remoteRepository(url) {
  if (!url) {
    return undefined;
  }
  const scp = /^git@([^/:\s]+):([^\s]+)$/.exec(url);
  return nixRemoteRepository(scp ? `ssh://git@${scp[1]}/${scp[2]}` : url)?.url;
}

/**
 * Whether a workspace's `members` list covers a directory: by its own path,
 * by `*` or `<dir>/*` for direct children, or by `**` or `<dir>/**` for every
 * descendant. Wildcards do not match hidden directories.
 *
 * @param {string[]} members Entries of `Workspace.members`
 * @param {string} dir Directory relative to the workspace, with `/` separators
 * @returns {boolean} true when the directory is a member
 */
export function isBloodWorkspaceMember(members, dir) {
  return members.some((member) => {
    const wildcard = /(?:^|\/)(\*\*?)$/.exec(member)?.[1];
    if (!wildcard) {
      return posix.join(member, ".") === dir;
    }
    const parent = posix.join(member.slice(0, -wildcard.length), ".");
    let rest = dir;
    if (parent !== ".") {
      if (!dir.startsWith(`${parent}/`)) {
        return false;
      }
      rest = dir.slice(parent.length + 1);
    }
    const segments = rest.split("/");
    return (
      (wildcard === "**" || segments.length === 1) &&
      segments.every((segment) => segment && !segment.startsWith("."))
    );
  });
}

function readBloodFile(filePath, maxBytes, scanRoot, parse) {
  if (!isScanFile(filePath, scanRoot)) {
    return undefined;
  }
  try {
    if (statSync(filePath).size > maxBytes) {
      throw new Error("The file is too large");
    }
    return parse(readFileSync(filePath, "utf-8"));
  } catch (error) {
    reportMessage(
      "CDX1112",
      { file: filePath },
      { ecosystem: "blood", subject: filePath },
    );
    printToolOutput(undefined, error);
    return undefined;
  }
}

const property = (name, value) => ({ name, value });
const capabilityText = (caps) => (caps.length ? caps.join(",") : "none");

const identityEvidence = (value, confidence) => ({
  identity: {
    field: "purl",
    confidence,
    methods: [{ technique: "manifest-analysis", confidence, value }],
  },
});

// Fill in the purl and bom-ref of a component.
function identify(component, qualifiers, subpath) {
  const purl = tryBuildPurl({
    type: "generic",
    name: component.name,
    version: component.version || undefined,
    qualifiers: qualifiers || undefined,
    subpath: subpath || undefined,
  });
  if (purl) {
    component.purl = purl;
    component["bom-ref"] = decodeURIComponent(purl);
  } else {
    component["bom-ref"] =
      `${component.type}:${component.name}:${component.version || "latest"}`;
  }
  return component;
}

// A component for a package fetched from a Git repository.
function fetchedComponent(name, version, url, revision, path, srcFile, sure) {
  const repository = remoteRepository(url);
  const component = {
    name,
    ...(version ? { version } : {}),
    type: "library",
    scope: "required",
    properties: [
      property("internal:SrcFile", srcFile),
      property("cdx:purl:proposedType", "blood"),
    ],
    evidence: identityEvidence(srcFile, sure ? 1 : 0.5),
  };
  if (repository) {
    component.repository = { url: repository };
  }
  const locator = repository
    ? `git+${repository}${revision ? `@${revision}` : ""}`
    : undefined;
  return identify(component, locator && { vcs_url: locator }, path);
}

/**
 * The version of a locked package. The `version` in package.lock is what the
 * package's manifest declares, and it stays at the default 0.1.0 for almost
 * every package, whatever the release. The tag says which release it is. The
 * lock leaves the tag out of a sibling that a fetched package brings in, so a
 * package without one takes the tag another entry gives for the same commit
 * of the repository.
 * Without any tag the commit is the version.
 */
function lockedVersion(locked, tagsByCommit) {
  const own = lockTagVersion(locked);
  if (own) {
    return own;
  }
  const shared = tagsByCommit.get(`${locked.url} ${locked.commit}`);
  return shared?.size === 1
    ? [...shared][0]
    : locked.commit || locked.declaredVersion;
}

function lockedComponents(lockedDeps, lockFile) {
  const tagsByCommit = new Map();
  for (const locked of lockedDeps) {
    const version = lockTagVersion(locked);
    if (version && locked.commit) {
      const key = `${locked.url} ${locked.commit}`;
      tagsByCommit.set(key, (tagsByCommit.get(key) || new Set()).add(version));
    }
  }
  const components = new Map();
  for (const locked of lockedDeps) {
    const component = fetchedComponent(
      locked.name,
      lockedVersion(locked, tagsByCommit),
      locked.url,
      locked.commit,
      locked.path,
      lockFile,
      true,
    );
    if (locked.blake3) {
      component.hashes = [{ alg: "BLAKE3", content: locked.blake3 }];
    }
    const { properties } = component;
    if (locked.declaredVersion) {
      properties.push(
        property("cdx:blood:declaredVersion", locked.declaredVersion),
      );
    }
    if (locked.commit) {
      properties.push(property("cdx:blood:commit", locked.commit));
    }
    if (locked.ref) {
      properties.push(property("cdx:blood:gitRef", locked.ref));
    }
    if (locked.testOnly) {
      component.scope = "optional";
      properties.push(property("cdx:blood:testOnly", "true"));
    }
    addAuthority(component, locked);
    components.set(locked.name, component);
  }
  return components;
}

// What the project lets a dependency do.
function addAuthority(component, { caps, allowFfi, allowCallbacks }) {
  if (caps) {
    component.properties.push(
      property("cdx:blood:grantedCaps", capabilityText(caps)),
    );
  }
  if (allowFfi) {
    component.properties.push(property("cdx:blood:allowFfi", "true"));
  }
  if (allowCallbacks.length) {
    component.properties.push(
      property("cdx:blood:allowCallbacks", allowCallbacks.join(",")),
    );
  }
}

// A component for a dependency that only the manifest names.
function declaredComponent(dep, toolchain, srcFile) {
  const { source } = dep;
  let version;
  let revision;
  if (source.kind === "blood") {
    version = toolchain;
    revision = toolchain && `v${toolchain}`;
  } else if (source.kind === "git") {
    version = tagVersion(source.tag) || source.version || source.rev;
    revision = source.rev || source.tag || source.branch;
  }
  const component = fetchedComponent(
    dep.name,
    version,
    source.url,
    revision,
    source.kind === "git" ? source.path : undefined,
    srcFile,
    false,
  );
  addAuthority(component, dep);
  return component;
}

function packageComponent(pkg, workspaceFile) {
  const { manifest } = pkg;
  const component = {
    name: manifest.name,
    ...(manifest.version ? { version: manifest.version } : {}),
    type: manifest.entry ? "application" : "library",
    description: manifest.description
      ? sanitizeBomText(manifest.description)
      : `Blood package: ${manifest.name}`,
    ...(manifest.publisher
      ? { publisher: sanitizeBomText(manifest.publisher) }
      : {}),
    properties: [
      property("internal:SrcFile", pkg.file),
      property("cdx:purl:proposedType", "blood"),
      property(
        "cdx:blood:caps",
        manifest.caps ? capabilityText(manifest.caps) : "undeclared",
      ),
    ],
  };
  const { properties } = component;
  if (manifest.testCaps) {
    properties.push(
      property("cdx:blood:testCaps", capabilityText(manifest.testCaps)),
    );
  }
  for (const name of ["entry", "trust", "toolchain"]) {
    if (manifest[name]) {
      properties.push(property(`cdx:blood:${name}`, manifest[name]));
    }
  }
  if (manifest.ffi) {
    const { symbols, libs, frameworks, sourceCount } = manifest.ffi;
    properties.push(property("cdx:blood:ffi", "true"));
    if (symbols.length) {
      properties.push(property("cdx:blood:ffiSymbols", symbols.join(",")));
    }
    if (libs.length) {
      properties.push(property("cdx:blood:nativeLibs", libs.join(",")));
    }
    if (frameworks.length) {
      properties.push(
        property("cdx:blood:nativeFrameworks", frameworks.join(",")),
      );
    }
    if (sourceCount) {
      properties.push(
        property("cdx:blood:nativeSourceCount", `${sourceCount}`),
      );
    }
  }
  if (workspaceFile) {
    properties.push(property("cdx:blood:workspaceMember", "true"));
  }
  return identify(component, undefined, pkg.dir === "." ? "" : pkg.dir);
}

/**
 * A formulation component for the native build settings of one package: the
 * flags Blood hands to clang and to the linker, by platform. They say how the
 * package is built rather than what it contains.
 */
function nativeBuildComponent({ dir, manifest }) {
  const source = posix.join(dir, "package.blood");
  const properties = [
    property("internal:SrcFile", source),
    property("cdx:build:tool", "blood"),
  ];
  for (const { section, compiler, linker } of manifest.ffi.flags) {
    if (compiler.length) {
      properties.push(
        property(`cdx:blood:compilerFlags:${section}`, compiler.join(" ")),
      );
    }
    if (linker.length) {
      properties.push(
        property(`cdx:blood:linkerFlags:${section}`, linker.join(" ")),
      );
    }
  }
  return {
    type: "data",
    name: manifest.name,
    ...(manifest.version ? { version: manifest.version } : {}),
    description: `Native build settings of the Blood package ${manifest.name}`,
    "bom-ref": `blood-native-build:${source}`,
    properties,
  };
}

// The compiler, which also provides the standard library linked into every
// program. Only a pin or the tag of the official packages tells its version.
function toolchainComponent(version, origin, srcFile) {
  const component = fetchedComponent(
    "blood",
    version,
    BLOOD_REPOSITORY,
    `v${version}`,
    undefined,
    srcFile,
    origin === "pinned",
  );
  component.type = "application";
  component.description = "Blood compiler and standard library";
  component.properties.push(property("cdx:blood:toolchainSource", origin));
  return component;
}

const isVersion = (version) => /^\d+\.\d+\.\d+$/.test(version || "");

/**
 * Group the packages of a scan into projects: a workspace with its members, or
 * a package on its own. Each has one package.lock, in its own directory.
 */
function groupProjects(packageFiles, workspaceFiles, scanRoot) {
  const directoryOf = (file) =>
    relative(scanRoot, dirname(resolve(file))).replaceAll("\\", "/") || ".";
  const projects = new Map();
  for (const file of workspaceFiles) {
    const workspace = readBloodFile(
      file,
      MAX_MANIFEST_BYTES,
      scanRoot,
      parseBloodWorkspace,
    );
    if (workspace) {
      const dir = directoryOf(file);
      projects.set(dir, { dir, file, workspace, packages: [] });
    }
  }
  const workspaces = [...projects.values()].sort(
    (a, b) => b.dir.length - a.dir.length,
  );
  for (const file of packageFiles) {
    const manifest = readBloodFile(
      file,
      MAX_MANIFEST_BYTES,
      scanRoot,
      parseBloodPackage,
    );
    if (!manifest) {
      continue;
    }
    const dir = directoryOf(file);
    const owner = workspaces.find((project) => {
      const inside = posix.relative(project.dir, dir) || ".";
      return (
        inside === "." ||
        (!inside.startsWith("../") &&
          inside !== ".." &&
          isBloodWorkspaceMember(project.workspace.members, inside))
      );
    });
    const pkg = { dir, file, manifest };
    if (owner) {
      owner.packages.push(pkg);
    } else {
      projects.set(dir, { dir, file, packages: [pkg] });
    }
  }
  return [...projects.values()].sort((a, b) =>
    a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0,
  );
}

// The compiler version a project uses, when its files tell.
function projectToolchain(project, locked) {
  const pin =
    project.workspace?.toolchain ||
    project.packages.find((pkg) => pkg.dir === project.dir)?.manifest.toolchain;
  if (isVersion(pin)) {
    return { version: pin, origin: "pinned", file: project.file };
  }
  const official = new Set(
    project.packages
      .flatMap(({ manifest }) => [...manifest.deps, ...manifest.testDeps])
      .filter((dep) => dep.source.kind === "blood")
      .map((dep) => dep.name),
  );
  const versions = new Set(
    locked
      .filter((dep) => official.has(dep.name))
      .map(lockTagVersion)
      .filter(isVersion),
  );
  return versions.size === 1
    ? { version: [...versions][0], origin: "lockfile", file: project.lockFile }
    : undefined;
}

function resolveProject(project, scanRoot, scannedByName, memberGrants) {
  const lockFile = join(scanRoot, project.dir, "package.lock");
  const locked =
    readBloodFile(lockFile, MAX_LOCK_BYTES, scanRoot, parseBloodLock) || [];
  project.lockFile = lockFile;
  const fetched = lockedComponents(locked, lockFile);
  const toolchain = projectToolchain(project, locked);
  const compiler =
    toolchain &&
    toolchainComponent(toolchain.version, toolchain.origin, toolchain.file);

  const edges = new Map();
  const connect = (from, to) => {
    if (!edges.has(from)) {
      edges.set(from, new Set());
    }
    if (to && to !== from) {
      edges.get(from).add(to);
    }
  };

  const members = project.packages;
  const memberByName = new Map(members.map((m) => [m.manifest.name, m]));
  const memberByDir = new Map(members.map((m) => [m.dir, m]));
  const runtimeNames = new Set();
  const testNames = new Set();

  for (const member of members) {
    const ref = member.component["bom-ref"];
    connect(ref, compiler?.["bom-ref"]);
    const { deps, testDeps } = member.manifest;
    for (const dep of [...deps, ...testDeps]) {
      const { kind, path } = dep.source;
      if (kind === "workspace" && dep.name === "std") {
        continue; // part of the toolchain
      }
      if (kind === "workspace" || kind === "path") {
        // A harness that is copied into a workspace before it is built names
        // packages found elsewhere in the scan.
        const elsewhere = scannedByName.get(dep.name);
        const target =
          (path && memberByDir.get(posix.join(member.dir, path, "."))) ||
          memberByName.get(dep.name) ||
          (elsewhere?.length === 1 ? elsewhere[0] : undefined);
        if (target) {
          connect(ref, target.component["bom-ref"]);
          if (dep.caps) {
            memberGrants.set(target, [
              ...(memberGrants.get(target) || []),
              ...dep.caps,
            ]);
          }
          continue;
        }
      }
      if (!fetched.has(dep.name)) {
        fetched.set(
          dep.name,
          declaredComponent(dep, toolchain?.version, member.file),
        );
        if (testDeps.includes(dep)) {
          fetched.get(dep.name).scope = "optional";
        }
      } else if (deps.includes(dep)) {
        fetched.get(dep.name).scope = "required";
      }
      (deps.includes(dep) ? runtimeNames : testNames).add(dep.name);
      connect(ref, fetched.get(dep.name)["bom-ref"]);
    }
  }
  for (const { name, deps } of locked) {
    const ref = fetched.get(name)["bom-ref"];
    connect(ref);
    for (const dep of deps) {
      connect(ref, fetched.get(dep)?.["bom-ref"]);
    }
  }

  // Only the root manifest approves what a transitive dependency asks for.
  const grants =
    project.workspace?.grants ||
    members.find((member) => member.dir === project.dir)?.manifest.grants ||
    [];
  for (const [name, component] of fetched) {
    const approvals = grants
      .filter((grant) => grant.via.at(-1) === name)
      .map((grant) => grant.via.join(">"));
    if (approvals.length) {
      component.properties.push(
        property("cdx:blood:grantVia", sortedUnique(approvals).join(",")),
      );
    }
    component.properties.push(
      property(
        "cdx:blood:dependency",
        runtimeNames.has(name)
          ? "direct"
          : testNames.has(name)
            ? "direct-test"
            : "transitive",
      ),
    );
    connect(component["bom-ref"]);
  }
  if (compiler) {
    connect(compiler["bom-ref"]);
  }
  return {
    pkgList: [...fetched.values(), ...(compiler ? [compiler] : [])],
    edges,
  };
}

/**
 * Read the Blood projects of a directory into components and a dependency
 * graph.
 *
 * The package or workspace in the scanned directory itself is the parent
 * component. Every other package is one of its sub-components, since it is
 * part of what is scanned rather than something fetched for it.
 *
 * @param {string[]} packageFiles Paths of the `package.blood` files
 * @param {string[]} workspaceFiles Paths of the `workspace.blood` files
 * @param {string} scanRoot Directory being scanned
 * @param {boolean} [rootOnly] Leave out projects below the scanned directory
 * @returns {{ pkgList: object[], dependencies: object[], parentComponent: object, formulationList: object[] }}
 * Fetched components, the dependency graph, the parent component, which is
 * empty when no manifest could be read, and the native build settings for the
 * formulation section
 */
export function resolveBloodProjects(
  packageFiles,
  workspaceFiles,
  scanRoot,
  rootOnly = false,
) {
  const root = resolve(scanRoot);
  const projects = groupProjects(packageFiles, workspaceFiles, root).filter(
    (project) => !rootOnly || project.dir === ".",
  );
  if (!projects.length) {
    return {
      pkgList: [],
      dependencies: [],
      parentComponent: {},
      formulationList: [],
    };
  }
  const members = projects.flatMap((project) => project.packages);
  const scannedByName = new Map();
  for (const project of projects) {
    for (const pkg of project.packages) {
      pkg.component = packageComponent(pkg, project.workspace);
      const { name } = pkg.manifest;
      scannedByName.set(name, [...(scannedByName.get(name) || []), pkg]);
    }
  }
  // Capabilities that the scanned packages grant each other, by package
  const memberGrants = new Map();
  const resolved = projects.map((project) =>
    resolveProject(project, root, scannedByName, memberGrants),
  );
  for (const [target, caps] of memberGrants) {
    target.component.properties.push(
      property("cdx:blood:grantedCaps", capabilityText(sortedUnique(caps))),
    );
  }
  const main =
    members.find((member) => member.dir === ".") ||
    (projects.length === 1 && !projects[0].workspace ? members[0] : undefined);
  const workspace = projects.find((project) => project.workspace);
  const parentComponent =
    main?.component ||
    identify({
      name: basename(root) || "app",
      type: "application",
      description:
        (workspace?.dir === "." &&
          workspace.workspace.description &&
          sanitizeBomText(workspace.workspace.description)) ||
        "Blood workspace",
      properties: [
        property("internal:SrcFile", (workspace || projects[0]).file),
        property("cdx:purl:proposedType", "blood"),
      ],
    });
  parentComponent.type = "application";
  const rootWorkspace = projects.find((project) => project.dir === ".");
  if (rootWorkspace?.workspace?.toolchain) {
    parentComponent.properties.push(
      property("cdx:blood:toolchain", rootWorkspace.workspace.toolchain),
    );
  }

  const parentRef = parentComponent["bom-ref"];
  const subComponents = members
    .filter((member) => member !== main)
    .map((member) => member.component);
  const edges = new Map([
    [parentRef, new Set(subComponents.map((c) => c["bom-ref"]))],
  ]);
  for (const project of resolved) {
    for (const [ref, targets] of project.edges) {
      const known = edges.get(ref) || new Set();
      for (const target of targets) {
        known.add(target);
      }
      edges.set(ref, known);
    }
  }
  if (subComponents.length) {
    parentComponent.components = subComponents;
  }
  return {
    pkgList: resolved.flatMap((project) => project.pkgList),
    dependencies: [...edges].map(([ref, targets]) => ({
      ref,
      dependsOn: [...targets].sort(),
    })),
    parentComponent,
    formulationList: members
      .filter(({ manifest }) => manifest.ffi?.flags.length)
      .map(nativeBuildComponent),
  };
}
