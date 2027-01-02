import "../core/directoryOrder.js";

import { readdirSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { build, Purl } from "@cdxgen/cdx-purl";
import { globSync } from "glob";

// utils.js does not import rubyutils.js, so importing from it here is safe and
// does not introduce a cyclic dependency.
import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { readRegularTextFile } from "../core/boundedFile.js";
import { shouldFetchLicense } from "../core/env.js";
import {
  getAllFiles,
  safeExistsSync,
  safeSpawnSync,
  safeStatSync,
} from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { dirNameStr, isWin } from "../core/paths.js";
import { mergeDependencies } from "../inventory/depsUtils.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
  recordPolicyDegradationFromError,
} from "../inventory/fetchBatch.js";
import { mayRequest } from "../inventory/lookupGate.js";
import { genericPurl } from "../inventory/purl.js";
import { isGemSegment } from "../inventory/registrySegments.js";
import {
  createRubyRuntimeComponent,
  defaultGemInstall,
  parseRubyVersion,
} from "../inventory/rubyBuildInfo.js";
import { getSpdxListedLicenseId } from "../inventory/spdxExpression.js";
import { isValidIdnEmail } from "../parsers/email.js";

// Modules of gems whose name does not lead to them, or that define more than
// one. The keys are gem names.
const RUBY_KNOWN_MODULES = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ruby-known-modules.json"), "utf-8"),
);

// `Gem::Platform#to_s` is `[cpu, os, os_version].compact.join("-")`, which
// Bundler writes as a `-` separated suffix to the version in the `specs:`
// section of Gemfile.lock. Examples of the suffix: `x86_64-linux`,
// `x86_64-linux-musl`, `aarch64-linux-gnu`, `arm64-darwin`, `x64-mingw-ucrt`,
// `x86-mswin32-60`, `universal-darwin-20`, `java`, `universal-java-11`.
// The cpu is an open token, so there is no exhaustive list to match against.
// The os component, however, comes from a fixed table in `Gem::Platform`.
const RUBY_PLATFORM_OSES = new Set([
  "aix",
  "cygwin",
  "dalvik",
  "darwin",
  "dotnet",
  "freebsd",
  "java",
  "jruby",
  "linux",
  "macruby",
  "mingw",
  "mingw32",
  "mswin32",
  "mswin64",
  "netbsdelf",
  "openbsd",
  "ruby",
  "solaris",
  "wasi",
]);

/**
 * Is the given string a `Gem::Platform` such as `x86_64-linux` or `java`?
 * The cpu component is an open token in RubyGems, so we validate by looking
 * for a known os name in any position.
 *
 * Note that `truffleruby` is deliberately absent from the os table.
 * `Gem::Platform.new("truffleruby").to_s` is `"unknown"`: TruffleRuby reports a
 * conventional local platform such as `x86_64-linux`, and reuses plain ruby
 * gems via an allowlist rather than through a platform of its own. So
 * `truffleruby` never appears as a platform suffix.
 *
 * @param {string} value Candidate platform string
 * @returns {boolean} true if the value looks like a gem platform
 */
export function isRubyPlatform(value) {
  if (!value?.length) {
    return false;
  }
  return value.split("-").some((segment) => RUBY_PLATFORM_OSES.has(segment));
}

/**
 * Normalize a gem platform the way `Gem::Platform` does.
 *
 * The only alias that matters for a lockfile or a gemspec is `jruby`, which
 * `Gem::Platform` maps to the os `java`, so `Gem::Platform.new("jruby").to_s`
 * is `"java"`. Normalizing keeps a JRuby gem from being reported under two
 * different purls depending on which spelling the source used.
 *
 * @param {string | undefined} platform Platform to normalize
 * @returns {string | undefined} Normalized platform
 */
export function normalizeGemPlatform(platform) {
  if (!platform?.length) {
    return platform;
  }
  return platform === "jruby" ? "java" : platform;
}

/**
 * Split a gem version string into its version and optional native platform.
 *
 * Bundler writes native gems as `name (version-platform)`, for example
 * `google-protobuf (3.25.1-x86_64-linux)`. This mirrors how Bundler itself
 * parses the lockfile: its `NAME_VERSION` regex captures the version as
 * `([^-]*)` followed by an optional `-(.*)` platform, i.e. it splits at the
 * *first* hyphen. That is unambiguous because `Gem::Version` rewrites any `-`
 * to `.pre.` on construction, so a canonical version string, which is what
 * Bundler writes to the lockfile, never contains a hyphen.
 *
 * @param {string | undefined} version Version that may include a platform suffix
 * @returns {{version: (string | undefined), platform: (string | undefined)}} Version and platform
 */
export function splitRubyVersionPlatform(version) {
  if (!version?.length) {
    return { version, platform: undefined };
  }
  const hyphenIndex = version.indexOf("-");
  // A leading hyphen, or nothing after it, is not a platform suffix
  if (hyphenIndex < 1 || hyphenIndex === version.length - 1) {
    return { version, platform: undefined };
  }
  return {
    version: version.slice(0, hyphenIndex),
    platform: version.slice(hyphenIndex + 1),
  };
}

/**
 * Simplify the ruby version by removing platform suffixes
 *
 * @param {string} version Version to simplify
 * @returns {string} Simplified version
 */
export function simplifyRubyVersion(version) {
  return splitRubyVersionPlatform(version).version;
}

/**
 * Construct a gem purl. Per the purl specification, the native platform is
 * represented with the `platform` qualifier and not as part of the version.
 * `ruby` is the implied default platform, so it is left out.
 *
 * @param {string} name Gem name
 * @param {string | undefined} version Gem version without any platform suffix
 * @param {string | undefined} platform Gem platform such as `x86_64-linux`
 * @returns {string} purl string
 */
export function toGemPurl(name, version, platform) {
  const gemPlatform = normalizeGemPlatform(platform);
  return build({
    type: "gem",
    namespace: "" || null,
    name: name,
    version: version || null,
    qualifiers:
      gemPlatform && gemPlatform !== "ruby"
        ? { platform: gemPlatform }
        : null || null,
  });
}

// Well known `Gem::Specification#metadata` keys, mapped to the CycloneDX
// external reference types. See
// https://guides.rubygems.org/specification-reference/#metadata
const GEM_METADATA_REFERENCE_TYPES = {
  bug_tracker_uri: "issue-tracker",
  changelog_uri: "release-notes",
  documentation_uri: "documentation",
  funding_uri: "other",
  homepage_uri: "website",
  mailing_list_uri: "mailing-list",
  source_code_uri: "vcs",
  wiki_uri: "documentation",
};

/**
 * Parse a ruby array literal as found in a gemspec, such as
 * `["ext/nokogiri/extconf.rb".freeze]` or `%w[a b]`.
 *
 * @param {string} value Ruby array literal
 * @returns {Array<string>} Parsed entries
 */
function parseGemspecArray(value) {
  if (!value) {
    return [];
  }
  return value
    .replaceAll(".freeze", "")
    .replace(/^%w?[[(]/, "")
    .replace(/^\[/, "")
    .replace(/[\])].*$/, "")
    .split(",")
    .map((s) => s.trim().replace(/["']/g, ""))
    .filter((s) => s.length);
}

/**
 * The text after the last occurrence of a marker, or the text itself when the
 * marker is absent. Plain string searches keep this linear on long lines.
 *
 * @param {string} text Text to cut
 * @param {string} marker Marker to look for
 * @returns {string} Text after the last marker
 */
function afterLast(text, marker) {
  const index = text.lastIndexOf(marker);
  return index === -1 ? text : text.slice(index + marker.length);
}

/**
 * The text before the first occurrence of a marker, or the text itself when
 * the marker is absent.
 *
 * @param {string} text Text to cut
 * @param {string} marker Marker to look for
 * @returns {string} Text before the first marker
 */
function beforeFirst(text, marker) {
  const index = text.indexOf(marker);
  return index === -1 ? text : text.slice(0, index);
}

/**
 * Parse a `Gem::Requirement` literal as found in a gemspec, such as
 * `Gem::Requirement.new([">= 2.2".freeze, "< 4.0".freeze])` or
 * `Gem::Requirement.new(">= 3.0".freeze)`.
 *
 * @param {string} value Requirement literal
 * @returns {string | undefined} Comma separated requirement string
 */
function parseGemRequirement(value) {
  if (!value) {
    return undefined;
  }
  const inner = value.includes("Gem::Requirement.new")
    ? beforeFirst(afterLast(value, "Gem::Requirement.new("), ")")
    : value;
  const parts = beforeFirst(
    inner.replaceAll(".freeze", "").replace(/^\[/, ""),
    "]",
  )
    .split(",")
    .map((s) => s.trim().replace(/["';]/g, ""))
    .filter((s) => s.length && s !== "nil");
  return parts.length ? parts.join(", ") : undefined;
}

// Closing delimiters of the bracketing Ruby percent literals, such as `%q{}`.
// Any other punctuation closes itself, as in `%q|...|`.
const RUBY_CLOSING_DELIMITERS = { "(": ")", "[": "]", "{": "}", "<": ">" };

// Longest heredoc or multi-line array a gemspec assignment is followed across
const GEMSPEC_MAX_CONTINUATION_LINES = 200;

// Most characters the interpolations of one gemspec string may add to it
const GEMSPEC_MAX_INTERPOLATION_GROWTH = 16 * 1024;

// Largest version file a gemspec's version constant is resolved from
const GEMSPEC_MAX_VERSION_FILE_BYTES = 64 * 1024;

// Most version files looked up for one gemspec. A gemspec requires one or two,
// so the work stays bounded however many require lines it repeats.
const GEMSPEC_MAX_VERSION_FILES = 8;

/**
 * Tells whether the source that follows a literal ends the statement, so the
 * literal is the whole value: nothing, a `.freeze`, a comment, or an `if` /
 * `unless` modifier. Anything else, such as `+ suffix`, makes the value an
 * expression that cannot be read statically.
 *
 * @param {string} rest Source after the literal
 * @returns {boolean} true when the literal is the complete value
 */
function endsRubyStatement(rest) {
  let tail = rest.trim();
  while (tail.startsWith(".freeze")) {
    tail = tail.slice(".freeze".length).trim();
  }
  return (
    !tail.length ||
    tail.startsWith("#") ||
    tail.startsWith(";") ||
    tail.startsWith("if ") ||
    tail.startsWith("unless ")
  );
}

/**
 * Read the Ruby string literal at the start of `text`: a double or single
 * quoted string, or a `%q`/`%Q`/`%` percent literal. Escaped delimiters and
 * backslashes are unescaped; every other escape sequence is kept as written.
 * An interpolation such as `#{spec.name}` is kept verbatim, including any
 * quotes inside it.
 *
 * @param {string} text Source starting with the literal
 * @returns {{value: string, interpolated: boolean, complete: boolean, rest: string} | undefined}
 *   The literal's value, whether it holds an interpolation, whether it was
 *   closed within `text`, and the source after it. Undefined when `text` does
 *   not start with a string literal.
 */
export function readRubyStringLiteral(text) {
  if (!text?.length) {
    return undefined;
  }
  let opener;
  let interpolates;
  let start;
  if (text[0] === '"' || text[0] === "'") {
    opener = text[0];
    interpolates = opener === '"';
    start = 1;
  } else if (text[0] === "%") {
    const kind = text[1] === "q" || text[1] === "Q" ? text[1] : "";
    opener = text[1 + kind.length];
    // `%w` and `%i` arrays, or a `%` that is the modulo operator
    if (!opener || /[\w\s]/.test(opener)) {
      return undefined;
    }
    interpolates = kind !== "q";
    start = 2 + kind.length;
  } else {
    return undefined;
  }
  const closer = RUBY_CLOSING_DELIMITERS[opener] || opener;
  let depth = 0;
  let value = "";
  let interpolated = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && i + 1 < text.length) {
      const next = text[i + 1];
      value += [opener, closer, "\\"].includes(next) ? next : `${ch}${next}`;
      i++;
      continue;
    }
    if (interpolates && ch === "#" && text[i + 1] === "{") {
      const end = text.indexOf("}", i + 2);
      if (end < 0) {
        value += text.slice(i);
        break;
      }
      value += text.slice(i, end + 1);
      interpolated = true;
      i = end;
      continue;
    }
    if (ch === closer && depth === 0) {
      return {
        value,
        interpolated,
        complete: true,
        rest: text.slice(i + 1),
      };
    }
    if (closer !== opener) {
      if (ch === opener) {
        depth++;
      } else if (ch === closer) {
        depth--;
      }
    }
    value += ch;
  }
  return { value, interpolated, complete: false, rest: "" };
}

/**
 * Read a Ruby list of strings as written for `authors`, `email`, or `licenses`:
 * an array of string literals, a `%w[]` word array, or a single string. Array
 * elements that are not string literals, such as constants, are skipped.
 *
 * @param {string} text Source of the value
 * @returns {{values: string[], complete: boolean} | undefined} The strings,
 *   and whether the array was closed within `text`. Undefined when the value
 *   is an expression that cannot be read statically.
 */
export function readRubyStringList(text) {
  const source = text?.trim();
  if (!source?.length) {
    return undefined;
  }
  if (/^%[wW][^\w\s]/.test(source)) {
    const closer = RUBY_CLOSING_DELIMITERS[source[2]] || source[2];
    const end = source.indexOf(closer, 3);
    const words = source.slice(3, end < 0 ? undefined : end);
    return {
      values: words.split(" ").filter((word) => word.length),
      complete: end >= 0,
    };
  }
  if (source.startsWith("[")) {
    const values = [];
    let rest = source.slice(1).trim();
    while (rest.length) {
      if (rest.startsWith("]")) {
        return { values, complete: true };
      }
      const literal = readRubyStringLiteral(rest);
      if (literal) {
        if (!literal.complete) {
          return { values, complete: false };
        }
        if (!literal.interpolated && literal.value.trim().length) {
          values.push(literal.value.trim());
        }
        rest = literal.rest.trim();
        while (rest.startsWith(".freeze")) {
          rest = rest.slice(".freeze".length).trim();
        }
      } else {
        // Skip an element that is not a string literal, up to whichever of
        // the comma and the closing bracket comes first
        const stop = rest.search(/[,\]]/);
        if (stop < 0) {
          return { values, complete: false };
        }
        if (rest[stop] === "]") {
          return { values, complete: true };
        }
        rest = rest.slice(stop);
      }
      if (rest.startsWith(",")) {
        rest = rest.slice(1).trim();
      }
    }
    return { values, complete: false };
  }
  const literal = readRubyStringLiteral(source);
  if (
    !literal?.complete ||
    literal.interpolated ||
    !endsRubyStatement(literal.rest)
  ) {
    return undefined;
  }
  return {
    values: literal.value
      .split(",")
      .map((value) => value.trim())
      .filter((value) => value.length),
    complete: true,
  };
}

/**
 * Find the value assigned to a gemspec attribute on a line, such as the
 * `"1.0".freeze` of `s.version = "1.0".freeze`.
 *
 * @param {string} line Whitespace-normalized gemspec line
 * @param {string} attribute Attribute name, such as `version`
 * @returns {string | undefined} Source of the assigned value
 */
function readGemspecAssignment(line, attribute) {
  const target = `.${attribute}`;
  let idx = line.indexOf(target);
  while (idx >= 0) {
    const after = line.slice(idx + target.length).trimStart();
    // `.version =` but neither `.versions`, `.version ==`, nor `.version =>`
    if (
      after.startsWith("=") &&
      !["=", "~", ">"].includes(after[1]) &&
      !/\w/.test(line[idx + target.length] || "")
    ) {
      return after.slice(1).trim();
    }
    idx = line.indexOf(target, idx + target.length);
  }
  return undefined;
}

/**
 * Read the heredoc terminator of a value such as `<<~DESC` or `<<-'EOS'.strip`.
 *
 * @param {string} value Source of an assigned value
 * @returns {string | undefined} The terminator, or undefined for any other value
 */
function readHeredocTerminator(value) {
  if (!value.startsWith("<<")) {
    return undefined;
  }
  let rest = value.slice(2);
  if (rest[0] === "~" || rest[0] === "-") {
    rest = rest.slice(1);
  }
  const quote = rest[0] === '"' || rest[0] === "'" ? rest[0] : "";
  rest = rest.slice(quote.length);
  let terminator = "";
  while (
    terminator.length < rest.length &&
    /\w/.test(rest[terminator.length])
  ) {
    terminator += rest[terminator.length];
  }
  return /^[A-Za-z_]\w*$/.test(terminator) ? terminator : undefined;
}

/**
 * Change in the nesting depth of hash braces on a line. Braces inside string
 * literals, including the ones of a `#{...}` interpolation, are not counted.
 *
 * @param {string} line Gemspec line
 * @returns {number} Opened minus closed braces
 */
function hashBraceDelta(line) {
  let delta = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "#" && line[i + 1] !== "{") {
      // A comment
      break;
    }
    if (ch === '"' || ch === "'") {
      const literal = readRubyStringLiteral(line.slice(i));
      if (!literal?.complete) {
        break;
      }
      i = line.length - literal.rest.length - 1;
      continue;
    }
    if (ch === "{") {
      delta++;
    } else if (ch === "}") {
      delta--;
    }
  }
  return delta;
}

/**
 * Expand the interpolations of a gemspec string that refer to the gem's own
 * fields, such as `#{spec.name}` and `#{spec.version}`. Gems routinely build
 * their changelog and documentation URIs this way.
 *
 * @param {string} value String value with interpolations
 * @param {string | undefined} specVar Block variable of `Gem::Specification.new`
 * @param {Object<string, string | undefined>} fields Known gem fields by name
 * @returns {string} The value with every resolvable interpolation expanded
 */
function expandGemspecInterpolation(value, specVar, fields) {
  // Every token may repeat a field of any length, and a field such as
  // `homepage` may itself be expanded, so the growth is bounded
  let budget = GEMSPEC_MAX_INTERPOLATION_GROWTH;
  return value.replace(/#\{([^{}]*)\}/g, (token, expression) => {
    const [receiver, field, ...extra] = expression.trim().split(".");
    if (
      extra.length ||
      !(specVar ? receiver === specVar : /^\w+$/.test(receiver)) ||
      !Object.hasOwn(fields, field) ||
      !fields[field]
    ) {
      return token;
    }
    const growth = fields[field].length - token.length;
    // A token left in place marks the value as unresolved for the callers
    if (growth > budget) {
      return token;
    }
    budget -= growth;
    return fields[field];
  });
}

/**
 * Tells whether a string is usable as a RubyGems version.
 *
 * @param {string | undefined} version Candidate version
 * @returns {boolean} true for values such as `0.8.1` or `2.0.0.rc1`
 */
function looksLikeGemVersion(version) {
  return !!version && /^\d[\w.+-]*$/.test(version);
}

/**
 * Collect the local file a gemspec `require` line loads, when the file looks
 * like the one defining the gem version, such as `lib/<gem>/version.rb`.
 *
 * Supported forms are `require "<gem>/version"`, `require_relative
 * "lib/<gem>/version"`, and `require File.expand_path("../lib/<gem>/version",
 * __FILE__)` or its `__dir__` variant.
 *
 * @param {string} line Whitespace-normalized gemspec line
 * @param {string} gemspecFile Path of the gemspec
 * @returns {string[]} Candidate file paths, most likely first
 */
function gemspecVersionRequireCandidates(line, gemspecFile) {
  const keyword = ["require_relative", "require"].find(
    (akeyword) =>
      line.startsWith(`${akeyword} `) || line.startsWith(`${akeyword}(`),
  );
  if (!keyword) {
    return [];
  }
  let argument = line.slice(keyword.length).trim();
  if (argument.startsWith("(")) {
    argument = argument.slice(1).trim();
  }
  const baseDir = dirname(gemspecFile);
  let requirePath;
  let candidates;
  const direct = readRubyStringLiteral(argument);
  if (direct?.complete && !direct.interpolated) {
    requirePath = direct.value;
    candidates =
      keyword === "require_relative"
        ? [join(baseDir, requirePath)]
        : [join(baseDir, "lib", requirePath), join(baseDir, requirePath)];
  } else if (argument.startsWith("File.expand_path(")) {
    const expanded = readRubyStringLiteral(
      argument.slice("File.expand_path(".length).trim(),
    );
    if (!expanded?.complete || expanded.interpolated) {
      return [];
    }
    requirePath = expanded.value;
    const anchor = expanded.rest.replace(/^\s*,\s*/, "");
    // `File.expand_path(path, __FILE__)` resolves against the gemspec itself,
    // so its leading `..` steps out of the file name, not the directory
    if (anchor.startsWith("__FILE__")) {
      candidates = [join(gemspecFile, requirePath)];
    } else if (
      anchor.startsWith("__dir__") ||
      anchor.startsWith("File.dirname(__FILE__)")
    ) {
      candidates = [join(baseDir, requirePath)];
    } else {
      return [];
    }
  } else {
    return [];
  }
  if (!/version$/i.test(basename(requirePath).replace(/\.rb$/, ""))) {
    return [];
  }
  return candidates.map((candidate) =>
    candidate.endsWith(".rb") ? candidate : `${candidate}.rb`,
  );
}

/**
 * Resolve a version constant such as `OpenTelemetry::Instrumentation::VERSION`
 * from the version file the gemspec requires. Only regular files inside the
 * gemspec directory are read, each within a size cap, and only a plain string
 * assignment to the constant is accepted.
 *
 * @param {string} gemspecFile Path of the gemspec
 * @param {Iterable<string>} candidates Version files the gemspec requires
 * @param {string} constantName Last segment of the constant, such as `VERSION`
 * @returns {string | undefined} Resolved version
 */
function resolveGemVersionConstant(gemspecFile, candidates, constantName) {
  const root = resolve(dirname(gemspecFile));
  for (const candidate of candidates) {
    const relativePath = relative(root, resolve(candidate));
    if (
      !relativePath.length ||
      relativePath.split(sep)[0] === ".." ||
      isAbsolute(relativePath) ||
      !safeExistsSync(candidate)
    ) {
      continue;
    }
    // The name is checked above, the file itself here: a `version.rb` that is
    // a link out of the gem, a FIFO, a device or oversized is not read.
    const content = readRegularTextFile(
      resolve(candidate),
      GEMSPEC_MAX_VERSION_FILE_BYTES,
      root,
    );
    if (typeof content !== "string") {
      continue;
    }
    for (const aline of content.split("\n")) {
      const trimmed = aline.trim();
      if (!trimmed.startsWith(constantName)) {
        continue;
      }
      const after = trimmed.slice(constantName.length).trimStart();
      if (!after.startsWith("=") || after[1] === "=") {
        continue;
      }
      const literal = readRubyStringLiteral(after.slice(1).trim());
      if (
        literal?.complete &&
        !literal.interpolated &&
        endsRubyStatement(literal.rest) &&
        looksLikeGemVersion(literal.value)
      ) {
        return literal.value;
      }
    }
  }
  return undefined;
}

// Digest algorithms Bundler may record in the CHECKSUMS section, mapped to the
// CycloneDX hash algorithm names.
const GEM_CHECKSUM_ALGOS = {
  sha1: "SHA-1",
  sha256: "SHA-256",
  sha512: "SHA-512",
};

/**
 * Parse a single line from the `CHECKSUMS` section of a Gemfile.lock. Bundler
 * 2.5 onwards writes `name (version[-platform]) algo=digest[,algo=digest]`,
 * where the `name (version[-platform])` token is identical to the one used in
 * the `specs:` section. The digest is lowercase hex. An entry may carry no
 * checksum at all when Bundler could not obtain one.
 *
 * @param {string} line Trimmed line from the CHECKSUMS section
 * @returns {{lockName: string, hashes: Array<object>} | undefined} Lock name and CycloneDX hashes
 */
export function parseGemChecksumLine(line) {
  const match = line?.match(/^(\S+) \(([^)]+)\)(?:\s+(\S+))?$/);
  if (!match) {
    return undefined;
  }
  const [, name, version, checksums] = match;
  const hashes = [];
  for (const achecksum of (checksums || "").split(",")) {
    const [algo, digest] = achecksum.split("=");
    const alg = GEM_CHECKSUM_ALGOS[algo?.toLowerCase()];
    // Bundler always writes hex, but guard against anything else
    if (alg && /^[0-9a-f]+$/.test(digest || "")) {
      hashes.push({ alg, content: digest });
    }
  }
  if (!hashes.length) {
    return undefined;
  }
  return { lockName: `${name} (${version})`, hashes };
}

/**
 * Default location of Bundler's compact index cache. This is the protocol
 * Bundler itself uses to resolve, so any gem the developer has ever installed
 * has a cached `info/<gem>` file here.
 *
 * @returns {string} Path to the compact index cache directory
 */
export function getCompactIndexCacheDir() {
  return (
    readEnvironmentVariable("CDXGEN_COMPACT_INDEX_CACHE_DIR") ||
    join(
      readEnvironmentVariable("BUNDLE_USER_CACHE") ||
        join(homedir(), ".bundle", "cache"),
      "compact_index",
    )
  );
}

/**
 * Parse the contents of a Bundler compact index `info/<gem>` file. Each line
 * describes one release:
 *
 *   `VERSION[-PLATFORM] <deps>|checksum:<sha256>,ruby:<req>,rubygems:<req>,...`
 *
 * This is the cheapest source of gem metadata available: a single local file
 * carries the sha256, the runtime dependencies and the required ruby and
 * rubygems versions for every release of a gem.
 *
 * @param {string} infoData Contents of an info file
 * @returns {object} Map of `version[-platform]` to release metadata
 */
export function parseCompactIndexInfo(infoData) {
  const releases = {};
  if (!infoData) {
    return releases;
  }
  for (const aline of infoData.split("\n")) {
    const line = aline.trim();
    if (!line.length || line === "---") {
      continue;
    }
    const pipeIndex = line.lastIndexOf("|");
    const spec = (pipeIndex > -1 ? line.slice(0, pipeIndex) : line).trim();
    const fullVersion = spec.split(" ")[0];
    if (!fullVersion?.length) {
      continue;
    }
    const release = {};
    if (pipeIndex > -1) {
      for (const requirement of line.slice(pipeIndex + 1).split(",")) {
        const separator = requirement.indexOf(":");
        if (separator < 1) {
          continue;
        }
        release[requirement.slice(0, separator)] = requirement
          .slice(separator + 1)
          .trim();
      }
    }
    releases[fullVersion] = release;
  }
  return releases;
}

/**
 * Parse a `.bundle/config` file. Bundler writes a small YAML document of
 * `BUNDLE_<SETTING>: "value"` pairs. Two settings matter for an SBOM:
 * `BUNDLE_PATH`, which tells us where the gems actually live, and
 * `BUNDLE_WITHOUT`, which tells us that some groups were never installed and
 * that the SBOM is therefore incomplete by construction.
 *
 * @param {string} configFile Path to a .bundle/config file
 * @returns {object} Map of setting name to value
 */
export function parseBundleConfig(configFile) {
  const settings = {};
  if (!configFile || !safeExistsSync(configFile)) {
    return settings;
  }
  let configData;
  try {
    configData = readFileSync(configFile, { encoding: "utf-8" });
  } catch (_err) {
    return settings;
  }
  for (const aline of configData.split("\n")) {
    const line = aline.trim();
    if (!line.length || line.startsWith("#") || line.startsWith("---")) {
      continue;
    }
    const separator = line.indexOf(":");
    if (separator < 1) {
      continue;
    }
    const key = line.slice(0, separator).trim();
    if (!key.startsWith("BUNDLE_")) {
      continue;
    }
    settings[key] = line
      .slice(separator + 1)
      .trim()
      .replace(/^["']|["']$/g, "");
  }
  return settings;
}

/**
 * Enrich gem components from the caches present on the machine, without making
 * any network calls. Two sources are consulted:
 *
 * 1. Bundler's compact index cache, for the sha256 and the required ruby and
 *    rubygems versions of the exact release, including native variants.
 * 2. The installed gemspecs under `GEM_HOME/specifications`, for licenses,
 *    description, project URIs and the native extension list.
 *
 * Because this only reads files it also works in dry-run mode, where the
 * registry lookups performed by `getRubyGemsMetadata` are blocked.
 *
 * @param {Array} pkgList List of gem components to enrich in place
 * @param {object} options Options
 * @param {string} options.gemHome GEM_HOME to read installed gemspecs from
 * @param {string} options.compactIndexCacheDir Bundler compact index cache directory
 * @param {object} [options.localCache] An object the caller creates once and
 *   passes to every call that reads the same gem home and compact index cache,
 *   such as one call per lockfile of a scan. The directory listings and the
 *   parsed files are kept in it, so each is read once instead of once per call.
 * @returns {Promise<Array>} The enriched package list
 */
export async function enrichGemsFromLocalCache(pkgList, options = {}) {
  if (!pkgList?.length) {
    return pkgList;
  }
  const compactIndexCacheDir =
    options.compactIndexCacheDir || getCompactIndexCacheDir();
  const gemHome = options.gemHome;
  // Without a cache from the caller, nothing outlives this call
  const localCache = options.localCache || {};
  // A gem may be cached under several remotes. The cache lays out one
  // `<host>.<port>.<hash>/info/<gem>` directory per remote, so a shallow listing
  // of the remotes is enough to build the candidate paths for a given gem. That
  // is far cheaper than walking every cached info file.
  if (!localCache.infoDirs) {
    localCache.infoDirs = [];
    if (safeExistsSync(compactIndexCacheDir)) {
      try {
        localCache.infoDirs = readdirSync(compactIndexCacheDir, {
          withFileTypes: true,
        })
          .filter((anentry) => anentry.isDirectory())
          .map((anentry) => join(compactIndexCacheDir, anentry.name, "info"))
          .filter((adir) => safeExistsSync(adir));
      } catch (_err) {
        // pass
      }
    }
  }
  const infoDirs = localCache.infoDirs;
  // Installed gemspecs are named `<name>-<version>[-<platform>].gemspec`
  if (!localCache.gemspecsByFullName) {
    localCache.gemspecsByFullName = {};
    if (gemHome && safeExistsSync(gemHome)) {
      for (const gemspecFile of getAllFiles(
        gemHome,
        "**/specifications/**/*.gemspec",
        { noIgnore: true },
      )) {
        localCache.gemspecsByFullName[
          basename(gemspecFile).replace(".gemspec", "")
        ] = gemspecFile;
      }
    }
  }
  const gemspecsByFullName = localCache.gemspecsByFullName;
  if (!infoDirs.length && !Object.keys(gemspecsByFullName).length) {
    return pkgList;
  }
  localCache.releases = localCache.releases || {};
  const releasesCache = localCache.releases;
  // The component each installed gemspec was parsed into, by its real path
  localCache.installed = localCache.installed || new Map();
  const installedCache = localCache.installed;
  localCache.gemspecKeys = localCache.gemspecKeys || new Map();
  const gemspecKeys = localCache.gemspecKeys;
  for (const p of pkgList) {
    if (!p.name || !p.version) {
      continue;
    }
    const platform = p.purl
      ? Purl.parse(p.purl).qualifiers?.platform
      : undefined;
    const fullVersion = platform ? `${p.version}-${platform}` : p.version;
    const fullName = `${p.name}-${fullVersion}`;
    // 1. Compact index cache
    if (!releasesCache[p.name]) {
      releasesCache[p.name] = {};
      // The name comes from the scanned lockfile. One with a path in it, such
      // as ../../dev/zero, would lead out of the cache.
      const isFileName = basename(p.name) === p.name;
      for (const infoDir of isFileName ? infoDirs : []) {
        const infoFile = join(infoDir, p.name);
        if (!safeStatSync(infoFile)?.isFile()) {
          continue;
        }
        try {
          Object.assign(
            releasesCache[p.name],
            parseCompactIndexInfo(
              readFileSync(infoFile, { encoding: "utf-8" }),
            ),
          );
        } catch (_err) {
          // pass
        }
      }
    }
    const release = releasesCache[p.name]?.[fullVersion];
    if (release) {
      if (release.checksum && !p.hashes?.length && !p._integrity) {
        p._integrity = `sha256-${release.checksum}`;
      }
      p.properties = p.properties || [];
      for (const [key, propName] of [
        ["ruby", "cdx:gem:rubyVersionSpecifiers"],
        ["rubygems", "cdx:gem:rubygemsVersionSpecifiers"],
      ]) {
        // Compact index joins alternative requirements with `&`
        const value = release[key]?.replaceAll("&", ", ");
        if (
          value?.length &&
          value !== ">= 0" &&
          !p.properties.some((prop) => prop.name === propName)
        ) {
          p.properties.push({ name: propName, value });
        }
      }
    }
    // 2. Installed gemspec
    const gemspecFile = gemspecsByFullName[fullName];
    if (gemspecFile) {
      // Links to one gemspec under several names are one file to parse
      let gemspecKey = gemspecKeys.get(gemspecFile);
      if (gemspecKey === undefined) {
        try {
          gemspecKey = realpathSync(gemspecFile);
        } catch (_err) {
          // an unreadable path is parsed under the name it was found by
          gemspecKey = gemspecFile;
        }
        gemspecKeys.set(gemspecFile, gemspecKey);
      }
      if (!installedCache.has(gemspecKey)) {
        let installedPkgs = [];
        try {
          installedPkgs = await parseGemspecData(
            readFileSync(gemspecFile, { encoding: "utf-8" }),
            gemspecFile,
            // The gemspec is read only for the fields it holds; the registry
            // round the caller is about to make answers the rest.
            { noFetch: true },
          );
        } catch (_err) {
          // pass
        }
        installedCache.set(gemspecKey, installedPkgs?.[0]);
      }
      // The parsed gemspec may be kept for a later call, so the objects taken
      // over below are copied: no two components share an author, a reference
      // or a property
      const installed = installedCache.get(gemspecKey);
      // Names and platforms may contain hyphens, so one file name can be read
      // as several gems. The gemspec RubyGems installs states the name and the
      // version of its gem, and only that gem takes its fields.
      if (installed?.name === p.name && installed.version === p.version) {
        if (!p.description?.length && installed.description?.length) {
          p.description = installed.description;
        }
        // The installed gemspec is the only offline source of the gem's
        // authors, which the registry lookups cannot supply in dry-run mode
        if (!p.authors?.length && installed.authors?.length) {
          p.authors = installed.authors.map((anauthor) => ({ ...anauthor }));
        }
        if (!p.license && installed.licenses?.length) {
          // parseGemspecData returns the CycloneDX license shape, but the
          // license of an unfinished component is a plain list of names
          const licenseNames = installed.licenses
            .map((alicense) => alicense?.license?.name || alicense?.license?.id)
            .filter((aname) => aname?.length);
          if (licenseNames.length) {
            p.license = licenseNames;
          }
        }
        if (installed.externalReferences?.length) {
          p.externalReferences = p.externalReferences || [];
          for (const aref of installed.externalReferences) {
            if (
              !p.externalReferences.some(
                (existing) =>
                  existing.type === aref.type && existing.url === aref.url,
              )
            ) {
              p.externalReferences.push({ ...aref });
            }
          }
        }
        p.properties = p.properties || [];
        for (const prop of installed.properties || []) {
          if (
            prop.name.startsWith("cdx:gem:") &&
            !p.properties.some((existing) => existing.name === prop.name)
          ) {
            p.properties.push({ ...prop });
          }
        }
      }
    }
  }
  return pkgList;
}

/**
 * Apply a RubyGems API metadata payload to a component. Shared by the single
 * version lookup and the bulk versions lookup.
 *
 * @param {object} p Component to enrich in place
 * @param {object} body Metadata payload for one gem version
 */
function applyGemMetadata(p, body) {
  if (!body) {
    return;
  }
  p.properties = p.properties || [];
  const hasProperty = (name) => p.properties.some((prop) => prop.name === name);
  const addProperty = (name, value) => {
    if (value !== undefined && value !== null && !hasProperty(name)) {
      p.properties.push({ name, value: `${value}` });
    }
  };
  // The registry fills only what the lockfile, the gemspec and the caches on
  // this machine left open, so a local answer survives the round.
  if (!p.description?.length && (body.description || body.summary)) {
    p.description = body.description || body.summary;
  }
  if (body.licenses && !p.license) {
    p.license = body.licenses;
  }
  if (body.metadata) {
    if (body.metadata.source_code_uri && !p.repository) {
      p.repository = { url: body.metadata.source_code_uri };
      if (
        body.homepage_uri &&
        body.homepage_uri !== body.metadata.source_code_uri &&
        !p.homepage
      ) {
        p.homepage = { url: body.homepage_uri };
      }
    }
    if (body.metadata.bug_tracker_uri) {
      p.bugs = { url: body.metadata.bug_tracker_uri };
    }
    // Whether the gem requires MFA to publish is a supply chain signal
    if (body.metadata.rubygems_mfa_required) {
      addProperty("cdx:gem:mfaRequired", body.metadata.rubygems_mfa_required);
    }
  }
  // The well known project URIs are reported at the top level by the v1 gems
  // and v2 versions endpoints, and inside `metadata` by the versions listing.
  p.externalReferences = p.externalReferences || [];
  for (const [key, refType] of Object.entries(GEM_METADATA_REFERENCE_TYPES)) {
    const url = body[key] || body.metadata?.[key];
    if (
      url?.length &&
      !p.externalReferences.some(
        (aref) => aref.type === refType && aref.url === url,
      )
    ) {
      p.externalReferences.push({ type: refType, url, comment: key });
    }
  }
  // The .gem tarball is the distribution artifact for the component
  if (body.gem_uri?.length) {
    if (
      !p.externalReferences.some(
        (aref) => aref.type === "distribution" && aref.url === body.gem_uri,
      )
    ) {
      p.externalReferences.push({ type: "distribution", url: body.gem_uri });
    }
    addProperty("cdx:gem:gemUri", body.gem_uri);
  }
  if (!p.externalReferences.length) {
    p.externalReferences = undefined;
  }
  if (body.sha && !p._integrity && !p.hashes?.length) {
    p._integrity = `sha256-${body.sha}`;
  }
  // RubyGems reports the authors as a comma separated string. It is split into
  // the `authors` array CycloneDX expects, so a gemspec sighting that already
  // resolved the authors with their email addresses keeps the richer value.
  if (typeof body.authors === "string" && !p.authors?.length) {
    const names = body.authors
      .split(",")
      .map((name) => name.trim())
      .filter((name) => name.length);
    if (names.length) {
      p.authors = names.map((name) => ({ name }));
    }
  }
  // `ruby_version` is the `required_ruby_version` requirement. Note that the
  // sibling `rubygems_version` field is the version of RubyGems that packaged
  // the gem, not a requirement, so it is deliberately not recorded as one.
  if (body.ruby_version?.length && body.ruby_version !== ">= 0") {
    addProperty("cdx:gem:rubyVersionSpecifiers", body.ruby_version);
  }
  if (body.yanked) {
    addProperty("cdx:gem:yanked", body.yanked);
  }
  if (body.prerelease) {
    addProperty("cdx:gem:prerelease", body.prerelease);
  }
  // Use the latest version if none specified
  if (!p.version) {
    p.version = body.number;
  }
}

/**
 * The platform of a gem component, taken from the purl qualifier. `ruby` is the
 * implied default that the RubyGems API reports for a pure ruby gem.
 *
 * @param {object} p Component
 * @returns {string} Platform such as `x86_64-linux`, or `ruby`
 */
function gemComponentPlatform(p) {
  if (!p?.purl) {
    return "ruby";
  }
  try {
    return Purl.parse(p.purl).qualifiers?.platform || "ruby";
  } catch (_err) {
    return "ruby";
  }
}

/**
 * The URL for a single gem's direct lookup, or `undefined` when the component
 * lacks the minimum fields. Shared by the batch prefetch and the per-package
 * fallback so the two cannot construct different URLs.
 *
 * @param {object} p Component with `name`, optional `version`, and purl.
 * @param {string} v2Url Base url of the v2 rubygems endpoint.
 * @param {string} v1Url Base url of the v1 gems endpoint.
 * @returns {string|undefined}
 */
function gemDirectUrl(p, v2Url, v1Url) {
  if (!p?.name) {
    return undefined;
  }
  // The name and the version are lockfile text, and the URL is theirs to
  // extend, so a lookup is made only for a name that is one path segment.
  const version = p.version ? simplifyRubyVersion(p.version) : undefined;
  if (!isGemSegment(p.name) || (version && !isGemSegment(version))) {
    return undefined;
  }
  const platform = gemComponentPlatform(p);
  const platformQuery =
    platform && platform !== "ruby"
      ? `?platform=${encodeURIComponent(platform)}`
      : "";
  return p.version
    ? `${v2Url}${p.name}/versions/${version}.json${platformQuery}`
    : `${v1Url}${p.name}.json`;
}

/**
 * Method to query rubygems api for gems details
 *
 * A gem that ships several native builds appears in the BOM once per platform.
 * Rather than making one request per variant, the versions listing endpoint is
 * used to fetch every version and platform of such a gem in a single request.
 *
 * @param {Array} pkgList List of packages with metadata
 */
export async function getRubyGemsMetadata(pkgList) {
  // The endpoints are joined by plain concatenation, so an override without
  // the trailing slash must not turn into a malformed URL
  const withTrailingSlash = (url) =>
    url?.length ? (url.endsWith("/") ? url : `${url}/`) : undefined;
  const RUBYGEMS_V2_URL =
    withTrailingSlash(readEnvironmentVariable("RUBYGEMS_V2_URL")) ||
    "https://rubygems.org/api/v2/rubygems/";
  const RUBYGEMS_V1_URL =
    withTrailingSlash(readEnvironmentVariable("RUBYGEMS_V1_URL")) ||
    "https://rubygems.org/api/v1/gems/";
  const RUBYGEMS_V1_VERSIONS_URL =
    withTrailingSlash(readEnvironmentVariable("RUBYGEMS_V1_VERSIONS_URL")) ||
    "https://rubygems.org/api/v1/versions/";
  const rdepList = [];
  // GEM_HOST_API_KEY is the credential of one gem server, while each endpoint
  // is overridden on its own and otherwise defaults to rubygems.org. The key
  // therefore goes only to the server the operator named: the origins of the
  // overridden endpoints or, when none is overridden, rubygems.org. An endpoint
  // left at its default beside an override is queried anonymously.
  const gemHostApiKey = readEnvironmentVariable("GEM_HOST_API_KEY");
  const urlOrigin = (url) => (URL.canParse(url) ? new URL(url).origin : "null");
  const overriddenEndpoints = [
    "RUBYGEMS_V2_URL",
    "RUBYGEMS_V1_URL",
    "RUBYGEMS_V1_VERSIONS_URL",
  ]
    .map((name) => readEnvironmentVariable(name))
    .filter((url) => url?.length);
  const gemHostApiKeyOrigins = new Set(
    (overriddenEndpoints.length
      ? overriddenEndpoints
      : [RUBYGEMS_V2_URL, RUBYGEMS_V1_URL, RUBYGEMS_V1_VERSIONS_URL]
    )
      .map(urlOrigin)
      .filter((origin) => origin !== "null"),
  );
  const apiOptionsFor = (url) =>
    gemHostApiKey && gemHostApiKeyOrigins.has(urlOrigin(url))
      ? { responseType: "json", headers: { Authorization: gemHostApiKey } }
      : { responseType: "json" };
  // Group the components by gem name so that the multi platform gems can be
  // resolved with a single request each.
  const pkgsByName = {};
  for (const p of pkgList) {
    if (!pkgsByName[p.name]) {
      pkgsByName[p.name] = [];
    }
    pkgsByName[p.name].push(p);
  }

  // Gems whose name must not reach the endpoints they would be asked at keep
  // what the lockfile and the local caches say.
  const identifierOf = (p) => ({
    type: "gem",
    name: p.name,
    purl: p.purl,
    properties: p.properties,
  });
  const suppressed = new Set();
  for (const [name, pkgs] of Object.entries(pkgsByName)) {
    const listing =
      pkgs.filter((p) => p.version).length > 1 && isGemSegment(name)
        ? [`${RUBYGEMS_V1_VERSIONS_URL}${name}.json`]
        : [];
    for (const p of pkgs) {
      const direct = gemDirectUrl(p, RUBYGEMS_V2_URL, RUBYGEMS_V1_URL);
      const urls = direct ? [...listing, direct] : listing;
      if (urls.length && !mayRequest(urls, [identifierOf(p)])) {
        suppressed.add(name);
      }
    }
  }

  // Collect every URL the loop below is going to need — the per-name versions
  // listing for multi-variant gems, and the per-package direct lookup for
  // everything else — and hand them to one batched round. The derivation in
  // applyGemMetadata is unchanged; only where the body comes from differs.
  const batchRequests = [];
  if (prefetchEnabled()) {
    const seenUrls = new Set();
    const addBatchUrl = (url, p) => {
      if (url && !seenUrls.has(url)) {
        seenUrls.add(url);
        const { headers } = apiOptionsFor(url);
        batchRequests.push({
          url,
          authRealm: headers ? "gem-auth" : undefined,
          headers,
          identifier: identifierOf(p),
        });
      }
    };
    for (const [name, pkgs] of Object.entries(pkgsByName)) {
      if (suppressed.has(name)) {
        continue;
      }
      const versionedPkgs = pkgs.filter((p) => p.version);
      if (versionedPkgs.length > 1 && isGemSegment(name)) {
        // The listing answers every versioned variant of this gem in one
        // request. A direct URL is asked for only an entry the listing does
        // not answer, so it is not prefetched here: the serial path below
        // requests one when the listing misses.
        addBatchUrl(`${RUBYGEMS_V1_VERSIONS_URL}${name}.json`, pkgs[0]);
        for (const p of pkgs) {
          if (!p.version) {
            addBatchUrl(gemDirectUrl(p, RUBYGEMS_V2_URL, RUBYGEMS_V1_URL), p);
          }
        }
        continue;
      }
      for (const p of pkgs) {
        addBatchUrl(gemDirectUrl(p, RUBYGEMS_V2_URL, RUBYGEMS_V1_URL), p);
      }
    }
  }
  const prefetched = await prefetchJson(batchRequests);

  for (const [name, pkgs] of Object.entries(pkgsByName)) {
    if (suppressed.has(name)) {
      rdepList.push(...pkgs);
      continue;
    }
    // The versions listing only helps when there are several versioned
    // components to satisfy from the one response.
    const versionedPkgs = pkgs.filter((p) => p.version);
    if (versionedPkgs.length > 1 && isGemSegment(name)) {
      try {
        const versionsUrl = `${RUBYGEMS_V1_VERSIONS_URL}${name}.json`;
        let versions;
        const prefetchedEntry = prefetched.get(versionsUrl);
        if (prefetchedEntry?.ok) {
          versions = prefetchedEntry.body;
        } else {
          if (DEBUG_MODE) {
            console.log(
              `Querying rubygems.org for all ${versionedPkgs.length} variants of ${name}`,
            );
          }
          const res =
            prefetchedResponse(prefetched, versionsUrl) ||
            (await gatedGet(versionsUrl, {
              ...apiOptionsFor(versionsUrl),
              identifier: identifierOf(pkgs[0]),
            }));
          versions = res.body;
        }
        if (Array.isArray(versions) && versions.length) {
          const remaining = [];
          for (const p of pkgs) {
            const platform = gemComponentPlatform(p);
            const match = versions.find(
              (aversion) =>
                aversion.number === p.version &&
                (aversion.platform || "ruby") === platform,
            );
            if (match) {
              applyGemMetadata(p, match);
              rdepList.push(p);
            } else {
              remaining.push(p);
            }
          }
          // Anything the listing did not cover falls through to a direct lookup
          for (const p of remaining) {
            await enrichGemFromVersionEndpoint(
              p,
              RUBYGEMS_V2_URL,
              RUBYGEMS_V1_URL,
              apiOptionsFor,
              prefetched,
            );
            rdepList.push(p);
          }
          continue;
        }
      } catch (err) {
        recordPolicyDegradationFromError(err);
        if (DEBUG_MODE) {
          console.error(name, err);
        }
      }
    }
    for (const p of pkgs) {
      await enrichGemFromVersionEndpoint(
        p,
        RUBYGEMS_V2_URL,
        RUBYGEMS_V1_URL,
        apiOptionsFor,
        prefetched,
      );
      rdepList.push(p);
    }
  }
  return rdepList;
}

/**
 * Look up a single gem version and enrich the component in place.
 *
 * @param {object} p Component to enrich
 * @param {string} v2Url Base url of the v2 rubygems endpoint
 * @param {string} v1Url Base url of the v1 gems endpoint
 * @param {(url: string) => object} apiOptionsFor Request options for a url
 * @param {Map} [prefetched] Results from a prior prefetchJson round.
 */
async function enrichGemFromVersionEndpoint(
  p,
  v2Url,
  v1Url,
  apiOptionsFor,
  prefetched,
) {
  try {
    if (DEBUG_MODE) {
      console.log(`Querying rubygems.org for ${p.name}`);
    }
    const fullUrl = gemDirectUrl(p, v2Url, v1Url);
    if (!fullUrl) {
      return;
    }
    const res =
      prefetchedResponse(prefetched, fullUrl) ||
      (await gatedGet(fullUrl, {
        ...apiOptionsFor(fullUrl),
        identifier: {
          type: "gem",
          name: p.name,
          purl: p.purl,
          properties: p.properties,
        },
      }));
    let body = res.body;
    if (body?.length) {
      body = body[0];
    }
    applyGemMetadata(p, body);
  } catch (err) {
    recordPolicyDegradationFromError(err);
    if (DEBUG_MODE) {
      console.error(p, err);
    }
  }
}

function _upperFirst(string) {
  return string.slice(0, 1).toUpperCase() + string.slice(1, string.length);
}

/**
 * Utility method to convert a gem package name to a CamelCased module name. Low accuracy.
 *
 * @param name Package name
 */
export function toGemModuleNames(name) {
  const modList = name.split("-").map((s) => {
    return s
      .split("_")
      .map((str) => {
        return _upperFirst(str.split("/").map(_upperFirst).join("/"));
      })
      .join("");
  });
  const moduleNames = [];
  let prefix = "";
  for (const amod of modList) {
    if (amod !== "Ruby") {
      moduleNames.push(`${prefix}${amod}`);
    }
    prefix = prefix?.length ? `${prefix}${amod}::` : `${amod}::`;
    // ruby-prof is RubyProf
    if (prefix === "Ruby::") {
      prefix = "Ruby";
    }
  }
  return moduleNames;
}

/**
 * A constant path or gem name in the spelling the two are compared in: without
 * case and separators, since neither says how the other is written. `aasm`
 * defines `AASM`, and `rack-mini-profiler` defines `Rack::MiniProfiler`.
 *
 * @param {string} name Constant path, gem name or path of a Ruby file
 * @returns {string}
 */
export function comparableConstant(name) {
  return name.replace(/[-_:/]/g, "").toLowerCase();
}

/**
 * The constants a gem is expected to define, judged by its name.
 * Only `known` is certain. The other names are guesses to compare in the
 * spelling of `comparableConstant`.
 *
 * @param {string} gemName Gem name
 * @returns {{known: string[], convention: string[], wrapped: string[]}}
 *   `known` from the table of known modules; `convention` the name in camel
 *   case, `-` read as `::`; `wrapped` the library a `-rails` gem brings to
 *   Rails, such as `Turbo` for `turbo-rails`, which another gem may define
 */
export function gemConventionNames(gemName) {
  const names = { known: [], convention: [], wrapped: [] };
  if (typeof gemName !== "string" || !gemName) {
    return names;
  }
  if (Object.hasOwn(RUBY_KNOWN_MODULES, gemName)) {
    names.known = RUBY_KNOWN_MODULES[gemName];
    return names;
  }
  const guesses = toGemModuleNames(gemName);
  if (guesses.length) {
    names.convention = guesses.slice(-1);
  }
  if (guesses.length > 1 && gemName.endsWith("-rails")) {
    names.wrapped = guesses.slice(-2, -1);
  }
  return names;
}

// Constants of the Ruby interpreter itself. A gem that declares one reopens it.
const RUBY_CORE_CONSTANTS = new Set(
  (
    "ARGF ARGV ArgumentError Array BasicObject Binding Class ClosedQueueError " +
    "Comparable Complex ConditionVariable Data Dir ENV EOFError Encoding " +
    "EncodingError Enumerable Enumerator Errno Exception FalseClass Fiber " +
    "FiberError File FileTest Float FloatDomainError FrozenError GC Hash IO " +
    "IOError IndexError Integer Interrupt Kernel KeyError LoadError " +
    "LocalJumpError Marshal MatchData Math Method Module Mutex NameError " +
    "NilClass NoMatchingPatternError NoMatchingPatternKeyError NoMemoryError " +
    "NoMethodError NotImplementedError Numeric Object ObjectSpace Proc " +
    "Process Queue Ractor Random Range RangeError Rational Refinement Regexp " +
    "RegexpError Ruby RubyVM RuntimeError STDERR STDIN STDOUT ScriptError " +
    "SecurityError Signal SignalException SizedQueue StandardError " +
    "StopIteration String Struct Symbol SyntaxError SystemCallError " +
    "SystemExit SystemStackError TOPLEVEL_BINDING Thread ThreadError " +
    "ThreadGroup Time TracePoint TrueClass TypeError UnboundMethod " +
    "UncaughtThrowError UnicodeNormalize Warning ZeroDivisionError"
  ).split(" "),
);

// Libraries that come with Ruby and are not released as gems
const RUBY_LIBRARY_CONSTANTS = new Set(
  (
    "Addrinfo BasicSocket Coverage Expect Gem IPSocket MakeMakefile Monitor " +
    "MonitorMixin Net PTY RbConfig Ripper Socket SocketError TCPServer " +
    "TCPSocket UDPSocket UNIXServer UNIXSocket"
  ).split(" "),
);

// The default and bundled gems of Ruby that define constants of their own, with
// those constants. `time` is left out: it only adds methods to the core class
// Time, so a use of Time does not show a use of the gem.
const RUBY_RUNTIME_GEMS = new Map(
  Object.entries({
    abbrev: ["Abbrev"],
    base64: ["Base64"],
    benchmark: ["Benchmark"],
    bigdecimal: ["BigDecimal", "BigMath"],
    cgi: ["CGI"],
    csv: ["CSV"],
    date: ["Date", "DateTime"],
    delegate: ["DelegateClass", "Delegator", "SimpleDelegator"],
    did_you_mean: ["DidYouMean"],
    digest: ["Digest"],
    drb: ["DRb", "DRbObject", "DRbUndumped"],
    erb: ["ERB"],
    error_highlight: ["ErrorHighlight"],
    etc: ["Etc"],
    fcntl: ["Fcntl"],
    fiddle: ["Fiddle"],
    fileutils: ["FileUtils"],
    find: ["Find"],
    forwardable: ["Forwardable", "SingleForwardable"],
    getoptlong: ["GetoptLong"],
    ipaddr: ["IPAddr"],
    irb: ["IRB"],
    json: ["JSON"],
    logger: ["Logger"],
    matrix: ["Matrix", "Vector"],
    mutex_m: ["Mutex_m"],
    "net-ftp": ["Net::FTP"],
    "net-http": ["Net::HTTP"],
    "net-imap": ["Net::IMAP"],
    "net-pop": ["Net::POP3"],
    "net-protocol": ["Net::Protocol"],
    "net-smtp": ["Net::SMTP"],
    nkf: ["Kconv", "NKF"],
    observer: ["Observable"],
    "open-uri": ["OpenURI"],
    open3: ["Open3"],
    openssl: ["OpenSSL"],
    optparse: ["OptParse", "OptionParser"],
    ostruct: ["OpenStruct"],
    pathname: ["Pathname"],
    pp: ["PP"],
    prettyprint: ["PrettyPrint"],
    prime: ["Prime"],
    pstore: ["PStore"],
    psych: ["Psych", "YAML"],
    rdoc: ["RDoc"],
    readline: ["Readline"],
    reline: ["Reline"],
    resolv: ["Resolv"],
    rexml: ["REXML"],
    rinda: ["Rinda"],
    rss: ["RSS"],
    securerandom: ["SecureRandom"],
    set: ["Set", "SortedSet"],
    shellwords: ["Shellwords"],
    singleton: ["Singleton"],
    stringio: ["StringIO"],
    strscan: ["StringScanner"],
    syslog: ["Syslog"],
    tempfile: ["Tempfile"],
    timeout: ["Timeout"],
    tsort: ["TSort"],
    uri: ["URI"],
    weakref: ["WeakRef"],
    win32ole: ["WIN32OLE"],
    zlib: ["Zlib"],
  }).flatMap(([gem, constants]) =>
    constants.map((constant) => [constant, gem]),
  ),
);

/**
 * The default or bundled gem of Ruby that defines a constant, such as `date`
 * for `Date::Error`.
 *
 * @param {string} constant Constant path, separated by `::`
 * @returns {string|undefined} Gem name
 */
export function rubyRuntimeGem(constant) {
  const [first, second] = `${constant ?? ""}`.split("::", 2);
  return (
    RUBY_RUNTIME_GEMS.get(first) || RUBY_RUNTIME_GEMS.get(`${first}::${second}`)
  );
}

/**
 * Whether a gem that declares a constant can only be reopening a module of
 * the Ruby runtime. The gem Ruby ships that module as defines it.
 *
 * @param {string} constant Constant path, separated by `::`
 * @param {string} gemName Gem that declares it
 * @returns {boolean}
 */
export function isRuntimeConstant(constant, gemName) {
  const first = constant.split("::", 1)[0];
  if (RUBY_CORE_CONSTANTS.has(first)) {
    return true;
  }
  const runtimeGem = rubyRuntimeGem(constant);
  return runtimeGem
    ? runtimeGem !== gemName
    : RUBY_LIBRARY_CONSTANTS.has(first);
}

/**
 * Collect all namespaces for a given gem present at the given gemHome
 *
 * @param {String} rubyCommand Ruby command to use if bundle is not available
 * @param {String} bundleCommand Bundle command to use
 * @param {String} gemHome Value to use as GEM_HOME env variable
 * @param {String} gemName Name of the gem
 * @param {String} filePath File path to the directory containing the Gemfile or .bundle directory
 *
 * @returns {Array<string>} List of module names
 *
 * @deprecated cdxgen reads the constants from the files of the gems, with
 * `collectGemConstants` in `rubyConstants.js`. This function runs the gem.
 */
export function collectGemModuleNames(
  rubyCommand,
  bundleCommand,
  gemHome,
  gemName,
  filePath,
) {
  gemHome =
    gemHome ||
    readEnvironmentVariable("CDXGEN_GEM_HOME") ||
    readEnvironmentVariable("GEM_HOME");
  if (!gemHome) {
    console.log(
      "Set the environment variable CDXGEN_GEM_HOME or GEM_HOME to collect the gem module names.",
    );
    return [];
  }
  if (!gemName || gemName.startsWith("/") || gemName === ".") {
    return [];
  }
  gemName = gemName.replace(/["']/g, "");
  // The name goes into a Ruby program, and lock files are not trusted
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(gemName)) {
    return [];
  }
  // Module names for some gems cannot be obtained with our one-liner
  // So we keep a hard-coded list of such problematic ones.
  if (Object.hasOwn(RUBY_KNOWN_MODULES, gemName)) {
    return RUBY_KNOWN_MODULES[gemName];
  }
  const moduleNames = new Set();
  const commandToUse = bundleCommand || rubyCommand;
  let args = bundleCommand ? ["exec", "ruby"] : [];
  args = args.concat([
    "-e",
    `initial = ObjectSpace.each_object(Module).map { |m| m.respond_to?(:name) ? m.name : nil }.compact;
  require '${gemName}';
  begin
    afterwards = ObjectSpace.each_object(Module).map { |m| m.respond_to?(:name) ? m.name : nil }.compact;
    added = afterwards - initial;
    puts added.sort
  rescue NoMethodError => e
    puts ""
  end
  `,
  ]);
  const result = safeSpawnSync(commandToUse, args, {
    shell: isWin,
    timeout: 5000,
    cwd: filePath,
    env: {
      ...process.env,
      GEM_HOME: gemHome,
    },
  });
  if (result.error || result.status !== 0) {
    if (result?.stderr?.includes("Could not locate Gemfile or .bundle")) {
      console.log(
        `${filePath} must be a directory containing the Gemfile. This appears like a bug in cdxgen.`,
      );
      return [];
    }
    // Let's retry for simple mismatches
    if (gemName?.includes("-")) {
      return collectGemModuleNames(
        rubyCommand,
        bundleCommand,
        gemHome,
        gemName.replaceAll("-", "/"),
        filePath,
      );
    }
    // bundle can sometimes offer suggestions for simple mismatches. Let's try that.
    if (result?.stderr?.includes("Did you mean?")) {
      const altGemName = result.stderr
        .split("Did you mean? ")[1]
        .split("\n")[0]
        .trim();
      if (
        altGemName?.length &&
        !altGemName.startsWith("/") &&
        altGemName !== "." &&
        gemName.replace(/[-_/]/g, "").toLowerCase() ===
          altGemName.replace(/[-_/]/g, "").toLowerCase()
      ) {
        if (DEBUG_MODE) {
          console.log("Retrying", gemName, "with", altGemName);
        }
        return collectGemModuleNames(
          rubyCommand,
          bundleCommand,
          gemHome,
          altGemName,
          filePath,
        );
      }
      if (DEBUG_MODE) {
        console.log(
          `Is ${altGemName} an alternative gem name for '${gemName}' package? Please let us know if this is correct.`,
        );
      }
    }
    // Gem wasn't installed or the GEM_HOME was not set correctly.
    if (
      result?.stderr?.includes("Bundler::GemNotFound") ||
      result?.stderr?.includes("(LoadError)")
    ) {
      return [];
    }
    if (
      !result?.stderr?.includes("(NameError)") &&
      !result?.stderr?.includes("(NoMethodError)") &&
      !result?.stderr?.includes("(ArgumentError)") &&
      DEBUG_MODE
    ) {
      console.log(
        `Unable to collect the module names exported by the gem ${gemName}.`,
      );
      console.log(redactPackageManagerOutput(result.stderr));
    }
    // Let's guess the module name based on common naming convention.
    return toGemModuleNames(gemName);
  }
  const simpleModuleNames = new Set();
  for (const aline of result.stdout.split("\n")) {
    if (
      !aline?.length ||
      aline.startsWith("Ignoring ") ||
      aline.includes("cannot load such file") ||
      aline.startsWith("#<")
    ) {
      continue;
    }
    if (!aline.includes("::")) {
      simpleModuleNames.add(aline.trim());
      continue;
    }
    moduleNames.add(aline.trim());
  }
  return moduleNames.size
    ? Array.from(moduleNames).sort()
    : Array.from(simpleModuleNames).sort();
}

// One `"key" => value` pair of a gemspec metadata hash, or one
// `metadata["key"] = value` assignment. The value is a string literal or a
// reference to another spec field, as in `spec.metadata["homepage_uri"] =
// spec.homepage`.
const GEM_METADATA_PAIR =
  /["']([a-z_]+)["']\s*(?:=>|\]\s*=)\s*(?:["']([^"']*)["']|(\w+)\.(homepage|name|version)\b)/g;

/**
 * Last segment of a version constant such as `Foo::Bar::VERSION`.
 *
 * @param {string} expression Source assigned to `spec.version`
 * @returns {string | undefined} The constant name, such as `VERSION`
 */
function gemVersionConstantName(expression) {
  let constantPath = expression.split(" ")[0];
  let suffix;
  while (
    (suffix = [".freeze", ".to_s", ".dup"].find((s) =>
      constantPath.endsWith(s),
    ))
  ) {
    constantPath = constantPath.slice(0, -suffix.length);
  }
  if (constantPath.startsWith("::")) {
    constantPath = constantPath.slice(2);
  }
  const segments = constantPath.split("::");
  if (!segments.every((segment) => /^[A-Z]\w*$/.test(segment))) {
    return undefined;
  }
  return segments[segments.length - 1];
}

/**
 * List the executables a gem computes from its bindir, such as the `bundle
 * gem` template's `spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }`.
 * RubyGems installs every file of the bindir, `bin` unless the gemspec says
 * otherwise, so the plain files there are the executables. A bindir outside
 * the gemspec's directory, by name or through a link, is not followed.
 *
 * @param {string} gemspecFile Path of the gemspec
 * @param {string} [bindir] The gemspec's `bindir`
 * @returns {string[]} Executable names, sorted
 */
function listGemBindirFiles(gemspecFile, bindir = "bin") {
  if (!gemspecFile) {
    return [];
  }
  const gemDir = resolve(dirname(gemspecFile));
  const binPath = resolve(gemDir, bindir);
  const relativeBinPath = relative(gemDir, binPath);
  if (
    !relativeBinPath.length ||
    relativeBinPath.startsWith("..") ||
    isAbsolute(relativeBinPath) ||
    !safeExistsSync(binPath)
  ) {
    return [];
  }
  try {
    // The name is inside the gem; the directory it reaches must be as well,
    // not `bin -> /root` left next to a gemspec for another user's scan.
    const realGemDir = realpathSync(gemDir);
    const gemDirPrefix = realGemDir.endsWith(sep)
      ? realGemDir
      : realGemDir + sep;
    if (!realpathSync(binPath).startsWith(gemDirPrefix)) {
      return [];
    }
    return readdirSync(binPath, { withFileTypes: true })
      .filter((entry) => entry.isFile() && !entry.name.startsWith("."))
      .map((entry) => entry.name)
      .sort();
  } catch (_err) {
    return [];
  }
}

/**
 * Whether gemspec text is really a Marshal dump. RubyGems' spec cache stores
 * Marshal-dumped specifications in files named `<gem>-<version>.gemspec`; they
 * start with the Marshal 4.8 header bytes 0x04 0x08 and hold no Ruby source to
 * parse, so reading one would leave only the file name to guess from.
 *
 * @param {string} gemspecData file contents
 * @returns {boolean} true for a Marshal dump
 */
function isMarshalData(gemspecData) {
  return (
    typeof gemspecData === "string" &&
    gemspecData.charCodeAt(0) === 4 &&
    gemspecData.charCodeAt(1) === 8
  );
}

/**
 * Whether a gemspec is a default gem, one that ships with Ruby: RubyGems
 * keeps them under `specifications/default/`.
 *
 * @param {string} gemspecFile path of the gemspec, either separator
 * @returns {boolean}
 */
export function isDefaultGemspecPath(gemspecFile) {
  if (typeof gemspecFile !== "string") {
    return false;
  }
  return (
    defaultGemInstall(gemspecFile) !== undefined ||
    gemspecFile.replaceAll("\\", "/").includes("/specifications/default/")
  );
}

/**
 * Method to parse Gemspec file contents.
 *
 * A source gemspec is Ruby code. The values that can be read without running
 * it are string literals, lists of them, heredocs, and a version constant
 * defined in the version file the gemspec requires. Anything else is left
 * unresolved instead of being guessed.
 *
 * Bundler evaluates the gemspec of a project that uses the Gemfile `gemspec`
 * directive, and locks the gem under `PATH remote: .`. Such a locked version
 * can be supplied through `options.lockedVersions` and is used when the
 * gemspec computes its version in a way that cannot be read statically.
 *
 * @param {string} gemspecData Gemspec data
 * @param {string} gemspecFile File name for evidence.
 * @param {Object} [options] Parse options
 * @param {Object<string, string>} [options.lockedVersions] Locked versions of
 *   the gems the project directory serves, by gem name
 * @param {boolean} [options.projectGemspec] The gemspec describes the project
 *   being scanned. No registry holds the project, so its gem is never looked
 *   up and keeps what the gemspec says.
 * @param {boolean} [options.noFetch] Read the gemspec for the fields it holds
 *   without asking the registry about the gem. The local cache enricher uses
 *   this, since the caller is responsible for the registry round.
 * @param {boolean} [options.textOnly] Read nothing but `gemspecData`: neither
 *   the version file the gemspec requires nor its bindir is looked up next to
 *   `gemspecFile`, which then only names the gemspec in the evidence.
 */
export async function parseGemspecData(gemspecData, gemspecFile, options = {}) {
  let pkgList = [];
  const pkg = { properties: [] };
  if (gemspecFile) {
    pkg.name = basename(gemspecFile).replace(".gemspec", "");
  }
  if (!gemspecData || isMarshalData(gemspecData)) {
    return pkgList;
  }
  let versionHackMatch = false;
  let gemPlatform;
  let specVar;
  let literalVersion;
  let versionExpression;
  let bindir;
  let computedExecutables = false;
  const texts = {};
  const lists = {};
  // A set, so a file is looked up once however often the gemspec requires it
  const versionFiles = new Set();
  // Keyed by metadata keys taken from the gemspec, so it has no prototype
  const gemMetadata = Object.create(null);
  let metadataDepth = 0;
  // A heredoc, string, or array whose value continues on the following lines
  let pending;
  const assignText = (field, value) => {
    const text = value.trim();
    if (text.length) {
      texts[field] = text;
    }
  };
  gemspecData.split("\n").forEach((rawLine) => {
    const line = rawLine.replaceAll("\r", "").replace(/\s+/g, " ").trim();
    // A string or array that seems to run into the next spec attribute was
    // misread, so keep what it had and parse the line as usual
    if (
      pending &&
      pending.kind !== "heredoc" &&
      specVar &&
      line.startsWith(`${specVar}.`)
    ) {
      if (pending.kind === "list") {
        const partialList = readRubyStringList(pending.text);
        if (partialList?.values.length) {
          lists[pending.field] = partialList.values;
        }
      } else {
        assignText(pending.field, readRubyStringLiteral(pending.text).value);
      }
      pending = undefined;
    }
    if (pending) {
      pending.lineCount++;
      if (pending.kind === "heredoc") {
        if (line === pending.terminator) {
          assignText(pending.field, pending.text);
          pending = undefined;
        } else {
          pending.text = `${pending.text} ${line}`;
        }
      } else {
        pending.text = `${pending.text} ${line}`;
        if (pending.kind === "list") {
          const list = readRubyStringList(pending.text);
          if (list?.complete) {
            lists[pending.field] = list.values;
            pending = undefined;
          }
        } else {
          const literal = readRubyStringLiteral(pending.text);
          if (literal?.complete) {
            assignText(pending.field, literal.value);
            pending = undefined;
          }
        }
      }
      if (pending && pending.lineCount > GEMSPEC_MAX_CONTINUATION_LINES) {
        pending = undefined;
      }
      return;
    }
    if (line.startsWith("#")) {
      return;
    }
    const l = line.replaceAll("%q{", "").replace(/}$/, "");
    if (!specVar && line.includes("Gem::Specification.new")) {
      const opening = line.indexOf("|");
      const closing = line.indexOf("|", opening + 1);
      const candidate =
        opening >= 0 && closing > opening
          ? line.slice(opening + 1, closing).trim()
          : "";
      if (/^\w+$/.test(candidate)) {
        specVar = candidate;
      }
    }
    if (gemspecFile && !options.textOnly) {
      for (const candidate of gemspecVersionRequireCandidates(
        line,
        gemspecFile,
      )) {
        if (versionFiles.size < GEMSPEC_MAX_VERSION_FILES) {
          versionFiles.add(candidate);
        }
      }
    }
    // Native gems declare a platform. Installed gemspecs use either a plain
    // string (`s.platform = "java".freeze`) or the marshalled array form
    // (`s.platform = Gem::Platform.new(["x86_64", "linux", nil])`).
    if (l.includes(".platform = ")) {
      const platformValue = l
        .split(".platform = ")[1]
        .replaceAll(".freeze", "");
      if (platformValue.includes("Gem::Platform.new")) {
        const platformParts = beforeFirst(afterLast(platformValue, "["), "]")
          .split(",")
          .map((s) => s.trim().replace(/["']/g, ""))
          .filter((s) => s.length && s !== "nil");
        if (platformParts.length) {
          gemPlatform = platformParts.join("-");
        }
      } else if (!platformValue.includes("Gem::Platform::RUBY")) {
        const platformString = platformValue.replace(/["';]/g, "").trim();
        if (platformString.length && isRubyPlatform(platformString)) {
          gemPlatform = platformString;
        }
      }
    }
    const versionValue = readGemspecAssignment(line, "version");
    if (versionValue !== undefined) {
      const literal = readRubyStringLiteral(versionValue);
      if (
        literal?.complete &&
        !literal.interpolated &&
        endsRubyStatement(literal.rest) &&
        looksLikeGemVersion(literal.value.trim())
      ) {
        literalVersion = literal.value.trim();
        versionExpression = undefined;
      } else {
        literalVersion = undefined;
        versionExpression = versionValue;
      }
    }
    for (const field of ["name", "description", "summary", "homepage"]) {
      const value = readGemspecAssignment(line, field);
      if (value === undefined) {
        continue;
      }
      const terminator = readHeredocTerminator(value);
      if (terminator && field !== "name") {
        pending = {
          kind: "heredoc",
          field,
          terminator,
          text: "",
          lineCount: 0,
        };
        return;
      }
      const literal = readRubyStringLiteral(value);
      if (!literal) {
        continue;
      }
      if (!literal.complete) {
        if (field !== "name") {
          pending = { kind: "literal", field, text: value, lineCount: 0 };
          return;
        }
        continue;
      }
      if (!endsRubyStatement(literal.rest)) {
        continue;
      }
      if (field === "name") {
        if (!literal.interpolated && literal.value.trim().length) {
          pkg.name = literal.value.trim();
        }
      } else {
        assignText(field, literal.value);
      }
    }
    // The singular spellings are aliases of the plural attributes, and a
    // gemspec may spread an array over several lines
    for (const [attribute, field] of [
      ["authors", "authors"],
      ["author", "authors"],
      ["email", "email"],
      ["licenses", "licenses"],
      ["license", "licenses"],
      ["executables", "executables"],
      ["executable", "executables"],
    ]) {
      const value = readGemspecAssignment(line, attribute);
      if (value === undefined) {
        continue;
      }
      const list = readRubyStringList(value);
      if (!list) {
        // Computed executables, such as the `bundle gem` template's
        // `spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }`, are read
        // from the bindir once the whole gemspec is known
        if (field === "executables") {
          computedExecutables = true;
        }
        continue;
      }
      if (!list.complete) {
        pending = { kind: "list", field, text: value, lineCount: 0 };
        return;
      }
      lists[field] = list.values;
    }
    const bindirValue = readGemspecAssignment(line, "bindir");
    if (bindirValue !== undefined) {
      const literal = readRubyStringLiteral(bindirValue);
      if (
        literal?.complete &&
        !literal.interpolated &&
        literal.value.trim().length
      ) {
        bindir = literal.value.trim();
      }
    }
    // A gem with extensions compiles native code at install time, which is a
    // meaningful execution surface for a supply chain review.
    if (l.includes(".extensions = ")) {
      const extList = parseGemspecArray(l.split(".extensions = ").pop());
      if (extList.length) {
        pkg.properties.push({
          name: "cdx:gem:extensions",
          value: extList.join(", "),
        });
      }
    }
    // `required_ruby_version` and `required_rubygems_version` are
    // Gem::Requirement strings such as `>= 3.0` or `>= 2.2, < 4.0`
    for (const [aprop, propName] of [
      ["required_ruby_version", "cdx:gem:rubyVersionSpecifiers"],
      ["required_rubygems_version", "cdx:gem:rubygemsVersionSpecifiers"],
    ]) {
      if (l.includes(`.${aprop} = `)) {
        const requirement = parseGemRequirement(l.split(`.${aprop} = `).pop());
        // `>= 0` carries no information
        if (requirement && requirement !== ">= 0") {
          pkg.properties.push({ name: propName, value: requirement });
        }
      }
    }
    // The free form metadata hash carries the well known project URIs and the
    // `rubygems_mfa_required` supply chain signal. It may be written inline as
    // `s.metadata = { "a" => "b", "c" => "d" }`, spread over several lines, or
    // assigned a key at a time with `s.metadata["a"] = "b"`. A multi-line hash
    // is followed until its braces balance, so a `#{...}` interpolation or an
    // unrelated hash further down cannot end or extend it.
    if (metadataDepth > 0 || line.includes(".metadata")) {
      for (const [, key, value, refVar, refField] of line.matchAll(
        GEM_METADATA_PAIR,
      )) {
        gemMetadata[key] =
          value !== undefined ? { value } : { refVar, refField };
      }
      if (metadataDepth > 0) {
        metadataDepth = Math.max(0, metadataDepth + hashBraceDelta(line));
      } else if (readGemspecAssignment(line, "metadata") !== undefined) {
        metadataDepth = Math.max(0, hashBraceDelta(line));
      }
    }
  });
  if (literalVersion) {
    pkg.version = literalVersion;
  } else if (versionExpression !== undefined) {
    // Installed gems live in a `<name>-<version>` directory
    if (gemspecFile) {
      const parentDir = basename(dirname(gemspecFile));
      const prefix = `${pkg.name}-`;
      if (parentDir.startsWith(prefix)) {
        const versionFromDir = parentDir.slice(prefix.length).split("-")[0];
        if (looksLikeGemVersion(versionFromDir)) {
          pkg.version = versionFromDir;
          versionHackMatch = true;
        }
      }
    }
    // Most gems built from source assign a constant defined in the
    // `lib/<gem>/version.rb` file the gemspec requires
    const constantName = gemVersionConstantName(versionExpression);
    if (!pkg.version) {
      pkg.version =
        constantName && versionFiles.size
          ? resolveGemVersionConstant(gemspecFile, versionFiles, constantName)
          : undefined;
    }
  }
  // Fall back to the release Bundler evaluated the gemspec to
  const lockedVersion =
    options.lockedVersions && Object.hasOwn(options.lockedVersions, pkg.name)
      ? options.lockedVersions[pkg.name]
      : undefined;
  if (!pkg.version && looksLikeGemVersion(lockedVersion)) {
    pkg.version = lockedVersion;
  }
  if (!pkg.version && versionExpression !== undefined && DEBUG_MODE) {
    console.log(
      `Unable to identify the version for '${pkg.name}' from '${versionExpression}'. Spec file: ${gemspecFile}`,
    );
  }
  const specFields = { name: pkg.name, version: pkg.version };
  const expand = (value) =>
    expandGemspecInterpolation(value, specVar, specFields);
  // Gems that only set `summary` still deserve a description in the BOM
  const description = texts.description || texts.summary;
  if (description) {
    pkg.description = expand(description);
  }
  // A URL whose interpolation cannot be resolved would be a wrong link
  const homepage = texts.homepage ? expand(texts.homepage) : undefined;
  specFields.homepage = homepage?.includes("#{") ? undefined : homepage;
  for (const [key, entry] of Object.entries(gemMetadata)) {
    const value =
      entry.value !== undefined
        ? expand(entry.value)
        : !specVar || entry.refVar === specVar
          ? specFields[entry.refField]
          : undefined;
    if (!value?.length || value.includes("#{")) {
      if (DEBUG_MODE && entry.value !== undefined) {
        console.log(
          `Ignoring the metadata '${key}' of '${pkg.name}' with the unresolved value '${entry.value}'. Spec file: ${gemspecFile}`,
        );
      }
      continue;
    }
    if (key === "rubygems_mfa_required") {
      pkg.properties.push({
        name: "cdx:gem:mfaRequired",
        value: `${value}`,
      });
      continue;
    }
    const refType = Object.hasOwn(GEM_METADATA_REFERENCE_TYPES, key)
      ? GEM_METADATA_REFERENCE_TYPES[key]
      : undefined;
    if (refType) {
      pkg.externalReferences = pkg.externalReferences || [];
      pkg.externalReferences.push({ type: refType, url: value, comment: key });
    }
  }
  // `s.homepage = "..."` is the project website
  if (specFields.homepage) {
    pkg.externalReferences = pkg.externalReferences || [];
    if (
      !pkg.externalReferences.some((ref) => ref.url === specFields.homepage)
    ) {
      pkg.externalReferences.push({
        type: "website",
        url: specFields.homepage,
      });
    }
  }
  if (pkg.name) {
    const purlString = toGemPurl(pkg.name, pkg.version, gemPlatform);
    pkg.purl = purlString;
    pkg["bom-ref"] = decodeURIComponent(purlString);
  }
  if (gemspecFile) {
    pkg.properties.push({ name: "internal:SrcFile", value: gemspecFile });
    // RubyGems keeps the gems that ship with Ruby itself, such as resolv and
    // net-http, under specifications/default. They are updated with Ruby, so
    // their advisories are often fixed by a Ruby release.
    if (isDefaultGemspecPath(gemspecFile)) {
      pkg.properties.push({ name: "cdx:gem:defaultGem", value: "true" });
    }
    // Did we find the version number from the directory name? Let's reduce the confidence and set the correct technique
    pkg.evidence = {
      identity: {
        field: "purl",
        confidence: !pkg.version || versionHackMatch ? 0.2 : 0.5,
        methods: [
          {
            technique: versionHackMatch ? "filename" : "manifest-analysis",
            confidence: !pkg.version || versionHackMatch ? 0.2 : 0.5,
            value: gemspecFile,
          },
        ],
      },
    };
  }
  if (lists.authors?.length) {
    // `spec.email` holds the contact addresses of the gem, not of an author.
    // An address can only be attributed when there is one per author, in the
    // same order, or when the gem has a single author.
    // Only a valid `idn-email` may reach `organizationalContact.email`; the
    // schema asserts the format, so anything else fails BOM validation.
    const emails = (lists.email || [])
      .map((email) => `${email}`.trim())
      .filter(isValidIdnEmail);
    pkg.authors = lists.authors.map((name, i) => {
      let email;
      if (emails.length === lists.authors.length) {
        email = emails[i];
      } else if (lists.authors.length === 1) {
        email = emails[0];
      }
      return email ? { name, email } : { name };
    });
  }
  if (lists.licenses?.length) {
    // A gemspec license that names an id on the SPDX License List is written
    // as that id, in the spelling the list uses; any other value stays a
    // name, since the SPDX fields expect an id from the list.
    pkg.licenses = lists.licenses.map((l) => {
      const listedId = getSpdxListedLicenseId(l);
      return { license: listedId ? { id: listedId } : { name: l } };
    });
  }
  // The executables a gem ships make it an application (discussions 4407 and
  // 4408). A literal list names them; computed ones are the files the gem
  // installs from its bindir, which a project has next to its gemspec.
  const executables = lists.executables?.length
    ? lists.executables
    : computedExecutables && !options.textOnly
      ? listGemBindirFiles(gemspecFile, bindir)
      : [];
  if (executables.length) {
    pkg.properties.push({
      name: "cdx:gem:executables",
      value: executables.join(", "),
    });
  }
  if (pkg.name) {
    pkgList = [pkg];
  } else {
    console.log(
      `Unable to find a gem name in the gemspec. Spec file: ${gemspecFile}`,
    );
  }
  if (shouldFetchLicense() && !options.projectGemspec && !options.noFetch) {
    return await getRubyGemsMetadata(pkgList);
  }
  return pkgList;
}

// The gemspec methods that declare a dependency, and the scope the CycloneDX
// component of each carries. `add_dependency` is the RubyGems alias of
// `add_runtime_dependency`, and a development dependency is one the gem's own
// build and tests want, so both read as the release of the gem providing it.
const GEMSPEC_DEPENDENCY_METHODS = [
  { method: ".add_runtime_dependency", scope: "required" },
  { method: ".add_dependency", scope: "required" },
  { method: ".add_development_dependency", scope: "optional" },
];

// Most requirement bounds one gemspec dependency declaration is read with. A
// declaration with more is treated as unreadable.
const MAX_GEMSPEC_DEPENDENCY_REQUIREMENTS = 64;

/**
 * The source that follows a literal, without its `.freeze` calls.
 *
 * @param {string} rest Source after a literal
 * @returns {string} Source after the `.freeze` calls
 */
function skipFreeze(rest) {
  let tail = rest.trim();
  while (tail.startsWith(".freeze")) {
    tail = tail.slice(".freeze".length).trim();
  }
  return tail;
}

/**
 * Read the arguments of one gemspec dependency declaration, the way
 * `Gem::Specification#add_dependency` takes them: the gem name first, then
 * the requirement bounds, as string literals, an array of them (the form
 * RubyGems writes into an installed gemspec) or a `Gem::Requirement.new` of
 * either.
 *
 * @param {string} args Source after the dependency method name, with any
 *   opening parenthesis already stripped
 * @returns {{name: string, requirements: string[], complete: boolean}|undefined}
 *   The gem name, the requirement bounds that are string literals, and whether
 *   they are the whole of what was declared. Undefined when the name is not a
 *   plain string literal.
 */
function readGemspecDependencyArguments(args) {
  const nameLiteral = readRubyStringLiteral(args);
  if (!nameLiteral?.complete || nameLiteral.interpolated) {
    return undefined;
  }
  const name = nameLiteral.value.trim();
  if (!name) {
    return undefined;
  }
  const requirements = [];
  let complete = true;
  let rest = skipFreeze(nameLiteral.rest);
  // Set while a comma announces one more argument
  let more = false;
  const takeComma = () => {
    more = rest.startsWith(",");
    if (more) {
      rest = rest.slice(1).trim();
    }
  };
  const take = (token) => {
    const found = rest.startsWith(token);
    if (found) {
      rest = rest.slice(token.length).trim();
    }
    return found;
  };
  takeComma();
  const isRequirement = more && take("Gem::Requirement.new(");
  const isList = more && take("[");
  let count = 0;
  while (
    more &&
    count < MAX_GEMSPEC_DEPENDENCY_REQUIREMENTS &&
    (rest.startsWith('"') || rest.startsWith("'") || rest.startsWith("%"))
  ) {
    const literal = readRubyStringLiteral(rest);
    if (!literal?.complete) {
      break;
    }
    const value = literal.value.trim();
    if (literal.interpolated) {
      complete = false;
    } else if (value) {
      requirements.push(value);
    }
    rest = skipFreeze(literal.rest);
    takeComma();
    count++;
  }
  if (isList) {
    complete = take("]") && complete;
    rest = skipFreeze(rest);
  } else if (more) {
    complete = false;
  }
  if (isRequirement) {
    complete = take(")") && complete;
    rest = skipFreeze(rest);
  }
  // The closing parenthesis of a parenthesised declaration
  take(")");
  if (rest && !rest.startsWith("#")) {
    complete = false;
  }
  return { name, requirements, complete };
}

/**
 * Read the runtime dependencies of an installed gemspec, which RubyGems writes
 * as `add_runtime_dependency` calls. Releases of RubyGems that supported old
 * versions of themselves repeat the declarations in `if` branches, where the
 * other branches call `add_dependency` for development dependencies too, so a
 * name declared with `add_development_dependency` is a runtime dependency only
 * when `add_runtime_dependency` declares it as well.
 *
 * @param {string} gemspecData Contents of the gemspec file
 * @returns {Array<{name: string, requirements: (string[]|undefined)}>} The
 *   runtime dependencies. The requirements are undefined when a declaration
 *   holds something other than string literals.
 */
export function parseGemspecRuntimeDependencies(gemspecData) {
  if (!gemspecData || isMarshalData(gemspecData)) {
    return [];
  }
  // Keyed by gem names taken from the gemspec
  const declarations = new Map();
  for (const rawLine of gemspecData.split("\n")) {
    const line = rawLine.replace(/\s+/g, " ").trim();
    const match =
      /^\w+\.add_(runtime_dependency|development_dependency|dependency)\b/.exec(
        line,
      );
    if (!match) {
      continue;
    }
    let args = line.slice(match[0].length).trim();
    if (args.startsWith("(")) {
      args = args.slice(1).trim();
    }
    const declared = readGemspecDependencyArguments(args);
    if (!declared) {
      continue;
    }
    if (!declarations.has(declared.name)) {
      declarations.set(declared.name, {});
    }
    const kinds = declarations.get(declared.name);
    const kind = match[1];
    kinds[kind] = kinds[kind] || { requirements: new Set(), complete: true };
    for (const requirement of declared.requirements) {
      kinds[kind].requirements.add(requirement);
    }
    kinds[kind].complete &&= declared.complete;
  }
  const dependencies = [];
  for (const [name, kinds] of declarations) {
    const runtime =
      kinds.runtime_dependency ||
      (kinds.development_dependency ? undefined : kinds.dependency);
    if (runtime) {
      dependencies.push({
        name,
        requirements: runtime.complete ? [...runtime.requirements] : undefined,
      });
    }
  }
  return dependencies;
}

/**
 * Parse the dependencies a gemspec declares with `add_runtime_dependency`,
 * `add_dependency` and `add_development_dependency`, and build one
 * declared-dependency component per gem, together with the dependency-graph
 * entry that lists them against the component that declares them.
 *
 * The entries describe what the gemspec declares, never what is installed: no
 * version is resolved. Both call styles are read, the bare
 * `spec.add_dependency "rack", "~> 3.0"` and the parenthesised
 * `spec.add_dependency("rack", "~> 3.0")`. The constraint as the gemspec
 * declares it travels in the `cdx:gem:declaredVersionRange` property, with
 * the pessimistic operator kept as written, and the bounds are additionally
 * converted to a `vers:gem` range with rubyRequirementToVers for the
 * CycloneDX 1.7 `versionRange` field. A declaration whose name is an
 * interpolated or unreadable expression is skipped, since only a plain
 * string literal names a gem.
 *
 * @param {string} gemspecData Contents of the gemspec file
 * @param {string} parentBomRef Bom-ref of the gem the gemspec describes; when
 *   set, the returned dependency graph lists the entries against it
 * @returns {{components: Object[], dependencies: Object[]}} Declared
 *   dependency components and the dependency-graph entry for the parent;
 *   empty lists when the gemspec does not parse
 */
export function parseGemspecDeclaredDependencies(gemspecData, parentBomRef) {
  const components = [];
  const dependsOn = [];
  const dependencies = [];
  const seen = new Set();
  if (!gemspecData || isMarshalData(gemspecData)) {
    return { components, dependencies };
  }
  gemspecData.split("\n").forEach((rawLine) => {
    const line = rawLine.replaceAll("\r", "").replace(/\s+/g, " ").trim();
    if (line.startsWith("#")) {
      return;
    }
    for (const { method, scope } of GEMSPEC_DEPENDENCY_METHODS) {
      const methodIndex = line.indexOf(method);
      if (methodIndex === -1) {
        continue;
      }
      // A declaration may be written with parentheses,
      // `spec.add_dependency("rack", "~> 3.0")`, as well as the bare
      // `spec.add_dependency "rack", "~> 3.0"`. The opening parenthesis is
      // stripped here; the closing one stays and the argument reader stops
      // at it once the last literal is read.
      let argumentsSource = line.substring(methodIndex + method.length).trim();
      if (argumentsSource.startsWith("(")) {
        argumentsSource = argumentsSource.substring(1).trim();
      }
      const declared = readGemspecDependencyArguments(argumentsSource);
      if (!declared) {
        break;
      }
      const purlString = toGemPurl(declared.name);
      if (!purlString || seen.has(decodeURIComponent(purlString))) {
        break;
      }
      seen.add(decodeURIComponent(purlString));
      const component = {
        name: declared.name,
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
        type: "library",
        scope,
        isExternal: true,
      };
      const versRange = rubyRequirementToVers(declared.requirements);
      if (typeof versRange === "string" && versRange.startsWith("vers:gem/")) {
        component.versionRange = versRange;
      }
      if (declared.requirements.length) {
        component.properties = [
          {
            name: "cdx:gem:declaredVersionRange",
            value: declared.requirements.join(", "),
          },
        ];
      }
      components.push(component);
      dependsOn.push(decodeURIComponent(purlString));
      break;
    }
  });
  if (parentBomRef && dependsOn.length) {
    dependencies.push({
      ref: parentBomRef,
      dependsOn: dependsOn.sort(),
    });
  }
  return { components, dependencies };
}

// Most native builds of one gem a Gemfile.lock is read with. Real gems ship a
// handful, one per platform, such as nokogiri's x86_64-linux and arm64-darwin.
const MAX_GEM_PLATFORM_VARIANTS = 32;

// Longest `remote`, `revision`, `branch` or `tag` a Gemfile.lock source may
// declare. The lockfile states the value once per section, but every gem of
// the section carries its own copy in the BOM, so a longer one is dropped
// rather than multiplied by the number of gems.
const MAX_GEM_SOURCE_VALUE_LENGTH = 2048;

/**
 * Value of a `remote:`, `revision:`, `branch:` or `tag:` line of a Gemfile.lock
 * source section.
 *
 * @param {string} line Trimmed line
 * @returns {string|undefined} the value, or undefined when it is missing or
 * longer than MAX_GEM_SOURCE_VALUE_LENGTH
 */
function parseGemSourceValue(line) {
  const value = line.split(" ")[1];
  if (!value || value.length > MAX_GEM_SOURCE_VALUE_LENGTH) {
    return undefined;
  }
  return value;
}

// Longest version, with or without its platform, that takes part in matching
// a dependency to the platform of its parent gem. A `Gem::Platform` is a cpu,
// an os and an os version, some 20 characters, but a lockfile can put any text
// there, and the match is repeated for every dependency line and native build.
const GEM_PLATFORM_MATCH_MAX_LENGTH = 256;

/**
 * Method to parse Gemfile.lock
 *
 * Besides the components and the dependency tree, the result lists as
 * `projectGemRefs` the bom-refs of the gems served from the lockfile's own
 * directory (`PATH` with `remote: .`), which is how Bundler records the gem a
 * project builds when its Gemfile uses the `gemspec` directive.
 *
 * Gems the lockfile serves from a git remote or from a path outside the
 * project are never sent to rubygems.org: no public registry holds the release
 * they pinned. Before the registry round, the caches on this machine are read
 * first, so a gem whose installed gemspec or compact index entry is present
 * keeps those answers.
 *
 * @param {object} gemLockData Gemfile.lock data
 * @param {string} lockFile Lock file
 * @param {object} [options] Options
 * @param {string} [options.gemHome] GEM_HOME to read installed gemspecs from
 * @param {string} [options.compactIndexCacheDir] Bundler compact index cache
 * @param {object} [options.localCache] What the lockfiles of one scan share of
 *   the gem home and the compact index cache, see enrichGemsFromLocalCache
 */
export async function parseGemfileLockData(
  gemLockData,
  lockFile,
  options = {},
) {
  const pkgList = [];
  const pkgnames = {};
  const dependenciesList = [];
  const dependenciesMap = {};
  // Gem names are keys, so the lookup tables have no prototype: `constructor`
  // is the name of a real gem
  const pkgVersionMap = Object.create(null);
  // Native builds of each gem name, at most MAX_GEM_PLATFORM_VARIANTS
  const pkgVersionPlatformMap = new Map();
  // bom-refs of each gem name, one per native variant
  const pkgNameRef = new Map();
  if (!gemLockData) {
    return pkgList;
  }
  const checksumsMap = {};
  let specsFound = false;
  let checksumsFound = false;
  // We need two passes to identify components and resolve dependencies
  // In the first pass, we capture package name and version
  gemLockData.split("\n").forEach((l) => {
    l = l.trim();
    l = l.replaceAll("\r", "");
    if (checksumsFound) {
      const gemHashes = parseGemChecksumLine(l);
      if (gemHashes) {
        checksumsMap[gemHashes.lockName] = gemHashes.hashes;
      }
    }
    if (specsFound) {
      const tmpA = l.split(" ");
      if (tmpA && tmpA.length === 2) {
        const name = tmpA[0];
        if (name === "remote:") {
          return;
        }
        let version = tmpA[1];
        // We only allow bracket characters ()
        if (version.search(/[,><~ ]/) < 0) {
          version = version.replace(/[=()]/g, "");
          // Sometimes, the version number could include the platform
          // Examples:
          //  bcrypt_pbkdf (1.1.0)
          //  bcrypt_pbkdf (1.1.0-x64-mingw32)
          //  bcrypt_pbkdf (1.1.0-x86-mingw32)
          // In such cases, we need to track all of them to improve precision
          const { platform } = splitRubyVersionPlatform(version);
          if (platform) {
            pkgVersionMap[`${name}-${platform}`] = version;
            let platformVersions = pkgVersionPlatformMap.get(name);
            if (!platformVersions) {
              platformVersions = new Set();
              pkgVersionPlatformMap.set(name, platformVersions);
            }
            // Every line naming the gem without a version resolves to all of
            // its builds, so their number is bounded
            if (platformVersions.size < MAX_GEM_PLATFORM_VARIANTS) {
              platformVersions.add(version);
            }
          } else {
            pkgVersionMap[name] = version;
          }
        }
      }
    }
    if (l === "specs:") {
      specsFound = true;
    }
    if (l === l.toUpperCase()) {
      specsFound = false;
      checksumsFound = l === "CHECKSUMS";
    }
  });
  specsFound = false;
  let lastParent;
  let lastRemote;
  let lastRevision;
  let lastBranch;
  let lastTag;
  let lastParentPlatform;
  // The section (`PATH`, `GIT`, `GEM`) and the remote the specs come from
  let lastSection;
  let lastSectionRemote;
  // Source of each gem, recorded from its own top-level line in a specs
  // section. A nested line such as `opentelemetry-api (~> 1.7)` under a `PATH`
  // remote is only a dependency constraint: the gem itself is resolved — and
  // described by its own `remote:` — in another section (discussion 4404).
  const gemSourceInfo = Object.create(null);
  // Dependencies block would begin with DEPENDENCIES
  let dependenciesBlock = false;
  const rootList = [];
  const rootRefs = new Set();
  const rootNames = new Set();
  const projectGemRefs = [];
  // Identity of each release, derived once per gem name and resolved version.
  // A gem is named on one line for every gem that depends on it, and its
  // locked version has no length limit, so the purl is built once and reused.
  const releases = new Map();
  const describeRelease = (name, resolvedVersion) => {
    let byVersion = releases.get(name);
    if (!byVersion) {
      byVersion = new Map();
      releases.set(name, byVersion);
    }
    let release = byVersion.get(resolvedVersion);
    if (!release) {
      const { version, platform } = splitRubyVersionPlatform(resolvedVersion);
      const purlString = toGemPurl(name, version, platform);
      release = {
        version,
        purlString,
        bomRef: decodeURIComponent(purlString),
        // Bundler 2.5 onwards records the sha256 of each gem in a CHECKSUMS
        // section, keyed by the same `name (version[-platform])` token.
        gemHashes: checksumsMap[`${name} (${resolvedVersion})`],
      };
      byVersion.set(resolvedVersion, release);
    }
    return release;
  };
  // In the second pass, we use the space in the prefix to figure out the dependency tree
  gemLockData.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "");
    if (l.trim().startsWith("remote:")) {
      lastRemote = parseGemSourceValue(l.trim());
      lastSectionRemote = lastRemote;
      if (lastRemote?.length < 3) {
        lastRemote = undefined;
      }
    }
    if (l.trim().startsWith("revision:")) {
      lastRevision = parseGemSourceValue(l.trim());
    }
    if (l.trim().startsWith("branch:")) {
      lastBranch = parseGemSourceValue(l.trim());
    }
    if (l.trim().startsWith("tag:")) {
      lastTag = parseGemSourceValue(l.trim());
    }
    if (l.trim() === l.trim().toUpperCase()) {
      if (l.trim() === "DEPENDENCIES") {
        dependenciesBlock = true;
        return;
      }
      dependenciesBlock = false;
      specsFound = false;
      lastRemote = undefined;
      lastRevision = undefined;
      lastBranch = undefined;
      lastTag = undefined;
      lastParentPlatform = undefined;
      lastSection = l.trim() || undefined;
      lastSectionRemote = undefined;
    }
    if (l.trim() === "specs:") {
      specsFound = true;
      return;
    }
    if (specsFound) {
      const tmpA = l.split(" (");
      const nameWithPrefix = tmpA[0];
      const name = tmpA[0].replace(/["']/g, "").trim();
      const level = nameWithPrefix.replace(name, "").split("  ").length % 2;
      if (
        !name.length ||
        ["remote:", "bundler", name.toUpperCase()].includes(name)
      ) {
        return;
      }
      let mayBeVersion = l
        .trim()
        .replace(name, "")
        .replace(" (", "")
        .replace(")", "");
      if (mayBeVersion.search(/[,><~ ]/) < 0) {
        // Reset the platform
        if (level === 1) {
          lastParentPlatform = undefined;
        }
        // Extract the platform. Child gems without an explicit version inherit
        // the platform of their platform-specific parent, so we must only
        // overwrite the tracked platform when this line declares one.
        const { platform } = splitRubyVersionPlatform(mayBeVersion);
        if (platform) {
          lastParentPlatform = platform;
        }
      } else {
        mayBeVersion = undefined;
      }
      // Resolve this line to one or more concrete gem releases.
      //
      // A line that declares its own version is a spec and resolves to exactly
      // one release. A dependency reference has to be looked up, and when the
      // gem ships only as native builds we cannot tell which one Bundler would
      // install, so every variant becomes a candidate. Emitting the variants
      // that the lockfile really contains is more accurate than inventing a
      // phantom versionless component, which is what used to happen.
      const variants = Array.from(pkgVersionPlatformMap.get(name) || []);
      let resolvedVersions = [];
      if (mayBeVersion) {
        resolvedVersions = [mayBeVersion];
      } else if (pkgVersionMap[name]) {
        // Identifying the resolved version for a given dependency requires multiple lookups
        resolvedVersions = [pkgVersionMap[name]];
      } else if (
        lastParentPlatform &&
        lastParentPlatform.length <= GEM_PLATFORM_MATCH_MAX_LENGTH
      ) {
        // Is there a platform specific alias?
        const alias = pkgVersionMap[`${name}-${lastParentPlatform}`];
        if (alias) {
          resolvedVersions = [alias];
        } else {
          // Is there a match based on the last parent platform?
          const parentPlatform = lastParentPlatform.replace("-gnu", "");
          const fuzzyMatch = variants.find(
            (aver) =>
              aver.length <= GEM_PLATFORM_MATCH_MAX_LENGTH &&
              aver.includes(parentPlatform),
          );
          if (fuzzyMatch) {
            resolvedVersions = [fuzzyMatch];
          }
        }
      }
      if (!resolvedVersions.length && variants.length) {
        resolvedVersions = variants;
      }
      if (!resolvedVersions.length) {
        resolvedVersions = [undefined];
      }
      for (const resolvedVersion of resolvedVersions) {
        // RubyGems models the version and the native platform separately, so we
        // must not leave the platform suffix in the version. The purl
        // specification represents it with the `platform` qualifier.
        const { version, purlString, bomRef, gemHashes } = describeRelease(
          name,
          resolvedVersion,
        );
        if (level === 1) {
          lastParent = bomRef;
          if (
            lastSection === "PATH" &&
            lastSectionRemote === "." &&
            !projectGemRefs.includes(bomRef)
          ) {
            projectGemRefs.push(bomRef);
          }
          // Bundler locks every gem against exactly one source, so the gem's
          // own top-level line is where its remote belongs. A later duplicate
          // sighting of the same name would be the same release. The section
          // is kept as well: a gem under GIT or PATH is served from a source
          // no public registry holds.
          if (!gemSourceInfo[name]) {
            gemSourceInfo[name] = {
              remote: lastRemote,
              revision: lastRevision,
              branch: lastBranch,
              tag: lastTag,
              section: lastSection,
            };
          }
        }
        const properties = [
          {
            name: "internal:SrcFile",
            value: lockFile,
          },
        ];
        const apkg = {
          name,
          version,
          purl: purlString,
          "bom-ref": bomRef,
          properties,
          evidence: {
            identity: {
              field: "purl",
              confidence: 0.8,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 0.8,
                  value: lockFile,
                },
              ],
            },
          },
        };
        if (gemHashes) {
          apkg.hashes = gemHashes;
        }
        if (lastParent && lastParent !== bomRef) {
          if (!dependenciesMap[lastParent]) {
            dependenciesMap[lastParent] = new Set();
          }
          dependenciesMap[lastParent].add(bomRef);
        }
        if (!dependenciesMap[bomRef]) {
          dependenciesMap[bomRef] = new Set();
        }
        // A gem with several native variants has several bom-refs. Track all of
        // them so that a direct dependency on such a gem does not resolve to an
        // arbitrary variant.
        let nameRefs = pkgNameRef.get(name);
        if (!nameRefs) {
          nameRefs = new Set();
          pkgNameRef.set(name, nameRefs);
        }
        nameRefs.add(bomRef);
        // Allow duplicate packages if the version number includes platform
        if (!pkgnames[purlString]) {
          pkgList.push(apkg);
          pkgnames[purlString] = true;
        }
      }
    } else if (dependenciesBlock) {
      const rootDepName = l.trim().split(" ")[0].replace("!", "");
      // Bundler lists each direct dependency once
      if (rootNames.has(rootDepName)) {
        return;
      }
      rootNames.add(rootDepName);
      const nameRefs = pkgNameRef.get(rootDepName);
      if (nameRefs?.size) {
        // Every native variant of a direct dependency is a direct dependency
        for (const aref of nameRefs) {
          if (!rootRefs.has(aref)) {
            rootRefs.add(aref);
            rootList.push(aref);
          }
        }
      } else {
        // We are dealing with an optional platform-dependent import
        // create a placeholder component to track this
        let specifier;
        if (l.includes("(")) {
          specifier = l.trim().split(" (").pop().replace(")", "").trim();
        }
        const untrackedPurl = toGemPurl(rootDepName, null, null);
        const untrackedBomRef = decodeURIComponent(untrackedPurl);
        const untrackedProps = [
          {
            name: "internal:SrcFile",
            value: lockFile,
          },
        ];
        if (specifier) {
          untrackedProps.push({
            name: "cdx:gem:versionSpecifiers",
            value: specifier,
          });
        }
        const untrackedRootDep = {
          name: rootDepName,
          version: undefined,
          purl: untrackedPurl,
          "bom-ref": untrackedBomRef,
          properties: untrackedProps,
          evidence: {
            identity: {
              field: "purl",
              confidence: 0.3,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 0.3,
                  value: lockFile,
                },
              ],
            },
          },
        };
        pkgnames[untrackedPurl] = true;
        pkgNameRef.set(rootDepName, new Set([untrackedBomRef]));
        pkgList.push(untrackedRootDep);
        rootRefs.add(untrackedBomRef);
        rootList.push(untrackedBomRef);
        dependenciesMap[untrackedBomRef] = new Set();
      }
    }
  });
  // Attach each gem's own source to it, wherever in the lockfile it was first
  // sighted. The source properties follow the SrcFile entry to keep the order
  // the inline construction used to produce.
  for (const apkg of pkgList) {
    const info = gemSourceInfo[apkg.name];
    if (!info || !apkg.properties?.length) {
      continue;
    }
    const sourceProps = [];
    for (const [propName, value] of [
      ["cdx:gem:remote", info.remote],
      ["cdx:gem:remoteRevision", info.revision],
      ["cdx:gem:remoteBranch", info.branch],
      ["cdx:gem:remoteTag", info.tag],
    ]) {
      if (value && !apkg.properties.some((prop) => prop.name === propName)) {
        sourceProps.push({ name: propName, value });
      }
    }
    if (!sourceProps.length) {
      continue;
    }
    const srcFileIndex = apkg.properties.findIndex(
      (prop) => prop.name === "internal:SrcFile",
    );
    apkg.properties.splice(
      srcFileIndex < 0 ? 0 : srcFileIndex + 1,
      0,
      ...sourceProps,
    );
  }
  for (const k of Object.keys(dependenciesMap)) {
    dependenciesList.push({
      ref: k,
      dependsOn: Array.from(dependenciesMap[k]).sort(),
    });
  }
  if (shouldFetchLicense()) {
    // The caches on this machine answer first: the installed gemspec holds
    // the licence the registry would be asked for, and the compact index the
    // checksum, so the registry round below only fills what is still missing.
    await enrichGemsFromLocalCache(pkgList, options);
    // The gem the lockfile serves from the project's own directory is the
    // project itself, and a gem under GIT or PATH is served from a source no
    // public registry holds; only the rest are looked up.
    const lookupList = pkgList.filter(
      (p) =>
        !projectGemRefs.includes(p["bom-ref"]) &&
        gemSourceInfo[p.name]?.section !== "GIT" &&
        gemSourceInfo[p.name]?.section !== "PATH",
    );
    await getRubyGemsMetadata(lookupList);
  }
  return { pkgList, dependenciesList, rootList, projectGemRefs };
}

// Fields that describe a gem, carried over to the parent component
const GEM_DESCRIPTIVE_FIELDS = [
  "description",
  "authors",
  "licenses",
  "externalReferences",
];

/**
 * Find the Ruby program that an installed npm package ships. Such a package
 * keeps a directory named after the program, with a Gemfile that installs the gem
 * from its git repository: `plugins/rubyastgen` for `ruby_ast_gen`. The gem is
 * returned only when every lockfile of the scan is below `node_modules`, in a
 * directory of that name, and the lockfiles agree on one version. Any other gem
 * from a git repository is a dependency like the rest.
 *
 * @param {string} path Scanned directory
 * @param {string[]} lockFiles Lockfiles of the scan
 * @param {object[]} pkgList Components of the lockfiles
 * @param {string[]} rootList bom-refs of the direct dependencies
 * @returns {object|undefined} Component of the gem
 */
export function findBundledProgramGem(path, lockFiles, pkgList, rootList) {
  const simplify = (name) => name.toLowerCase().replace(/[-_.]/g, "");
  const directoryNames = new Set(
    lockFiles.map((f) => simplify(basename(dirname(resolve(f))))),
  );
  if (
    directoryNames.size !== 1 ||
    !lockFiles.every((f) =>
      relative(resolve(path), resolve(f)).split(sep).includes("node_modules"),
    )
  ) {
    return undefined;
  }
  const gems = pkgList.filter(
    (p) =>
      directoryNames.has(simplify(p.name)) &&
      rootList.includes(p["bom-ref"]) &&
      p.properties?.some((prop) => prop.name === "cdx:gem:remoteRevision"),
  );
  return new Set(gems.map((p) => p["bom-ref"])).size === 1
    ? gems[0]
    : undefined;
}

/**
 * Describe the gem a project builds in its parent component.
 *
 * A gem project sees its own gem more than once: in its gemspec, in the `PATH`
 * entry the Gemfile `gemspec` directive adds to its lockfile, and possibly as
 * an installed copy. Each of them describes the project itself, so all are
 * folded into the parent (discussion 4388). The parent takes the gem's
 * identity, its descriptive metadata, and its `cdx:gem:*` properties; the
 * dependency edges of the sightings move to the parent; and the sightings
 * leave the component list, so the gem is never a dependency of itself.
 *
 * An explicit `--project-version` names the version of the parent. Otherwise
 * the version of the gemspec, which may have come from the lockfile, is used.
 *
 * @param {object} parentComponent Parent component, updated in place
 * @param {object} projectGem Component parsed from the root gemspec
 * @param {object[]} pkgList Components
 * @param {object[]} dependencies Dependency edges
 * @param {string[]} rootList bom-refs of the direct dependencies
 * @param {string[]} projectGemRefs bom-refs of the gems the lockfiles serve from the project directory
 * @param {object} options CLI options
 * @returns {{pkgList: object[], dependencies: object[], rootList: string[]}}
 *   The components, edges, and direct dependencies with the gem folded in
 */
export function describeProjectGem(
  parentComponent,
  projectGem,
  pkgList,
  dependencies,
  rootList,
  projectGemRefs,
  options = {},
) {
  const version = options.projectVersion
    ? `${options.projectVersion}`
    : projectGem.version || "latest";
  const parentPurl = build({
    type: "gem",
    namespace: parentComponent.group || null,
    name: projectGem.name,
    version,
  });
  parentComponent.name = projectGem.name;
  parentComponent.version = version;
  parentComponent.purl = parentPurl;
  parentComponent["bom-ref"] = decodeURIComponent(parentPurl);
  // A gem that ships executables is an application; every other gem is a
  // library. The gemspec decides, so the same gem keeps the same type whether
  // it is the project being scanned or a dependency of another one
  // (discussion 4407). After trimComponents the root gemspec sighting carries
  // the properties of every sighting it absorbed, so checking it covers the
  // gem's lockfile and installed copies as well.
  const parentComponentType = projectGem.properties?.some(
    (prop) => prop.name === "cdx:gem:executables" && prop.value?.trim().length,
  )
    ? "application"
    : "library";
  parentComponent.type = parentComponentType;
  const parentRef = parentComponent["bom-ref"];
  const selfRefs = new Set([parentRef, projectGem["bom-ref"]]);
  for (const ref of projectGemRefs || []) {
    if (
      pkgList.some((p) => p["bom-ref"] === ref && p.name === projectGem.name)
    ) {
      selfRefs.add(ref);
    }
  }
  // After trimComponents, the retained sighting holds the metadata of all the
  // duplicates it absorbed, so every retained sighting is consulted
  const sightings = [
    projectGem,
    ...pkgList.filter((p) => p !== projectGem && selfRefs.has(p["bom-ref"])),
  ];
  const hasValue = (value) =>
    Array.isArray(value) ? value.length > 0 : !!value;
  for (const field of GEM_DESCRIPTIVE_FIELDS) {
    if (hasValue(parentComponent[field])) {
      continue;
    }
    const source = sightings.find((s) => hasValue(s[field]));
    if (source) {
      parentComponent[field] = source[field];
    }
  }
  for (const sighting of sightings) {
    for (const prop of sighting.properties || []) {
      // The manifests the parent's metadata came from belong on the parent
      // too, so they survive as `cdx:bom:componentSrcFiles` (discussion 4410).
      // Unlike the single-valued `cdx:gem:*` properties, a SrcFile is unique
      // by name and value: a gem is routinely described by both its gemspec
      // and its lockfile.
      const isSourceFile = prop.name === "internal:SrcFile";
      if (
        (prop.name.startsWith("cdx:gem:") || isSourceFile) &&
        !parentComponent.properties?.some(
          (p) =>
            p.name === prop.name && (!isSourceFile || p.value === prop.value),
        )
      ) {
        parentComponent.properties = parentComponent.properties || [];
        parentComponent.properties.push(prop);
      }
    }
    // Checksums identify an artifact, so only the parent's own release counts
    if (sighting["bom-ref"] === parentRef && sighting.hashes?.length) {
      parentComponent.hashes = parentComponent.hashes || [];
      for (const ahash of sighting.hashes) {
        if (
          !parentComponent.hashes.some(
            (h) => h.alg === ahash.alg && h.content === ahash.content,
          )
        ) {
          parentComponent.hashes.push(ahash);
        }
      }
    }
  }
  const rekey = (ref) => (selfRefs.has(ref) ? parentRef : ref);
  return {
    pkgList: pkgList.filter((p) => !selfRefs.has(p["bom-ref"])),
    // mergeDependencies unites the entries that now share the parent's ref and
    // drops the edges pointing back at the parent
    dependencies: mergeDependencies(
      [],
      dependencies.map((d) => ({
        ...d,
        ref: rekey(d.ref),
        dependsOn: (d.dependsOn || []).map(rekey),
      })),
      parentComponent,
    ),
    rootList: [
      ...new Set(rootList.map(rekey).filter((ref) => ref !== parentRef)),
    ],
  };
}

// The public RubyGems registry, whose download URL for a gem release is
// `https://rubygems.org/gems/<name>-<version>[-<platform>].gem`
const RUBYGEMS_ORG_REMOTE = "https://rubygems.org";

/**
 * Point each gem resolved from the public RubyGems registry at its `.gem`
 * tarball with a `distribution` external reference (discussion 4406).
 *
 * The registry API supplies `gem_uri` when it is reachable, but an offline
 * scan — a dry run, an air-gapped host, or one that only consulted Bundler's
 * local caches — has no way to learn it. For the public registry the URL is
 * deterministic, so it is derived from the recorded `cdx:gem:remote` and the
 * release identity instead. Gems from any other remote are left alone: a
 * private mirror's layout is its own business.
 *
 * @param {Array} pkgList Gem components, enriched in place
 * @returns {Array} The package list
 */
export function addRubyGemsDistributionUrls(pkgList) {
  for (const p of pkgList) {
    if (!p?.name || !p.version) {
      continue;
    }
    const remote = p.properties?.find(
      (prop) => prop.name === "cdx:gem:remote",
    )?.value;
    // Older lockfiles name the registry over plain http, which it redirects
    if (
      !remote ||
      !["https://rubygems.org", "http://rubygems.org"].includes(
        remote.replace(/\/$/, ""),
      )
    ) {
      continue;
    }
    if (
      p.externalReferences?.some((ref) => ref.type === "distribution") ||
      p.properties?.some((prop) => prop.name === "cdx:gem:gemUri")
    ) {
      continue;
    }
    const platform = gemComponentPlatform(p);
    const gemFile =
      platform && platform !== "ruby"
        ? `${p.name}-${p.version}-${platform}.gem`
        : `${p.name}-${p.version}.gem`;
    p.externalReferences = p.externalReferences || [];
    p.externalReferences.push({
      type: "distribution",
      url: `${RUBYGEMS_ORG_REMOTE}/gems/${gemFile}`,
    });
  }
  return pkgList;
}

// Gem::Requirement operators, longest first so `>=` is not read as `>`
const GEM_REQUIREMENT_OPERATORS = ["~>", ">=", "<=", "!=", ">", "<", "="];

/**
 * Split a RubyGems version into the segments Gem::Version compares: a run of
 * digits is a number and a run of letters is a string, so `3.3.0.preview1`
 * reads as `[3, 3, 0, "preview", 1]`. RubyGems treats `-` as `.pre.`.
 *
 * @param {string} version Version string
 * @returns {Array<number|string>} Segments
 */
function gemVersionSegments(version) {
  const segments = [];
  let token = "";
  let tokenIsDigits = false;
  const flush = () => {
    if (token.length) {
      segments.push(tokenIsDigits ? Number.parseInt(token, 10) : token);
    }
    token = "";
  };
  for (const ch of version.replaceAll("-", ".pre.")) {
    const isDigit = ch >= "0" && ch <= "9";
    const isLetter = (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z");
    if (!isDigit && !isLetter) {
      flush();
      continue;
    }
    if (token.length && isDigit !== tokenIsDigits) {
      flush();
    }
    tokenIsDigits = isDigit;
    token += ch;
  }
  flush();
  return segments;
}

/**
 * The segments Gem::Version compares by: trailing zeros are dropped from the
 * release part and from the prerelease part, which starts at the first string.
 *
 * @param {string} version Version string
 * @returns {Array<number|string>} Canonical segments
 */
function canonicalGemSegments(version) {
  const segments = gemVersionSegments(version);
  const found = segments.findIndex((segment) => typeof segment === "string");
  const split = found === -1 ? segments.length : found;
  const canonical = [];
  for (const part of [segments.slice(0, split), segments.slice(split)]) {
    while (part.length && part[part.length - 1] === 0) {
      part.pop();
    }
    canonical.push(...part);
  }
  return canonical;
}

/**
 * Compare two RubyGems versions the way Gem::Version does. Missing segments
 * count as zero, so `2.3` equals `2.3.0` and `1.0.a` equals `1.a`, and a string
 * segment sorts before a number, so `3.0.0.pre` comes before `3.0.0`.
 *
 * @param {string} a Version
 * @param {string} b Version
 * @returns {number} Negative, zero, or positive
 */
function compareGemVersions(a, b) {
  const lhs = canonicalGemSegments(a);
  const rhs = canonicalGemSegments(b);
  const limit = Math.max(lhs.length, rhs.length);
  for (let i = 0; i < limit; i++) {
    const l = lhs[i] ?? 0;
    const r = rhs[i] ?? 0;
    if (l === r) {
      continue;
    }
    if (typeof l !== typeof r) {
      return typeof l === "string" ? -1 : 1;
    }
    return l < r ? -1 : 1;
  }
  return 0;
}

/**
 * The exclusive upper bound of the pessimistic operator, as Gem::Version#bump
 * computes it: `~> 3.1` allows `< 4`, and `~> 3.1.2` allows `< 3.2`.
 *
 * @param {string} version Version the operator was given
 * @returns {string} Upper bound
 */
function bumpGemVersion(version) {
  const segments = gemVersionSegments(version);
  while (segments.some((segment) => typeof segment === "string")) {
    segments.pop();
  }
  if (segments.length > 1) {
    segments.pop();
  }
  segments[segments.length - 1] += 1;
  return segments.join(".");
}

/**
 * A key that is the same for versions Gem::Version treats as equal, such as
 * `2.3` and `2.3.0`.
 *
 * @param {string} version Version string
 * @returns {string} Key
 */
function gemVersionKey(version) {
  return canonicalGemSegments(version).join(".");
}

// Longest version a constraint is read with. A bound is compared, segment by
// segment, with every later constraint of the requirement, so its length is
// kept small.
const MAX_GEM_CONSTRAINT_VERSION_LENGTH = 128;

// Gem::Version::VERSION_PATTERN
const GEM_VERSION_PATTERN =
  /^\d+(\.[\dA-Za-z]+)*(-[\dA-Za-z-]+(\.[\dA-Za-z-]+)*)?$/;

/**
 * Tells whether a version can be compared exactly: it follows the RubyGems
 * pattern, is no longer than any real one, and holds no number too large to
 * be represented.
 *
 * @param {string|undefined} version Version string
 * @returns {boolean}
 */
function isComparableGemVersion(version) {
  return (
    typeof version === "string" &&
    version.length <= MAX_GEM_CONSTRAINT_VERSION_LENGTH &&
    GEM_VERSION_PATTERN.test(version) &&
    !/\d{16}/.test(version)
  );
}

/**
 * Read one Gem::Requirement constraint, such as `>= 3.3` or a bare `3.3.5`.
 *
 * @param {string} text Constraint
 * @returns {{operator: string, version: string}|undefined} The constraint, or
 *   undefined when it is not one, such as an interpolated expression or a
 *   version longer than any real one
 */
function parseGemConstraint(text) {
  let rest = text.trim();
  const operator =
    GEM_REQUIREMENT_OPERATORS.find((op) => rest.startsWith(op)) || "=";
  if (rest.startsWith(operator)) {
    rest = rest.slice(operator.length).trim();
  }
  if (
    rest.length > MAX_GEM_CONSTRAINT_VERSION_LENGTH ||
    !GEM_VERSION_PATTERN.test(rest)
  ) {
    return undefined;
  }
  return { operator, version: rest };
}

/**
 * Intersect Gem::Requirement strings into one `vers` range with the RubyGems
 * versioning scheme, as the CycloneDX `versionRange` requires. `>= 2.3` and
 * `>= 3.3` intersect to `vers:gem/>=3.3`, and `~> 3.1` becomes
 * `vers:gem/>=3.1|<4`, since vers has no pessimistic operator.
 *
 * @param {string[]} requirements Requirement strings, each possibly holding
 *   several comma separated constraints
 * @returns {string|null|undefined} The range, `null` when the requirements
 *   exclude each other, or undefined when none of them could be read
 */
export function rubyRequirementToVers(requirements) {
  let lower;
  let upper;
  let pinned;
  const excluded = [];
  let understood = false;
  const raiseLower = (version, inclusive) => {
    const cmp = lower ? compareGemVersions(version, lower.version) : 1;
    if (cmp > 0 || (cmp === 0 && !inclusive)) {
      lower = { version, inclusive };
    }
  };
  const dropUpper = (version, inclusive) => {
    const cmp = upper ? compareGemVersions(version, upper.version) : -1;
    if (cmp < 0 || (cmp === 0 && !inclusive)) {
      upper = { version, inclusive };
    }
  };
  for (const requirement of requirements) {
    for (const part of `${requirement}`.split(",")) {
      const constraint = parseGemConstraint(part);
      if (!constraint) {
        continue;
      }
      understood = true;
      const { operator, version } = constraint;
      if (operator === ">=" || operator === ">") {
        raiseLower(version, operator === ">=");
      } else if (operator === "<=" || operator === "<") {
        dropUpper(version, operator === "<=");
      } else if (operator === "~>") {
        raiseLower(version, true);
        dropUpper(bumpGemVersion(version), false);
      } else if (operator === "!=") {
        excluded.push(version);
      } else if (pinned && compareGemVersions(pinned, version) !== 0) {
        return null;
      } else {
        pinned = version;
      }
    }
  }
  if (!understood) {
    return undefined;
  }
  // `>= 0` is the requirement of a gem that does not care
  if (lower?.inclusive && compareGemVersions(lower.version, "0") === 0) {
    lower = undefined;
  }
  const withinBounds = (version) => {
    const aboveLower = lower
      ? compareGemVersions(version, lower.version)
      : Number.POSITIVE_INFINITY;
    const belowUpper = upper
      ? compareGemVersions(upper.version, version)
      : Number.POSITIVE_INFINITY;
    return (
      (aboveLower > 0 || (aboveLower === 0 && lower.inclusive)) &&
      (belowUpper > 0 || (belowUpper === 0 && upper.inclusive))
    );
  };
  const isExcluded = (version) =>
    excluded.some((aversion) => compareGemVersions(aversion, version) === 0);
  if (
    lower &&
    upper &&
    compareGemVersions(lower.version, upper.version) === 0
  ) {
    if (!lower.inclusive || !upper.inclusive) {
      return null;
    }
    pinned = pinned || lower.version;
  }
  if (pinned) {
    return withinBounds(pinned) && !isExcluded(pinned)
      ? `vers:gem/${pinned}`
      : null;
  }
  if (lower && upper && compareGemVersions(lower.version, upper.version) > 0) {
    return null;
  }
  const constraints = [];
  // Keys of the exclusions kept, so each new one is checked in constant time
  const excludedKeys = new Set();
  for (const version of excluded) {
    // An excluded bound turns the bound exclusive, and an exclusion outside
    // the bounds says nothing
    if (lower && compareGemVersions(version, lower.version) === 0) {
      lower.inclusive = false;
    } else if (upper && compareGemVersions(version, upper.version) === 0) {
      upper.inclusive = false;
    } else if (withinBounds(version)) {
      const key = gemVersionKey(version);
      if (!excludedKeys.has(key)) {
        excludedKeys.add(key);
        constraints.push({ version, text: `!=${version}` });
      }
    }
  }
  if (lower) {
    constraints.push({
      version: lower.version,
      text: `${lower.inclusive ? ">=" : ">"}${lower.version}`,
    });
  }
  if (upper) {
    constraints.push({
      version: upper.version,
      text: `${upper.inclusive ? "<=" : "<"}${upper.version}`,
    });
  }
  if (!constraints.length) {
    return "vers:gem/*";
  }
  constraints.sort((a, b) => compareGemVersions(a.version, b.version));
  return `vers:gem/${constraints.map((c) => c.text).join("|")}`;
}

/**
 * Tells whether a version satisfies every constraint, as
 * Gem::Requirement#satisfied_by? does. Prereleases are not skipped here.
 *
 * @param {string} version Version
 * @param {string[]} requirements One constraint each, such as `~> 1.2`; none
 *   means any version
 * @returns {boolean|undefined} Undefined when the version or a constraint
 *   cannot be read
 */
export function satisfiesRubyRequirements(version, requirements) {
  if (!isComparableGemVersion(version)) {
    return undefined;
  }
  let satisfied = true;
  // Gem::Requirement reads no constraint at all as `>= 0`
  for (const requirement of requirements.length ? requirements : [">= 0"]) {
    const constraint = parseGemConstraint(`${requirement}`);
    if (!constraint || !isComparableGemVersion(constraint.version)) {
      return undefined;
    }
    const { operator, version: bound } = constraint;
    const order = compareGemVersions(version, bound);
    let holds;
    if (operator === "=") {
      holds = order === 0;
    } else if (operator === "!=") {
      holds = order !== 0;
    } else if (operator === ">") {
      holds = order > 0;
    } else if (operator === "<") {
      holds = order < 0;
    } else if (operator === ">=") {
      holds = order >= 0;
    } else if (operator === "<=") {
      holds = order <= 0;
    } else {
      // `~>` bounds the release, so `2.0.0.pre` does not satisfy `~> 1.0`
      const segments = gemVersionSegments(version);
      const found = segments.findIndex(
        (segment) => typeof segment === "string",
      );
      const release = segments
        .slice(0, found === -1 ? segments.length : found)
        .join(".");
      holds =
        order >= 0 && compareGemVersions(release, bumpGemVersion(bound)) < 0;
    }
    satisfied &&= holds;
  }
  return satisfied;
}

// A version with a letter, or with the `-` RubyGems reads as `.pre.`
const GEM_PRERELEASE = /[A-Za-z-]/;

/**
 * The gem home an installed gemspec belongs to: the directory holding the
 * `specifications` directory it is in. Default gems, under
 * `specifications/default`, belong to the same home.
 *
 * @param {string} gemspecFile Path of the gemspec
 * @returns {string|undefined} The gem home, or undefined for a gemspec that is
 *   not installed, such as the source gemspec of a project
 */
export function installedGemHome(gemspecFile) {
  let directory = dirname(resolve(gemspecFile));
  if (
    basename(directory) === "default" &&
    basename(dirname(directory)) === "specifications"
  ) {
    directory = dirname(directory);
  }
  return basename(directory) === "specifications"
    ? dirname(directory)
    : undefined;
}

/**
 * The installed gems that satisfy a dependency. A prerelease is considered only
 * when the requirement names one, as RubyGems does.
 *
 * @param {Map<string, string>} candidates Versions by bom-ref of the installed
 *   gems with the name depended on
 * @param {string[]} requirements Constraints of the dependency
 * @returns {string[]|undefined} bom-refs, or undefined when a candidate or
 *   constraint cannot be read
 */
function findInstalledTargets(candidates, requirements) {
  const prereleaseAllowed = requirements.some((requirement) => {
    const constraint = parseGemConstraint(requirement);
    return constraint && GEM_PRERELEASE.test(constraint.version);
  });
  const targets = [];
  for (const [ref, version] of candidates) {
    const satisfied = satisfiesRubyRequirements(version, requirements);
    if (satisfied === undefined) {
      return undefined;
    }
    if (!satisfied || (!prereleaseAllowed && GEM_PRERELEASE.test(version))) {
      continue;
    }
    targets.push(ref);
  }
  return targets;
}

/**
 * Link installed gems to their runtime dependencies. An edge is added only
 * when exactly one installed gem satisfies the requirement, and no component is
 * added.
 *
 * The gem home of the gem itself comes first. RubyGems also finds the gems that
 * are installed with the interpreter, its default gems in any case, so a
 * dependency that the home does not satisfy is looked for there. The homes of an
 * interpreter are those with default gems. With several, a home such as
 * `vendor/bundle/ruby/3.4.0` names the one it is for. A gem of the interpreter
 * can lack a dependency that is installed only in the home for it, as irb in the
 * JRuby of Logstash lacks reline, and is linked there when there is one such
 * home and Bundler named it after a version of Ruby. No other home is searched, since nothing says that a program uses both.
 *
 * @param {Array<{home: string, isDefault: (boolean|undefined), name: string, version: (string|undefined),
 *   ref: string, dependencies: Array<{name: string, requirements:
 *   (string[]|undefined)}>}>} installedGems One entry per installed gemspec
 * @returns {Array<{ref: string, dependsOn: string[]}>} Dependency entries of
 *   the gems that have an edge, ordered by ref
 */
export function linkInstalledGems(installedGems) {
  const homes = new Map();
  const rubyHomes = new Set();
  for (const { home, isDefault, name, version, ref } of installedGems) {
    if (isDefault) {
      rubyHomes.add(home);
    }
    if (!homes.has(home)) {
      homes.set(home, new Map());
    }
    const names = homes.get(home);
    if (!names.has(name)) {
      names.set(name, new Map());
    }
    names.get(name).set(ref, version);
  }
  // The homes of the interpreters that a home can be for
  const rubiesOf = (home) => {
    const others = [...rubyHomes].filter((rubyHome) => rubyHome !== home);
    const sameAbi = others.filter(
      (rubyHome) => basename(rubyHome) === basename(home),
    );
    return sameAbi.length ? sameAbi : others;
  };
  const gemsIn = (places, name) =>
    new Map(places.flatMap((place) => [...(homes.get(place).get(name) || [])]));
  const onlyHomeFor = new Map(
    [...rubyHomes].map((rubyHome) => {
      const found = [...homes.keys()].filter(
        (home) => !rubyHomes.has(home) && rubiesOf(home).includes(rubyHome),
      );
      const isForRuby =
        found.length === 1 && /^\d+\.\d+\.\d+$/.test(basename(found[0]));
      return [rubyHome, isForRuby ? found : []];
    }),
  );
  const findTarget = (home, { name, requirements }) => {
    const own = findInstalledTargets(
      homes.get(home).get(name) || new Map(),
      requirements,
    );
    let found = own;
    for (const places of [rubiesOf(home), onlyHomeFor.get(home) || []]) {
      if (found && !found.length) {
        found = findInstalledTargets(gemsIn(places, name), requirements);
      }
    }
    return found?.length === 1 ? found[0] : undefined;
  };
  const edges = new Map();
  // Many gems of a home declare the same requirement of a popular gem
  const targets = new Map();
  for (const { home, name, ref, dependencies } of installedGems) {
    for (const dependency of dependencies) {
      if (!dependency.requirements || dependency.name === name) {
        continue;
      }
      const key = JSON.stringify([
        home,
        dependency.name,
        dependency.requirements,
      ]);
      if (!targets.has(key)) {
        targets.set(key, findTarget(home, dependency));
      }
      const target = targets.get(key);
      if (target === undefined) {
        continue;
      }
      if (!edges.has(ref)) {
        edges.set(ref, new Set());
      }
      edges.get(ref).add(target);
    }
  }
  return [...edges.keys()].sort().map((ref) => ({
    ref,
    dependsOn: [...edges.get(ref)].sort(),
  }));
}

/**
 * List the gems a root filesystem holds.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{specs: Map<string, boolean>, checkouts: string[]}} The full name
 *   of each installed gem, with whether it only came with Ruby, and the names
 *   of the git checkouts Bundler made
 */
export function listInstalledGems(rootDir) {
  const specs = new Map();
  const checkouts = [];
  try {
    for (const file of globSync(
      [
        "**/specifications/{,default/}*.gemspec",
        // A repository can hold several gems, each in a directory of its own
        "**/bundler/gems/*/{,*/}*.gemspec",
      ],
      {
        cwd: rootDir,
        dot: true,
        follow: false,
        ignore: ["dev/**", "proc/**", "sys/**"],
        posix: true,
      },
    )) {
      const [, checkout] = file.split("/bundler/gems/");
      const parts = file.split("/");
      const directory = parts.at(-2);
      if (checkout) {
        checkouts.push(checkout.split("/", 1)[0]);
      } else {
        const fullName = parts.at(-1).slice(0, -".gemspec".length);
        const isDefault = directory === "default";
        specs.set(fullName, isDefault && specs.get(fullName) !== false);
      }
    }
  } catch {
    // A directory that cannot be listed holds no gems that could be read
  }
  return { specs, checkouts };
}

// A lockfile describes an installed bundle when at least this part of its gems
// is there. One or two can match by chance, since Ruby brings gems of its own.
const MIN_INSTALLED_SHARE = 1 / 4;

/**
 * Leave out the gems of a lockfile that an image does not hold. Bundler locks
 * the gems of every group, and an image usually has only those to run the
 * program.
 *
 * @param {{pkgList: Object[], dependenciesList: Object[], rootList: string[],
 *   projectGemRefs: string[]}} locked What parseGemfileLockData() returned
 * @param {string} lockFile Path of the lockfile
 * @param {string} rootDir Root filesystem
 * @param {{specs: Map<string, boolean>, checkouts: string[]}} installed
 *   listInstalledGems() of it
 * @param {boolean} installedOnly When false, everything is kept of a lockfile
 *   whose bundle is not in the image at all
 * @returns {{locked: Object, isInstalled: boolean}} The gems to list, and
 *   whether the bundle is installed
 */
export function keepInstalledGems(
  locked,
  lockFile,
  rootDir,
  installed,
  installedOnly = true,
) {
  const propertyOf = (pkg, name) =>
    pkg.properties?.find((property) => property.name === name)?.value;
  const fullNameOf = (pkg) => {
    const platform = gemComponentPlatform(pkg);
    return `${pkg.name}-${pkg.version}${platform === "ruby" ? "" : `-${platform}`}`;
  };
  // A gem that the lockfile serves from git or from a directory of the project
  // is used in place and has no specification in the gem home.
  const isUsedInPlace = (pkg) => {
    const revision = propertyOf(pkg, "cdx:gem:remoteRevision");
    if (revision) {
      return installed.checkouts.some((checkout) =>
        checkout.endsWith(`-${revision.slice(0, 12)}`),
      );
    }
    if (locked.projectGemRefs?.includes(pkg["bom-ref"])) {
      return true;
    }
    const remote = propertyOf(pkg, "cdx:gem:remote");
    if (!remote || /^[a-z][a-z+.-]*:/i.test(remote)) {
      return false;
    }
    const directory = isAbsolute(remote)
      ? join(rootDir, remote)
      : join(dirname(lockFile), remote);
    return (
      isPathInsideProject(directory, rootDir) &&
      safeExistsSync(join(directory, `${pkg.name}.gemspec`))
    );
  };
  const pkgList = locked.pkgList || [];
  // By name, since a gem is locked once for each platform
  const found = new Set();
  const kept = pkgList.filter((pkg) => {
    const isDefault = installed.specs.get(fullNameOf(pkg));
    if (isDefault === false) {
      found.add(pkg.name);
    }
    return isDefault !== undefined || isUsedInPlace(pkg);
  });
  const locks = new Set(pkgList.map((pkg) => pkg.name));
  if (
    !installedOnly &&
    (!found.size || found.size < locks.size * MIN_INSTALLED_SHARE)
  ) {
    return { locked, isInstalled: false };
  }
  const refs = new Set(kept.map((pkg) => pkg["bom-ref"]));
  // A lockfile links to the release for any platform. The image has the one for
  // its own platform instead.
  const releaseOf = (pkg) => `${pkg.name}@${pkg.version}`;
  const byRelease = Map.groupBy(kept, releaseOf);
  const installedRefs = new Map(
    pkgList.flatMap((pkg) => {
      const builds = refs.has(pkg["bom-ref"])
        ? [pkg]
        : byRelease.get(releaseOf(pkg));
      return builds?.length === 1
        ? [[pkg["bom-ref"], builds[0]["bom-ref"]]]
        : [];
    }),
  );
  const keepRefs = (list) => [
    ...new Set(
      (list || []).map((ref) => installedRefs.get(ref)).filter(Boolean),
    ),
  ];
  return {
    locked: {
      ...locked,
      pkgList: kept,
      dependenciesList: (locked.dependenciesList || [])
        .filter(({ ref }) => refs.has(ref))
        .map(({ ref, dependsOn }) => ({
          ref,
          dependsOn: keepRefs(dependsOn),
        })),
      rootList: keepRefs(locked.rootList),
    },
    isInstalled: true,
  };
}

// Ruby engines a version manager or Bundler can name. MRI is `ruby`.
const RUBY_ENGINES = new Set(["ruby", "jruby", "truffleruby"]);
const MAX_PIN_FILE_BYTES = 64 * 1024;
const MAX_GEMFILE_BYTES = 1024 * 1024;
const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;

// An exact version, or a partial one such as `3.3` that pins a series and is
// read as the requirement `~> 3.3.0`.
function rubyPin(engine, text, source) {
  const value = `${text || ""}`.trim();
  if (!value || value.length > 64) {
    return undefined;
  }
  if (engine === "ruby") {
    const version = parseRubyVersion(value);
    if (version) {
      return { engine, version, source };
    }
    if (/^\d+\.\d+$/.test(value)) {
      return { engine, requirement: `~> ${value}.0`, source };
    }
    if (/^\d+$/.test(value)) {
      return { engine, requirement: `~> ${value}.0`, source };
    }
    return undefined;
  }
  return /^\d+(\.\d+){1,3}$/.test(value)
    ? { engine, version: value, source }
    : undefined;
}

/**
 * Read the Ruby a `.ruby-version` file selects, as rbenv, chruby, rvm, asdf
 * and mise read it: `3.3.6`, `ruby-3.3.6`, `3.3`, `jruby-9.4.8.0`,
 * `truffleruby-24.1.0`, `truffleruby+graalvm-24.1.0`. Only the first word
 * counts; comments and blank lines are skipped.
 *
 * @param {string} text file contents
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export function parseRubyVersionFile(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  for (const rawLine of text.slice(0, MAX_PIN_FILE_BYTES).split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim().split(/\s+/)[0];
    if (!line) {
      continue;
    }
    const dash = line.indexOf("-");
    if (dash > 0 && !/^\d/.test(line)) {
      const engine = line.slice(0, dash).split("+")[0];
      if (!RUBY_ENGINES.has(engine)) {
        return undefined;
      }
      return rubyPin(engine, line.slice(dash + 1), ".ruby-version");
    }
    return rubyPin("ruby", line, ".ruby-version");
  }
  return undefined;
}

/**
 * Read the Ruby an asdf `.tool-versions` file selects: the first version on
 * the `ruby` line, e.g. `ruby 3.3.6 3.2.2`.
 *
 * @param {string} text file contents
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export function parseToolVersionsRuby(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  for (const rawLine of text.slice(0, MAX_PIN_FILE_BYTES).split(/\r?\n/)) {
    const words = rawLine.split("#")[0].trim().split(/\s+/);
    if (words[0] !== "ruby" || !words[1]) {
      continue;
    }
    const value = words[1];
    const dash = value.indexOf("-");
    if (dash > 0 && !/^\d/.test(value)) {
      const engine = value.slice(0, dash).split("+")[0];
      return RUBY_ENGINES.has(engine)
        ? rubyPin(engine, value.slice(dash + 1), ".tool-versions")
        : undefined;
    }
    return rubyPin("ruby", value, ".tool-versions");
  }
  return undefined;
}

/**
 * Read the Ruby a mise configuration selects from its `[tools]` table:
 * `ruby = "3.3.6"`, `ruby = ["3.3.6", "3.2"]` or `ruby = { version = "3.3.6" }`.
 *
 * @param {string} text mise.toml contents
 * @param {string} [source="mise.toml"] the file name, for the result
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export function parseMiseRuby(text, source = "mise.toml") {
  if (typeof text !== "string") {
    return undefined;
  }
  let inTools = false;
  for (const rawLine of text.slice(0, MAX_PIN_FILE_BYTES).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("[")) {
      // `[tools]`, `[ tools ]` and `[tools] # pinned` open the same table
      inTools = line.split("#")[0].replace(/\s+/g, "") === "[tools]";
      continue;
    }
    if (!inTools || !/^["']?ruby["']?\s*=/.test(line)) {
      continue;
    }
    const value = line.slice(line.indexOf("=") + 1).trim();
    const quoted = /["']([^"']+)["']/.exec(
      value.startsWith("{") ? value.slice(value.indexOf("version")) : value,
    );
    return quoted ? rubyPin("ruby", quoted[1], source) : undefined;
  }
  return undefined;
}

/**
 * Read the `ruby` directive of a Gemfile: `ruby "3.3.6"`, `ruby "~> 3.3"`,
 * `ruby "3.1.4", engine: "jruby", engine_version: "9.4.8.0"`, or
 * `ruby file: ".ruby-version"`. The Gemfile is never evaluated, so a
 * directive built from an expression, such as `ruby RUBY_VERSION`, says
 * nothing.
 *
 * @param {string} text Gemfile contents
 * @returns {{engine: string, version?: string, requirement?: string,
 *   file?: string, source: string}|undefined}
 */
export function parseGemfileRubyDirective(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  for (const rawLine of text.slice(0, 1024 * 1024).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!/^ruby[\s(]/.test(line)) {
      continue;
    }
    let rest = line.slice(4).trim();
    if (rest.startsWith("(")) {
      rest = rest.slice(1).trim();
    }
    const fileMatch = /^file:\s*/.exec(rest);
    if (fileMatch) {
      const literal = readRubyStringLiteral(rest.slice(fileMatch[0].length));
      return literal?.value && !literal.interpolated
        ? { engine: "ruby", file: literal.value, source: "Gemfile" }
        : undefined;
    }
    const literal = readRubyStringLiteral(rest);
    if (!literal?.value || literal.interpolated) {
      return undefined;
    }
    // `ruby "3.2.2" if ENV["LEGACY"]` holds only on some machines; a later
    // unconditional directive, if any, is the project's.
    if (/(^|[\s,)])(if|unless)\s/.test(literal.rest)) {
      continue;
    }
    const keyword = (name) => {
      const index = rest.indexOf(`${name}:`);
      if (index === -1) {
        return undefined;
      }
      const value = readRubyStringLiteral(
        rest.slice(index + name.length + 1).trim(),
      );
      return value && !value.interpolated ? value.value : undefined;
    };
    const engine = keyword("engine");
    const engineVersion = keyword("engine_version");
    if (engine && engine !== "ruby") {
      if (!RUBY_ENGINES.has(engine) || !engineVersion) {
        return undefined;
      }
      const pin = rubyPin(engine, engineVersion, "Gemfile");
      return pin ? { ...pin, rubyVersion: literal.value } : undefined;
    }
    const value = literal.value.trim();
    const exact = parseRubyVersion(value);
    if (exact) {
      return { engine: "ruby", version: exact, source: "Gemfile" };
    }
    return rubyRequirementToVers([value]) !== undefined
      ? { engine: "ruby", requirement: value, source: "Gemfile" }
      : undefined;
  }
  return undefined;
}

/**
 * Read the `RUBY VERSION` section of a Gemfile.lock, which Bundler writes when
 * the Gemfile has a `ruby` directive: `ruby 3.3.6p108`, `ruby 3.4.0p-1` for a
 * pre-release, or `ruby 3.1.4p0 (jruby 9.4.8.0)` for another engine.
 *
 * @param {string} text Gemfile.lock contents
 * @returns {{engine: string, version: string, patchlevel?: string,
 *   rubyVersion?: string, source: string}|undefined}
 */
export function parseGemfileLockRubyVersion(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    if (lines[index].trim() !== "RUBY VERSION") {
      continue;
    }
    const value = (lines[index + 1] || "").trim();
    const match =
      /^ruby (\d+\.\d+\.\d+)(?:p(-?\d+))?(?: \((jruby|truffleruby) (\d+(?:\.\d+){1,3})\))?$/.exec(
        value,
      );
    if (!match) {
      return undefined;
    }
    if (match[3]) {
      return {
        engine: match[3],
        version: match[4],
        rubyVersion: match[1],
        source: "Gemfile.lock",
      };
    }
    const result = {
      engine: "ruby",
      version: match[1],
      source: "Gemfile.lock",
    };
    if (match[2] !== undefined && match[2] !== "-1") {
      result.patchlevel = match[2];
    } else if (match[2] === "-1") {
      // A pre-release or development build, whose tag Bundler does not record
      result.prerelease = true;
    }
    return result;
  }
  return undefined;
}

// A pin file is read only when it is a regular file inside the project and
// within a size cap: a repository can commit `.tool-versions -> /dev/zero` or
// a FIFO, which an unbounded read would never finish.
function readPinFile(file, projectRoot, maxBytes = MAX_PIN_FILE_BYTES) {
  return readRegularTextFile(file, maxBytes, projectRoot);
}

/**
 * Collect every Ruby a project directory declares, from the Gemfile.lock
 * `RUBY VERSION` section, `.ruby-version`, `.tool-versions`, mise.toml and the
 * Gemfile `ruby` directive. Each declaration names its source.
 *
 * @param {string} projectPath project directory
 * @param {string} [lockData] Gemfile.lock contents, when already read
 * @returns {Array<{engine: string, version?: string, requirement?: string,
 *   patchlevel?: string, source: string, path: string}>}
 */
export function collectProjectRubyDeclarations(projectPath, lockData) {
  const declarations = [];
  const add = (declaration, path) => {
    if (declaration) {
      declarations.push({ ...declaration, path });
    }
  };
  const lockFile = join(projectPath, "Gemfile.lock");
  add(
    parseGemfileLockRubyVersion(
      lockData === undefined
        ? readPinFile(lockFile, projectPath, MAX_LOCKFILE_BYTES)
        : lockData,
    ),
    lockFile,
  );
  const versionFile = join(projectPath, ".ruby-version");
  add(parseRubyVersionFile(readPinFile(versionFile, projectPath)), versionFile);
  const toolVersions = join(projectPath, ".tool-versions");
  add(
    parseToolVersionsRuby(readPinFile(toolVersions, projectPath)),
    toolVersions,
  );
  for (const name of ["mise.toml", ".mise.toml", ".config/mise.toml"]) {
    const miseFile = join(projectPath, name);
    add(parseMiseRuby(readPinFile(miseFile, projectPath), name), miseFile);
  }
  const gemfile = join(projectPath, "Gemfile");
  const directive = parseGemfileRubyDirective(
    readPinFile(gemfile, projectPath, MAX_GEMFILE_BYTES),
  );
  if (directive?.file) {
    // `ruby file: ".ruby-version"` reads the version from that file, relative
    // to the Gemfile; a path out of the project is not followed.
    const target = resolve(projectPath, directive.file);
    const inside = relative(resolve(projectPath), target);
    if (inside && !inside.startsWith("..") && !isAbsolute(inside)) {
      // Bundler reads .tool-versions and mise.toml through `ruby file:` too
      const text = readPinFile(target, projectPath);
      const name = basename(target);
      const fromFile =
        name === ".tool-versions"
          ? parseToolVersionsRuby(text)
          : name.endsWith(".toml")
            ? parseMiseRuby(text)
            : parseRubyVersionFile(text);
      add(fromFile ? { ...fromFile, source: "Gemfile" } : undefined, gemfile);
    }
  } else {
    add(directive, gemfile);
  }
  return declarations;
}

// The Ruby a lockfile was resolved with is what the project ran on; the pin
// files say what developers select; the Gemfile says what Bundler accepts.
const DECLARATION_PRECEDENCE = [
  "Gemfile.lock",
  ".ruby-version",
  ".tool-versions",
  "mise.toml",
  ".mise.toml",
  ".config/mise.toml",
  "Gemfile",
];

/**
 * Settle the Ruby a project runs on from its declarations: the exact version
 * of the most authoritative source that has one, and the requirements of the
 * sources that only constrain it.
 *
 * @param {Array<Object>} declarations result of collectProjectRubyDeclarations
 * @returns {{engine: string, version?: string, patchlevel?: string,
 *   prerelease?: boolean, rubyVersion?: string, source?: string,
 *   requirements: string[], conflicts: string[]}|undefined}
 */
export function resolveProjectRuby(declarations) {
  if (!declarations?.length) {
    return undefined;
  }
  const ordered = [...declarations].sort(
    (a, b) =>
      DECLARATION_PRECEDENCE.indexOf(a.source) -
      DECLARATION_PRECEDENCE.indexOf(b.source),
  );
  let exact = ordered.find((declaration) => declaration.version);
  // Bundler records a pre-release as `ruby 3.4.0p-1`, without its tag. A pin
  // that names the tag of that same version says which pre-release it is.
  const lockedPrerelease = exact?.prerelease ? exact : undefined;
  if (lockedPrerelease) {
    exact =
      ordered.find(
        (declaration) =>
          declaration.engine === lockedPrerelease.engine &&
          declaration.version?.startsWith(`${lockedPrerelease.version}-`),
      ) || lockedPrerelease;
  }
  const requirements = ordered
    .filter((declaration) => declaration.requirement)
    .map((declaration) => declaration.requirement);
  const result = {
    engine: exact?.engine || "ruby",
    requirements,
    conflicts: [],
  };
  if (exact) {
    for (const key of [
      "version",
      "patchlevel",
      "prerelease",
      "rubyVersion",
      "source",
    ]) {
      if (exact[key] !== undefined) {
        result[key] = exact[key];
      }
    }
    for (const other of ordered) {
      if (
        other !== exact &&
        other !== lockedPrerelease &&
        other.version &&
        (other.engine !== exact.engine || other.version !== exact.version)
      ) {
        result.conflicts.push(
          `${other.source}: ${other.engine} ${other.version}`,
        );
      }
    }
  }
  return result;
}

/**
 * Describe the Ruby runtime of a project as one external `platform`
 * component, and make the components that declare a `required_ruby_version`
 * depend on it (discussion 4409).
 *
 * When the project pins a Ruby (Gemfile.lock `RUBY VERSION`, `.ruby-version`,
 * `.tool-versions`, mise or the Gemfile `ruby` directive), the component names
 * that version, `pkg:generic/ruby@3.3.6`, with the CPE a scanner matches
 * interpreter advisories by. The requirements of the gems then stay in the
 * `cdx:ruby:requiredVersionRange` property, since CycloneDX allows a
 * `versionRange` only on a component without a version.
 *
 * Without a pin, the component stands for the Ruby the bundle as a whole runs
 * on, so its `versionRange` is the intersection of every requirement that
 * could be read, in the `vers` syntax CycloneDX mandates for the field. Each
 * component's own requirement stays in its `cdx:gem:rubyVersionSpecifiers`
 * property. One runtime component per distinct requirement would describe the
 * same interpreter many times over: a modest bundle spells `>= 2.x` a dozen
 * ways.
 *
 * The type is `platform`, the CycloneDX type for a runtime environment that
 * interprets software, and the one cdxgen gives the Ruby it finds in the
 * build environment. A range is not a version, so an unpinned purl names none.
 *
 * `isExternal` and `versionRange` are CycloneDX 1.7 fields. A pinned runtime
 * also carries the `cdx:ruby:isExternal` property, which says the interpreter
 * comes with the deployment environment in a BOM of an older spec; the caller
 * decides whether such a BOM should carry an unpinned runtime at all.
 *
 * @param {Array} pkgList Components
 * @param {object} parentComponent The metadata.component, when the project is
 *   itself a gem
 * @param {Array} dependencies Dependency edges
 * @param {object} [projectRuby] result of resolveProjectRuby
 * @returns {{pkgList: Array, dependencies: Array}} Components and edges with
 *   the runtime component added
 */
export function addRubyRuntimeComponent(
  pkgList,
  parentComponent,
  dependencies,
  projectRuby,
) {
  const requirements = [];
  const declaringRefs = new Set();
  for (const component of [...pkgList, parentComponent]) {
    const requirement = component?.["bom-ref"]
      ? component.properties
          ?.find((prop) => prop.name === "cdx:gem:rubyVersionSpecifiers")
          ?.value?.trim()
      : undefined;
    // A requirement that cannot be read, such as an interpolated expression,
    // neither narrows the range nor links its gem to the runtime
    if (requirement && rubyRequirementToVers([requirement]) !== undefined) {
      requirements.push(requirement);
      declaringRefs.add(component["bom-ref"]);
    }
  }
  for (const requirement of projectRuby?.requirements || []) {
    if (rubyRequirementToVers([requirement]) !== undefined) {
      requirements.push(requirement);
    }
  }
  const pinned = projectRuby?.version;
  if (!pinned && !requirements.length) {
    return { pkgList, dependencies };
  }
  if (projectRuby && parentComponent?.["bom-ref"]) {
    declaringRefs.add(parentComponent["bom-ref"]);
  }
  const versionRange = requirements.length
    ? rubyRequirementToVers(requirements)
    : undefined;
  let runtimeComponent;
  if (pinned) {
    runtimeComponent = createRubyRuntimeComponent(pinned, {
      engine: projectRuby.engine,
      // Bundler records no tag for a pre-release, so no CPE can name it
      withCpe: !projectRuby.prerelease,
    });
    runtimeComponent.scope = "required";
    runtimeComponent.isExternal = true;
    const properties = [
      { name: "cdx:ruby:isExternal", value: "true" },
      { name: "cdx:ruby:versionSource", value: projectRuby.source },
    ];
    if (projectRuby.prerelease) {
      // Not the release of that number, and no tag says which pre-release
      properties.push({ name: "cdx:ruby:prerelease", value: "true" });
    }
    if (projectRuby.patchlevel !== undefined) {
      properties.push({
        name: "cdx:ruby:patchlevel",
        value: projectRuby.patchlevel,
      });
    }
    if (projectRuby.rubyVersion) {
      properties.push({
        name: "cdx:ruby:languageVersion",
        value: projectRuby.rubyVersion,
      });
    }
    if (versionRange) {
      properties.push({
        name: "cdx:ruby:requiredVersionRange",
        value: versionRange,
      });
    }
    if (projectRuby.conflicts?.length) {
      properties.push({
        name: "cdx:ruby:conflictingDeclarations",
        value: projectRuby.conflicts.join(", "),
      });
    }
    runtimeComponent.properties = properties;
  } else {
    const runtimeRef = genericPurl("ruby");
    runtimeComponent = {
      type: "platform",
      name: "ruby",
      scope: "required",
      // The interpreter comes with the deployment environment, not with the
      // product the BOM describes
      isExternal: true,
      purl: runtimeRef,
      "bom-ref": runtimeRef,
    };
    if (versionRange) {
      runtimeComponent.versionRange = versionRange;
    } else {
      thoughtLog(
        "The Ruby version requirements of the gems exclude each other, so the Ruby runtime component carries no version range.",
        { requirements },
      );
    }
  }
  const runtimeRef = runtimeComponent["bom-ref"];
  const describedRefs = new Set(dependencies.map((d) => d.ref));
  const outDependencies = dependencies.map((d) =>
    declaringRefs.has(d.ref)
      ? {
          ...d,
          dependsOn: [...new Set([...(d.dependsOn || []), runtimeRef])].sort(),
        }
      : d,
  );
  for (const ref of declaringRefs) {
    if (!describedRefs.has(ref)) {
      outDependencies.push({ ref, dependsOn: [runtimeRef] });
    }
  }
  if (!describedRefs.has(runtimeRef)) {
    outDependencies.push({ ref: runtimeRef, dependsOn: [] });
  }
  return {
    pkgList: [...pkgList, runtimeComponent],
    dependencies: outDependencies,
  };
}
