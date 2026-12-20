import path from "node:path";

import { isCredentialKeyName } from "./credentialNames.js";

const DANGEROUS_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const INLINE_CREDENTIAL_PATTERNS = [
  /\bAKIA[0-9A-Z]{16}\b/gu,
  /\bASIA[0-9A-Z]{16}\b/gu,
  // RFC 6750 token characters, and `%` for a percent-encoded token. No
  // trailing boundary, so the `=` padding of a base64 token is covered.
  /\bbearer\s+[a-z0-9._~+/%=-]{16,}/giu,
  // Stripe-style sk_live_/pk_test_ keys, and the hyphen-delimited shape used
  // by OpenAI (sk-proj-…, sk-…), Anthropic (sk-ant-…) and OpenRouter (sk-or-…).
  /\b(?:sk|rk|pk)(?:(?:-[a-z0-9]+)?_[a-z0-9_-]{8,}|-[a-z0-9_-]{20,})\b/giu,
  /\bgh[pousr]_[a-z0-9]{20,}\b/giu,
  /\bAIza[0-9A-Za-z_-]{20,}\b/gu,
  /\bxox[baprs]-[a-z0-9-]{10,}\b/giu,
  /\bnpm_[a-z0-9]{20,}\b/giu,
];
// The GitLab prefixes need a check that tells a descriptive branch name from a
// token. The match is the bounded start of the token and the rest of its
// alphabet, so a long token is redacted whole and nothing is retried.
const INLINE_CHECKED_PATTERNS = [
  {
    re: /(?<![A-Za-z0-9])gl(?:pat|oas|dt|rt|ptt|imt|soat|cbt|ffct|ft|agent)-([a-z0-9_-]{20,255})([a-z0-9_-]*)/giu,
    isToken: (match) =>
      !isDescriptiveName(`${match[1]}${match[2]}`.toLowerCase()),
  },
];
const SENSITIVE_KEY_PATTERN =
  /(?:(?:access|api|private)[-_]?key|auth(?:orization)?|bearer|cookie|credential|passphrase|passwd|password|pwd|secret|session|token|(?:creds?|pass)$)/iu;

// A name ending in `key` or `keys` is sensitive only when it is `key` itself
// or a credential qualifier comes before it, so `sort_key` and `projectKey`
// stay readable.
function isSensitiveKeyName(name) {
  return SENSITIVE_KEY_PATTERN.test(name) || isCredentialKeyName(name);
}
const JSON_PROPERTY_NAMES = new Set([
  "cdx:agent:permission",
  "cdx:mcp:toolAnnotations",
  "cdx:skill:metadata",
  "cdx:ai:codegen:evidence:json",
]);
const URL_PATTERN = /https?:\/\/[^\s<>"'),\]]+/giu;
const MAX_STRUCTURE_DEPTH = 6;
// What an RFC 3986 path may hold as it is: unreserved characters, sub-delims,
// ":", "@", "/" and well-formed percent-escapes. A query or fragment may also
// hold "?". Everything else is percent-encoded.
const URI_PATH_UNSAFE =
  /%(?![0-9A-Fa-f]{2})|[^A-Za-z0-9\-._~!$&'()*+,;=:@/%]/gu;
const URI_QUERY_UNSAFE =
  /%(?![0-9A-Fa-f]{2})|[^A-Za-z0-9\-._~!$&'()*+,;=:@/?%]/gu;
const URI_SCHEME_AUTHORITY = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*/u;
const UTF8_ENCODER = new TextEncoder();
const URL_WHITESPACE = new Set([" ", "\t", "\n", "\r", "\f", "\v"]);
// Characters that separate the items of a list of URLs.
const URL_LIST_SEPARATORS = new Set([",", ";", "|", '"', "'", "`"]);
// Characters that can close a quoted, bracketed, listed or sentence-final
// URL. A run of them at the end of a removed query or fragment is kept.
const URL_TRAILERS = new Set([
  ",",
  ";",
  ".",
  '"',
  "'",
  "`",
  ")",
  "]",
  "}",
  ">",
]);

function isUrlSchemeChar(character) {
  return (
    (character >= "a" && character <= "z") ||
    (character >= "A" && character <= "Z") ||
    (character >= "0" && character <= "9") ||
    character === "+" ||
    character === "-" ||
    character === "."
  );
}

// Index of the first character of the scheme whose "://" is at schemeEnd,
// never before floor.
function urlSchemeStart(text, schemeEnd, floor) {
  let start = schemeEnd;
  while (start > floor && isUrlSchemeChar(text[start - 1])) {
    start -= 1;
  }
  return start;
}

const BRACKET_OPENERS = new Map([
  [")", "("],
  ["]", "["],
  ["}", "{"],
  [">", "<"],
]);
const OPENING_BRACKETS = new Set(BRACKET_OPENERS.values());

// The separators, quotes and closing brackets at the end of a removed query
// or fragment (text[start, end)) that belong to the text around the URL. A
// closing bracket that closes one left open inside the query, as in the `{t}`
// of `?token={t}`, is part of the query.
function closingTrailer(text, start, end) {
  let trailerStart = end;
  while (trailerStart - 1 > start && URL_TRAILERS.has(text[trailerStart - 1])) {
    trailerStart -= 1;
  }
  const open = new Map();
  for (let index = start; index < trailerStart; index += 1) {
    const character = text[index];
    const opener = BRACKET_OPENERS.get(character);
    if (opener) {
      open.set(opener, Math.max(0, (open.get(opener) ?? 0) - 1));
    } else if (OPENING_BRACKETS.has(character)) {
      open.set(character, (open.get(character) ?? 0) + 1);
    }
  }
  let trailer = "";
  for (const character of text.slice(trailerStart, end)) {
    const opener = BRACKET_OPENERS.get(character);
    if (opener && (open.get(opener) ?? 0) > 0) {
      open.set(opener, open.get(opener) - 1);
    } else {
      trailer += character;
    }
  }
  return trailer;
}

function isAsciiAlphanumeric(character) {
  return (
    (character >= "a" && character <= "z") ||
    (character >= "A" && character <= "Z") ||
    (character >= "0" && character <= "9")
  );
}

// Characters besides letters and digits that an RFC 3986 userinfo or host
// may hold as written: unreserved, sub-delims, ":" and the "%" of an escape.
// "@" ends the userinfo and "[" and "]" enclose an IP literal.
const AUTHORITY_SYMBOLS = new Set([..."-._~!$&'()*+,;=:%@[]"]);

// Characters after which two slashes can start a network-path reference
// (RFC 3986 section 4.2) in free text, as in `--registry=//host/npm/` or
// `url: "//host/npm/"`. White space and the start of the text also count.
const NETWORK_PATH_OPENERS = new Set(["=", '"', "'", "`", "(", ",", "<"]);

/**
 * Read the authority after the two slashes at `index` and report whether it
 * is `userinfo@host` with a credential: a userinfo that holds a ":" and no
 * bracket, over a host that starts with a letter, a digit or "[". `end` is
 * where the authority characters stop, which is never inside a later "//".
 *
 * @param {string} text Text to read
 * @param {number} index Index of the first of the two slashes
 * @returns {{ credential: boolean, end: number }} Whether a credential was found, and where the authority ends
 */
function readNetworkPathAuthority(text, index) {
  const start = index + 2;
  let end = start;
  let at = -1;
  let firstColon = -1;
  let firstBracket = -1;
  while (end < text.length) {
    const character = text[end];
    if (!isAsciiAlphanumeric(character) && !AUTHORITY_SYMBOLS.has(character)) {
      break;
    }
    if (character === "@") {
      at = end;
    } else if (character === ":" && firstColon === -1) {
      firstColon = end;
    } else if (
      (character === "[" || character === "]") &&
      firstBracket === -1
    ) {
      firstBracket = end;
    }
    end += 1;
  }
  const host = text[at + 1];
  const credential =
    at > start &&
    firstColon !== -1 &&
    firstColon < at &&
    (firstBracket === -1 || firstBracket > at) &&
    at + 1 < end &&
    (isAsciiAlphanumeric(host) || host === "[");
  return { credential, end };
}

/**
 * Index of the next network-path reference at or after `from` whose
 * authority carries a credential, or -1. Each candidate's authority is read
 * forward once and the search goes on after it, so the work stays linear in
 * the length of the text.
 *
 * @param {string} text Text to search
 * @param {number} from Index to start at
 * @returns {number} Index of the two slashes, or -1
 */
function nextNetworkPathWithCredential(text, from) {
  let index = text.indexOf("//", from);
  while (index !== -1) {
    let next = index + 2;
    const before = text[index - 1];
    if (
      index === 0 ||
      URL_WHITESPACE.has(before) ||
      NETWORK_PATH_OPENERS.has(before)
    ) {
      const authority = readNetworkPathAuthority(text, index);
      if (authority.credential) {
        return index;
      }
      next = Math.max(next, authority.end);
    }
    index = text.indexOf("//", next);
  }
  return -1;
}

// Query parameters that name what a URL points at and never carry a
// credential. Only these survive in a BOM URL, so a signed or tokenised URL
// loses everything it needs to be used, and a parameter that is not listed is
// dropped. Names are compared in lower case.
const SAFE_QUERY_PARAMETERS = new Set([
  // NuGet: v3 feed and registration URLs, the search service, the gallery
  // and the license and project links in a nuspec (go.microsoft.com/fwlink).
  "api-version",
  "q",
  "prerelease",
  "semverlevel",
  "packagetype",
  "skip",
  "take",
  "_src",
  "linkid",
  // Azure DevOps and other web UIs that address a version or a path.
  "version",
  "id",
  "path",
  "_a",
  // Go module proxies and vanity import paths.
  "go-get",
  // git sources written as URLs by uv, pip, Terraform, Cargo, Go and Bazel,
  // and the pip and Terraform options that choose what is fetched.
  "ref",
  "rev",
  "tag",
  "branch",
  "commit",
  "subdirectory",
  "egg",
  "depth",
  "archive",
  // Digests a package index appends to a file URL.
  "sha1",
  "sha256",
  "sha384",
  "sha512",
  "md5",
  // Marketplaces and registries that name the item in the query.
  "itemname",
  "name",
  "format",
  "type",
  "platform",
  "arch",
  "os",
  "ns",
]);
// Parameters that sign a URL or hold a secret. One of them anywhere in the
// query removes the whole query, since a signed URL's other parameters (the
// expiry, the key id, the policy) describe how to use the signature. This
// covers the AWS (`X-Amz-*`), Google (`X-Goog-*`), Azure SAS (`sv`, `se`,
// `sp`, `sr`, `sig` and the key-delegation fields), CloudFront and Alibaba
// OSS shapes, besides every name isSensitiveKeyName() accepts.
const SIGNING_QUERY_PARAMETERS = new Set([
  "sig",
  "signature",
  "sv",
  "se",
  "sp",
  "sr",
  "st",
  "spr",
  "srt",
  "ss",
  "sip",
  "si",
  "skoid",
  "sktid",
  "skt",
  "ske",
  "sks",
  "skv",
  "policy",
  "key-pair-id",
  "googleaccessid",
  "awsaccesskeyid",
  "ossaccesskeyid",
  "expires",
  "key",
  "code",
  "sas",
  "apikey",
  "api_key",
  "client_secret",
  "id_token",
  "access_token",
]);
const SIGNING_QUERY_PREFIXES = ["x-amz-", "x-goog-", "x-ms-", "x-oss-"];
// What a kept value may hold: a version, a ref, a path or a search term. A
// value with anything else, or a longer one, is dropped.
const SAFE_QUERY_VALUE = /^[A-Za-z0-9._~:/+,%-]{0,256}$/u;

function safeDecode(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function isSigningQueryName(name) {
  return (
    SIGNING_QUERY_PARAMETERS.has(name) ||
    SIGNING_QUERY_PREFIXES.some((prefix) => name.startsWith(prefix)) ||
    isSensitiveKeyName(name)
  );
}

/**
 * Reduce the query string of a URL to the parameters that name what the URL
 * points at, such as NuGet's `api-version`, a git `ref` or Go's `go-get`.
 * Credentials never pass: a parameter that is not on the list of safe names
 * is dropped, a value that is not plain text or that holds a token shape is
 * dropped, and a query with a signing or secret parameter (`sig`,
 * `X-Amz-Signature`, `token`, an SAS `sv`, ...) is removed whole. Parameters
 * that stay keep their order and spelling.
 *
 * @param {unknown} query Query string, without the leading `?`
 * @returns {string} The safe parameters joined with `&`, empty when none stay
 */
export function sanitizeUrlQuery(query) {
  const text = String(query ?? "");
  if (!text) {
    return "";
  }
  const kept = [];
  for (const pair of text.split("&")) {
    if (!pair) {
      continue;
    }
    const equals = pair.indexOf("=");
    const name = safeDecode(equals === -1 ? pair : pair.slice(0, equals))
      .trim()
      .toLowerCase();
    if (isSigningQueryName(name)) {
      return "";
    }
    if (equals === -1 || !SAFE_QUERY_PARAMETERS.has(name)) {
      continue;
    }
    const value = pair.slice(equals + 1);
    if (
      SAFE_QUERY_VALUE.test(value) &&
      !hasInlineCredential(safeDecode(value))
    ) {
      kept.push(pair);
    }
  }
  return kept.join("&");
}

/**
 * Remove the parts of every URL in a text that can carry a credential: the
 * userinfo before `@`, the query string and the fragment. Any scheme is
 * handled, such as `sparse+https://`, `ssh://` or `jdbc:postgresql://`.
 *
 * A network-path reference (RFC 3986 section 4.2) has no scheme, as in
 * `--registry=//user:password@host/npm/`. Two slashes are read as one when
 * they start the text or follow white space, `=`, a quote, `(`, `,` or `<`,
 * and the userinfo before `@` holds a `:`. A comment such as `// see
 * user@example.com` or a bare `//name@host` is left as written.
 *
 * A userinfo or query may hold `;`, `,`, quotes and other characters that
 * also separate the items of a list, so none of them ends a URL early. The
 * authority and path of a URL end at white space, `?`, `#` or the scheme of
 * the next URL. A query or fragment ends at white space or at the scheme of a
 * next URL that follows a list separator. The separators, quotes, periods and
 * closing brackets at its end are kept, except a bracket that closes one
 * opened inside the query, as in `?token={t}`. A password that holds white
 * space, `/`, `?` or `#` cannot be told apart from the text around it and is
 * not recognised.
 *
 * The text is scanned once, so the work stays linear in its length.
 *
 * @param {unknown} value Text that may contain URLs
 * @returns {string} The text with URL userinfo, queries and fragments removed
 */
export function stripUrlCredentials(value) {
  const text = String(value ?? "");
  let schemeEnd = text.indexOf("://");
  let networkPath = nextNetworkPathWithCredential(text, 0);
  if (schemeEnd === -1 && networkPath === -1) {
    return text;
  }
  let result = "";
  let cursor = 0;
  while (schemeEnd !== -1 || networkPath !== -1) {
    const start =
      networkPath !== -1 && (schemeEnd === -1 || networkPath < schemeEnd)
        ? networkPath + 2
        : schemeEnd + 3;
    const nextSchemeEnd = text.indexOf("://", start);
    const limit =
      nextSchemeEnd === -1
        ? text.length
        : urlSchemeStart(text, nextSchemeEnd, start);
    let hostStart = start;
    let inAuthority = true;
    let pathEnd = start;
    while (pathEnd < limit) {
      const character = text[pathEnd];
      if (
        URL_WHITESPACE.has(character) ||
        character === "?" ||
        character === "#"
      ) {
        break;
      }
      if (inAuthority) {
        if (character === "/") {
          inAuthority = false;
        } else if (character === "@") {
          hostStart = pathEnd + 1;
        }
      }
      pathEnd += 1;
    }
    let end = pathEnd;
    let trailer = "";
    if (text[pathEnd] === "?" || text[pathEnd] === "#") {
      end = pathEnd + 1;
      while (end < text.length && !URL_WHITESPACE.has(text[end])) {
        end += 1;
      }
      let nested = text.indexOf("://", pathEnd);
      while (nested !== -1 && nested < end) {
        const nestedStart = urlSchemeStart(text, nested, pathEnd);
        if (
          nestedStart > pathEnd + 1 &&
          URL_LIST_SEPARATORS.has(text[nestedStart - 1])
        ) {
          end = nestedStart;
          trailer = text[nestedStart - 1];
          break;
        }
        nested = text.indexOf("://", nested + 3);
      }
      if (!trailer) {
        trailer = closingTrailer(text, pathEnd, end);
      }
    }
    let query = "";
    if (text[pathEnd] === "?") {
      const queryEnd = end - trailer.length;
      const fragmentStart = text.indexOf("#", pathEnd);
      const kept = sanitizeUrlQuery(
        text.slice(
          pathEnd + 1,
          fragmentStart !== -1 && fragmentStart < queryEnd
            ? fragmentStart
            : queryEnd,
        ),
      );
      query = kept ? `?${kept}` : "";
    }
    result += `${text.slice(cursor, start)}${text.slice(hostStart, pathEnd)}${query}${trailer}`;
    cursor = end;
    schemeEnd = text.indexOf("://", end);
    // The next network-path reference is searched for again only once this
    // URL has passed it, so no part of the text is searched twice.
    if (networkPath !== -1 && networkPath < end) {
      networkPath = nextNetworkPathWithCredential(text, end);
    }
  }
  return result + text.slice(cursor);
}

function sanitizeUrlForBom(value) {
  // The URL parser reads `jdbc:mysql://user:pass@host` as an opaque path, so
  // every `scheme://` authority loses its userinfo first.
  const input = stripUrlCredentials(
    (typeof value === "string" || value instanceof URL
      ? String(value)
      : ""
    ).trim(),
  );
  if (!input) {
    return input;
  }
  // A value that is a whole network-path reference, such as
  // `//token@host/path`, is parsed as https and written back without the
  // scheme, so it loses a userinfo without a ":" too.
  const networkPath = input.startsWith("//");
  try {
    const parsed = new URL(networkPath ? `https:${input}` : input);
    parsed.username = "";
    parsed.password = "";
    parsed.search = sanitizeUrlQuery(parsed.search.slice(1));
    parsed.hash = "";
    const serialized = parsed.toString();
    return networkPath ? serialized.slice("https:".length) : serialized;
  } catch {
    return stripUnparsedHttpUrl(input);
  }
}

/**
 * Remove the user-info, query and fragment of an http(s) URL that the URL
 * parser rejects, such as one with a non-numeric port, by position in the
 * text. Other schemes go through stripUrlCredentials().
 *
 * @param {string} input URL text
 * @returns {string} The URL without user-info, query and fragment
 */
function stripUnparsedHttpUrl(input) {
  const schemeEnd = input.indexOf("://");
  const scheme = input.slice(0, schemeEnd).toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return stripUrlCredentials(input);
  }
  const authorityStart = schemeEnd + 3;
  let end = input.length;
  for (const delimiter of ["?", "#"]) {
    const delimiterIndex = input.indexOf(delimiter, authorityStart);
    if (delimiterIndex !== -1 && delimiterIndex < end) {
      end = delimiterIndex;
    }
  }
  const pathStart = input.indexOf("/", authorityStart);
  const authorityEnd = pathStart === -1 || pathStart > end ? end : pathStart;
  const userInfoEnd = input.lastIndexOf("@", authorityEnd - 1);
  const hostStart =
    userInfoEnd >= authorityStart ? userInfoEnd + 1 : authorityStart;
  let query = "";
  if (input[end] === "?") {
    const fragmentStart = input.indexOf("#", end);
    const kept = sanitizeUrlQuery(
      input.slice(end + 1, fragmentStart === -1 ? undefined : fragmentStart),
    );
    query = kept ? `?${kept}` : "";
  }
  return input.slice(0, authorityStart) + input.slice(hostStart, end) + query;
}

function isJwtWordChar(character) {
  return (
    (character >= "a" && character <= "z") ||
    (character >= "A" && character <= "Z") ||
    (character >= "0" && character <= "9") ||
    character === "_"
  );
}

function isJwtChar(character) {
  return isJwtWordChar(character) || character === "-" || character === ".";
}

/**
 * Find the JSON Web Token shapes in a text: `eyJ` (any case) at a word
 * boundary, then a segment of `[A-Za-z0-9_-]`, a dot, and at least two more
 * dot-separated parts, ending at a word character. A regular expression for
 * this shape backtracks over every `eyJ` in a long run without dots, so the
 * text is scanned once instead: each run of token characters is visited once
 * and its dots are found with pointers that only move forward.
 *
 * @param {string} text Text to search
 * @returns {Array<[number, number]>} Start and end offsets of each match
 */
function findJwtSpans(text) {
  const spans = [];
  let index = 0;
  while (index < text.length) {
    if (!isJwtChar(text[index])) {
      index += 1;
      continue;
    }
    const runStart = index;
    while (index < text.length && isJwtChar(text[index])) {
      index += 1;
    }
    const runEnd = index;
    let lastWord = runEnd - 1;
    while (lastWord >= runStart && !isJwtWordChar(text[lastWord])) {
      lastWord -= 1;
    }
    let firstDot = runStart;
    let secondDot = runStart;
    let candidate = runStart;
    while (candidate + 3 <= lastWord) {
      const head = text.slice(candidate, candidate + 3).toLowerCase();
      const boundary = candidate === 0 || !isJwtWordChar(text[candidate - 1]);
      if (head !== "eyj" || !boundary) {
        candidate += 1;
        continue;
      }
      if (firstDot < candidate + 3) {
        firstDot = candidate + 3;
      }
      while (firstDot < runEnd && text[firstDot] !== ".") {
        firstDot += 1;
      }
      if (secondDot < firstDot + 2) {
        secondDot = firstDot + 2;
      }
      while (secondDot < runEnd && text[secondDot] !== ".") {
        secondDot += 1;
      }
      if (
        firstDot > candidate + 3 &&
        firstDot < runEnd &&
        secondDot < lastWord
      ) {
        spans.push([candidate, lastWord + 1]);
        break;
      }
      candidate += 1;
    }
  }
  return spans;
}

function redactJwts(text) {
  const spans = findJwtSpans(text);
  if (!spans.length) {
    return text;
  }
  let result = "";
  let cursor = 0;
  for (const [start, end] of spans) {
    result += `${text.slice(cursor, start)}[redacted]`;
    cursor = end;
  }
  return result + text.slice(cursor);
}

function sanitizeTextForBom(value) {
  let sanitized = stripUrlCredentials(value);
  // A URL template such as `https://h/users/{id}` is kept as written once
  // stripUrlCredentials() has removed its userinfo, query and fragment; the
  // parser would percent-encode its braces.
  sanitized = sanitized.replace(URL_PATTERN, (match) =>
    match.includes("{") || match.includes("}")
      ? match
      : sanitizeUrlForBom(match),
  );
  for (const pattern of INLINE_CREDENTIAL_PATTERNS) {
    sanitized = sanitized.replace(pattern, "[redacted]");
  }
  for (const { re, isToken } of INLINE_CHECKED_PATTERNS) {
    sanitized = sanitized.replace(re, (...match) =>
      isToken(match) ? "[redacted]" : match[0],
    );
  }
  return redactJwts(sanitized);
}

const EXECUTABLE_EXTENSIONS = [
  ".bat",
  ".bin",
  ".cjs",
  ".cmd",
  ".com",
  ".exe",
  ".jar",
  ".js",
  ".mjs",
  ".ps1",
  ".py",
  ".rb",
  ".sh",
  ".ts",
  ".tsx",
];

function startsWithPathRoot(token) {
  return (
    token.startsWith("/") ||
    token.startsWith("\\") ||
    (isAsciiAlphanumeric(token[0]) &&
      !(token[0] >= "0" && token[0] <= "9") &&
      token[1] === ":" &&
      token[2] === "\\")
  );
}

/**
 * Read an executable written as an absolute path that may have spaces in its
 * directory names, such as `C:\Program Files\nodejs\node.exe --inspect`.
 * Words are added to the path until one holds a path separator and ends in a
 * known executable extension, so the file name never holds a space. A word
 * that starts an option or another absolute path ends the search, and so does
 * the end of the text.
 *
 * @param {string} command Trimmed command text
 * @returns {string|undefined} The executable path, or undefined when no such
 *   path is found
 */
function absolutePathExecutable(command) {
  if (!startsWithPathRoot(command)) {
    return undefined;
  }
  const words = command.split(/\s+/u);
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index];
    if (index > 0 && (word.startsWith("-") || startsWithPathRoot(word))) {
      return undefined;
    }
    const fileName = word.slice(
      Math.max(word.lastIndexOf("/"), word.lastIndexOf("\\")) + 1,
    );
    const lowerName = fileName.toLowerCase();
    if (
      fileName.length < word.length &&
      EXECUTABLE_EXTENSIONS.some(
        (extension) =>
          lowerName.length > extension.length && lowerName.endsWith(extension),
      )
    ) {
      return words.slice(0, index + 1).join(" ");
    }
  }
  return undefined;
}

/**
 * Recursively sanitize structured values before embedding them in a BOM.
 *
 * @param {unknown} value structured value
 * @returns {unknown} sanitized value
 */
export function sanitizeStructuredValueForBom(value) {
  return sanitizeStructuredValueEntryForBom(value, 0, new WeakSet());
}

function sanitizeStructuredValueEntryForBom(value, depth, seen) {
  if (typeof value === "string") {
    return sanitizeTextForBom(value);
  }
  if (depth >= MAX_STRUCTURE_DEPTH) {
    return "[truncated]";
  }
  if (Array.isArray(value)) {
    return value.map((entry) =>
      sanitizeStructuredValueEntryForBom(entry, depth + 1, seen),
    );
  }
  if (value && typeof value === "object") {
    if (seen.has(value)) {
      return "[circular]";
    }
    seen.add(value);
    const sanitized = {};
    for (const [key, entryValue] of Object.entries(value)) {
      // Keys are free text from the scanned project too (opencode permission
      // patterns, skill metadata), so they get the same treatment as values.
      const sanitizedKey = sanitizeTextForBom(key);
      if (DANGEROUS_OBJECT_KEYS.has(sanitizedKey)) {
        continue;
      }
      sanitized[sanitizedKey] = isSensitiveKeyName(key)
        ? "[redacted]"
        : sanitizeStructuredValueEntryForBom(entryValue, depth + 1, seen);
    }
    seen.delete(value);
    return sanitized;
  }
  return value;
}

function extractCommandExecutable(command) {
  let trimmedCommand = String(command || "").trim();
  if (!trimmedCommand) {
    return "";
  }
  trimmedCommand = trimmedCommand.replace(
    /^(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)+/u,
    "",
  );
  const quotedMatch = trimmedCommand.match(/^(['"])(.*?)\1/u);
  if (quotedMatch?.[2]) {
    return quotedMatch[2];
  }
  const envExecutableMatch = trimmedCommand.match(
    /^(?:\/usr\/bin\/env\s+)?([A-Za-z0-9_./\\-]+)(?=\s|$)/u,
  );
  if (envExecutableMatch?.[1]) {
    return envExecutableMatch[1];
  }
  const absolutePath = absolutePathExecutable(trimmedCommand);
  if (absolutePath) {
    return absolutePath;
  }
  return trimmedCommand.split(/\s+/u)[0];
}

function summarizeExecutable(command) {
  const executable = extractCommandExecutable(command);
  if (!executable) {
    return "configured";
  }
  if (executable.includes("\\")) {
    return path.win32.basename(executable) || "configured";
  }
  return path.posix.basename(executable) || "configured";
}

/**
 * Sanitize free text, such as a name or a command line copied from a scanned
 * file, before it is embedded in a BOM: URL userinfo, queries and fragments
 * are removed and known token shapes are redacted.
 *
 * @param {unknown} value Text to sanitize
 * @returns {string} sanitized text
 */
export function sanitizeBomText(value) {
  return sanitizeTextForBom(value);
}

/**
 * Sanitize a URL value for safe BOM emission.
 *
 * @param {string} value URL value
 * @returns {string} sanitized URL
 */
export function sanitizeBomUrl(value) {
  return sanitizeUrlForBom(value);
}

/**
 * Sanitize a service endpoint URL, such as an MCP server URL, for safe BOM
 * emission. Besides what {@link sanitizeBomUrl} removes, `;name=value` path
 * parameters such as `;jsessionid=` and `;token=` are dropped and the path
 * ends before the first segment holding a token shape the BOM sanitizer
 * recognises, because endpoints that authenticate by their path carry the
 * credential there. No `[redacted]` marker is spliced in, as
 * `services[].endpoints[]` must stay an iri-reference. A value that is not
 * a URL with a path is returned as {@link sanitizeBomUrl} returns it.
 *
 * @param {string} value URL value
 * @returns {string} sanitized URL
 */
export function sanitizeBomEndpointUrl(value) {
  const sanitized = sanitizeUrlForBom(value);
  let parsed;
  try {
    parsed = new URL(sanitized);
  } catch {
    return sanitized;
  }
  if (!parsed.pathname.startsWith("/")) {
    return sanitized;
  }
  const segments = [];
  for (const segment of parsed.pathname.split("/").slice(1)) {
    const bare = segment.split(";", 1)[0];
    let decoded = bare;
    try {
      decoded = decodeURIComponent(bare);
    } catch {
      // A malformed escape is checked as written.
    }
    if (hasInlineCredential(decoded)) {
      break;
    }
    segments.push(bare);
  }
  parsed.pathname = `/${segments.join("/")}`;
  return parsed.toString();
}

function percentEncodeUnsafe(text, unsafe) {
  return text.replace(unsafe, (character) =>
    Array.from(
      UTF8_ENCODER.encode(character),
      (byte) => `%${byte.toString(16).toUpperCase().padStart(2, "0")}`,
    ).join(""),
  );
}

/**
 * Percent-encode what an RFC 3986 URI reference cannot hold as it is, so a
 * route template or URL can be emitted where CycloneDX expects an
 * iri-reference, such as `services[].endpoints[]`. The braces of a route
 * template, spaces, `<>`, `[]` outside an IPv6 host, `|`, `^`, non-ASCII
 * characters and a `%` that starts no escape are encoded:
 * `/users/{id}` becomes `/users/%7Bid%7D`. The scheme and authority of an
 * absolute URL are kept as written, the query and fragment stay a query and
 * fragment, and existing escapes are kept, so encoding twice changes
 * nothing. Nothing is removed; strip credentials with {@link sanitizeBomUrl}
 * first.
 *
 * @param {unknown} value Route template, path or URL
 * @returns {string} The encoded reference
 */
export function encodeUriReference(value) {
  const text = String(value ?? "");
  const authority = URI_SCHEME_AUTHORITY.exec(text)?.[0] ?? "";
  const rest = text.slice(authority.length);
  const queryStart = rest.indexOf("?");
  const fragmentStart = rest.indexOf("#");
  const pathEnd = Math.min(
    queryStart < 0 ? rest.length : queryStart,
    fragmentStart < 0 ? rest.length : fragmentStart,
  );
  let encoded =
    authority + percentEncodeUnsafe(rest.slice(0, pathEnd), URI_PATH_UNSAFE);
  if (pathEnd === queryStart) {
    const queryEnd = fragmentStart > queryStart ? fragmentStart : rest.length;
    encoded += `?${percentEncodeUnsafe(rest.slice(queryStart + 1, queryEnd), URI_QUERY_UNSAFE)}`;
  }
  if (fragmentStart >= 0) {
    encoded += `#${percentEncodeUnsafe(rest.slice(fragmentStart + 1), URI_QUERY_UNSAFE)}`;
  }
  return encoded;
}

/**
 * Whether a value carries a token shape the BOM sanitizer redacts: cloud
 * access keys, bearer tokens, GitHub, Slack and npm tokens, JWTs and the
 * like. Callers that cannot splice a `[redacted]` marker into the value, such
 * as a URL path segment, use it to drop the value instead.
 *
 * @param {unknown} value Value to check
 * @returns {boolean} true when the value holds an inline credential
 */
export function hasInlineCredential(value) {
  const text = String(value ?? "");
  return (
    INLINE_CREDENTIAL_PATTERNS.some((pattern) => {
      pattern.lastIndex = 0;
      return pattern.test(text);
    }) ||
    INLINE_CHECKED_PATTERNS.some(({ re, isToken }) =>
      [...text.matchAll(new RegExp(re.source, re.flags))].some(isToken),
    ) ||
    findJwtSpans(text).length > 0
  );
}

/**
 * Sanitize a property value before serializing it into BOM properties.
 *
 * @param {string} name property name
 * @param {unknown} value property value
 * @returns {string|unknown} sanitized property value
 */
export function sanitizeBomPropertyValue(name, value) {
  if (value === undefined || value === null || value === "") {
    return value;
  }
  if (name === "cdx:mcp:command") {
    const sanitizedCommand = sanitizeTextForBom(value).trim();
    if (!sanitizedCommand) {
      return sanitizedCommand;
    }
    return summarizeExecutable(sanitizedCommand);
  }
  if (name === "cdx:mcp:args" && typeof value === "string") {
    return sanitizeMcpArgs(value);
  }
  if (JSON_PROPERTY_NAMES.has(name) || typeof value === "object") {
    return JSON.stringify(sanitizeStructuredValueForBom(value));
  }
  if (typeof value === "string") {
    return sanitizeTextForBom(value);
  }
  return value;
}

const COMMAND_SEPARATORS = new Set(["|", "||", "&&", ";", "&"]);
const COMMAND_PREFIXES = new Set([
  "command",
  "env",
  "exec",
  "nice",
  "nohup",
  "sudo",
  "time",
]);
// Words of a flag or variable name that mark its value as a credential.
const CREDENTIAL_NAME_WORDS = new Set([
  "apikey",
  "auth",
  "authorization",
  "bearer",
  "cookie",
  "credential",
  "credentials",
  "hmac",
  "pass",
  "passphrase",
  "passwd",
  "password",
  "pat",
  "psw",
  "pw",
  "pwd",
  "secret",
  "token",
]);
// Words that turn a credential flag into one that names a file, a variable
// or standard input rather than holding the value.
const CREDENTIAL_INDIRECT_WORDS = new Set([
  "env",
  "file",
  "path",
  "stdin",
  "var",
]);
const CREDENTIAL_HEADER_NAMES = [
  "authorization",
  "cookie",
  "job-token",
  "private-token",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-jfrog-art-api",
  "x-vault-token",
];
// Tools whose `-u` or `-U` flag takes `user:password`.
const USERPASS_FLAG_TOOLS = new Set(["curl", "curl.exe"]);
// Clients whose `-p` always takes a password.
const PASSWORD_FLAG_TOOLS = new Set(["sshpass", "twine"]);
// Container, registry and cloud clients whose `login -p` takes a password.
const LOGIN_PASSWORD_TOOLS = new Set([
  "az",
  "buildah",
  "crane",
  "docker",
  "finch",
  "helm",
  "nerdctl",
  "oras",
  "podman",
  "regctl",
  "skopeo",
]);
// Clients that read the password attached to `-p`, as in `-psecret`.
const ATTACHED_PASSWORD_TOOLS = new Set([
  "mariadb",
  "mariadb-dump",
  "mysql",
  "mysqladmin",
  "mysqldump",
]);
const SHELL_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/u;

// Split a command line into words, keeping quoted text inside its word and
// the white space before each word, so the line can be put back together.
function splitCommandWords(text) {
  const words = [];
  let index = 0;
  while (index < text.length) {
    const start = index;
    while (index < text.length && URL_WHITESPACE.has(text[index])) {
      index += 1;
    }
    const before = text.slice(start, index);
    const wordStart = index;
    let quote = "";
    while (index < text.length) {
      const character = text[index];
      if (quote) {
        if (character === quote) {
          quote = "";
        }
      } else if (character === '"' || character === "'") {
        quote = character;
      } else if (URL_WHITESPACE.has(character)) {
        break;
      }
      index += 1;
    }
    words.push({ before, word: text.slice(wordStart, index) });
  }
  return words;
}

function unquoteWord(word) {
  return word.replaceAll('"', "").replaceAll("'", "");
}

// A shell or CI variable reference names a secret without holding it.
function isValueReference(value) {
  const bare = unquoteWord(value).trim();
  return bare.startsWith("$") || bare.startsWith("%");
}

function nameWords(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .toLowerCase()
    .split(/[-_.]/u)
    .filter(Boolean)
    .map((word) => word.replace(/\d+$/u, ""));
}

function isCredentialName(name, value) {
  const words = nameWords(name);
  if (words.some((word) => CREDENTIAL_INDIRECT_WORDS.has(word))) {
    return false;
  }
  const joined = words.join("");
  if (
    words.some((word) => CREDENTIAL_NAME_WORDS.has(word)) ||
    joined.includes("apikey") ||
    joined.includes("accesskey") ||
    joined.includes("hmac") ||
    joined.includes("password") ||
    joined.includes("secret") ||
    joined.includes("token")
  ) {
    return true;
  }
  // `--user user:password`, as curl and wget take it.
  return words.includes("user") && unquoteWord(value ?? "").includes(":");
}

function redactedValue(value) {
  const quote = value[0] === '"' || value[0] === "'" ? value[0] : "";
  return `${quote}[redacted]${quote}`;
}

function redactHeaderValue(word) {
  // Underscores fold to hyphens so X_Api_Key matches the x-api-key entry.
  // The fold is length preserving, so indexes still slice the original.
  const lower = word.toLowerCase().replaceAll("_", "-");
  for (const header of CREDENTIAL_HEADER_NAMES) {
    const headerIndex = lower.indexOf(`${header}:`);
    if (headerIndex === -1) {
      continue;
    }
    const valueStart = headerIndex + header.length + 1;
    const rest = word.slice(valueStart);
    const trailer = rest.match(/["']$/u)?.[0] ?? "";
    const value = rest.slice(0, rest.length - trailer.length).trim();
    const parts = value.split(/\s+/u).filter(Boolean);
    if (!parts.length || isValueReference(parts[parts.length - 1])) {
      return word;
    }
    return `${word.slice(0, valueStart)} [redacted]${trailer}`;
  }
  return word;
}

function programName(word) {
  const bare = unquoteWord(word);
  const base = bare.includes("\\")
    ? path.win32.basename(bare)
    : path.posix.basename(bare);
  return base.toLowerCase();
}

/**
 * Redact credential values passed as literal arguments in a command line
 * copied from a CI file or a build script: the value after flags such as
 * `--password`, `--token` or `--api-key` (spaced or with `=`), curl's
 * `-u user:password`, `login -p` of container registry clients, a password
 * attached to the `-p` of the MySQL clients, credential-bearing header
 * values such as `Authorization:`, and `NAME=value` assignments whose name
 * marks a credential. The executable and the other arguments are kept, and
 * a value that is a variable reference such as `$TOKEN` or
 * `${{ secrets.TOKEN }}` is kept because it holds no secret.
 *
 * The line is scanned once, so the work stays linear in its length.
 *
 * @param {unknown} value Command line
 * @returns {string} The command line with credential values redacted
 */
export function redactCommandCredentials(value) {
  const text = String(value ?? "");
  if (!text.trim()) {
    return text;
  }
  const words = splitCommandWords(text);
  const state = { program: "", sawLogin: false, redactNext: false };
  for (const entry of words) {
    if (!entry.word) {
      continue;
    }
    // A `;` at the end of a word ends the command as a word of its own does.
    const endsCommand = entry.word.length > 1 && entry.word.endsWith(";");
    if (endsCommand) {
      entry.word = entry.word.slice(0, -1);
      entry.after = ";";
    }
    redactCommandWord(entry, state);
    if (endsCommand) {
      state.program = "";
      state.sawLogin = false;
      state.redactNext = false;
    }
  }
  return words
    .map(({ before, word, after }) => `${before}${word}${after ?? ""}`)
    .join("");
}

function redactCommandWord(entry, state) {
  const { word } = entry;
  if (COMMAND_SEPARATORS.has(word)) {
    state.program = "";
    state.sawLogin = false;
    state.redactNext = false;
    return;
  }
  if (state.redactNext) {
    state.redactNext = false;
    if (!word.startsWith("-") && !isValueReference(word)) {
      entry.word = redactedValue(word);
      return;
    }
  }
  const equalsIndex = word.indexOf("=");
  if (!word.startsWith("-") && equalsIndex > 0) {
    const name = word.slice(0, equalsIndex);
    const assigned = word.slice(equalsIndex + 1);
    if (
      SHELL_IDENTIFIER.test(name) &&
      assigned &&
      !isValueReference(assigned) &&
      isCredentialName(name, assigned)
    ) {
      entry.word = `${name}=${redactedValue(assigned)}`;
      return;
    }
    if (!state.program && SHELL_IDENTIFIER.test(name)) {
      return;
    }
  }
  if (!state.program) {
    const name = programName(word);
    if (!COMMAND_PREFIXES.has(name)) {
      state.program = name;
    }
    return;
  }
  if (word === "login") {
    state.sawLogin = true;
  }
  if (word.startsWith("--")) {
    const flagEnd = equalsIndex === -1 ? word.length : equalsIndex;
    const flag = word.slice(2, flagEnd);
    if (equalsIndex !== -1) {
      const assigned = word.slice(equalsIndex + 1);
      if (
        assigned &&
        !isValueReference(assigned) &&
        isCredentialName(flag, assigned)
      ) {
        entry.word = `${word.slice(0, equalsIndex + 1)}${redactedValue(assigned)}`;
        return;
      }
    } else if (isCredentialName(flag, ":")) {
      state.redactNext = true;
      return;
    }
  } else if (
    (word.startsWith("-D") || word.startsWith("-P")) &&
    equalsIndex > 2
  ) {
    // A Java system property or Gradle project property.
    const assigned = word.slice(equalsIndex + 1);
    if (
      assigned &&
      !isValueReference(assigned) &&
      isCredentialName(word.slice(2, equalsIndex), assigned)
    ) {
      entry.word = `${word.slice(0, equalsIndex + 1)}${redactedValue(assigned)}`;
      return;
    }
  } else if (word.startsWith("-") && word.length >= 2) {
    const flag = word[1];
    const attached = word.slice(2);
    const userPass =
      USERPASS_FLAG_TOOLS.has(state.program) && (flag === "u" || flag === "U");
    const loginPassword =
      flag === "p" &&
      (PASSWORD_FLAG_TOOLS.has(state.program) ||
        (LOGIN_PASSWORD_TOOLS.has(state.program) && state.sawLogin));
    const attachedPassword =
      ATTACHED_PASSWORD_TOOLS.has(state.program) && flag === "p";
    if (userPass || loginPassword || attachedPassword) {
      if (attached) {
        if (!isValueReference(attached)) {
          entry.word = `-${flag}${redactedValue(attached)}`;
        }
      } else if (!attachedPassword) {
        state.redactNext = true;
      }
      return;
    }
  }
  entry.word = redactHeaderValue(word);
}

function isCredentialHeaderWord(word) {
  const match = word.match(/^([A-Za-z0-9_-]+):$/u);
  if (!match) {
    return false;
  }
  const lower = match[1].toLowerCase();
  return (
    CREDENTIAL_HEADER_NAMES.includes(lower) ||
    CREDENTIAL_HEADER_NAMES.includes(lower.replaceAll("_", "-")) ||
    isCredentialName(match[1], ":")
  );
}

const ENV_OPERATOR_CHARS_SANITIZER = new Set([..."-=+?#%/^,@"]);

// Reduce every ${VAR<operator><operand>} form to ${VAR} when the operand
// is not empty, matching the MCP config parser. Plain ${VAR} and an empty
// operand form such as ${VAR:-} are kept as written.
function reduceEnvVarOperatorForms(token) {
  let result = "";
  let index = 0;
  while (index < token.length) {
    const start = token.indexOf("${", index);
    if (start === -1) {
      result += token.slice(index);
      break;
    }
    result += token.slice(index, start);
    let cursor = start + 2;
    if (!/[A-Za-z_]/u.test(token[cursor] || "")) {
      result += "${";
      index = start + 2;
      continue;
    }
    while (cursor < token.length && /[A-Za-z0-9_]/u.test(token[cursor])) {
      cursor += 1;
    }
    const name = token.slice(start + 2, cursor);
    let depth = 1;
    let end = cursor;
    while (end < token.length && depth > 0) {
      if (token.startsWith("${", end)) {
        depth += 1;
        end += 2;
      } else if (token[end] === "}") {
        depth -= 1;
        if (depth === 0) {
          break;
        }
        end += 1;
      } else {
        end += 1;
      }
    }
    if (depth !== 0) {
      result += token.slice(start);
      break;
    }
    const rest = token.slice(cursor, end);
    let operatorEnd = rest.startsWith(":") ? 1 : 0;
    while (
      operatorEnd < rest.length &&
      ENV_OPERATOR_CHARS_SANITIZER.has(rest[operatorEnd])
    ) {
      operatorEnd += 1;
    }
    const operand = rest.slice(operatorEnd);
    result += operand ? `\${${name}}` : token.slice(start, end + 1);
    index = end + 1;
  }
  return result;
}

/**
 * Redact credential values in the space joined `cdx:mcp:args` value as a
 * second line of defence. The MCP config parser redacts each argument token
 * before the property is built, and this pass applies the same flag, header
 * and assignment rules to the joined text so a value from another producer
 * does not reach a BOM with its secret intact. Known token shapes and URL
 * credentials are removed first by the generic text sanitizer.
 *
 * @param {string} value Space joined argument text
 * @returns {string} Argument text with credential values redacted
 */
function sanitizeMcpArgs(value) {
  const sanitized = sanitizeTextForBom(value);
  const words = sanitized.split(/\s+/u).filter(Boolean);
  const output = [];
  let redactNext = false;
  let headerExpect = false;
  let sawContainerRun = false;
  for (const rawWord of words) {
    const word = reduceEnvVarOperatorForms(rawWord);
    if (COMMAND_SEPARATORS.has(word)) {
      // A new command in the same line starts fresh: a container run in
      // an earlier segment must not protect a later segment's -p.
      sawContainerRun = false;
      headerExpect = false;
      redactNext = false;
      output.push(word);
      continue;
    }
    if (redactNext) {
      redactNext = false;
      if (!word.startsWith("-") && !isValueReference(word)) {
        output.push("[redacted]");
        continue;
      }
    }
    if (headerExpect) {
      if (/^(?:Bearer|Basic)$/iu.test(word)) {
        output.push(word);
        redactNext = true;
        headerExpect = false;
        continue;
      }
      if (word !== "[redacted]" && !isValueReference(word)) {
        output.push("[redacted]");
        headerExpect = false;
        continue;
      }
      headerExpect = false;
    }
    if (isCredentialHeaderWord(word)) {
      output.push(word);
      headerExpect = true;
      continue;
    }
    if (word === "run" || word === "create") {
      sawContainerRun = true;
    }
    const equalsIndex = word.indexOf("=");
    if (equalsIndex > 0) {
      const prefix = word.slice(0, equalsIndex);
      const assigned = word.slice(equalsIndex + 1);
      if (assigned && !isValueReference(assigned)) {
        if (prefix === "-p" && !sawContainerRun) {
          output.push(`${prefix}=[redacted]`);
          continue;
        }
        if (prefix.startsWith("--")) {
          const flag = prefix.slice(2);
          if (isCredentialName(flag, assigned)) {
            output.push(`${prefix}=[redacted]`);
            continue;
          }
        } else if (
          !prefix.startsWith("-") &&
          SHELL_IDENTIFIER.test(prefix) &&
          isCredentialName(prefix, assigned)
        ) {
          output.push(`${prefix}=[redacted]`);
          continue;
        }
      }
    }
    // An attached -pvalue, or a flag cluster ending in p as in -upvalue,
    // is a password outside a container run list, where the same shape
    // publishes a port and is kept.
    if (
      !sawContainerRun &&
      equalsIndex === -1 &&
      word.startsWith("-") &&
      !word.startsWith("--")
    ) {
      const cluster = word.slice(1);
      const pIndex = cluster.indexOf("p");
      if (pIndex !== -1 && pIndex < cluster.length - 1) {
        const attachedValue = cluster.slice(pIndex + 1);
        // A lowercase word-like cluster such as -api-key is a named
        // flag, not an attached value; the spaced-flag rules below
        // handle the token after it.
        if (
          !/^[a-z]+(?:-[a-z]+)*$/u.test(cluster) &&
          /^[A-Za-z]*$/u.test(cluster.slice(0, pIndex)) &&
          attachedValue &&
          !attachedValue.startsWith("-") &&
          !isValueReference(attachedValue)
        ) {
          output.push(`-${cluster.slice(0, pIndex + 1)}[redacted]`);
          continue;
        }
      }
    }
    if (word === "-p" && !sawContainerRun) {
      // A spaced -p with no container run token before it is treated as a
      // password flag. In a container run argument list -p publishes a
      // port, so the run token in the same list keeps it verbatim.
      output.push(word);
      redactNext = true;
      continue;
    }
    // Other spaced single-dash secret flags redact the next token the
    // same way: the curated -k and -t, and any single-dash flag whose
    // name carries a credential substring. Inside a container run the
    // gate above stays shut, so docker -t remains the tty boolean.
    if (
      !sawContainerRun &&
      equalsIndex === -1 &&
      word.startsWith("-") &&
      !word.startsWith("--") &&
      word.length >= 2
    ) {
      const lowerWord = word.toLowerCase();
      const secretFlag =
        word === "-k" ||
        word === "-t" ||
        ["auth", "cred", "key", "pass", "secret", "token"].some((part) =>
          lowerWord.includes(part),
        );
      if (secretFlag) {
        output.push(word);
        redactNext = true;
        continue;
      }
    }
    if (word.startsWith("--") && equalsIndex === -1) {
      if (isCredentialName(word.slice(2), ":")) {
        output.push(word);
        redactNext = true;
        continue;
      }
    }
    output.push(redactHeaderValue(word));
  }
  return output.join(" ");
}

// User names that git hosts use for SSH access and that hold no secret.
const SSH_ACCOUNT_NAMES = new Set(["git", "hg"]);

/**
 * Remove what can carry a credential from a reference URL copied from a
 * scanned manifest, such as a homepage, repository, issue tracker or
 * download URL: the userinfo (except the `git@` of an SSH URL), the query
 * string, and a fragment that holds `=` or a token shape. A fragment naming
 * a git ref, as in `git+https://host/repo.git#v1.2.0`, is kept. The URL is
 * not otherwise rewritten, so a value without credentials comes back as it
 * was. A network-path reference such as `//user:password@host/path` is
 * handled like a URL with a scheme. Any other value without `://` is
 * returned unchanged, except that an scp-like `user:password@host:path`
 * loses its userinfo.
 *
 * @param {unknown} value URL text
 * @returns {string} The URL without credentials
 */
export function sanitizeBomReferenceUrl(value) {
  const text = String(value ?? "");
  const networkPath = text.startsWith("//");
  const schemeEnd = networkPath ? -1 : text.indexOf("://");
  const authorityStart = networkPath ? 2 : schemeEnd === -1 ? 0 : schemeEnd + 3;
  let authorityEnd = text.length;
  for (const delimiter of ["/", "?", "#"]) {
    const index = text.indexOf(delimiter, authorityStart);
    if (index !== -1 && index < authorityEnd) {
      authorityEnd = index;
    }
  }
  const userInfoEnd = text.lastIndexOf("@", authorityEnd - 1);
  if (schemeEnd === -1 && !networkPath) {
    // Not a URL: only an scp-like `user:password@host:path` changes.
    const userInfo = userInfoEnd > 0 ? text.slice(0, userInfoEnd) : "";
    const colon = userInfo.indexOf(":");
    return colon > 0 && colon < userInfo.length - 1
      ? text.slice(userInfoEnd + 1)
      : text;
  }
  let result = text;
  if (
    userInfoEnd >= authorityStart &&
    !SSH_ACCOUNT_NAMES.has(text.slice(authorityStart, userInfoEnd))
  ) {
    result = text.slice(0, authorityStart) + text.slice(userInfoEnd + 1);
  }
  const fragmentStart = result.indexOf("#");
  let fragment = fragmentStart === -1 ? "" : result.slice(fragmentStart);
  let rest = fragmentStart === -1 ? result : result.slice(0, fragmentStart);
  if (fragment.includes("=") || hasInlineCredential(fragment)) {
    // A fragment of `name=value` pairs, as pip writes `#egg=name` and
    // `#subdirectory=dir`, is reduced like a query.
    const kept = fragment.includes("=")
      ? sanitizeUrlQuery(fragment.slice(1))
      : "";
    fragment = kept && !hasInlineCredential(fragment) ? `#${kept}` : "";
  }
  const queryStart = rest.indexOf("?");
  if (queryStart !== -1) {
    const kept = sanitizeUrlQuery(rest.slice(queryStart + 1));
    rest = rest.slice(0, queryStart) + (kept ? `?${kept}` : "");
  }
  return rest + fragment;
}

// The parameters of a flake reference that the Nix manual and the fetchers
// document. A flake input carries no credential in a parameter of these
// names, so they are kept as written; every other parameter is dropped.
const NIX_FLAKE_PARAMETER_NAMES = new Set([
  "ref",
  "rev",
  "dir",
  "host",
  "narhash",
  "lastmodified",
  "revcount",
  "treehash",
  "submodules",
  "shallow",
  "allrefs",
  "lfs",
  "exportignore",
  "verifycommit",
  "keytype",
  "publickey",
  "publickeys",
  "name",
  "unpack",
]);

/**
 * Whether a name is a query parameter that Nix documents for a flake
 * reference, without regard to case.
 *
 * @param {string} name Parameter or attribute name, such as `narHash`
 * @returns {boolean} true for a documented parameter
 */
export function isNixFlakeParameterName(name) {
  return NIX_FLAKE_PARAMETER_NAMES.has(String(name).toLowerCase());
}

// The shapes of the access tokens that hosts issue, with their real prefixes
// and lengths. A flake reference holds none, and a text that looks like one
// is dropped whole. The patterns are narrow on purpose: a branch such as
// `sk-dev-branch` or `release/pk-extract` is a legitimate ref.
// A key made of random characters has digits and letters of both cases. A
// branch name made of hyphenated words does not, so the long free-form key
// shapes (`sk-`, `sk-proj-`, `sk-ant-`) are only a token when the body mixes
// them.
const mixesCharacters = (body) =>
  /\d/u.test(body) && /[a-z]/u.test(body) && /[A-Z]/u.test(body);
const hasDigitAndLetter = (body) => /\d/u.test(body) && /[A-Za-z]/u.test(body);
// A body that is two or more lower case words joined by `-` is a name
// (`rotation-handling-for-the-ci-system`, with a last word such as `v2`),
// whatever prefix it follows.
const isDescriptiveName = (body) => {
  const words = body.split("-");
  return (
    words.length > 1 &&
    words.every((word, index) =>
      index === words.length - 1
        ? /^(?:[a-z]{2,}|v\d+)$/u.test(word)
        : /^[a-z]{2,}$/u.test(word),
    )
  );
};

// The shapes of the access tokens that hosts issue. A token starts the text or
// follows a character that is not a letter or a digit, so `pnpm_<36>` or
// `LAKIA<16>` are other words. Every body has a lower and an upper bound and
// none of the classes overlap with the text that follows, so a match costs at
// most 255 steps per start and a long hostile value is read in linear time.
// Providers may lengthen their tokens, so a minimum is used where they do not
// fix the length. A `check` tells a random body from a descriptive name.
const BOUNDARY = "(?<![A-Za-z0-9])";
const TOKEN_SHAPES = [
  { re: new RegExp(`${BOUNDARY}(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])`, "gu") },
  { re: new RegExp(`${BOUNDARY}gh[pousr]_[A-Za-z0-9]{36,255}`, "gu") },
  { re: new RegExp(`${BOUNDARY}github_pat_[A-Za-z0-9_]{82,255}`, "gu") },
  {
    // GitLab prefixes, with the routable form that follows them
    // (`glpat-<27 or more characters>.01.<9 characters>`) covered by the body.
    re: new RegExp(
      `${BOUNDARY}gl(?:pat|oas|dt|rt|ptt|imt|soat|cbt|ffct|ft|agent)-([A-Za-z0-9_-]{20,255})`,
      "gu",
    ),
    check: (m) => !isDescriptiveName(m[1]),
  },
  {
    re: new RegExp(
      `${BOUNDARY}xox[abposr]-\\d{6,20}-\\d{6,20}(?:-\\d{6,20})?-[A-Za-z0-9]{16,255}`,
      "gu",
    ),
  },
  {
    re: new RegExp(`${BOUNDARY}xox[abposr]-([A-Za-z0-9]{24,255})`, "gu"),
    check: (m) => hasDigitAndLetter(m[1]),
  },
  {
    re: new RegExp(
      `${BOUNDARY}xoxe(?:\\.xox[bp])?-\\d-[A-Za-z0-9]{40,255}`,
      "gu",
    ),
  },
  {
    re: new RegExp(
      `${BOUNDARY}xapp-\\d-[A-Za-z0-9]{8,20}-\\d{8,20}-[A-Za-z0-9]{40,255}`,
      "gu",
    ),
  },
  { re: new RegExp(`${BOUNDARY}npm_[A-Za-z0-9]{36,255}`, "gu") },
  { re: new RegExp(`${BOUNDARY}pypi-AgE[A-Za-z0-9_-]{50,255}`, "gu") },
  { re: new RegExp(`${BOUNDARY}hf_[A-Za-z0-9]{34,255}`, "gu") },
  { re: new RegExp(`${BOUNDARY}ya29\\.[A-Za-z0-9_-]{40,255}`, "gu") },
  { re: new RegExp(`${BOUNDARY}AIza[0-9A-Za-z_-]{35,255}`, "gu") },
  {
    re: new RegExp(`${BOUNDARY}[rs]k_(?:live|test)_[A-Za-z0-9]{24,255}`, "gu"),
  },
  {
    re: new RegExp(
      `${BOUNDARY}sk-(?:proj|svcacct|admin|None)-([A-Za-z0-9_-]{40,255})`,
      "gu",
    ),
    check: (m) => mixesCharacters(m[1]) && !isDescriptiveName(m[1]),
  },
  {
    re: new RegExp(`${BOUNDARY}sk-ant-([A-Za-z0-9_-]{60,255})`, "gu"),
    check: (m) => mixesCharacters(m[1]) && !isDescriptiveName(m[1]),
  },
  {
    re: new RegExp(`${BOUNDARY}sk-([A-Za-z0-9]{48,255})`, "gu"),
    check: (m) => hasDigitAndLetter(m[1]),
  },
  {
    re: new RegExp(
      `${BOUNDARY}eyJ[A-Za-z0-9_-]{8,255}\\.eyJ[A-Za-z0-9_-]{8,1024}\\.[A-Za-z0-9_-]{0,1024}`,
      "gu",
    ),
    // Free text has its own reader of web tokens.
    json: true,
  },
];

// The same fixed shapes are redacted in free text; the shapes that need a
// check to tell a name from a key are covered by the broader patterns above.
INLINE_CREDENTIAL_PATTERNS.push(
  ...TOKEN_SHAPES.filter(({ check, json }) => !check && !json).map(
    ({ re }) => new RegExp(re.source, re.flags),
  ),
);

/**
 * The patterns of the access tokens that hasTokenShape finds, for tests that
 * run them on hostile input.
 *
 * @returns {RegExp[]} The patterns
 */
export function tokenShapePatterns() {
  return TOKEN_SHAPES.map(({ re }) => re);
}

/**
 * Whether a text holds the shape of an access token that a host issues,
 * anywhere in it: a token that has a prefix or a file suffix
 * (`x-ghp_<36 characters>.tar.gz`, `AKIA<16 characters>.zip`) is found too,
 * while a descriptive name that only starts like one is not, and neither is
 * a word that ends like a prefix (`pnpm_<36 characters>`).
 *
 * @param {unknown} text Text to check, such as a path segment or a value
 * @returns {boolean} true when a token shape is found
 */
export function hasTokenShape(text) {
  const value = String(text ?? "");
  return TOKEN_SHAPES.some(({ re, check }) => {
    re.lastIndex = 0;
    for (const match of value.matchAll(re)) {
      if (!check || check(match)) {
        return true;
      }
    }
    return false;
  });
}

const NIX_REV = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/iu;
// A Nix store name may also hold `?` and `=`; a flake input needs neither,
// and they are what a `name=secret` or a query would be made of.
const NIX_STORE_NAME = /^[0-9A-Za-z+._-]{1,211}$/u;
const NIX_KEY_TYPES = new Set([
  "ssh-dsa",
  "ssh-ecdsa",
  "ssh-ecdsa-sk",
  "ssh-ed25519",
  "ssh-ed25519-sk",
  "ssh-rsa",
]);
// A hash in the SRI form (`sha256-<base64>`), or the base 32 or base 16 form
// Nix also reads (`sha256:<digits>`, or the 52 characters of a bare sha256).
const NIX_NAR_HASH =
  /^(?:(?:sha1|sha256|sha512|md5)-[A-Za-z0-9+/]{20,100}={0,2}|(?:sha1|sha256|sha512|md5):[0-9a-z]{26,128}|[0-9a-df-np-sv-z]{52})$/u;
const NIX_FLAG = /^(?:0|1|true|false)$/u;
const NIX_DIGITS = /^\d{1,20}$/u;

/**
 * Whether a text is a usable git ref, by the rules of `git check-ref-format`
 * with the characters that would end or change a flake reference left out:
 * no `?`, `&`, space, `~`, `^`, `:`, `[`, `\`, `*`, control characters,
 * `..`, `@{`, empty or `.`-leading components, a trailing `/`, `.` or
 * `.lock`, and no shape of an access token.
 *
 * @param {unknown} ref Decoded ref
 * @returns {boolean} true when the ref is valid
 */
export function isValidNixRef(ref) {
  if (typeof ref !== "string" || !ref || ref.length > 255) {
    return false;
  }
  if (
    /[?&\s~^:[\\*\p{Cc}]/u.test(ref) ||
    ref.includes("..") ||
    ref.includes("@{") ||
    ref === "@" ||
    ref.endsWith("/") ||
    ref.endsWith(".") ||
    ref.endsWith(".lock")
  ) {
    return false;
  }
  return (
    ref.split("/").every((part) => part && !part.startsWith(".")) &&
    !hasTokenShape(ref)
  );
}

/**
 * Whether a `dir` is a relative path inside the repository that holds no
 * query text: no `?`, `&`, backslash, control character, absolute or
 * drive-letter start, `..` or empty segment, and no token shape.
 *
 * @param {unknown} dir Decoded dir
 * @returns {boolean} true when the dir is usable
 */
export function isValidNixDir(dir) {
  if (typeof dir !== "string" || !dir || dir.length > 1024) {
    return false;
  }
  if (
    /[?&\\\p{Cc}]/u.test(dir) ||
    dir.startsWith("/") ||
    /^[A-Za-z]:(?:\/|$)/u.test(dir) ||
    hasTokenShape(dir)
  ) {
    return false;
  }
  return dir
    .replace(/\/$/u, "")
    .split("/")
    .every((segment) => segment !== "" && segment !== "..");
}

/**
 * Whether a text is the owner or the name of a repository on a forge: letters,
 * digits and `._~-`, with percent escapes (GitLab writes a subgroup as
 * `group%2Fsub`), and no shape of an access token.
 *
 * @param {unknown} name Owner or repository name
 * @returns {boolean} true when it can name an owner or a repository
 */
export function isValidNixRepositoryName(name) {
  return (
    typeof name === "string" &&
    /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2}){1,200}$/u.test(name) &&
    !hasTokenShape(safeDecode(name))
  );
}

/**
 * Whether a text is a host name by RFC 1123 (labels of letters, digits and
 * hyphens, and the underscore that some internal names use), an IPv4 address,
 * or a bracketed IPv6 address, with an optional port.
 *
 * @param {unknown} host Host as written in a `host` parameter
 * @returns {boolean} true when it is a host name or address
 */
export function isValidNixHost(host) {
  if (
    typeof host !== "string" ||
    !host ||
    host.length > 260 ||
    hasTokenShape(host)
  ) {
    return false;
  }
  const match = host.match(
    /^(\[[0-9A-Fa-f:.]{2,45}\]|[^:[\]]+)(?::(\d{1,5}))?$/u,
  );
  if (!match || (match[2] !== undefined && Number(match[2]) > 65535)) {
    return false;
  }
  const name = match[1];
  if (name.startsWith("[")) {
    return /^\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\]$/u.test(name);
  }
  // A trailing dot makes the name fully qualified, and is the same host.
  const labels = name.endsWith(".") ? name.slice(0, -1) : name;
  return (
    labels.length <= 253 &&
    labels
      .split(".")
      .every((label) =>
        /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/u.test(label),
      )
  );
}

// The blob of an SSH public key starts with the length of the key type, and
// the key type, which begins with `ssh-`, `ecdsa-sha2-` or `sk-`.
function isSshPublicKeyBlob(value) {
  if (
    !/^[A-Za-z0-9+/]{16,2048}={0,2}$/u.test(value) ||
    value.length % 4 !== 0
  ) {
    return false;
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.length < 8) {
    return false;
  }
  const typeLength = bytes.readUInt32BE(0);
  if (typeLength < 4 || typeLength > 64 || typeLength + 4 > bytes.length) {
    return false;
  }
  return /^(?:ssh-|ecdsa-sha2-|sk-)[a-z0-9@.-]+$/u.test(
    bytes.subarray(4, 4 + typeLength).toString("latin1"),
  );
}

// `publicKeys` is a JSON list of `{ type, key }` objects.
function isNixPublicKeyList(value) {
  let list;
  try {
    list = JSON.parse(value);
  } catch {
    return false;
  }
  return (
    Array.isArray(list) &&
    list.length > 0 &&
    list.length <= 64 &&
    list.every(
      (entry) =>
        entry &&
        typeof entry === "object" &&
        Object.keys(entry).every((key) => key === "type" || key === "key") &&
        NIX_KEY_TYPES.has(entry.type ?? "ssh-ed25519") &&
        isSshPublicKeyBlob(String(entry.key)),
    )
  );
}

/**
 * A flake reference parameter value written as text, the way Nix writes it:
 * every character except letters, digits and `-._~` is percent-encoded, so a
 * `+` is `%2B`, a `/` is `%2F` and a standard query parser reads the value
 * back as it was.
 *
 * @param {string} value Decoded parameter value
 * @returns {string} Escaped value
 */
export function encodeNixQueryValue(value) {
  return encodeURIComponent(String(value)).replace(
    /[!'()*]/gu,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Whether the value of a documented flake reference parameter is what the
 * parameter means. A value that is not is dropped, since text of another kind
 * in a ref, a host or a name can be a credential, or can continue the
 * reference.
 *
 * @param {string} name Lower-case parameter name
 * @param {string} value Decoded value
 * @returns {boolean} true when the value is valid for the parameter
 */
export function isValidNixParameter(name, value) {
  switch (name) {
    case "ref":
      return isValidNixRef(value);
    case "rev":
    case "treehash":
      return NIX_REV.test(value);
    case "host":
      return isValidNixHost(value);
    case "dir":
      return isValidNixDir(value);
    case "name":
      return NIX_STORE_NAME.test(value) && !hasTokenShape(value);
    case "narhash":
      return NIX_NAR_HASH.test(value);
    case "lastmodified":
    case "revcount":
      return NIX_DIGITS.test(value);
    case "submodules":
    case "shallow":
    case "allrefs":
    case "lfs":
    case "exportignore":
    case "verifycommit":
    case "unpack":
      return NIX_FLAG.test(value);
    case "keytype":
      return NIX_KEY_TYPES.has(value);
    case "publickey":
      return isSshPublicKeyBlob(value);
    case "publickeys":
      return isNixPublicKeyList(value);
    default:
      return false;
  }
}

// The reduced reference and the documented parameters that were left out.
function reduceNixInputUrl(text) {
  let value = String(text ?? "").replace(/\p{Cc}/gu, "\uFFFD");
  const hash = value.indexOf("#");
  if (hash !== -1) {
    value = value.slice(0, hash);
  }
  const queryStart = value.indexOf("?");
  const base = sanitizeBomReferenceUrl(
    queryStart === -1 ? value : value.slice(0, queryStart),
  )
    .split("/")
    .map((segment) =>
      hasTokenShape(safeDecode(segment)) ? "REDACTED" : segment,
    )
    .join("/");
  if (queryStart === -1) {
    return { value: base, dropped: [] };
  }
  const dropped = [];
  const kept = [];
  for (const parameter of value.slice(queryStart + 1).split("&")) {
    const equals = parameter.indexOf("=");
    if (equals < 1) {
      continue;
    }
    const written = safeDecode(parameter.slice(0, equals));
    const name = written.toLowerCase();
    if (!NIX_FLAKE_PARAMETER_NAMES.has(name)) {
      continue;
    }
    const decoded = safeDecode(parameter.slice(equals + 1));
    if (isValidNixParameter(name, decoded)) {
      // Every value is written the same way, whether it came from a URL or
      // from an attribute set, so `narHash=...=` and `narHash=...%3D` are one.
      kept.push(`${written}=${encodeNixQueryValue(decoded)}`);
    } else {
      dropped.push(name);
    }
  }
  return { value: kept.length ? `${base}?${kept.join("&")}` : base, dropped };
}

/**
 * Reduce a flake input reference, as written in flake.nix, to what names its
 * source. The fragment and the userinfo of a URL are removed (the `git@` of
 * an ssh URL stays), a path segment that has the shape of an access token is
 * replaced by `REDACTED`, and only the query parameters that Nix documents
 * for a flake reference are kept, each as it was written, so
 * `ref=pkg@1.0.0` stays whole. A kept parameter must also hold what its name
 * means (a git ref, a commit, a host name, a relative directory, a hash); a
 * value of another kind is dropped.
 *
 * @param {unknown} text Reference text, such as `github:o/r?dir=sub`
 * @returns {string} The reference without credentials
 */
export function sanitizeNixInputUrl(text) {
  return reduceNixInputUrl(text).value;
}

/**
 * The names of the documented parameters of a flake reference that
 * {@link sanitizeNixInputUrl} leaves out because their value is not what the
 * parameter means. Never the values, which can be credentials.
 *
 * @param {unknown} text Reference text
 * @returns {string[]} Lower-case parameter names
 */
export function droppedNixParameters(text) {
  return reduceNixInputUrl(text).dropped;
}

/**
 * Remove credentials from the URL values of component properties that a
 * parser copied from a scanned manifest or lock file, such as
 * `cdx:gem:remote`, `cdx:cargo:sourceUrl` or `cdx:pypi:manifestSource`.
 *
 * A value that is a URL, or a comma or space separated list of them, goes
 * through `sanitizeBomReferenceUrl`. Structured (JSON) values and values
 * without `://` come back as they were.
 *
 * @param {Array<{name: string, value: unknown}>} properties Component properties
 * @returns {Array<{name: string, value: unknown}>} The properties, copied only where a value changes
 */
export function sanitizeUrlProperties(properties) {
  if (!Array.isArray(properties)) {
    return properties;
  }
  return properties.map((property) => {
    const value = property?.value;
    if (property?.name === "cdx:nix:input_url" && typeof value === "string") {
      // A flake reference has no `://` in the github:, path: and flake:
      // forms, and its parameters are not those of a web URL.
      const sanitized = sanitizeNixInputUrl(value);
      return sanitized === value ? property : { ...property, value: sanitized };
    }
    if (
      typeof value !== "string" ||
      !value.includes("://") ||
      value.startsWith("{") ||
      value.startsWith("[")
    ) {
      return property;
    }
    const sanitized = value
      .split(/([\s,]+)/u)
      .map((token) =>
        token.includes("://") ? sanitizeBomReferenceUrl(token) : token,
      )
      .join("");
    return sanitized === value ? property : { ...property, value: sanitized };
  });
}
