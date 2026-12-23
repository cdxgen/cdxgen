/**
 * Find canary package names in recorded traffic. Both the in-process recorder
 * and the hermetic harness use this, so it depends only on Node.js and the
 * list of public registry hosts.
 *
 * A record is `{ transport: "http" | "tls" | "dns", client?, host, port?,
 * method?, path?, headers?, body? }`, with the body in base64.
 */

import { readFileSync } from "node:fs";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";

const ECOSYSTEMS = new Map(
  JSON.parse(
    readFileSync(
      new URL("../../data/public-registry-hosts.json", import.meta.url),
      "utf-8",
    ),
  ).map(({ host, ecosystem }) => [host, ecosystem]),
);

const DECOMPRESS = {
  br: brotliDecompressSync,
  deflate: inflateSync,
  gzip: gunzipSync,
};

/** Undo percent escapes, several layers deep. Stray `%` signs are kept. */
function percentDecode(text) {
  let current = text;
  for (let layer = 0; layer < 4; layer++) {
    const next = current.replace(/(%[0-9a-f]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

/**
 * Lowercase, percent-decode and drop Go's `!` case escapes. The separators
 * that PEP 503 treats as one are removed, so every spelling of a name compares
 * equal.
 */
function fold(text, separators) {
  return percentDecode(text)
    .toLowerCase()
    .replaceAll("!", "")
    .replace(separators, "");
}

/**
 * A matcher for one token. A token that spans several parts, such as a Maven
 * group, also matches the same parts written as a path.
 */
function matcher(token) {
  const separators = /[./:]/.test(token) ? /[-_./:]+/g : /[-_.]+/g;
  const needle = fold(token, separators);
  return {
    matches: (text) => fold(text, separators).includes(needle),
    mark(text) {
      const decoded = percentDecode(text).replaceAll("!", "");
      // Spell the token the way it may appear, separators included.
      const loose = [...needle]
        .map((character) => character.replace(/[^a-z0-9]/g, "\\$&"))
        .join("[-_./:]*");
      const found = new RegExp(loose, "i").exec(decoded);
      if (!found) {
        return decoded.slice(0, 200);
      }
      const start = Math.max(0, found.index - 80);
      const end = found.index + found[0].length;
      return `${decoded.slice(start, found.index)}>>${found[0]}<<${decoded.slice(end, end + 80)}`;
    },
  };
}

/** Every key and string of a parsed JSON document. */
function* jsonStrings(value) {
  if (typeof value === "string") {
    yield value;
  } else if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      yield key;
      yield* jsonStrings(child);
    }
  }
}

/** A text as written, and as the JSON or form document it may hold. */
function* readings(text) {
  yield text;
  try {
    yield* jsonStrings(JSON.parse(text));
    return;
  } catch {
    // Not JSON.
  }
  for (const [key, value] of new URLSearchParams(text)) {
    yield key;
    yield value;
  }
}

function headerValues(headers, name) {
  const entry = Object.entries(headers || {}).find(
    ([key]) => key.toLowerCase() === name,
  );
  return String(entry?.[1] ?? "");
}

function bodyText(record) {
  let bytes = Buffer.from(record.body || "", "base64");
  const decompress =
    DECOMPRESS[headerValues(record.headers, "content-encoding").toLowerCase()];
  if (decompress) {
    try {
      bytes = decompress(bytes);
    } catch {
      // Truncated or mislabelled: scan the bytes as they are.
    }
  }
  return bytes.toString("utf8");
}

/** Every `[location, text]` of a record that could name a package. */
function* parts(record) {
  yield ["host", String(record.host || "")];
  const path = String(record.path || "");
  const question = path.indexOf("?");
  yield ["path", question < 0 ? path : path.slice(0, question)];
  if (question >= 0) {
    for (const text of readings(path.slice(question + 1))) {
      yield ["query", text];
    }
  }
  for (const [name, value] of Object.entries(record.headers || {})) {
    for (const each of [value].flat()) {
      const text = String(each);
      yield [`header:${name.toLowerCase()}`, `${name}: ${text}`];
      const basic = /^basic\s+([a-z0-9+/=_-]+)$/i.exec(text);
      if (basic) {
        yield [
          `header:${name.toLowerCase()}`,
          Buffer.from(basic[1], "base64").toString("utf8"),
        ];
      }
    }
  }
  if (record.body) {
    for (const text of readings(bodyText(record))) {
      yield ["body", text];
    }
  }
}

/** Lowercase, without a port or a trailing dot. */
function hostName(host) {
  return String(host || "")
    .toLowerCase()
    .replace(/:\d+$/, "")
    .replace(/\.$/, "");
}

function isTrusted(host, trustedSuffixes) {
  return trustedSuffixes.some((suffix) => {
    const bare = suffix.toLowerCase().replace(/^\./, "");
    return host === bare || host.endsWith(`.${bare}`);
  });
}

/**
 * The records that tell an untrusted host a canary name.
 *
 * @param {Object[]} records A recording
 * @param {{trustedSuffixes?: string[], token?: string}} [options]
 * @returns {{host: string, transport: string, ecosystem: string,
 *   location: string, decoded: string}[]} One entry per leaking record, for the
 *   first part of it that carries the token
 */
export function findCanaries(
  records,
  { trustedSuffixes = [".corp.invalid"], token = "cdxcanary" } = {},
) {
  const { matches, mark } = matcher(token);
  const leaks = [];
  for (const record of records) {
    const host = hostName(record.host);
    if (isTrusted(host, trustedSuffixes)) {
      continue;
    }
    for (const [location, text] of parts(record)) {
      if (matches(text)) {
        leaks.push({
          host,
          transport: record.transport,
          ecosystem: ECOSYSTEMS.get(host) || "unknown",
          location,
          decoded: mark(text),
        });
        break;
      }
    }
  }
  return leaks;
}

/**
 * @param {ReturnType<typeof findCanaries>} leaks
 * @returns {string} One line per leak, with the canary between `>>` and `<<`
 */
export function formatLeaks(leaks) {
  return leaks
    .map(
      ({ host, transport, ecosystem, location, decoded }) =>
        `${host} (${ecosystem}, ${transport}) ${location}: ${decoded}`,
    )
    .join("\n");
}
