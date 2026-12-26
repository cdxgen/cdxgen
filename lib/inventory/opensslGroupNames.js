/**
 * Which TLS group lists an OpenSSL release accepts from openssl.cnf. A list
 * with one name the release does not take is discarded as a whole and the
 * library default stands: ssl_do_config (ssl/ssl_mcnf.c) applies every other
 * command of the section regardless. The facts, from github.com/openssl/openssl:
 *
 * - 1.1.1 (ssl/t1_lib.c at OpenSSL_1_1_1w, nid_cb): NIST curve names and the
 *   object names of the curves, matched case-sensitively; no ffdhe groups.
 * - 3.0 to 3.4 (tls1_group_name2id in ssl/t1_lib.c, TLS_GROUP_ENTRY in
 *   providers/common/capabilities.c at openssl-3.0.17 and openssl-3.4.0):
 *   the provider's TLS and real names, matched with strcmp. The
 *   brainpoolP*r1tls13 names exist from 3.2.
 * - 3.3 (CHANGES.md at openssl-3.3.0): a name prefixed with `?` is skipped
 *   when unknown, and a repeated group no longer rejects the list.
 * - 3.5 (CHANGES.md and gid_cb in ssl/t1_lib.c at openssl-3.5.0): names are
 *   case-insensitive; the ML-KEM groups, `*`, `-`, `/` and DEFAULT exist.
 *
 * Names an external provider adds (oqsprovider) are not known here.
 */

import { normalizeGroupName, PQ_GROUPS } from "./tlsGroupConfig.js";

// Releases that differ in what they accept, for a BOM that names none.
export const OPENSSL_GROUP_RELEASES = [
  [1, 1, 1],
  [3, 0],
  [3, 2],
  [3, 3],
  [3, 5],
];

const MAX_GROUPS = 64;

const CURVE_NAMES_111 = [
  "P-192",
  "P-224",
  "P-256",
  "P-384",
  "P-521",
  "prime192v1",
  "prime256v1",
  "secp160k1",
  "secp160r1",
  "secp160r2",
  "secp192k1",
  "secp224k1",
  "secp224r1",
  "secp256k1",
  "secp384r1",
  "secp521r1",
  "brainpoolP256r1",
  "brainpoolP384r1",
  "brainpoolP512r1",
  "X25519",
  "X448",
  ...["163k1", "163r1", "163r2", "193r1", "193r2", "233k1", "233r1"].map(
    (curve) => `sect${curve}`,
  ),
  ...["239k1", "283k1", "283r1", "409k1", "409r1", "571k1", "571r1"].map(
    (curve) => `sect${curve}`,
  ),
  ...["163", "233", "283", "409", "571"].flatMap((bits) => [
    `K-${bits}`,
    `B-${bits}`,
  ]),
];
const NAMES_30 = [
  "secp192r1",
  "secp256r1",
  "x25519",
  "x448",
  "ffdhe2048",
  "ffdhe3072",
  "ffdhe4096",
  "ffdhe6144",
  "ffdhe8192",
];
const NAMES_32 = [
  "brainpoolP256r1tls13",
  "brainpoolP384r1tls13",
  "brainpoolP512r1tls13",
];
const NAMES_35 = [
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "MLKEM512",
  "MLKEM768",
  "MLKEM1024",
];

const atLeast = (version, major, minor) =>
  version[0] > major || (version[0] === major && (version[1] ?? 0) >= minor);

const namesByRelease = new Map();
function knownNames(version) {
  const key = [0, 2, 5].map((minor) => atLeast(version, 3, minor)).join();
  if (!namesByRelease.has(key)) {
    const names = [
      ...CURVE_NAMES_111,
      ...(atLeast(version, 3, 0) ? NAMES_30 : []),
      ...(atLeast(version, 3, 2) ? NAMES_32 : []),
      ...(atLeast(version, 3, 5) ? NAMES_35 : []),
    ];
    namesByRelease.set(
      key,
      new Set(
        atLeast(version, 3, 5)
          ? names.map((name) => name.toLowerCase())
          : names,
      ),
    );
  }
  return namesByRelease.get(key);
}

// One element of a list without its prefixes, or undefined when the release
// rejects the prefixes.
function splitPrefixes(element, version) {
  const allowed = atLeast(version, 3, 5)
    ? "?*-"
    : atLeast(version, 3, 3)
      ? "?"
      : "";
  const prefixes = new Set();
  let at = 0;
  while (at < element.length && allowed.includes(element[at])) {
    if (prefixes.has(element[at])) {
      return undefined;
    }
    prefixes.add(element[at++]);
  }
  return { prefixes, name: element.slice(at) };
}

/**
 * What one OpenSSL release makes of a group list read from openssl.cnf.
 *
 * @param {string} list The list as written
 * @param {number[]} version Release as version segments
 * @returns {{accepted: boolean, hybridPq: boolean}|undefined} Whether the
 *   release takes the list and whether it then offers an ML-KEM group;
 *   undefined when the list holds a variable and so cannot be judged
 */
export function opensslGroupListOutcome(list, version) {
  if (list.includes("$")) {
    return undefined;
  }
  const rejected = { accepted: false, hybridPq: false };
  const modern = atLeast(version, 3, 5);
  const elements = list.split(modern ? /[:/]/ : ":").slice(0, MAX_GROUPS);
  const known = knownNames(version);
  const groups = new Set();
  let hasDefault = false;
  // Whether what DEFAULT added still holds an ML-KEM group.
  let defaultPq = false;
  for (const element of elements) {
    const parts = splitPrefixes(element.trim(), version);
    if (!parts?.name) {
      return rejected;
    }
    const { prefixes, name } = parts;
    if (modern && name.toUpperCase() === "DEFAULT") {
      hasDefault = true;
      defaultPq = true;
      continue;
    }
    if (!known.has(modern ? name.toLowerCase() : name)) {
      if (prefixes.has("?")) {
        continue;
      }
      return rejected;
    }
    const group = normalizeGroupName(name);
    if (prefixes.has("-")) {
      groups.delete(group);
      // The only ML-KEM group of the built-in list is X25519MLKEM768.
      defaultPq = defaultPq && group !== "X25519MLKEM768";
    } else if (groups.has(group) && !atLeast(version, 3, 3)) {
      return rejected;
    } else {
      groups.add(group);
    }
  }
  if (!groups.size && !hasDefault) {
    return rejected;
  }
  return {
    accepted: true,
    hybridPq: defaultPq || [...groups].some((group) => PQ_GROUPS.has(group)),
  };
}
