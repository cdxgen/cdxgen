import { createHash } from "node:crypto";

/**
 * Package integrity data.
 *
 * Subresource Integrity strings (`sha512-<base64>`) are the form npm records in
 * lockfiles and `package.json` metadata as `integrity`. Several hashes may sit
 * in one string, separated by whitespace, and each may carry `?options`.
 *
 * Other lock files write hex digests per file, which become the CycloneDX
 * hashes of the external reference or component for that file.
 */

const KNOWN_ALGORITHMS = new Set(["sha1", "sha256", "sha384", "sha512"]);

/**
 * Whether the text is a non-empty base64 digest: the standard alphabet and at
 * most two trailing padding characters.
 *
 * @param {string} digest Text to check
 * @returns {boolean} True for a base64 digest
 */
function isBase64Digest(digest) {
  let end = digest.length;
  while (end > 0 && digest[end - 1] === "=" && digest.length - end < 2) {
    end--;
  }
  if (end === 0) {
    return false;
  }
  for (let i = 0; i < end; i++) {
    const ch = digest[i];
    const isAlnum =
      (ch >= "a" && ch <= "z") ||
      (ch >= "A" && ch <= "Z") ||
      (ch >= "0" && ch <= "9");
    if (!isAlnum && ch !== "+" && ch !== "/") {
      return false;
    }
  }
  return true;
}

/**
 * Parse an integrity string into its hashes. A token that is not
 * `<algorithm>-<base64>`, names an algorithm other than sha1, sha256, sha384
 * or sha512, or has a malformed digest is skipped, and `?options` after the
 * digest are ignored.
 *
 * @param {string} str Integrity string, possibly holding several hashes
 * @returns {{algorithm: string, digest: string}[]} The valid hashes, in order
 */
export function parseIntegrity(str) {
  const hashes = [];
  if (typeof str !== "string") {
    return hashes;
  }
  for (const token of str.split(/\s+/)) {
    const dash = token.indexOf("-");
    if (dash < 1) {
      continue;
    }
    const algorithm = token.slice(0, dash).toLowerCase();
    if (!KNOWN_ALGORITHMS.has(algorithm)) {
      continue;
    }
    let digest = token.slice(dash + 1);
    const question = digest.indexOf("?");
    if (question !== -1) {
      digest = digest.slice(0, question);
    }
    if (isBase64Digest(digest)) {
      hashes.push({ algorithm, digest });
    }
  }
  return hashes;
}

/**
 * Compute the integrity string of some data.
 *
 * @param {string|Buffer|Uint8Array} data Content to hash (strings as UTF-8)
 * @param {string} [algorithm] Hash algorithm, sha512 by default
 * @returns {string} `<algorithm>-<base64 digest>`
 */
export function integrityOf(data, algorithm = "sha512") {
  return `${algorithm}-${createHash(algorithm).update(data).digest("base64")}`;
}

/**
 * Digest length in hex characters for the CycloneDX algorithms that have one.
 * A digest of any other length is corrupt, whatever encoding it arrived in.
 */
export const HASH_HEX_LENGTHS = Object.freeze({
  MD5: 32,
  "SHA-1": 40,
  "SHA-256": 64,
  "SHA-384": 96,
  "SHA-512": 128,
  "SHA3-256": 64,
  "SHA3-384": 96,
  "SHA3-512": 128,
  "BLAKE2b-256": 64,
  "BLAKE2b-384": 96,
  "BLAKE2b-512": 128,
  "Streebog-256": 64,
  "Streebog-512": 128,
});

// CycloneDX names by the lower-cased spelling without "-" and "_", which covers
// both the CycloneDX names and the hashlib names lock files use.
const CYCLONEDX_ALGORITHMS = new Map(
  [...Object.keys(HASH_HEX_LENGTHS), "BLAKE3"].map((name) => [
    name.toLowerCase().replaceAll("-", ""),
    name,
  ]),
);

// BLAKE3 has no fixed length, so it takes any the CycloneDX schema accepts.
const HASH_CONTENT_LENGTHS = new Set([32, 40, 64, 96, 128]);

// hashlib and uv write "blake2b" without a size: uv means the 256 bit digest
// and hashlib defaults to 512 bits, so the digest length tells them apart.
const BLAKE2B_BY_LENGTH = new Map([
  [64, "BLAKE2b-256"],
  [96, "BLAKE2b-384"],
  [128, "BLAKE2b-512"],
]);

const HEX_DIGEST = /^[0-9a-f]+$/;

/**
 * Build a CycloneDX hash from the algorithm name and hex digest a lock file
 * records.
 *
 * @param {string} algorithm Algorithm name, such as `sha256` or `SHA3-512`
 * @param {string} digest Hex digest
 * @returns {{alg: string, content: string}|undefined} The hash, or undefined
 *   for an algorithm CycloneDX does not name or a digest that does not fit it
 */
export function toCycloneDxHash(algorithm, digest) {
  if (typeof algorithm !== "string" || typeof digest !== "string") {
    return undefined;
  }
  const content = digest.toLowerCase();
  const name = algorithm.toLowerCase().replaceAll(/[-_]/g, "");
  const alg =
    name === "blake2b"
      ? BLAKE2B_BY_LENGTH.get(content.length)
      : CYCLONEDX_ALGORITHMS.get(name);
  if (!alg || !HEX_DIGEST.test(content)) {
    return undefined;
  }
  const length = HASH_HEX_LENGTHS[alg];
  if (
    length
      ? content.length !== length
      : !HASH_CONTENT_LENGTHS.has(content.length)
  ) {
    return undefined;
  }
  return { alg, content };
}

/**
 * The CycloneDX hashes of one file entry of a Python lock file, which is
 * written either as `hash = "sha256:<hex>"` (uv, poetry, pdm) or as
 * `hashes = { sha256 = "<hex>" }` (pylock.toml). An algorithm given two
 * different digests is left out, as neither can be trusted.
 *
 * @param {{hash?: string, hashes?: Object}} file Lock file entry
 * @returns {{alg: string, content: string}[]|undefined} Hashes sorted by
 *   algorithm, or undefined when the entry has no usable one
 */
export function collectLockFileHashes(file) {
  const entries =
    file?.hashes && typeof file.hashes === "object"
      ? Object.entries(file.hashes)
      : [];
  if (typeof file?.hash === "string") {
    const colon = file.hash.indexOf(":");
    if (colon > 0) {
      entries.push([file.hash.slice(0, colon), file.hash.slice(colon + 1)]);
    }
  }
  const digests = new Map();
  for (const [algorithm, digest] of entries) {
    const hash = toCycloneDxHash(algorithm, digest);
    if (!hash) {
      continue;
    }
    const known = digests.get(hash.alg);
    digests.set(
      hash.alg,
      known === undefined || known === hash.content ? hash.content : null,
    );
  }
  const hashes = [...digests]
    .filter(([, content]) => content !== null)
    .sort(([left], [right]) => (left < right ? -1 : 1))
    .map(([alg, content]) => ({ alg, content }));
  return hashes.length ? hashes : undefined;
}

/**
 * Combine two sightings of one external reference. The hashes of both are
 * kept, unless they give different digests for an algorithm, in which case
 * the two describe different content and must stay separate entries.
 *
 * @param {Object} kept Reference already listed
 * @param {Object} incoming Later sighting of it
 * @returns {Object|undefined} The combined reference (`kept` itself when it
 *   gains nothing), or undefined when the digests conflict
 */
function mergeReferenceHashes(kept, incoming) {
  if (!incoming?.hashes?.length) {
    return kept;
  }
  if (!kept.hashes?.length) {
    return { ...kept, hashes: incoming.hashes };
  }
  const digests = new Map(kept.hashes.map((h) => [h.alg, h.content]));
  const added = [];
  for (const hash of incoming.hashes) {
    const known = digests.get(hash.alg);
    if (known === undefined) {
      added.push(hash);
    } else if (known.toLowerCase() !== hash.content.toLowerCase()) {
      return undefined;
    }
  }
  return added.length ? { ...kept, hashes: [...kept.hashes, ...added] } : kept;
}

// Entries one key may hold because their digests conflict. The scanned project
// decides how many digests it claims for one URL, so this bounds the work.
const MAX_CONFLICTING_REFERENCES = 4;

/**
 * Create the function that adds external references to a list, merging those
 * with the same key through their hashes.
 *
 * @param {Object[]} list References, updated in place
 * @param {(reference: Object) => string} keyOf Identifies one reference
 * @returns {(reference: Object) => void} Adds one reference to the list
 */
export function createExternalReferenceAdder(list, keyOf) {
  const positions = new Map();
  const remember = (key, position) => {
    const known = positions.get(key);
    if (known) {
      known.push(position);
    } else {
      positions.set(key, [position]);
    }
  };
  list.forEach((reference, position) => {
    remember(keyOf(reference), position);
  });
  return (reference) => {
    const key = keyOf(reference);
    const known = positions.get(key) || [];
    for (const position of known) {
      const merged = mergeReferenceHashes(list[position], reference);
      if (merged) {
        list[position] = merged;
        return;
      }
    }
    if (known.length < MAX_CONFLICTING_REFERENCES) {
      remember(key, list.push(reference) - 1);
    }
  };
}
