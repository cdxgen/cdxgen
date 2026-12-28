/**
 * Parse an integrity string into its hashes. A token that is not
 * `<algorithm>-<base64>`, names an algorithm other than sha1, sha256, sha384
 * or sha512, or has a malformed digest is skipped, and `?options` after the
 * digest are ignored.
 *
 * @param {string} str Integrity string, possibly holding several hashes
 * @returns {{algorithm: string, digest: string}[]} The valid hashes, in order
 */
export declare function parseIntegrity(str: string): {
    algorithm: string;
    digest: string;
}[];
/**
 * Compute the integrity string of some data.
 *
 * @param {string|Buffer|Uint8Array} data Content to hash (strings as UTF-8)
 * @param {string} [algorithm] Hash algorithm, sha512 by default
 * @returns {string} `<algorithm>-<base64 digest>`
 */
export declare function integrityOf(data: string | Buffer | Uint8Array, algorithm?: string): string;
/**
 * Digest length in hex characters for the CycloneDX algorithms that have one.
 * A digest of any other length is corrupt, whatever encoding it arrived in.
 */
export declare const HASH_HEX_LENGTHS: Readonly<{
    MD5: 32;
    "SHA-1": 40;
    "SHA-256": 64;
    "SHA-384": 96;
    "SHA-512": 128;
    "SHA3-256": 64;
    "SHA3-384": 96;
    "SHA3-512": 128;
    "BLAKE2b-256": 64;
    "BLAKE2b-384": 96;
    "BLAKE2b-512": 128;
    "Streebog-256": 64;
    "Streebog-512": 128;
}>;
/**
 * Build a CycloneDX hash from the algorithm name and hex digest a lock file
 * records.
 *
 * @param {string} algorithm Algorithm name, such as `sha256` or `SHA3-512`
 * @param {string} digest Hex digest
 * @returns {{alg: string, content: string}|undefined} The hash, or undefined
 *   for an algorithm CycloneDX does not name or a digest that does not fit it
 */
export declare function toCycloneDxHash(algorithm: string, digest: string): {
    alg: string;
    content: string;
} | undefined;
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
export declare function collectLockFileHashes(file: {
    hash?: string;
    hashes?: Object;
}): {
    alg: string;
    content: string;
}[] | undefined;
/**
 * Create the function that adds external references to a list, merging those
 * with the same key through their hashes.
 *
 * @param {Object[]} list References, updated in place
 * @param {(reference: Object) => string} keyOf Identifies one reference
 * @returns {(reference: Object) => void} Adds one reference to the list
 */
export declare function createExternalReferenceAdder(list: Object[], keyOf: (reference: Object) => string): (reference: Object) => void;
//# sourceMappingURL=integrity.d.ts.map