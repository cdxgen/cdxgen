/** Bytes of a file that are examined; bundles larger than this are cut. */
export declare const MAX_MINJS_BYTES: number;
/**
 * Reads one word as a package version: digits with at least one dot, with an
 * optional v, pre-release and build. Dates, years and IP addresses are not
 * versions.
 *
 * @param {string} word Banner word, possibly wrapped in punctuation
 * @returns {string|null} The bare version, or null
 */
export declare function readBannerVersion(word: string): string | null;
/**
 * The package one comment announces, if any.
 *
 * @param {string} body Comment text without its delimiters
 * @param {string} fileName Base name of the file, which may settle which of
 *   several packages sharing a banner this is
 * @returns {{name: string, version: string, key: string}|null} The npm name,
 *   and as `key` the words of the comment it was read from
 */
export declare function parseBannerComment(body: string, fileName?: string): {
    name: string;
    version: string;
    key: string;
} | null;
/**
 * What the banner comments of a JavaScript file announce.
 *
 * @param {string} source File content
 * @param {string} [fileName] Path or name of the file
 * @returns {{name: string, version: string, key: string}[]} Results of
 *   parseBannerComment
 */
export declare function findBanners(source: string, fileName?: string): {
    name: string;
    version: string;
    key: string;
}[];
/**
 * The packages the banner comments of a JavaScript file announce, without
 * repeats.
 *
 * @param {string} source File content
 * @param {string} [fileName] Path or name of the file
 * @returns {{name: string, group: string, version: string}[]}
 */
export declare function findBannerPackages(source: string, fileName?: string): {
    name: string;
    group: string;
    version: string;
}[];
/**
 * Reads at most MAX_MINJS_BYTES of a regular file.
 *
 * @param {string} file Path of the file
 * @returns {string} Its text, or "" when it is not a regular file
 */
export declare function readMinJsSource(file: string): string;
//# sourceMappingURL=minjs.d.ts.map