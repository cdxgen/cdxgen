/**
 * Remove JSONC (JSON-with-comments) noise from a source string so it can be
 * parsed with `JSON.parse`. Handles `//` line comments, `/* block *​/`
 * comments and trailing commas, while leaving string literals untouched.
 *
 * Implemented as a small single-pass scanner rather than a regex, per the
 * cdxgen convention of avoiding hard-to-review/exponential regexes for
 * untrusted input.
 *
 * @param {string} text Raw JSONC source.
 * @returns {string} Plain JSON text.
 */
export declare function stripJsonc(text: string): string;
/**
 * Parse a JSON or JSONC file (deno.json or deno.jsonc) into a plain object.
 *
 * @param {string} jsonFile Path to the deno.json(c) file.
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory.
 * @returns {Object|undefined} Parsed config, or undefined on failure.
 */
export declare function parseDenoJsonFile(jsonFile: string, scanRoot?: string): Object | undefined;
/**
 * Locate the deno.json or deno.jsonc manifest for a given directory.
 *
 * @param {string} dir Directory to search.
 * @param {string} [scanRoot] When set, only a regular file that resolves inside
 *   this directory counts.
 * @returns {string|undefined} Path to the manifest, if present.
 */
export declare function findDenoJson(dir: string, scanRoot?: string): string | undefined;
/**
 * Fetch JSR registry metadata for deno/jsr package components.
 *
 * For each component carrying a `cdx:deno:jsrKey` property, fetches the
 * version and package endpoints from the JSR API and fills in license,
 * description, and the GitHub source link. A document is requested only for
 * a component that still misses a field that document supplies: the version
 * document carries the license, the package document the description and the
 * repository link, so whatever the lockfile and the installed-manifest
 * mining filled is never asked for again. Neither document carries
 * provenance, so a provenance fetch, as under --bom-audit, asks for nothing
 * more.
 *
 * @param {Array<object>} pkgList Package components potentially enriched with `cdx:deno:jsrKey`.
 * @returns {Promise<Array<object>>} The enriched package list (same reference as pkgList).
 */
export declare function getJsrMetadata(pkgList: Array<object>): Promise<Array<object>>;
/**
 * Parse a deno.lock file (versions 2 through 5) and return the package list
 * and dependency graph in the same shape as the other lockfile parsers.
 *
 * Lock version summary:
 *  - v4 and v5 (Deno 2): flat top-level `specifiers`, `jsr` and `npm` maps. A
 *    specifier value is the resolved version. An npm entry lists its
 *    dependencies as `name` (when the lockfile holds one entry of that name),
 *    `name@version[_peers]` or `alias@npm:name@version[_peers]`, and v5 adds
 *    `optionalDependencies` in the same form. `optionalPeers` repeats entries
 *    of those two lists and is not read.
 *  - v3: the same three maps below `packages`. A specifier value is
 *    `npm:name@version[_peers]` and the dependencies are a map of name to id.
 *  - v2: `npm.specifiers` and `npm.packages`, with the same dependency maps.
 *
 * purl mapping:
 *  - `jsr:@scope/name@ver` -> `pkg:npm/@jsr/scope__name@ver` (see
 *    `JSR_NPM_SCOPE` doc comment for the rationale).
 *  - `npm:name@ver` -> `pkg:npm/name@ver` with the sha512 integrity as
 *    `_integrity`. Entries that differ only in the peers deno resolved are one
 *    package and become one component with the dependencies of all of them.
 *  - `https://...` remote imports -> `pkg:generic/<basename>` with a
 *    `download_url` external reference.
 *
 * @param {string} lockFile Path to the deno.lock file.
 * @param {Object} [options] Parsing options (`parentComponent`, `projectRoot`).
 * @returns {Promise<{pkgList: Array, dependenciesList: Array}>} Parsed
 *   packages and dependency graph.
 */
export declare function parseDenoLock(lockFile: string, options?: Object): Promise<{
    pkgList: any[];
    dependenciesList: any[];
}>;
//# sourceMappingURL=denoutils.d.ts.map