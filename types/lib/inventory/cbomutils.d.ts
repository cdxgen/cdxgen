/**
 * Whether a scanned file lives under a test directory or is named the way the
 * existing test-file patterns match, so the crypto asset only that file uses
 * can carry the test scope. The path is scan-relative with forward slashes,
 * the form every source-analysis location already uses, so the same decision
 * holds on Windows and POSIX.
 *
 * @param {string} relativePath Scan-relative file path
 * @returns {boolean} True when the path names a test file
 */
export declare function isTestScopePath(relativePath: string): boolean;
/**
 * Method to collect crypto and ssl libraries from the OS.
 *
 * @param {Object} options
 * @returns osPkgsList Array of OS crypto packages
 */
export declare function collectOSCryptoLibs(options: Object, executeOsQueryFn: any): any[];
export declare function isRuntimeRejectedSpelling(name: any, source: any): boolean;
/**
 * The npm purl of the installed library that owns a scanned file, when the
 * file sits inside a node_modules tree of the scan root and a package.json
 * names that library. Undefined for the project's own files and for a
 * library without a readable package.json: a guessed purl is worse than
 * none, and only a confident mapping may attribute crypto to a dependency
 *.
 *
 * @param {string} src Scan root the relative path is taken from
 * @param {string} relativeFile Scan-relative file path with forward slashes
 * @param {Map<string, string|undefined>} [purlCache] Cache shared by the callers of one scan
 * @returns {string|undefined} Decoded npm purl of the owning package
 */
export declare function nodeModulesPurlForFile(src: string, relativeFile: string, purlCache?: Map<string, string | undefined>): string | undefined;
/**
 * Build cryptographic-asset components from the JavaScript and TypeScript
 * source scan, through the shared algorithm-identity and usage-merging
 * helpers.
 *
 * The scan reads the project's own files. Library internals are scanned
 * only when the caller turns `includeCryptoNodeModules` on, and the crypto
 * uses found there are attributed to the package that owns them: the
 * returned `dependencies` give every affected npm purl a `provides` row
 * naming the crypto components (issue 4963). The option is crypto-specific
 * on purpose: the generic `includeNodeModulesDir` option controls
 * dependency discovery for every ecosystem, and a crypto scan must never
 * change that.
 *
 * @param {string} src Path to the source directory used for evidence attribution.
 * @param {object} [options] Collection options forwarded to the analyzer and evidence normalizer.
 * @returns {Promise<{components: Object[], dependencies: Object[], skippedAlgorithms: string[]}>} Sorted crypto components, the library attribution rows, and the distinct detected algorithm names no OID maps.
 */
export declare function collectSourceCryptoComponents(src: string, options?: object): Promise<{
    components: Object[];
    dependencies: Object[];
    skippedAlgorithms: string[];
}>;
/**
 * Build cryptographic-asset components from dosai crypto analysis output,
 * mapping detected algorithms, operations, and key materials into CycloneDX
 * components.
 *
 * @param {string} src Path to the source directory used for evidence attribution.
 * @param {object} [options] Collection options forwarded to the analyzer and evidence normalizer.
 * @returns {Promise<{components: Object[], metadataProperties: Object[]}>} Sorted crypto components, and the findings that matched no entry as properties for the project component.
 */
export declare function collectDosaiCryptoComponents(src: string, options?: object): Promise<{
    components: Object[];
    metadataProperties: Object[];
}>;
/**
 * Find crypto algorithm in the given code snippet
 *
 * cleanStr fuses the snippet's identifiers into one lowercase string
 * (`prepare_for_save(iv` becomes `prepareforsaveiv`), so a plain substring
 * test reads short algorithm names inside unrelated identifiers (`rsa` in
 * `for_save`). A name therefore matches only where a cleanStr word begins:
 * the snippet's start, right after any character cleanStr strips or keeps as
 * a separator, or at a lowercase-to-uppercase change in the original text
 * (`SHA256withRSA`, `HmacSHA256`, `PBKDF2WithHmacSHA256`,
 * `generateRsaKeyPair`). Boundaries are computed from the original string
 * before it is lowercased, so case changes survive the cleanStr fusion.
 * Letter/digit changes do not start a word: they added no match on any
 * reviewed form or corpus snippet, while splitting every digit-bearing
 * identifier (`md5`, `base64`) into false word starts. Fused forms the names
 * themselves are written in still match: `algorithms.AES(key)` and
 * `AESGCM(key)` yield `aes`, `AES-256-GCM` yields `aes256-GCM`,
 * `createHash("sha256")` yields `sha-256`. All-uppercase fused forms
 * (`HMACSHA256`) still hide every name but the run's first.
 *
 * @param {string} code Code snippet
 * @returns {Array} Arary of crypto algorithm objects with oid and description
 */
export declare function findCryptoAlgos(code: string): any[];
//# sourceMappingURL=cbomutils.d.ts.map