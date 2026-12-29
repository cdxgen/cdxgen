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
export declare function tlsSettingRef(setting: any): string;
export declare function buildTlsGroupComponents(settings: any, src: any, existingRefs?: Set<any>): Object[];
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
 * @returns {Promise<{components: Object[], dependencies: Object[], skippedAlgorithms: string[]}>} Sorted crypto components, the library attribution rows, and the distinct detected names that are no known algorithm.
 */
export declare function collectSourceCryptoComponents(src: string, options?: object): Promise<{
    components: Object[];
    dependencies: Object[];
    skippedAlgorithms: string[];
}>;
/**
 * Build cryptographic-asset components from dosai crypto analysis output,
 * mapping detected algorithms, operations, and key materials into CycloneDX
 * components. RSA, DSA and elliptic-curve keys are separate components for
 * each size or curve the source states; a use without one stays unsized.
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
 * The cipher modes a flow name or a sibling node can state.
 */
export declare const FLOW_CIPHER_MODES: Set<string>;
/**
 * Resolve one candidate algorithm name from a flow node - a quoted literal,
 * an `EVP_*` constructor, a fused class name, or a bare name - to a sized
 * registry entry, using the hints the rest of the flow states (an
 * `init(256)`, a `modes.GCM`). A mode hint applies only to a block or AE
 * cipher whose name states no mode of its own, a symmetric size only to a
 * symmetric cipher and an asymmetric size only to an RSA, DSA, Diffie-Hellman
 * or elliptic-curve key. Returns undefined when the candidate names no
 * algorithm, or only an unsized generic one.
 *
 * @param {string} raw Candidate name as the flow writes it
 * @param {Object} [hints] Flow hints
 * @param {number} [hints.symmetricKeySize] Key size a symmetric key generator states (`KeyGenerator.init(256)`)
 * @param {number} [hints.asymmetricKeySize] Key size an asymmetric key generator states (`KeyPairGenerator.initialize(2048)`)
 * @param {string} [hints.mode] Cipher mode a sibling node states
 * @param {string} [hints.curve] Elliptic curve a sibling node states
 * @param {string} [hints.keyPairAlgorithm] Algorithm of the KeyPairGenerator in the flow; a size it states belongs to that algorithm only
 * @returns {Object|undefined} Parsed algorithm identity
 */
export declare function resolveFlowAlgorithmName(raw: string, hints?: {
    symmetricKeySize?: number;
    asymmetricKeySize?: number;
    mode?: string;
    curve?: string;
    keyPairAlgorithm?: string;
}): Object | undefined;
/**
 * The candidate algorithm strings of one flow node: its quoted literals,
 * each parsed whole so `DESede` is never read as `DES` plus `des-EDE`, and
 * the identifier tokens of the code outside the literals, so a literal
 * argument (`salt=b"salt"`) does not hide the algorithm the call names.
 *
 * @param {string} code Node code
 * @returns {string[]} Candidate strings, bounded
 */
export declare function flowAlgorithmCandidates(code: string): string[];
/**
 * The facts sibling nodes of one flow state about its algorithm: a key
 * size, split by the family the call that states it generates keys for
 * (`kg.init(256)` is a symmetric key, `kpg.initialize(2048)`,
 * `key_size=2048`, `private_key_bits => 1024`, `RSA_generate_key_ex(r,
 * 1024)` and `RSA.new(1024)` an asymmetric one), a cipher mode
 * (`modes.GCM(iv)`, PyCryptodome's `AES.MODE_GCM`), an elliptic curve and the
 * algorithm of a Java KeyPairGenerator. A fact stated inconsistently inside
 * one flow is not used.
 *
 * @param {string[]} codes Flow node codes
 * @returns {{symmetricKeySize: number|undefined, asymmetricKeySize: number|undefined, mode: string|undefined, curve: string|undefined, keyPairAlgorithm: string|undefined}} Hints
 */
export declare function flowAlgorithmHints(codes: string[]): {
    symmetricKeySize: number | undefined;
    asymmetricKeySize: number | undefined;
    mode: string | undefined;
    curve: string | undefined;
    keyPairAlgorithm: string | undefined;
};
/**
 * The operations a flow's nodes name by their call verbs: cipher init
 * modes, digest and MAC construction, signing and verification calls, and
 * key generation or agreement calls. This reads the operation of the call
 * a node records, never the algorithm name.
 *
 * @param {string[]} codes Flow node codes
 * @returns {Set<string>} Operation names (a subset of cryptoFunctions)
 */
export declare function flowOperationHints(codes: string[]): Set<string>;
/**
 * Record one flow sighting on an algorithm component through the same
 * evidence merge the source scan uses: `internal:SrcFile`, the source
 * location property, and an occurrence with file, line and symbol. The
 * usage carries `sourceType` explicitly (`atom:crypto-flow`) and the
 * operation of the sighting, which the occurrence records as
 * `cryptoFunction=` like a JavaScript call's (#5033); no secret value is
 * ever copied - file, line and method names only.
 *
 * @param {Object} component Algorithm component
 * @param {Object} usage Flow sighting {fileName, lineNumber, columnNumber, symbol, sourceType, operation}
 * @param {Object} [options] CLI options
 * @returns {Object} The component
 */
export declare function attachAlgorithmFlowUsage(component: Object, usage: Object, options?: Object): Object;
/**
 * Set what an algorithm parsed from a slice states: the family and the
 * classical security level its name and OID decide, the same derivation the
 * source scan applies, and its mode and parameter set.
 *
 * @param {Object} component Algorithm component
 * @param {Object} parsed Usage in the shape of algorithmUsagesFromFlowNode
 * @returns {Object} The algorithmProperties of the component
 */
export declare function applyFlowAlgorithmProperties(component: Object, parsed: Object): Object;
/**
 * A flow reads an algorithm family from the text of a call, so for a curve,
 * a Diffie-Hellman group or an RSA size the source scan already named it adds
 * a second entry without it. Such a sighting is dropped when a component that
 * states the detail covers the same file and line: under the same name, or,
 * for elliptic curves, for a flow that states nothing but key generation.
 * Sightings that nothing covers stay.
 *
 * @param {Object[]} components Components already in the BOM
 * @param {Object[]} flowComponents Algorithm components read from data flows
 * @returns {{components: Object[], replaced: Map<string, string[]>}} The flow
 *   components to add, and for each one dropped whole the refs that cover it
 */
export declare function foldUnsizedFlowAlgorithms(components: Object[], flowComponents: Object[]): {
    components: Object[];
    replaced: Map<string, string[]>;
};
/**
 * The algorithms one flow node states, parsed candidate by candidate.
 * `Fernet` expands to the two algorithms its format fixes (AES-128-CBC and
 * HMAC-SHA-256). A node that names a fused construction (`PBKDF2HMAC`,
 * `hmac.HMAC(k, hashes.SHA256())`) yields that construction, not the bare
 * digest it is built on: the digest candidate from the same node is dropped
 * when a fused mac/kdf/signature candidate from that node parsed. A node
 * that names an elliptic curve (`ec.generate_private_key(ec.SECP384R1())`)
 * yields the curve-qualified key, not also the unsized EC one.
 *
 * @param {string} code Node code
 * @param {Object} [hints] Flow hints from flowAlgorithmHints
 * @param {Object} [options] Parse options
 * @param {boolean} [options.requireCallContext] Accept the short ambiguous identifier tokens only where the code calls them or calls through them, for flows no node of which atom tagged `crypto-algorithm`
 * @returns {Object[]} Parsed algorithm identities
 */
export declare function algorithmUsagesFromFlowNode(code: string, hints?: Object, options?: {
    requireCallContext?: boolean;
}): Object[];
//# sourceMappingURL=cbomutils.d.ts.map