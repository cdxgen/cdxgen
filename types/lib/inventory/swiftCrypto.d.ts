/**
 * CryptoKit and CommonCrypto algorithm components from a Swift semantics
 * slice (#4954). Atom has no Swift frontend, so no crypto flow ever reaches
 * the evinser for Swift; the semantics slice the evinser already builds
 * (via sourcekitten) carries every referenced symbol's compiler-resolved
 * USR and the lines it is used on. This module reads that slice: Swift
 * USRs decode to their module path (`s:9CryptoKit8InsecureO3MD5V` is
 * CryptoKit.Insecure.MD5), and CommonCrypto C symbols (`c:@F@CCCrypt`,
 * `c:@Ea@kCCAlgorithmDES`) resolve against the enum cases passed to the
 * same call (`CCCrypt` is meaningless without its algorithm and options).
 *
 * Only sized registry identities are emitted: a generic AES.GCM with no
 * key size anywhere in the slice yields nothing rather than a guessed
 * parameter set. Occurrences carry the slice's file and line, relativized
 * against the project path.
 */
/**
 * The length-prefixed segments of a Swift USR (`9CryptoKit`, `8Insecure`,
 * `3MD5`): each segment is read by its declared length, and the kind
 * letters between segments are skipped by scanning to the next length.
 *
 * @param {string} usr Symbol USR
 * @returns {string[]} Decoded name segments in order
 */
export declare function swiftUsrSegments(usr: string): string[];
/**
 * The CryptoKit and CommonCrypto algorithm components of a Swift semantics
 * slice (#4954), one per distinct algorithm identity, with an occurrence
 * per use line.
 *
 * @param {Object} semanticsSlice Parsed semantics slice
 * @param {string} [projectPath] Scan root the slice was taken from
 * @returns {Object[]} Algorithm cryptographic-asset components
 */
export declare function collectSwiftCryptoComponents(semanticsSlice: Object, projectPath?: string): Object[];
//# sourceMappingURL=swiftCrypto.d.ts.map