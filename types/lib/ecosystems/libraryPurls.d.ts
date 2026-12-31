/**
 * The most versions of one library that share a piece of evidence when the
 * analyzer does not tell which of them is meant. The places and the versions
 * both come from the scanned project, and crediting each place to each version
 * multiplies them. Past this many, the evidence says nothing about any one
 * version, and none is credited.
 */
export declare const MAX_UNDECIDED_VERSIONS = 32;
/**
 * Create the function that finds the BOM components an analyzer means by a
 * purl.
 *
 * The BOM decides which versions there are. A purl without a version, or with
 * one the BOM does not hold, stands for every version of the library in the
 * BOM, up to `MAX_UNDECIDED_VERSIONS`.
 *
 * @param {Object[]} components Components from the BOM
 * @param {Object} [options={}] Options
 * @param {boolean} [options.trustVersion=false] Whether a version that the BOM
 *   holds names that version alone. True when the analyzer reads versions from
 *   a lock file, false when it reads them from build files, because Gradle or
 *   Maven can choose another version than the one written there.
 * @returns {(purl: string|undefined, candidates?: Set<string>) => string[]}
 *   Component purls of a reported purl, empty when the BOM has none. When the
 *   version is not decided, `candidates` replaces the versions in the BOM.
 */
export declare function createLibraryPurlResolver(components?: Object[], { trustVersion }?: {
    trustVersion?: boolean;
}): (purl: string | undefined, candidates?: Set<string>) => string[];
//# sourceMappingURL=libraryPurls.d.ts.map