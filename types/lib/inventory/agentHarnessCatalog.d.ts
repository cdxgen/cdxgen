/**
 * Hash every file of an artifact folder, keyed by its path relative to the
 * folder.
 *
 * @param {string} artifactDir Folder holding one bundled artifact
 * @returns {Object} Relative paths and their SHA-256 digests
 */
export declare function hashArtifactFolder(artifactDir: string): Object;
/**
 * Merge the collected versions of one harness, keeping one content entry
 * per distinct file map, so a set of files that shipped unchanged across
 * releases is stored once and the versions reference the shared entry.
 *
 * @param {Object} versions Tag to `{ <artifact>: { <file>: <sha256> } }`
 * @returns {{ contents: Object, versions: Object }} The catalog section
 */
export declare function buildCatalogSection(versions: Object): {
    contents: Object;
    versions: Object;
};
/**
 * Combine two catalog sections of one harness. The versions of both are
 * kept; when both name the same release tag, the artifacts of the second
 * replace those of the first with the same name and the rest stay.
 *
 * @param {Object|undefined} existing The section already in the catalog
 * @param {Object} incoming The section built from new input
 * @returns {{ contents: Object, versions: Object }} The merged section
 */
export declare function mergeCatalogSections(existing: Object | undefined, incoming: Object): {
    contents: Object;
    versions: Object;
};
/**
 * Split an `--input` value of the form `<harness>=<dir>:<version>`. The
 * version follows the last colon, so a directory that holds a Windows drive
 * letter keeps it.
 *
 * @param {string} input The option value
 * @returns {{ harness: string, dir: string, version: string }|undefined}
 *   The parts, or undefined when the value does not have that form
 */
export declare function parseCatalogInput(input: string): {
    harness: string;
    dir: string;
    version: string;
} | undefined;
/**
 * Every SHA-256 the catalog section holds.
 *
 * @param {Object} section A catalog section of contents and versions
 * @returns {string[]} The digests
 */
export declare function catalogHashes(section: Object): string[];
/**
 * Whether a digest is a lowercase 64-character SHA-256.
 *
 * @param {string} hash The digest to check
 * @returns {boolean} True when the shape matches
 */
export declare function isSha256Hex(hash: string): boolean;
//# sourceMappingURL=agentHarnessCatalog.d.ts.map