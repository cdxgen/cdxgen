/**
 * Marks the internal components of a finished BOM, counts what the run kept
 * in, and records the local facts the `internal-packages` audit rules read.
 *
 * Nothing here contacts a host, and nothing written holds a pattern or a
 * trusted host. A BOM is left as it is when the run has no pattern and none of
 * its components is already marked.
 */
export declare const INTERNAL_PROPERTY = "cdx:pkg:internal";
export declare const INTERNAL_SOURCE_PROPERTY = "cdx:pkg:internalSource";
export declare const PUBLIC_REGISTRY_PROPERTY = "cdx:pkg:resolvedPublicRegistry";
export declare const PUBLIC_EXTRA_INDEX_PROPERTY = "cdx:pkg:publicExtraIndex";
export declare const LOOKALIKE_PROPERTY = "cdx:pkg:lookalikeOfInternal";
export declare const METADATA_PROPERTIES: Readonly<{
    level: "cdx:pkg:internalPackagePolicy";
    internal: "cdx:pkg:internalCount";
    suppressed: "cdx:pkg:suppressedLookupCount";
    suppressedByEcosystem: "cdx:pkg:suppressedLookupEcosystems";
    skippedTools: "cdx:pkg:skippedToolCount";
    refused: "cdx:pkg:refusedRequestCount";
}>;
/**
 * Whether a command the build introspection suggests for a BOM could send an
 * internal name to a public registry, going by the run's patterns and by the
 * components the BOM marks internal.
 *
 * @param {Object} bomJson CycloneDX BOM
 * @returns {(command: string) => boolean}
 */
export declare function internalNameExposureCheck(bomJson: Object): (command: string) => boolean;
/**
 * Mark the internal components of a BOM.
 *
 * @param {Object} bomJson CycloneDX BOM in the 1.x shape, changed in place
 * @param {Object} [context]
 * @param {string} [context.projectPath] Scanned directory, for the files that
 *   say which indexes a component is asked of
 * @param {boolean} [context.imported] The BOM was read from a file, so data on
 *   a component it did not mark may have come from a public registry
 * @param {boolean} [context.counts] Write the counts to the metadata
 * @returns {Object} The same BOM
 */
export declare function applyInternalPackageProperties(bomJson: Object, { projectPath, imported, counts }?: {
    projectPath?: string;
    imported?: boolean;
    counts?: boolean;
}): Object;
//# sourceMappingURL=internalPackages.d.ts.map