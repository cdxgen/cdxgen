/**
 * The groups that publish an artifact of this name.
 *
 * @param {string} name artifactId
 * @returns {string[]}
 */
export declare function publishersOf(name: string): string[];
/**
 * Work out the groupId of a jar.
 *
 * @param {string} name artifactId, from the file name or the manifest
 * @param {Object} manifest Main attributes of the manifest
 * @param {Iterable<string>} [packages] Java packages of its classes
 * @returns {{group: string|undefined, listed: string[], stated: string[]}} The
 *   group when the evidence is enough, the groups known to publish this name,
 *   and those that only the jar itself suggests
 */
export declare function inferJarGroup(name: string, manifest: Object, packages?: Iterable<string>): {
    group: string | undefined;
    listed: string[];
    stated: string[];
};
//# sourceMappingURL=jarGroup.d.ts.map