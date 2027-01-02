/**
 * The groups that publish an artifact of this name.
 *
 * @param {string} name artifactId
 * @returns {string[]}
 */
export declare function publishersOf(name: string): string[];
/**
 * The Maven coordinates of a jar in a directory with the layout of a Maven
 * repository, `<group>/<artifact>/<version>/<artifact>-<version>.jar`, such as
 * the jar-dependencies of a JRuby gem. The path does not show where the group
 * begins, unless the repository is in a directory named `jar-dependencies`.
 * Elsewhere it has to be one that publishes the artifact, or its first two
 * labels have to be those of a package or a name that the jar states, or it has
 * to be a published group of two labels or more.
 *
 * @param {string} jarFile Path of the jar
 * @param {Object} manifest Main attributes of the manifest
 * @param {Iterable<string>} packages Java packages of its classes, with their
 *   parents
 * @returns {{group: string, name: string, version: string, classifier: string, technique: string}|undefined}
 */
export declare function jarCoordinatesFromLayout(jarFile: string, manifest: Object, packages: Iterable<string>): {
    group: string;
    name: string;
    version: string;
    classifier: string;
    technique: string;
} | undefined;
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