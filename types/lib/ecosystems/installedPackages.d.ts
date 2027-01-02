export type InstalledPackage = {
    /**
     * Its purl. A package without one is left out
     */
    purl: string | null;
    /**
     * Name
     */
    name: string;
    /**
     * Version
     */
    version: string;
    /**
     * Group
     */
    group?: string;
    /**
     * Description. Anything but text is ignored
     */
    description?: any;
    /**
     * Licence, as getLicenses() takes it
     */
    license?: string | string[];
    /**
     * Path of the record below the root
     */
    location: string;
    /**
     * Directory that one installation shares
     */
    tree: string;
    /**
     * Confidence of the evidence. 1 by default
     */
    confidence?: number;
    /**
     * Further properties
     */
    properties?: Object[];
    /**
     * The names other packages need it by. Its own
     * name by default
     */
    provides?: string[];
    /**
     * Names it needs, each alone or
     * with a semantic version range
     */
    needs?: (string | [string, string])[];
};
/**
 * Describe installed packages as components.
 *
 * @param {Iterable<InstalledPackage>} packages What the records state
 * @param {{acrossTrees?: boolean}} [options] `acrossTrees` is false when a
 *   package never uses one of another installation
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export declare function describeInstalledPackages(packages: Iterable<InstalledPackage>, { acrossTrees }?: {
    acrossTrees?: boolean;
}): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=installedPackages.d.ts.map