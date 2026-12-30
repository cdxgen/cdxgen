/**
 * The packages of a python lock file, looked up by the dependencies that name
 * them. One package can be locked at several versions, each for its own range
 * of Python versions or platforms.
 */
export declare class PythonLockIndex {
    #private;
    /**
     * @param {Function} normalizeName Normalises a package name for comparison
     */
    constructor(normalizeName: Function);
    /**
     * Add a package entry of the lock file.
     *
     * @param {Object} entry Package entry
     * @param {string} ref The bom-ref of the package
     */
    add(entry: Object, ref: string): void;
    /**
     * Whether a package is locked at more than one version.
     *
     * @param {string} name Package name
     * @returns {boolean} true when it is
     */
    hasSeveralVersions(name: string): boolean;
    /**
     * The locked packages a dependency can resolve to.
     *
     * uv.lock and pylock.toml state the version, or the source of a package
     * without one, whenever a name alone is ambiguous. poetry.lock and pdm.lock
     * record the constraint the depending package declares, so every version
     * that satisfies it is returned, except those locked for Python versions
     * the depending package or the dependency excludes.
     *
     * @param {Object} dependency Dependency
     * @param {string} dependency.name Package name
     * @param {string} [dependency.version] The locked version it names
     * @param {string} [dependency.constraint] Version constraint
     * @param {string} [dependency.marker] Environment marker
     * @param {Object} [dependent] Package entry the dependency belongs to
     * @returns {string[]} The bom-refs, without duplicates
     */
    resolve(dependency: {
        name: string;
        version?: string;
        constraint?: string;
        marker?: string;
    }, dependent?: Object): string[];
}
//# sourceMappingURL=pythonLockIndex.d.ts.map