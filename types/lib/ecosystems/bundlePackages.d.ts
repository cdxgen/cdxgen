/**
 * Matches what a bundler's metadata names to the packages of npm and pnpm
 * lockfiles: the modules a bundle holds to the lockfile it was built from, and
 * the imports it leaves external to the lockfile it is deployed with.
 *
 * Paths from the metadata are compared as text. A path that no lockfile
 * accounts for is recorded as a gap, never matched by name alone.
 */
/** The lockfiles a bundle can be matched to, in order of preference. */
export declare const BUNDLE_LOCKFILES: string[];
export type BundleLock = {
    kind: "npm" | "pnpm";
    /**
     * Path of the lockfile
     */
    file: string;
    /**
     * Real path of its directory, with forward slashes
     */
    dir: string;
    /**
     * Component of the project the lockfile belongs to
     */
    root: Object;
    /**
     * Packages by bom-ref
     */
    byRef: Map<string, Object>;
    /**
     * Packages by full name
     */
    byName: Map<string, Object[]>;
    /**
     * Packages by the folder they are installed in, relative to dir
     */
    byLocation: Map<string, Object>;
    /**
     * pnpm only: packages by virtual store folder
     */
    byStoreDir: Map<string, Object>;
    /**
     * Workspace members by folder, relative to dir
     */
    members: Map<string, Object | undefined>;
    /**
     * Packages the deployed project itself can load, by the name it uses
     */
    direct: Map<string, Object>;
    /**
     * bom-ref to the bom-refs it depends on
     */
    dependencies: Map<string, string[]>;
};
export type UsedPackage = {
    /**
     * Package as the lock parser gave it
     */
    pkg: Object;
    roles: Set<"bundled" | "external" | "unreferenced">;
    /**
     * Output files that hold or load it
     */
    files: Set<string>;
    /**
     * bom-refs
     */
    dependsOn: Set<string>;
    /**
     * Whether some use of it is not optional
     */
    required: boolean;
};
/**
 * @typedef {Object} BundleLock
 * @property {"npm"|"pnpm"} kind
 * @property {string} file Path of the lockfile
 * @property {string} dir Real path of its directory, with forward slashes
 * @property {Object} root Component of the project the lockfile belongs to
 * @property {Map<string, Object>} byRef Packages by bom-ref
 * @property {Map<string, Object[]>} byName Packages by full name
 * @property {Map<string, Object>} byLocation Packages by the folder they are installed in, relative to dir
 * @property {Map<string, Object>} byStoreDir pnpm only: packages by virtual store folder
 * @property {Map<string, Object|undefined>} members Workspace members by folder, relative to dir
 * @property {Map<string, Object>} direct Packages the deployed project itself can load, by the name it uses
 * @property {Map<string, string[]>} dependencies bom-ref to the bom-refs it depends on
 *
 * @typedef {Object} UsedPackage
 * @property {Object} pkg Package as the lock parser gave it
 * @property {Set<"bundled"|"external"|"unreferenced">} roles
 * @property {Set<string>} files Output files that hold or load it
 * @property {Set<string>} dependsOn bom-refs
 * @property {boolean} required Whether some use of it is not optional
 */
/** A path of any platform with forward slashes. */
export declare const toPosix: (path: any) => any;
/**
 * Parse a lockfile into the lookups a bundle is matched with.
 *
 * @param {string} file package-lock.json, npm-shrinkwrap.json or pnpm-lock.yaml
 * @param {string} scanRoot Directory being scanned
 * @param {Object} [options] CLI options
 * @returns {Promise<BundleLock>} The parsed lockfile
 */
export declare function loadBundleLockfile(file: string, scanRoot: string, options?: Object): Promise<BundleLock>;
/**
 * Find what a module belongs to.
 *
 * @param {string} path Module path relative to the lockfile's directory, or one that could not be made so
 * @param {BundleLock} lock Lockfile the bundle was built from
 * @returns {{pkg?: Object, project?: boolean, gap?: string, sample?: string}} The package, the project itself, or the reason there is neither
 */
export declare function findModuleOwner(path: string, lock: BundleLock): {
    pkg?: Object;
    project?: boolean;
    gap?: string;
    sample?: string;
};
/**
 * Choose the lockfile a bundle was built from: the one that accounts for the
 * most package folders the bundle names. Between equals, the one whose
 * project holds the bundle's own source files wins, then the one nearest to
 * the metadata.
 *
 * @param {import("../parsers/bundleMetadata.js").BundleModel} model Bundle
 * @param {BundleLock[]} locks Lockfiles found by the scan
 * @param {string} metadataDir Directory of the metadata file
 * @param {string} scanRoot Directory being scanned
 * @returns {{lock: BundleLock, root: string, map: (path: string) => string, matched: number, folders: number, ambiguous: boolean}|undefined} The choice with the number of package folders the bundle names and of those the lockfile accounts for; ambiguous when another choice is as good and gives other packages. Undefined without a lockfile
 */
export declare function chooseSourceLock(model: import("../parsers/bundleMetadata.js").BundleModel, locks: BundleLock[], metadataDir: string, scanRoot: string): {
    lock: BundleLock;
    root: string;
    map: (path: string) => string;
    matched: number;
    folders: number;
    ambiguous: boolean;
} | undefined;
/**
 * Resolve one bundle to packages and to the edges between them.
 *
 * @param {import("../parsers/bundleMetadata.js").BundleModel} model Bundle; what cannot be resolved is added to its gaps
 * @param {{lock: BundleLock, map: (path: string) => string}} source Lockfile the bundle was built from
 * @param {BundleLock|undefined} runtimeLock Lockfile the bundle is deployed with
 * @param {Map<string, UsedPackage>} used Packages found so far, by bom-ref; added to
 * @returns {{rootDependsOn: Set<string>, unresolved: Set<string>}} bom-refs the project's own modules import, and the names of externals without a package
 */
export declare function resolveBundle(model: import("../parsers/bundleMetadata.js").BundleModel, source: {
    lock: BundleLock;
    map: (path: string) => string;
}, runtimeLock: BundleLock | undefined, used: Map<string, UsedPackage>): {
    rootDependsOn: Set<string>;
    unresolved: Set<string>;
};
/**
 * Add the packages of a deployment lockfile that no bundle loads.
 *
 * @param {BundleLock} lock Lockfile a bundle is deployed with
 * @param {Map<string, UsedPackage>} used Packages found so far; added to
 */
export declare function addUnreferencedPackages(lock: BundleLock, used: Map<string, UsedPackage>): void;
//# sourceMappingURL=bundlePackages.d.ts.map