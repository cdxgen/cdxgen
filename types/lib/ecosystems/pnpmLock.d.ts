/**
 * Whether cdxgen knows the layout of a lockfile version. pnpm numbered its
 * formats up to 9 and then took the number of the pnpm major that writes the
 * format by default, which is 13.
 *
 * @param {number} version `lockfileVersion` as a number
 * @returns {boolean} False for a version newer than those, or between them
 */
export declare function isKnownPnpmLockVersion(version: number): boolean;
/**
 * Cut the peers and the patch hash off a lock key or a version, which pnpm
 * writes as groups in parentheses at the end: `a@1.0.0(b@2.0.0(c@3.0.0))`.
 * A path may hold parentheses of its own. pnpm ends such a path with a slash
 * (`file:my(app)/`), so only groups that end the text are cut.
 *
 * @param {string} text Lock key or version
 * @returns {string} The text in front of the groups
 */
export declare function stripPnpmPeerGroups(text: string): string;
/**
 * Split `name@rest` at the @ that ends the name, which is not the one a scope
 * begins with.
 *
 * @param {string} text Lock key, alias or `npm:` target
 * @returns {string[]} The name, and the rest where there is one
 */
export declare function splitPnpmName(text: string): string[];
/**
 * Give a parsed pnpm lockfile document the shape of format v9.
 *
 * @param {Object} lock Parsed lockfile document, or the boot document in front
 *   of it
 * @returns {Object} The same document unless it is in format v13
 */
export declare function toPnpmLockV9(lock: Object): Object;
/**
 * Read a lockfile document of any version into maps the parser can rely on.
 * Every importer is under `importers`, also that of a project without a
 * workspace, whose lists older formats keep at the top. A section, an entry or
 * a dependency that is not what pnpm writes is left out, so a damaged lockfile
 * costs what is damaged and not the whole BOM.
 *
 * @param {Object} document Parsed lockfile document
 * @returns {Object} Lockfile with `importers`, `packages` and `snapshots`. A
 *   dependency of an importer is `{specifier, version}`, any other a version
 */
export declare function normalizePnpmLock(document: Object): Object;
/**
 * Index `patchedDependencies` of a lockfile. A key names one version, a range
 * of versions, or the package alone, and pnpm prefers them in that order. pnpm
 * 9 and 10 record `{hash, path}` where later versions record the hash.
 *
 * @param {Object} patchedDependencies The section of the lockfile
 * @returns {(name: string, version: string) => {key: string, hash: string, path: string|undefined}|undefined}
 *   Finds the patch applied to a package
 */
export declare function indexPnpmPatches(patchedDependencies: Object): (name: string, version: string) => {
    key: string;
    hash: string;
    path: string | undefined;
} | undefined;
//# sourceMappingURL=pnpmLock.d.ts.map