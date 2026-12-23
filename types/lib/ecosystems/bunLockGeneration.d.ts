/** The command that writes a text lockfile for a project that has none. */
export declare const BUN_LOCK_COMMAND = "bun install --lockfile-only --save-text-lockfile";
/**
 * The bun executable to run for a `bun` found on PATH. On Windows an
 * npm-installed bun is a `bun.cmd` shim, which cannot be started without a
 * shell, so the `bun.exe` of the package behind it is used.
 *
 * @param {string|undefined} found File found on PATH
 * @returns {string|undefined} The executable, or undefined
 */
export declare function resolveBunExecutable(found: string | undefined): string | undefined;
/**
 * Convert a binary `bun.lockb` to the text `bun.lock` with a locally installed
 * bun. bun never runs in the scanned project: the lockfile, the `package.json`
 * files and the patches are copied to a private temporary directory, without
 * `bunfig.toml`, `.npmrc` or `.env`, and bun runs there offline with scripts
 * disabled. Nothing is run when installs are disabled, or in dry-run or secure
 * mode.
 *
 * @param {string} lockbFile Path to bun.lockb
 * @param {Object} [options] CLI options (`installDeps`)
 * @returns {{lockFile: string, cleanup: Function}|undefined} The text lockfile
 *   and the function that removes its directory, or undefined
 */
export declare function convertBunBinaryLockfile(lockbFile: string, options?: Object): {
    lockFile: string;
    cleanup: Function;
} | undefined;
/**
 * Whether the manifest of a directory makes it a bun project: `-t bun`, a
 * `packageManager` or `devEngines.packageManager` naming bun, or else a
 * `bunfig.toml` when nothing names another package manager.
 *
 * @param {string} dir Directory of the package.json
 * @param {Object} packageJson Parsed package.json
 * @param {Object} [options] CLI options (`projectType`)
 * @returns {boolean} true for a bun project
 */
export declare function isBunManifest(dir: string, packageJson: Object, options?: Object): boolean;
/**
 * The bun projects of a scan that have no lockfile. A workspace member belongs
 * to the project at the top, so only the outermost directory of each is given.
 *
 * @param {string[]} packageJsonFiles The package.json files of the scan
 * @param {string} scanRoot Directory the scan started in
 * @param {Object} [options] CLI options
 * @returns {string[]} Project directories
 */
export declare function findUnlockedBunProjects(packageJsonFiles: string[], scanRoot: string, options?: Object): string[];
/**
 * Write the text lockfile of a bun project that has none, with a locally
 * installed bun. bun runs in a private temporary directory that holds the
 * project's manifests, patches and local tarballs and the registry settings
 * cdxgen accepted, with scripts disabled. The project is not written to.
 *
 * @param {string} projectDir Directory of the project
 * @param {string} scanRoot Directory the scan started in
 * @param {Object} [options] CLI options (`installDeps`)
 * @returns {{lockFile: string, cleanup: Function}|{reason: string}|
 *   {noDependencies: boolean}} The lockfile and the function that removes its
 *   directory, why there is none, or that there is nothing to lock
 */
export declare function generateBunLockfile(projectDir: string, scanRoot: string, options?: Object): {
    lockFile: string;
    cleanup: Function;
} | {
    reason: string;
} | {
    noDependencies: boolean;
};
//# sourceMappingURL=bunLockGeneration.d.ts.map