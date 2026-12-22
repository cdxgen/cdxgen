/**
 * Repo-root resolution, shared by every helper that loads a file from `data/`.
 *
 * This lives in its own leaf module — importing nothing from `utils.js` — because
 * the value is consumed at *module-evaluation* time (`JSON.parse(readFileSync(
 * join(dirNameStr, "data", …)))`). A module in a cycle with `utils.js` that reads
 * `dirNameStr` while `utils.js` is still evaluating gets the binding in its
 * temporal dead zone and throws `ReferenceError: Cannot access 'dirNameStr'
 * before initialization`. Keeping the definition in a leaf guarantees it is
 * initialized before any consumer runs.
 *
 * The `file://` normalization below is load-bearing, not defensive noise:
 * `jsr.json` publishes `lib/cli/index.js` to JSR, so `import.meta.url` can be an
 * `https://` URL, and `fileURLToPath` throws `ERR_INVALID_URL_SCHEME` on those.
 */
/**
 * The directory that `data/` and `package.json` are read from.
 *
 * It is normally the repository root, three levels above this module. A Bun
 * standalone executable that bundles its modules reports one
 * `import.meta.url`, that of the executable, for all of them, so the depth of
 * this file says nothing there and the root of the embedded file system is
 * used instead. An executable compiled ahead of time keeps the source layout
 * in `import.meta.url`, and the root is derived from it as usual.
 *
 * @param {string|undefined} moduleUrl `file://` URL of this module, or
 *   undefined in a CommonJS build
 * @param {boolean} isStandalone Whether this runs in a Bun standalone
 *   executable
 * @param {boolean} isWindows Whether the platform is Windows
 * @returns {string} Absolute path of the root directory
 */
export declare function resolveRootDir(moduleUrl: string | undefined, isStandalone: boolean, isWindows: boolean): string;
/** Absolute path to the cdxgen root, where `data/` and `package.json` are. */
export declare const dirNameStr: string;
/**
 * The directory caxa extracted the application to, when `CAXA_APP_DIR` can be
 * believed.
 *
 * The directory decides which programs cdxgen starts, and an environment
 * variable alone is anyone's to set, so it counts only when the running Bun
 * executable is inside it: caxa extracts the executable there and names the
 * directory together with `CAXA_EXECUTABLE`. Both paths are compared after
 * symbolic links are resolved, a whole segment at a time.
 *
 * @param {Object} facts What is known about this process
 * @param {boolean} facts.isStandalone Whether this is a Bun standalone
 *   executable
 * @param {string} [facts.appDir] Value of `CAXA_APP_DIR`
 * @param {string} [facts.caxaExecutable] Value of `CAXA_EXECUTABLE`
 * @param {string} facts.execPath Path of the running executable
 * @param {boolean} facts.isWindows Whether the platform is Windows
 * @param {(filePath: string) => string} [facts.realpath] Link resolver
 * @returns {string|undefined} The resolved directory, or undefined
 */
export declare function resolveCaxaAppDir({ isStandalone, appDir, caxaExecutable, execPath, isWindows, realpath, }: {
    isStandalone: boolean;
    appDir?: string;
    caxaExecutable?: string;
    execPath: string;
    isWindows: boolean;
    realpath?: (filePath: string) => string;
}): string | undefined;
/** True when running on Windows. */
export declare const isWin: boolean;
/** True when running on macOS. */
export declare const isMac: boolean;
/**
 * Validate that a string is a Windows drive root such as `C:\`.
 *
 * @param {string} root Candidate drive root string.
 * @returns {boolean} True when the string is a valid Windows drive root.
 */
export declare function isValidDriveRoot(root: string): boolean;
/**
 * Convert a kebab-case string to camelCase.
 *
 * @param {string} str Kebab-case input string.
 * @returns {string} camelCase representation of the input.
 */
export declare function toCamel(str: string): string;
/**
 * Remove every trailing `/` from a path, glob pattern or URL.
 *
 * This is a loop and not `replace(/\/+$/, "")` because the regular expression
 * is retried from every slash of a run that does not end the string, so its
 * time grows with the square of the length of that run.
 *
 * @param {string} value Text that may end with one or more slashes
 * @returns {string} The text without its trailing slashes
 */
export declare function stripTrailingSlashes(value: string): string;
/**
 * Rewrite an absolute path under the user's home directory to a `~`-relative
 * form so the emitted BOM does not carry the local username.
 *
 * @param {string} filePath Absolute path
 * @param {string} [home] Home directory, defaulting to the current user's
 * @returns {string} Home-relative path when applicable, else the input
 */
export declare function redactHomePath(filePath: string, home?: string): string;
//# sourceMappingURL=paths.d.ts.map