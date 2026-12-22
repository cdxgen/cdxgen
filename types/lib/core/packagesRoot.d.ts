/**
 * Where installed packages and native tools are on disk.
 *
 * `dirNameStr` of `paths.js` is where `data/` and `package.json` are read. In
 * a Bun executable that is the embedded file system, which no other program can
 * see, so packages and tools have to be looked for elsewhere. This module is
 * separate from `paths.js` because it reads the environment through
 * `activity.js`, which itself depends on `paths.js`.
 */
/** True in a Bun standalone executable. */
export declare const isStandaloneExecutable: boolean;
/**
 * Path of the caxa binary that started this executable, when caxa did.
 * A child process inherits the variable, so it counts only together with a
 * trusted `CAXA_APP_DIR`.
 */
export declare const caxaExecutable: string | undefined;
/**
 * Root that holds `node_modules/` and `plugins/`: the cdxgen root, or the
 * directory caxa extracted when this is an executable it started. In any other
 * executable it names the embedded file system, where no tool can be run from,
 * so the tools are reported as absent.
 */
export declare const packagesRoot: string;
//# sourceMappingURL=packagesRoot.d.ts.map