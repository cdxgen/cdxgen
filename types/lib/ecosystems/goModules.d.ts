import "../core/directoryOrder.js";
/**
 * The settings the project is built with, from `--golem-overlay`,
 * `--golem-mod`, `--golem-tags` and `--golem-goexperiment`, for the go commands
 * that read its packages.
 *
 * go puts GOEXPERIMENT in the environment and has no flag for it. The overlay
 * is resolved against the working directory of cdxgen, because the go commands
 * run in the directory of the module.
 *
 * @param {Object} [options] CLI options
 * @returns {{flags: string[], overlayFlags: string[], env: Object, patterns: string[]}|undefined}
 *   The flags of `go list`, those of them `go mod graph` accepts, the variables
 *   to add to the environment, and the packages `--golem-patterns` names; or
 *   undefined when none of the four settings was given
 * @throws {Error} When `--golem-mod` is not a module mode of the go command
 */
export declare function goBuildSettings(options?: Object): {
    flags: string[];
    overlayFlags: string[];
    env: Object;
    patterns: string[];
} | undefined;
/**
 * Whether GOFLAGS holds a build setting: `-tags`, `-overlay` or
 * `-modfile` with a value. Of a flag given twice, go uses the last one.
 *
 * @param {string} [goflags] Value of GOFLAGS, as `go env GOFLAGS` prints it
 * @returns {boolean} True when the flags describe the build of the project
 */
export declare function hasGoFlagsBuildSettings(goflags?: string): boolean;
/**
 * Order the go.mod files of a scan and leave out the ones that belong to no
 * module of the project, so every reader of a Go tree works on the same list.
 *
 * Only the directories below the scanned one are looked at: a project checked
 * out under `/home/ci/build/` is a project, not a build output. When every
 * go.mod sits in such a directory, the scan was pointed at them and all are
 * kept. The order is by depth and then by path, so the module that becomes
 * the root component does not depend on how the file system lists entries.
 *
 * @param {string} scanDir Directory the scan started from
 * @param {string[]} goModFiles Paths of the go.mod files found below it
 * @param {Object} [options] Options
 * @param {boolean} [options.keepAll] Only order the files. Container root
 *   file systems keep projects in directories such as `/build`. A module of a
 *   Go toolchain is left out when its dependencies are not in its `vendor`
 *   directory: the toolchain ships the source of its code generators without
 *   the modules they need.
 * @returns {string[]} The go.mod files to read, the shallowest first
 */
export declare function selectGoModFiles(scanDir: string, goModFiles: string[], options?: {
    keepAll?: boolean;
}): string[];
/**
 * The directories of a module that hold Go files `./...` could match. Names
 * starting with `.` or `_`, `testdata`, `vendor` and directories with a go.mod
 * of their own are not part of the module, and links are not followed.
 *
 * @param {string} moduleDir Directory of the module
 * @returns {Generator<{dir: string, inNodeModules: boolean}>} The directories
 */
export declare function goSourceDirs(moduleDir: string): Generator<{
    dir: string;
    inNodeModules: boolean;
}>;
/**
 * The directories of a module whose packages are no part of the project: those
 * below `node_modules`, where npm packages ship Go sources and templates, and
 * those whose Go files the exclude patterns all match.
 *
 * @param {string} moduleDir Directory of the module
 * @param {string} scanDir Directory the exclude patterns are relative to
 * @param {string[]} [exclude] Exclude patterns of the scan
 * @returns {Set<string>} Resolved paths of the directories
 */
export declare function findLeftOutGoDirs(moduleDir: string, scanDir: string, exclude?: string[]): Set<string>;
/**
 * The import paths of a module's packages outside the left out directories. Go
 * expands `./...` itself, so build constraints, nested modules and the `ignore`
 * directive of go.mod apply. `-e` lists a package Go cannot load, such as a
 * template with an invalid file name, instead of failing on it.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Set<string>} leftOut Directories from findLeftOutGoDirs
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment of the go command
 * @param {string[]} [options.flags] Build flags from {@link goBuildSettings}
 * @returns {string[]|undefined} Import paths, empty when every package is left
 *   out, or undefined when go lists no package and `./...` has to report why
 */
export declare function listProjectGoPackages(moduleDir: string, leftOut: Set<string>, { env, flags }?: {
    env?: Object;
    flags?: string[];
}): string[] | undefined;
//# sourceMappingURL=goModules.d.ts.map