export declare const PRE_1_18_VERSION = "unknown-pre-1.18";
/**
 * Read the Go toolchain version from an executable's buildinfo header.
 *
 * @param {string} filePath absolute path to a possible Go binary
 * @returns {string|undefined} `go1.x.y`, `unknown-pre-1.18` for old layouts,
 *   or undefined when the file carries no Go buildinfo
 */
export declare function readGoBuildVersion(filePath: string): string | undefined;
/**
 * Whether a GODEBUG setting is one the cdx:go:godebug property records, with
 * a value the Go documentation allows for it. The go.mod writer and the
 * DefaultGODEBUG parser share the table, so both writers of the property
 * keep one vocabulary.
 *
 * @param {string} name Setting name from a godebug block or DefaultGODEBUG line
 * @param {string} value Setting value as written
 * @returns {boolean}
 */
export declare function isRecordedGodebugSetting(name: string, value: string): boolean;
/**
 * Read the build settings of a Go executable: the toolchain version plus the
 * settings its module-info `build` lines record. Everything here is provenance
 * about the build; flag values stay in the binary.
 *
 * @param {string} filePath absolute path to a possible Go binary
 * @returns {{buildVersion: string, cgoEnabled: boolean|undefined, cgoEnvFlagNames: string[], trimpath: boolean, buildmode: string|undefined, cryptoGodebug: string[], fips140Module: string|undefined}|undefined}
 *   undefined when the file carries no Go buildinfo; `cgoEnabled` is
 *   undefined when the binary records no CGO_ENABLED line;
 *   `fips140Module` is undefined when the binary records no GOFIPS140 line
 */
export declare function readGoBuildSettings(filePath: string): {
    buildVersion: string;
    cgoEnabled: boolean | undefined;
    cgoEnvFlagNames: string[];
    trimpath: boolean;
    buildmode: string | undefined;
    cryptoGodebug: string[];
    fips140Module: string | undefined;
} | undefined;
/**
 * Parse the `build` settings out of a module-info string.
 *
 * The module-info text holds one tab-separated record per line: the module
 * path, the main module, each dependency, and then the build settings Go
 * records at link time (`CGO_ENABLED=1`, `-buildmode=exe`, `-trimpath`,
 * `-ldflags=...`, the `CGO_*FLAGS` values, absent when `-trimpath` was used).
 * Only settings a report may carry are returned: the CGO_*FLAGS values are
 * flags for the host C compiler, so their names alone are reported, and
 * `-ldflags` is dropped for the same reason.
 *
 * @param {string|undefined} moduleInfo raw module-info string with the
 *   16-byte sentinels Go wraps it in, or undefined
 * @returns {{cgoEnabled: boolean|undefined, cgoEnvFlagNames: string[], trimpath: boolean, buildmode: string|undefined, cryptoGodebug: string[], fips140Module: string|undefined}}
 *   `cryptoGodebug` lists the crypto/tls and FIPS GODEBUG settings of the
 *   DefaultGODEBUG line, as sorted `name=value` pairs; `fips140Module` is
 *   the validated module version of the GOFIPS140 line, without the commit
 *   hash the go command appends
 */
export declare function parseGoBuildModuleSettings(moduleInfo: string | undefined): {
    cgoEnabled: boolean | undefined;
    cgoEnvFlagNames: string[];
    trimpath: boolean;
    buildmode: string | undefined;
    cryptoGodebug: string[];
    fips140Module: string | undefined;
};
/**
 * Parse the modules out of a module-info string, as `go version -m` lists
 * them.
 *
 * A `=>` line replaces the module of the line above it, and the replacement
 * is the code that was compiled. A module replaced by a directory has no
 * version of its own, so it is left out, and so is a main module that was
 * built from a checkout, whose version is `(devel)`.
 *
 * @param {string|undefined} moduleInfo raw module-info string with the
 *   16-byte sentinels Go wraps it in
 * @returns {{path: string, version: string, sum: string|undefined, main: boolean}[]}
 */
export declare function parseGoBuildModules(moduleInfo: string | undefined): {
    path: string;
    version: string;
    sum: string | undefined;
    main: boolean;
}[];
/**
 * Read the toolchain and the modules of a Go program from its section table,
 * without reading the rest of the file.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {Object[]} images Images from readExecutableImages
 * @returns {{goVersion: string, modules: Object[]|undefined}[]} one entry for
 *   each image that is a Go program. `modules` is undefined when the program
 *   does not state them: it was built before Go 1.18, or its module list is
 *   damaged.
 */
export declare function readGoBuildModules(file: {
    fd: number;
    size: number;
}, images: Object[]): {
    goVersion: string;
    modules: Object[] | undefined;
}[];
//# sourceMappingURL=goBuildInfo.d.ts.map