/**
 * The most Go-named files one scan opens in search of a toolchain version.
 *
 * @type {number}
 */
export declare const MAX_GO_PROBES: number;
export declare const GO_VERSION_FILE_MAX_BYTES = 64;
export declare const GO_VERSION_FILE_NAME = "VERSION";
/**
 * Parse the version from the output of `go version`, `go env GOVERSION`, or
 * the first line of a GOROOT's VERSION file.
 *
 * Accepted forms:
 * - `go version go1.27.4 darwin/arm64` -> `1.27.4`
 * - `go version go1.26.10 X:boringcrypto darwin/arm64` -> `1.26.10`
 * - `go1.28rc1`, `go1.19beta1` -> `1.28rc1`, `1.19beta1`
 * - `go1.21` -> `1.21`: since Go 1.21 a patchless version names the language
 *   version, which Go keeps apart from `1.21.0` (1.21 < 1.21rc1 < 1.21.0), so
 *   it is not rewritten. For a cycle before 1.21, Go itself reads a missing
 *   patch as `.0`, but the reported form is kept there too.
 * - `go1.21.3-mycorp` -> `1.21.3`: a dash after a release names a
 *   custom-built suffix, which Go's own version reader strips.
 * - `go version devel go1.28-9d1f2f0 <date> <arch>` -> undefined, and the
 *   same for a VERSION file holding a commit-named snapshot: a development
 *   build is no release, and its commit matches no advisory.
 *
 * @param {string} text command output or the first line of a VERSION file
 * @returns {string|undefined} the version without the `go` prefix, or
 *   undefined when the text names no released Go toolchain
 */
export declare function parseGoVersionOutput(text: string): string | undefined;
export declare const GO_WORK_FILE_NAME = "go.work";
export declare const GO_WORK_FILE_MAX_BYTES: number;
/**
 * The released version a `toolchain` directive names. The value is spelled
 * with the `go` prefix, as `go env GOVERSION` spells a toolchain, so the same
 * release reader answers: `go1.22.1` becomes `1.22.1`, `go1.28rc1` becomes
 * `1.28rc1`, and the suffix of a rebuilt toolchain is stripped, so
 * `go1.21.3-mycorp` becomes `1.21.3`.
 *
 * @param {string|undefined} toolchainDirective value of the `toolchain` line
 *   as written, `default` included
 * @returns {string|undefined} the version without the `go` prefix, or
 *   undefined for `default` and for anything that names no released version
 */
export declare function goToolchainDirectiveVersion(toolchainDirective: string | undefined): string | undefined;
/**
 * The toolchain a `go` directive stands for. The `go` line names the language
 * version a module requires, and Go reads it as a toolchain: since Go 1.21 a
 * two-part `go 1.N` resolves to the toolchain `go1.N.0`, while before 1.21
 * the release itself is named `1.N`, so `go 1.20` stands for `go1.20`. An
 * explicit patch names the release as it is, and a pre-release names the
 * toolchain released under that spelling (`go1.22rc1`).
 *
 * @param {string|undefined} goDirective value of the `go` line as written
 * @returns {string|undefined} the toolchain version without the `go` prefix,
 *   or undefined for `default` and for anything that names no version
 */
export declare function goDirectiveToolchainVersion(goDirective: string | undefined): string | undefined;
/**
 * The toolchain a module's directives declare, for versioning the source
 * BOM's standard library. The `toolchain` line is a suggestion Go resolves
 * first, so it wins over the `go` line, which is only a minimum.
 *
 * @param {{go: (string|undefined), toolchain: (string|undefined)}|undefined}
 *   directives the shape parseGoModDirectives returns
 * @returns {{version: string, source: string}|undefined} the declared
 *   version without the `go` prefix and where it came from,
 *   `toolchain-directive` or `go-directive`, or undefined when neither line
 *   names a version
 */
export declare function declaredGoToolchain(directives: {
    go: (string | undefined);
    toolchain: (string | undefined);
} | undefined): {
    version: string;
    source: string;
} | undefined;
/**
 * Find the go.work file that applies to a module: the first one in the
 * module's directory and then in each parent directory, up to and including
 * the directory the scan started from. The go command keeps this search up to
 * the root of the file system, but a scan must not read outside the directory
 * it scans, so the search stops there; that is also where it stops when the
 * scan directory is neither the module directory nor one of its ancestors.
 *
 * @param {string} moduleDir directory of the module's go.mod
 * @param {string|undefined} scanDir directory the scan started from
 * @returns {string|undefined} absolute path of the go.work file, or undefined
 *   when there is none within the scanned tree
 */
export declare function findGoWorkFile(moduleDir: string, scanDir: string | undefined): string | undefined;
/**
 * The CPE that lets a downstream scanner match a Go toolchain version. NVD
 * names the product golang:go and keeps a pre-release in the update field,
 * as in cpe:2.3:a:golang:go:1.28:rc1:*:*:*:*:*:*.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {string} CPE 2.3 string
 */
export declare function goCpe(version: string): string;
/**
 * A Go toolchain is one `platform` component per distinct version, like the
 * PHP and Ruby runtime components. Its identity is `pkg:generic/go`: cdx-purl
 * refuses `pkg:golang/toolchain`, and no package manager owns a toolchain
 * whose VERSION file was read from a GOROOT.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {Object} component with `purl` and `bom-ref`
 */
export declare function createGoToolchainComponent(version: string): Object;
/**
 * The bom-ref of the toolchain component for a version.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {string} bom-ref, which is the toolchain's purl
 */
export declare function goToolchainRef(version: string): string;
/**
 * The Go standard library component for a toolchain version: one `library`
 * component, statically linked into every Go binary built with it. Source
 * scans and container scans build it through this function, so a stdlib of
 * one version is one component whichever scan found it.
 *
 * @param {string} goVersion the toolchain version as Go spells it, with the
 *   `go` prefix (`go1.27.2`)
 * @returns {Object} component with the shared bom-ref, the `v`-prefixed
 *   version trivy reports and, for a released version, the Go CPE
 */
export declare function goStdlibComponent(goVersion: string): Object;
/**
 * The name the `go` executable of a GOROOT carries.
 *
 * @param {string} [platform] `win32` names `go.exe`, everything else `go`
 * @returns {string}
 */
export declare function goBinaryName(platform?: string): string;
/**
 * Whether a file name is one a Go toolchain installs its launcher under:
 * `go`, `go.exe`, and the `go1.x.y` downloads `golang.org/dl` places beside
 * it in the sdk tree.
 *
 * @param {string} fileName basename or path of the candidate
 * @returns {string|undefined} `go` for the launcher, `sdk-go` for a
 *   version-named download, or undefined
 */
export declare function classifyGoBinary(fileName: string): string | undefined;
/**
 * Read the toolchain version a GOROOT reports about itself, from the first
 * line of its VERSION file, or from the file its build generated when there is
 * none. The file is read through the bounded file
 * helpers, so only a regular file inside the scan root is opened, the read
 * is capped, and nothing in the tree is executed.
 *
 * @param {string} goRoot absolute path of the GOROOT
 * @param {string|undefined} rootDir directory the GOROOT must live in: an
 *   extracted rootfs or the real root of a host probe
 * @param {(a: string, b: number, c: string) => (string|undefined)} [readText]
 *   bounded text reader, `readScanFileText` unless a test brings one
 * @returns {{version: string, source: string}|undefined} source is
 *   `version-file`
 */
export declare function readGoToolchainVersion(goRoot: string, rootDir: string | undefined, readText?: (a: string, b: number, c: string) => (string | undefined)): {
    version: string;
    source: string;
} | undefined;
/**
 * The GOROOT whose source tree holds a go.mod file.
 *
 * @param {string} goModFile path of the go.mod
 * @param {string} scanDir directory the scan started from, where the search ends
 * @returns {string|undefined} directory of the GOROOT, or undefined when the
 *   module is not part of a Go toolchain
 */
export declare function findGoRoot(goModFile: string, scanDir: string): string | undefined;
/**
 * The properties a Go launcher file component carries once its GOROOT's
 * VERSION file was read. They belong on `file` components only: a toolchain a
 * package manager installed is identified by its package, and distros backport
 * fixes under the old upstream version.
 *
 * @param {{version: string, source: string}} build result of
 *   readGoToolchainVersion
 * @returns {{name: string, value: string}[]} properties to append
 */
export declare function goToolchainProperties(build: {
    version: string;
    source: string;
}): {
    name: string;
    value: string;
}[];
/**
 * Start collecting the Go toolchain components and edges of one scan.
 *
 * @returns {{runtimeComponents: Object[], dependencies: Object[], runtimeRefs: Set<string>}}
 */
export declare function createGoToolchainInventory(): {
    runtimeComponents: Object[];
    dependencies: Object[];
    runtimeRefs: Set<string>;
};
/**
 * Tag a Go launcher file component with its toolchain facts and link it to
 * the toolchain component of its version, creating that component on first
 * use. Mutates the component in place, as the PHP and Ruby collectors do.
 *
 * @param {{runtimeComponents: Object[], dependencies: Object[], runtimeRefs: Set<string>}} inventory
 *   accumulator from createGoToolchainInventory
 * @param {Object} component file component, with a `properties` array
 * @param {{version: string, source: string}} build result of
 *   readGoToolchainVersion
 */
export declare function attachGoToolchain(inventory: {
    runtimeComponents: Object[];
    dependencies: Object[];
    runtimeRefs: Set<string>;
}, component: Object, build: {
    version: string;
    source: string;
}): void;
//# sourceMappingURL=goToolchain.d.ts.map