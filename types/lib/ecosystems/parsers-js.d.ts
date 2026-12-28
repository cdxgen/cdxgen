import "../core/directoryOrder.js";
import { Buffer } from "node:buffer";
/**
 * Whether a package.json path is the manifest at the root of an installed
 * package. The directory holding the manifest must be node_modules/<name> or
 * node_modules/@<scope>/<name>, at any nesting depth, which also covers a
 * nested node_modules/a/node_modules/b layout and pnpm's
 * node_modules/.pnpm/<pkg>@<ver>/node_modules/<name> virtual store. Manifests
 * deeper inside a package directory return false; these subpath manifests,
 * which packages such as dom-helpers and styled-components ship for deep
 * imports, are not installable packages of their own. Dot directories such as
 * node_modules/.bin and the .pnpm store itself never count as package roots.
 *
 * @param {string} filePath Path to a package.json file, POSIX or Windows
 * @returns {boolean} true when the manifest sits at an installed package root
 */
export declare function isInstalledPackageManifest(filePath: string): boolean;
/**
 * Whether a path runs through any node_modules directory, at any depth.
 *
 * @param {string} filePath Path to a file, POSIX or Windows
 * @returns {boolean} true when some segment of the path is node_modules
 */
export declare function isInsideNodeModulesDir(filePath: string): boolean;
/**
 * Parse a package.json file into CycloneDX component objects.
 *
 * @param {string} pkgJsonFile Path to the package.json file.
 * @param {boolean} [simple=false] When true, omit component properties and
 *   identity evidence and skip npm registry metadata fetching.
 * @param {boolean} [securityProps=false] When true, append npm security-relevant
 *   properties such as lifecycle scripts, binaries, native addons, and deprecation notices.
 * @param {Object} [options] Options
 * @param {boolean} [options.fetchMetadata=true] When false, skip the npm
 *   registry round so that a caller can make one round for many manifests.
 * @param {string} [options.scanRoot] When set, the file is read only when it
 *   resolves inside this directory, is a regular file and is no larger than
 *   MAX_PACKAGE_JSON_BYTES.
 * @returns {Promise<Array<object>>} Parsed component list, enriched with npm
 *   registry metadata when available and not in simple mode.
 */
export declare function parsePkgJson(pkgJsonFile: string, simple?: boolean, securityProps?: boolean, options?: {
    fetchMetadata?: boolean;
    scanRoot?: string;
}): Promise<Array<object>>;
/**
 * Parse the npm-style dependency maps of a package.json manifest
 * (`dependencies`, `optionalDependencies`, `peerDependencies` and
 * `devDependencies`) and build one declared-dependency package object per
 * entry, together with the dependency-graph entry that lists them against the
 * component that declares them.
 *
 * The entries describe what the manifest declares, never what is installed:
 * no version is resolved. A CycloneDX 1.7 document marks them
 * `isExternal: true` and carries their range in `versionRange`, which the
 * schema allows only on an external component and never next to a version
 * (data/bom-1.7.schema.json: "May only be used if `.isExternal` is set to
 * `true`. Must be used exclusively, either 'version' or 'versionRange', but
 * not both."). The declared range also travels in the
 * `cdx:npm:declaredVersionRange` property, so it survives on older
 * specification versions where `versionRange` does not exist.
 *
 * Specifier handling:
 * - an `npm:` alias names its real package, so the object is for that name;
 * - `workspace:` specifiers name a member of the same checkout, so they get
 *   neither the external mark nor a converted range;
 * - git, GitHub, tarball and `file:`/`link:` specifiers carry no range; their
 *   cleaned URL (credentials, query string and userinfo removed) is kept in
 *   the property and the object is marked `cdx:npm:isRegistryDependency=false`
 *   the way the lockfile parsers mark such components;
 * - every other specifier is a registry range, converted with `toVersRange`
 *   and recorded as declared.
 *
 * An entry whose name cannot form a valid purl is dropped rather than emitted
 * with an invalid one.
 *
 * @param {Object} pkg Parsed package.json object
 * @param {string} parentPurl Purl of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @param {Object} [options] Reader options; `requiredOnly` reads only the
 *   `dependencies` map, so no dev, peer or optional component is emitted
 * @returns {{ components: Object[], dependencies: Object[] }} Declared
 *   dependency package objects and the dependency-graph entry for the parent
 */
export declare function parseNpmManifestDependencies(pkg: Object, parentPurl: string, options?: Object): {
    components: Object[];
    dependencies: Object[];
};
/**
 * parsePkgJson() in simple mode, once per file and run, for readers that only
 * look up a manifest's name, version or descriptive fields. Lock entries and
 * importers of a scanned tree can name one manifest many times. The returned
 * list is shared between callers and must not be modified.
 *
 * @param {string} pkgJsonFile Path to the package.json file.
 * @returns {Promise<Array<object>>} Parsed component list
 */
export declare function parseLocalPkgJsonOnce(pkgJsonFile: string): Promise<Array<object>>;
/**
 * Hash a root `.npm-extension` file exactly as npm does: a sha512 integrity string over
 * `npm-extension:v1:<format>\n` followed by the raw file bytes. Mirrors
 * `hashFile` in the vendored arborist's upstream npm-extension.js so the value
 * is comparable to what npm writes into the lockfile as `npmExtensionHash`.
 *
 * @param {string} format Either "mjs" or "cjs"
 * @param {Buffer} bytes Raw file contents
 * @returns {string} Integrity string (`sha512-<base64>`)
 */
export declare function hashNpmExtensionFile(format: string, bytes: Buffer): string;
/**
 * Detect a root-owned `.npm-extension.mjs` or `.npm-extension.cjs` file and
 * return its format, path, and npm-comparable hash. Returns null when no file
 * is present. A non-root workspace file is never consulted, matching upstream.
 *
 * @param {string} rootPath Real path of the project root (tree.realpath)
 * @param {string} [scanRoot] Directory the file must resolve inside; rootPath
 *   when not given
 * @returns {{format: string, path: string, hash: string, duplicate: boolean}|null}
 */
export declare function detectRootNpmExtension(rootPath: string, scanRoot?: string): {
    format: string;
    path: string;
    hash: string;
    duplicate: boolean;
} | null;
/**
 * Parse nodejs package lock file
 *
 * @param {string} pkgLockFile package-lock.json file
 * @param {object} options Command line options
 * @param {string} [options.scanRoot] Directory being scanned. Files that
 *   resolve outside it are not read; the lock file's directory (or
 *   options.projectRoot) when not given
 */
export declare function parsePkgLock(pkgLockFile: string, options?: {
    scanRoot?: string;
}): Promise<{
    pkgList: any;
    dependenciesList: any;
}>;
/**
 * Given a lock file this method would return an Object with the identity as the key and parsed name and value
 * eg: "@actions/core@^1.2.6", "@actions/core@^1.6.0":
 *        version "1.6.0"
 * would result in two entries
 *
 * @param {string} lockData Yarn Lockfile data
 */
export declare function yarnLockToIdentMap(lockData: string): {};
/**
 * Parse nodejs yarn lock file
 *
 * @param {string} yarnLockFile yarn.lock file
 * @param {Object} parentComponent parent component
 * @param {Array[String]} workspacePackages Workspace packages
 * @param {Object} workspaceSrcFiles Workspace package.json files
 * @param {Object} workspaceDirectDeps Declared dependencies (name to range) of each workspace package
 * @param {Object} depsWorkspaceRefs Workspace references for each dependency
 */
export declare function parseYarnLock(yarnLockFile: string, parentComponent?: Object, workspacePackages?: any, workspaceSrcFiles?: Object, workspaceDirectDeps?: Object, depsWorkspaceRefs?: Object, scanRoot?: undefined): Promise<{
    pkgList: any[];
    dependenciesList: {
        ref: string;
        dependsOn: any[];
    }[];
}>;
/**
 * Parse nodejs shrinkwrap deps file
 *
 * @param {string} swFile shrinkwrap-deps.json file
 * @param {string} [scanRoot] Directory being scanned, for the rc files
 */
export declare function parseNodeShrinkwrap(swFile: string, scanRoot?: string): Promise<any[]>;
/**
 * Strip the peer-dependency resolution that pnpm encodes into a version string.
 *
 * pnpm 5 and below append it after an underscore, either as a peer spec or as a hash
 * of one, while 6 and above wrap it in parentheses:
 *
 *   7.26.0_typescript@6.0.2
 *   2.3.3_5b3b7d3a75edb27abc53579646941536
 *   3.0.1(ajv@8.14.0)
 *
 * An npm version can contain neither an underscore nor a parenthesis, so both are
 * unambiguous separators. The suffix must not survive into a version or a purl: no
 * SCA tool can match `2.3.3_5b3b7d...` against an advisory, so a component carrying
 * one is effectively invisible to vulnerability lookups.
 *
 * @param {String} version Version string from a pnpm lock file
 *
 * @returns {String} The published version, without the peer-resolution suffix
 */
export declare function stripPnpmPeerSuffix(version: string): string;
/**
 * Resolve a concrete version for a pnpm dependency.
 *
 * Link/file references are resolved by reading the target package.json, while
 * registry versions have their pnpm peer-dependency suffix stripped via
 * {@link stripPnpmPeerSuffix}.
 *
 * @param {string|object} depPkg Dependency version string or package object.
 * @param {string} relativePath Base path for resolving link/file references:
 *   the directory of the importer that declares the dependency. Without it the
 *   path is tried against the working directory, which only works when cdxgen
 *   runs from the lock file's directory.
 * @param {string} [projectRoot] Directory a linked package.json must
 *   resolve inside, links included. Without it any path is read.
 * @returns {Promise<string|undefined>} The resolved published version.
 */
export declare function getVersionNumPnpm(depPkg: string | object, relativePath: string, projectRoot?: string): Promise<string | undefined>;
/**
 * Resolve a pnpm dependency to its PURL string.
 *
 * Moved here from npmutils.js to break the npmutils ↔ parsers-js cycle.
 * Only callers are in this file.
 *
 * @param {string|object} depPkg Dependency package version or object
 * @param {string} packageName Package name
 * @param {object} gitPkgRefs Git package refs map
 * @param {string} relativePath Relative path for resolution
 * @param {string} githubServerHost GitHub server host
 * @param {object} [npmrcConfig={}] npmrc configuration
 * @param {string} [projectRoot] Directory a linked package.json must resolve
 *   inside
 * @returns {Promise<string>} Decoded PURL string
 */
export declare function getPnpmDepPurl(depPkg: string | object, packageName: string, gitPkgRefs: object, relativePath: string, githubServerHost: string, npmrcConfig?: object, projectRoot?: string): Promise<string>;
/**
 * Parse pnpm workspace file
 *
 * @param {string} workspaceFile pnpm-workspace.yaml
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory
 * @returns {object} Object containing packages and catalogs
 */
export declare function parsePnpmWorkspace(workspaceFile: string, scanRoot?: string): object;
/**
 * Parses the workspaces field from a package.json file and returns the list of
 * workspace glob patterns. Handles both array and object (with packages key) formats.
 *
 * @param {string} packageJsonFile Path to the package.json file to parse
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory
 * @returns {Object} Object with a packages array of workspace glob patterns, or an empty object on error
 */
export declare function parseYarnWorkspace(packageJsonFile: string, scanRoot?: string): Object;
/**
 * Every virtual store directory name pnpm may have computed for a lock file
 * key: the unshortened name, and the shortened forms of both hash
 * generations for each cap pnpm defaults to. A store configured with another
 * cap is matched by {@link pnpmVirtualStoreIndex} instead, which reads the
 * cut names off the disk.
 *
 * @param {string} lockKey Raw pnpm-lock.yaml key, peers included
 * @returns {string[]} Candidate directory names
 */
export declare function pnpmVirtualStoreDirNames(lockKey: string): string[];
/**
 * Helper function to find a package path in pnpm node_modules structure
 *
 * @param {string} baseDir Base directory containing node_modules
 * @param {string} packageName Package name (with or without scope)
 * @param {string} version Package version
 * @returns {string|null} Path to the package directory or null if not found
 */
export declare function findPnpmPackagePath(baseDir: string, packageName: string, version: string): string | null;
/**
 * pnpm packages with metadata from local node_modules
 *
 * @param {Array} pkgList Package list to enhance
 * @param {string} lockFilePath Path to the pnpm-lock.yaml file
 * @param {object} [pnpmLockKeys] Raw lock file keys each package was read
 *        from, peers included, keyed by {@link pnpmPkgLookupKey}
 * @returns {Array} Enhanced package list
 */
export declare function pnpmMetadata(pkgList: any[], lockFilePath: string, pnpmLockKeys?: object): any[];
/**
 * Resolve a pnpm dependency value that is an alias pointing at another lock entry
 * rather than a plain version.
 *
 * pnpm writes such a value in the same shape as its package keys, and that shape
 * changed between lockfile versions:
 *
 *   v5 and below: /@wdio/utils/7.26.0_typescript@6.0.2, /string-width/4.2.3
 *   v6 and above: /@wdio/utils@7.26.0, string-width@4.2.3
 *
 * The version is returned verbatim, peer-dependency suffix included, because that
 * is how the aliased package's own lock key is turned into a version elsewhere in
 * parsePnpmLock - stripping it here would leave the dependency ref pointing at a
 * component that does not exist.
 *
 * @param {String} value Raw dependency value from the lock file
 *
 * @returns {Object|undefined} `{name, version}`, or undefined when the value is a
 *          plain version and not an alias
 */
export declare function parsePnpmAliasRef(value: string): Object | undefined;
/**
 * Decide whether a parsed pnpm lockfile document is a boot document.
 *
 * Since pnpm 12 a lockfile can hold two YAML documents. The first, the boot
 * document, records the project's config dependencies and the resolved pnpm
 * version under its importers, and the last is the project lockfile. The
 * boot document is recognised by these keys rather than by its position
 * alone, and tolerates either key missing.
 *
 * See: https://pnpm.io/lockfile
 *
 * @param {Object} docObj Parsed YAML document
 *
 * @returns {boolean} true when the document looks like a boot document
 */
export declare function isPnpmBootDocument(docObj: Object): boolean;
/**
 * Parse nodejs pnpm lock file
 *
 * @param {string} pnpmLock pnpm-lock.yaml file
 * @param {Object} parentComponent parent component
 * @param {Array[String]} workspacePackages Workspace packages
 * @param {Object} workspaceSrcFiles Workspace package.json files
 * @param {Object} _workspaceDirectDeps Direct dependencies of each workspace
 * @param {Object} depsWorkspaceRefs Workspace references for each dependency
 * @param {string} projectRoot Root path used to relativize pnpm-lock evidence paths
 * @param {Object<string, string>} npmrcConfig Merged npmrc configuration. Loaded from projectRoot, or the lockfile directory, when omitted
 */
export declare function parsePnpmLock(pnpmLock: string, parentComponent?: Object, workspacePackages?: any, workspaceSrcFiles?: Object, _workspaceDirectDeps?: Object, depsWorkspaceRefs?: Object, projectRoot?: string, npmrcConfig?: Record<string, string>): Promise<{}>;
/**
 * Parse bower json file
 *
 * @param {string} bowerJsonFile bower.json file
 */
export declare function parseBowerJson(bowerJsonFile: string): Promise<any[]>;
/**
 * Parse minified js file
 *
 * The packages are read from the banner comments of the file; see
 * lib/ecosystems/minjs.js.
 *
 * @param {string} minJsFile min.js file
 */
export declare function parseMinJs(minJsFile: string): Promise<any[]>;
/**
 * Parse a package.json `name` field (or a plain string) and extract its scope,
 * full name, project name, and module name components.
 *
 * @param {string|Object} name The package name string or an object with a `name` property
 * @returns {{ scope: string|null, fullName: string, projectName: string|null, moduleName: string|null }}
 */
export declare function parsePackageJsonName(name: string | Object): {
    scope: string | null;
    fullName: string;
    projectName: string | null;
    moduleName: string | null;
};
/**
 * Helper to split a command line string into an array of arguments,
 * respecting single and double quotes.
 *
 * @param {String} commandString The full command line string
 * @returns {Array<String>} Array of tokens
 */
export declare function splitCommandArgs(commandString: string): Array<string>;
//# sourceMappingURL=parsers-js.d.ts.map