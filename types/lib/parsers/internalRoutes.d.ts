/**
 * Exclusive routes: configuration that sends a set of package names to one
 * registry and nowhere else. A name routed only to a non-public registry is
 * internal, so it is added to the internal package policy.
 *
 * A mirror of everything, a fallback or extra index and a route to a public
 * host prove nothing, and are not routes here.
 *
 * The `read*` functions are synchronous and free of side effects: they take
 * the text of one configuration file and return
 * `{ defaultRegistry, registries, routes }`, where `routes` lists every
 * exclusive route, public ones included, so that a pre-flight check can ask
 * which registry a name goes to (`registriesFor`). `detectInternalRoutes`
 * reads the files of a scan root and of the operator, and keeps the routes to
 * non-public registries.
 *
 * Project files are untrusted. They are read in bounded sizes and numbers,
 * without following symbolic links, and a file that cannot be read or parsed
 * yields nothing. Detection only adds to the policy. Registry URLs and names
 * are never logged, and no environment reference in a project file is
 * expanded into anything that leaves this module.
 */
import "../core/directoryOrder.js";
/**
 * What a registry setting points at.
 *
 * @param {string} value URL, sparse index URL or local path
 * @returns {{kind: "public"|"private"|"local"|"unknown", host?: string}}
 *   `host` is set for a private registry and for a public one
 */
export declare function classifyRegistry(value: string): {
    kind: "public" | "private" | "local" | "unknown";
    host?: string;
};
/**
 * Whether a detected pattern is narrow enough to be added. `*`, a bare
 * prefix of fewer than three letters or digits, and a public namespace or
 * name family are not. A namespace closed by `/`, such as `@hp/`, may be
 * short, since it matches nothing outside itself.
 *
 * @param {string} pattern A typed pattern such as `pkg:npm/@acme/`
 * @returns {boolean}
 */
export declare function isAcceptableRoutePattern(pattern: string): boolean;
/**
 * The registries a name goes to, according to what one `read*` function
 * returned. The most specific route wins, as NuGet decides it, and a name
 * without a route goes to the default registry.
 *
 * @param {{defaultRegistry?: string, routes: Object[]}} config
 * @param {{type: string, namespace?: string, group?: string, name: string}} identifier
 * @returns {{registries: string[], exclusive: boolean}}
 */
export declare function registriesFor(config: {
    defaultRegistry?: string;
    routes: Object[];
}, identifier: {
    type: string;
    namespace?: string;
    group?: string;
    name: string;
}): {
    registries: string[];
    exclusive: boolean;
};
/**
 * `@scope:registry=` of a `.npmrc`, which npm, pnpm, Yarn 1, bun and Deno
 * read.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readNpmrcRoutes(text: string): Object;
/**
 * Scoped registries named by `npm_config_*` and `pnpm_config_*` variables.
 *
 * @param {Object} env Environment variables
 * @returns {Object} Routes
 */
export declare function readNpmEnvRoutes(env: Object): Object;
/**
 * The `registries` of a `pnpm-workspace.yaml`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readPnpmWorkspaceRoutes(text: string): Object;
/**
 * `npmScopes` of a `.yarnrc.yml` (Yarn 2 and later).
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readYarnrcYmlRoutes(text: string): Object;
/**
 * The registries of a Yarn 1 `.yarnrc`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readYarnrcRoutes(text: string): Object;
/**
 * `[install.scopes]` of a `bunfig.toml`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readBunfigRoutes(text: string): Object;
/**
 * The package sources and the source mapping of a `nuget.config`.
 *
 * @param {string} text The file
 * @returns {{sources: Map<string, string>, mapping: Map<string, string[]>,
 *   clearSources: boolean, clearMapping: boolean}} Source URLs by key, and
 *   package patterns by source key
 */
export declare function readNugetConfig(text: string): {
    sources: Map<string, string>;
    mapping: Map<string, string[]>;
    clearSources: boolean;
    clearMapping: boolean;
};
/**
 * The routes of one `nuget.config` on its own.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readNugetRoutes(text: string): Object;
/**
 * The registries of a `.cargo/config.toml`. `replace-with` is a mirror, not a
 * route.
 *
 * @param {string} text The file
 * @returns {{registries: string[], named: Map<string, string>, routes: Object[]}}
 */
export declare function readCargoConfig(text: string): {
    registries: string[];
    named: Map<string, string>;
    routes: Object[];
};
/**
 * The dependencies of a `Cargo.toml` that name a registry.
 *
 * @param {string} text The file
 * @param {Map<string, string>} [named] Registry URLs from the Cargo
 *   configuration
 * @returns {Object} Routes; a registry that is not configured has the URL ""
 */
export declare function readCargoManifestRoutes(text: string, named?: Map<string, string>): Object;
/**
 * The crates a `Cargo.lock` took from a registry other than crates.io. A
 * `replace-with` mirror does not change the source a lock records.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readCargoLockRoutes(text: string): Object;
/**
 * The mirrors and repositories of a Maven `settings.xml` or `pom.xml`, by id.
 * None of them is a route: Maven asks every repository for every artifact.
 *
 * @param {string} text The file
 * @returns {{registries: string[], named: Map<string, string>, routes: Object[]}}
 */
export declare function readMavenRepositories(text: string): {
    registries: string[];
    named: Map<string, string>;
    routes: Object[];
};
/**
 * The groups of a Maven repository filter file,
 * `.mvn/rrf/groupId-<repository id>.txt`.
 *
 * @param {string} text The file
 * @returns {string[]} Group ids
 */
export declare function readMavenGroupFilter(text: string): string[];
/**
 * The `exclusiveContent` filters of a Gradle settings, build or init script.
 * `content { }` without it only narrows one repository and is not a route.
 *
 * @param {string} text The script
 * @returns {Object} Routes; a repository URL that is not written as a literal
 *   is ""
 */
export declare function readGradleRoutes(text: string): Object;
/**
 * The indexes of a `uv.toml`.
 *
 * @param {string} text The file
 * @returns {{registries: string[], indexes: Map<string, Object>, routes: Object[]}}
 */
export declare function readUvConfig(text: string): {
    registries: string[];
    indexes: Map<string, Object>;
    routes: Object[];
};
/**
 * The uv, Poetry and pdm routes of a `pyproject.toml`.
 *
 * - uv: `tool.uv.sources` that name an `explicit = true` index, on every
 *   platform (a source with a marker leaves other platforms to PyPI).
 * - Poetry: dependencies whose `source` has priority `explicit`.
 * - pdm: the `include_packages` of `[[tool.pdm.source]]`.
 *
 * @param {string} text The file
 * @param {Object} [options]
 * @param {Map<string, Object>} [options.indexes] uv indexes defined elsewhere
 * @returns {{registries: string[], indexes: Map<string, Object>, routes: Object[]}}
 *   Each route names its tool in `tool`
 */
export declare function readPyprojectRoutes(text: string, { indexes }?: {
    indexes?: Map<string, Object>;
}): {
    registries: string[];
    indexes: Map<string, Object>;
    routes: Object[];
};
/**
 * The packages of a `Pipfile` that name their own index. The first source is
 * the default, which pipenv writes on packages that have no special route, so
 * naming it says nothing.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readPipfileRoutes(text: string): Object;
/**
 * The indexes of a `pip.conf`. pip has no exclusive route.
 *
 * @param {string} text The file
 * @returns {Object} Registries
 */
export declare function readPipConfig(text: string): Object;
/**
 * Composer repositories that are canonical and limited by `only`.
 *
 * @param {string} text A `composer.json` or a Composer `config.json`
 * @returns {Object} Routes
 */
export declare function readComposerRoutes(text: string): Object;
/**
 * `source "url" do ... end` blocks and `gem "x", source: "url"` of a Gemfile.
 *
 * @param {string} text The file
 * @returns {{defaults: string[], registries: string[], routes: Object[]}} A
 *   source written as Ruby code is ""
 */
export declare function readGemfileRoutes(text: string): {
    defaults: string[];
    registries: string[];
    routes: Object[];
};
/**
 * The gems a `Gemfile.lock` took from a private source next to rubygems.org.
 * A lock with one private source may be a mirror of everything.
 *
 * @param {string} text The file
 * @param {Object} [options]
 * @param {string[]} [options.defaults] Default sources of the Gemfile
 * @returns {Object} Routes
 */
export declare function readGemfileLockRoutes(text: string, { defaults }?: {
    defaults?: string[];
}): Object;
/**
 * The scoped registries of a SwiftPM `registries.json`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readSwiftRegistries(text: string): Object;
/**
 * Pods of a Podfile with their own `:source`. Global `source` lines are
 * searched in order and route nothing.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export declare function readPodfileRoutes(text: string): Object;
/**
 * The privacy settings and the proxies of the file `go env -w` writes.
 *
 * @param {string} text The file
 * @returns {{variables: Object, registries: string[], routes: Object[], globs: string[]}}
 */
export declare function readGoEnvFile(text: string): {
    variables: Object;
    registries: string[];
    routes: Object[];
    globs: string[];
};
/**
 * Where `go env -w` writes.
 *
 * @param {Object} env Environment variables
 * @param {string} home Home directory
 * @param {string} [platform] `process.platform`
 * @returns {string|undefined} The file, undefined when `GOENV` is `off`
 */
export declare function goEnvFilePath(env: Object, home: string, platform?: string): string | undefined;
/**
 * Read the package managers' configuration of a scan root and of the operator,
 * and add the names that are routed only to non-public registries to the
 * policy.
 *
 * Call it once per scan root, inside the policy of the run, before the first
 * lookup and the first package tool: at the start of `createBom`, so that the
 * server, cdx-audit, evinse and the REPL get it too. It does nothing when
 * `policy.detect` is false.
 *
 * Operator files may name registries that are told about internal names, a
 * mirror of everything included. Hosts from project files are passed with
 * `fromProject: true`, which the policy does not trust in secure or server
 * mode. Files above the scan root are not read.
 *
 * @param {Object} [input]
 * @param {string|string[]} [input.projectPath] Scan root or roots; a path that
 *   is not a directory has no project files
 * @param {Object} [input.policy] The policy of the run
 * @param {Object} [input.env] Environment variables of the operator
 * @param {string} [input.homeDir] The operator's home directory
 * @param {string} [input.nodePrefix] Where npm's global `etc/npmrc` is
 * @param {string} [input.platform] `process.platform`
 * @returns {{sourceKinds: Object<string, number>, rejected: number,
 *   truncated: boolean}|undefined} Counts, or undefined when detection is off
 */
export declare function detectInternalRoutes({ projectPath, policy, env, homeDir, nodePrefix, platform, }?: {
    projectPath?: string | string[];
    policy?: Object;
    env?: Object;
    homeDir?: string;
    nodePrefix?: string;
    platform?: string;
}): {
    sourceKinds: Record<string, number>;
    rejected: number;
    truncated: boolean;
} | undefined;
//# sourceMappingURL=internalRoutes.d.ts.map