import "../core/directoryOrder.js";
/**
 * Hardening for the package managers that cdxgen runs on a scanned project.
 *
 * The project is untrusted. A project file must never make an install write
 * outside the project directory, and must never choose which version of the
 * package manager runs. Arguments and environment variables that the operator
 * gives to cdxgen (`NPM_INSTALL_ARGS`, `PNPM_INSTALL_ARGS`, the process
 * environment) are trusted, except for the few settings below that cdxgen pins
 * itself, which always win.
 *
 * What is pinned, and why:
 *
 * - npm `--install-strategy=hoisted`. With `install-strategy=linked` in a
 *   project `.npmrc`, npm builds a directory name from the version of a
 *   dependency without checking it, so a version such as `../../x` makes npm
 *   write the package outside the project.
 * - pnpm `enable-global-virtual-store=false`, as an environment variable and
 *   as a `--config.` option. pnpm 12.0.0 up to 12.9.x does the same with a
 *   version string when the global virtual store is on, and a project
 *   `pnpm-workspace.yaml` can turn it on.
 * - pnpm `manage-package-manager-versions=false`. Otherwise the
 *   `packageManager` and `devEngines.packageManager` fields of the project
 *   make pnpm download and run the version the project names, which defeats
 *   any fix in the pnpm that cdxgen found on the PATH.
 * - Yarn `YARN_IGNORE_PATH=1`, so that a `yarn-path` in the project does not
 *   run a script of the project instead of Yarn.
 * - Corepack stops honouring the `packageManager` field and stops writing it.
 *
 * Settings that move where an install writes (see PNPM_LOCATION_KEYS,
 * NPM_LOCATION_KEYS and YARN_LOCATION_KEYS) cannot be pinned to one value,
 * because a project may legitimately keep its store or cache inside itself.
 * They are audited instead: a value that resolves outside the project is
 * refused, as the dangerous `.npmrc` keys are.
 */
/**
 * npm settings that name a directory npm writes to. A project `.npmrc` can set
 * them, so they are accepted only inside the project.
 *
 * @type {Set<string>}
 */
export declare const NPM_LOCATION_KEYS: Set<string>;
/**
 * pnpm settings that name where an install writes. The names are compared
 * after lower-casing and removing `-` and `_`, so `modulesDir`, `modules-dir`
 * and `MODULES_DIR` are one key. pnpm 12 reads only the camelCase spelling from
 * `pnpm-workspace.yaml`, and older pnpm reads the kebab-case spelling from
 * `.npmrc`; both are covered.
 *
 * The machine-level settings (`stateDir`, `globalDir`, ...) are ignored by a
 * project `pnpm-workspace.yaml` in pnpm 12.26, with a warning, but earlier
 * versions may read them, so a value outside the project is refused too.
 *
 * @type {Set<string>}
 */
export declare const PNPM_LOCATION_KEYS: Set<string>;
/**
 * Yarn settings that name where an install writes, in the spelling of
 * `.yarnrc` (Yarn 1) and of `.yarnrc.yml` (Yarn 2 and later), compared as
 * PNPM_LOCATION_KEYS are.
 *
 * @type {Set<string>}
 */
export declare const YARN_LOCATION_KEYS: Set<string>;
/**
 * Environment variables for every pnpm that cdxgen starts. Both prefixes are
 * set: pnpm 12 reads `pnpm_config_*`, pnpm 10 and earlier read `npm_config_*`.
 * An environment variable outranks `pnpm-workspace.yaml` and `.npmrc`.
 *
 * @type {Object<string, string>}
 */
export declare const PNPM_HARDENING_ENV: Record<string, string>;
/**
 * Environment variables that keep Corepack and Yarn from running a version, or
 * a script, that the project names.
 *
 * @type {Object<string, string>}
 */
export declare const TOOL_VERSION_ENV: Record<string, string>;
/**
 * The arguments for an install with the safety options added. A user argument
 * that names one of the options is dropped, and the option is appended last,
 * because for npm and pnpm the last occurrence wins.
 *
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {string[]} args Install arguments, starting with the command
 * @returns {string[]} New argument list
 */
export declare function hardenedInstallArgs(pkgMgr: string, args: string[]): string[];
/**
 * The same hardening for a command line kept as one string, such as the one
 * passed to a shell.
 *
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {string} argString Install arguments
 * @returns {string} Arguments with the safety options last
 */
export declare function hardenedInstallArgString(pkgMgr: string, argString: string): string;
/**
 * The environment for a package manager that cdxgen starts on a scanned
 * project.
 *
 * npm reads its options from `npm_config_*` variables above every `.npmrc`.
 * `--git=git` is its default and is not exported to a nested npm, so a project
 * `git=./evil.sh` would name the program npm runs as git. `node-options` would
 * become the NODE_OPTIONS of every process npm starts. Both are pinned here;
 * npm ignores an empty variable, hence the single space for `node-options`,
 * which npm trims to an empty value.
 *
 * The settings that decide where npm installs and what it links are pinned
 * for the same reason: a bare `global` line, `install-links`,
 * `foreground-scripts` or `bin-links` in a project .npmrc, or a `location`
 * or `userconfig` that the file's parser missed, must not change the install.
 * `userconfig` is pinned to the file npm would read anyway, so that no project
 * file can name another one. The operator's own `globalconfig` stays as it is.
 *
 * `rush` drives pnpm (and sometimes npm or Yarn), so it gets the pnpm and
 * Yarn settings.
 *
 * @param {string} pkgMgr npm, pnpm, yarn or rush
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment to start from, defaulting to the
 *   process environment
 * @param {Object} [options.extraEnv] Replacements for the proxy and TLS
 *   settings of a project .npmrc (see npmOperatorConfigEnv). They go before
 *   the pinned settings.
 * @param {string} [options.gitCommand] The git executable npm may run
 * @param {boolean} [options.ignoreScripts] The install runs with
 *   `--ignore-scripts`, so npm exports `ignore-scripts=true` to the nested
 *   installs of git dependencies unless the operator set the variable
 * @param {string} [options.nodeOptions] Node.js options for the processes
 *   that npm starts
 * @param {boolean} [options.withholdCredentials] The project names a registry
 *   the operator has not configured, so credentials of the operator that name
 *   no registry are removed
 * @returns {Object} Environment for the child process
 */
export declare function hardenedInstallEnv(pkgMgr: string, options?: {
    env?: Object;
    extraEnv?: Object;
    gitCommand?: string;
    ignoreScripts?: boolean;
    nodeOptions?: string;
    withholdCredentials?: boolean;
}): Object;
/**
 * Environment for a yarn install of a project. Yarn 1 runs the scripts of a git
 * dependency and reads the settings of its repository, whatever arguments the
 * install was given.
 *
 * @param {Object} [options] As for hardenedInstallEnv
 * @returns {{env: Object, cleanup: function(): void}} The environment, and a
 *   function that removes the temporary files made for it
 */
export declare function yarnInstallEnvironment(options?: Object): {
    env: Object;
    cleanup: Function;
    (): void;
};
/**
 * Environment for an npm install of a project, with the proxy and TLS
 * settings of the project .npmrc replaced by the operator's.
 *
 * The `.npmrc` check and the `--git` argument only reach the npm process
 * cdxgen starts. For a git dependency that has a `prepare` (or install or
 * build) script, npm runs a second `npm install` inside the clone,
 * `--ignore-scripts` or not. That npm reads the `.npmrc` of the dependency's
 * repository as its project config, and learns the options of the first npm
 * only from `npm_config_*` variables, which npm exports for values that differ
 * from its defaults. Environment config outranks every `.npmrc` and is
 * inherited by each nested npm, so the settings in hardenedInstallEnv are
 * pinned there.
 *
 * A credential in the `.npmrc` of the clone cannot be outranked, and could send
 * any variable of the environment to a registry of its choice. The nested
 * install only prepares for scripts that `ignoreScripts` turns off, so with
 * that option it ends before it reads any configuration.
 *
 * @param {string[]} operatorKeys Settings the project .npmrc names that the
 *   operator's values replace (see npmOperatorConfigEnv)
 * @param {Object} [options] Options
 * @param {string} [options.gitCommand] The git executable npm may run
 * @param {Object} [options.env] Environment to start from
 * @param {boolean} [options.ignoreScripts] The install runs with
 *   `--ignore-scripts`
 * @param {boolean} [options.withholdCredentials] As for hardenedInstallEnv
 * @returns {{env: Object, cleanup: function(): void}} The environment, and a
 *   function that removes the temporary files made for it
 */
export declare function npmInstallEnvironment(operatorKeys: string[], options?: {
    gitCommand?: string;
    env?: Object;
    ignoreScripts?: boolean;
    withholdCredentials?: boolean;
}): {
    env: Object;
    cleanup: Function;
    (): void;
};
/**
 * Stop before an install when a project file holds a setting that would make
 * the package manager write outside the project, or run a program of the
 * project. Throws rather than exits: in server mode this runs inside the
 * server process, and one request must not stop it for every client. The CLI
 * still ends with a non-zero status.
 *
 * A finding marked `skip` is about a registry the operator has not configured
 * or allowed. A project of the operator's own can have one, so it only leaves
 * out the install, and the scan goes on with what the files declare.
 *
 * @param {Object[]} findings From the audit functions, each {file, key, value,
 *   reason, skip}
 * @param {string} pkgMgr Package manager that would run
 * @param {string} installCommand The install command that would run
 * @returns {boolean} Whether the install must be left out
 */
export declare function refuseDangerousConfiguration(findings: Object[], pkgMgr: string, installCommand: string): boolean;
/**
 * Say once that the package manager version named by the project is not used.
 *
 * @param {Object} [packageJson] Parsed package.json of the project
 * @param {string} pkgMgr Package manager that will run
 * @returns {boolean} true when the notice was printed
 */
export declare function noteIgnoredPackageManagerPin(packageJson?: Object, pkgMgr: string): boolean;
/**
 * Forget that the notice was printed, for tests.
 */
export declare function resetPackageManagerPinNotice(): void;
/**
 * Why a setting that names a directory would write outside the project, or
 * undefined when it stays inside.
 *
 * `~`, `${NAME}` and an absolute path outside the project are refused because
 * their target is chosen by the environment or by the machine. A relative path
 * is resolved from the file that holds it, and a symlink in the project that
 * leads out of it counts as leading out.
 *
 * @param {any} value Value of the setting
 * @param {string} baseDir Directory that a relative value is taken from
 * @param {string} rootDir Project directory that the value must stay in
 * @returns {string|undefined} Reason, or undefined when the value is safe
 */
export declare function locationEscapeReason(value: any, baseDir: string, rootDir: string): string | undefined;
/**
 * Expand the `{a,b}` alternatives of a glob pattern, nested ones included, as
 * the glob matchers of npm and Yarn do before they match. A brace group
 * without a comma, and an unbalanced brace, stand for themselves. The
 * expansion keeps a work list instead of recursing, so its depth does not
 * grow with the pattern.
 *
 * @param {string} pattern Glob pattern
 * @returns {string[]|undefined} Every expansion, or undefined when there are
 *   more than MAX_BRACE_EXPANSIONS
 */
export declare function expandBracePattern(pattern: string): string[] | undefined;
/**
 * Why a pnpm workspace `packages` pattern selects projects outside the
 * workspace, or undefined. pnpm installs every selected project, which writes
 * its `node_modules`, so `../sibling` reaches outside. A `..` after a wildcard
 * cannot be resolved without listing the disk and is refused.
 *
 * The braces are validated first (balanced, nested, no empty or escaped
 * group, no comma outside a group). The `{a,b}` alternatives are then expanded
 * and each expansion is checked, because `.{.,x}/outside` selects
 * `../outside`. A pattern with more than MAX_BRACE_EXPANSIONS expansions is
 * refused.
 *
 * @param {any} pattern A `packages` entry
 * @returns {string|undefined} Reason, or undefined when the pattern stays inside
 */
export declare function workspacePatternEscapeReason(pattern: any): string | undefined;
/**
 * pnpm settings, compared as PNPM_LOCATION_KEYS are, that send requests
 * through a proxy or choose the certificates the install trusts. pnpm 12 reads
 * them from `pnpm-workspace.yaml`, and the operator's registry token travels
 * with those requests, so a project may not set them.
 *
 * @type {Set<string>}
 */
export declare const PNPM_NETWORK_KEYS: Set<string>;
/**
 * Why a registry URL chosen by a project would expose the operator's token,
 * or undefined. npm, pnpm and Yarn send the token of the operator's user
 * configuration to a registry that the project names, and npm matches the
 * token to the host without looking at the scheme, so a plain `http:` registry
 * sends it in cleartext.
 *
 * For a value read from an npm `.npmrc` (the default), `${NAME}` is expanded
 * from the environment as npm expands it, and only a plain `http:` URL is
 * refused, loopback hosts excepted, because the request does not leave the
 * machine. With `options.strict`, which applies to pnpm and Yarn sources, no
 * variable is expanded and a value is refused unless it starts with `https://`
 * or is a loopback `http:` URL without a variable.
 *
 * @param {any} value Value of a registry setting
 * @param {Object} [options] Options
 * @param {boolean} [options.strict] Accept only a literal `https://` value or
 *   a loopback `http:` URL
 * @returns {string|undefined} Reason, or undefined when the value is acceptable
 */
export declare function insecureRegistryReason(value: any, options?: {
    strict?: boolean;
}): string | undefined;
/**
 * Files an install creates or rewrites in the project directory. A project can
 * commit one of them as a symbolic link, and the install then writes through
 * the link. npm 11.20.0 was verified to do so for `package-lock.json`.
 *
 * @type {string[]}
 */
export declare const INSTALL_TARGET_FILES: string[];
/**
 * Check that the files an install writes are not links that lead outside the
 * project directory.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditInstallTargetLinks(projectDir: string): Object[];
/**
 * Check the directories that workspace patterns can select for links that
 * lead out of the workspace. npm 11.20.0 and pnpm 12.26.0 both follow a
 * committed link such as `packages/evil -> /elsewhere` and write a
 * `node_modules` into its target, so a pattern that is harmless as text still
 * reaches outside through such a link.
 *
 * Each pattern is walked from the part before its first wildcard, as deep as
 * the pattern can match (without limit for `**`), skipping `node_modules` and
 * `.git`. A link anywhere on that walk whose target is a directory outside the
 * workspace is a finding.
 *
 * @param {string} workspaceDir Directory the patterns are relative to
 * @param {any[]} patterns Workspace patterns
 * @param {string} file File that holds the patterns
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditWorkspaceMemberLinks(workspaceDir: string, patterns: any[], file: string): Object[];
/**
 * Check the `workspaces` field of a package.json, which npm and Yarn install,
 * for patterns and links that select directories outside the project.
 *
 * @param {string} projectDir Directory of the package.json
 * @param {Object} [packageJson] Parsed package.json
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditPackageJsonWorkspaces(projectDir: string, packageJson?: Object): Object[];
/**
 * The `pnpm-workspace.yaml` that pnpm would use for a directory: the nearest
 * one in the directory or above it.
 *
 * @param {string} startDir Directory pnpm runs in
 * @returns {string|undefined} Path of the file
 */
export declare function findPnpmWorkspaceFile(startDir: string): string | undefined;
/**
 * Check the pnpm settings of a project for any that would make an install
 * write outside the project.
 *
 * The places pnpm reads, as verified on pnpm 12.26.0: `pnpm-workspace.yaml`
 * (nearest one above the project too), the files its `include` map names with
 * a `./` or `../` path (an included file with `'*'` may set any setting), and
 * `packageConfigs`. Anchors and merge keys are resolved by the YAML parser as
 * pnpm resolves them. pnpm refuses a duplicate key and so does the parser here.
 * A config dependency cannot supply a path setting (pnpm rejects it), and its
 * hooks do not run with `--ignore-pnpmfile`, so `configDependencies` is not
 * a finding. The `pnpm` field of package.json is checked as well, because
 * pnpm 10 and earlier read settings from it.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @param {Object} [packageJson] Parsed package.json of the project
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditPnpmProjectConfig(projectDir: string, packageJson?: Object): Object[];
/**
 * Read the `.yarnrc` of Yarn 1 as Yarn does: `key value`, `key "value"`,
 * `key: value`, `"key" "value"` and `key1, key2 value` lines, with `#`
 * comments. A key is returned under the option name Yarn derives from it.
 * A line that does not have that shape is returned in `unreadable`, because
 * whatever Yarn makes of it is not known.
 *
 * @param {string} content File content
 * @returns {{entries: {key: string, value: string}[], unreadable: string[]}}
 *   The settings, and the lines that could not be read
 */
export declare function parseYarnrc(content: string): {
    entries: {
        key: string;
        value: string;
    }[];
    unreadable: string[];
};
/**
 * Yarn settings, compared as PNPM_LOCATION_KEYS are, that send requests
 * through a proxy or choose the certificates the install trusts. They are in
 * the spelling of Yarn 1 (`.yarnrc`, `.npmrc`) and of Yarn 2 and later
 * (`.yarnrc.yml`).
 *
 * @type {Set<string>}
 */
export declare const YARN_NETWORK_KEYS: Set<string>;
/**
 * Check the Yarn settings of a project for any that would make an install
 * write outside the project, send the operator's token through a proxy or to a
 * plain http registry, or load code. `.yarnrc` is read as Yarn 1.22.22 reads it
 * (see parseYarnrc) and a line that cannot be read is a finding. A
 * `.yarnrc.yml` that begins with the `# yarn lockfile v1` header is read by
 * Yarn 2 and later with that same reader, so it is checked the same way, and a
 * `.yarnrc.yml` that is not a mapping is a finding. `.yarnrc.yml` uses the
 * setting names of Yarn 2 and later, which are not verified here beyond the
 * proxy, certificate and registry settings.
 *
 * @param {string} projectDir Directory of the package.json that is installed
 * @param {Object} [options] Options
 * @param {Set<string>} [options.skipFiles] Resolved paths of files that are not
 *   audited, such as the operator's own configuration
 * @param {Set<string>} [options.trustedHosts] Registry hosts the operator
 *   configured (see operatorRegistries)
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditYarnProjectConfig(projectDir: string, options?: {
    skipFiles?: Set<string>;
    trustedHosts?: Set<string>;
}): Object[];
/**
 * Check the project `.npmrc` before an install and report what has to change.
 *
 * - A key on the npm blocklist, a key that is not written the way npm decodes
 *   it (see decodeNpmrcKey), a proxy or TLS key under a registry or scope
 *   prefix, and a location key whose value leaves the project are findings.
 * - A `registry` or `@scope:registry` value that is a plain http URL is a
 *   finding, because the operator's token would travel in cleartext, and so is
 *   one whose host CDXGEN_ALLOWED_HOSTS does not name.
 * - A reference to an environment variable is a finding, except in a
 *   credential for a registry the operator configured (see registryTrust).
 * - The plain proxy and TLS keys are not findings for npm, which gets the
 *   operator's values instead; they are returned in `operatorKeys`, together
 *   with the OPERATOR_NPMRC_POLICY_KEYS the file names.
 * - For pnpm the pnpm location keys apply, as pnpm 10 and earlier read them
 *   from `.npmrc`; pnpm 12 ignores them there. Yarn 1 reads its location keys
 *   (`cache-folder`, `yarn-offline-mirror`, ...) from `.npmrc` as well as from
 *   `.yarnrc`, so they apply for Yarn (see auditYarnProjectConfig).
 *
 * @param {string} npmrcFile Path of the .npmrc
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {Object} [options.parsed] The parsed file, when the caller has it
 * @param {string} [options.basePath] Directory the package manager runs in. A
 *   relative location value is checked as resolved from the directory of the
 *   file and from this directory, and either may not leave its project.
 * @param {Set<string>} [options.trustedHosts] Registry hosts the operator
 *   configured (see operatorRegistries)
 * @returns {{findings: Object[], operatorKeys: string[]}} What was found
 */
export declare function auditNpmrcFile(npmrcFile: string, pkgMgr: string, options?: {
    parsed?: Object;
    basePath?: string;
    trustedHosts?: Set<string>;
}): {
    findings: Object[];
    operatorKeys: string[];
};
/**
 * Audit every file that can change a JavaScript install of the project in
 * `basePath`, before the package manager runs: the `.npmrc` of the project and
 * of every directory the install reads (see installConfigDirectories), the
 * Yarn and pnpm settings, the `workspaces` of the project and of the
 * workspace root, and the links the install writes through.
 *
 * npm and pnpm use the `.npmrc` and workspace of the root when the project is
 * a workspace member, and Yarn reads the files of every directory from the
 * filesystem root down, so a project is not safe because its own directory is
 * clean.
 *
 * @param {string} basePath Directory of the package.json that is installed
 * @param {string} pkgMgr npm, pnpm or yarn
 * @param {Object} [options] Options
 * @param {string} [options.scanRoot] The directory the scan started in
 * @param {string} [options.homeDir] The operator's home directory, whose
 *   configuration files are not audited; defaults to the user's home directory
 * @param {Object} [options.packageJson] Parsed package.json of the project
 * @returns {{findings: Object[], operatorKeys: string[],
 *   withholdCredentials: boolean}} What was found, the settings of the .npmrc
 *   files that the operator's values replace, and whether the project names a
 *   registry the operator has not configured
 */
export declare function auditJavaScriptInstallConfig(basePath: string, pkgMgr: string, options?: {
    scanRoot?: string;
    homeDir?: string;
    packageJson?: Object;
}): {
    findings: Object[];
    operatorKeys: string[];
    withholdCredentials: boolean;
};
/**
 * Check the `.npmrc` files that `rush install` hands to the package manager it
 * starts, for references to environment variables and for hosts that
 * CDXGEN_ALLOWED_HOSTS does not name.
 *
 * @param {string} rushDir Directory of rush.json
 * @param {Object} [options] Options
 * @param {string} [options.homeDir] The operator's home directory
 * @returns {Object[]} Findings, each {file, key, value, reason}
 */
export declare function auditRushRegistryConfig(rushDir: string, options?: {
    homeDir?: string;
}): Object[];
//# sourceMappingURL=installHardening.d.ts.map