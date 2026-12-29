import "../core/directoryOrder.js";
/**
 * Universal virtual environment metadata detector
 * @param {Object} env - Environment variables (defaults to process.env)
 * @param {string} [explicitPath] - Optional explicit venv path to inspect
 * @returns {Object} Structured environment metadata
 */
export declare function getVenvMetadata(env?: Object, explicitPath?: string): Object;
/**
 * Determines the appropriate Python executable path from a virtual environment.
 * Inspects the virtual environment metadata to detect the Python type (system,
 * conda, pyenv, etc.) and returns the most specific executable found, falling
 * back to the global `PYTHON_CMD` constant when no executable is detected.
 *
 * @param {string} env Path to the Python virtual environment directory
 * @returns {string} Path to the Python executable or the fallback command name
 */
export declare function get_python_command_from_env(env: string): string;
/**
 * The top-level packages and modules a project provides, wherever they sit
 * in its tree: each outermost package directory (one with an `__init__.py`
 * whose parent has none), and the module files beside such packages, since
 * their directory is a source root. Directories of installed packages
 * (virtual environments, `site-packages`) are not the project's.
 *
 * @param {string} src Path to the project being analysed
 * @returns {Set<string>} Module names
 */
export declare function projectModuleNames(src: string): Set<string>;
/**
 * Is this import satisfied by a module that lives in the project itself?
 *
 * `atom parsedeps` reports every non-stdlib import it sees, including imports of the
 * project's own packages. Attributing those to a distribution invents dependencies:
 * `data/pypi-pkg-aliases.json` maps the module `app` to `zope2`, `test` to `pytabix`,
 * `models` to `asposestorage` and `src` to `auto-mix-prep`, so any project with a
 * local package of that name acquires an obscure component it never depended on -
 * along with every namespace and tag that component carries downstream. Filtering by
 * name would need a denylist of every plausible first-party name; asking the
 * filesystem whether the module is ours answers it exactly.
 *
 * Checks the project root and a `src/` layout for a module file, a package directory,
 * and a PEP 420 namespace package directory, then the top-level packages found
 * anywhere in the project and the modules beside them (tool-heavy repositories
 * keep their Python libraries in places such as `dev_tools/pylibs/`).
 *
 * @param {string} src Path to the project being analysed
 * @param {string} name Imported top-level module name
 * @param {Map<string, boolean>} [listedDirs] Whether a directory holds python
 *   sources, keyed by its real path. A caller that checks many names passes
 *   one map, so a directory reached under several names is listed once.
 * @returns {boolean} `true` if the project supplies this module itself
 */
export declare function isFirstPartyModule(src: string, name: string, listedDirs?: Map<string, boolean>): boolean;
/**
 * Whether a directory holds Python sources for atom to parse.
 *
 * The search skips the directories the manifest searches skip, such as
 * node_modules and dot directories, and honours the exclude patterns, so a
 * Python file shipped inside an npm package does not count.
 *
 * @param {string} src directory
 * @param {Object} options CLI options
 * @returns {boolean} true when the directory holds at least one Python file
 */
export declare function hasPythonSources(src: string, options?: Object): boolean;
/**
 * Map the top-level import names that installed distributions provide to the
 * names of those distributions.
 *
 * The module a program imports need not share the name of the distribution
 * that installs it: `import oqs` comes from `liboqs-python`, while `oqs` on
 * PyPI is an unrelated project. When an environment holds the installed
 * distributions, their `top_level.txt`, or the paths their `RECORD` lists,
 * say exactly which distribution provides which module. A module that more
 * than one installed distribution provides is left out, since the files do
 * not say which one the program uses.
 *
 * @param {string[]} baseDirs Virtual environments, prefixes or project directories
 * @param {string} [scanRoot] Directory being scanned. In a base directory inside
 *   it, a site-packages directory or a file that links out of it is not read
 * @returns {Map<string, string>} Distribution name keyed by lower-case module name
 */
export declare function mapInstalledPyModules(baseDirs: string[], scanRoot?: string): Map<string, string>;
/**
 * Method to find python modules by parsing the imports and then checking with PyPI to obtain the latest version
 *
 * @param {string} src directory
 * @param {Array} epkgList Existing package list
 * @param {Object} options CLI options
 * @param {string[]} [installDirs] Virtual environments whose installed
 *   distributions name the distribution behind an imported module
 * @returns List of packages
 */
export declare function getPyModules(src: string, epkgList: any[], options: Object, installDirs?: string[]): Promise<{
    allImports: {};
    pkgList: any;
    dependenciesList: {
        ref: string;
        dependsOn: never[];
    }[];
    modList: any;
}>;
/**
 * Create uv.lock file with uv sync command.
 *
 * @param {string} basePath Path
 * @param {Object} options CLI options
 */
export declare function createUVLock(basePath: string, options: Object): void;
/**
 * Check whether a pyproject.toml requires poetry-core 2 or newer to build.
 *
 * @param {string} pyprojectFile Path to pyproject.toml
 * @returns {boolean} true when the project needs Poetry 2 or newer
 */
export declare function isPoetry2Project(pyprojectFile: string): boolean;
/**
 * Build the poetry install arguments for a poetry project.
 *
 * Poetry 2 installs only the main dependency group and no extras by default,
 * so projects requiring poetry-core 2 or newer also get --all-groups and
 * --all-extras. Callers prepend the python invocation such as -m poetry.
 *
 * @param {string} pyprojectFile pyproject.toml or poetry.lock path of the project
 * @returns {string[]} poetry install arguments
 */
export declare function getPoetryInstallArgs(pyprojectFile: string): string[];
/**
 * Say why pip must not be run for the project in secure mode: it would build
 * the project directory, a local path or a source archive, which runs the
 * build backend of the scanned code.
 *
 * @param {string} reqOrSetupFile Requirements, setup.py or pyproject.toml file
 * @param {string} basePath Scanned directory
 * @param {string} [projectRoot] Directory pip is run from
 * @returns {string|undefined} Reason, or undefined when the install is safe
 */
export declare function secureModePipBuildReason(reqOrSetupFile: string, basePath: string, projectRoot?: string): string | undefined;
/**
 * Execute pip freeze by creating a virtual env in a temp directory and construct the dependency tree
 *
 * @param {string} basePath Base path
 * @param {string} reqOrSetupFile Requirements or setup.py file
 * @param {string} tempVenvDir Temp venv dir
 * @param {Object} parentComponent Parent component
 *
 * @returns {Object} List of packages from the virtual env
 */
export declare function getPipFrozenTree(basePath: string, reqOrSetupFile: string, tempVenvDir: string, parentComponent: Object, projectRoot: any, getTreeWithPluginFn: any): Object;
/**
 * Requirement to hand to `pip install` for a component, or undefined when the
 * component must not be installed.
 *
 * Name and version come from scanned content (METADATA files, wheels, lock
 * files), so pip must only ever see them as a named requirement: `-r` would be
 * an option, `./dir` a local project, `name @ url` a direct reference and an
 * existing file of the same name in the scanned directory an archive to build.
 *
 * @param {Object} apkg Component with name, version and properties
 * @param {string} basePath Directory pip is run from
 * @returns {string|undefined} Requirement such as `requests==2.32.0`
 */
export declare function pipRequirementForComponent(apkg: Object, basePath: string): string | undefined;
/**
 * Resolve the relative paths in extra pip arguments, such as those of
 * `PIP_INSTALL_ARGS`, against a directory, so they keep their meaning when
 * pip runs from another working directory. Only the values of options that
 * take a local path are changed, in both the `--option value` and
 * `--option=value` forms; URLs and absolute paths are kept.
 *
 * @param {string[]} args Extra pip arguments
 * @param {string} baseDir Directory the paths are relative to
 * @returns {string[]} The arguments with relative paths made absolute
 */
export declare function resolvePipArgPaths(args: string[], baseDir: string): string[];
export declare function getPipTreeForPackages(basePath: any, pkgList: any, tempVenvDir: any, parentComponent: any, getTreeWithPluginFn: any): {
    failedPkgList?: undefined;
    rootList?: undefined;
    dependenciesList?: undefined;
} | {
    failedPkgList: any[];
    rootList: {
        name: any;
        version: any;
        purl: any;
        "bom-ref": string;
    }[];
    dependenciesList: {
        ref: string;
        dependsOn: any[];
    }[];
};
//# sourceMappingURL=pythonutils.d.ts.map