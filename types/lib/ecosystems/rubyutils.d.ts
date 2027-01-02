import "../core/directoryOrder.js";
/**
 * Is the given string a `Gem::Platform` such as `x86_64-linux` or `java`?
 * The cpu component is an open token in RubyGems, so we validate by looking
 * for a known os name in any position.
 *
 * Note that `truffleruby` is deliberately absent from the os table.
 * `Gem::Platform.new("truffleruby").to_s` is `"unknown"`: TruffleRuby reports a
 * conventional local platform such as `x86_64-linux`, and reuses plain ruby
 * gems via an allowlist rather than through a platform of its own. So
 * `truffleruby` never appears as a platform suffix.
 *
 * @param {string} value Candidate platform string
 * @returns {boolean} true if the value looks like a gem platform
 */
export declare function isRubyPlatform(value: string): boolean;
/**
 * Normalize a gem platform the way `Gem::Platform` does.
 *
 * The only alias that matters for a lockfile or a gemspec is `jruby`, which
 * `Gem::Platform` maps to the os `java`, so `Gem::Platform.new("jruby").to_s`
 * is `"java"`. Normalizing keeps a JRuby gem from being reported under two
 * different purls depending on which spelling the source used.
 *
 * @param {string | undefined} platform Platform to normalize
 * @returns {string | undefined} Normalized platform
 */
export declare function normalizeGemPlatform(platform: string | undefined): string | undefined;
/**
 * Split a gem version string into its version and optional native platform.
 *
 * Bundler writes native gems as `name (version-platform)`, for example
 * `google-protobuf (3.25.1-x86_64-linux)`. This mirrors how Bundler itself
 * parses the lockfile: its `NAME_VERSION` regex captures the version as
 * `([^-]*)` followed by an optional `-(.*)` platform, i.e. it splits at the
 * *first* hyphen. That is unambiguous because `Gem::Version` rewrites any `-`
 * to `.pre.` on construction, so a canonical version string, which is what
 * Bundler writes to the lockfile, never contains a hyphen.
 *
 * @param {string | undefined} version Version that may include a platform suffix
 * @returns {{version: (string | undefined), platform: (string | undefined)}} Version and platform
 */
export declare function splitRubyVersionPlatform(version: string | undefined): {
    version: (string | undefined);
    platform: (string | undefined);
};
/**
 * Simplify the ruby version by removing platform suffixes
 *
 * @param {string} version Version to simplify
 * @returns {string} Simplified version
 */
export declare function simplifyRubyVersion(version: string): string;
/**
 * Construct a gem purl. Per the purl specification, the native platform is
 * represented with the `platform` qualifier and not as part of the version.
 * `ruby` is the implied default platform, so it is left out.
 *
 * @param {string} name Gem name
 * @param {string | undefined} version Gem version without any platform suffix
 * @param {string | undefined} platform Gem platform such as `x86_64-linux`
 * @returns {string} purl string
 */
export declare function toGemPurl(name: string, version: string | undefined, platform: string | undefined): string;
/**
 * Read the Ruby string literal at the start of `text`: a double or single
 * quoted string, or a `%q`/`%Q`/`%` percent literal. Escaped delimiters and
 * backslashes are unescaped; every other escape sequence is kept as written.
 * An interpolation such as `#{spec.name}` is kept verbatim, including any
 * quotes inside it.
 *
 * @param {string} text Source starting with the literal
 * @returns {{value: string, interpolated: boolean, complete: boolean, rest: string} | undefined}
 *   The literal's value, whether it holds an interpolation, whether it was
 *   closed within `text`, and the source after it. Undefined when `text` does
 *   not start with a string literal.
 */
export declare function readRubyStringLiteral(text: string): {
    value: string;
    interpolated: boolean;
    complete: boolean;
    rest: string;
} | undefined;
/**
 * Read a Ruby list of strings as written for `authors`, `email`, or `licenses`:
 * an array of string literals, a `%w[]` word array, or a single string. Array
 * elements that are not string literals, such as constants, are skipped.
 *
 * @param {string} text Source of the value
 * @returns {{values: string[], complete: boolean} | undefined} The strings,
 *   and whether the array was closed within `text`. Undefined when the value
 *   is an expression that cannot be read statically.
 */
export declare function readRubyStringList(text: string): {
    values: string[];
    complete: boolean;
} | undefined;
/**
 * Parse a single line from the `CHECKSUMS` section of a Gemfile.lock. Bundler
 * 2.5 onwards writes `name (version[-platform]) algo=digest[,algo=digest]`,
 * where the `name (version[-platform])` token is identical to the one used in
 * the `specs:` section. The digest is lowercase hex. An entry may carry no
 * checksum at all when Bundler could not obtain one.
 *
 * @param {string} line Trimmed line from the CHECKSUMS section
 * @returns {{lockName: string, hashes: Array<object>} | undefined} Lock name and CycloneDX hashes
 */
export declare function parseGemChecksumLine(line: string): {
    lockName: string;
    hashes: Array<object>;
} | undefined;
/**
 * Default location of Bundler's compact index cache. This is the protocol
 * Bundler itself uses to resolve, so any gem the developer has ever installed
 * has a cached `info/<gem>` file here.
 *
 * @returns {string} Path to the compact index cache directory
 */
export declare function getCompactIndexCacheDir(): string;
/**
 * Parse the contents of a Bundler compact index `info/<gem>` file. Each line
 * describes one release:
 *
 *   `VERSION[-PLATFORM] <deps>|checksum:<sha256>,ruby:<req>,rubygems:<req>,...`
 *
 * This is the cheapest source of gem metadata available: a single local file
 * carries the sha256, the runtime dependencies and the required ruby and
 * rubygems versions for every release of a gem.
 *
 * @param {string} infoData Contents of an info file
 * @returns {object} Map of `version[-platform]` to release metadata
 */
export declare function parseCompactIndexInfo(infoData: string): object;
/**
 * Parse a `.bundle/config` file. Bundler writes a small YAML document of
 * `BUNDLE_<SETTING>: "value"` pairs. Two settings matter for an SBOM:
 * `BUNDLE_PATH`, which tells us where the gems actually live, and
 * `BUNDLE_WITHOUT`, which tells us that some groups were never installed and
 * that the SBOM is therefore incomplete by construction.
 *
 * @param {string} configFile Path to a .bundle/config file
 * @returns {object} Map of setting name to value
 */
export declare function parseBundleConfig(configFile: string): object;
/**
 * Enrich gem components from the caches present on the machine, without making
 * any network calls. Two sources are consulted:
 *
 * 1. Bundler's compact index cache, for the sha256 and the required ruby and
 *    rubygems versions of the exact release, including native variants.
 * 2. The installed gemspecs under `GEM_HOME/specifications`, for licenses,
 *    description, project URIs and the native extension list.
 *
 * Because this only reads files it also works in dry-run mode, where the
 * registry lookups performed by `getRubyGemsMetadata` are blocked.
 *
 * @param {Array} pkgList List of gem components to enrich in place
 * @param {object} options Options
 * @param {string} options.gemHome GEM_HOME to read installed gemspecs from
 * @param {string} options.compactIndexCacheDir Bundler compact index cache directory
 * @param {object} [options.localCache] An object the caller creates once and
 *   passes to every call that reads the same gem home and compact index cache,
 *   such as one call per lockfile of a scan. The directory listings and the
 *   parsed files are kept in it, so each is read once instead of once per call.
 * @returns {Promise<Array>} The enriched package list
 */
export declare function enrichGemsFromLocalCache(pkgList: any[], options?: {
    gemHome: string;
    compactIndexCacheDir: string;
    localCache?: object;
}): Promise<any[]>;
/**
 * Method to query rubygems api for gems details
 *
 * A gem that ships several native builds appears in the BOM once per platform.
 * Rather than making one request per variant, the versions listing endpoint is
 * used to fetch every version and platform of such a gem in a single request.
 *
 * @param {Array} pkgList List of packages with metadata
 */
export declare function getRubyGemsMetadata(pkgList: any[]): Promise<any[]>;
/**
 * Utility method to convert a gem package name to a CamelCased module name. Low accuracy.
 *
 * @param name Package name
 */
export declare function toGemModuleNames(name: any): string[];
/**
 * A constant path or gem name in the spelling the two are compared in: without
 * case and separators, since neither says how the other is written. `aasm`
 * defines `AASM`, and `rack-mini-profiler` defines `Rack::MiniProfiler`.
 *
 * @param {string} name Constant path, gem name or path of a Ruby file
 * @returns {string}
 */
export declare function comparableConstant(name: string): string;
/**
 * The constants a gem is expected to define, judged by its name.
 * Only `known` is certain. The other names are guesses to compare in the
 * spelling of `comparableConstant`.
 *
 * @param {string} gemName Gem name
 * @returns {{known: string[], convention: string[], wrapped: string[]}}
 *   `known` from the table of known modules; `convention` the name in camel
 *   case, `-` read as `::`; `wrapped` the library a `-rails` gem brings to
 *   Rails, such as `Turbo` for `turbo-rails`, which another gem may define
 */
export declare function gemConventionNames(gemName: string): {
    known: string[];
    convention: string[];
    wrapped: string[];
};
/**
 * The default or bundled gem of Ruby that defines a constant, such as `date`
 * for `Date::Error`.
 *
 * @param {string} constant Constant path, separated by `::`
 * @returns {string|undefined} Gem name
 */
export declare function rubyRuntimeGem(constant: string): string | undefined;
/**
 * Whether a gem that declares a constant can only be reopening a module of
 * the Ruby runtime. The gem Ruby ships that module as defines it.
 *
 * @param {string} constant Constant path, separated by `::`
 * @param {string} gemName Gem that declares it
 * @returns {boolean}
 */
export declare function isRuntimeConstant(constant: string, gemName: string): boolean;
/**
 * Collect all namespaces for a given gem present at the given gemHome
 *
 * @param {String} rubyCommand Ruby command to use if bundle is not available
 * @param {String} bundleCommand Bundle command to use
 * @param {String} gemHome Value to use as GEM_HOME env variable
 * @param {String} gemName Name of the gem
 * @param {String} filePath File path to the directory containing the Gemfile or .bundle directory
 *
 * @returns {Array<string>} List of module names
 *
 * @deprecated cdxgen reads the constants from the files of the gems, with
 * `collectGemConstants` in `rubyConstants.js`. This function runs the gem.
 */
export declare function collectGemModuleNames(rubyCommand: string, bundleCommand: string, gemHome: string, gemName: string, filePath: string): Array<string>;
/**
 * Whether a gemspec is a default gem, one that ships with Ruby: RubyGems
 * keeps them under `specifications/default/`.
 *
 * @param {string} gemspecFile path of the gemspec, either separator
 * @returns {boolean}
 */
export declare function isDefaultGemspecPath(gemspecFile: string): boolean;
/**
 * Method to parse Gemspec file contents.
 *
 * A source gemspec is Ruby code. The values that can be read without running
 * it are string literals, lists of them, heredocs, and a version constant
 * defined in the version file the gemspec requires. Anything else is left
 * unresolved instead of being guessed.
 *
 * Bundler evaluates the gemspec of a project that uses the Gemfile `gemspec`
 * directive, and locks the gem under `PATH remote: .`. Such a locked version
 * can be supplied through `options.lockedVersions` and is used when the
 * gemspec computes its version in a way that cannot be read statically.
 *
 * @param {string} gemspecData Gemspec data
 * @param {string} gemspecFile File name for evidence.
 * @param {Object} [options] Parse options
 * @param {Object<string, string>} [options.lockedVersions] Locked versions of
 *   the gems the project directory serves, by gem name
 * @param {boolean} [options.projectGemspec] The gemspec describes the project
 *   being scanned. No registry holds the project, so its gem is never looked
 *   up and keeps what the gemspec says.
 * @param {boolean} [options.noFetch] Read the gemspec for the fields it holds
 *   without asking the registry about the gem. The local cache enricher uses
 *   this, since the caller is responsible for the registry round.
 * @param {boolean} [options.textOnly] Read nothing but `gemspecData`: neither
 *   the version file the gemspec requires nor its bindir is looked up next to
 *   `gemspecFile`, which then only names the gemspec in the evidence.
 */
export declare function parseGemspecData(gemspecData: string, gemspecFile: string, options?: {
    lockedVersions?: Record<string, string>;
    projectGemspec?: boolean;
    noFetch?: boolean;
    textOnly?: boolean;
}): Promise<any[]>;
/**
 * Read the runtime dependencies of an installed gemspec, which RubyGems writes
 * as `add_runtime_dependency` calls. Releases of RubyGems that supported old
 * versions of themselves repeat the declarations in `if` branches, where the
 * other branches call `add_dependency` for development dependencies too, so a
 * name declared with `add_development_dependency` is a runtime dependency only
 * when `add_runtime_dependency` declares it as well.
 *
 * @param {string} gemspecData Contents of the gemspec file
 * @returns {Array<{name: string, requirements: (string[]|undefined)}>} The
 *   runtime dependencies. The requirements are undefined when a declaration
 *   holds something other than string literals.
 */
export declare function parseGemspecRuntimeDependencies(gemspecData: string): Array<{
    name: string;
    requirements: (string[] | undefined);
}>;
/**
 * Parse the dependencies a gemspec declares with `add_runtime_dependency`,
 * `add_dependency` and `add_development_dependency`, and build one
 * declared-dependency component per gem, together with the dependency-graph
 * entry that lists them against the component that declares them.
 *
 * The entries describe what the gemspec declares, never what is installed: no
 * version is resolved. Both call styles are read, the bare
 * `spec.add_dependency "rack", "~> 3.0"` and the parenthesised
 * `spec.add_dependency("rack", "~> 3.0")`. The constraint as the gemspec
 * declares it travels in the `cdx:gem:declaredVersionRange` property, with
 * the pessimistic operator kept as written, and the bounds are additionally
 * converted to a `vers:gem` range with rubyRequirementToVers for the
 * CycloneDX 1.7 `versionRange` field. A declaration whose name is an
 * interpolated or unreadable expression is skipped, since only a plain
 * string literal names a gem.
 *
 * @param {string} gemspecData Contents of the gemspec file
 * @param {string} parentBomRef Bom-ref of the gem the gemspec describes; when
 *   set, the returned dependency graph lists the entries against it
 * @returns {{components: Object[], dependencies: Object[]}} Declared
 *   dependency components and the dependency-graph entry for the parent;
 *   empty lists when the gemspec does not parse
 */
export declare function parseGemspecDeclaredDependencies(gemspecData: string, parentBomRef: string): {
    components: Object[];
    dependencies: Object[];
};
/**
 * Method to parse Gemfile.lock
 *
 * Besides the components and the dependency tree, the result lists as
 * `projectGemRefs` the bom-refs of the gems served from the lockfile's own
 * directory (`PATH` with `remote: .`), which is how Bundler records the gem a
 * project builds when its Gemfile uses the `gemspec` directive.
 *
 * Gems the lockfile serves from a git remote or from a path outside the
 * project are never sent to rubygems.org: no public registry holds the release
 * they pinned. Before the registry round, the caches on this machine are read
 * first, so a gem whose installed gemspec or compact index entry is present
 * keeps those answers.
 *
 * @param {object} gemLockData Gemfile.lock data
 * @param {string} lockFile Lock file
 * @param {object} [options] Options
 * @param {string} [options.gemHome] GEM_HOME to read installed gemspecs from
 * @param {string} [options.compactIndexCacheDir] Bundler compact index cache
 * @param {object} [options.localCache] What the lockfiles of one scan share of
 *   the gem home and the compact index cache, see enrichGemsFromLocalCache
 */
export declare function parseGemfileLockData(gemLockData: object, lockFile: string, options?: {
    gemHome?: string;
    compactIndexCacheDir?: string;
    localCache?: object;
}): Promise<any[] | {
    pkgList: any[];
    dependenciesList: {
        ref: string;
        dependsOn: any[];
    }[];
    rootList: any[];
    projectGemRefs: any[];
}>;
/**
 * Find the Ruby program that an installed npm package ships. Such a package
 * keeps a directory named after the program, with a Gemfile that installs the gem
 * from its git repository: `plugins/rubyastgen` for `ruby_ast_gen`. The gem is
 * returned only when every lockfile of the scan is below `node_modules`, in a
 * directory of that name, and the lockfiles agree on one version. Any other gem
 * from a git repository is a dependency like the rest.
 *
 * @param {string} path Scanned directory
 * @param {string[]} lockFiles Lockfiles of the scan
 * @param {object[]} pkgList Components of the lockfiles
 * @param {string[]} rootList bom-refs of the direct dependencies
 * @returns {object|undefined} Component of the gem
 */
export declare function findBundledProgramGem(path: string, lockFiles: string[], pkgList: object[], rootList: string[]): object | undefined;
/**
 * Describe the gem a project builds in its parent component.
 *
 * A gem project sees its own gem more than once: in its gemspec, in the `PATH`
 * entry the Gemfile `gemspec` directive adds to its lockfile, and possibly as
 * an installed copy. Each of them describes the project itself, so all are
 * folded into the parent (discussion 4388). The parent takes the gem's
 * identity, its descriptive metadata, and its `cdx:gem:*` properties; the
 * dependency edges of the sightings move to the parent; and the sightings
 * leave the component list, so the gem is never a dependency of itself.
 *
 * An explicit `--project-version` names the version of the parent. Otherwise
 * the version of the gemspec, which may have come from the lockfile, is used.
 *
 * @param {object} parentComponent Parent component, updated in place
 * @param {object} projectGem Component parsed from the root gemspec
 * @param {object[]} pkgList Components
 * @param {object[]} dependencies Dependency edges
 * @param {string[]} rootList bom-refs of the direct dependencies
 * @param {string[]} projectGemRefs bom-refs of the gems the lockfiles serve from the project directory
 * @param {object} options CLI options
 * @returns {{pkgList: object[], dependencies: object[], rootList: string[]}}
 *   The components, edges, and direct dependencies with the gem folded in
 */
export declare function describeProjectGem(parentComponent: object, projectGem: object, pkgList: object[], dependencies: object[], rootList: string[], projectGemRefs: string[], options?: object): {
    pkgList: object[];
    dependencies: object[];
    rootList: string[];
};
/**
 * Point each gem resolved from the public RubyGems registry at its `.gem`
 * tarball with a `distribution` external reference (discussion 4406).
 *
 * The registry API supplies `gem_uri` when it is reachable, but an offline
 * scan — a dry run, an air-gapped host, or one that only consulted Bundler's
 * local caches — has no way to learn it. For the public registry the URL is
 * deterministic, so it is derived from the recorded `cdx:gem:remote` and the
 * release identity instead. Gems from any other remote are left alone: a
 * private mirror's layout is its own business.
 *
 * @param {Array} pkgList Gem components, enriched in place
 * @returns {Array} The package list
 */
export declare function addRubyGemsDistributionUrls(pkgList: any[]): any[];
/**
 * Intersect Gem::Requirement strings into one `vers` range with the RubyGems
 * versioning scheme, as the CycloneDX `versionRange` requires. `>= 2.3` and
 * `>= 3.3` intersect to `vers:gem/>=3.3`, and `~> 3.1` becomes
 * `vers:gem/>=3.1|<4`, since vers has no pessimistic operator.
 *
 * @param {string[]} requirements Requirement strings, each possibly holding
 *   several comma separated constraints
 * @returns {string|null|undefined} The range, `null` when the requirements
 *   exclude each other, or undefined when none of them could be read
 */
export declare function rubyRequirementToVers(requirements: string[]): string | null | undefined;
/**
 * Tells whether a version satisfies every constraint, as
 * Gem::Requirement#satisfied_by? does. Prereleases are not skipped here.
 *
 * @param {string} version Version
 * @param {string[]} requirements One constraint each, such as `~> 1.2`; none
 *   means any version
 * @returns {boolean|undefined} Undefined when the version or a constraint
 *   cannot be read
 */
export declare function satisfiesRubyRequirements(version: string, requirements: string[]): boolean | undefined;
/**
 * The gem home an installed gemspec belongs to: the directory holding the
 * `specifications` directory it is in. Default gems, under
 * `specifications/default`, belong to the same home.
 *
 * @param {string} gemspecFile Path of the gemspec
 * @returns {string|undefined} The gem home, or undefined for a gemspec that is
 *   not installed, such as the source gemspec of a project
 */
export declare function installedGemHome(gemspecFile: string): string | undefined;
/**
 * Link installed gems to their runtime dependencies. An edge is added only
 * when exactly one installed gem satisfies the requirement, and no component is
 * added.
 *
 * The gem home of the gem itself comes first. RubyGems also finds the gems that
 * are installed with the interpreter, its default gems in any case, so a
 * dependency that the home does not satisfy is looked for there. The homes of an
 * interpreter are those with default gems. With several, a home such as
 * `vendor/bundle/ruby/3.4.0` names the one it is for. A gem of the interpreter
 * can lack a dependency that is installed only in the home for it, as irb in the
 * JRuby of Logstash lacks reline, and is linked there when there is one such
 * home and Bundler named it after a version of Ruby. No other home is searched, since nothing says that a program uses both.
 *
 * @param {Array<{home: string, isDefault: (boolean|undefined), name: string, version: (string|undefined),
 *   ref: string, dependencies: Array<{name: string, requirements:
 *   (string[]|undefined)}>}>} installedGems One entry per installed gemspec
 * @returns {Array<{ref: string, dependsOn: string[]}>} Dependency entries of
 *   the gems that have an edge, ordered by ref
 */
export declare function linkInstalledGems(installedGems: Array<{
    home: string;
    isDefault: (boolean | undefined);
    name: string;
    version: (string | undefined);
    ref: string;
    dependencies: Array<{
        name: string;
        requirements: (string[] | undefined);
    }>;
}>): Array<{
    ref: string;
    dependsOn: string[];
}>;
/**
 * List the gems a root filesystem holds.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{specs: Map<string, boolean>, checkouts: string[]}} The full name
 *   of each installed gem, with whether it only came with Ruby, and the names
 *   of the git checkouts Bundler made
 */
export declare function listInstalledGems(rootDir: string): {
    specs: Map<string, boolean>;
    checkouts: string[];
};
/**
 * Leave out the gems of a lockfile that an image does not hold. Bundler locks
 * the gems of every group, and an image usually has only those to run the
 * program.
 *
 * @param {{pkgList: Object[], dependenciesList: Object[], rootList: string[],
 *   projectGemRefs: string[]}} locked What parseGemfileLockData() returned
 * @param {string} lockFile Path of the lockfile
 * @param {string} rootDir Root filesystem
 * @param {{specs: Map<string, boolean>, checkouts: string[]}} installed
 *   listInstalledGems() of it
 * @param {boolean} installedOnly When false, everything is kept of a lockfile
 *   whose bundle is not in the image at all
 * @returns {{locked: Object, isInstalled: boolean}} The gems to list, and
 *   whether the bundle is installed
 */
export declare function keepInstalledGems(locked: {
    pkgList: Object[];
    dependenciesList: Object[];
    rootList: string[];
    projectGemRefs: string[];
}, lockFile: string, rootDir: string, installed: {
    specs: Map<string, boolean>;
    checkouts: string[];
}, installedOnly?: boolean): {
    locked: Object;
    isInstalled: boolean;
};
/**
 * Read the Ruby a `.ruby-version` file selects, as rbenv, chruby, rvm, asdf
 * and mise read it: `3.3.6`, `ruby-3.3.6`, `3.3`, `jruby-9.4.8.0`,
 * `truffleruby-24.1.0`, `truffleruby+graalvm-24.1.0`. Only the first word
 * counts; comments and blank lines are skipped.
 *
 * @param {string} text file contents
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export declare function parseRubyVersionFile(text: string): {
    engine: string;
    version?: string;
    requirement?: string;
    source: string;
} | undefined;
/**
 * Read the Ruby an asdf `.tool-versions` file selects: the first version on
 * the `ruby` line, e.g. `ruby 3.3.6 3.2.2`.
 *
 * @param {string} text file contents
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export declare function parseToolVersionsRuby(text: string): {
    engine: string;
    version?: string;
    requirement?: string;
    source: string;
} | undefined;
/**
 * Read the Ruby a mise configuration selects from its `[tools]` table:
 * `ruby = "3.3.6"`, `ruby = ["3.3.6", "3.2"]` or `ruby = { version = "3.3.6" }`.
 *
 * @param {string} text mise.toml contents
 * @param {string} [source="mise.toml"] the file name, for the result
 * @returns {{engine: string, version?: string, requirement?: string, source: string}|undefined}
 */
export declare function parseMiseRuby(text: string, source?: string): {
    engine: string;
    version?: string;
    requirement?: string;
    source: string;
} | undefined;
/**
 * Read the `ruby` directive of a Gemfile: `ruby "3.3.6"`, `ruby "~> 3.3"`,
 * `ruby "3.1.4", engine: "jruby", engine_version: "9.4.8.0"`, or
 * `ruby file: ".ruby-version"`. The Gemfile is never evaluated, so a
 * directive built from an expression, such as `ruby RUBY_VERSION`, says
 * nothing.
 *
 * @param {string} text Gemfile contents
 * @returns {{engine: string, version?: string, requirement?: string,
 *   file?: string, source: string}|undefined}
 */
export declare function parseGemfileRubyDirective(text: string): {
    engine: string;
    version?: string;
    requirement?: string;
    file?: string;
    source: string;
} | undefined;
/**
 * Read the `RUBY VERSION` section of a Gemfile.lock, which Bundler writes when
 * the Gemfile has a `ruby` directive: `ruby 3.3.6p108`, `ruby 3.4.0p-1` for a
 * pre-release, or `ruby 3.1.4p0 (jruby 9.4.8.0)` for another engine.
 *
 * @param {string} text Gemfile.lock contents
 * @returns {{engine: string, version: string, patchlevel?: string,
 *   rubyVersion?: string, source: string}|undefined}
 */
export declare function parseGemfileLockRubyVersion(text: string): {
    engine: string;
    version: string;
    patchlevel?: string;
    rubyVersion?: string;
    source: string;
} | undefined;
/**
 * Collect every Ruby a project directory declares, from the Gemfile.lock
 * `RUBY VERSION` section, `.ruby-version`, `.tool-versions`, mise.toml and the
 * Gemfile `ruby` directive. Each declaration names its source.
 *
 * @param {string} projectPath project directory
 * @param {string} [lockData] Gemfile.lock contents, when already read
 * @returns {Array<{engine: string, version?: string, requirement?: string,
 *   patchlevel?: string, source: string, path: string}>}
 */
export declare function collectProjectRubyDeclarations(projectPath: string, lockData?: string): Array<{
    engine: string;
    version?: string;
    requirement?: string;
    patchlevel?: string;
    source: string;
    path: string;
}>;
/**
 * Settle the Ruby a project runs on from its declarations: the exact version
 * of the most authoritative source that has one, and the requirements of the
 * sources that only constrain it.
 *
 * @param {Array<Object>} declarations result of collectProjectRubyDeclarations
 * @returns {{engine: string, version?: string, patchlevel?: string,
 *   prerelease?: boolean, rubyVersion?: string, source?: string,
 *   requirements: string[], conflicts: string[]}|undefined}
 */
export declare function resolveProjectRuby(declarations: Array<Object>): {
    engine: string;
    version?: string;
    patchlevel?: string;
    prerelease?: boolean;
    rubyVersion?: string;
    source?: string;
    requirements: string[];
    conflicts: string[];
} | undefined;
/**
 * Describe the Ruby runtime of a project as one external `platform`
 * component, and make the components that declare a `required_ruby_version`
 * depend on it (discussion 4409).
 *
 * When the project pins a Ruby (Gemfile.lock `RUBY VERSION`, `.ruby-version`,
 * `.tool-versions`, mise or the Gemfile `ruby` directive), the component names
 * that version, `pkg:generic/ruby@3.3.6`, with the CPE a scanner matches
 * interpreter advisories by. The requirements of the gems then stay in the
 * `cdx:ruby:requiredVersionRange` property, since CycloneDX allows a
 * `versionRange` only on a component without a version.
 *
 * Without a pin, the component stands for the Ruby the bundle as a whole runs
 * on, so its `versionRange` is the intersection of every requirement that
 * could be read, in the `vers` syntax CycloneDX mandates for the field. Each
 * component's own requirement stays in its `cdx:gem:rubyVersionSpecifiers`
 * property. One runtime component per distinct requirement would describe the
 * same interpreter many times over: a modest bundle spells `>= 2.x` a dozen
 * ways.
 *
 * The type is `platform`, the CycloneDX type for a runtime environment that
 * interprets software, and the one cdxgen gives the Ruby it finds in the
 * build environment. A range is not a version, so an unpinned purl names none.
 *
 * `isExternal` and `versionRange` are CycloneDX 1.7 fields. A pinned runtime
 * also carries the `cdx:ruby:isExternal` property, which says the interpreter
 * comes with the deployment environment in a BOM of an older spec; the caller
 * decides whether such a BOM should carry an unpinned runtime at all.
 *
 * @param {Array} pkgList Components
 * @param {object} parentComponent The metadata.component, when the project is
 *   itself a gem
 * @param {Array} dependencies Dependency edges
 * @param {object} [projectRuby] result of resolveProjectRuby
 * @returns {{pkgList: Array, dependencies: Array}} Components and edges with
 *   the runtime component added
 */
export declare function addRubyRuntimeComponent(pkgList: any[], parentComponent: object, dependencies: any[], projectRuby?: object): {
    pkgList: any[];
    dependencies: any[];
};
//# sourceMappingURL=rubyutils.d.ts.map