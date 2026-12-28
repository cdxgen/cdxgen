import "../core/directoryOrder.js";
export declare const ATOM_JS_LANGUAGES: Set<string>;
/**
 * The atom language an alias project type analyses as.
 *
 * Every alias group of `PROJECT_TYPE_ALIASES` whose evidence step ends at
 * atom maps to one canonical name, so `-t npm`, `-t gradle` and `-t pypi`
 * reach atom as `js`, `java` and `python` instead of the raw project type
 * atom has no frontend for. The `c` group keeps the C and C++ spellings
 * apart, and the Scala aliases keep their name because the scalasem path
 * serves them.
 *
 * A type this function leaves undefined either belongs to an analyzer with
 * its own runner (kosi for Kotlin, dosai for .NET, golem for Go, rusi for
 * Rust, sourcekitten for Swift) or names no language at all (the universal
 * and container aliases, the index and cache scans). Callers that route the
 * evidence step consult those analyzers before this mapping, and drop the
 * types that map to nothing instead of handing them to atom.
 *
 * @param {string} projectType A cdxgen project type, an alias or a language name
 * @returns {string|undefined} The atom language, or `undefined` for a type atom does not analyse
 */
export declare function atomLanguageForProjectType(projectType: string): string | undefined;
/**
 * Platform-specific @appthreat/atom-* native package names that carry the
 * bundled native `atom` binary.
 */
export declare const ATOM_NATIVE_PACKAGES: Set<string>;
/**
 * Whether atom may paste a value into a shell command line as it is. Paths
 * and names of the scanned project are not trusted input: they come from its
 * config file and its directory names.
 *
 * @param {string} value Path, file name or option value handed to atom
 * @returns {boolean} true when no shell would interpret any part of the value
 */
export declare function isAtomShellSafe(value: string): boolean;
/**
 * Locate the JSON compilation database (`compile_commands.json`) of a C/C++
 * project, which lets atom parse each file with the include paths, macros and
 * language its build uses.
 *
 * An explicit `options.compileCommands` (a file, or a directory holding one
 * directly or under `build/`) wins. Otherwise the scan root and the project's
 * build directories are searched: the directory of `options.cmakeCache`, the
 * build directories of its CMake presets, and the conventional `build`,
 * `out`, `builddir` and `cmake-build-` directories (see
 * `cmakeBuildDirCandidates`). A database can come with the code it describes,
 * and atom asks the
 * GCC or Clang driver it names (from the PATH, or an absolute path outside
 * the project) for its predefined macros, so in secure mode only an explicit
 * database is used.
 *
 * @param {string} src Project scan root
 * @param {Object} options CLI options
 * @returns {string|undefined} Absolute path of the database
 */
export declare function findCompileCommands(src: string, options?: Object): string | undefined;
/**
 * Split an atom command that may carry a leading argument (`node
 * script.js`, a custom `ATOM_CMD`) into its binary and that argument. The
 * first space only splits when it can: a binary under a path with spaces
 * (`C:\Program Files\...\node.exe script.js`) would otherwise be cut
 * mid-path and the shell told to run `C:\Program`. A command name without a
 * path separator (`node script.js`) resolves through the PATH, so it splits
 * at its first space as before; otherwise the first prefix that exists as a
 * file is the binary, and when none does the first space keeps the old
 * behaviour.
 *
 * @param {string} command The atom command, possibly with an argument
 * @returns {[string, string|undefined]} The binary and its leading argument, when present
 */
export declare function splitAtomCommand(command: string): [string, string | undefined];
/**
 * The `--frontend-args` atom takes for a C/C++ language: the project's
 * compilation database, when there is one.
 *
 * @param {string} src Project scan root
 * @param {string} language atom `-l` value
 * @param {Object} options CLI options
 * @returns {string[]} Arguments to add to the atom command
 */
export declare function atomCompileCommandsArgs(src: string, language: string, options?: Object): string[];
/**
 * The `--bom-file` an atom run takes package purls from: the BOM evinse
 * annotates. Reachable flows read the purls of the artifacts in a flow, and a
 * callsites record reads the purl of the package it uses, so the usages run
 * that also writes the callsites slice takes the BOM as well. atom would
 * otherwise only find a BOM saved as `bom.json` inside the scanned directory,
 * so a BOM written anywhere else gave every reachable flow no purl.
 *
 * @param {string} sliceType atom slice command
 * @param {Object} options CLI options, for `input`
 * @returns {string[]} Arguments to add to the atom command
 */
export declare function atomBomFileArgs(sliceType: string, options?: Object): string[];
/**
 * The `--config` that keeps atom from reading its configuration out of the
 * tree it analyses. Without one, atom loads `atom.json`, `.atom/atom.json` or
 * `.atom/config.json` from its input directory and applies the
 * `frontend.<language>` values in it as frontend options, some of which its
 * frontends paste into a shell command line (`astgen-out` for JavaScript,
 * `exclude-regex` for Ruby) or run as a program (`php-parser-bin` for PHP).
 * An empty file that cdxgen owns leaves every option at its default, and atom
 * stops when the file cannot be read.
 *
 * @returns {string[]} Arguments to add to the atom command
 */
export declare function atomConfigArgs(): string[];
/**
 * The arguments that stop atom's Java frontend from running the scanned
 * project's build. In its default delombok mode, atom runs
 * `mvn dependency:build-classpath` inside a Maven project, which loads the
 * project's `.mvn` configuration and build extensions, so delombok and
 * dependency fetching are turned off whenever the project's own tooling may
 * not run. atom's Scala frontend runs scalasem, which builds the project and
 * cannot be told not to, so that frontend is not run at all then. atom
 * matches `-l` in any case and under more names than cdxgen's project types,
 * so the frontend is recognised the way atom recognises it.
 *
 * @param {string} language atom `-l` value
 * @param {Object} options CLI options
 * @returns {string[]|undefined} Arguments to add to the atom command, or
 *   undefined when atom must not be run for this language
 */
export declare function atomBuildToolArgs(language: string, options?: Object): string[] | undefined;
/**
 * Whether the atom that getAtomCommand() starts accepts `--no-build-tools`.
 * Only the atom bundled in cdxgen's node_modules has a version cdxgen can
 * read; an atom named by ATOM_CMD or ATOM_HOME is treated as older.
 *
 * @returns {boolean} True when the bundled atom is 4.0.1 or newer
 */
export declare function atomSupportsNoBuildTools(): boolean;
/**
 * Forget the cached atom version check. For tests.
 */
export declare function resetAtomNoBuildToolsSupport(): void;
/**
 * Convert cdxgen's glob-style exclude patterns to a Scala/Java regex string.
 *
 * @param {string[]} patterns Glob patterns from cdxgen's `--exclude` option
 * @returns {string|undefined} Scala-compatible regex or undefined when empty
 */
export declare function globPatternsToAtomIgnoreRegex(patterns?: string[]): string | undefined;
/**
 * Build the test that tells whether a file path is excluded by the given
 * atom-style glob exclude patterns. The patterns are read once, so a caller
 * that tests many paths against one list should build the test once.
 *
 * @param {string[]} [patterns=[]] Glob exclude patterns.
 * @returns {(a: string) => boolean} Test that is true for an excluded path.
 */
export declare function createGlobExcludeMatcher(patterns?: string[]): (a: string) => boolean;
/**
 * Determine whether a file path is excluded by the given atom-style glob
 * exclude patterns.
 *
 * @param {string} filePath File path to test.
 * @param {string[]} [patterns=[]] Glob exclude patterns.
 * @returns {boolean} True when the path matches an exclude pattern.
 */
export declare function isPathExcludedByGlobPatterns(filePath: string, patterns?: string[]): boolean;
/**
 * The slices-file options an evidence run writes, for the write-permission
 * checks of secure mode.
 *
 * The usages atom run writes the callsites slice as well (one atom build for
 * both slices), and the semantics slice joins for swift and scala, whose
 * evidence reads semantics slices.
 *
 * @param {Object} options CLI options, for the project type
 * @returns {string[]} Option names whose slices files an evidence run creates
 */
export declare function evidenceSlicesFileOptions(options?: Object): string[];
/**
 * Remove atom-slice entries whose source file matches the given glob exclude
 * patterns, preserving the original slice structure otherwise.
 *
 * Filters `objectSlices`, `userDefinedTypes`, `callsites`, `reachables`, and
 * reachable `paths`/`graph` nodes/edges that reference excluded files. A
 * callsites record names its file as `file`, spelled with either path
 * separator.
 *
 * @param {object|Array} sliceData Atom slice data object or array.
 * @param {string[]} [patterns=[]] Glob exclude patterns.
 * @returns {object|Array} Filtered slice data (shallow copy when an object).
 */
export declare function filterAtomSlicesByExcludePatterns(sliceData: object | any[], patterns?: string[]): object | any[];
/**
 * Build additional environment variables for Atom from cdxgen CLI options.
 *
 * @param {Object} options CLI options
 * @param {string} language Atom language name
 * @returns {Object} Environment variables to pass to Atom
 */
export declare function buildAtomCommandEnv(options?: Object, language?: string): Object;
/**
 * Resolve the atom platform sub-package name and provider kind for the current
 * (or supplied) runtime. This is a cdxgen-side reimplementation of atom's own
 * `resolveAtomProvider`, kept here rather than imported from
 * `@appthreat/atom/resolve.js` so it is safe under every cdxgen runtime
 * (node, bun, deno, caxa) and inside the extracted caxa tree where the
 * dispatcher's own resolver may not find a sibling sub-package.
 *
 * The returned `preferredPkg`/`kind` pair must agree with atom's
 * `resolveAtomProvider` and `NATIVE_PACKAGES`; the parity test in
 * atomUtils.poku.js asserts the agreement for all eight published triples.
 *
 * @param {Object} [opts] Optional overrides for testability
 * @param {string} [opts.platform] Defaults to `process.platform`
 * @param {string} [opts.arch] Defaults to `process.arch`
 * @param {string} [opts.libc] Defaults to detected libc on linux
 * @returns {{preferredPkg: string, kind: "native"|"jar", platform: string, arch: string, libc?: string}}
 */
export declare function resolveAtomProvider(opts?: {
    platform?: string;
    arch?: string;
    libc?: string;
}): {
    preferredPkg: string;
    kind: "native" | "jar";
    platform: string;
    arch: string;
    libc?: string;
};
/**
 * Returns `"native"` or `"jar"` for the atom provider that will actually run.
 *
 * The platform decides which provider atom prefers, but the dispatcher falls
 * back to the jar package when the platform's native package is not installed
 * (optional dependencies skipped, a failed download). The two take the heap
 * ceiling differently, and a native-image runtime option on a jar run reaches
 * atom as an unknown argument that fails every slice. So the kind follows what
 * is installed where cdxgen can see it: the native binary means native, the jar
 * package without it means jar. An `ATOM_CMD` is classified by what it names
 * (see `atomCommandKind`). With nothing in view (an install elsewhere) the
 * platform's kind stands.
 *
 * Also used to gate Java/JDK advice, so users on the five native platforms are
 * not told to install a JDK for a failure that has nothing to do with Java.
 */
export declare function atomProviderKind(): "jar" | "native";
/**
 * Whether `ATOM_CMD` launches a jar or follows the platform.
 *
 * The jar launchers (`plugins/bin/atom`, `plugins/bin/atom.bat`) sit next to a
 * `plugins/lib` directory holding atom's jars, so a launcher with that sibling,
 * or any `.bat` (only the jar payload ships one), runs on the JVM whatever the
 * platform is. Everything else, including the npm dispatcher (`node
 * .../index.js`, its `atom`/`atom.cmd` bin shims) and a native binary, follows
 * the platform's kind. A GraalVM `-XX:` heap argument handed to a jar launcher
 * is rejected by atom's option parser before any analysis starts, and a
 * `JAVA_TOOL_OPTIONS` ceiling handed to a native image is silently ignored, so
 * the distinction decides whether the heap is bounded at all.
 *
 * @param {string} command The `ATOM_CMD` value
 * @param {"native"|"jar"} platformKind Kind the platform prefers
 * @returns {"native"|"jar"}
 */
export declare function atomCommandKind(command: string, platformKind: "native" | "jar"): "native" | "jar";
/**
 * Locate the `php-parse` binary that the PHP frontend needs.
 *
 * atom reads the parser's location from the `PHP_PARSER_BIN` env var, and
 * cdxgen forwards the value it resolves here through the child env (see
 * `buildAtomCommandEnv`) so the parser bundled with the installed
 * atom-parsetools is used without relying on where atom looks by default, and
 * so an operator can point the frontend at another parser. Resolution order:
 *   1. explicit `PHP_PARSER_BIN` env var (operators / container images)
 *   2. `@appthreat/atom-parsetools/plugins/bin/php-parse` under cdxgen's own
 *      node_modules, then under `GLOBAL_NODE_MODULES_PATH` for global installs
 *
 * Returns `undefined` when neither is found, in which case atom falls back to
 * its own lookup.
 *
 * @returns {string|undefined}
 */
export declare function resolvePhpParseBin(): string | undefined;
/**
 * Locate the `phpastgen` generator that lets the PHP frontend parse whole
 * directories in one batch.
 *
 * `php-parse` (forwarded as `PHP_PARSER_BIN`) is the per-file parser: atom
 * starts a php interpreter for every `.php` file, which on windows turns a
 * vendored PHP project (thousands of files under `vendor/`) into an hours-long
 * run that no timeout can rescue. atom reads the batch generator's location
 * from the `PHP_ASTGEN_BIN` env var, and cdxgen forwards the value it resolves
 * here through the child env (see `buildAtomCommandEnv`), so the whole tree,
 * vendor included, is parsed with a few interpreters that each take a chunk of
 * files. It is a Node script, so the frontend launches it with `node` rather
 * than `php`. Resolution order:
 *   1. explicit `PHP_ASTGEN_BIN` env var (operators / container images)
 *   2. `@appthreat/atom-parsetools/phpastgen.js` under cdxgen's own
 *      node_modules, then under `GLOBAL_NODE_MODULES_PATH` for global installs
 *
 * @returns {string|undefined}
 */
export declare function resolvePhpAstgenBin(): string | undefined;
/**
 * Resolve a file inside the installed `@appthreat/atom-parsetools` package,
 * searching cdxgen's own node_modules and `GLOBAL_NODE_MODULES_PATH` for global
 * installs.
 *
 * @param {...string} segments Path segments below the package root
 * @returns {string|undefined}
 */
export declare function parsetoolsFile(...segments: string[]): string | undefined;
/**
 * Locate the atom native binary of the platform sub-package, the file the
 * dispatcher itself would run.
 *
 * Used to tell a native install from a jar install without starting atom (see
 * `atomProviderKind`). Returns `undefined` when the provider is the jar kind
 * or the native binary cannot be located.
 *
 * @returns {string|undefined}
 */
export declare function resolveDirectAtomBinaryPath(): string | undefined;
/**
 * Retrieves the atom command by referring to various environment variables
 */
export declare function getAtomCommand(): any;
/**
 * Compute the maximum heap atom may grow to, in bytes.
 *
 * Neither of atom's two runtimes bounds itself to anything a machine can
 * comfortably back: a GraalVM native image defaults to
 * `MaximumHeapSizePercent=80` of physical memory, and HotSpot to a quarter of
 * it. Both use a collector that grows the heap in preference to collecting, so
 * on a large host atom reserves tens of gigabytes and the machine, not atom,
 * is what runs out of memory.
 *
 * The ceiling is therefore the smaller of atom's share of the memory (see
 * `atomMemoryShareBytes`) and `ATOM_MAX_HEAP_CAP_BYTES` for the provider kind,
 * with a floor so that a small container still gets a workable heap.
 * `ATOM_MAX_HEAP` overrides the whole calculation and accepts a plain byte
 * count or a `k`/`m`/`g` suffix.
 *
 * @returns {number|undefined} Heap ceiling in bytes, or `undefined` to leave the runtime default in place
 */
export declare function atomMaxHeapBytes(): number | undefined;
/**
 * Add a heap ceiling to a JAVA_TOOL_OPTIONS value. The images set the
 * variable (file encoding, the Base64 intrinsic workaround), so an existing
 * value is the usual case and has to keep the ceiling out of its way: it is
 * kept as it is, with `-Xmx` appended, unless it already sets a heap size.
 *
 * @param {string|undefined} existing current value of JAVA_TOOL_OPTIONS
 * @param {number} maxHeap heap ceiling in bytes
 * @returns {string} the value to use
 */
export declare function withHeapCeiling(existing: string | undefined, maxHeap: number): string;
/**
 * Compute how long atom may run, and how long cdxgen waits for it.
 *
 * cdxgen's spawn timeout kills only the process cdxgen started, and for atom
 * that is the npm dispatcher. The runtime under it (the native binary or the
 * JVM) used to survive that kill, re-parented and still holding its heap. atom
 * therefore gets its own limit, `ATOM_TIMEOUT`, which the dispatcher enforces on
 * the runtime, and cdxgen's spawn timeout sits a grace period beyond it as the
 * last resort.
 *
 * An explicit `ATOM_TIMEOUT` (milliseconds) sets atom's limit independently of
 * `CDXGEN_TIMEOUT_MS`, which keeps bounding every other tool. Otherwise atom's
 * limit is `CDXGEN_TIMEOUT_MS` less the grace period.
 *
 * @returns {{atomTimeoutMs: number, spawnTimeoutMs: number}} atom's own limit and cdxgen's spawn timeout for it
 */
export declare function atomTimeouts(): {
    atomTimeoutMs: number;
    spawnTimeoutMs: number;
};
/**
 * Reap everything a timed-out atom run left behind on Windows.
 *
 * cdxgen starts atom through a shell there (`shell: isWin`), so the spawn
 * timeout terminates only that `cmd.exe`, and the runtime and every parser
 * worker under it (one `php.exe` per file for the per-file PHP frontend) keep
 * running against the next slice of the same run. See
 * {@link reapProcessTree} for how they are found. A chain broken by an
 * intermediate that already exited (the npm dispatcher stopping its runtime
 * itself) cannot be followed, and atom 4 stops its helpers once
 * `ATOM_PARENT_PID` is gone.
 *
 * @param {number|undefined} rootPid pid of the process cdxgen spawned
 * @param {number} startedAt Epoch milliseconds at which the run started
 * @param {number} [endedAt] Epoch milliseconds at which the spawned process ended
 * @returns {number[]} The pids that were stopped
 */
export declare function reapAtomProcessTree(rootPid: number | undefined, startedAt: number, endedAt?: number): number[];
/**
 * Whether an atom run ended because it ran out of time.
 *
 * The dispatcher stops atom at its limit and exits with status 124, and
 * cdxgen's own spawn timeout, the last resort that kills the dispatcher
 * itself, shows up as `ETIMEDOUT`. A run stopped by a signal ends with a
 * status of 128 plus the signal number or a null status; this function leaves
 * those alone, and the non-zero exit handling in `executeAtom` reports them as
 * failures rather than letting them pass for a successful run. Missing a
 * timeout leaves the half-written atom behind, and the next slice of the run
 * fails to load it.
 *
 * @param {Object} result spawnSync result
 * @returns {boolean} true when the run hit a time limit
 */
export declare function atomRunTimedOut(result: Object): boolean;
/**
 * Execute the atom tool against a source directory or file with the given arguments.
 *
 * Resolves the atom binary via `getAtomCommand`, sets up the required environment
 * (including `JAVA_HOME` from `ATOM_JAVA_HOME` if set), and spawns the process.
 * Logs diagnostic messages for common failure modes such as unsupported Java versions,
 * missing `astgen`, and JVM crashes.
 *
 * @param {string} src Path to the source directory or file to analyse
 * @param {string[]} args Arguments to pass to the atom command
 * @param {Object} extra_env Additional environment variables to merge into the process environment
 * @returns {boolean} `true` if atom executed successfully and the language is supported; `false` otherwise
 */
export declare function executeAtom(src: string, args: string[], extra_env?: Object): boolean;
/**
 * Execute the atom tool and report whether it ran and how it finished, so a
 * caller can tell a run that was refused before it started from one that ran
 * and failed.
 *
 * Same spawn and diagnostics as {@link executeAtom}.
 *
 * @param {string} src Path to the source directory or file to analyse
 * @param {string[]} args Arguments to pass to the atom command
 * @param {Object} extra_env Additional environment variables to merge into the process environment
 * @returns {{ran: boolean, ok: boolean}} `ran` is true when atom was started,
 *   so its exit status means something; `ok` is true when it finished with
 *   exit 0, was not stopped by the timeout, and supported the language. A run
 *   refused before it started (an unsafe Ruby path, a link at an output path)
 *   reports `{ ran: false, ok: false }`.
 */
export declare function executeAtomDetailed(src: string, args: string[], extra_env?: Object): {
    ran: boolean;
    ok: boolean;
};
/**
 * The numbered chunks atom wrote beside a reachables slices file.
 *
 * atom writes reachables at most 1000 flows per file: `<base>.json`, then
 * `<base>_1.json`, `<base>_2.json` and so on. Chunks are taken until the first
 * gap. A chunk older than the base file was left by an earlier run with more
 * flows (atom before 4.0.0 did not remove those), so it ends the sequence
 * instead of being merged. atom writes every chunk as a regular file with a
 * single name, so a symbolic or hard link ends the sequence as well: it would
 * have the flows of the file it names read once more for every link.
 *
 * @param {string} slicesFile Path of the base reachables slices file
 * @returns {string[]} Chunk file paths, in order
 */
export declare function reachablesChunkFiles(slicesFile: string): string[];
/**
 * The crypto records atom writes beside a reachables slices file.
 *
 * @param {string} slicesFile Path of the base reachables slices file
 * @returns {string|undefined} Path of the records file
 */
export declare function cryptoRecordsFile(slicesFile: string): string | undefined;
/**
 * Remove the numbered chunks and the crypto records beside a reachables slices
 * file, before atom writes a new set there, so nothing of an earlier run
 * survives next to it.
 *
 * @param {string} slicesFile Path of the base reachables slices file
 */
export declare function removeReachablesChunkFiles(slicesFile: string): void;
/**
 * Read an atom slices file, or warn and return `undefined` when it cannot be
 * parsed. A run stopped while writing (a timeout, a kill) can leave a
 * truncated file, and the evidence from the other slices is still worth
 * keeping.
 *
 * @param {string} slicesFile Path of the slices file
 * @param {string} sliceType Slice type, for the warning
 * @returns {*} The parsed slices, or `undefined`
 */
export declare function readSlicesFile(slicesFile: string, sliceType: string): any;
/**
 * Read a reachables slices file together with its chunks.
 *
 * Reading only the base file silently dropped every flow past the first
 * thousand. A chunk that cannot be parsed ends the sequence, keeping the flows
 * read before it.
 *
 * @param {string} slicesFile Path of the base reachables slices file
 * @returns {Object[]|Object|undefined} Every flow, in the base file's shape (an array, or an object with `reachables`)
 */
export declare function readReachablesSlices(slicesFile: string): Object[] | Object | undefined;
/**
 * Find the imported modules in the application with atom parsedeps command
 *
 * @param {string} src
 * @param {string} language
 * @param {string} methodology
 * @param {string} slicesFile
 * @param {Object} options CLI options
 * @returns List of imported modules
 */
export declare function findAppModules(src: string, language: string, methodology?: string, slicesFile?: string, options?: Object): any;
//# sourceMappingURL=atomUtils.d.ts.map