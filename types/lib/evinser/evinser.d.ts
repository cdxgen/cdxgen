import "../core/directoryOrder.js";
import "../ecosystems/preflight/index.js";
/**
 * Merges one analyzer run's metadata properties into the BOM's metadata
 * component. Analyzer metadata describes a single run, so when the input BOM
 * already carries facts from an earlier run (cdxgen --profile research, then
 * evinse), everything under the analyzer's own `cdx:<analyzer>:` prefix is
 * replaced. Replacing by exact name would keep facts the new run no longer
 * emits, such as a cdx:rusi:requestedBackend left from a fallback run.
 *
 * @param {Object} component Metadata component to update in place
 * @param {Object[]} metadataProperties Properties from the analyzer run
 */
export declare function mergeAnalyzerMetadataProperties(component: Object, metadataProperties?: Object[]): void;
/**
 * The project types of a run that an evidence analyzer can read, as the
 * language each one analyses in.
 *
 * The `universal` type and its container and manifest aliases (dockerfile,
 * kubernetes, tekton and the like) and the `os` group (os, macos, windows and
 * the like, which macos also carries in the swift group) describe the host or
 * the files a scan looks at, not a project language, so no analyzer reads
 * them and they are dropped. A type a dedicated analyzer serves (golem for
 * Go, rusi for Rust, kosi for Kotlin, dosai for .NET, the swift semantics
 * path) is kept as it is, because those analyzers dispatch on the alias
 * spellings and never hand them to atom.
 * Every other alias maps to the canonical atom language through
 * {@link atomLanguageForProjectType}, so `-t npm` analyses as `js` and
 * `-t gradle` as `java` instead of asking atom for a frontend it does not
 * have, and a type that maps to nothing (the index and cache scans, the
 * ecosystems no evidence analyzer reads) is dropped for the same reason.
 *
 * A comma-joined entry such as the `["npm,python"]` the CLI builds from
 * `-t npm,python` is split first, the way the project-type checks elsewhere
 * read a comma-joined list.
 *
 * @param {string|string[]|undefined} projectType Project types of the run, as
 * the CLI delivers them: an array, possibly with comma-joined entries
 * @returns {string[]|undefined} The languages left once those are removed, or
 * `undefined` when none is left, so the BOM decides the language
 */
export declare function evidenceProjectTypes(projectType: string | string[] | undefined): string[] | undefined;
/**
 * The evidence language of a `cdxgen --evidence` run that names no project
 * type.
 *
 * A directory with a Scala build takes the scalasem path. Otherwise the
 * generated BOM decides: the subject component counts one vote like every
 * dependency does, so a package with no lockfile and no dependencies still
 * names its language, Java when the BOM lists Maven packages, as before, and
 * else the language most of its packages belong to. A BOM with no package in
 * a language the evidence step analyses falls back to the build manifest at
 * the project root, and without one gives no language, so no analyzer runs
 * over sources it cannot read.
 *
 * @param {string} dirPath Project directory
 * @param {Object} [bomJson] The BOM generated for the directory
 * @param {Object} [options] CLI options, for the exclude patterns
 * @returns {string|undefined} Project type for the evidence phase
 */
export declare function defaultEvidenceLanguage(dirPath: string, bomJson?: Object, options?: Object): string | undefined;
/**
 * Build the options for the evinse phase (prepareDB, analyzeProject, and
 * createEvinseFile) from the cdxgen CLI options.
 *
 * This object used to be assembled inline in bin/cdxgen.js, which dropped
 * fields the analyzers read - most notably `exclude`, so every dosai and atom
 * run triggered by `--evidence` ignored the user's `--exclude` patterns. Keep
 * the wiring in one place so the forwarded fields stay testable.
 *
 * @param {Object} options CLI options
 * @param {Object} args Parsed CLI arguments; `args._[0]` is the source directory
 * @param {string} input Path of the BOM file the evinse phase enriches
 * @returns {Object} Options for prepareDB, analyzeProject, and createEvinseFile
 */
export declare function buildEvinseOptions(options: Object, args: Object, input: string): Object;
/**
 * Read the evinse input BOM as cdxgen's 1.x-shaped internal model. A
 * CycloneDX 2.0 document is converted with loadBomForAnalysis; a 1.x document
 * (or an internal model) is returned as is. When `options.inputBomJson` holds
 * a model converted earlier, a copy of it is returned instead of reading
 * `options.input` again, so prepareDB, analyzeProject and createEvinseFile
 * each get their own object, as they did when each parsed the file.
 *
 * @param {Object} options Evinse options with `input` and optional
 *   `inputBomJson`
 * @returns {{bomJson: Object, losses: Array<{pointer: string, reason: string}>}}
 *   The internal model and the losses of the 2.0 read (none when
 *   `inputBomJson` was given)
 */
export declare function loadEvinseInputBom(options: Object): {
    bomJson: Object;
    losses: Array<{
        pointer: string;
        reason: string;
    }>;
};
/**
 * Print the one-line notice for the losses of reading a 2.0 evinse input,
 * with the details in thoughtLog.
 *
 * @param {Array<{pointer: string, reason: string}>} losses Reader losses
 */
export declare function reportEvinseInputLosses(losses: Array<{
    pointer: string;
    reason: string;
}>): void;
/**
 * Function to create the db for the libraries referred in the sbom.
 *
 * @param {Object} options Command line options
 */
export declare function prepareDB(options: Object): Promise<{
    sequelize: {
        close: () => boolean;
    };
    Namespaces: Object;
    Usages: Object;
    DataFlows: Object;
} | undefined>;
/**
 * Read the jar namespace map cdxgen writes next to the BOM it generates
 * (`<bom>.map`). The map for the BOM passed as `--input` is preferred; a
 * `bom.json.map` in the project directory is the fallback.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object} [options] CLI options, for `input`
 * @returns {Object|undefined} The mapping, when a non-empty one exists.
 */
export declare function readNamespaceMap(dirPath: string, options?: Object): Object | undefined;
/**
 * Collect Maven jar namespace mappings for the purls found in the SBOM.
 *
 * If cdxgen left a namespace map next to the BOM (see {@link readNamespaceMap})
 * it is reused; otherwise the maven command is invoked to collect the jar
 * dependencies. Each
 * resolved purl is recorded in the `purlsJars` map and persisted in the
 * `Namespaces` model.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object<string, string>} purlsJars Map populated with purl -> jar file path. A jar
 *   Maven copied is read from a temporary directory, so it has no path here.
 * @param {Object} Namespaces Sequelize-like Namespaces model used to persist pom and namespaces
 * @param {object} options CLI options
 * @param {Object[]} [components] Components of the SBOM. The jars of those Maven could not
 *   copy are read from the local repository.
 * @returns {Promise<void>}
 */
export declare function catalogMavenDeps(dirPath: string, purlsJars: Record<string, string>, Namespaces: Object, options?: object, components?: Object[]): Promise<void>;
/**
 * Collect Gradle cache jar namespace mappings for the purls found in the SBOM.
 *
 * Invokes the gradle command to collect all jars (including from the cache) and
 * records each resolved purl in the `purlsJars` map and the `Namespaces` model.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object<string, string>} purlsJars Map populated with purl -> jar file path
 * @param {Object} Namespaces Sequelize-like Namespaces model used to persist pom and namespaces
 * @returns {Promise<void>}
 */
export declare function catalogGradleDeps(dirPath: string, purlsJars: Record<string, string>, Namespaces: Object, options?: {}): Promise<void>;
/**
 * Generate a usage slice for the given purl and persist it in the Usages model.
 *
 * Delegates to {@link createSlice} to produce the slice file, then stores the
 * file contents in the `Usages` model keyed by purl. Any temporary directory
 * created under the cdxgen temp root is cleaned up afterwards.
 *
 * @param {string} purl Package URL to slice
 * @param {Object<string, string>} purlsJars Map of purl -> jar/file path
 * @param {Object} Usages Sequelize-like Usages model used to persist slice data
 * @param {object} options CLI options
 * @returns {Promise<Object|undefined>} The created or found Usages record
 */
export declare function createAndStoreSlice(purl: string, purlsJars: Record<string, string>, Usages: Object, options?: object): Promise<Object | undefined>;
/**
 * Name the option a slice type reads its output path from.
 *
 * The CLI flags are hyphenated (`--data-flow-slices-file`) and yargs hands them
 * over camel-cased, so a slice type containing a hyphen cannot be turned into
 * its option name by concatenation alone.
 *
 * @param {string} sliceType Slice type such as `usages` or `data-flow`
 * @returns {string} Matching option name
 */
export declare function sliceFileOption(sliceType: string): string;
/**
 * Run atom/sourcekitten/dosai to produce a usage or data-flow slice file for a purl or language.
 *
 * Accepts either a package url (resolved to a language via {@link purlToLanguage})
 * or an explicit language string. The chosen language is normalised to the
 * canonical atom language name and the requested slice type (`usages`,
 * `data-flow`, `reachables`, or `semantics`) is generated into a temporary
 * directory.
 *
 * @param {string|string[]} purlOrLanguages Package URL or language name (or array whose first entry is used)
 * @param {string} filePath Path to the source file, jar, or project directory to slice
 * @param {string} [sliceType="usages"] Slice type: `usages`, `data-flow`, `reachables`, or `semantics`
 * @param {object} [options={}] CLI options controlling slice generation
 * @returns {Promise<Object>} Result map with `slicesFile`, `callsitesSlicesFile`, `atomFile`, `openapiSpecFile`, `semanticsSlicesFile`, `tempDir`, and `tempDirOwned`
 */
export declare function createSlice(purlOrLanguages: string | string[], filePath: string, sliceType?: string, options?: object): Promise<Object>;
/**
 * Map a package URL type to an analysis language (java, python, js, …).
 *
 * @param {string} purl Package URL to inspect
 * @param {string} [filePath] Optional file path used to distinguish jar vs java for maven purls
 * @returns {string|undefined} Resolved language name or `undefined` when the purl type is unsupported
 */
export declare function purlToLanguage(purl: string, filePath?: string): string | undefined;
/**
 * Seed purl-location and import maps from SBOM component evidence.
 *
 * Walks the supplied components reading `internal:ImportedModules` (or
 * `internal:Namespaces` for php/ruby, plus the `internal:ImportedSymbols` the
 * C/C++ collector records) and `evidence.occurrences` properties to construct
 * lookup maps used during slice analysis. An occurrence that carries `offset`
 * or `symbol` seeds those too, so a re-run over a previous evinse output keys
 * and annotates the same use sites the fresh slice adds.
 * The names PHP components declare are indexed under the returned imports map
 * (see `phpNames.js`).
 *
 * @param {Object[]} components CycloneDX components from the input SBOM
 * @param {string} language Application language used to select the import property name
 * @returns {{ purlLocationMap: Object<string, Set>, purlImportsMap: Object<string, string[]>, purlSymbolMap: Object<string, Object<string, string>> }} Seeded purl location, import and symbol maps
 */
export declare function initFromSbom(components: Object[], language: string): {
    purlLocationMap: Record<string, Set<any>>;
    purlImportsMap: Record<string, string[]>;
    purlSymbolMap: Record<string, Record<string, string>>;
};
/**
 * Load a semantics slices file for reuse when it belongs to this project.
 *
 * `--semantics-slices-file` defaults to `semantics.slices.json` in the working
 * directory, which is shared by every project scanned from there and also
 * receives the reports of other analyzers (dosai, rusi, golem). A file is
 * only reused when its shape matches the language. Swift slices must also
 * describe the same project directory and must not predate the input SBOM:
 * `cdxgen --evidence` writes a fresh SBOM before evinse runs, so an older
 * slice was made from an earlier state of the sources and is regenerated.
 * Scala reports are handled by the scalasem analyzer, which applies its own
 * rules.
 *
 * @param {string} language Project language
 * @param {string} slicesFile Candidate semantics slices file
 * @param {string} bomFile Input SBOM
 * @param {string} dirPath Project directory
 * @returns {undefined|Object} Parsed slice when it can be reused
 */
export declare function loadReusableSemanticsSlice(language: string, slicesFile: string, bomFile: string, dirPath: string): undefined | Object;
/**
 * Merge service definitions into a services map: endpoints join, and a
 * property another source already carries is not added again, whatever the
 * case of an HTTP method.
 *
 * @param {Object} target Services map that receives the definitions.
 * @param {Object} source Services map to merge in.
 * @returns {Object} The target map.
 */
export declare function mergeServiceDefinitions(target: Object, source: Object): Object;
/**
 * Collect the services of a Go project for the golem evidence path (#4498).
 *
 * Two sources are kept and merged by service name, the way the Scala path
 * merges a user-provided spec into its report's services. They roll services
 * up differently — golem per server, OpenAPI per path and method — so a
 * route both name appears under both entries:
 *
 * - the golem report itself, whose `services[]` section rolls the registered
 *   routes up per server (a gin engine, a net/http listener) with methods and
 *   frameworks, and the outbound hosts it calls into `kind: "external"`
 *   services flagged as trust-boundary crossings;
 * - an OpenAPI document, either the one `--openapi-spec-file` names or the
 *   `openapi.json` an earlier `atom-tools convert -t go` left in the repo,
 *   which is reused when present so `golem`/`atom-tools` and `cdxgen` can be
 *   run as separate steps.
 *
 * @param {object|null|undefined} golemReport Parsed golem analysis report,
 *   when one was produced; a missing or `null` report adds no services.
 * @param {string} dirPath Project directory the report was produced from.
 * @param {Object} options Command line options.
 * @param {Object} [servicesMap={}] Service map to populate.
 * @returns {Object} The service map
 */
export declare function collectGoServices(golemReport: object | null | undefined, dirPath: string, options?: Object, servicesMap?: Object): Object;
/**
 * Writes the combined SARIF 2.1.0 document of a run's memory-safety findings
 * when `--memory-safety-sarif` named a path. A run whose tools produced no
 * findings still writes the document, with no runs in it, so a consumer of
 * the file can rely on it existing. A relative path resolves against the
 * working directory, like `-o` and the other outputs of the same command,
 * never against the scanned project directory.
 *
 * @param {Object} options Command line options
 * @param {Object<string, {findings: Array<object>, srcRoot: string}>|undefined} memorySafety
 *   The findings artefacts of the analyzers that ran
 */
export declare function writeMemorySafetySarifFile(options: Object, memorySafety: Record<string, {
    findings: Array<object>;
    srcRoot: string;
}> | undefined): void;
/**
 * Function to analyze the project
 *
 * @param {Object} dbObjMap DB and model instances
 * @param {Object} options Command line options
 */
export declare function analyzeProject(dbObjMap: Object, options: Object): Promise<Object | {
    purlLocationMap: Record<string, any[]>;
    dataFlowFrames: Record<string, any[]>;
    componentPropertiesMap: Record<string, object[]>;
    metadataProperties: object[];
    cryptoComponents: object[];
    cryptoGeneratePurls: Record<string, boolean>;
    memorySafety: {
        golem: {
            findings: Array<object>;
            srcRoot: string | undefined;
        } | undefined;
        rusi?: undefined;
        kosi?: undefined;
    };
    servicesMap: any;
    userDefinedTypesMap: {};
    purlSymbolMap: Record<string, Record<string, string>>;
    workspaceComponent?: undefined;
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    callsitesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    gemNamesFrom?: undefined;
    clearedOccurrencePurls?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    aiComponents?: undefined;
    openapiSpecFile?: undefined;
    jsCryptoSlices?: undefined;
    atomFailures?: undefined;
} | {
    purlLocationMap: Record<string, Set<any>>;
    servicesMap: any;
    dataFlowFrames: {};
    userDefinedTypesMap: {};
    purlSymbolMap: Record<string, Record<string, string>>;
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    memorySafety?: undefined;
    workspaceComponent?: undefined;
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    callsitesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    gemNamesFrom?: undefined;
    clearedOccurrencePurls?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    cryptoComponents?: undefined;
    aiComponents?: undefined;
    cryptoGeneratePurls?: undefined;
    openapiSpecFile?: undefined;
    jsCryptoSlices?: undefined;
    atomFailures?: undefined;
} | {
    purlLocationMap: any;
    dataFlowFrames: any;
    componentPropertiesMap: any;
    metadataProperties: any;
    cryptoComponents: any;
    cryptoGeneratePurls: any;
    memorySafety: {
        golem?: undefined;
        rusi: {
            findings: Array<object>;
            srcRoot: string | undefined;
        } | undefined;
        kosi?: undefined;
    };
    servicesMap: any;
    userDefinedTypesMap: {};
    purlSymbolMap: Record<string, Record<string, string>>;
    workspaceComponent?: undefined;
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    callsitesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    gemNamesFrom?: undefined;
    clearedOccurrencePurls?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    aiComponents?: undefined;
    openapiSpecFile?: undefined;
    jsCryptoSlices?: undefined;
    atomFailures?: undefined;
} | {
    purlLocationMap: any;
    dataFlowFrames: any;
    componentPropertiesMap: any;
    metadataProperties: any;
    cryptoComponents: any;
    cryptoGeneratePurls: any;
    memorySafety: {
        golem?: undefined;
        rusi?: undefined;
        kosi: {
            findings: Array<object>;
            srcRoot: string | undefined;
        } | undefined;
    };
    servicesMap: any;
    userDefinedTypesMap: {};
    workspaceComponent: Object | undefined;
    purlSymbolMap: Record<string, Record<string, string>>;
    atomFile?: undefined;
    usagesSlicesFile?: undefined;
    callsitesSlicesFile?: undefined;
    dataFlowSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    semanticsSlicesFile?: undefined;
    gemNamesFrom?: undefined;
    clearedOccurrencePurls?: undefined;
    tempDir?: undefined;
    tempDirOwned?: undefined;
    aiComponents?: undefined;
    openapiSpecFile?: undefined;
    jsCryptoSlices?: undefined;
    atomFailures?: undefined;
} | {
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    memorySafety?: undefined;
    workspaceComponent?: undefined;
    usagesSlicesFile: any;
    dataFlowSlicesFile: any;
    semanticsSlicesFile: string | undefined;
    purlLocationMap: Record<string, Set<any>>;
    servicesMap: any;
    dataFlowFrames: {};
    tempDir: any;
    tempDirOwned: any;
    userDefinedTypesMap: {};
    cryptoComponents: any[];
    aiComponents: any[];
    cryptoGeneratePurls: {};
    purlSymbolMap: Record<string, Record<string, string>>;
    atomFile?: undefined;
    callsitesSlicesFile?: undefined;
    reachablesSlicesFile?: undefined;
    gemNamesFrom?: undefined;
    clearedOccurrencePurls?: undefined;
    openapiSpecFile?: undefined;
    jsCryptoSlices?: undefined;
    atomFailures?: undefined;
} | {
    componentPropertiesMap?: undefined;
    metadataProperties?: undefined;
    memorySafety?: undefined;
    workspaceComponent?: undefined;
    atomFile: any;
    usagesSlicesFile: any;
    callsitesSlicesFile: any;
    dataFlowSlicesFile: any;
    reachablesSlicesFile: any;
    semanticsSlicesFile: any;
    purlLocationMap: Record<string, Set<any>>;
    purlSymbolMap: Record<string, Record<string, string>>;
    gemNamesFrom: {};
    clearedOccurrencePurls: Set<any>;
    servicesMap: any;
    dataFlowFrames: {};
    tempDir: any;
    tempDirOwned: any;
    userDefinedTypesMap: {};
    cryptoComponents: any[];
    aiComponents: any;
    cryptoGeneratePurls: {};
    openapiSpecFile: any;
    jsCryptoSlices: {
        reachables: object | undefined;
        usageSlice: object | undefined;
        callsitesSlice: any;
        base: any;
    } | undefined;
    atomFailures: any;
}>;
/**
 * Attribute the include slices of a C/C++ usages report to the BOM
 * components that provide the files they resolved to: each header's imported
 * symbols (the functions the including file calls that it declares), and the
 * include directive's location. Reports from atom releases that do not name
 * the resolved file attribute nothing.
 *
 * @param {Object} usageSlice Parsed usages report
 * @param {Object[]} components Components of the input BOM
 * @param {string} dirPath Source directory
 * @param {Object} options CLI options
 * @returns {{symbols: Map<string, Set<string>>, locations: Map<string, Set<string>>}}
 *   Imported symbols and include locations (`file#line`) by purl
 */
export declare function attributeCIncludes(usageSlice: Object, components: Object[], dirPath: string, options?: Object): {
    symbols: Map<string, Set<string>>;
    locations: Map<string, Set<string>>;
};
/**
 * Seed the C/C++ imports from the include slices of a usages report (see
 * `attributeCIncludes`).
 *
 * @param {Object} usageSlice Parsed usages report
 * @param {Object[]} components Components of the input BOM
 * @param {string} dirPath Source directory
 * @param {Object} purlImportsMap Imports by purl, extended in place
 * @param {Object} options CLI options
 * @returns {Object} purlImportsMap
 */
export declare function seedCImportsFromIncludes(usageSlice: Object, components: Object[], dirPath: string, purlImportsMap?: Object, options?: Object): Object;
/**
 * Parse atom object slices into usages, user-defined types, services, and purl-location evidence.
 *
 * Iterates over the `objectSlices` and `userDefinedTypes` of an atom usage slice,
 * delegating to {@link parseSliceUsages} to record purl locations and imports.
 * Services are detected first from an OpenAPI spec (when present) and then from
 * usage slices or user-defined types as fallbacks.
 *
 * @param {string} language Application language
 * @param {Object} usageSlice Parsed atom usage slice object
 * @param {Object} dbObjMap DB models handle containing Namespaces and Usages models
 * @param {Object} [servicesMap={}] Map populated with detected service definitions
 * @param {Object<string, Set>} [purlLocationMap={}] Map populated with purl -> source locations
 * @param {Object<string, string[]>} [purlImportsMap={}] Map populated with purl -> imported modules
 * @param {string} [openapiSpecFile=undefined] Optional path to an OpenAPI spec used for service detection
 * @returns {Promise<Object>} Map with `purlLocationMap`, `servicesMap`, and `userDefinedTypesMap`
 */
export declare function parseObjectSlices(language: string, usageSlice: Object, dbObjMap: Object, servicesMap?: Object, purlLocationMap?: Record<string, Set<any>>, purlImportsMap?: Record<string, string[]>, openapiSpecFile?: string, classResolver?: undefined): Promise<Object>;
/**
 * The implementation of this function is based on the logic proposed in the atom slices specification
 * https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#use
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Array} slice Usages array for each objectSlice
 * @param {Object} dbObjMap DB Models
 * @param {Object} purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 * @param {Function} [classResolver] composer class file lookup for php
 * @returns
 */
export declare function parseSliceUsages(language: string, userDefinedTypesMap: Object, slice: any[], dbObjMap: Object, purlLocationMap: Object, purlImportsMap: Object, classResolver?: Function): Promise<void>;
/**
 * Method to parse semantic slice data. Currently supported for swift and scala languages.
 *
 * Swift slices created by cdxgen record, for every indexed source file, the
 * lines that reference each dependency module (`moduleReferences`); the module
 * of a reference is the declaring module recovered from the compiler-resolved
 * USR. Components are mapped to their package's modules through the
 * `packages` slice, so every occurrence is backed by a resolved reference.
 * Slices without `moduleReferences` (created by older cdxgen versions) fall
 * back to matching symbol names.
 *
 * A slice keys its files by their absolute path on the host that created it.
 * Occurrences name them relative to the project directory, like every other
 * evidence source, so that no path of the scanning machine reaches the BOM.
 *
 * @param {String} language Project language.
 * @param {Array} components Components from the input SBOM
 * @param {Object} semanticsSlice Semantic slice data
 * @param {String} [projectPath] Project directory, for slices that do not record their `projectPath`
 * @returns {Object} Parsed metadata
 */
export declare function parseSemanticSlices(_language: any, components: any[], semanticsSlice: Object, projectPath?: string): Object;
/**
 * Decide whether a type name should be ignored during slice analysis.
 *
 * Returns `true` for placeholder/builtin/unresolved names and for language
 * specific primitives and JDK/runtime packages. User-defined types recorded in
 * `userDefinedTypesMap` are also considered filterable.
 *
 * @param {string} language Application language
 * @param {Object<string, boolean>} userDefinedTypesMap Known user-defined type names
 * @param {string} typeFullName Full type name to test
 * @returns {boolean} `true` when the type should be filtered out
 */
export declare function isFilterableType(language: string, userDefinedTypesMap: Record<string, boolean>, typeFullName: string): boolean;
/**
 * Extract service and endpoint definitions from an OpenAPI spec file.
 *
 * Parses the JSON spec and, for every operation under `paths`, records a
 * service entry keyed by the URL pattern and HTTP method into `servicesMap`.
 * Only the operation fields of a path item are read, so a spec yields at most
 * one service per path and method however many other keys a path item has.
 *
 * @param {string} _language Application language (unused; reserved for future use)
 * @param {string} openapiSpecFile Path to the OpenAPI JSON spec file
 * @param {Object} servicesMap Map populated with detected services
 * @returns {void}
 */
export declare function detectServicesFromOpenAPI(_language: string, openapiSpecFile: string, servicesMap: Object): void;
export declare function detectServicesFromUsages(language: any, slice: any, servicesMap?: {}): never[] | undefined;
/**
 * Method to detect services from user defined types in the usage slice
 *
 * @param {string} language Application language
 * @param {Array} userDefinedTypes User defined types
 * @param {Object} servicesMap Existing service map
 */
export declare function detectServicesFromUDT(language: string, userDefinedTypes: any[], servicesMap: Object): void;
/**
 * Derive a service name from a slice's fullName or file name.
 *
 * Uses the portion of `slice.fullName` before the first `:` (dots replaced with
 * hyphens), falling back to the file basename. A `-service` suffix is appended
 * when not already present.
 *
 * @param {string} _language Application language (unused; reserved for future use)
 * @param {Object} slice Object slice containing `fullName` and/or `fileName`
 * @returns {string} Constructed service name
 */
export declare function constructServiceName(_language: string, slice: Object): string;
/**
 * Extract HTTP endpoint paths from source code annotations for a given language.
 *
 * Examines the supplied code snippet for framework-specific routing annotations
 * (e.g. Spring `@*Mapping`, Express `app.`/`route`, Rails route verbs) and
 * returns the matched endpoint path strings.
 *
 * @param {string} language Application language such as `java`, `js`, or `ruby`
 * @param {string} code Source code snippet to inspect
 * @returns {string[]|undefined} Array of endpoint paths or `undefined` when none are found
 */
export declare function extractEndpoints(language: string, code: string): string[] | undefined;
/**
 * Key naming the package a purl refers to, independent of its version,
 * qualifiers and subpath. Namespace and name are the decoded purl segments,
 * so an encoded scope (`%40angular/common`) keys like a plain one.
 *
 * @param {string} purl Purl string
 * @returns {string|undefined} `type/namespace/name`, or undefined for a non-purl
 */
export declare function versionlessPurlKey(purl: string): string | undefined;
/**
 * Index the data-flow frames recorded under versionless flow purls by
 * {@link versionlessPurlKey}. A flow purl without a version attaches to every
 * BOM component of the same package name, whatever its version (maintainer
 * decision, 2026-10-27); chen leaves the version off exactly when it cannot
 * pick one between apps that pin the package differently.
 *
 * @param {Object} dataFlowFrames Frames keyed by flow purl
 * @returns {Object} Frames keyed by versionless purl key
 */
export declare function indexVersionlessPurls(dataFlowFrames: Object): Object;
/**
 * Index the crypto generate pools recorded under versionless flow purls by
 * {@link versionlessPurlKey}, the crypto counterpart of
 * {@link indexVersionlessPurls}.
 *
 * @param {Object} cryptoGeneratePurls Algorithm bom-refs keyed by flow purl
 * @returns {Object} Algorithm bom-ref sets keyed by versionless purl key
 */
export declare function indexVersionlessCrypto(cryptoGeneratePurls: Object): Object;
/**
 * Method to create the SBOM with evidence file called evinse file.
 *
 * @param {Object} sliceArtefacts Various artefacts from the slice operation
 * @param {Object} options Command line options. With `returnInternalModel`,
 *   a CycloneDX 2.0 run returns the 1.x-shaped internal model instead of the
 *   rendered document; the file written is the rendered document either way.
 * @returns {Promise<Object>} The BOM written to the output file, or its
 *   internal model when `returnInternalModel` is set
 */
export declare function createEvinseFile(sliceArtefacts: Object, options: Object): Promise<Object>;
/**
 * The sensitive-data classifications a data-flow slice tags, per file
 * (#5004). Chen's PII pass tags `sensitive-data`, `pii-*`, `phi-*` and
 * `pci-*`; the JVM front ends run it today (AppThreat/atom#445 extends it),
 * and the consumer here is ready for every frontend that tags.
 *
 * @param {Object} dataFlowSlice Data flow slice object from atom
 * @returns {Map<string, Set<string>>} File to classifications
 */
export declare function collectSensitiveDataClassifications(dataFlowSlice: Object): Map<string, Set<string>>;
/**
 * Attaches sensitive-data classifications to the services detected in the
 * files that carry them (#5004), as `services[].data[]` entries. A service
 * with no tagged file gains nothing: a non-sensitive payload produces no
 * entry. Matching is by the service's detection file (exact or
 * whole-suffix path), with a basename fallback only when that basename is
 * unique across the slice.
 *
 * @param {Object} servicesMap Internal service definitions
 * @param {Map<string, Set<string>>} byFile Output of collectSensitiveDataClassifications
 * @returns {Object} The same servicesMap
 */
export declare function attachSensitiveDataClassifications(servicesMap: Object, byFile: Map<string, Set<string>>): Object;
/**
 * Method to convert dataflow slice into usable callstack frames
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Object} dataFlowSlice Data flow slice object from atom
 * @param {Object} dbObjMap DB models
 * @param {Object} _purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 */
export declare function collectDataFlowFrames(language: string, userDefinedTypesMap: Object, dataFlowSlice: Object, dbObjMap: Object, _purlLocationMap: Object, purlImportsMap: Object, classResolver: any): Promise<{}>;
/**
 * Method to convert reachable slice into usable callstack frames and crypto components
 *
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} _language Application language
 * @param {Object} reachablesSlice Reachables slice object from atom
 */
export declare function collectReachableFrames(_language: string, reachablesSlice: Object): {
    dataFlowFrames: {};
    cryptoComponents: any[];
    cryptoEntryFunctions: Map<any, any>;
    cryptoGeneratePurls: {};
};
/**
 * Reduce a list of stacks to the few framePicker can still pick from when it
 * is later given them after other stacks: the best ranked one, and as many
 * more as a synthesized stack needs for its frames. framePicker() of any
 * stacks followed by the result picks what it picks when given all of
 * dfFrames after them, so stacks that many components share are ranked once
 * instead of once per component.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns {Array[]} Ranked stacks, at most MAX_SYNTHESIZED_FRAMES of them,
 *   or the first stack when none is usable
 */
export declare function framePickerCandidates(dfFrames: any[]): any[][];
/**
 * Method to pick a callstack frame as an evidence. This method is required since CycloneDX 1.5 accepts only a single frame as evidence.
 * A stack keeps at most MAX_STACK_FRAMES distinct frames, from the head of
 * the flow.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns
 */
export declare function framePicker(dfFrames: any[]): any[] | undefined;
/**
 * Method to simplify types. For example, arrays ending with [] could be simplified.
 *
 * @param {string} typeFullName Full name of the type to simplify
 * @returns Simplified type string
 */
export declare function simplifyType(typeFullName: string): string;
/**
 * Reduce a full type signature to its enclosing class type for a given language.
 *
 * Strips method, call, and member qualifiers from the signature using language
 * specific rules (e.g. java method selectors, javascript `::`/`new`/`await`,
 * python module/body suffixes) and returns the simplified class type via
 * {@link simplifyType}.
 *
 * @param {string} language Application language
 * @param {string} typeFullName Full type signature to reduce
 * @returns {string|undefined} Enclosing class type or `undefined` when it cannot be resolved
 */
export declare function getClassTypeFromSignature(language: string, typeFullName: string): string | undefined;
/**
 * npm package name of a JavaScript module specifier: `@scope/pkg/sub` -> `@scope/pkg`,
 * `lodash/fp` -> `lodash`. Node.js builtins (`node:fs`, `fs`) are not packages.
 *
 * @param {string} module module specifier
 * @returns {string|undefined} package name
 */
export declare function jsPackageOfModule(module: string): string | undefined;
/**
 * Attribute a JavaScript usage's module-qualified entries to the packages providing them.
 *
 * Each call entry with a `module` is a use of that module's package at the call's line. When
 * the slice's object is an import binding (defined by a require/import naming the module),
 * every call the object takes part in is a use of that package too.
 *
 * @param {Object} ausage usage entry of an object slice
 * @param {string} fileName file of the slice
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of `file#line`
 */
export declare function attributeJsModules(ausage: Object, fileName: string, purlImportsMap: Object, purlLocationMap: Object): void;
/**
 * Attribute a callsites slice's records to the packages providing their modules.
 *
 * Each record of `{"callsites": [...]}` (atom `callsites` command) is one external use site
 * carrying its own file, line and column; the record is an occurrence of every purl whose
 * package matches the record's module. A record with a column (0 or more; atom writes -1 for
 * none) is keyed `file:line:col`, so two use sites on one line are two occurrences, and its
 * occurrence carries the column as `offset` and `module` joined with `path` by `.` as
 * `symbol`. A record without a column keys the line (`file#line`) and its occurrence carries
 * the `symbol` alone; a record without a `path` leaves the symbol at the bare `module`.
 *
 * @param {Object} callsitesSlice callsites slice with a `callsites` array
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of occurrence keys
 * @param {Object} [purlSymbolMap] purl -> occurrence key -> symbol, filled in place
 */
export declare function attributeJsCallsites(callsitesSlice: Object, purlImportsMap: Object, purlLocationMap: Object, purlSymbolMap?: Object): void;
/**
 * Attribute a callsites slice's records to the components providing their
 * modules.
 *
 * atom writes callsites for every language it reads, so evinse reads the slice
 * for every language, too. Each record of `{"callsites": [...]}` is one
 * external use site carrying its own file, line and column; a record is an
 * occurrence of every purl attributed to it. The attribution order is the
 * record's `purl` when it names a component of the BOM (atom fills it where
 * it is unambiguous), then the ecosystem rule, then, for a `builtin` record,
 * the BOM's single runtime or standard-library component. A record nothing
 * attributes is counted but produces no occurrence.
 *
 * The ecosystem rules: npm through the package of the module specifier
 * (`jsPackageOfModule`, every purl of the package); pypi, composer and gem
 * through the import or namespace claims of the input BOM's components, by
 * longest prefix; maven through the namespaces the evidence database holds
 * for the BOM's jars; C and C++ through the include resolver. A gem without
 * collected names is matched by its own name (see `rubyNames.js`), and a
 * `builtin` Ruby record goes to the gem that replaces the library it names,
 * such as `date` or `json`, when the BOM lists one. JavaScript keeps
 * `attributeJsCallsites` and its own version resolution, since atom leaves the
 * purl out for npm packages installed in several versions.
 *
 * @param {Object} callsitesSlice callsites slice with a `callsites` array
 * @param {string} language Application language
 * @param {Object[]} components Components of the input BOM
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of occurrence keys
 * @param {Object} purlSymbolMap purl -> occurrence key -> symbol, filled in place
 * @param {Object} dbObjMap DB models handle, for the maven namespaces
 * @param {string} dirPath Project directory
 * @param {Object} options CLI options
 * @param {Object} [ruby] For Ruby: `userDefinedTypesMap`, the types the sources
 *   declare, and `gemNamesFrom`, purl -> Set of the sources of the constant
 *   names its records were matched by, filled in place
 * @returns {Promise<Object>} Counts of the records attributed by each rule
 */
export declare function attributeCallsites(callsitesSlice: Object, language: string, components: Object[], purlImportsMap: Object, purlLocationMap: Object, purlSymbolMap: Object, dbObjMap: Object, dirPath: string, options?: Object, { userDefinedTypesMap, gemNamesFrom }?: Object): Promise<Object>;
/**
 * Point the slice file options of a temporary scan at a directory the run
 * owns.
 *
 * A scan of a temporary clone or an extracted artifact deletes that
 * directory when the run ends, so slices written next to the output file
 * (the atom file among them, at about 10 MB the heaviest) would survive
 * the tree they describe or be written into a directory the operator
 * never asked to see filled. The options the operator did not name are
 * redirected into the owned directory; the ones named explicitly, such as
 * --usages-slices-file, are honored where the operator put them.
 *
 * Does nothing unless the caller marked the scan directory as temporary
 * with options.scanPathIsTemporary and created an owned directory.
 *
 * @param {Object} options CLI or request options, mutated in place
 * @param {string|undefined} evidenceDirOwned Directory the run owns under the temp root
 * @returns {string[]} The option names the call redirected
 */
export declare function redirectEvidenceOutputForTemporaryScan(options: Object, evidenceDirOwned: string | undefined): string[];
/**
 * The evidence phase of a BOM run: slice the scanned sources with atom and
 * the dedicated analyzers, and fold the collected evidence back into the BOM.
 *
 * The CLI and the server run this same phase, so a request with
 * `includeCrypto` or the research profile answers with the crypto evidence
 * the CLI produces, and a failed atom run is reported the same way in both.
 * The phase runs after `postProcess` and mutates `bomNSData` in place:
 * `internalBomJson` when the BOM carries one, else `bomJson`.
 *
 * A caller that has no output file of its own (the server) gets one in a
 * request-scoped directory of the cdxgen temp root, because
 * `createEvinseFile` writes the enriched BOM to a path even when the response
 * is built in memory, and the slice artefacts are named after the language
 * beside it.
 *
 * @param {Object} bomNSData BOM data returned by `createBom`
 * @param {Object} options CLI or request options with `evidence` or `includeCrypto` on
 * @param {Object} args Parsed arguments; only `args._` is read and replaced with `[srcDir]`
 * @param {string} srcDir Directory the evidence analysis works on
 * @param {string} [cycloneDxInputPath] Path the internal BOM model may be written to; a temp path is used when absent
 * @returns {Promise<Object>} The same `bomNSData`, with the evidence folded in
 */
export declare function runEvidenceAnalysisPhase(bomNSData: Object, options: Object, args: Object, srcDir: string, cycloneDxInputPath?: string): Promise<Object>;
//# sourceMappingURL=evinser.d.ts.map