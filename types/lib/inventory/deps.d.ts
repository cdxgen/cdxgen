/**
 * Whether a jar holds sources or javadoc rather than classes.
 *
 * @param {string} jarName Jar file name.
 * @returns {boolean}
 */
export declare function isDocumentationJar(jarName: string): boolean;
/**
 * The Maven option that keeps a run going after a module fails. Nothing is
 * added when the user or the project already names a fail mode.
 *
 * `--fail-never` also runs the modules that depend on the failed one, but
 * Maven then exits with 0 and only its output tells of the failure. When that
 * output goes to a log file, `--fail-at-end` is used, which keeps the exit
 * code.
 *
 * @param {string} projectDir Directory Maven starts in
 * @param {string} [mode] Wanted option, `-fn` or `-fae`
 * @returns {string[]} Arguments to add
 */
export declare function mavenFailModeArgs(projectDir: string, mode?: string): string[];
/**
 * How a Maven run ended that was started with {@link mavenFailModeArgs}.
 *
 * With `--fail-never` an exit code of 0 proves nothing, so the output must
 * show a success: Maven, its wrapper and mvnd print BUILD SUCCESS, and a quiet
 * run prints no error. A run that shows neither is `unproven`.
 *
 * @param {Object} result Result of the spawned Maven
 * @param {string} projectDir Directory Maven started in
 * @returns {"complete"|"failed"|"unproven"}
 */
export declare function mavenRunState(result: Object, projectDir: string): "complete" | "failed" | "unproven";
/**
 * Report that Maven did not copy the dependencies of every module.
 *
 * @param {string} basePath Path to the maven project
 * @param {string} found How many jars were read, such as "3 of 4"
 * @returns {void}
 */
export declare function reportIncompleteMavenCopy(basePath: string, found: string): void;
/**
 * Collect maven dependencies
 *
 * Maven resolves a module of the project from the local repository unless the
 * module was packaged in the same run, so in a project that was not installed
 * the copy fails for each module that depends on another one. The run goes on
 * after such a failure: Maven still downloads the other dependencies of the
 * failed module, and {@link collectMavenRepositoryJars} reads them from the
 * local repository. Packaging or compiling the modules first would let Maven
 * copy more by itself, but it runs the project's own build steps and writes to
 * the project directory.
 *
 * @param {string} mavenCmd Maven command to use
 * @param {string} basePath Path to the maven project. Without it Maven is not
 *   run, and only the local repository is read when includeCacheDir is set.
 * @param {boolean} cleanup Remove temporary directories
 * @param {boolean} includeCacheDir Include maven and gradle cache directories
 * @param {Object} [outcome] Receives `incomplete: true` unless Maven is known
 *   to have copied the dependencies of every module, and `rateLimited: true` when its
 *   repository refused further requests. A caller that passes it reports the
 *   loss itself, once it knows what else was found.
 */
export declare function collectMvnDependencies(mavenCmd: string, basePath: string, cleanup?: boolean, includeCacheDir?: boolean, outcome?: Object): Promise<{}>;
/**
 * Read the jars of resolved packages from the user's own caches. Only the jar
 * of each package is read; the rest of a cache is never walked.
 *
 * @param {Object[]} pkgList Packages with purl, group, name and version
 * @param {Object} known Jar namespace mapping already collected. Packages it
 *   covers are skipped.
 * @param {Function} locateJar Returns the path of a package's jar, or nothing
 * @returns {Promise<Object>} Jar namespace mapping keyed by package purl
 */
export declare function collectComponentJars(pkgList: Object[], known: Object, locateJar: Function): Promise<Object>;
/**
 * Read the jars of Maven components that a run of
 * {@link collectMvnDependencies} did not copy, from the local repository Maven
 * downloaded them to.
 *
 * @param {Object[]} components Components of the BOM
 * @param {Object} [known] Jar namespace mapping already collected
 * @param {Object} [opts]
 * @param {string} [opts.projectDir] Project directory, for `.mvn/maven.config`
 * @returns {Promise<Object>} Jar namespace mapping keyed by component purl
 */
export declare function collectMavenRepositoryJars(components: Object[], known?: Object, { projectDir }?: {
    projectDir?: string;
}): Promise<Object>;
/**
 * Count the libraries whose jar was read, among those that have one. The
 * modules of the project are not libraries: they have no jar before the
 * project is built.
 *
 * @param {Object[]} components Components of the BOM
 * @param {Object} jarNSMapping Jar namespace mapping
 * @param {Iterable<string>} [pomFiles] The POMs of the project's modules
 * @returns {{found: number, total: number}}
 */
export declare function countMavenJarsRead(components: Object[], jarNSMapping: Object, pomFiles?: Iterable<string>): {
    found: number;
    total: number;
};
/**
 * Method to collect class names from all jars and Android libraries in a
 * directory
 *
 * @param {string} jarPath Path containing jars, or a single jar or aar file
 * @param {object} pomPathMap Map containing jar to pom names. Required to successfully parse gradle cache.
 *
 * @return object containing jar name and class list
 */
export declare function collectJarNS(jarPath: string, pomPathMap?: object): Promise<{}>;
/**
 * The jar namespace map entries of components a jar scan produced, in the
 * shape {@link collectJarNS} writes (`{ namespaces: string[] }`), from their
 * `internal:Namespaces` properties. The scan reads each jar from a temporary
 * copy, so no `jarFile` is recorded. Purls `existing` already maps keep the
 * entry they have, which names the jar it was read from.
 *
 * @param {Object[]} components Components with `internal:Namespaces` properties
 * @param {Object} [existing] Jar namespace map already collected
 * @returns {Object} New entries keyed by purl
 */
export declare function namespaceMappingOfComponents(components: Object[], existing?: Object): Object;
/**
 * Convert a JAR namespace mapping (produced by {@link collectJarNS}) into an array
 * of CycloneDX package component objects.
 *
 * Each entry in the mapping is resolved to a component with name, group, version,
 * purl, hashes, namespace properties, and source file evidence.
 *
 * @param {Object} jarNSMapping Map of purl string to `{ jarFile, pom, namespaces, hashes }`
 * @returns {Promise<Object[]>} Array of component objects derived from the JAR mapping
 */
export declare function convertJarNSToPackages(jarNSMapping: Object): Promise<Object[]>;
/**
 * Deprecated function to parse pom.xml. Use parsePom instead.
 *
 * @deprecated
 * @param pomXmlData XML contents
 * @returns {Object} Parent component data
 */
export declare function parsePomXml(pomXmlData: any): Object;
/**
 * Parse a JAR MANIFEST.MF file and return its key-value pairs as an object.
 *
 * @param {string} jarMetadata Raw text contents of a MANIFEST.MF file
 * @returns {Object} Key-value pairs extracted from the manifest
 */
export declare function parseJarManifest(jarMetadata: string): Object;
/**
 * Select the most reliable group candidate from JAR manifest metadata.
 *
 * @param {Object} jarMetadata Parsed MANIFEST.MF key-value map
 * @returns {string} Best group candidate, or empty string if none exists
 */
export declare function inferJarGroupFromManifest(jarMetadata?: Object): string;
/**
 * Trim group suffix that duplicates the artifact name for compound artifact names.
 *
 * @param {string} group Group candidate
 * @param {string} name Artifact name candidate
 * @returns {string} Adjusted group
 */
export declare function trimJarGroupSuffix(group: string, name: string): string;
/**
 * Parse a Maven pom.properties file and return its key-value pairs as an object.
 *
 * @param {string} pomProperties Raw text contents of a pom.properties file
 * @returns {Object} Key-value pairs extracted from the properties file
 */
export declare function parsePomProperties(pomProperties: string): Object;
/**
 * Method to get pom properties from maven directory
 *
 * A shaded or fat jar carries a `pom.properties` for every artifact folded
 * into it. When the jar's file name is known, the descriptor whose
 * `artifactId-version` (or `artifactId`) starts the file name is the jar's
 * own; otherwise the first descriptor that can be the jar's own is used.
 *
 * @param {string} mavenDir Path to maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 *
 * @return array with pom properties
 */
export declare function getPomPropertiesFromMavenDir(mavenDir: string, jarName?: string): Object;
/**
 * Every Maven descriptor of an extracted jar that is not the jar's own.
 *
 * maven-shade-plugin keeps the `META-INF/maven/<group>/<artifact>/pom.properties`
 * of every artifact folded into the archive, so an uber-JAR names the
 * libraries bundled into it even when nothing else about them survives. A
 * caller that already read the jar's own descriptor with
 * {@link getPomPropertiesFromMavenDir} uses this to report the rest.
 *
 * @param {string} mavenDir Path to the extracted META-INF/maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 * @returns {Array<{file: string, properties: Object}>} Descriptors with
 *   complete coordinates, the jar's own left out
 */
export declare function getEmbeddedMavenDescriptors(mavenDir: string, jarName?: string): Array<{
    file: string;
    properties: Object;
}>;
/**
 * Read a zip entry, giving up once more than `limit` bytes have come out of
 * the inflater. The size an entry declares is the archive's own claim, and
 * node-stream-zip does not hold an entry to it when bit 3 of the entry's
 * flags is set, which is how Java tools write archives, so testing the
 * declared size before reading is not a bound by itself. Leaving the loop
 * early destroys the stream, which stops the inflater.
 *
 * @param {Object} zip An open node-stream-zip async archive.
 * @param {string} entryName Entry name.
 * @param {number} limit Size bound in bytes.
 * @param {{read: number}} [progress] Receives the number of bytes that came
 *   out, also when the entry is given up.
 * @returns {Promise<Buffer|undefined>} Entry contents, or undefined when larger than the bound.
 */
export declare function readZipEntryBounded(zip: Object, entryName: string, limit: number, progress?: {
    read: number;
}): Promise<Buffer | undefined>;
/**
 * Read the coordinates of the libraries whose descriptors are deeper in a jar.
 * They are read from the archive and not from the directory it was extracted
 * to, because that directory can hold files of other archives.
 *
 * @param {Object} zip An open node-stream-zip async archive.
 * @returns {Promise<Array<{file: string, properties: Object}>>} Descriptors
 *   with complete coordinates, in the order of their names
 */
export declare function readDeepMavenDescriptors(zip: Object): Promise<Array<{
    file: string;
    properties: Object;
}>>;
/**
 * The licences a MANIFEST.MF `Bundle-License` value names. The value is a
 * comma-separated list; each item is an SPDX id, a licence name or a URL,
 * optionally followed by `;link=` and `;description=` attributes, and any
 * part may be quoted. Each item is mapped through findLicenseId; an item it
 * cannot map is replaced by its `link` URL when one is given, which the
 * licence URL lookup resolves later. `<<EXTERNAL>>` names no licence.
 *
 * @param {string} value Raw Bundle-License value.
 * @returns {string[]} Licence ids, names or URLs, without duplicates.
 */
export declare function parseManifestLicenseList(value: string): string[];
/**
 * The Maven descriptor a jar carries for itself, read from an extracted
 * `META-INF/maven` directory: the pom.properties that names the jar's own
 * coordinates and the pom.xml stored beside it.
 *
 * @param {string} mavenDir Path to the extracted META-INF/maven directory
 * @param {string} [jarName] File name of the jar the directory came from
 * @returns {{properties: Object, pomXml?: string}|undefined} The chosen
 *   descriptor, with its pom.xml text when one is stored beside it.
 */
export declare function readEmbeddedMavenDescriptor(mavenDir: string, jarName?: string): {
    properties: Object;
    pomXml?: string;
} | undefined;
/**
 * The Maven descriptor and manifest licence a jar carries for itself, read
 * from its zip without extracting it. Entry names are only matched and
 * paired, never used as paths, and each entry is read only under a size
 * bound, because the archive is untrusted input.
 *
 * @param {string} jarFile Path to the jar.
 * @param {{group: string, name: string, version: string}} coordinates The jar's own coordinates, which choose its descriptor.
 * @returns {Promise<{properties?: Object, pomXml?: string, manifestLicenses?: string[]}|undefined>}
 */
export declare function readEmbeddedJarMetadata(jarFile: string, coordinates: {
    group: string;
    name: string;
    version: string;
}): Promise<{
    properties?: Object;
    pomXml?: string;
    manifestLicenses?: string[];
} | undefined>;
/**
 * Whether an entry of an archive is in a directory where web and Spring Boot
 * applications keep their libraries.
 *
 * @param {string} entryName Name of the entry
 * @returns {boolean}
 */
export declare function isApplicationLibraryEntry(entryName: string): boolean;
/**
 * Add the Java package of a class file, as a dotted name with its parents,
 * since a Maven groupId is usually a parent of the packages it holds.
 *
 * @param {string} entry Name of the class file in its archive
 * @param {Set<string>} packages Set the packages are added to
 */
export declare function addClassPackage(entry: string, packages: Set<string>): void;
/**
 * Read what a Java archive says about its own identity, straight from the
 * archive and without extracting it: the Maven descriptors, the manifest and
 * the names of the archives it holds. Every entry is read under a size bound,
 * because the archive is untrusted input.
 *
 * @param {string} jarFile Path to the archive
 * @param {string} [jarName] File name of the archive, which tells its own
 *   Maven descriptor from those of the libraries folded into it
 * @returns {Promise<{own?: Object, embedded: Object[], manifest: Object, packages: Set<string>, hasClasses: boolean, nestedJars: string[]}|undefined>}
 *   the properties of the archive's own descriptor, those of the others, the
 *   manifest, the packages of its classes, whether it holds any, and the entry names of nested jars;
 *   undefined when the archive cannot be read
 */
export declare function readJarIdentity(jarFile: string, jarName?: string): Promise<{
    own?: Object;
    embedded: Object[];
    manifest: Object;
    packages: Set<string>;
    hasClasses: boolean;
    nestedJars: string[];
} | undefined>;
/**
 * Copy one entry of an archive to a file, giving up when more than `limit`
 * bytes come out of it.
 *
 * @param {string} zipFile Path to the archive
 * @param {string} entryName Name of the entry
 * @param {string} target File to write
 * @param {number} limit Size bound in bytes
 * @returns {Promise<{copied: boolean, read: number}>} Whether the entry was
 *   copied, and how many bytes were unpacked for it
 */
export declare function copyZipEntry(zipFile: string, entryName: string, target: string, limit: number): Promise<{
    copied: boolean;
    read: number;
}>;
/**
 * Read the first file entry of a zip archive whose name ends with
 * `filePattern`. The archive is untrusted input: an entry that declares more
 * than `maxEntryBytes`, or that inflates to more, is not returned.
 *
 * @param {string} zipFile Zip file to read
 * @param {string} filePattern File pattern
 * @param {string} contentEncoding Encoding. Defaults to utf-8
 * @param {number} [maxEntryBytes] Uncompressed size bound of the entry.
 *   Defaults to 5 MiB
 *
 * @returns {Promise<string|undefined>} File contents
 */
export declare function readZipEntry(zipFile: string, filePattern: string, contentEncoding?: string, maxEntryBytes?: number): Promise<string | undefined>;
/**
 * Read every zip entry whose name contains `pathFragment`. Unlike
 * `readZipEntry`, which returns the first matching entry, this enumerates all
 * matches — needed for PEP 770, where a distribution may carry several SBOM
 * documents under `<dist>.dist-info/sboms/`, in a directory whose name is
 * prefixed by the distribution stem and so is not known in advance.
 *
 * Entries that declare more than `maxEntryBytes` are skipped without being
 * decompressed, and entries that inflate to more are abandoned at the limit,
 * because a wheel is untrusted input and may expand without bound. Every
 * entry read is held until the walk is over, and a repetitive entry deflates
 * to a few kilobytes, so the number of entries is not limited by the size of
 * the archive either: the walk stops once the entries read come to more than
 * `maxTotalBytes`.
 *
 * @param {string} zipFile Path to a zip archive (e.g. a wheel)
 * @param {string} pathFragment Substring an entry name must contain
 * @param {Object} [opts] Options
 * @param {string} [opts.contentEncoding] Text encoding. Defaults to utf-8
 * @param {number} [opts.maxEntryBytes] Per-entry uncompressed size bound
 * @param {number} [opts.maxTotalBytes] Bound on the uncompressed size of all
 *   the entries read. Defaults to four times `maxEntryBytes`
 * @returns {Promise<Array<{name: string, data: string}>>} Matching entries
 */
export declare function readZipEntriesMatching(zipFile: string, pathFragment: string, { contentEncoding, maxEntryBytes, maxTotalBytes, }?: {
    contentEncoding?: string;
    maxEntryBytes?: number;
    maxTotalBytes?: number;
}): Promise<Array<{
    name: string;
    data: string;
}>>;
/**
 * Method to get the classes and relevant sources in a jar file
 *
 * @param {string} jarFile Jar file to read
 * @param {Object} [opts] Options
 * @param {number} [opts.maxClassNameLength] Longest entry name listed.
 *   Defaults to 4096 characters.
 * @param {number} [opts.maxClassNamesLength] Total length of the names listed
 *   for this jar. Defaults to 16 MiB.
 * @param {number} [opts.maxRunClassNamesLength] Total length of the names
 *   listed for all jars of the run. Defaults to 128 MiB.
 *
 * @returns List of classes and sources matching certain known patterns
 */
export declare function getJarClasses(jarFile: string, opts?: {
    maxClassNameLength?: number;
    maxClassNamesLength?: number;
    maxRunClassNamesLength?: number;
}): Promise<any[]>;
/**
 * Method to get the classes of an Android library. An `.aar` keeps its code
 * in `classes.jar` at its root and any number of further jars under `libs/`,
 * each of which is read in turn.
 *
 * Each inner jar is unpacked to a temporary file, so in dry run mode, which
 * blocks those writes, an aar yields no classes. An inner jar that declares
 * more than `maxInnerJarBytes` uncompressed is skipped without being
 * decompressed, and one that inflates to more is abandoned at the limit,
 * because the whole entry is held in memory while it is copied.
 *
 * @param {string} aarFile Aar file to read
 * @param {Object} [opts] Options
 * @param {number} [opts.maxInnerJarBytes] Uncompressed size bound for each
 *   inner jar. Defaults to 256 MiB.
 *
 * @returns {Promise<string[]>} Sorted class names of every jar inside
 */
export declare function getAarClasses(aarFile: string, { maxInnerJarBytes }?: {
    maxInnerJarBytes?: number;
}): Promise<string[]>;
/**
 * Recursively flatten a Python package's transitive dependencies into the
 * dependencies map and flat package list.
 *
 * @param {Object} dependenciesMap Map of bom-ref to the list of dependent bom-refs, mutated in place
 * @param {Object[]} pkgList Flat list of package component objects, mutated in place
 * @param {string} reqOrSetupFile Path to the requirements.txt or setup.py file used as evidence
 * @param {Object} t Root package object with name, version, and nested dependencies
 * @returns {void}
 */
export declare function flattenDeps(dependenciesMap: Object, pkgList: Object[], reqOrSetupFile: string, t: Object): void;
/**
 * Comparator function for sorting CycloneDX component objects.
 *
 * Compares components by `bom-ref`, then `purl`, then `name`, using locale-aware
 * string comparison on the first available key.
 *
 * @param {Object|string} a First component to compare
 * @param {Object|string} b Second component to compare
 * @returns {number} Negative, zero, or positive integer as required by Array.sort
 */
export declare function componentSorter(a: Object | string, b: Object | string): number;
//# sourceMappingURL=deps.d.ts.map