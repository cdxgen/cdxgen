import "../core/directoryOrder.js";
import "../ecosystems/preflight/index.js";
export { summarizeAiInventory } from "../inventory/aiInventory.js";
export { createAndroidBom, createBinaryBom, dedupeBom, listComponents, } from "./bomAssembly.js";
export { createFirmwareBom } from "./firmwareBom.js";
export { createAsarBom, createCaxaBom, createChromeExtensionBom, createNodejsBom, createVscodeExtensionBom, } from "./jsBom.js";
export { createJarBom, createJavaBom } from "./jvmBom.js";
export { createCloudBuildBom, createCryptoCertsBom, createCsharpBom, createGitHubBom, createHelmBom, createJenkinsBom, createPerlBom, createPHPBom, createPixiBom, createPythonBom, createRBom, createRubyBom, createTerraformBom, } from "./managedBom.js";
export { createBloodBom, createClojureBom, createCocoaBom, createCppBom, createCrystalBom, createDartBom, createElixirBom, createElmBom, createErlangBom, createGleamBom, createGoBom, createHaskellBom, createJuliaBom, createLuaBom, createNimBom, createNixBom, createOCamlBom, createRustBom, createSpackBom, createSwiftBom, createZigBom, } from "./nativeBom.js";
/**
 * Function to create obom string for the current OS using osquery
 *
 * @param {string} _path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export declare function createOSBom(_path: string, options: Object): Promise<Object>;
/**
 * Function to create bom string for docker compose
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export declare function createContainerSpecLikeBom(path: string, options: Object): Promise<Object>;
/**
 * Function to create bom string for all languages
 *
 * @param {string[]} pathList list of to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
/**
 * Join non-zero counts into a phase summary.
 *
 * Each entry carries its own plural form rather than having one appended, so
 * nouns like "shared library" read correctly.
 *
 * @param {Array<[number, string, string]>} entries Count, singular, and plural
 * @returns {string} Summary such as "412 OS packages, 3 services"
 */
export declare function summarizeCounts(entries: Array<[number, string, string]>): string;
/**
 * Count the packages in the list getOSPackages returns. It also holds the
 * certificates, keys and package repositories of the image and the modules of
 * its Go programs, and names a source package once for each of its binary
 * packages.
 *
 * @param {object[]} components Components of the image
 * @returns {number} Number of packages
 */
export declare function countOsPackages(components: object[]): number;
/**
 * Summarize components by purl type, so a scan reports "412 npm, 88 pypi"
 * rather than an anonymous total.
 *
 * @param {object[]} components Components carrying purls
 * @returns {string} Comma-separated counts, busiest type first
 */
export declare function summarizePurlTypes(components: object[]): string;
/**
 * Generates BOMs across multiple project types and/or paths, then merges and
 * deduplicates the results into a single BOM namespace data object. Handles
 * OCI/container inventory, per-path scans, formulation accumulation, and
 * parent-component reconciliation.
 *
 * @param {string|string[]} pathList Path or array of paths
 * @param {object} options CLI options
 * @returns {Promise<object>} Promise resolving to a deduplicated BOM namespace
 *   data object (components, dependencies, bomJson, parentComponent, etc.)
 */
export declare function createMultiXBom(pathList: string | string[], options: object): Promise<object>;
/**
 * Function to create a dynamic SBOM by executing a command and tracing the
 * shared libraries it loads at runtime via instrumentation.
 *
 * Components receive scope=required, evidence.identity[].methods[].technique=
 * instrumentation, and confidence 0.8 (version known) or 0.5 (version unknown).
 *
 * @param {string} path - Target path (used as working directory fallback)
 * @param {Object} options - CLI options; must include options.traceCmd
 * @returns {Promise<Object>} Promise resolving to BOM data object
 */
export declare function createDynamicBom(path: string, options: Object): Promise<Object>;
/**
 * Remove the temporary directory an image or archive export created
 * (`docker-images-*` under the temporary directory), with every layer in it.
 * The sub-paths the multi-type scan removes are only part of it, and a
 * 1.5 GB image export used to stay behind for every scan. A directory the
 * user named, such as an OCI directory scanned in place, is never removed,
 * and debug mode keeps the export for inspection.
 *
 * @param {Object|undefined} exportData result of exportImage or exportArchive
 */
export declare function removeImageExport(exportData: Object | undefined): void;
/**
 * Function to create bom string for various languages
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object|undefined>} Promise resolving to BOM object, or undefined if path is not readable
 */
export declare function createXBom(path: string, options: Object): Promise<Object | undefined>;
/**
 * Function to create a hardware BOM for the current host.
 *
 * @param {string} _path Source path (unused for live host HBOM generation)
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export declare function createHBom(_path: string, options: Object): Promise<Object>;
/**
 * Generate a BOM for one path, or for several, and return it with the data
 * the later stages need.
 *
 * The result holds `bomJson` when a BOM was produced. A scan that could not
 * be carried out returns `{ exportFailure }` instead, with a sentence naming
 * the cause: a path that does not exist or cannot be read, or an image that
 * cannot be exported. Check `bomJson` before using the result. A deferred
 * fail-on-error abort returns the empty BOM the flag promises rather than
 * unwinding past the reports.
 *
 * @param {string|string[]} path Source path, or a list of paths
 * @param {Object} options CLI options
 * @param {(event: Object) => void} [options.onProgress] Called with each
 *   progress event of this call, as docs/PROGRESS_EVENTS.md describes them
 * @returns {Promise<{bomJson?: Object, exportFailure?: string, [key: string]: any}>}
 *   BOM data, or the reason no BOM was produced
 */
export declare function createBom(path: string | string[], options: {
    onProgress?: (event: Object) => void;
}): Promise<{
    bomJson?: Object;
    exportFailure?: string;
    [key: string]: any;
}>;
/**
 * Create the BOM for a single explicit project type, or for the detected types
 * when none was given.
 *
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @param {string[]} projectType Project types
 * @param {{viaMultiType: boolean}} state Set when the multi-type builder list ran
 * @returns {Promise<Object>} BOM data
 */
export declare function createBomForProjectType(path: string, options: Object, projectType: string[], state: {
    viaMultiType: boolean;
}): Promise<Object>;
/**
 * Say in one line why a submission to Dependency-Track failed.
 *
 * @param {Error & {code?: string, response?: {statusCode?: number, body?: unknown}}} error What submitBom() threw
 * @returns {string} The status and the server's answer, or the connection error
 */
export declare function describeSubmissionFailure(error: Error & {
    code?: string;
    response?: {
        statusCode?: number;
        body?: unknown;
    };
}): string;
/**
 * Method to submit the generated bom to dependency-track or cyclonedx server
 *
 * @param {Object} args CLI args
 * @param {Object} bomContents BOM Json
 * @return {Promise<{ token: string } | undefined>} a promise with a token (if request was successful) or undefined (in case of invalid arguments)
 * @throws {Error} if the request fails
 */
export declare function submitBom(args: Object, bomContents: Object): Promise<{
    token: string;
} | undefined>;
//# sourceMappingURL=index.d.ts.map