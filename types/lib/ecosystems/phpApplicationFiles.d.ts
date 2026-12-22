/**
 * What the detection of self-hosted PHP applications and of WordPress share:
 * reading the files of a scanned tree, checking a version read from them and
 * building a component from one.
 *
 * The scanned tree is untrusted. Files are read as text and never run, only
 * regular files are read, each must resolve inside the root of the scan, and
 * wp-config.php, which holds credentials, is never opened.
 */
export declare const APP_VERSION_SOURCE_PROPERTY = "cdx:php:appVersionSource";
/**
 * Check a version read from the scanned tree. Text that does not look like a
 * version is not one, and is never copied into the BOM.
 *
 * @param {unknown} value Candidate
 * @returns {string|undefined} The version, or undefined
 */
export declare function validApplicationVersion(value: unknown): string | undefined;
/**
 * Read a file of the scanned tree when it is a regular file of at most
 * `maxBytes` that resolves inside `rootDir`.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @param {number} [maxBytes] Largest file read
 * @returns {string|undefined} Text, or undefined
 */
export declare function readApplicationFile(file: string, rootDir: string, maxBytes?: number): string | undefined;
/**
 * Read the start of a file of the scanned tree, whatever its size, under the
 * same rules.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @param {number} maxBytes Number of bytes read at most
 * @returns {string|undefined} Text, or undefined
 */
export declare function readApplicationFileHead(file: string, rootDir: string, maxBytes: number): string | undefined;
/**
 * The code of a PHP file, line by line: comments are removed, the lines left
 * are trimmed and lose their opening tag. A comment marker inside a quoted
 * string on its line is not a comment.
 *
 * @param {string} text File content
 * @returns {string[]} Code lines
 */
export declare function phpCodeLines(text: string): string[];
/**
 * Path of a file relative to the root of the scan, with forward slashes.
 *
 * @param {string} rootDir Root of the scan
 * @param {string} file Absolute path
 * @returns {string} Relative path
 */
export declare function scanRelativePath(rootDir: string, file: string): string;
/**
 * Build a component of a detected application, with the file its version came
 * from as identity evidence and as `cdx:php:appVersionSource`.
 *
 * @param {Object} fields Component fields
 * @param {string} fields.purl Purl
 * @param {string} fields.name Component name
 * @param {string} [fields.group] Component group
 * @param {string} [fields.version] Version
 * @param {string} [fields.type] Component type
 * @param {string} [fields.description] Description
 * @param {string} [fields.versionSource] Path relative to the scan root
 * @param {string} [fields.location] File that shows the component is there,
 *   relative to the scan root; the version source unless there is no version
 * @param {Object[]} [fields.properties] Further properties
 * @param {Object[]} [fields.externalReferences] External references
 * @returns {Object} Component
 */
export declare function createApplicationComponent({ purl, name, group, version, type, description, versionSource, location, properties, externalReferences, }: {
    purl: string;
    name: string;
    group?: string;
    version?: string;
    type?: string;
    description?: string;
    versionSource?: string;
    location?: string;
    properties?: Object[];
    externalReferences?: Object[];
}): Object;
//# sourceMappingURL=phpApplicationFiles.d.ts.map