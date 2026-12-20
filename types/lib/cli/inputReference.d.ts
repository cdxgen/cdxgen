/**
 * The one place that decides whether the input given to a scan names
 * something to fetch or pull, or a path on this machine. The command line,
 * the library entry point and the builders all ask here, so they cannot
 * disagree about what a remote input looks like.
 */
export declare const WELL_KNOWN_REGISTRIES: Set<string>;
/**
 * Resolve an input that names a Hugging Face asset.
 *
 * A `pkg:huggingface` purl and a huggingface.co URL always name one. A bare
 * `owner/repo` does so only when the exact `ai` project type is selected and
 * no such path exists, because every other `owner/repo` value is an ordinary
 * relative path.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @returns {Object|undefined} The normalized reference, or undefined
 */
export declare function getDirectHuggingFaceSource(input: string, options: Object): Object | undefined;
/**
 * Tell whether an input names a container image rather than a local path.
 * Explicit container types accept every documented image reference style
 * (postgres:15-alpine, shiftleft/scan-slim, registry:5000/ns/img) for inputs
 * that cannot be a local path; any type accepts a well-known registry, a
 * digest or a `:latest` tag. A path that exists on this machine is a path and
 * never an image, whatever it is called, so a directory named `app:latest`
 * is scanned as a directory.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @param {boolean} [isManifestImage] The input is an image named in a manifest
 * @returns {boolean} true when the input is an image reference
 */
export declare function isContainerImageInput(input: string, options: Object, isManifestImage?: boolean): boolean;
/**
 * Describe how to scan an input that looks like a container image when no
 * container project type was given, for the message about a missing path.
 * The hint is for inputs that are written like an image with a tag or a
 * digest (`ubuntu:22.04`, `localhost:5000/img:1`, `name@sha256:...`), and
 * only when no project type was chosen or the universal type could take it:
 * under `-t go` a missing name is a typing mistake.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @returns {string|undefined} The hint, or undefined when the input does not
 *   look like an image or another project type is selected
 */
export declare function getImageHint(input: string, options: Object): string | undefined;
/**
 * Tell whether an input names something to fetch, so no local path is
 * expected to exist: a package URL, a git or other URL, `git@` form, a
 * Hugging Face asset or a container image.
 *
 * @param {string} input Source given to the scan
 * @param {Object} options Generation options
 * @param {boolean} [isManifestImage] The input is an image named in a manifest
 * @returns {boolean} true when the input is a remote reference
 */
export declare function isRemoteReference(input: string, options: Object, isManifestImage?: boolean): boolean;
/**
 * Resolve a link to a directory given as the scan root to the directory it
 * points to. The file walk does not step through a link at the root, so a scan
 * of the link itself would find nothing. A trailing separator or `.` segment
 * (`link/`, `link/.`) is ignored when deciding. Other inputs are returned as
 * given: a link to a file keeps its own name, because the extension and the
 * file name decide what kind of input it is.
 *
 * @param {string} path Scanned path, already checked
 * @returns {string} The real path for a link to a directory, otherwise the path
 */
export declare function resolveScanRoot(path: string): string;
/**
 * Check that a local path to scan exists and can be read, for a directory as
 * for a file. A link is followed before the decision, so a link to a directory
 * is a directory and a broken link is missing.
 *
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @param {string|string[]} projectType Project types
 * @param {{isManifestImage?: boolean, localOnly?: boolean}} [state]
 *   `isManifestImage`: the input names an image found in a manifest, which is
 *   no path. `localOnly`: the input is known to be a local path, as an entry of
 *   a list of paths, so nothing is taken for something to fetch.
 * @returns {string|undefined} The failure to report, or undefined when the
 *   input is fine or is not a local path
 */
export declare function checkLocalInput(path: string, options: Object, projectType: string | string[], state?: {
    isManifestImage?: boolean;
    localOnly?: boolean;
}): string | undefined;
/**
 * Check every entry of a list of local paths, as the command line and the
 * library entry point both receive them.
 *
 * @param {string[]} entries Local paths
 * @param {Object} options Generation options
 * @param {string|string[]} projectType Project types
 * @returns {string|undefined} The first failure, or undefined
 */
export declare function checkLocalInputList(entries: string[], options: Object, projectType: string | string[]): string | undefined;
//# sourceMappingURL=inputReference.d.ts.map