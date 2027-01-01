import "../core/directoryOrder.js";
import { Buffer } from "node:buffer";
import { LayerFiles } from "./imageFiles.js";
/** True when the current operating system is Windows. */
export declare const isWin: boolean;
/**
 * Canonical Docker Hub registry hostname used as the default registry when
 * parsing image names.
 *
 * @type {string}
 */
export declare const DOCKER_HUB_REGISTRY: string;
/**
 * Strip absolute path prefixes from a path string, handling both Unix and
 * Windows paths (including UNC and extended-length paths such as //?/C:/).
 * Taken from https://github.com/isaacs/node-tar/blob/main/src/strip-absolute-path.ts
 *
 * @param {string} path The path to strip
 * @returns {string} The path with its absolute root removed
 */
export declare const stripAbsolutePath: (path: string) => string;
/**
 * Detect colima
 */
export declare function detectColima(): any;
/**
 * Detect if Rancher desktop is running on a mac.
 */
export declare function detectRancherDesktop(): any;
/**
 * The overall deadline for a container daemon image pull, from
 * `CDXGEN_DOCKER_PULL_TIMEOUT_MS`, in milliseconds. Defaults to 30 minutes.
 *
 * @returns {number} Deadline in milliseconds
 */
export declare function dockerPullTimeoutMs(): number;
/**
 * Establish (or reuse) a `got` client connected to the local Docker or Podman
 * daemon. Tries multiple socket / URL candidates in order: the default Docker
 * socket, the rootless Docker socket, the Windows TCP endpoint, the rootless
 * Podman socket, and the root Podman socket. Sets the module-level flags
 * `isPodman`, `isPodmanRootless`, `isDockerRootless`, and `isWinLocalTLS` as a
 * side-effect. Returns `undefined` when containerd / nerdctl is in use or no
 * daemon could be reached.
 *
 * @param {Object} _options Additional options (currently unused; retained for
 *   backwards compatibility with existing callers)
 * @param {string} [forRegistry] Registry hostname forwarded to `getDefaultOptions`
 * @returns {Promise<Object|undefined>} A daemon connection object bound to the
 *   daemon base URL, or `undefined`
 */
export declare const getConnection: (_options: Object, forRegistry?: string) => Promise<Object | undefined>;
/**
 * Send a single HTTP request to the Docker / Podman daemon via the connection
 * returned by {@link getConnection}. GET requests are parsed as JSON; all other
 * methods receive a Buffer response body.
 *
 * @param {string} path API path relative to the daemon base URL (e.g. "images/ubuntu:latest/json")
 * @param {string} method HTTP method (e.g. "GET", "POST", "DELETE")
 * @param {string} [forRegistry] Registry hostname forwarded to `getDefaultOptions` for auth headers
 * @param {(chunk: Buffer) => void} [onData] Called with the response body as it arrives
 * @returns {Promise<Object|Buffer|undefined>} Parsed JSON object for GET
 *   requests, raw Buffer for other methods, or `undefined` if no client is available
 */
export declare const makeRequest: (path: string, method: string, forRegistry?: string, onData?: (chunk: Buffer) => void) => Promise<Object | Buffer | undefined>;
/**
 * Decide whether a CLI path argument is a container image reference in the
 * styles the container pipeline documents: name, name:tag, namespace/name,
 * registry/namespace/name:tag, registry:port/..., and any of those with a
 * @digest. Everything that smells like a filesystem path, a URL or a CLI
 * option never matches, so strings such as "c:\Users", "c:/tmp" or
 * "file:///etc" can never reach the container clients: backslashes and
 * schemes are rejected outright, and a drive-letter prefix fails because a
 * lone letter is neither a dotted host nor a host:port, and a tag may not
 * begin with the "/" that follows the colon in "c:/tmp".
 *
 * The check mirrors how the distribution reference grammar detects a registry
 * host: the first component counts as a host only when it carries a dot, a
 * numeric port, or is exactly localhost. Each piece is validated by a linear
 * regex or plain string splitting, and the input is length-capped, so hostile
 * inputs cannot backtrack expensively.
 *
 * @param {string} fullImageName Candidate image reference
 * @returns {boolean} true when the string is a plausible image reference
 */
export declare const isImageReference: (fullImageName: string) => boolean;
/**
 * Tell the policy that the operator asked to have this image scanned, so that
 * its own registry may be asked about it. Not for an image named in a scanned
 * manifest.
 *
 * @param {string} fullImageName Image reference as the operator typed it
 * @param {Object} [policy] The policy of the run
 * @returns {void}
 */
export declare function addImageScanTarget(fullImageName: string, policy?: Object): void;
/**
 * Whether an image named in a scanned manifest, such as a docker-compose file
 * or a Kubernetes spec, may be pulled and inventoried. The name comes from the
 * scanned project, so a local archive path would read files outside the
 * allowed paths and a registry outside CDXGEN_ALLOWED_HOSTS would bypass the
 * host allowlist. A well-formed reference such as "opt/app", "backend" or
 * "backup.tar" is also a path relative to the working directory, and createBom
 * looks at the filesystem before it treats its argument as an image, so a name
 * that exists locally is not followed either.
 *
 * @param {string} fullImageName Image name from the manifest
 * @returns {boolean} true when the image may be followed
 */
export declare const isFollowableManifestImage: (fullImageName: string) => boolean;
/**
 * Parse image name
 *
 * docker pull debian
 * docker pull debian:jessie
 * docker pull ubuntu@sha256:45b23dee08af5e43a7fea6c4cf9c25ccf269ee113168c19722f87876677c5cb2
 * docker pull myregistry.local:5000/testing/test-image
 */
export declare const parseImageName: (fullImageName: any) => {
    registry: string;
    repo: string;
    tag: string;
    digest: string;
    platform: string;
    group: string;
    name: string;
};
/**
 * Prefer cli on windows, nerdctl on mac, or when using tcp/ssh based host.
 * On Windows, fall back to wslc (WSL Containers) when the docker CLI is not
 * installed, so OCI image scans work on hosts that only have WSL.
 *
 * @returns {string} Container CLI command to invoke
 */
export declare const getContainerCliCmd: () => string;
/**
 * Method to get image to the local registry by pulling from the remote if required
 *
 * @param {string} fullImageName Image reference
 * @param {string} [platform] Platform to pull when the image is not there yet,
 *   such as `linux/amd64`. Defaults to the one the container engine chooses
 * @returns {Promise<Object|undefined>} Inspect data of the image
 */
export declare const getImage: (fullImageName: string, platform?: string) => Promise<Object | undefined>;
export type TarReadEntryLike = {
    path: string;
};
export type ExtractBudget = {
    maxBytes: number;
    usedBytes: number;
};
/**
 * Extract a container image tar archive into a destination directory.
 * Applies path sanitisation, ownership/permission preservation settings, and
 * an entry filter to skip problematic files and device nodes. Handles common
 * tar errors gracefully, logging only unexpected ones.
 *
 * @param {string} fullImageName Path to the source tar archive
 * @param {string} dir Destination directory to extract into
 * @param {Object} options CLI options (uses `options.failOnError`)
 * @param {ExtractBudget} [budget] Budget of the image the archive belongs to.
 *   Defaults to one derived from the size of the archive
 * @returns {Promise<boolean>} `true` on success, `false` when the archive is
 *   empty or a non-fatal error was encountered
 */
export declare const extractTar: (fullImageName: string, dir: string, options: Object, budget?: ExtractBudget) => Promise<boolean>;
/**
 * Method to export a container image archive.
 * Returns the location of the layers with additional packages related metadata
 */
export declare const exportArchive: (fullImageName: any, options?: {}) => Promise<Object | undefined>;
/** Capability names for Linux capability bits 0 to 40, in bit order. */
export declare const FILE_CAPABILITY_NAMES: string[];
/**
 * Decode a `security.capability` extended attribute value. The value is a
 * little-endian `struct vfs_cap_data`: a magic word whose top byte is the
 * revision (1, 2 or 3) and whose low bit is the effective flag, followed by
 * permitted and inheritable words for capability bits 0-31 and, in revisions
 * 2 and 3, bits 32-63. Revision 3 appends a root id that has no bearing here.
 * Revision 1 carries a single pair of words, for bits 0-31. Any other magic
 * or size is rejected with undefined rather than decoded by guesswork. When
 * the effective flag is set the effective set equals the permitted set.
 *
 * @param {Buffer|Uint8Array} value Raw extended attribute value
 * @returns {{permitted: string[], inheritable: string[], effective: string[]}|undefined}
 *   Sorted capability names, or undefined for a value that is not a
 *   recognised capability structure
 */
export declare const decodeFileCapabilities: (value: Buffer | Uint8Array) => {
    permitted: string[];
    inheritable: string[];
    effective: string[];
} | undefined;
/**
 * Scan one layer tar and return the capability map for that layer alone,
 * keyed by normalised in-image path such as `/usr/bin/demo`.
 *
 * @param {string} layerPath Layer tar on disk, optionally gzip compressed
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @returns {Promise<Map<string, Object>>} Capability map for the layer
 */
export declare const scanLayerFileCapabilities: (layerPath: string, budget?: ExtractBudget) => Promise<Map<string, Object>>;
/**
 * Scan layer tars in order and replay them into one capability map, so a
 * whiteout in a later layer removes an entry from an earlier one and a later
 * entry replaces the capabilities of the path it overwrites. A layer the
 * scanner cannot read, such as a zstd layer, suppresses the whole map: a
 * later layer that could not be read may have overwritten any earlier file,
 * so facts replayed from the layers around it cannot be trusted, and an
 * empty map records that unknown rather than a claim that no file carries
 * capabilities.
 *
 * @param {string[]} layerPaths Layer tars in manifest order
 * @param {ExtractBudget} [budget] Budget of the image the layers belong to
 * @returns {Promise<Map<string, Object>>} Capability map keyed by in-image path, empty when any layer is unreadable to the scanner
 */
export declare const collectLayerFileCapabilities: (layerPaths: string[], budget?: ExtractBudget) => Promise<Map<string, Object>>;
/**
 * Scan one layer tar and return the setuid, setgid and sticky bits recorded
 * in its headers, keyed by normalised in-image path. Only paths carrying at
 * least one of those bits appear in the map.
 *
 * @param {string} layerPath Layer tar on disk, optionally gzip compressed
 * @param {ExtractBudget} [budget] Budget of the image the layer belongs to
 * @returns {Promise<Map<string, number>>} Special mode bits by in-image path
 */
export declare const scanLayerFileModes: (layerPath: string, budget?: ExtractBudget) => Promise<Map<string, number>>;
/**
 * Replay layer tars in order into one special-mode-bits map, with the same
 * whiteout and overwrite rules as the capability map. A layer the scanner
 * cannot read suppresses the whole map, for the same reason as in
 * `collectLayerFileCapabilities`.
 *
 * @param {string[]} layerPaths Layer tars in manifest order
 * @param {ExtractBudget} [budget] Budget of the image the layers belong to
 * @returns {Promise<Map<string, number>>} Special mode bits by in-image path, empty when any layer is unreadable to the scanner
 */
export declare const collectLayerFileModes: (layerPaths: string[], budget?: ExtractBudget) => Promise<Map<string, number>>;
export type LayerTreeFacts = {
    /**
     * Symbolic links among the
     * documentation directories and copyright files, link path to target
     */
    docLinks: Map<string, string>;
    /**
     * On a file system
     * that ignores case, the path of every file by its case-folded form
     */
    pathsByFoldedName: Map<string, string> | undefined;
    /**
     *   Digests of the files that share one place on such a file system, keyed by
     *   in-image path such as `/usr/bin/demo`. Undefined means not known.
     */
    fileDigests: Map<string, {
        md5: string;
        sha1: string;
        sha256: string;
    } | undefined>;
    /**
     * Files that are not extracted
     */
    layerFiles: LayerFiles;
};
/**
 * Parse a Docker/containerd manifest file and extract all image layers into a
 * single merged directory. Resolves the last layer's config to determine the
 * container's working directory, and builds the package path list for
 * subsequent analysis.
 *
 * @param {string} manifestFile Path to the manifest.json (or index.json) file
 * @param {Object} localData Local image inspect data (e.g. from `docker inspect`)
 * @param {string} tempDir Temporary directory that holds the unpacked image
 * @param {string} allLayersExplodedDir Directory where all layers are merged
 * @param {Object} options CLI options (uses `options.failOnError`)
 * @param {ExtractBudget} [budget] Budget of the archive the image was
 *   unpacked from, shared by its layers. Defaults to one derived from the
 *   size of the layers in `tempDir`
 * @param {Object} [platform] Platform to take from an archive that holds several
 * @returns {Promise<Object>} Export data object containing `manifest`,
 *   `allLayersDir`, `allLayersExplodedDir`, `lastLayerConfig`,
 *   `lastWorkingDir`, `binPaths`, `fileCapabilities`, `fileModes`, and
 *   `pkgPathList`
 */
export declare const extractFromManifest: (manifestFile: string, localData: Object, tempDir: string, allLayersExplodedDir: string, options: Object, budget?: ExtractBudget, platform?: Object) => Promise<Object>;
/**
 * A hint for an image the engine could not export: an image pulled for
 * another platform than the host's, such as `docker pull --platform
 * linux/amd64` on an arm64 Mac, has its layers only for that platform, and
 * the export of the host's platform finds no manifest.
 *
 * @param {Object|undefined} localData inspect data of the image
 * @param {string} imageName image reference as given
 * @returns {string} the hint, or an empty string when the image is for the
 *   host's platform or the platform is unknown
 */
export declare function containerExportHint(localData: Object | undefined, imageName: string): string;
/**
 * Method to export a container image by using the export feature in docker or podman service.
 * Returns the location of the layers with additional packages related metadata
 */
export declare const exportImage: (fullImageName: any, options: any) => Promise<Object | undefined>;
/**
 * The gem directories an image's environment names in GEM_HOME, GEM_PATH and
 * BUNDLE_PATH. Only absolute paths without `..` segments are kept, so an image
 * cannot steer the scan outside its own root, and each is normalized; the root
 * and broad system directories such as /usr or /var are refused, so an image
 * cannot turn the gem scan into a scan of the whole tree.
 *
 * @param {string[]|undefined} env image config Env entries, `NAME=value`
 * @returns {string[]} absolute in-image directories, deduplicated, at most
 *   MAX_IMAGE_GEM_DIRS
 */
export declare function imageGemDirs(env: string[] | undefined): string[];
/**
 * The python directories an image's environment names in PYTHONPATH and
 * PYTHONUSERBASE. pip installs into directories outside a site-packages
 * directory through both variables, `pip install --target` being the common
 * layout for distroless images. The same rules as imageGemDirs apply, so an
 * image can neither steer the scan outside its own root nor turn it into a
 * scan of the whole tree.
 *
 * @param {string[]|undefined} env image config Env entries, `NAME=value`
 * @returns {string[]} absolute in-image directories, deduplicated, at most
 *   MAX_IMAGE_GEM_DIRS
 */
export declare function imagePythonDirs(env: string[] | undefined): string[];
/**
 * Method to retrieve path list for system-level packages
 */
export declare const getPkgPathList: (exportData: any, lastWorkingDir: any) => any[];
/**
 * Remove a container image from the local Docker / Podman daemon.
 *
 * @param {string} fullImageName Full image name including tag or digest (e.g. "ubuntu:22.04")
 * @param {boolean} [force=false] When `true`, force-remove the image even if it is in use
 * @returns {Promise<Buffer|undefined>} Raw response buffer from the daemon, or
 *   `undefined` if no daemon connection is available
 */
export declare const removeImage: (fullImageName: string, force?: boolean) => Promise<Buffer | undefined>;
/**
 * Retrieve a base64url-encoded authentication token for a registry server by
 * invoking the `docker-credential-<exeSuffix>` credential helper binary.
 * Results are cached in `registry_auth_keys` to avoid redundant subprocess
 * calls.
 *
 * @param {string} exeSuffix Credential helper name suffix (e.g. "osxkeychain", "wincred", "pass")
 * @param {string} serverAddress Registry server address (e.g. "https://index.docker.io/v1/")
 * @returns {string|undefined} Base64url-encoded JSON auth token, or `undefined`
 *   if the helper is unavailable, returns an error, or gives no username or
 *   no secret
 */
export declare const getCredsFromHelper: (exeSuffix: string, serverAddress: string) => string | undefined;
/**
 * Append skipped source-file entries to the `internal:SrcFile` properties of matching
 * components. A component matches when its `oci:SrcImage` property value
 * equals the skipped image's `image` field and the source file path is not
 * already listed.
 *
 * @param {Array<{image: string, src: string}>} skippedImageSrcs List of skipped image/source pairs
 * @param {Array<Object>} components CycloneDX component objects to update in place
 */
export declare const addSkippedSrcFiles: (skippedImageSrcs: Array<{
    image: string;
    src: string;
}>, components: Array<Object>) => void;
//# sourceMappingURL=docker.d.ts.map