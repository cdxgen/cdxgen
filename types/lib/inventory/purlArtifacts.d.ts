/**
 * Download, verify and extract the artifact a registry publishes for a purl.
 *
 * A purl source scanned in artifact mode (`--purl-source artifact`, the
 * default) fetches the release the registry publishes for the named version,
 * or for its latest stable version when the purl names none, instead of
 * cloning the repository the registry points at. The downloaded bytes are
 * digested locally and compared with the hash the registry document carries.
 * A mismatch, or a digest field that is present but unreadable, aborts the
 * scan, so the BOM is never produced from a tampered artifact. A registry
 * that publishes no hash leaves the bytes unverified, and the run says so.
 *
 * The download is bounded while it streams, so a server that declares no
 * length cannot make the scan hold more than `CDXGEN_PURL_ARTIFACT_MAX_BYTES`.
 * Unless `CDXGEN_ALLOWED_HOSTS` names the hosts to trust, the download must
 * come from the registry host or from the content host documented for the
 * purl type. The download file name is composed and sanitized per plan before
 * anything is written. The verified archive is extracted into a fresh
 * temporary directory with the extraction helpers the rest of cdxgen uses, so
 * dry-run blocks and records both the download and the extraction. A tar
 * archive keeps only regular files and directories, and is held to an entry
 * count and to the unzip byte budget.
 *
 * Purl types that already are source references (`github`, `bitbucket`,
 * `generic`) keep the repository behavior of `--purl-source repo` in both
 * modes: {@link resolvePurlArtifact} answers undefined for them and the
 * callers fall back to their repository resolution.
 */
import "../core/directoryOrder.js";
/**
 * Read a digest from the text of a sibling checksum file, such as the
 * `<artifact>.sha1` Maven repositories publish. The file holds the hex digest
 * followed by the file name; anything that does not read as a digest of the
 * expected length is refused.
 *
 * @param {string|Buffer|undefined} text Content of the checksum file
 * @param {string} algorithm Algorithm the sibling file names
 * @returns {string|undefined} Hex digest, or undefined when unusable
 */
export declare function readChecksumFileDigest(text: string | Buffer | undefined, algorithm: string): string | undefined;
/**
 * Compare the digests computed from the downloaded bytes with the ones the
 * registry published. Every published digest must match; one mismatch aborts
 * the scan.
 *
 * @param {Object<string, string>} computed Computed hex digests by algorithm
 * @param {Object<string, string>} expected Published hex digests by algorithm
 * @returns {{verified: boolean, matchedAlgs: string[], mismatch?: {algorithm: string, expected: string, actual: string}}} Verification result
 */
export declare function compareArtifactDigests(computed: Record<string, string>, expected: Record<string, string>): {
    verified: boolean;
    matchedAlgs: string[];
    mismatch?: {
        algorithm: string;
        expected: string;
        actual: string;
    };
};
/**
 * Extract a tar archive, plain or gzip-compressed, into the target directory.
 *
 * Only regular files and directories are written: symbolic links, hard
 * links, devices and FIFOs are dropped, and files get neither the owner nor
 * the permission bits the archive names. An entry whose name would leave the target directory refuses
 * the archive. The entry count and the bytes the entries declare are held to
 * a limit as the entries arrive, the bytes to the same budget the zip path
 * applies.
 *
 * @param {string} archiveFile Path to the archive
 * @param {string} targetDir Directory to extract into
 * @param {string} [kind="tar"] Archive kind label for the activity record
 * @returns {Promise<string>} The directory the contents start in: the single
 *   wrapping directory of the archive when it has one, else `targetDir`
 */
export declare function extractTarArtifact(archiveFile: string, targetDir: string, kind?: string): Promise<string>;
/**
 * Download, verify and extract the artifact a registry publishes for a purl.
 *
 * Registry documents are read through the same lookup and fetch helpers the
 * repository resolution uses, and the artifact itself is downloaded through
 * the shared HTTP client, so dry-run blocks and records the requests and the
 * host allow-list applies. A purl without a version stands for the latest
 * stable version its registry names, and the component describes that
 * version. The download file name is sanitized to a basename of the planned
 * archive kind before anything is written, so a registry answer or a purl
 * field that spells a traversal path fails the scan without a single write.
 * The bytes are digested locally and compared with the registry hashes before
 * anything is extracted; a mismatch, an unreadable digest field, or an
 * archive whose entries would leave the temporary directory aborts the scan.
 *
 * For a purl whose type is already a source reference (`github`, `bitbucket`,
 * `generic`) the function answers undefined, and the caller keeps the
 * repository behavior both modes share.
 *
 * The caller scans the returned `dirPath` and calls `cleanup()` in its
 * cleanup paths afterwards; the temporary directory and the download are
 * also removed on run reset and process exit, so a failure cannot leave
 * extracted files behind.
 *
 * @param {string} purlString Package URL string
 * @returns {Promise<Object|undefined>} `{ dirPath, artifact, parentComponent, cleanup }`,
 *   or undefined when the purl keeps repository behavior
 * @throws {PurlArtifactError} When the purl type or version cannot be scanned
 *   as an artifact, the registry publishes none, the download name, host or
 *   size is refused, or a digest mismatches
 * @throws {Error} When the download fails or the archive cannot be extracted
 */
export declare function resolvePurlArtifact(purlString: string): Promise<Object | undefined>;
/**
 * Resolve a purl source in artifact mode for a scan, and set the options the
 * scan of an extracted release needs. The CLI and the server both call this
 * before the repository resolution, and fall back to it when it answers
 * undefined.
 *
 * The BOM describes the package the purl names, whatever manifests the
 * artifact carries. A release is not a working tree: its declared
 * dependencies are read from the manifests it carries, and an install would
 * run its own build scripts for nothing and leave builders without manifests
 * claiming an empty dependency list for a project named after the temporary
 * directory. The scan directory is a temporary extraction the run removes, so
 * downstream phases keep their own artefacts out of it.
 *
 * @param {string} sourcePath Source the caller was given
 * @param {Object} options Scan options; `parentComponent`, `installDeps` and
 *   `scanPathIsTemporary` are set when an artifact was resolved
 * @returns {Promise<Object|undefined>} The result of {@link resolvePurlArtifact},
 *   or undefined when `options.purlSource` is `repo` or the purl keeps repository behavior
 * @throws {PurlArtifactError} As {@link resolvePurlArtifact} does
 */
export declare function prepareArtifactScan(sourcePath: string, options: Object): Promise<Object | undefined>;
//# sourceMappingURL=purlArtifacts.d.ts.map