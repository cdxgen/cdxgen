export declare const ROOTFS_CERT_LIMITS: Readonly<{
    maxFileBytes: number;
    maxFiles: 20000;
    maxEntries: 500000;
    maxDepth: 12;
}>;
/**
 * True when the path contains the given name as a whole directory: with
 * separators normalised to `/`, at the start of the path or after a `/`,
 * and at the end or before a `/`. `certifi` matches
 * `site-packages/certifi/cacert.pem` but not the certifi inside
 * `ca-certificates` or `certifi-bundle`.
 *
 * @param {string} filePath path to check
 * @param {string} entry directory name to look for
 * @returns {boolean} whether the path holds the name as a whole directory
 */
export declare function pathHasWholeDirectory(filePath: string, entry: string): boolean;
/**
 * The trust domain whose system location the path lies in: `ca-store` for
 * the CA store rows of the coverage table, `apt`, `rpm` or `apk` for the
 * repository-keyring rows, and undefined for a path outside them. A
 * directory row matches as a whole directory and a file row only when the
 * path names the file, with separators normalised to `/`, so an absolute
 * host path, a path inside an extracted image, an in-image path without a
 * leading slash and a Windows path all match, while a project's own
 * `deploy/keyrings` directory never does.
 *
 * @param {string} filePath path to check
 * @returns {string|undefined} the trust domain, or undefined
 */
export declare function systemTrustDomainForPath(filePath: string): string | undefined;
/**
 * True when a path lies in a system CA store location: one of the coverage
 * table's directories (CA_STORE_DIRS) as a whole directory, or the single
 * trust-store file (CA_STORE_FILES) when the path names the file itself,
 * the `ca-store` rows systemTrustDomainForPath reads. Separators are
 * normalised to `/`, so Windows paths match too. A directory entry counts
 * as a whole directory only with a `/` or the start of the path before it
 * and a `/` or the end of the path after it, and the file entry must end
 * the path, so a project's own `deploy/ca-certificates` directory, a
 * `ca-certificates.crt` file, a `ca-certificates-extra` directory and a
 * directory that holds the file's name (`etc/ssl/cert.pem/x.pem`) never
 * match, while an absolute host path, a path inside an extracted image and
 * an in-image path without a leading slash all do.
 *
 * @param {string} filePath path to check
 * @returns {boolean} whether the path is a system CA store location
 */
export declare function isSystemCaStorePath(filePath: string): boolean;
/**
 * The sourceType a crypto file found at a path carries: `ca-store` for the
 * system CA store rows, `language-bundle` for the certifi and botocore
 * bundles, `server-config` and `java-truststore` for the server and JDK
 * locations, and `generic` for everything else. Both producers that walk a
 * tree name their files with this function, so a file found in a source
 * scan and in an image carries one label.
 *
 * @param {string} filePath path of the file
 * @returns {string} the sourceType
 */
export declare function deriveCryptoSourceType(filePath: string): string;
/**
 * Pure-JS inventory of the certificate locations trustinspector's rootfs
 * mode covers, plus Kubernetes TLS secrets and Android pins. Used when the
 * plugin is not available. Produces components through the shared
 * CertificateCollector, so bom-refs, names and deduplication match the other
 * producers; locations are root-relative ("/etc/ssl/certs/x.crt").
 *
 * Every access stays inside the root: symlinks (files or directories) are
 * skipped, only regular files are opened, and the walk is bounded by entry,
 * file, size and depth limits.
 *
 * @param {string} rootDir extracted root filesystem
 * @param {object} [limits] overrides for ROOTFS_CERT_LIMITS (tests);
 *   `publicKeysOnly: true` skips the certificate locations and the
 *   certificates the content sweep finds, and keeps the ssh locations and
 *   the private keys, OpenSSH containers, OpenPGP keys and keystores of the
 *   sweep, for a caller whose other producer already lists the certificates
 * @returns {{components: object[], dependencies: object[], warnings: string[]}}
 */
export declare function collectRootfsCertificates(rootDir: string, limits?: object): {
    components: object[];
    dependencies: object[];
    warnings: string[];
};
//# sourceMappingURL=rootfsCerts.d.ts.map