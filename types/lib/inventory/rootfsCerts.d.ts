import "../core/directoryOrder.js";
export declare const ROOTFS_CERT_LIMITS: Readonly<{
    maxFileBytes: number;
    maxFiles: 20000;
    maxEntries: 500000;
    maxDepth: 12;
    maxSweepDepth: 64;
}>;
/**
 * Where the package managers keep the keys they trust, by trust domain: the
 * repository-keyring rows of the same coverage table. `fileLevel` marks the
 * directories where a file the Node reader cannot decode is still listed, as
 * one component for the file. `inline` marks a directory whose files carry
 * keys inside other text, which the repository readers take out themselves.
 */
export declare const PACKAGE_KEY_LOCATIONS: readonly ({
    domain: string;
    dirs: string[];
    files: string[];
    fileLevel: boolean;
    inline?: undefined;
} | {
    domain: string;
    dirs: string[];
    inline?: undefined;
    fileLevel?: undefined;
    files?: undefined;
} | {
    domain: string;
    dirs: string[];
    inline: boolean;
    fileLevel?: undefined;
    files?: undefined;
} | {
    inline?: undefined;
    domain: string;
    dirs: string[];
    fileLevel: boolean;
    files?: undefined;
} | {
    inline?: undefined;
    dirs?: undefined;
    fileLevel?: undefined;
    domain: string;
    files: string[];
})[];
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
 * The trust domain whose system location the path lies in: `ca-distrusted`
 * for the blocklists of a CA store, `ca-store` for the CA store rows of the
 * coverage table, the package manager (`apt`, `rpm`, `apk`, `pacman`, `xbps`
 * or `portage`) for the repository-keyring rows, and undefined for a path
 * outside them or for a plain certificate file directly in a p11-kit trust
 * source, which is listed there and not trusted. A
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
 * system CA store rows, `ca-blocklist` for their blocklists, `ca-deselected`
 * for a certificate a p11-kit trust source lists without trusting it,
 * `language-bundle` for the certifi and botocore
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
 * mode covers, of the certificates and keys found anywhere else in the tree,
 * and of the Kubernetes TLS secrets and Android pins. Produces components
 * through the shared CertificateCollector, so bom-refs, names and
 * deduplication match the other producers; locations are root-relative
 * ("/etc/ssl/certs/x.crt").
 *
 * Every access stays inside the root: symlinks (files or directories) are
 * skipped, only regular files are opened, and the walk is bounded by entry,
 * file, size and depth limits.
 *
 * Each warning is returned once and at most 100 are returned, the last of
 * them saying that further ones were left out. Warnings hold paths taken from
 * the tree, so a caller that prints them must escape them.
 *
 * @param {string} rootDir extracted root filesystem
 * @param {object} [limits] overrides for ROOTFS_CERT_LIMITS (tests)
 * @returns {{components: object[], dependencies: object[], warnings: string[]}}
 */
export declare function collectRootfsCertificates(rootDir: string, limits?: object): {
    components: object[];
    dependencies: object[];
    warnings: string[];
};
//# sourceMappingURL=rootfsCerts.d.ts.map