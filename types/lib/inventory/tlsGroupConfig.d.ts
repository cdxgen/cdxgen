/**
 * TLS key-exchange group settings read from server and library configuration
 * files (cdxgen/cdxgen). The `cbom` path feeds these files to
 * parseTlsGroupSettings and turns every file with an explicit group setting
 * into a `protocol` cryptographic-asset component, which audit rule CBS-007
 * checks for a configuration that leaves post-quantum key exchange out.
 *
 * The settings read are exactly these, from these files only:
 *
 * - nginx: `ssl_ecdh_curve` in nginx.conf and *.conf files under nginx/
 *   directories
 * - Apache httpd: `SSLOpenSSLConfCmd Groups` and `SSLOpenSSLConfCmd Curves`
 *   in httpd.conf, apache2.conf and *.conf files under apache2/ or httpd/
 *   directories
 * - OpenSSL: `Groups` and `Curves` in the section the `system_default` chain
 *   of openssl.cnf points to; settings in sections nothing refers to are
 *   ignored. An absolute `.include` path is followed only when the caller
 *   maps it into the scanned tree (a container or rootfs scan), which is how
 *   a distribution's crypto policy, such as RHEL's
 *   /etc/crypto-policies/back-ends/opensslcnf.config, reaches the setting
 * - Java: `jdk.tls.namedGroups` in java.security
 *
 * Every format is parsed with line-based tokenizing (split, startsWith,
 * indexOf); there is no all-in-one regular expression. nginx, Apache and
 * openssl.cnf values are OpenSSL group lists, read with the OpenSSL 3.5
 * syntax (colon or slash separators, `?`, `*` and `-` prefixes, `DEFAULT`);
 * java.security values are comma separated. nginx and Apache scope a
 * directive to a server or virtual host block, so the setting reported for a
 * file is its first directive without an ML-KEM group, otherwise its last.
 * In java.security the last assignment wins, and in openssl.cnf the later of
 * `Groups` and `Curves`, which are aliases of one SSL_CONF command. A value
 * that keeps the library default (`auto`, a list with `DEFAULT` that removes
 * no ML-KEM group, an empty value and the like) is not an explicit setting
 * and yields nothing. Cipher suites, protocol versions and anything else
 * these files configure are not read here.
 */
/**
 * Reads what an absolute openssl.cnf `.include` path names inside an
 * unpacked root file system: the file, or the `.cnf` and `.conf` files of a
 * directory, in name order. Links resolve inside the root, as the image
 * would resolve them, so a path never reaches the host's own files.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} includePath The absolute path the directive names
 * @returns {{location: string, text: string}[]} Host path and text of each
 *   file read; empty when the path names nothing readable
 */
export declare function readTlsConfigInclude(rootDir: string, includePath: string): {
    location: string;
    text: string;
}[];
export declare const PQ_GROUPS: Set<string>;
/**
 * Names the configuration format a file carries TLS group settings in.
 *
 * @param {string} filePath Path of a configuration file in the scanned tree
 * @returns {string|undefined} nginx, apache, openssl-cnf or java-security
 */
export declare function tlsGroupConfigSource(filePath: string): string | undefined;
/**
 * Normalises one configured group name to its IANA name where the alias is
 * unambiguous. Leading `?` and `*` are the optional and default-key-share
 * markers of the OpenSSL SSL_CONF group-list syntax; an alias the table does
 * not name is kept as written.
 *
 * @param {string} token One configured group name
 * @returns {string} The IANA name, or the token as written
 */
export declare function normalizeGroupName(token: string): string;
/**
 * Reads the TLS group setting of one configuration file.
 *
 * @param {string} source The format, as tlsGroupConfigSource reports it
 * @param {string} text The file content
 * @param {Object} [options]
 * @param {Function} [options.readInclude] For openssl.cnf: given an absolute
 *   `.include` path, returns the `{location, text}` of each file it names
 *   inside the scanned tree (none outside it); includes are not followed
 *   without it
 * @returns {{groups: string[], hybridPq: boolean, line: number, includedFrom: (string|undefined)}|undefined}
 *   The effective setting, its groups normalised to IANA names where the
 *   alias is unambiguous, whether any group is an ML-KEM one, the 1-based
 *   line of the directive, and the location of the included file it came
 *   from when it was not the file itself; undefined when the file carries
 *   no explicit group setting
 */
export declare function parseTlsGroupSettings(source: string, text: string, options?: {
    readInclude?: Function;
}): {
    groups: string[];
    hybridPq: boolean;
    line: number;
    includedFrom: (string | undefined);
} | undefined;
/**
 * Builds the protocol cryptographic-asset component for one configuration
 * file with an explicit TLS group setting. The bom-ref is built from the
 * location relative to the scanned tree (or the rootfs root in container
 * mode), so it never carries a host path and never clashes with the
 * `crypto/protocol/tls@<version>` refs a traced run builds.
 *
 * @param {string} source The configuration format
 * @param {string} location The file path as the BOM reports it
 * @param {{groups: string[], hybridPq: boolean, line: number}} parsed
 *   The setting parseTlsGroupSettings read
 * @returns {Object} A cryptographic-asset component
 */
export declare function tlsGroupConfigComponent(source: string, location: string, parsed: {
    groups: string[];
    hybridPq: boolean;
    line: number;
}): Object;
/**
 * The TLS group configuration of an unpacked root file system: one protocol
 * component per nginx, Apache, openssl.cnf or java.security file with an
 * explicit group setting, read from the locations a distribution or JDK
 * image keeps them in. Container scans hand the cbom builder application
 * paths only, so /etc is read here, next to the image's other trust
 * material. Links resolve inside the image, and openssl.cnf includes are
 * followed there, which is how a system-wide crypto policy is read.
 *
 * @param {string} rootDir Directory holding the root file system
 * @returns {Object[]} Protocol cryptographic-asset components
 */
export declare function collectRootfsTlsGroupComponents(rootDir: string): Object[];
//# sourceMappingURL=tlsGroupConfig.d.ts.map