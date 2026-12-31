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
 * and yields nothing.
 *
 * Protocol settings beyond groups are read by parseProtocolConfigSettings
 * (#4953): nginx `ssl_protocols`/`ssl_ciphers`/`ssl_session_ticket_key`,
 * Apache `SSLProtocol`/`SSLCipherSuite`, OpenSSL `MinProtocol`/
 * `CipherString` in the same system_default chain, Java
 * `jdk.tls.disabledAlgorithms`/`jdk.certpath.disabledAlgorithms`, OpenSSH
 * `KexAlgorithms`/`Ciphers`/`MACs`/`HostKeyAlgorithms`, and strongSwan/
 * libreswan IKE and ESP proposals in ipsec.conf/swanctl.conf. Each becomes
 * a `protocol` component (tls, ssh, ike or ipsec) with the configured
 * versions and cipher suites, algorithm components for the suites'
 * constituents, forward-secrecy classification (#5006) and, for a static
 * nginx session ticket key, a related-crypto-material component naming
 * the file - never its value.
 */
import "../core/directoryOrder.js";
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
/**
 * Builds the function that reads what an OpenSSH `Include` token names
 * (sshd_config and ssh_config), for parseProtocolConfigSettings. Only files
 * inside the scanned tree are ever read: a path that resolves, through a
 * link or a `..`, outside the tree names nothing. A relative token is
 * relative to /etc/ssh, which is the directory of the top-level
 * configuration file in a source tree, and an absolute /etc/ssh/... token
 * maps to the same directory there; any other absolute token is looked up
 * below the scan root. A glob is expanded and its files are read in name
 * order, as glob(3) returns them.
 *
 * @param {Object} options
 * @param {string} options.root Scan root: the unpacked root file system in a
 *   container scan, otherwise the scanned directory
 * @param {boolean} [options.rootfs] True when root holds a root file system,
 *   where links resolve inside the image
 * @param {string} [options.configFile] Host path of the top-level file, for
 *   a source tree
 * @returns {Function} Given a token, returns the `{location, text}` of each
 *   file it names, location being the host path
 */
export declare function createOpensshIncludeReader({ root, rootfs, configFile }: {
    root: string;
    rootfs?: boolean;
    configFile?: string;
}): Function;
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
 * Whether a normalised name is a group of the alias table without ML-KEM.
 *
 * @param {string} name A name normalizeGroupName returned
 * @returns {boolean} true for a known classical group
 */
export declare function isClassicalGroupName(name: string): boolean;
/**
 * The group name of one recorded TLS group: a hex (`0x11EC`) or decimal
 * code point becomes its IANA name, and a name is normalised the way a
 * configured group list is.
 *
 * @param {string} value Recorded group
 * @returns {string} Group name
 */
export declare function tlsGroupName(value: string): string;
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
 * @returns {{groups: string[], hybridPq: boolean, line: number, includedFrom: (string|undefined), serverWide: (Object|undefined), groupList: (string|undefined)}|undefined}
 *   The effective setting, its groups normalised to IANA names where the
 *   alias is unambiguous, whether any group is an ML-KEM one, the 1-based
 *   line of the directive, and the location of the included file it came
 *   from when it was not the file itself; for nginx and Apache the list the
 *   file sets server-wide, as serverWide {groups, scope}, and for openssl.cnf
 *   the list as written, as groupList; undefined when the file carries no
 *   explicit group setting
 */
export declare function parseTlsGroupSettings(source: string, text: string, options?: {
    readInclude?: Function;
}): {
    groups: string[];
    hybridPq: boolean;
    line: number;
    includedFrom: (string | undefined);
    serverWide: (Object | undefined);
    groupList: (string | undefined);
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
 * Normalises one TLS or SSL version as configuration files spell it
 * (`TLSv1.2`, `TLSv1_2`, `TLS1_2`, `TLS_1_0`, `1.2`, `TLSv1`, `SSLv3`) to
 * `1.0` to `1.3`, `ssl2` or `ssl3`. Every protocol reader shares it.
 *
 * @param {string} token Version as written
 * @returns {string|undefined} Normalised version, or undefined when the
 *   token names no TLS or SSL version
 */
export declare function normalizeTlsVersion(token: string): string | undefined;
/**
 * The newest of several normalised TLS versions.
 *
 * @param {string[]} versions Output of normalizeTlsVersion
 * @returns {string|undefined} The newest version, undefined for none
 */
export declare function newestTlsVersion(versions: string[]): string | undefined;
/**
 * Whether a protocol component states a newest version below TLS 1.3. The
 * hybrid groups exist in TLS 1.3 only, so whatever group list stands beside
 * it, the key exchange is classical.
 *
 * @param {Object} component Protocol component
 * @returns {boolean} true when TLS 1.3 is switched off
 */
export declare function isBelowTls13(component: Object): boolean;
/**
 * The weakest of several normalised TLS versions, the one rules judge a
 * configuration by.
 *
 * @param {string[]} versions Output of normalizeTlsVersion
 * @returns {string|undefined} The weakest version
 */
export declare function weakestTlsVersion(versions: string[]): string | undefined;
/**
 * Splits an OpenSSL-style cipher string into the entries that select
 * suites. OpenSSL separates entries with colons, commas or spaces. Removal
 * (`!X`, `-X`) and reordering (`+X`) entries are applied to the suites the
 * string names and are not entries themselves, and a `TLSv1.3`
 * or `SSL` protocol prefix (Apache `SSLCipherSuite TLSv1.3 ...`) and an
 * `@SECLEVEL=` or `@STRENGTH` setting are not suites.
 *
 * @param {string} value Cipher string as configured
 * @returns {string[]} Selecting entries in order
 */
export declare function cipherListEntries(value: string): string[];
/**
 * True when a cipher entry is an OpenSSL selection keyword or combination
 * (`HIGH`, `DEFAULT`, `ALL`, `EECDH+AESGCM`, `kRSA`) rather than one suite
 * name. Such entries expand differently per library and version, so they
 * leave forward secrecy unknown.
 *
 * @param {string} entry Cipher entry
 * @returns {boolean} Whether the entry is a keyword
 */
export declare function isCipherKeyword(entry: string): boolean;
/**
 * Forward secrecy of a configured suite list, as the
 * `cdx:crypto:tls:forwardSecrecy` value: "false" when any named suite lacks
 * it, "true" when every entry is a named suite that has it, and undefined
 * when a keyword leaves the answer to the library.
 *
 * @param {string[]} suites Output of cipherListEntries
 * @returns {string|undefined} Property value or undefined
 */
export declare function cipherListForwardSecrecy(suites: string[]): string | undefined;
/**
 * Reads the protocol settings of one configuration file beyond its TLS
 * groups (#4953). Dispatched on the source tlsGroupConfigSource reports.
 *
 * @param {string} source Configuration format
 * @param {string} text File content
 * @param {Object} [options] Same options as parseTlsGroupSettings
 * @returns {Object|undefined} Parsed protocol settings, or undefined when
 *   the file carries no explicit protocol/cipher/SSH/IPsec setting
 */
export declare function parseProtocolConfigSettings(source: string, text: string, options?: Object): Object | undefined;
/**
 * The registry table names of the algorithms one cipher suite is built
 * from: its cipher, its digest/PRF, and its key-exchange family. A suite
 * name the table cannot size (an OpenSSL alias such as `ALL`) yields only
 * the parts that resolve.
 *
 * @param {string} suite Cipher suite name (OpenSSL or IANA)
 * @returns {string[]} Registry table names, cipher first
 */
export declare function suiteConstituentNames(suite: string): string[];
/**
 * Whether one cipher suite negotiates ephemeral key exchange. An IANA name
 * (`TLS_..._WITH_...`) is ephemeral only when its key-exchange part is
 * ECDHE or DHE; a TLS 1.3 IANA name has no `_WITH_` part because its key
 * exchange is ephemeral by design. An OpenSSL name is ephemeral when it
 * names ECDHE, DHE or their older spellings EECDH and EDH. Static RSA
 * (`AES128-SHA`, `TLS_RSA_WITH_AES_128_CBC_SHA`), static ECDH/DH, PSK and
 * anonymous suites are not.
 *
 * @param {string} suite Cipher suite name
 * @returns {boolean|undefined} True when the suite has forward secrecy,
 *   undefined for an OpenSSL keyword such as `HIGH` or `EECDH+AESGCM`
 */
export declare function suiteForwardSecret(suite: string): boolean | undefined;
/**
 * Whether a name is the one cdxgen gives the combiner of an IKE hybrid key
 * exchange. No OID names such a pair.
 *
 * @param {string} name A component name
 * @returns {boolean} true for a name such as `x25519-ke1_mlkem768`
 */
export declare function isIkeCombinerName(name: string): boolean;
/**
 * The algorithm components a protocol configuration names: the constituents
 * of its TLS cipher suites, its SSH ciphers/MACs/host-key algorithms, or
 * the ciphers and digests of its IPsec proposals.
 *
 * @param {string} source Configuration format
 * @param {string} location File path as the BOM reports it
 * @param {Object} parsed Output of parseProtocolConfigSettings
 * @returns {Object[]} Algorithm cryptographic-asset components, deduped by bom-ref
 */
export declare function protocolConfigAlgorithmComponents(source: string, location: string, parsed: Object): Object[];
/**
 * The bom-refs a protocol names for its key-exchange groups. A hybrid group
 * is named by its combiner, so that its halves are not read as groups the
 * setting offers on their own.
 *
 * @param {string[]} groups Group names, normalised
 * @returns {string[]} The distinct bom-refs
 */
export declare function tlsGroupAlgorithmRefs(groups: string[]): string[];
/**
 * The algorithm components of the key-exchange groups a setting names.
 *
 * @param {string} source Configuration format
 * @param {string} location File path as the BOM reports it
 * @param {string[]} groups Group names, normalised
 * @param {number} line Line of the setting
 * @returns {Object[]} One component per algorithm and combiner
 */
export declare function tlsGroupAlgorithmComponents(source: string, location: string, groups: string[], line: number): Object[];
/**
 * The dependencies of the hybrid combiners among components on their halves,
 * which tells the migration rules that a half is used through the pair.
 *
 * @param {Object[]} components Cryptographic-asset components of a BOM
 * @returns {Object[]} Dependency rows
 */
export declare function hybridCombinerDependencies(components: Object[]): Object[];
/**
 * The related-crypto-material component for a static nginx session ticket
 * key file (#5006): it names the file and where the directive points at
 * it, and never reads the key. Empty when no static key is configured.
 *
 * @param {string} location Configuration file location as the BOM reports it
 * @param {Object} parsed Output of parseProtocolConfigSettings
 * @returns {Object[]} Zero or one component
 */
export declare function sessionTicketKeyComponents(location: string, parsed: Object): Object[];
/**
 * Builds the protocol component for a non-TLS protocol configuration
 * (SSH, IKE/IPsec), and for a TLS file that sets no groups through
 * tlsGroupConfigComponent. The caller merges TLS groups and protocol
 * settings of one file into a single tlsGroupConfigComponent call.
 *
 * @param {string} source Configuration format
 * @param {string} location File path as the BOM reports it
 * @param {Object} parsed Output of parseProtocolConfigSettings
 * @returns {Object} A cryptographic-asset component
 */
export declare function protocolConfigComponent(source: string, location: string, parsed: Object): Object;
/**
 * The files of one directory tree of an unpacked root file system, each with
 * the path the image names it by. Links resolve inside the image.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} tree Directory inside it, such as `etc/haproxy`
 * @returns {{location: string, text: string}[]} The readable files
 */
export declare function readRootfsTreeFiles(rootDir: string, tree: string): {
    location: string;
    text: string;
}[];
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