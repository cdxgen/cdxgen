export declare const SSH_CONFIG_GLOB = "**/{sshd_config,ssh_config,.ssh/config,sshd_config.d/*.conf,ssh_config.d/*.conf}";
/**
 * The revoked-key files a configuration names, as paths relative to the root
 * of the file system. A leading `~/`, `%d/` or `%h/` is dropped, so the path
 * matches the file in any home directory; a path with another token names no
 * file that can be known, and `none` names none. Settings of Host and Match
 * blocks count, because they revoke for the connections they cover.
 *
 * @param {string} text sshd_config or ssh_config contents
 * @returns {string[]} paths without a leading slash
 */
export declare function configuredRevokedKeyPaths(text: string): string[];
/**
 * Whether a file lists revoked keys.
 *
 * @param {string} location path of the file, relative to the scanned tree or
 *   to the root of the image
 * @param {Iterable<string>} configured paths the configurations name
 * @returns {boolean}
 */
export declare function isRevokedKeyFile(location: string, configured?: Iterable<string>): boolean;
//# sourceMappingURL=sshRevokedKeys.d.ts.map