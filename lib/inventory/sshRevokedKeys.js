// The files that hold revoked SSH keys: those sshd_config names in RevokedKeys
// (sshd_config(5)) and ssh_config in RevokedHostKeys (ssh_config(5)), and any
// file named revoked_keys. A key or certificate listed there is one sshd or
// ssh refuses, so it is marked as a `@revoked` known_hosts line is.

// sshd_config, ssh_config, their drop-in files and a user's ~/.ssh/config.
export const SSH_CONFIG_GLOB =
  "**/{sshd_config,ssh_config,.ssh/config,sshd_config.d/*.conf,ssh_config.d/*.conf}";

const MAX_PATHS_PER_CONFIG = 64;
const REVOKED_KEYWORD = /^\s*revoked(?:host)?keys(?:\s*=\s*|\s+)(.+)$/i;
const DEFAULT_NAME = "revoked_keys";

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
export function configuredRevokedKeyPaths(text) {
  const paths = new Set();
  for (const line of String(text).split(/\r?\n/)) {
    const match = REVOKED_KEYWORD.exec(line);
    if (!match) {
      continue;
    }
    for (const [, quoted, plain] of match[1].matchAll(/"([^"]*)"|([^\s"]+)/g)) {
      if (plain?.startsWith("#") || paths.size >= MAX_PATHS_PER_CONFIG) {
        break;
      }
      const path = (quoted ?? plain)
        .replace(/^(?:~|%d|%h)(?=\/)/, "")
        .replace(/^(?:\.?\/)+/, "");
      if (path && path.toLowerCase() !== "none" && !path.includes("%")) {
        paths.add(path);
      }
    }
  }
  return [...paths];
}

/**
 * Whether a file lists revoked keys.
 *
 * @param {string} location path of the file, relative to the scanned tree or
 *   to the root of the image
 * @param {Iterable<string>} configured paths the configurations name
 * @returns {boolean}
 */
export function isRevokedKeyFile(location, configured = []) {
  const path = String(location).replace(/\\/g, "/").replace(/^\/+/, "");
  if (path === DEFAULT_NAME || path.endsWith(`/${DEFAULT_NAME}`)) {
    return true;
  }
  for (const named of configured) {
    if (path === named || path.endsWith(`/${named}`)) {
      return true;
    }
  }
  return false;
}
