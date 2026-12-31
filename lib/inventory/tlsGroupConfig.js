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

import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { applyAlgorithmProperties } from "./cryptoAlgorithmFamily.js";
import { buildAlgorithmBomRef, canonicalAlgorithm } from "./cryptoIdentity.js";
import { applyCipherString } from "./opensslCipherString.js";
import { HYBRID_GROUP_HALVES, hybridCombinerBomRef } from "./tracedCrypto.js";

// Bounds on what one .include directive reads: the files of an included
// directory, and the size of each file.
const MAX_INCLUDE_FILES = 32;
const MAX_INCLUDE_BYTES = 1024 * 1024;

/**
 * The host path of an image path, resolved inside the root file system and
 * checked to lie below it. rootfsReadPath already resolves links inside the
 * root; the prefix check states the containment where every file read in
 * this module can see it.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} imagePath Path inside the image
 * @returns {string|undefined} The host path, or undefined outside the root
 */
function hostPathInRoot(rootDir, imagePath) {
  const root = resolve(rootDir);
  const hostPath = resolve(rootfsReadPath(rootDir, imagePath));
  if (hostPath !== root && !hostPath.startsWith(`${root}${sep}`)) {
    return undefined;
  }
  return hostPath;
}

const CRYPTO_POLICY_BACK_ENDS = "/etc/crypto-policies/back-ends/";

/**
 * The file a RHEL crypto-policies back-end link points to, for an image
 * whose links were not unpacked. update-crypto-policies links
 * /etc/crypto-policies/back-ends/<name>.config to
 * /usr/share/crypto-policies/<POLICY>/<name>.txt when the policy in
 * /etc/crypto-policies/config is a plain policy name; a policy with
 * subpolicies (DEFAULT:PQ) is written into back-ends as regular files, which
 * the image keeps. Only the plain form is mapped.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} includePath The back-end path an include names
 * @returns {string|undefined} The image path of the policy file
 */
function cryptoPolicyBackEndTarget(rootDir, includePath) {
  if (
    !includePath.startsWith(CRYPTO_POLICY_BACK_ENDS) ||
    !includePath.endsWith(".config")
  ) {
    return undefined;
  }
  const backEnd = includePath.slice(
    CRYPTO_POLICY_BACK_ENDS.length,
    -".config".length,
  );
  if (!backEnd || backEnd.includes("/") || backEnd.startsWith(".")) {
    return undefined;
  }
  let policy;
  try {
    const configPath = hostPathInRoot(rootDir, "/etc/crypto-policies/config");
    const stats = configPath ? statSync(configPath) : undefined;
    if (!stats?.isFile() || stats.size > 4096) {
      return undefined;
    }
    policy = readFileSync(configPath, "utf-8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line && !line.startsWith("#"));
  } catch {
    return undefined;
  }
  // A plain policy name is upper-case letters, digits, dashes and
  // underscores; anything else (a subpolicy, a path) is not mapped.
  if (!policy || !/^[A-Z0-9_-]{1,64}$/.test(policy)) {
    return undefined;
  }
  return `/usr/share/crypto-policies/${policy}/${backEnd}.txt`;
}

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
export function readTlsConfigInclude(rootDir, includePath) {
  const readOne = (imagePath) => {
    const hostPath = hostPathInRoot(rootDir, imagePath);
    if (!hostPath) {
      return undefined;
    }
    try {
      const stats = statSync(hostPath);
      if (!stats.isFile() || stats.size > MAX_INCLUDE_BYTES) {
        return undefined;
      }
      return { location: hostPath, text: readFileSync(hostPath, "utf-8") };
    } catch {
      return undefined;
    }
  };
  const includeHostPath = hostPathInRoot(rootDir, includePath);
  let stats;
  try {
    if (!includeHostPath) {
      throw new Error("outside the root file system");
    }
    stats = statSync(includeHostPath);
  } catch {
    const policyPath = cryptoPolicyBackEndTarget(rootDir, includePath);
    const policy = policyPath ? readOne(policyPath) : undefined;
    return policy ? [policy] : [];
  }
  if (!stats.isDirectory()) {
    const one = readOne(includePath);
    return one ? [one] : [];
  }
  let names;
  try {
    names = readdirSync(includeHostPath);
  } catch {
    return [];
  }
  return names
    .filter((name) => name.endsWith(".cnf") || name.endsWith(".conf"))
    .sort()
    .slice(0, MAX_INCLUDE_FILES)
    .map((name) => readOne(join(includePath, name)))
    .filter(Boolean);
}

// Whether one file name matches one path segment of an Include pattern,
// with the glob(3) wildcards `*`, `?` and `[...]` (a leading `!` or `^`
// negates a class, `a-z` is a range); everything else is literal. The
// segment comes from a scanned configuration file, so it is matched by
// hand rather than compiled into a regular expression: a malformed class
// such as `[z-a]` matches nothing instead of throwing, and the matcher
// backtracks only over `*`, keeping the work bounded by name times pattern.
function globSegmentMatches(segment, name) {
  // The class starting at `index` (the `[`), as {matches(char), end}, or
  // undefined when it has no closing bracket and the `[` is literal.
  const parseClass = (index) => {
    let cursor = index + 1;
    let negated = false;
    if (segment[cursor] === "!" || segment[cursor] === "^") {
      negated = true;
      cursor++;
    }
    const ranges = [];
    let first = true;
    while (cursor < segment.length && (first || segment[cursor] !== "]")) {
      first = false;
      const low = segment[cursor];
      if (
        segment[cursor + 1] === "-" &&
        cursor + 2 < segment.length &&
        segment[cursor + 2] !== "]"
      ) {
        ranges.push([low, segment[cursor + 2]]);
        cursor += 3;
      } else {
        ranges.push([low, low]);
        cursor++;
      }
    }
    if (cursor >= segment.length) {
      return undefined;
    }
    return {
      end: cursor,
      matches: (char) =>
        ranges.some(([low, high]) => low <= char && char <= high) !== negated,
    };
  };
  let patternIndex = 0;
  let nameIndex = 0;
  let starPattern = -1;
  let starName = 0;
  while (nameIndex < name.length) {
    const token = segment[patternIndex];
    if (token === "*") {
      starPattern = patternIndex++;
      starName = nameIndex;
      continue;
    }
    if (patternIndex < segment.length) {
      if (token === "?") {
        patternIndex++;
        nameIndex++;
        continue;
      }
      if (token === "[") {
        const charClass = parseClass(patternIndex);
        if (charClass) {
          if (charClass.matches(name[nameIndex])) {
            patternIndex = charClass.end + 1;
            nameIndex++;
            continue;
          }
        } else if (name[nameIndex] === "[") {
          patternIndex++;
          nameIndex++;
          continue;
        }
      } else if (token === name[nameIndex]) {
        patternIndex++;
        nameIndex++;
        continue;
      }
    }
    if (starPattern < 0) {
      return false;
    }
    patternIndex = starPattern + 1;
    nameIndex = ++starName;
  }
  while (segment[patternIndex] === "*") {
    patternIndex++;
  }
  return patternIndex === segment.length;
}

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
export function createOpensshIncludeReader({ root, rootfs, configFile }) {
  const resolvedRoot = resolve(root);
  let realRoot;
  try {
    realRoot = realpathSync(resolvedRoot);
  } catch {
    return () => [];
  }
  const baseDir = rootfs ? "/etc/ssh" : dirname(resolve(configFile || root));
  // The host path a virtual path stands for, or undefined outside the tree.
  const toHost = (virtualPath) => {
    if (rootfs) {
      return hostPathInRoot(root, virtualPath);
    }
    try {
      const real = realpathSync(virtualPath);
      return real === realRoot || real.startsWith(`${realRoot}${sep}`)
        ? real
        : undefined;
    } catch {
      return undefined;
    }
  };
  const virtualPathOf = (token) => {
    if (rootfs) {
      return token.startsWith("/") ? token : `/etc/ssh/${token}`;
    }
    if (token.startsWith("/etc/ssh/")) {
      return join(baseDir, token.slice("/etc/ssh/".length));
    }
    return token.startsWith("/")
      ? join(resolvedRoot, token)
      : join(baseDir, token);
  };
  const expand = (virtualPath) => {
    const isAbsolute =
      virtualPath.startsWith("/") || /^[A-Za-z]:/.test(virtualPath);
    const segments = virtualPath.split(/[\\/]/);
    let prefixes = [segments.shift() || ""];
    if (!isAbsolute) {
      prefixes = [""];
    }
    for (const segment of segments) {
      if (!segment) {
        continue;
      }
      const next = [];
      for (const prefix of prefixes) {
        if (!/[*?[]/.test(segment)) {
          next.push(`${prefix}/${segment}`);
          continue;
        }
        const dir = toHost(prefix || "/");
        let names;
        try {
          names = dir ? readdirSync(dir) : [];
        } catch {
          names = [];
        }
        for (const name of names.sort()) {
          if (name.startsWith(".") && !segment.startsWith(".")) {
            continue;
          }
          if (globSegmentMatches(segment, name)) {
            next.push(`${prefix}/${name}`);
          }
        }
        if (next.length > MAX_INCLUDE_FILES * 4) {
          break;
        }
      }
      prefixes = next;
    }
    return prefixes;
  };
  return (token) => {
    const found = [];
    for (const candidate of expand(virtualPathOf(String(token)))) {
      let hostPath = toHost(candidate);
      if (!hostPath && rootfs) {
        const policyPath = cryptoPolicyBackEndTarget(root, candidate);
        hostPath = policyPath ? hostPathInRoot(root, policyPath) : undefined;
      }
      if (!hostPath) {
        continue;
      }
      try {
        const stats = statSync(hostPath);
        if (!stats.isFile() || stats.size > MAX_INCLUDE_BYTES) {
          continue;
        }
        found.push({
          location: hostPath,
          text: readFileSync(hostPath, "utf-8"),
        });
      } catch {
        // An unreadable file is skipped, as sshd skips it with a warning.
      }
      if (found.length >= MAX_INCLUDE_FILES) {
        break;
      }
    }
    return found;
  };
}

const GROUP_ALIASES = {
  x25519: "x25519",
  curve25519: "x25519",
  x448: "x448",
  curve448: "x448",
  secp256r1: "secp256r1",
  prime256v1: "secp256r1",
  "p-256": "secp256r1",
  p256: "secp256r1",
  secp384r1: "secp384r1",
  "p-384": "secp384r1",
  p384: "secp384r1",
  secp521r1: "secp521r1",
  "p-521": "secp521r1",
  p521: "secp521r1",
  brainpoolp256r1: "brainpoolP256r1",
  brainpoolp384r1: "brainpoolP384r1",
  brainpoolp512r1: "brainpoolP512r1",
  brainpoolp256r1tls13: "brainpoolP256r1tls13",
  brainpoolp384r1tls13: "brainpoolP384r1tls13",
  brainpoolp512r1tls13: "brainpoolP512r1tls13",
  ffdhe2048: "ffdhe2048",
  ffdhe3072: "ffdhe3072",
  ffdhe4096: "ffdhe4096",
  ffdhe6144: "ffdhe6144",
  ffdhe8192: "ffdhe8192",
  mlkem512: "MLKEM512",
  mlkem768: "MLKEM768",
  mlkem1024: "MLKEM1024",
  x25519mlkem768: "X25519MLKEM768",
  secp256r1mlkem768: "SecP256r1MLKEM768",
  secp384r1mlkem1024: "SecP384r1MLKEM1024",
  x25519kyber768draft00: "X25519Kyber768Draft00",
  curvesm2: "curveSM2",
  curvesm2mlkem768: "curveSM2MLKEM768",
};

// The groups whose key exchange includes ML-KEM: the hybrids that pair a
// classical curve with a (pre-standard or standardized) ML-KEM, and pure
// ML-KEM.
export const PQ_GROUPS = new Set([
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "curveSM2MLKEM768",
  "X25519Kyber768Draft00",
  "MLKEM512",
  "MLKEM768",
  "MLKEM1024",
]);

// Values that mean "use the library default" rather than naming groups.
const DEFAULT_VALUES = new Set(["auto", "null", "system", "default"]);

/**
 * Names the configuration format a file carries TLS group settings in.
 *
 * @param {string} filePath Path of a configuration file in the scanned tree
 * @returns {string|undefined} nginx, apache, openssl-cnf or java-security
 */
export function tlsGroupConfigSource(filePath) {
  const parts = String(filePath || "").split(/[\\/]/);
  const base = (parts.pop() || "").toLowerCase();
  const directories = parts.map((part) => part.toLowerCase());
  if (
    base === "nginx.conf" ||
    (base.endsWith(".conf") && directories.includes("nginx"))
  ) {
    return "nginx";
  }
  if (
    base === "httpd.conf" ||
    base === "apache2.conf" ||
    (base.endsWith(".conf") &&
      (directories.includes("apache2") || directories.includes("httpd")))
  ) {
    return "apache";
  }
  if (base === "openssl.cnf") {
    return "openssl-cnf";
  }
  if (base === "java.security") {
    return "java-security";
  }
  if (
    base === "sshd_config" ||
    base === "ssh_config" ||
    directories.includes("sshd_config.d") ||
    directories.includes("ssh_config.d") ||
    (directories.includes("ssh") &&
      (base.startsWith("sshd_config") || base.startsWith("ssh_config")))
  ) {
    return "openssh";
  }
  if (base === "ipsec.conf" || base === "swanctl.conf") {
    return "ipsec";
  }
  return undefined;
}

/**
 * Normalises one configured group name to its IANA name where the alias is
 * unambiguous. Leading `?` and `*` are the optional and default-key-share
 * markers of the OpenSSL SSL_CONF group-list syntax; an alias the table does
 * not name is kept as written.
 *
 * @param {string} token One configured group name
 * @returns {string} The IANA name, or the token as written
 */
export function normalizeGroupName(token) {
  let name = String(token || "").trim();
  while (name.startsWith("?") || name.startsWith("*")) {
    name = name.slice(1);
  }
  name = name.trim();
  const alias = name.toLowerCase();
  // hasOwn, because the token is untrusted and "constructor" is not a group.
  return Object.hasOwn(GROUP_ALIASES, alias) ? GROUP_ALIASES[alias] : name;
}

const ALIASED_GROUPS = new Set(Object.values(GROUP_ALIASES));

/**
 * Whether a normalised name is a group of the alias table without ML-KEM.
 *
 * @param {string} name A name normalizeGroupName returned
 * @returns {boolean} true for a known classical group
 */
export function isClassicalGroupName(name) {
  return ALIASED_GROUPS.has(name) && !PQ_GROUPS.has(name);
}

// TLS supported-group code points (IANA TLS Supported Groups registry) that a
// traced handshake or a BOM may record instead of the group name.
const TLS_GROUP_CODE_POINTS = {
  23: "secp256r1",
  24: "secp384r1",
  25: "secp521r1",
  26: "brainpoolP256r1",
  27: "brainpoolP384r1",
  28: "brainpoolP512r1",
  29: "x25519",
  30: "x448",
  31: "brainpoolP256r1tls13",
  32: "brainpoolP384r1tls13",
  33: "brainpoolP512r1tls13",
  41: "curveSM2",
  256: "ffdhe2048",
  257: "ffdhe3072",
  258: "ffdhe4096",
  259: "ffdhe6144",
  260: "ffdhe8192",
  512: "MLKEM512",
  513: "MLKEM768",
  514: "MLKEM1024",
  4587: "SecP256r1MLKEM768",
  4588: "X25519MLKEM768",
  4589: "SecP384r1MLKEM1024",
  4590: "curveSM2MLKEM768",
  25497: "X25519Kyber768Draft00",
};

/**
 * The group name of one recorded TLS group: a hex (`0x11EC`) or decimal
 * code point becomes its IANA name, and a name is normalised the way a
 * configured group list is.
 *
 * @param {string} value Recorded group
 * @returns {string} Group name
 */
export function tlsGroupName(value) {
  const text = String(value || "").trim();
  let codePoint;
  if (/^0x[0-9a-f]{1,4}$/i.test(text)) {
    codePoint = Number.parseInt(text.slice(2), 16);
  } else if (/^\d{1,5}$/.test(text)) {
    codePoint = Number.parseInt(text, 10);
  }
  if (codePoint !== undefined) {
    return TLS_GROUP_CODE_POINTS[codePoint] || text;
  }
  return normalizeGroupName(text);
}

function stripComment(line, commentToken) {
  const index = line.indexOf(commentToken);
  return index >= 0 ? line.slice(0, index) : line;
}

function unquote(value) {
  const text = String(value || "").trim();
  if (
    text.length >= 2 &&
    (text[0] === '"' || text[0] === "'") &&
    text.at(-1) === text[0]
  ) {
    return text.slice(1, -1).trim();
  }
  return text;
}

/**
 * Reads an OpenSSL group list, the syntax nginx `ssl_ecdh_curve`, Apache
 * `SSLOpenSSLConfCmd Groups` and openssl.cnf `Groups` all hand to
 * SSL_CTX_set1_groups_list: names separated by colons, and since OpenSSL 3.5
 * also tuples separated by slashes, with `?` (optional) and `*` (send a key
 * share) prefixes, `-` to remove a group and `DEFAULT` for the library's own
 * list.
 *
 * @param {string} value The configured list
 * @returns {{tokens: string[], includesDefault: boolean, removesPq: boolean}}
 */
function readOpensslGroupList(value) {
  const tokens = [];
  let includesDefault = false;
  let removesPq = false;
  for (const raw of unquote(value).split(/[\s:/]+/)) {
    if (!raw) {
      continue;
    }
    if (raw.startsWith("-")) {
      if (PQ_GROUPS.has(normalizeGroupName(raw.slice(1)))) {
        removesPq = true;
      }
      continue;
    }
    if (normalizeGroupName(raw).toUpperCase() === "DEFAULT") {
      includesDefault = true;
      continue;
    }
    tokens.push(raw);
  }
  return { tokens, includesDefault, removesPq };
}

// The explicit groups of an OpenSSL group list, or undefined when the list
// keeps the library default and removes no ML-KEM group: such a list is not
// an explicit replacement of the default.
function opensslListTokens(value) {
  const list = readOpensslGroupList(value);
  if (list.includesDefault && !list.removesPq) {
    return undefined;
  }
  return list.tokens;
}

/**
 * The explicit group directives of a file, as { line, tokens }. nginx and
 * Apache scope a directive to its server or virtual host block, so a file
 * with several blocks has several effective settings: the one reported is
 * the first that offers no ML-KEM group, otherwise the last, so a classical
 * block is never hidden behind a hybrid one.
 */
function selectGroupDirective(directives) {
  let found;
  for (const { value, line } of directives) {
    if (DEFAULT_VALUES.has(unquote(value).toLowerCase())) {
      continue;
    }
    const tokens = opensslListTokens(value);
    if (!tokens?.length) {
      continue;
    }
    found = { line, tokens };
    if (!tokens.some((token) => PQ_GROUPS.has(normalizeGroupName(token)))) {
      return found;
    }
  }
  return found;
}

// The logical lines of a file whose lines ending in a backslash continue on
// the next, each with the number of its first line.
function continuedLines(lines) {
  const out = [];
  for (let index = 0; index < lines.length; index++) {
    const line = index + 1;
    let text = lines[index];
    while (text.endsWith("\\") && index + 1 < lines.length) {
      text = `${text.slice(0, -1)} ${lines[++index]}`;
    }
    out.push({ text, line });
  }
  return out;
}

// The words of an Apache directive line, without their quotes.
function apacheWords(text) {
  const trimmed = text.trim();
  return trimmed.startsWith("#")
    ? []
    : stripComment(trimmed, "#")
        .split(/\s+/)
        .map((word) => word.replace(/^["']+|["']+$/g, ""))
        .filter(Boolean);
}

/**
 * The group list an nginx file sets for every server that states none: an
 * ssl_ecdh_curve or ssl_conf_command Groups directive directly in an `http`
 * block (scope "http"), or at the top level of the file (scope "file"), which
 * is in the `http` block only when the file is included there. Directives of
 * a `server`, `stream` or `mail` block and of the upstream side are not
 * inherited by other files.
 *
 * @param {string[]} lines File lines
 * @returns {{groups: string[], scope: string}|undefined}
 */
function nginxServerWideGroups(lines) {
  const root = nginxBlocks(lines);
  const levels = [
    ["http", root.blocks.filter(({ name }) => name === "http")],
    ["file", [root]],
  ];
  for (const [scope, blocks] of levels) {
    const settings = blocks
      .flatMap(({ statements }) => statements.map(nginxTlsSetting))
      .filter((setting) => setting?.command === "groups" && !setting.upstream);
    // ssl_conf_command is applied after ssl_ecdh_curve.
    const setting = settings.findLast(({ conf }) => conf) ?? settings.at(-1);
    const found = setting && selectGroupDirective([setting]);
    if (found) {
      return { groups: found.tokens.map(normalizeGroupName), scope };
    }
  }
  return undefined;
}

/**
 * The group list an Apache file sets outside every <VirtualHost> and other
 * section, which each virtual host without a list of its own inherits. The
 * <If...> sections only make their content conditional and are looked
 * through.
 *
 * @param {string[]} lines File lines
 * @returns {{groups: string[], scope: string}|undefined}
 */
function apacheServerWideGroups(lines) {
  let depth = 0;
  let value;
  for (const { text } of continuedLines(lines)) {
    const [directive = "", command = "", ...rest] = apacheWords(text);
    const name = directive.toLowerCase();
    if (name.startsWith("<")) {
      if (!name.startsWith("<if") && !name.startsWith("</if")) {
        depth += name.startsWith("</") ? -1 : 1;
      }
    } else if (
      depth === 0 &&
      name === "sslopensslconfcmd" &&
      ["groups", "curves"].includes(command.toLowerCase())
    ) {
      value = rest.join(" ");
    }
  }
  const found =
    value === undefined ? undefined : selectGroupDirective([{ value }]);
  return found
    ? { groups: found.tokens.map(normalizeGroupName), scope: "file" }
    : undefined;
}

function parseNginx(lines) {
  const found = selectGroupDirective(
    nginxTlsSettings(lines).settings.filter(
      ({ command }) => command === "groups",
    ),
  );
  const serverWide = found && nginxServerWideGroups(lines);
  return serverWide ? { ...found, serverWide } : found;
}

function parseApache(lines) {
  const directives = [];
  for (const { text, line } of continuedLines(lines)) {
    const [directive = "", command = "", ...rest] = apacheWords(text);
    if (
      directive.toLowerCase() === "sslopensslconfcmd" &&
      ["groups", "curves"].includes(command.toLowerCase())
    ) {
      directives.push({ value: rest.join(" "), line });
    }
  }
  const found = selectGroupDirective(directives);
  const serverWide = found && apacheServerWideGroups(lines);
  return serverWide ? { ...found, serverWide } : found;
}

// openssl.cnf: follows only the chain openssl_conf -> ssl_conf ->
// system_default; every other section with Groups or Curves is one nothing
// refers to, and include directives are never followed.
// The deepest chain of .include directives followed, and the most lines
// read across one openssl.cnf and the files it includes.
const MAX_INCLUDE_DEPTH = 3;
const MAX_OPENSSL_CONF_LINES = 20000;

/**
 * The lines of an openssl.cnf with its `.include` directives expanded in
 * place, each line tagged with the file it came from (undefined for the
 * main file) and its 1-based line number there. Only absolute include paths
 * are followed, through readInclude, which decides what lies inside the
 * scanned tree; relative paths depend on the working directory of the
 * program that loads the file, so they are not followed.
 */
function expandOpensslIncludes(lines, readInclude, location, depth, budget) {
  const out = [];
  for (const { text, line } of continuedLines(lines)) {
    if (budget.lines <= 0) {
      break;
    }
    budget.lines--;
    const trimmed = text.trim();
    if (trimmed.startsWith(".include")) {
      let target = trimmed.slice(".include".length).trim();
      if (target.startsWith("=")) {
        target = target.slice(1).trim();
      }
      target = unquote(stripComment(target, "#"));
      if (readInclude && depth < MAX_INCLUDE_DEPTH && target.startsWith("/")) {
        for (const included of readInclude(target) || []) {
          out.push(
            ...expandOpensslIncludes(
              String(included.text ?? "").split(/\r?\n/),
              readInclude,
              included.location,
              depth + 1,
              budget,
            ),
          );
        }
      }
      continue;
    }
    out.push({ text, location, line });
  }
  return out;
}

function opensslSystemDefaultSection(lines, readInclude) {
  const sections = { "": { keys: {}, lines: {}, locations: {} } };
  let current = "";
  let order = 0;
  for (const entry of expandOpensslIncludes(lines, readInclude, undefined, 0, {
    lines: MAX_OPENSSL_CONF_LINES,
  })) {
    const trimmed = entry.text.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed.startsWith("[")) {
      const end = trimmed.indexOf("]");
      if (end > 1) {
        current = trimmed.slice(1, end).trim().toLowerCase();
        if (!sections[current]) {
          sections[current] = { keys: {}, lines: {}, locations: {} };
        }
      }
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const value = unquote(stripComment(trimmed.slice(eq + 1), "#"));
    sections[current].keys[key] = value;
    sections[current].order = sections[current].order || {};
    sections[current].order[key] = order++;
    sections[current].lines[key] = entry.line;
    sections[current].locations[key] = entry.location;
  }
  const confSection =
    sections[(sections[""].keys.openssl_conf || "").trim().toLowerCase()];
  if (!confSection) {
    return undefined;
  }
  const sslSection =
    sections[(confSection.keys.ssl_conf || "").trim().toLowerCase()];
  if (!sslSection) {
    return undefined;
  }
  return sslCommands(
    sections[(sslSection.keys.system_default || "").trim().toLowerCase()],
  );
}

/**
 * The SSL_CONF commands of a section by command name. OpenSSL ignores what
 * precedes the first dot of a name, so that a command can be repeated:
 * crypto policies write `TLS.MaxProtocol` beside `DTLS.MaxProtocol`. The
 * DTLS versions do not bound TLS and are left out.
 *
 * @param {Object|undefined} section Section with keys, lines, locations, order
 * @returns {Object|undefined} The same facts keyed by command name
 */
function sslCommands(section) {
  if (!section) {
    return undefined;
  }
  const commands = { keys: {}, lines: {}, locations: {}, order: {} };
  // Section keys are in the order they first appeared; the one set last wins.
  const names = Object.keys(section.keys).sort(
    (left, right) => section.order[left] - section.order[right],
  );
  for (const name of names) {
    const command = name.slice(name.indexOf(".") + 1);
    if (
      command.endsWith("protocol") &&
      section.keys[name].toLowerCase().startsWith("dtls")
    ) {
      continue;
    }
    for (const fact of Object.keys(commands)) {
      commands[fact][command] = section[fact][name];
    }
  }
  return commands;
}

function parseOpensslConf(lines, readInclude) {
  const target = opensslSystemDefaultSection(lines, readInclude);
  if (!target) {
    return undefined;
  }
  // Groups and Curves are aliases of one SSL_CONF command, so the one set
  // last wins; with both present, the key read later in the expanded file.
  const keys = ["groups", "curves"].filter(
    (key) => target.keys[key] !== undefined,
  );
  if (keys.length === 2 && target.order?.curves > target.order?.groups) {
    keys.reverse();
  }
  const key = keys.at(-1);
  if (!key || DEFAULT_VALUES.has(target.keys[key].toLowerCase())) {
    return undefined;
  }
  const tokens = opensslListTokens(target.keys[key]);
  return tokens?.length
    ? {
        line: target.lines[key],
        location: target.locations[key],
        tokens,
        groupList: writtenGroupList(target.keys[key]),
      }
    : undefined;
}

// The longest group list carried as written.
const MAX_GROUP_LIST_LENGTH = 1024;

// An openssl.cnf group list as written, with its markers and spelling, which
// decide whether a given OpenSSL release accepts it. A character no group
// list uses becomes "!", which no release accepts either.
function writtenGroupList(value) {
  return value
    .slice(0, MAX_GROUP_LIST_LENGTH)
    .replace(/\s/g, " ")
    .replace(/[^A-Za-z0-9_.:/?*$\- ]/g, "!");
}

// The properties of a java.security file, each with its first line. A line
// ending in a backslash continues on the next, except in a comment, and the
// key ends at `=`, `:` or whitespace.
function javaProperties(lines) {
  const properties = [];
  for (let index = 0; index < lines.length; index++) {
    const line = index + 1;
    let logical = lines[index].trim();
    if (!logical || logical.startsWith("#") || logical.startsWith("!")) {
      continue;
    }
    while (logical.endsWith("\\") && index + 1 < lines.length) {
      logical = `${logical.slice(0, -1)}${lines[++index].trim()}`;
    }
    const key = logical.split(/[=:\s]/, 1)[0];
    let value = logical.slice(key.length).trimStart();
    if (value.startsWith("=") || value.startsWith(":")) {
      value = value.slice(1);
    }
    properties.push({ key: key.toLowerCase(), value: value.trim(), line });
  }
  return properties;
}

// The last assignment wins.
function parseJavaSecurity(lines) {
  let found;
  for (const { key, value, line } of javaProperties(lines)) {
    if (
      key !== "jdk.tls.namedgroups" ||
      DEFAULT_VALUES.has(unquote(value).toLowerCase())
    ) {
      continue;
    }
    const tokens = unquote(value)
      .split(",")
      .map((token) => token.trim())
      .filter(Boolean);
    found = tokens.length ? { line, tokens } : undefined;
  }
  return found;
}

const PARSERS = {
  nginx: parseNginx,
  apache: parseApache,
  "openssl-cnf": parseOpensslConf,
  "java-security": parseJavaSecurity,
};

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
export function parseTlsGroupSettings(source, text, options = {}) {
  const parser = PARSERS[source];
  const found = parser
    ? parser(String(text ?? "").split(/\r?\n/), options.readInclude)
    : undefined;
  if (!found?.tokens.length) {
    return undefined;
  }
  const groups = found.tokens.map(normalizeGroupName);
  return {
    groups,
    hybridPq: groups.some((group) => PQ_GROUPS.has(group)),
    line: found.line,
    includedFrom: found.location,
    ...(found.serverWide && { serverWide: found.serverWide }),
    ...(found.groupList !== undefined && { groupList: found.groupList }),
  };
}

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
export function tlsGroupConfigComponent(source, location, parsed) {
  const name = String(location).split(/[\\/]/).pop() || location;
  const properties = [];
  if (parsed.groups?.length) {
    properties.push(
      {
        name: "cdx:crypto:tls:configuredGroups",
        value: parsed.groups.join(","),
      },
      {
        name: "cdx:crypto:tls:configuredHybridPq",
        value: String(parsed.hybridPq),
      },
    );
  }
  if (parsed.serverWide) {
    properties.push(
      {
        name: "cdx:crypto:tls:serverWideGroups",
        value: parsed.serverWide.groups.join(","),
      },
      {
        name: "cdx:crypto:tls:serverWideScope",
        value: parsed.serverWide.scope,
      },
    );
  }
  if (parsed.groupList !== undefined) {
    properties.push({
      name: "cdx:crypto:tls:configuredGroupList",
      value: parsed.groupList,
    });
  }
  properties.push(
    { name: "cdx:crypto:tls:configSource", value: source },
    {
      name: "cdx:crypto:sourceLocation",
      value: `${parsed.includedFrom ?? location}:${parsed.line}`,
    },
  );
  const protocolProperties = { type: "tls" };
  if (parsed.versions?.length) {
    protocolProperties.version = weakestTlsVersion(parsed.versions);
    properties.push({
      name: "cdx:crypto:tls:configuredVersions",
      value: parsed.versions.join(","),
    });
  }
  if (parsed.maxVersion && parsed.maxVersion !== "1.3") {
    properties.push({
      name: "cdx:crypto:tls:maxVersion",
      value: parsed.maxVersion,
    });
  }
  const relatedRefs = new Set(tlsGroupAlgorithmRefs(parsed.groups));
  if (parsed.cipherSuites?.length) {
    // Keywords such as HIGH stay in the configured list property but are
    // not cipher suites of the protocol.
    const namedSuites = parsed.cipherSuites.filter(
      (suite) => !isCipherKeyword(suite),
    );
    if (namedSuites.length) {
      protocolProperties.cipherSuites = namedSuites.map((suite) => {
        const algorithms = suiteConstituentNames(suite).map((spec) => {
          const ref = constituentRef(spec);
          relatedRefs.add(ref);
          return ref;
        });
        return algorithms.length
          ? { name: suite, algorithms }
          : { name: suite };
      });
    }
    properties.push({
      name: "cdx:crypto:tls:configuredCipherSuites",
      value: parsed.cipherSuites.join(","),
    });
    const forwardSecrecy = cipherListForwardSecrecy(parsed.cipherSuites);
    if (forwardSecrecy !== undefined) {
      properties.push({
        name: "cdx:crypto:tls:forwardSecrecy",
        value: forwardSecrecy,
      });
    }
  }
  if (relatedRefs.size) {
    protocolProperties.relatedCryptographicAssets = [...relatedRefs].map(
      (ref) => ({ type: "algorithm", ref }),
    );
  }
  if (parsed.disabledAlgorithms?.length) {
    properties.push({
      name: "cdx:crypto:java:tlsDisabledAlgorithms",
      value: parsed.disabledAlgorithms.join(","),
    });
  }
  if (parsed.certpathDisabledAlgorithms?.length) {
    properties.push({
      name: "cdx:crypto:java:certpathDisabledAlgorithms",
      value: parsed.certpathDisabledAlgorithms.join(","),
    });
  }
  if (parsed.sessionTicketKeyFile) {
    properties.push({
      name: "cdx:crypto:tls:sessionTicketKeyConfigured",
      value: "true",
    });
  }
  return {
    name,
    type: "cryptographic-asset",
    "bom-ref": `crypto/protocol/tls-config/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties,
    },
    evidence: {
      occurrences: directiveOccurrences(location, parsed),
    },
    properties,
  };
}

// One occurrence per directive line when a reader recorded them (several
// nginx server blocks or Apache virtual hosts), else the file itself.
function directiveOccurrences(location, parsed) {
  const lines = parsed.directiveLines || [];
  if (lines.length < 2 || parsed.includedFrom) {
    return [{ location }];
  }
  return lines.map((line) => ({ location, line }));
}

const protocolCryptoOids = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);

const TLS_VERSION_RANK = { ssl2: 0, ssl3: 1, "1.0": 2, 1.1: 3, 1.2: 4, 1.3: 5 };

/**
 * Normalises one TLS or SSL version as configuration files spell it
 * (`TLSv1.2`, `TLSv1_2`, `TLS1_2`, `TLS_1_0`, `1.2`, `TLSv1`, `SSLv3`) to
 * `1.0` to `1.3`, `ssl2` or `ssl3`. Every protocol reader shares it.
 *
 * @param {string} token Version as written
 * @returns {string|undefined} Normalised version, or undefined when the
 *   token names no TLS or SSL version
 */
export function normalizeTlsVersion(token) {
  const lower = String(token || "")
    .trim()
    .toLowerCase()
    .replace(/[_\s]/g, ".");
  const ssl = /^ssl\.?v?\.?([23])(?:\.0)?$/.exec(lower);
  if (ssl) {
    return `ssl${ssl[1]}`;
  }
  const rest = lower.replace(/^tls\.?v?\.?/, "").replace(/^v/, "");
  if (rest === "1" || rest === "1.") {
    return "1.0";
  }
  return /^1\.[0-3]$/.test(rest) ? rest : undefined;
}

/**
 * The newest of several normalised TLS versions.
 *
 * @param {string[]} versions Output of normalizeTlsVersion
 * @returns {string|undefined} The newest version, undefined for none
 */
export function newestTlsVersion(versions) {
  return (versions || []).reduce(
    (newest, version) =>
      newest === undefined ||
      TLS_VERSION_RANK[version] > TLS_VERSION_RANK[newest]
        ? version
        : newest,
    undefined,
  );
}

/**
 * Whether a protocol component states a newest version below TLS 1.3. The
 * hybrid groups exist in TLS 1.3 only, so whatever group list stands beside
 * it, the key exchange is classical.
 *
 * @param {Object} component Protocol component
 * @returns {boolean} true when TLS 1.3 is switched off
 */
export function isBelowTls13(component) {
  const newest = normalizeTlsVersion(
    component?.properties?.find(
      (property) => property.name === "cdx:crypto:tls:maxVersion",
    )?.value,
  );
  return newest !== undefined && newest !== "1.3";
}

// The newest version of the servers of a file: known only when it is known
// for each of them, because one server says nothing about another.
function newestOfServers(versions) {
  return versions.length && versions.every(Boolean)
    ? newestTlsVersion(versions)
    : undefined;
}

// The versions between two bounds, either of which may be absent.
const withinTlsBounds = (versions, min, max) =>
  versions.filter(
    (version) =>
      !(min && TLS_VERSION_RANK[version] < TLS_VERSION_RANK[min]) &&
      !(max && TLS_VERSION_RANK[version] > TLS_VERSION_RANK[max]),
  );

/**
 * The weakest of several normalised TLS versions, the one rules judge a
 * configuration by.
 *
 * @param {string[]} versions Output of normalizeTlsVersion
 * @returns {string|undefined} The weakest version
 */
export function weakestTlsVersion(versions) {
  let weakest = versions[0];
  for (const version of versions) {
    if ((TLS_VERSION_RANK[version] ?? 99) < (TLS_VERSION_RANK[weakest] ?? 99)) {
      weakest = version;
    }
  }
  return weakest;
}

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
export function cipherListEntries(value) {
  const items = unquote(value)
    .split(/[:,\s]+/)
    .map((entry) => entry.replace(/^["']+|["']+$/g, ""));
  const entries = items.filter(
    (entry) =>
      entry &&
      !/^[!+-]/.test(entry) &&
      !entry.startsWith("@") &&
      !/^(TLSv1(\.[0-3])?|SSLv3|SSL)$/i.test(entry),
  );
  // The named suites an exclusion, a removal or the security level takes out
  // are dropped, and the rest stand in the order of preference.
  const { named, selected } = applyCipherString(items.join(":"));
  const inOrder = selected.values();
  const namedSuites = new Set(named);
  return [...new Set(entries)]
    .map((entry) => (namedSuites.has(entry) ? inOrder.next().value : entry))
    .filter(Boolean);
}

/**
 * True when a cipher entry is an OpenSSL selection keyword or combination
 * (`HIGH`, `DEFAULT`, `ALL`, `EECDH+AESGCM`, `kRSA`) rather than one suite
 * name. Such entries expand differently per library and version, so they
 * leave forward secrecy unknown.
 *
 * @param {string} entry Cipher entry
 * @returns {boolean} Whether the entry is a keyword
 */
export function isCipherKeyword(entry) {
  const text = String(entry || "");
  return text.includes("+") || !/[-_]/.test(text);
}

/**
 * Forward secrecy of a configured suite list, as the
 * `cdx:crypto:tls:forwardSecrecy` value: "false" when any named suite lacks
 * it, "true" when every entry is a named suite that has it, and undefined
 * when a keyword leaves the answer to the library.
 *
 * @param {string[]} suites Output of cipherListEntries
 * @returns {string|undefined} Property value or undefined
 */
export function cipherListForwardSecrecy(suites) {
  if (!suites?.length) {
    return undefined;
  }
  const named = suites.filter((suite) => !isCipherKeyword(suite));
  if (named.some((suite) => suiteForwardSecret(suite) === false)) {
    return "false";
  }
  return named.length === suites.length ? "true" : undefined;
}

/**
 * Parses an nginx configuration into its blocks. A directive is its words up
 * to `;`, wherever it stands on a line and however many lines it spans; a
 * quoted word may hold any character, and `#` starts a comment only where a
 * word could start.
 *
 * @param {string[]} lines File lines
 * @returns {Object} The outer block: name, statements ({name, args, line,
 *   block}), blocks and parent
 */
function nginxBlocks(lines) {
  const block = (name, parent) => ({
    name,
    parent,
    statements: [],
    blocks: [],
  });
  const root = block("", undefined);
  let current = root;
  let words = [];
  let word = "";
  let hasWord = false;
  let quote = "";
  let startLine = 0;
  const endWord = () => {
    if (hasWord) {
      words.push(word);
    }
    word = "";
    hasWord = false;
  };
  const begin = (line) => {
    startLine = startLine || line;
    hasWord = true;
  };
  for (let index = 0; index < lines.length; index++) {
    const text = lines[index];
    for (let at = 0; at < text.length; at++) {
      const ch = text[at];
      if (ch === "\\" && at + 1 < text.length) {
        begin(index + 1);
        word += text[++at];
      } else if (quote) {
        if (ch === quote) {
          quote = "";
        } else {
          word += ch;
        }
      } else if ((ch === '"' || ch === "'") && !hasWord) {
        begin(index + 1);
        quote = ch;
      } else if (ch === "#" && !hasWord) {
        break;
      } else if (ch === "$" && text[at + 1] === "{") {
        // `${name}` is a variable inside a word, not a block.
        const end = text.indexOf("}", at);
        const until = end < 0 ? text.length - 1 : end;
        begin(index + 1);
        word += text.slice(at, until + 1);
        at = until;
      } else if (ch === ";" || ch === "{" || ch === "}") {
        endWord();
        const [name = "", ...args] = words;
        if (ch === "{") {
          const child = block(name.toLowerCase(), current);
          current.blocks.push(child);
          current = child;
        } else if (ch === ";" && name) {
          current.statements.push({
            name: name.toLowerCase(),
            args,
            line: startLine,
            block: current,
          });
        } else if (ch === "}") {
          current = current.parent ?? current;
        }
        words = [];
        startLine = 0;
      } else if (/\s/.test(ch)) {
        endWord();
      } else {
        begin(index + 1);
        word += ch;
      }
    }
    if (quote) {
      word += " ";
    } else {
      endWord();
    }
  }
  return root;
}

// The directives that set TLS up: the server's own, and those for the
// connections nginx opens to its upstreams.
const NGINX_TLS_DIRECTIVE =
  /^(?:(proxy|grpc|uwsgi)_)?ssl_(protocols|ciphers|ecdh_curve|conf_command)$/;

// The setting one statement states: what it sets, on which side of nginx, and
// its value.
function nginxTlsSetting(statement) {
  const match = NGINX_TLS_DIRECTIVE.exec(statement.name);
  if (!match) {
    return undefined;
  }
  const [, upstream = "", directive] = match;
  let [command, args] = [directive, statement.args];
  if (directive === "conf_command") {
    command = (statement.args[0] || "").toLowerCase();
    command = command === "curves" ? "groups" : command;
    args = statement.args.slice(1);
  } else if (directive === "ecdh_curve") {
    command = "groups";
  }
  return {
    upstream,
    command,
    conf: directive === "conf_command",
    value: args.join(" "),
    line: statement.line,
    block: statement.block,
  };
}

// Whether a server block can speak TLS: it listens with ssl or quic, turns
// TLS on, or names no address at all.
function nginxServerUsesTls(server) {
  const listens = server.statements.filter(({ name }) => name === "listen");
  return (
    !listens.length ||
    listens.some(({ args }) =>
      args.some((arg) => arg === "ssl" || arg === "quic"),
    ) ||
    server.statements.some(
      ({ name, args }) => name === "ssl" && args[0] === "on",
    )
  );
}

/**
 * The TLS settings of an nginx file that take effect somewhere. A directive
 * is inherited by the server blocks below it that do not repeat it, so an
 * outer one is unused only when every TLS server block below repeats it and
 * nothing is included that could hold another. ssl_conf_command is applied
 * after the plain directives: CipherString replaces ssl_ciphers, Groups
 * replaces ssl_ecdh_curve, and MinProtocol and MaxProtocol bound
 * ssl_protocols.
 *
 * @param {string[]} lines File lines
 * @returns {{settings: Object[], maxVersion: string|undefined}} settings as
 *   {upstream, command, value, line, bounds} in file order, and the newest
 *   version of the file's TLS servers when each of them states one
 */
function nginxTlsSettings(lines) {
  const all = [];
  const included = new Set();
  const servers = new Map();
  const visit = (block, above) => {
    for (const statement of block.statements) {
      if (statement.name === "include") {
        for (const holder of [...above, block]) {
          included.add(holder);
        }
      }
      const setting = nginxTlsSetting(statement);
      if (setting) {
        all.push(setting);
      }
    }
    if (block.name === "server") {
      for (const holder of above) {
        servers.set(holder, [...(servers.get(holder) || []), block]);
      }
    }
    for (const child of block.blocks) {
      visit(child, [...above, block]);
    }
  };
  visit(nginxBlocks(lines), []);
  const same = (left, right) =>
    left.upstream === right.upstream && left.command === right.command;
  const stated = (block, wanted) =>
    all.find((setting) => setting.block === block && wanted(setting));
  // The setting of a block or, failing that, of the nearest one around it.
  const inherited = (block, wanted) => {
    for (let at = block; at; at = at.parent) {
      const found = stated(at, wanted);
      if (found) {
        return found;
      }
    }
    return undefined;
  };
  const applied = all.filter((setting) => {
    const below = (servers.get(setting.block) || []).filter(nginxServerUsesTls);
    return (
      !below.length ||
      included.has(setting.block) ||
      !below.every((server) => stated(server, (other) => same(setting, other)))
    );
  });
  const bound = (block, upstream, command) =>
    normalizeTlsVersion(
      inherited(
        block,
        (other) => other.upstream === upstream && other.command === command,
      )?.value,
    );
  const settings = applied
    .filter((setting) => {
      const replacement = {
        ciphers: "cipherstring",
        groups: "groups",
      }[setting.command];
      return (
        setting.conf ||
        !replacement ||
        !inherited(
          setting.block,
          (other) =>
            other.conf &&
            other.upstream === setting.upstream &&
            other.command === replacement,
        )
      );
    })
    .map((setting) => ({
      ...setting,
      bounds: ["minprotocol", "maxprotocol"].map((command) =>
        bound(setting.block, setting.upstream, command),
      ),
    }));
  // The newest version one block's server side can speak. An include inside
  // the block may set what the block leaves to those around it.
  const newestOf = (block) => {
    const own = (wanted) =>
      included.has(block) ? stated(block, wanted) : inherited(block, wanted);
    const max = bound(block, "", "maxprotocol");
    const protocols = own(
      (other) => !other.upstream && other.command === "protocols",
    );
    return protocols
      ? newestTlsVersion(
          nginxVersions({ ...protocols, bounds: [undefined, max] }),
        )
      : max;
  };
  const tlsServers = [...new Set([...servers.values()].flat())].filter(
    nginxServerUsesTls,
  );
  const blocks = tlsServers.length
    ? tlsServers
    : [
        ...new Set(
          settings
            .filter(({ upstream }) => !upstream)
            .map((setting) => setting.block),
        ),
      ];
  // One component describes both sides of nginx, so a group list for the
  // upstream side is not judged by the versions of the server side.
  const upstreamGroups = settings.some(
    ({ upstream, command }) => upstream && command === "groups",
  );
  return {
    settings,
    maxVersion: upstreamGroups
      ? undefined
      : newestOfServers(blocks.map(newestOf)),
  };
}

// Adds the entries of one more server or virtual-host directive to a list
// kept in first-seen order: the reader reports the union of every block in
// the file, so the weakest block decides what the rules see.
function unionInto(target, values) {
  for (const value of values) {
    if (!target.includes(value)) {
      target.push(value);
    }
  }
  return target;
}

// Records one more line a directive was read from, so a file with several
// server blocks names each of them as an occurrence.
function addDirectiveLine(parsed, line) {
  parsed.line = parsed.line ?? line;
  parsed.directiveLines = unionInto(parsed.directiveLines || [], [line]);
}

// The versions one nginx setting enables.
function nginxVersions({ command, value, bounds: [min, max] }) {
  if (command === "protocols") {
    return withinTlsBounds(
      value.split(/\s+/).map(normalizeTlsVersion).filter(Boolean),
      min,
      max,
    );
  }
  return command === "minprotocol" || command === "maxprotocol"
    ? [normalizeTlsVersion(value)].filter(Boolean)
    : [];
}

function parseNginxProtocol(lines) {
  const { settings, maxVersion } = nginxTlsSettings(lines);
  const parsed = { protocolType: "tls", maxVersion };
  for (const setting of settings) {
    const { command, value, line } = setting;
    const versions = nginxVersions(setting);
    if (versions.length) {
      parsed.versions = unionInto(parsed.versions || [], versions);
      addDirectiveLine(parsed, line);
    } else if (["ciphers", "cipherstring", "ciphersuites"].includes(command)) {
      parsed.cipherSuites = unionInto(
        parsed.cipherSuites || [],
        cipherListEntries(value),
      );
      addDirectiveLine(parsed, line);
    }
  }
  const visit = (block) => {
    for (const { name, args } of block.statements) {
      if (name === "ssl_session_ticket_key") {
        parsed.sessionTicketKeyFile = args[0] || undefined;
      } else if (
        name === "ssl_session_tickets" &&
        args[0]?.toLowerCase() === "off"
      ) {
        parsed.sessionTicketsOff = true;
      }
    }
    block.blocks.forEach(visit);
  };
  visit(nginxBlocks(lines));
  return parsed.versions?.length ||
    parsed.cipherSuites?.length ||
    parsed.sessionTicketKeyFile
    ? parsed
    : undefined;
}

// The versions one SSLProtocol directive enables.
function apacheVersions(tokens) {
  const versions = new Set();
  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === "all" || lower === "+all") {
      for (const version of ["1.0", "1.1", "1.2", "1.3"]) versions.add(version);
    } else if (lower === "-all") {
      versions.clear();
    } else if (lower.startsWith("-")) {
      versions.delete(normalizeTlsVersion(lower.slice(1)));
    } else {
      const version = normalizeTlsVersion(lower.replace(/^\+/, ""));
      if (version) versions.add(version);
    }
  }
  return [...versions];
}

/**
 * The TLS settings of an Apache file, each with its scope: the server itself
 * or one virtual host, which inherits what it does not set. The commands of
 * SSLOpenSSLConfCmd are applied after the plain directives.
 *
 * @param {string[]} lines File lines
 * @returns {{scopes: Object[], settings: Object[]}} scopes with the server
 *   first, and settings as {scope, command, words, line} in file order
 */
function apacheTlsSettings(lines) {
  const server = {};
  const scopes = [server];
  const settings = [];
  let scope = server;
  for (const { text, line } of continuedLines(lines)) {
    const [first = "", ...words] = apacheWords(text);
    const directive = first.toLowerCase();
    if (directive.startsWith("<virtualhost")) {
      scope = { server };
      scopes.push(scope);
    } else if (directive.startsWith("</virtualhost")) {
      scope = server;
    } else if (directive === "include" || directive === "includeoptional") {
      scope.included = true;
    } else if (directive === "sslengine") {
      scope.engine = words[0]?.toLowerCase();
    } else if (directive === "sslprotocol" || directive === "sslciphersuite") {
      settings.push({ scope, command: directive, words, line });
    } else if (directive === "sslopensslconfcmd" && words.length > 1) {
      const command = words.shift().toLowerCase();
      settings.push({ scope, command, words, line });
    }
  }
  return { scopes, settings };
}

function parseApacheProtocol(lines) {
  const parsed = { protocolType: "tls" };
  const { scopes, settings } = apacheTlsSettings(lines);
  // What a scope sets for a command or, failing that, inherits.
  const inForce = (scope, command) => {
    const own = settings.filter(
      (setting) => setting.scope === scope && setting.command === command,
    );
    return own.length || !scope.server ? own : inForce(scope.server, command);
  };
  const bound = (scope, command) =>
    normalizeTlsVersion(inForce(scope, command).at(-1)?.words[0]);
  for (const { scope, command, words, line } of settings) {
    if (command === "sslprotocol") {
      // Each SSLProtocol directive (server-wide or per VirtualHost) is read
      // on its own and the versions of all of them are kept together.
      parsed.versions = unionInto(
        parsed.versions || [],
        withinTlsBounds(
          apacheVersions(words),
          bound(scope, "minprotocol"),
          bound(scope, "maxprotocol"),
        ),
      );
    } else if (command === "minprotocol" || command === "maxprotocol") {
      const version = normalizeTlsVersion(words[0]);
      if (!version) continue;
      parsed.versions = unionInto(parsed.versions || [], [version]);
    } else if (
      command === "ciphersuites" ||
      command === "cipherstring" ||
      (command === "sslciphersuite" &&
        (/^TLSv1\.3$/i.test(words[0])
          ? !inForce(scope, "ciphersuites").length
          : !inForce(scope, "cipherstring").length))
    ) {
      // `SSLCipherSuite [SSL|TLSv1.3] spec`: the optional first argument
      // names the protocol the list applies to and is not a suite.
      parsed.cipherSuites = unionInto(
        parsed.cipherSuites || [],
        cipherListEntries(words.join(" ")),
      );
    } else {
      continue;
    }
    addDirectiveLine(parsed, line);
  }
  // An include inside a virtual host may set what the host leaves to the
  // server.
  const newestOf = (scope) => {
    const max = bound(scope, "maxprotocol");
    const protocols = inForce(scope, "sslprotocol").filter(
      (setting) => !scope.included || setting.scope === scope,
    );
    return protocols.length
      ? newestTlsVersion(
          withinTlsBounds(
            protocols.flatMap(({ words }) => apacheVersions(words)),
            undefined,
            max,
          ),
        )
      : max;
  };
  const speaksTls = (scope) =>
    scope.engine
      ? scope.engine !== "off"
      : settings.some((setting) => setting.scope === scope) ||
        scope.server?.engine === "on";
  const hosts = scopes.filter((scope) => scope.server && speaksTls(scope));
  const serving = scopes[0].engine === "on" ? [scopes[0], ...hosts] : hosts;
  parsed.maxVersion = newestOfServers(
    (serving.length ? serving : [scopes[0]]).map(newestOf),
  );
  const ticketKey = continuedLines(lines)
    .map(({ text }) => apacheWords(text))
    .findLast(
      ([directive = ""]) =>
        directive.toLowerCase() === "sslsessionticketkeyfile",
    );
  if (ticketKey) {
    parsed.sessionTicketKeyFile = ticketKey[1] || undefined;
  }
  return parsed.versions?.length ||
    parsed.cipherSuites?.length ||
    parsed.sessionTicketKeyFile
    ? parsed
    : undefined;
}

function parseOpensslProtocol(lines, readInclude) {
  const target = opensslSystemDefaultSection(lines, readInclude);
  if (!target) {
    return undefined;
  }
  const parsed = { protocolType: "tls" };
  const min = normalizeTlsVersion(target.keys.minprotocol);
  const max = normalizeTlsVersion(target.keys.maxprotocol);
  if (min || max) {
    const key = min ? "minprotocol" : "maxprotocol";
    parsed.versions =
      min && max
        ? withinTlsBounds(Object.keys(TLS_VERSION_RANK), min, max)
        : [min || max];
    parsed.maxVersion = max;
    parsed.line = target.lines[key];
    parsed.includedFrom = target.locations[key];
  }
  if (target.keys.cipherstring) {
    parsed.cipherSuites = cipherListEntries(target.keys.cipherstring);
    parsed.line = parsed.line ?? target.lines.cipherstring;
    parsed.includedFrom = parsed.includedFrom ?? target.locations.cipherstring;
  }
  return parsed.versions?.length || parsed.cipherSuites?.length
    ? parsed
    : undefined;
}

function parseJavaDisabledAlgorithms(lines) {
  const keys = {
    "jdk.tls.disabledalgorithms": "disabledAlgorithms",
    "jdk.certpath.disabledalgorithms": "certpathDisabledAlgorithms",
  };
  const parsed = { protocolType: "tls" };
  for (const { key, value, line } of javaProperties(lines)) {
    const field = Object.hasOwn(keys, key) ? keys[key] : undefined;
    if (!field) {
      continue;
    }
    parsed[field] = unquote(value)
      .split(",")
      .map((token) => token.trim())
      .filter(Boolean);
    parsed.line = line;
  }
  const disabled = new Set(
    (parsed.disabledAlgorithms || []).map(normalizeTlsVersion),
  );
  if (disabled.has("1.3")) {
    parsed.maxVersion = newestTlsVersion(
      ["1.0", "1.1", "1.2"].filter((version) => !disabled.has(version)),
    );
  }
  return parsed.disabledAlgorithms?.length ||
    parsed.certpathDisabledAlgorithms?.length
    ? parsed
    : undefined;
}

// The OpenSSH list modifiers: "+" appends to the built-in default list,
// "^" places the names at its head, and "-" removes them from it.
const OPENSSH_LIST_MODES = { "+": "append", "^": "prepend", "-": "remove" };

// sshd and ssh stop at 16 nested Include levels (MAX_CONF_DEPTH); the files
// read for one configuration are bounded as well.
const MAX_OPENSSH_INCLUDE_DEPTH = 16;
const MAX_OPENSSH_INCLUDE_FILES = 256;

// The tokens of an Include directive: whitespace separated, each optionally
// quoted.
function opensshIncludeTokens(value) {
  const tokens = [];
  for (const match of value.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) {
    tokens.push(match[1] ?? match[2] ?? match[3]);
  }
  return tokens;
}

function parseOpenssh(lines, readOpensshInclude) {
  const wanted = {
    kexalgorithms: "kexAlgorithms",
    ciphers: "ciphers",
    macs: "macs",
    hostkeyalgorithms: "hostKeyAlgorithms",
    pubkeyacceptedalgorithms: "pubkeyAcceptedAlgorithms",
    // The names OpenSSH before 8.5 gave the two keywords, still accepted.
    pubkeyacceptedkeytypes: "pubkeyAcceptedAlgorithms",
    casignaturealgorithms: "caSignatureAlgorithms",
    hostbasedacceptedalgorithms: "hostbasedAcceptedAlgorithms",
    hostbasedacceptedkeytypes: "hostbasedAcceptedAlgorithms",
  };
  const parsed = { protocolType: "ssh" };
  const seen = new Set();
  const includedFiles = [];
  const budget = { files: 0 };
  // Settings before the first Host or Match line apply to every connection.
  // A later block applies only to the hosts or users it names, so its
  // values never become the file's value; `Host *` and `Match all` blocks
  // apply everywhere and are still read.
  let scoped = false;
  // sshd and ssh read an Include where it stands, so the first value of a
  // keyword is the first one in that order, whichever file holds it. The
  // Host or Match scope an included file opens ends with that file.
  const readLines = (fileLines, location, depth, stack) => {
    for (let index = 0; index < fileLines.length; index++) {
      const trimmed = fileLines[index].trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }
      const match = /^([A-Za-z]+)[\s=]+(.+)$/.exec(trimmed);
      if (!match) {
        continue;
      }
      const keyword = match[1].toLowerCase();
      if (keyword === "host" || keyword === "match") {
        const criteria = stripComment(match[2], "#").trim().toLowerCase();
        scoped = !(
          (keyword === "host" && criteria === "*") ||
          (keyword === "match" && criteria === "all")
        );
        continue;
      }
      if (keyword === "include") {
        if (!readOpensshInclude || depth >= MAX_OPENSSH_INCLUDE_DEPTH) {
          continue;
        }
        const scopedBefore = scoped;
        for (const token of opensshIncludeTokens(
          stripComment(match[2], "#").trim(),
        )) {
          for (const included of readOpensshInclude(token) || []) {
            // A file that includes itself, directly or through others, is
            // read once.
            if (
              stack.includes(included.location) ||
              budget.files >= MAX_OPENSSH_INCLUDE_FILES
            ) {
              continue;
            }
            budget.files++;
            includedFiles.push(included.location);
            readLines(
              String(included.text ?? "").split(/\r?\n/),
              included.location,
              depth + 1,
              [...stack, included.location],
            );
          }
        }
        scoped = scopedBefore;
        continue;
      }
      const field = wanted[keyword];
      // sshd_config and ssh_config both use the first obtained value.
      if (scoped || !field || seen.has(field)) {
        continue;
      }
      seen.add(field);
      let value = stripComment(match[2], "#").trim();
      const modifier = value[0];
      const mode = OPENSSH_LIST_MODES[modifier];
      if (mode) {
        value = value.slice(1);
      }
      // OpenSSH reads the modifier once, before the first name; a list
      // written as "-a,-b" means to remove both, so a repeated modifier is
      // dropped from each name.
      const names = value
        .split(",")
        .map((token) => token.trim())
        .map((token) =>
          mode && token.startsWith(modifier) ? token.slice(1).trim() : token,
        )
        .filter(Boolean);
      if (mode) {
        parsed[`${field}Mode`] = mode;
      }
      // Removed names are not offered, so they are kept apart from the list
      // of names the file enables.
      parsed[mode === "remove" ? `${field}Removed` : field] = names;
      if (parsed.line === undefined) {
        parsed.line = index + 1;
        parsed.includedFrom = location;
      }
    }
  };
  readLines(lines, undefined, 0, []);
  if (includedFiles.length) {
    parsed.includedFiles = includedFiles;
  }
  return seen.size ? parsed : undefined;
}

function parseIpsec(lines) {
  const parsed = { protocolType: "ipsec" };
  const ike = new Set();
  const esp = new Set();
  for (let index = 0; index < lines.length; index++) {
    const trimmed = stripComment(lines[index].trim(), "#").trim();
    if (!trimmed) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    // The quotes enclose the whole list, and strongSwan's strict flag `!`
    // ends it.
    const value = trimmed
      .slice(eq + 1)
      .trim()
      .replace(/^(["'])(.*)\1$/, "$2")
      .trim()
      .replace(/!$/, "");
    const bucket =
      key === "ike" || key === "proposals"
        ? ike
        : key === "esp" || key === "esp_proposals"
          ? esp
          : undefined;
    if (!bucket || !value) {
      continue;
    }
    for (const proposal of value.split(",")) {
      if (proposal.trim()) {
        bucket.add(proposal.trim());
      }
    }
    parsed.line = parsed.line ?? index + 1;
  }
  if (ike.size) parsed.ikeProposals = [...ike];
  if (esp.size) parsed.espProposals = [...esp];
  return ike.size || esp.size ? parsed : undefined;
}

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
export function parseProtocolConfigSettings(source, text, options = {}) {
  const lines = String(text ?? "").split(/\r?\n/);
  switch (source) {
    case "nginx":
      return parseNginxProtocol(lines);
    case "apache":
      return parseApacheProtocol(lines);
    case "openssl-cnf":
      return parseOpensslProtocol(lines, options.readInclude);
    case "java-security":
      return parseJavaDisabledAlgorithms(lines);
    case "openssh":
      return parseOpenssh(lines, options.readOpensshInclude);
    case "ipsec":
      return parseIpsec(lines);
    default:
      return undefined;
  }
}

function suiteTokens(suite) {
  return String(suite || "")
    .toUpperCase()
    .split(/[-_]/)
    .filter(Boolean);
}

function cipherTableName(tokens) {
  if (tokens.includes("CHACHA20")) {
    return "chaCha20Poly1305";
  }
  if (
    tokens.includes("3DES") ||
    tokens.includes("CBC3") ||
    (tokens.includes("DES") && tokens.includes("EDE"))
  ) {
    return "des-EDE3-CBC";
  }
  if (tokens.includes("RC4")) {
    return "rc4";
  }
  const aesAt = tokens.findIndex((token) => token.startsWith("AES"));
  if (aesAt >= 0) {
    const bits =
      Number.parseInt(tokens[aesAt].slice(3), 10) ||
      Number.parseInt(tokens[aesAt + 1], 10);
    const mode =
      ["GCM", "CCM", "CBC", "CTR", "CFB", "OFB", "XTS", "ECB"].find(
        (mode) =>
          tokens.includes(mode) || (mode === "CCM" && tokens.includes("CCM8")),
      ) || "CBC";
    return `aes${bits}-${mode}`;
  }
  const camelliaAt = tokens.findIndex((t) => t.startsWith("CAMELLIA"));
  if (camelliaAt >= 0) {
    const bits =
      Number.parseInt(tokens[camelliaAt].slice(8), 10) ||
      Number.parseInt(tokens[camelliaAt + 1], 10);
    const mode = ["GCM", "CBC"].find((mode) => tokens.includes(mode)) || "CBC";
    return `camellia${bits}-${mode.toLowerCase()}`;
  }
  if (tokens.includes("DES")) {
    return "des";
  }
  return undefined;
}

/**
 * The registry table names of the algorithms one cipher suite is built
 * from: its cipher, its digest/PRF, and its key-exchange family. A suite
 * name the table cannot size (an OpenSSL alias such as `ALL`) yields only
 * the parts that resolve.
 *
 * @param {string} suite Cipher suite name (OpenSSL or IANA)
 * @returns {string[]} Registry table names, cipher first
 */
export function suiteConstituentNames(suite) {
  const tokens = suiteTokens(suite);
  const names = [];
  const add = (tableName) => {
    if (
      tableName &&
      protocolCryptoOids[tableName] &&
      !names.includes(tableName)
    ) {
      names.push(tableName);
    }
  };
  add(cipherTableName(tokens));
  const hashToken = [...tokens]
    .reverse()
    .find((token) =>
      ["SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "MD5", "SHA"].includes(
        token,
      ),
    );
  if (hashToken === "SHA1" || hashToken === "SHA") add("sha-1");
  else if (["SHA224", "SHA256", "SHA384", "SHA512"].includes(hashToken))
    add(`sha-${hashToken.slice(3)}`);
  else if (hashToken === "MD5") add("md5");
  if (tokens.includes("ECDHE")) add("id-ecDH");
  else if (tokens.includes("DHE") || tokens.includes("DH")) {
    add("dhKeyAgreement");
  }
  return names;
}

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
export function suiteForwardSecret(suite) {
  if (isCipherKeyword(suite)) {
    return undefined;
  }
  const tokens = suiteTokens(suite);
  if (tokens[0] === "TLS") {
    const withAt = tokens.indexOf("WITH");
    if (withAt < 0) {
      return true;
    }
    const keyExchange = tokens.slice(1, withAt);
    return keyExchange.includes("ECDHE") || keyExchange.includes("DHE");
  }
  return ["ECDHE", "DHE", "EECDH", "EDH"].some((token) =>
    tokens.includes(token),
  );
}

function constituentRef(specInput) {
  if (specInput.combiner) {
    return hybridCombinerBomRef(specInput.combiner);
  }
  // Suite constituents arrive as bare table names; specs as objects. Both
  // must resolve through the table - a string spec used to fall through to
  // a fabricated `undefined@undefined` ref (review B2).
  const spec =
    typeof specInput === "string" ? { tableName: specInput } : specInput;
  const oid =
    spec.oid || protocolCryptoOids[spec.tableName]?.oid || spec.tableName;
  const identity = canonicalAlgorithm({
    oid,
    parameterSet: spec.parameterSetIdentifier,
    curve: spec.curve,
  });
  return (
    identity?.bomRef ||
    buildAlgorithmBomRef(spec.tableName || identity?.name || oid, oid)
  );
}

function constituentComponent(spec, location, source, line) {
  // The pair has no OID; the combiner carries the group's name.
  if (spec.combiner) {
    return {
      name: spec.combiner,
      type: "cryptographic-asset",
      "bom-ref": hybridCombinerBomRef(spec.combiner),
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: {
          primitive: "combiner",
          cryptoFunctions: ["keygen", "encapsulate", "decapsulate"],
        },
      },
      properties: [
        { name: "cdx:crypto:tls:configSource", value: source },
        { name: "cdx:crypto:sourceLocation", value: `${location}:${line}` },
      ],
    };
  }
  const oid =
    spec.oid || protocolCryptoOids[spec.tableName]?.oid || spec.tableName;
  const identity = canonicalAlgorithm({
    oid,
    parameterSet: spec.parameterSetIdentifier,
    curve: spec.curve,
  });
  const name = spec.tableName
    ? identity?.name || spec.tableName
    : identity?.name || spec.oid;
  const component = {
    name,
    type: "cryptographic-asset",
    "bom-ref": constituentRef(spec),
    cryptoProperties: {
      assetType: "algorithm",
      oid: identity?.oid || oid,
      ...(spec.parameterSetIdentifier
        ? {
            algorithmProperties: {
              parameterSetIdentifier: spec.parameterSetIdentifier,
            },
          }
        : {}),
    },
    // The same format as on the protocol component: the configuration
    // format in configSource, the file and line in sourceLocation.
    properties: [
      { name: "cdx:crypto:tls:configSource", value: source },
      { name: "cdx:crypto:sourceLocation", value: `${location}:${line}` },
    ],
  };
  applyAlgorithmProperties(component, { name, curve: spec.curve });
  // The security level, and for ML-KEM the parameter set, are facts of the
  // identity (the invariants of cbomInvariants.js).
  if (spec.group) {
    const { algorithmProperties } = component.cryptoProperties;
    if (identity?.nistQuantumSecurityLevel !== undefined) {
      algorithmProperties.nistQuantumSecurityLevel =
        identity.nistQuantumSecurityLevel;
    }
    if (identity?.parameterSetIdentifier !== undefined) {
      algorithmProperties.parameterSetIdentifier =
        identity.parameterSetIdentifier;
    }
  }
  return component;
}

// The settings that name public key signature algorithms.
const SSH_SIGNATURE_FIELDS = [
  "hostKeyAlgorithms",
  "pubkeyAcceptedAlgorithms",
  "caSignatureAlgorithms",
  "hostbasedAcceptedAlgorithms",
];

// The post-quantum names, each with its certificate form (OpenSSH for the
// composite, golang.org/x/crypto for the standalone sets). A pattern such as
// `ssh-mldsa*` names no one algorithm and matches none.
const SSH_MLDSA_ALGORITHMS = [
  ["44", "17"],
  ["65", "18"],
  ["87", "19"],
]
  .map(([set, arc]) => [
    new RegExp(`^ssh-mldsa-${set}(-cert-v01@golang\\.org)?$`),
    `2.16.840.1.101.3.4.3.${arc}`,
  ])
  .concat([[/^ssh-mldsa44-ed25519(-cert)?$/, "1.3.6.1.5.5.7.6.39"]]);

function sshConstituentSpecs(parsed) {
  const specs = [];
  const seen = new Set();
  const add = (spec) => {
    const ref = constituentRef(spec);
    if (!seen.has(ref)) {
      seen.add(ref);
      specs.push(spec);
    }
  };
  for (const cipher of parsed.ciphers || []) {
    for (const tableName of suiteConstituentNames(cipher.replace(/@.*$/, ""))) {
      add({ tableName });
    }
  }
  const macTables = {
    "hmac-md5": "hmacMD5",
    "hmac-sha1": "hmacWithSHA1",
    "hmac-sha2-256": "hmacWithSHA256",
    "hmac-sha2-512": "hmacWithSHA512",
  };
  for (const mac of parsed.macs || []) {
    // Encrypt-then-MAC variants (hmac-sha2-256-etm@openssh.com) use the
    // same HMAC as the plain name.
    const tableName =
      macTables[mac.toLowerCase().replace(/@.*$/, "").replace(/-etm$/, "")];
    if (tableName) add({ tableName });
  }
  const dhGroups = { 1: "1024", 14: "2048", 16: "4096", 18: "8192" };
  for (const kex of parsed.kexAlgorithms || []) {
    const lower = kex.toLowerCase();
    const group = /^diffie-hellman-group(\d+)-/.exec(lower);
    if (group && dhGroups[group[1]]) {
      add({
        tableName: "dhKeyAgreement",
        parameterSetIdentifier: dhGroups[group[1]],
      });
    } else if (lower.startsWith("curve25519")) {
      add({ tableName: "curveX25519" });
    } else if (/^ecdh-sha2-nistp(256|384|521)$/.test(lower)) {
      // RFC 5656 ECDH on the named NIST curve, not X25519.
      add({ oid: "1.3.132.1.12", curve: `P-${lower.slice(-3)}` });
    } else if (lower.startsWith("diffie-hellman") || lower.startsWith("gcdh")) {
      add({ tableName: "dhKeyAgreement" });
    }
    // Hybrid names (mlkem768x25519-…, sntrup761x25519-…) stay properties of
    // the protocol component: no single registry OID names the combiner.
  }
  for (const hostKey of SSH_SIGNATURE_FIELDS.flatMap(
    (field) => parsed[field] || [],
  )) {
    // FIDO security-key host keys (sk-ssh-ed25519@openssh.com,
    // sk-ecdsa-sha2-nistp256@openssh.com) sign with the same algorithm.
    const lower = hostKey.toLowerCase().replace(/^sk-/, "");
    if (lower.startsWith("ssh-rsa") || lower.startsWith("rsa-sha2")) {
      add({ tableName: "rsaEncryption" });
    } else if (lower.startsWith("ssh-dss")) {
      add({ tableName: "dsa" });
    } else if (lower.startsWith("ecdsa-sha2-nistp256")) {
      add({ oid: "1.2.840.10045.2.1", curve: "P-256" });
    } else if (lower.startsWith("ecdsa-sha2-nistp384")) {
      add({ oid: "1.2.840.10045.2.1", curve: "P-384" });
    } else if (lower.startsWith("ecdsa-sha2-nistp521")) {
      add({ oid: "1.2.840.10045.2.1", curve: "P-521" });
    } else if (lower.startsWith("ssh-ed25519")) {
      add({ tableName: "Ed25519" });
    } else {
      const oid = SSH_MLDSA_ALGORITHMS.find(([name]) => name.test(lower))?.[1];
      if (oid) {
        add({ oid });
      }
    }
  }
  return specs;
}

// IKE key-exchange transforms by the names strongSwan and libreswan write
// them (`modp2048`, `ecp384`, `x25519`, `mlkem768`, libreswan `dh19`).
const IPSEC_DH_GROUPS = {
  1: "modp768",
  2: "modp1024",
  5: "modp1536",
  14: "modp2048",
  15: "modp3072",
  16: "modp4096",
  17: "modp6144",
  18: "modp8192",
  19: "ecp256",
  20: "ecp384",
  21: "ecp521",
  22: "modp1024s160",
  23: "modp2048s224",
  24: "modp2048s256",
  31: "curve25519",
  32: "curve448",
};
// The groups of RFC 5114, by the name the CycloneDX registry gives them. Their
// primes are not safe primes, so the size alone does not identify them.
const IPSEC_RFC5114_GROUPS = {
  modp1024s160: "modp22",
  modp2048s224: "modp23",
  modp2048s256: "modp24",
};
const IPSEC_ML_KEM_OIDS = {
  512: "2.16.840.1.101.3.4.4.1",
  768: "2.16.840.1.101.3.4.4.2",
  1024: "2.16.840.1.101.3.4.4.3",
};
const IPSEC_HMAC_TABLES = {
  md5: "hmacMD5",
  sha: "hmacWithSHA1",
  sha1: "hmacWithSHA1",
  sha2: "hmacWithSHA256",
  sha256: "hmacWithSHA256",
  sha384: "hmacWithSHA384",
  sha512: "hmacWithSHA512",
};

/**
 * What one transform of an IKE key exchange names: a classical group, an
 * ML-KEM parameter set, or neither ("none", or a key exchange that is not
 * known here).
 */
function ipsecKeyExchange(token) {
  const compact = token.replace(/_/g, "");
  const group =
    IPSEC_RFC5114_GROUPS[compact] ?? /^modp(\d+)$/.exec(compact)?.[1];
  if (group) {
    return {
      kind: "classical",
      token: compact,
      spec: { tableName: "dhKeyAgreement", parameterSetIdentifier: group },
    };
  }
  const ecp = /^ecp(256|384|521)$/.exec(compact);
  if (ecp) {
    return {
      kind: "classical",
      token: compact,
      spec: { oid: "1.3.132.1.12", curve: `P-${ecp[1]}` },
    };
  }
  const montgomery = /^(?:x|curve)(25519|448)$/.exec(compact);
  if (montgomery) {
    return {
      kind: "classical",
      token: `x${montgomery[1]}`,
      spec: { tableName: `curveX${montgomery[1]}` },
    };
  }
  const mlkem = /^mlkem(512|768|1024)$/.exec(compact);
  return mlkem
    ? {
        kind: "ml-kem",
        token: compact,
        spec: { oid: IPSEC_ML_KEM_OIDS[mlkem[1]] },
      }
    : { kind: "none" };
}

/**
 * The specs of the key exchanges of a proposal, with its hybrid pairs. RFC 9370 combines the shared secrets of the
 * first key exchange and of the additional ones (`ke1_` to `ke7_`), and the
 * transforms of one round are alternatives. A classical group is therefore
 * always combined with ML-KEM when some round offers nothing but ML-KEM:
 * `x25519-ke1_mlkem768` is a hybrid, while `x25519-mlkem768` and
 * `x25519-ke1_mlkem768-ke1_none` also allow x25519 alone.
 *
 * @param {Object[]} exchanges The key exchanges of the proposal, with rounds
 * @returns {Object[]} For each pair the combiner, which is named after its two
 *   transforms, and the two halves, then the key exchanges in no pair
 */
function ipsecKeyExchangeSpecs(exchanges) {
  const mixed = new Set(
    exchanges.filter(({ kind }) => kind !== "ml-kem").map(({ round }) => round),
  );
  const partners = exchanges.filter(
    ({ kind, round }) => kind === "ml-kem" && !mixed.has(round),
  );
  const label = ({ round, token }) => (round ? `ke${round}_${token}` : token);
  const pairs = partners.length
    ? exchanges
        .filter(({ kind }) => kind === "classical")
        .flatMap((classical) =>
          partners.map((partner) =>
            [classical, partner].sort((a, b) => a.round - b.round),
          ),
        )
    : [];
  const paired = new Set(pairs.flat());
  return [
    ...pairs.flatMap((pair) => [
      { combiner: pair.map(label).join("-") },
      ...pair.map(({ spec }) => ({ ...spec, paired: true })),
    ]),
    ...exchanges
      .filter((exchange) => exchange.spec && !paired.has(exchange))
      .map(({ spec }) => spec),
  ];
}

/**
 * The two halves of the pair an IKE combiner is named after.
 *
 * @param {string} name A component name, such as `x25519-ke1_mlkem768`
 * @returns {Object[]|undefined} The specs of the halves, or undefined when the
 *   name is not one ipsecKeyExchangeSpecs gives
 */
function ikeCombinerHalves(name) {
  const [combiner, ...halves] = ipsecProposalSpecs(name);
  return combiner?.combiner === name && halves.length === 2
    ? halves
    : undefined;
}

/**
 * Whether a name is the one cdxgen gives the combiner of an IKE hybrid key
 * exchange. No OID names such a pair.
 *
 * @param {string} name A component name
 * @returns {boolean} true for a name such as `x25519-ke1_mlkem768`
 */
export function isIkeCombinerName(name) {
  return typeof name === "string" && Boolean(ikeCombinerHalves(name));
}

/**
 * The algorithm specs of one strongSwan or libreswan proposal such as
 * `aes256gcm16-prfsha384-ecp384`, `aes256-sha2_256-modp2048` or
 * `aes256-sha256-x25519-ke1_mlkem768`. Transforms are separated by `-`
 * (libreswan also uses `;` before the key exchange, and joins the
 * alternatives of one kind with `+`, as in `dh14+dh24`). Integrity and PRF
 * transforms are HMACs; `keN_` prefixes (RFC 9370 additional key
 * exchanges) name the same transforms. A classical group that is always
 * combined with ML-KEM gives a combiner and its two halves, which are marked
 * `paired`: the protocol uses them through the combiner only.
 *
 * @param {string} proposal One configured proposal
 * @returns {Object[]} Constituent specs
 */
function ipsecProposalSpecs(proposal) {
  const specs = [];
  const exchanges = [];
  for (const raw of new Set(
    String(proposal || "")
      .toLowerCase()
      .split(/[-;+]/)
      .map((part) => part.trim()),
  )) {
    const round = Number(/^ke([1-7])_/.exec(raw)?.[1] ?? 0);
    let token = raw.replace(/^ke\d+_/, "");
    if (!token) {
      continue;
    }
    const dh = /^dh(\d+)$/.exec(token);
    if (dh) {
      token = IPSEC_DH_GROUPS[dh[1]] || token;
    }
    const compact = token.replace(/_/g, "");
    const aes = /^aes(\d{3})?(gcm|ccm|ctr|cbc)?(\d{1,3})?$/.exec(compact);
    if (aes) {
      let bits = aes[1];
      // libreswan writes the key size after the mode (`aes_gcm256`);
      // strongSwan writes the ICV length there (`aes256gcm16`).
      if (!bits && ["128", "192", "256"].includes(aes[3])) {
        bits = aes[3];
      }
      const mode = (aes[2] || "cbc").toUpperCase();
      specs.push({ tableName: `aes${bits || "128"}-${mode}` });
      continue;
    }
    if (compact === "3des") {
      specs.push({ tableName: "des-EDE3-CBC" });
      continue;
    }
    if (compact.startsWith("chacha20poly1305")) {
      specs.push({ tableName: "chaCha20Poly1305" });
      continue;
    }
    const hmac =
      IPSEC_HMAC_TABLES[
        compact.replace(/^prf/, "").replace(/^sha2(256|384|512)$/, "sha$1")
      ];
    if (hmac) {
      specs.push({ tableName: hmac });
      continue;
    }
    const exchange = ipsecKeyExchange(token);
    if (exchange.kind !== "none" || round || compact === "none") {
      exchanges.push({ ...exchange, round });
    }
  }
  specs.push(...ipsecKeyExchangeSpecs(exchanges));
  return specs.filter(
    (spec) => spec.combiner || spec.oid || protocolCryptoOids[spec.tableName],
  );
}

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
export function protocolConfigAlgorithmComponents(source, location, parsed) {
  const seen = new Set();
  const components = [];
  for (const spec of protocolConfigSpecs(parsed)) {
    const ref = constituentRef(spec);
    if (seen.has(ref)) {
      continue;
    }
    seen.add(ref);
    components.push(
      constituentComponent(spec, location, source, parsed.line || 1),
    );
  }
  return components;
}

// The algorithm specs of a protocol configuration, in the order it names them.
function protocolConfigSpecs(parsed) {
  if (!parsed) {
    return [];
  }
  let specs = [];
  if (parsed.protocolType === "tls") {
    for (const suite of parsed.cipherSuites || []) {
      for (const tableName of suiteConstituentNames(suite)) {
        specs.push({ tableName });
      }
    }
  } else if (parsed.protocolType === "ssh") {
    specs = sshConstituentSpecs(parsed);
  } else if (parsed.protocolType === "ipsec") {
    for (const proposal of [
      ...(parsed.ikeProposals || []),
      ...(parsed.espProposals || []),
    ]) {
      specs.push(...ipsecProposalSpecs(proposal));
    }
  }
  return specs;
}

// The algorithm each named key-exchange group runs, as a specification of
// constituentComponent. A hybrid group runs two of them and is described by
// groupSpecs.
const GROUP_ALGORITHM_SPECS = new Map([
  ["x25519", { tableName: "x25519", curve: "x25519" }],
  ["x448", { oid: "1.3.101.111", curve: "x448" }],
  ["secp256r1", { oid: "1.3.132.1.12", curve: "P-256" }],
  ["secp384r1", { oid: "1.3.132.1.12", curve: "P-384" }],
  ["secp521r1", { oid: "1.3.132.1.12", curve: "P-521" }],
  ...["2048", "3072", "4096", "6144", "8192"].map((bits) => [
    `ffdhe${bits}`,
    { tableName: "dhKeyAgreement", parameterSetIdentifier: `ffdhe${bits}` },
  ]),
  ...["512", "768", "1024"].map((set) => [
    `MLKEM${set}`,
    { tableName: `ml-kem-${set}` },
  ]),
]);

// The halves of a hybrid group, under the names tracedCrypto gives them.
const hybridHalfSpec = (half) =>
  GROUP_ALGORITHM_SPECS.get(half.replace(/^ml-kem-/, "MLKEM"));

// The assets one group names: the algorithm itself, or for a hybrid group the
// combiner first and then the two halves it is built from, the shape a traced
// run records.
function groupSpecs(group) {
  if (!Object.hasOwn(HYBRID_GROUP_HALVES, group)) {
    const spec = GROUP_ALGORITHM_SPECS.get(group);
    return spec ? [{ ...spec, group }] : [];
  }
  return [
    { combiner: group },
    ...HYBRID_GROUP_HALVES[group].map((half) => ({
      ...hybridHalfSpec(half),
      group,
    })),
  ];
}

/**
 * The bom-refs a protocol names for its key-exchange groups. A hybrid group
 * is named by its combiner, so that its halves are not read as groups the
 * setting offers on their own.
 *
 * @param {string[]} groups Group names, normalised
 * @returns {string[]} The distinct bom-refs
 */
export function tlsGroupAlgorithmRefs(groups) {
  const refs = (groups || [])
    .map((group) => groupSpecs(group)[0])
    .filter(Boolean)
    .map(constituentRef);
  return [...new Set(refs)];
}

/**
 * The algorithm components of the key-exchange groups a setting names.
 *
 * @param {string} source Configuration format
 * @param {string} location File path as the BOM reports it
 * @param {string[]} groups Group names, normalised
 * @param {number} line Line of the setting
 * @returns {Object[]} One component per algorithm and combiner
 */
export function tlsGroupAlgorithmComponents(source, location, groups, line) {
  const components = new Map();
  for (const spec of (groups || []).flatMap(groupSpecs)) {
    const component = constituentComponent(spec, location, source, line || 1);
    component.evidence = { occurrences: [{ location, line: line || 1 }] };
    components.set(component["bom-ref"], component);
  }
  return [...components.values()];
}

/**
 * The dependencies of the hybrid combiners among components on their halves,
 * which tells the migration rules that a half is used through the pair.
 *
 * @param {Object[]} components Cryptographic-asset components of a BOM
 * @returns {Object[]} Dependency rows
 */
export function hybridCombinerDependencies(components) {
  const refs = new Set(components.map((component) => component["bom-ref"]));
  return components
    .filter(
      (component) =>
        component.name &&
        component.cryptoProperties?.algorithmProperties?.primitive ===
          "combiner" &&
        component["bom-ref"] === hybridCombinerBomRef(component.name),
    )
    .map((component) => ({
      ref: component["bom-ref"],
      dependsOn: (Object.hasOwn(HYBRID_GROUP_HALVES, component.name)
        ? HYBRID_GROUP_HALVES[component.name].map(hybridHalfSpec)
        : (ikeCombinerHalves(component.name) ?? [])
      )
        .map(constituentRef)
        .filter((ref) => refs.has(ref)),
    }))
    .filter(({ dependsOn }) => dependsOn.length);
}

/**
 * The related-crypto-material component for a static nginx session ticket
 * key file (#5006): it names the file and where the directive points at
 * it, and never reads the key. Empty when no static key is configured.
 *
 * @param {string} location Configuration file location as the BOM reports it
 * @param {Object} parsed Output of parseProtocolConfigSettings
 * @returns {Object[]} Zero or one component
 */
export function sessionTicketKeyComponents(location, parsed) {
  if (!parsed?.sessionTicketKeyFile) {
    return [];
  }
  const keyName =
    String(parsed.sessionTicketKeyFile).split(/[\\/]/).pop() ||
    parsed.sessionTicketKeyFile;
  return [
    {
      name: keyName,
      type: "cryptographic-asset",
      "bom-ref": `crypto/material/session-ticket-key/${encodeURIComponent(location)}-${encodeURIComponent(keyName)}`,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type: "secret-key" },
      },
      properties: [
        {
          name: "cdx:crypto:tls:sessionTicketKey",
          value: "true",
        },
        {
          name: "cdx:crypto:sourceLocation",
          value: `${location}:${parsed.line || 1}`,
        },
      ],
    },
  ];
}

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
export function protocolConfigComponent(source, location, parsed) {
  if (parsed.protocolType === "tls") {
    return tlsGroupConfigComponent(source, location, parsed);
  }
  const name = String(location).split(/[\\/]/).pop() || location;
  const properties = [
    { name: "cdx:crypto:tls:configSource", value: source },
    {
      name: "cdx:crypto:sourceLocation",
      value: `${parsed.includedFrom ?? location}:${parsed.line || 1}`,
    },
  ];
  const pushList = (propName, values) => {
    if (values?.length) {
      properties.push({ name: propName, value: values.join(",") });
    }
  };
  pushList("cdx:crypto:ssh:kexAlgorithms", parsed.kexAlgorithms);
  pushList("cdx:crypto:ssh:ciphers", parsed.ciphers);
  pushList("cdx:crypto:ssh:macs", parsed.macs);
  for (const field of SSH_SIGNATURE_FIELDS) {
    pushList(`cdx:crypto:ssh:${field}`, parsed[field]);
  }
  for (const field of [
    "kexAlgorithms",
    "ciphers",
    "macs",
    ...SSH_SIGNATURE_FIELDS,
  ]) {
    if (parsed[`${field}Mode`]) {
      properties.push({
        name: `cdx:crypto:ssh:${field}Mode`,
        value: parsed[`${field}Mode`],
      });
    }
    pushList(`cdx:crypto:ssh:${field}Removed`, parsed[`${field}Removed`]);
  }
  pushList("cdx:crypto:ipsec:ikeProposals", parsed.ikeProposals);
  pushList("cdx:crypto:ipsec:espProposals", parsed.espProposals);
  const protocolProperties = { type: parsed.protocolType };
  // The halves of a hybrid pair are used through its combiner. A half that
  // another proposal offers on its own is named here for that proposal.
  const relatedRefs = [
    ...new Set(
      protocolConfigSpecs(parsed)
        .filter((spec) => !spec.paired)
        .map(constituentRef),
    ),
  ];
  if (relatedRefs.length) {
    protocolProperties.relatedCryptographicAssets = relatedRefs.map((ref) => ({
      type: "algorithm",
      ref,
    }));
  }
  return {
    name,
    type: "cryptographic-asset",
    "bom-ref": `crypto/protocol/${parsed.protocolType}-config/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties,
    },
    evidence: {
      occurrences: [{ location }],
    },
    properties,
  };
}

// Where a root file system keeps the files the parsers read. Directories
// are walked to a bounded depth; the nginx and Apache trees hold
// sites-enabled files without a .conf suffix, so every file there is read.
const ROOTFS_TLS_CONFIG_TREES = [
  ["etc/nginx", "nginx"],
  ["etc/apache2", "apache"],
  ["etc/httpd", "apache"],
];
const ROOTFS_OPENSSL_CONFS = [
  "etc/ssl/openssl.cnf",
  "etc/pki/tls/openssl.cnf",
  "usr/lib/ssl/openssl.cnf",
  "usr/local/ssl/openssl.cnf",
];
// Parent directories of JDK homes; each child's conf/security/java.security
// is read.
const ROOTFS_JDK_PARENTS = ["usr/lib/jvm", "opt/java", "opt"];
const MAX_ROOTFS_TREE_FILES = 256;
const MAX_ROOTFS_TREE_DEPTH = 4;

function readRootfsFile(rootDir, imagePath) {
  const hostPath = hostPathInRoot(rootDir, imagePath);
  if (!hostPath) {
    return undefined;
  }
  try {
    const stats = statSync(hostPath);
    if (!stats.isFile() || stats.size > MAX_INCLUDE_BYTES) {
      return undefined;
    }
    return readFileSync(hostPath, "utf-8");
  } catch {
    return undefined;
  }
}

function listRootfsDir(rootDir, imagePath) {
  const hostPath = hostPathInRoot(rootDir, imagePath);
  if (!hostPath) {
    return [];
  }
  try {
    return readdirSync(hostPath, { withFileTypes: true });
  } catch {
    return [];
  }
}

function walkRootfsTree(rootDir, imagePath, depth, out) {
  for (const entry of listRootfsDir(rootDir, imagePath).sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
  )) {
    if (out.length >= MAX_ROOTFS_TREE_FILES) {
      return;
    }
    const child = `${imagePath}/${entry.name}`;
    if (entry.isDirectory()) {
      if (depth < MAX_ROOTFS_TREE_DEPTH) {
        walkRootfsTree(rootDir, child, depth + 1, out);
      }
    } else if (entry.isFile() || entry.isSymbolicLink()) {
      out.push(child);
    }
  }
}

/**
 * The files of one directory tree of an unpacked root file system, each with
 * the path the image names it by. Links resolve inside the image.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string} tree Directory inside it, such as `etc/haproxy`
 * @returns {{location: string, text: string}[]} The readable files
 */
export function readRootfsTreeFiles(rootDir, tree) {
  const files = [];
  walkRootfsTree(rootDir, tree, 0, files);
  return files
    .map((file) => ({
      location: `/${file}`,
      text: readRootfsFile(rootDir, file),
    }))
    .filter((file) => file.text !== undefined);
}

// An included file's host path as the image names it.
function imagePathOf(rootDir, hostPath) {
  const rel = relative(rootDir, hostPath);
  if (!rel || rel.startsWith("..")) {
    return undefined;
  }
  return `/${rel.split(sep).join("/")}`;
}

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
export function collectRootfsTlsGroupComponents(rootDir) {
  const candidates = [];
  for (const [tree, source] of ROOTFS_TLS_CONFIG_TREES) {
    const files = [];
    walkRootfsTree(rootDir, tree, 0, files);
    for (const file of files) {
      candidates.push([file, source]);
    }
  }
  for (const file of ROOTFS_OPENSSL_CONFS) {
    candidates.push([file, "openssl-cnf"]);
  }
  for (const parent of ROOTFS_JDK_PARENTS) {
    for (const entry of listRootfsDir(rootDir, parent)) {
      candidates.push([
        `${parent}/${entry.name}/conf/security/java.security`,
        "java-security",
      ]);
    }
  }
  for (const file of ["etc/ssh/sshd_config", "etc/ssh/ssh_config"]) {
    candidates.push([file, "openssh"]);
  }
  for (const dropInDir of ["etc/ssh/sshd_config.d", "etc/ssh/ssh_config.d"]) {
    const files = [];
    walkRootfsTree(rootDir, dropInDir, 0, files);
    for (const file of files) {
      candidates.push([file, "openssh"]);
    }
  }
  for (const file of [
    "etc/ipsec.conf",
    "etc/strongswan/ipsec.conf",
    "etc/swanctl/swanctl.conf",
  ]) {
    candidates.push([file, "ipsec"]);
  }
  {
    const files = [];
    walkRootfsTree(rootDir, "etc/swanctl/conf.d", 0, files);
    for (const file of files) {
      candidates.push([file, "ipsec"]);
    }
  }
  const components = [];
  const seen = new Set();
  const constituentRefs = new Set();
  // The drop-in files an OpenSSH configuration has already read through its
  // Include lines; each is part of that configuration, not another one.
  const sshIncluded = new Set();
  const readOpensshInclude = createOpensshIncludeReader({
    root: rootDir,
    rootfs: true,
  });
  // A file of an *-available directory is in use when a link in the matching
  // *-enabled directory names it; the file is reported under its own path.
  const enabledBy = new Map();
  for (const [file] of candidates) {
    if (file.split("/").some((part) => part.endsWith("-enabled"))) {
      enabledBy.set(rootfsReadPath(rootDir, file), `/${file}`);
    }
  }
  for (const [file, source] of candidates) {
    // A link to a file already read (RHEL's /etc/ssl/openssl.cnf names
    // /etc/pki/tls/openssl.cnf) is the same setting, read once and named by
    // the file the link resolves to.
    const resolved = rootfsReadPath(rootDir, file);
    if (seen.has(resolved)) {
      continue;
    }
    if (source === "openssh" && sshIncluded.has(resolve(resolved))) {
      continue;
    }
    seen.add(resolved);
    const location = imagePathOf(rootDir, resolved) ?? `/${file}`;
    const text = readRootfsFile(rootDir, file);
    if (text === undefined) {
      continue;
    }
    const readInclude = (includePath) =>
      readTlsConfigInclude(rootDir, includePath);
    const parsed = parseTlsGroupSettings(source, text, { readInclude });
    const protocolParsed = parseProtocolConfigSettings(source, text, {
      readInclude,
      readOpensshInclude,
    });
    for (const included of protocolParsed?.includedFiles ?? []) {
      sshIncluded.add(resolve(included));
    }
    if (!parsed && !protocolParsed) {
      continue;
    }
    for (const candidate of [parsed, protocolParsed]) {
      if (candidate?.includedFrom) {
        candidate.includedFrom = imagePathOf(rootDir, candidate.includedFrom);
      }
    }
    if (protocolParsed?.protocolType === "tls" || !protocolParsed) {
      const component = tlsGroupConfigComponent(source, location, {
        ...protocolParsed,
        ...parsed,
        line: parsed?.line ?? protocolParsed?.line,
        includedFrom: parsed?.includedFrom ?? protocolParsed?.includedFrom,
      });
      const link = enabledBy.get(resolved);
      if (link && link !== location) {
        component.properties.push({
          name: "cdx:crypto:tls:enabledBy",
          value: link,
        });
      }
      components.push(component);
    } else {
      components.push(
        protocolConfigComponent(source, location, protocolParsed),
      );
    }
    for (const constituent of [
      ...tlsGroupAlgorithmComponents(
        source,
        location,
        parsed?.groups,
        parsed?.line,
      ),
      ...protocolConfigAlgorithmComponents(source, location, protocolParsed),
      ...sessionTicketKeyComponents(location, protocolParsed),
    ]) {
      const ref = constituent["bom-ref"];
      if (ref && !constituentRefs.has(ref)) {
        constituentRefs.add(ref);
        components.push(constituent);
      }
    }
  }
  return components;
}
