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

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

import { rootfsReadPath } from "../core/rootfsLinks.js";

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
    if (!configPath || statSync(configPath).size > 4096) {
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
  return GROUP_ALIASES[name.toLowerCase()] ?? name;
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
function blockDirective(lines, directiveValue) {
  let found;
  for (let index = 0; index < lines.length; index++) {
    const trimmed = lines[index].trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const value = directiveValue(trimmed);
    if (
      value === undefined ||
      DEFAULT_VALUES.has(unquote(value).toLowerCase())
    ) {
      continue;
    }
    const tokens = opensslListTokens(value);
    if (!tokens?.length) {
      continue;
    }
    found = { line: index + 1, tokens };
    if (!tokens.some((token) => PQ_GROUPS.has(normalizeGroupName(token)))) {
      return found;
    }
  }
  return found;
}

function parseNginx(lines) {
  return blockDirective(lines, (trimmed) => {
    const name = trimmed.split(/\s+/, 1)[0].toLowerCase();
    if (name !== "ssl_ecdh_curve") {
      return undefined;
    }
    return stripComment(trimmed.slice(name.length), "#")
      .trim()
      .replace(/;$/, "")
      .trim();
  });
}

function parseApache(lines) {
  return blockDirective(lines, (trimmed) => {
    const tokens = trimmed.split(/\s+/);
    if (
      (tokens[0] || "").toLowerCase() !== "sslopensslconfcmd" ||
      !["groups", "curves"].includes((tokens[1] || "").toLowerCase())
    ) {
      return undefined;
    }
    return tokens.slice(2).join(" ").trim();
  });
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
  for (let index = 0; index < lines.length && budget.lines > 0; index++) {
    budget.lines--;
    const trimmed = lines[index].trim();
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
    out.push({ text: lines[index], location, line: index + 1 });
  }
  return out;
}

function parseOpensslConf(lines, readInclude) {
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
  const target =
    sections[(sslSection.keys.system_default || "").trim().toLowerCase()];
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
      }
    : undefined;
}

// java.security is a properties file: a line ending in a backslash
// continues on the next, and the key ends at `=`, `:` or whitespace. The last
// assignment wins.
function parseJavaSecurity(lines) {
  let found;
  for (let index = 0; index < lines.length; index++) {
    const start = index;
    let logical = lines[index].trim();
    while (logical.endsWith("\\") && index + 1 < lines.length) {
      index++;
      logical = `${logical.slice(0, -1)}${lines[index].trim()}`;
    }
    if (!logical || logical.startsWith("#") || logical.startsWith("!")) {
      continue;
    }
    const key = "jdk.tls.namedgroups";
    if (!logical.toLowerCase().startsWith(key)) {
      continue;
    }
    let rest = logical.slice(key.length).trimStart();
    if (rest.startsWith("=") || rest.startsWith(":")) {
      rest = rest.slice(1);
    } else if (rest === logical.slice(key.length)) {
      continue;
    }
    if (DEFAULT_VALUES.has(unquote(rest).toLowerCase())) {
      continue;
    }
    const tokens = unquote(rest)
      .split(",")
      .map((token) => token.trim())
      .filter(Boolean);
    found = tokens.length ? { line: start + 1, tokens } : undefined;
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
 * @returns {{groups: string[], hybridPq: boolean, line: number, includedFrom: (string|undefined)}|undefined}
 *   The effective setting, its groups normalised to IANA names where the
 *   alias is unambiguous, whether any group is an ML-KEM one, the 1-based
 *   line of the directive, and the location of the included file it came
 *   from when it was not the file itself; undefined when the file carries
 *   no explicit group setting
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
  return {
    name,
    type: "cryptographic-asset",
    "bom-ref": `crypto/protocol/tls-config/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: "tls",
      },
    },
    evidence: {
      occurrences: [{ location }],
    },
    properties: [
      {
        name: "cdx:crypto:tls:configuredGroups",
        value: parsed.groups.join(","),
      },
      {
        name: "cdx:crypto:tls:configuredHybridPq",
        value: String(parsed.hybridPq),
      },
      { name: "cdx:crypto:tls:configSource", value: source },
      {
        name: "cdx:crypto:sourceLocation",
        value: `${parsed.includedFrom ?? location}:${parsed.line}`,
      },
    ],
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
  const components = [];
  const seen = new Set();
  for (const [file, source] of candidates) {
    // A link to a file already read (RHEL's /etc/ssl/openssl.cnf names
    // /etc/pki/tls/openssl.cnf) is the same setting, read once and named by
    // the file the link resolves to.
    const resolved = rootfsReadPath(rootDir, file);
    if (seen.has(resolved)) {
      continue;
    }
    seen.add(resolved);
    const location = imagePathOf(rootDir, resolved) ?? `/${file}`;
    const text = readRootfsFile(rootDir, file);
    if (text === undefined) {
      continue;
    }
    const parsed = parseTlsGroupSettings(source, text, {
      readInclude: (includePath) => readTlsConfigInclude(rootDir, includePath),
    });
    if (!parsed) {
      continue;
    }
    if (parsed.includedFrom) {
      parsed.includedFrom = imagePathOf(rootDir, parsed.includedFrom);
    }
    components.push(tlsGroupConfigComponent(source, location, parsed));
  }
  return components;
}
