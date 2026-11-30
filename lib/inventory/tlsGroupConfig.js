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
 *   ignored, and `.include` directives are never followed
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
const PQ_GROUPS = new Set([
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
function parseOpensslConf(lines) {
  const sections = { "": { keys: {}, lines: {} } };
  let current = "";
  for (let index = 0; index < lines.length; index++) {
    const trimmed = lines[index].trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed.startsWith(".include") || trimmed.startsWith("include ")) {
      continue;
    }
    if (trimmed.startsWith("[")) {
      const end = trimmed.indexOf("]");
      if (end > 1) {
        current = trimmed.slice(1, end).trim().toLowerCase();
        if (!sections[current]) {
          sections[current] = { keys: {}, lines: {} };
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
    sections[current].lines[key] = index + 1;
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
  let found;
  for (const key of ["groups", "curves"]) {
    const value = target.keys[key];
    if (
      value === undefined ||
      DEFAULT_VALUES.has(value.toLowerCase()) ||
      (found && found.line > target.lines[key])
    ) {
      continue;
    }
    const tokens = opensslListTokens(value);
    found = tokens?.length ? { line: target.lines[key], tokens } : undefined;
  }
  return found;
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
 * @returns {{groups: string[], hybridPq: boolean, line: number}|undefined}
 *   The effective setting, its groups normalised to IANA names where the
 *   alias is unambiguous, whether any group is a hybrid ML-KEM one, and the
 *   1-based line of the directive; undefined when the file carries no
 *   explicit group setting
 */
export function parseTlsGroupSettings(source, text) {
  const parser = PARSERS[source];
  const found = parser ? parser(String(text ?? "").split(/\r?\n/)) : undefined;
  if (!found?.tokens.length) {
    return undefined;
  }
  const groups = found.tokens.map(normalizeGroupName);
  return {
    groups,
    hybridPq: groups.some((group) => PQ_GROUPS.has(group)),
    line: found.line,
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
        value: `${location}:${parsed.line}`,
      },
    ],
  };
}
