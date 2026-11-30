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
 * indexOf); there is no all-in-one regular expression. When a file carries
 * the setting more than once, the last explicit directive is the effective
 * one for nginx, Apache and java.security (each later directive overrides
 * the earlier), and the later of `Groups` and `Curves` wins for openssl.cnf,
 * where they are aliases of one SSL_CONF command. A value that means "the
 * library default" (`auto`, an empty value and the like) is not an explicit
 * setting and yields nothing. Cipher suites, protocol versions and anything
 * else these files configure are not read here.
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
};

// A hybrid key-exchange group pairs a classical curve with a (pre-standard
// or standardized) ML-KEM.
const HYBRID_GROUPS = new Set([
  "X25519MLKEM768",
  "SecP256r1MLKEM768",
  "SecP384r1MLKEM1024",
  "X25519Kyber768Draft00",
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

function splitList(value, separator) {
  return String(value || "")
    .split(separator)
    .map((token) => token.trim())
    .filter(Boolean);
}

// Returns the effective (last explicit) directive as { line, tokens }.
function lastDirective(lines, matches, parseValue, separator = ":") {
  let found;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const tokens = matches(trimmed);
    if (!tokens) {
      continue;
    }
    const value = parseValue(tokens);
    if (!value || DEFAULT_VALUES.has(value.toLowerCase())) {
      continue;
    }
    found = { line: index + 1, tokens: splitList(value, separator) };
  }
  return found;
}

function parseNginx(lines) {
  return lastDirective(
    lines,
    (trimmed) =>
      trimmed.toLowerCase().startsWith("ssl_ecdh_curve")
        ? trimmed.slice("ssl_ecdh_curve".length).trim()
        : undefined,
    (value) => stripComment(value, "#").trim().replace(/;$/, "").trim(),
  );
}

function parseApache(lines) {
  return lastDirective(
    lines,
    (trimmed) => {
      const tokens = trimmed.split(/\s+/);
      if (
        (tokens[0] || "").toLowerCase() !== "sslopensslconfcmd" ||
        !["groups", "curves"].includes((tokens[1] || "").toLowerCase())
      ) {
        return undefined;
      }
      return tokens.slice(2).join(" ").trim();
    },
    (value) => value,
  );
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
    const value = trimmed.slice(eq + 1).trim();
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
    found = { line: target.lines[key], tokens: splitList(value, ":") };
  }
  return found?.tokens.length ? found : undefined;
}

function parseJavaSecurity(lines) {
  return lastDirective(
    lines,
    (trimmed) => {
      if (!trimmed.toLowerCase().startsWith("jdk.tls.namedgroups")) {
        return undefined;
      }
      const eq = trimmed.indexOf("=");
      return eq > 0 ? trimmed.slice(eq + 1).trim() : undefined;
    },
    (value) => value,
    ",",
  );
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
    hybridPq: groups.some((group) => HYBRID_GROUPS.has(group)),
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
