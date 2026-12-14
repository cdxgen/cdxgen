/**
 * Database, broker and RPC client transport settings read from
 * configuration files and connection strings (#5005): Kafka
 * `security.protocol`, Postgres `sslmode`, MySQL `ssl-mode`, MongoDB
 * `tls=`, Redis `rediss://` and AMQP `amqps://` in Spring
 * application.properties/YAML, `.env` examples and Helm values. Each
 * finding becomes a `protocol` component carrying the transport fact
 * (`cdx:service:transport` = `tls` or `cleartext`) the service-transport
 * enrichment and the PQC rules read.
 *
 * A configured value is classified, never copied: a DSN carries
 * credentials, so findings keep only the scheme, the protocol family and
 * enum-like parameters (sslmode, stated minimum version). Line-based
 * tokenizing for properties/env files; a bounded recursive walk for YAML.
 */

import { parse as parseYaml } from "../core/yaml.js";
import { normalizeTlsVersion } from "./tlsGroupConfig.js";

const MAX_YAML_NODES = 4096;

/**
 * Transport class for every enum and boolean spelling a client states its
 * TLS mode with: Postgres `sslmode`, MySQL `ssl-mode`/`sslMode`, MongoDB
 * `tls`/`ssl`, JDBC `ssl`/`useSSL`/`encrypt` and plain booleans.
 * `opportunistic` is a mode that tries TLS but silently falls back to
 * cleartext (libpq `prefer`/`allow`, MySQL `PREFERRED`), so an active
 * attacker can still strip it.
 */
export const SSL_MODE_TRANSPORT = Object.freeze({
  disable: "cleartext",
  disabled: "cleartext",
  false: "cleartext",
  off: "cleartext",
  no: "cleartext",
  0: "cleartext",
  allow: "opportunistic",
  prefer: "opportunistic",
  preferred: "opportunistic",
  require: "tls",
  required: "tls",
  "verify-ca": "tls",
  verify_ca: "tls",
  "verify-full": "tls",
  verify_full: "tls",
  "verify-identity": "tls",
  verify_identity: "tls",
  true: "tls",
  on: "tls",
  yes: "tls",
  1: "tls",
  mandatory: "tls",
  strict: "tls",
});

/**
 * Classifies one sslmode-like value against SSL_MODE_TRANSPORT.
 *
 * @param {string} value Configured mode, any case
 * @returns {string|undefined} `tls`, `opportunistic`, `cleartext` or undefined
 */
export function classifySslMode(value) {
  const mode = String(value ?? "")
    .trim()
    .toLowerCase();
  return Object.hasOwn(SSL_MODE_TRANSPORT, mode)
    ? SSL_MODE_TRANSPORT[mode]
    : undefined;
}

/**
 * Reads the parameters of a connection string: the `?a=b&c=d` query of a
 * URL and the `;a=b;c=d` attributes SQL Server JDBC URLs use. Names and
 * values are lowercased. Only the parameter section is read, so the
 * userinfo part of a DSN never reaches the result.
 *
 * @param {string} uri Connection string
 * @returns {Map<string, string>} Parameter name to value
 */
export function connectionParams(uri) {
  const params = new Map();
  const text = String(uri ?? "").toLowerCase();
  const queryAt = text.indexOf("?");
  const schemeEnd = text.indexOf("://");
  const semiAt = text.indexOf(";", schemeEnd === -1 ? 0 : schemeEnd);
  const starts = [queryAt, semiAt].filter((at) => at !== -1);
  if (!starts.length) {
    return params;
  }
  for (const pair of text.slice(Math.min(...starts) + 1).split(/[&;?]/)) {
    const eq = pair.indexOf("=");
    if (eq > 0) {
      const name = pair.slice(0, eq).trim();
      if (!params.has(name)) {
        params.set(name, pair.slice(eq + 1).trim());
      }
    }
  }
  return params;
}

function firstParamMode(params, names) {
  for (const name of names) {
    if (params.has(name)) {
      const transport = classifySslMode(params.get(name));
      if (transport) {
        return transport;
      }
    }
  }
  return undefined;
}

/**
 * Classifies a connection URL or DSN by scheme and stated TLS parameters.
 * Shared with the service-transport enrichment so a configuration file and
 * a service endpoint with the same URL get the same class.
 *
 * @param {string} value Connection string
 * @returns {{protocol: string, transport: string, sslMode?: string}|undefined}
 */
export function classifyConnectionUri(value) {
  const lower = String(value ?? "")
    .trim()
    .toLowerCase();
  const jdbcMatch = /^jdbc:([a-z0-9]+):/.exec(lower);
  const params = connectionParams(lower);
  const sslMode = params.get("sslmode") ?? params.get("ssl-mode");
  const fromMode = sslMode ? classifySslMode(sslMode) : undefined;
  const withMode = (protocol, transport) =>
    transport
      ? {
          protocol,
          transport,
          ...(fromMode ? { sslMode } : {}),
        }
      : undefined;
  if (lower.startsWith("rediss://")) {
    return { protocol: "redis", transport: "tls" };
  }
  if (lower.startsWith("redis://")) {
    return { protocol: "redis", transport: "cleartext" };
  }
  if (lower.startsWith("amqps://")) {
    return { protocol: "amqp", transport: "tls" };
  }
  if (lower.startsWith("amqp://")) {
    return { protocol: "amqp", transport: "cleartext" };
  }
  if (lower.startsWith("mongodb+srv://")) {
    // SRV connection strings turn TLS on unless told otherwise.
    return {
      protocol: "mongodb",
      transport: firstParamMode(params, ["tls", "ssl"]) || "tls",
    };
  }
  if (lower.startsWith("mongodb://")) {
    // A standard connection string is cleartext unless tls/ssl is on.
    const transport = firstParamMode(params, ["tls", "ssl"]);
    return {
      protocol: "mongodb",
      transport: transport === "tls" ? "tls" : "cleartext",
    };
  }
  if (
    lower.startsWith("postgres://") ||
    lower.startsWith("postgresql://") ||
    jdbcMatch?.[1] === "postgresql"
  ) {
    return withMode("postgres", fromMode || firstParamMode(params, ["ssl"]));
  }
  if (
    lower.startsWith("mysql://") ||
    jdbcMatch?.[1] === "mysql" ||
    jdbcMatch?.[1] === "mariadb"
  ) {
    return withMode(
      "mysql",
      fromMode || firstParamMode(params, ["usessl", "requiressl", "ssl"]),
    );
  }
  if (jdbcMatch?.[1] === "sqlserver") {
    // mssql-jdbc spells "do not encrypt" as false, no or optional.
    const encrypt = params.get("encrypt");
    if (encrypt === "optional") {
      return { protocol: "sqlserver", transport: "cleartext" };
    }
    const transport = encrypt ? classifySslMode(encrypt) : undefined;
    return transport && transport !== "opportunistic"
      ? { protocol: "sqlserver", transport }
      : undefined;
  }
  return undefined;
}

function classifyPair(key, value) {
  const lowerKey = String(key || "").toLowerCase();
  const rawValue = String(value ?? "").trim();
  const lowerValue = rawValue.toLowerCase();
  if (/tls|ssl/.test(lowerKey) && /version|min/.test(lowerKey)) {
    const version = normalizeTlsVersion(rawValue);
    if (version) {
      return {
        protocol: "tls",
        transport: "tls",
        key: lowerKey,
        minVersion: version,
      };
    }
  }
  if (lowerKey.endsWith("security.protocol")) {
    if (lowerValue === "plaintext" || lowerValue === "sasl_plaintext") {
      return { protocol: "kafka", transport: "cleartext", key: lowerKey };
    }
    if (lowerValue === "ssl" || lowerValue === "sasl_ssl") {
      return { protocol: "kafka", transport: "tls", key: lowerKey };
    }
    return undefined;
  }
  if (
    lowerKey === "sslmode" ||
    lowerKey.endsWith(".sslmode") ||
    lowerKey === "ssl-mode" ||
    lowerKey.endsWith(".ssl-mode")
  ) {
    const transport = classifySslMode(rawValue);
    if (transport) {
      // Postgres spells the key `sslmode`, MySQL `ssl-mode`; a path naming
      // either family wins over the spelling.
      const protocol = lowerKey.includes("mysql")
        ? "mysql"
        : lowerKey.includes("postgres")
          ? "postgres"
          : lowerKey.endsWith("ssl-mode")
            ? "mysql"
            : "postgres";
      return {
        protocol,
        transport,
        key: lowerKey,
        sslMode: lowerValue,
      };
    }
    return undefined;
  }
  if (
    lowerKey === "tls" ||
    lowerKey.endsWith(".tls") ||
    lowerKey === "ssl" ||
    lowerKey.endsWith(".ssl")
  ) {
    const transport = classifySslMode(rawValue);
    return transport
      ? { protocol: "generic", transport, key: lowerKey }
      : undefined;
  }
  const uri = classifyConnectionUri(rawValue);
  if (uri) {
    return { ...uri, key: lowerKey };
  }
  return undefined;
}

function findingsFromPairs(pairs) {
  const findings = [];
  for (const { key, value, line } of pairs) {
    const classified = classifyPair(key, value);
    if (classified) {
      findings.push({ ...classified, line });
    }
  }
  return findings;
}

function unquoteValue(value) {
  if (
    value.length >= 2 &&
    (value[0] === '"' || value[0] === "'") &&
    value.at(-1) === value[0]
  ) {
    return value.slice(1, -1);
  }
  return value;
}

// Java .properties: the key ends at the first unescaped `=`, `:` or
// whitespace, and `\:`, `\=`, `\ ` and `\\` escape those characters in
// keys and values alike.
function splitJavaProperty(trimmed) {
  let keyEnd = -1;
  for (let index = 0; index < trimmed.length; index++) {
    const char = trimmed[index];
    if (char === "\\") {
      index++;
      continue;
    }
    if (char === "=" || char === ":" || char === " " || char === "\t") {
      keyEnd = index;
      break;
    }
  }
  if (keyEnd <= 0) {
    return undefined;
  }
  let rest = trimmed.slice(keyEnd).replace(/^[ \t]*/, "");
  if (rest[0] === "=" || rest[0] === ":") {
    rest = rest.slice(1);
  }
  const unescapeProperty = (text) => text.replace(/\\(.)/g, "$1");
  return {
    key: unescapeProperty(trimmed.slice(0, keyEnd)),
    value: unescapeProperty(rest.trim()),
  };
}

function splitEnvLine(trimmed) {
  const line = trimmed.startsWith("export ") ? trimmed.slice(7) : trimmed;
  const at = line.indexOf("=");
  if (at <= 0) {
    return undefined;
  }
  return { key: line.slice(0, at).trim(), value: line.slice(at + 1).trim() };
}

function parsePropertiesLines(lines, splitLine) {
  const pairs = [];
  for (let index = 0; index < lines.length; index++) {
    const trimmed = lines[index].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) {
      continue;
    }
    const split = splitLine(trimmed);
    if (!split) {
      continue;
    }
    pairs.push({
      key: split.key,
      value: unquoteValue(split.value),
      line: index + 1,
    });
  }
  return pairs;
}

function yamlPairs(node, prefix, pairs, budget) {
  if (!node || typeof node !== "object" || budget.left-- <= 0) {
    return;
  }
  if (Array.isArray(node)) {
    for (const entry of node) {
      if (entry && typeof entry === "object") {
        yamlPairs(entry, prefix, pairs, budget);
      } else if (entry !== null && entry !== undefined) {
        // A scalar list item (`- redis://cache:6379`) is keyed by its list.
        pairs.push({ key: prefix, value: String(entry), listItem: true });
      }
    }
    return;
  }
  for (const [key, value] of Object.entries(node)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object") {
      yamlPairs(value, path, pairs, budget);
    } else if (value !== null && value !== undefined) {
      pairs.push({ key: path, value: String(value) });
    }
  }
}

const YAML_KEY_LINE = /^\s*(?:-\s+)?(["']?)([^"'#\s:][^"'#:]*?)\1\s*:(?:\s|$)/;
const YAML_LIST_LINE = /^\s*-\s+\S/;
const LIST_ITEM_KEY = "\u0000list";

// One pass over the document's lines: every mapping key (and each dotted
// suffix, so `security.protocol:` is found by `protocol`) and every list
// item line, in document order.
function yamlLineIndex(lines) {
  const index = new Map();
  const add = (key, at) => {
    const list = index.get(key);
    if (list) {
      list.push(at);
    } else {
      index.set(key, [at]);
    }
  };
  for (let at = 0; at < lines.length; at++) {
    const match = YAML_KEY_LINE.exec(lines[at]);
    if (match) {
      const parts = match[2].trim().split(".");
      for (let start = 0; start < parts.length; start++) {
        add(parts.slice(start).join("."), at);
      }
    } else if (YAML_LIST_LINE.test(lines[at])) {
      add(LIST_ITEM_KEY, at);
    }
  }
  return index;
}

// Finds the line of a classified pair: the first line under its leaf key
// (from a per-key cursor, so repeated keys advance through the document)
// that also contains the start of its value. The value fragment is only
// searched for, never emitted.
function locateYamlLine(lines, index, cursors, pair) {
  const leaf = pair.listItem ? LIST_ITEM_KEY : pair.key.split(".").pop();
  const candidates = index.get(leaf);
  if (!candidates?.length) {
    return 1;
  }
  const fragment = String(pair.value || "")
    .trim()
    .slice(0, 24);
  const from = cursors.get(leaf) || 0;
  for (let position = from; position < candidates.length; position++) {
    if (!fragment || lines[candidates[position]].includes(fragment)) {
      cursors.set(leaf, position + 1);
      return candidates[position] + 1;
    }
  }
  for (let position = 0; position < from; position++) {
    if (lines[candidates[position]].includes(fragment)) {
      return candidates[position] + 1;
    }
  }
  return candidates[0] + 1;
}

function parseYamlSettings(text) {
  // Multi-document files: parse each document on its own instead of
  // losing every finding after the first separator (review M2).
  const documents = String(text)
    .split(/^---(?:\s.*)?$/m)
    .map((doc) => doc.trim())
    .filter(Boolean);
  const findings = [];
  for (const docText of documents.length ? documents : [text]) {
    let parsed;
    try {
      parsed = parseYaml(docText);
    } catch {
      continue;
    }
    const pairs = [];
    yamlPairs(parsed, "", pairs, { left: MAX_YAML_NODES });
    // Classify first: only pairs that state a transport need a line, and
    // the lines are indexed once per document, so a large values file
    // costs one pass rather than one scan per pair.
    const classified = [];
    for (const pair of pairs) {
      const finding = classifyPair(pair.key, pair.value);
      if (finding) {
        classified.push({ pair, finding });
      }
    }
    if (!classified.length) {
      continue;
    }
    const lines = String(docText).split(/\r?\n/);
    const index = yamlLineIndex(lines);
    const cursors = new Map();
    for (const { pair, finding } of classified) {
      findings.push({
        ...finding,
        line: locateYamlLine(lines, index, cursors, pair),
      });
    }
  }
  return findings;
}

/**
 * Reads client transport settings from one configuration file's text.
 *
 * @param {string} format `properties`, `env` or `yaml`
 * @param {string} text File content
 * @returns {Object[]} Findings {protocol, transport, key, line, minVersion?, sslMode?}
 */
export function parseTransportSettings(format, text) {
  const lines = String(text ?? "").split(/\r?\n/);
  if (format === "yaml") {
    return parseYamlSettings(text);
  }
  if (format === "env") {
    return findingsFromPairs(parsePropertiesLines(lines, splitEnvLine));
  }
  return findingsFromPairs(parsePropertiesLines(lines, splitJavaProperty));
}

/**
 * Builds one `protocol` component per transport finding. The configured
 * value itself is never copied (a DSN carries credentials); only the
 * classified transport, protocol family, enum sslmode and stated minimum
 * version are recorded.
 *
 * @param {string} source Format the file was read as
 * @param {string} location File path as the BOM reports it
 * @param {Object[]} findings Output of parseTransportSettings
 * @returns {Object[]} Protocol cryptographic-asset components
 */
export function transportConfigComponents(source, location, findings) {
  const components = [];
  const seenRefs = new Set();
  for (const finding of findings || []) {
    const ref = `crypto/protocol/transport-config/${encodeURIComponent(location)}:${finding.line || 1}:${finding.protocol}`;
    if (seenRefs.has(ref)) {
      continue;
    }
    seenRefs.add(ref);
    const isTls = finding.transport === "tls";
    const protocolProperties = {
      type: isTls ? "tls" : "other",
    };
    if (finding.minVersion) {
      protocolProperties.version = finding.minVersion;
    }
    const properties = [
      { name: "cdx:service:transport", value: finding.transport },
      {
        name: "cdx:crypto:tls:configSource",
        value: `transport-config:${source}`,
      },
      {
        name: "cdx:service:transportProtocol",
        value: finding.protocol,
      },
      {
        name: "cdx:crypto:sourceLocation",
        value: `${location}:${finding.line || 1}`,
      },
    ];
    if (finding.sslMode) {
      properties.push({
        name: "cdx:service:sslMode",
        value: finding.sslMode,
      });
    }
    components.push({
      name: `${finding.protocol}:${finding.transport}`,
      type: "cryptographic-asset",
      "bom-ref": ref,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties,
      },
      evidence: {
        occurrences: [
          { location, ...(finding.line ? { line: finding.line } : {}) },
        ],
      },
      properties,
    });
  }
  return components;
}
