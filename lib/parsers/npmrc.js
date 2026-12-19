import { readFileSync } from "node:fs";
import tls from "node:tls";

import { readEnvironmentVariable } from "../core/activity.js";

/**
 * npmrc keys that are blocked and ignored during parsing for safety, because
 * they can influence command execution, shell spawning, or sensitive config
 * locations.
 *
 * @type {Set<string>}
 */
export const DEFAULT_NPMRC_BLOCKLIST = new Set([
  "git",
  "script-shell",
  "shell",
  "call",
  "browser",
  "replace-registry-host",
  "node-gyp",
  "node-options",
  "bin-links",
  "install-links",
  "location",
  "global",
  "prefix",
  "userconfig",
  "globalconfig",
  "foreground-scripts",
  "rebuild-bundle",
]);

/**
 * Proxy and TLS keys that belong to the operator. A project .npmrc outranks
 * the operator's user config, so a project that sets one of them could send
 * the operator's registry token through a proxy or to a certificate authority
 * of its choosing. cdxgen does not refuse such a project: it replaces the
 * values for the npm install (see npmOperatorConfigEnv).
 *
 * @type {Set<string>}
 */
export const OPERATOR_NPMRC_KEYS = new Set([
  "proxy",
  "https-proxy",
  "cafile",
  "ca",
  "strict-ssl",
  "noproxy",
]);

/**
 * npm settings that decide whether git, remote, file and directory
 * dependencies are fetched and whether lifecycle scripts run. A project
 * .npmrc outranks the operator's user config, so when the operator has set one
 * of them, the operator's value is exported for the npm install (see
 * npmOperatorConfigEnv). The project value applies when the operator has set
 * none, and a project may always choose the stricter value on the command
 * line of its own tooling.
 *
 * @type {Set<string>}
 */
export const OPERATOR_NPMRC_POLICY_KEYS = new Set([
  "ignore-scripts",
  "allow-git",
  "allow-remote",
  "allow-file",
  "allow-directory",
  "allow-scripts",
  "strict-allow-scripts",
  "dangerously-allow-all-scripts",
]);

/**
 * Decode the text on one side of the `=` of a .npmrc line as npm does, before
 * any variable is expanded. A text in double quotes is JSON-decoded. A text in
 * single quotes loses the quotes and is then JSON-decoded when that works.
 * Any other text ends at the first `;` or `#` that a backslash does not
 * protect, and a backslash keeps its meaning only before `\`, `;` and `#`.
 *
 * @param {string} raw Text as written
 * @returns {string|undefined} The decoded text, or undefined when a quoted
 *   text decodes to something that is not a string
 */
function decodeNpmrcText(raw) {
  const text = String(raw).trim();
  const quote = text.charAt(0);
  if (
    text.length >= 2 &&
    (quote === '"' || quote === "'") &&
    text.endsWith(quote)
  ) {
    const inner = quote === "'" ? text.slice(1, -1) : text;
    try {
      const parsed = JSON.parse(inner);
      return typeof parsed === "string" ? parsed : undefined;
    } catch (_err) {
      // A single-quoted text that is not JSON stands for itself.
      return quote === "'" ? inner : undefined;
    }
  }
  let decoded = "";
  let escaped = false;
  for (const ch of text) {
    if (escaped) {
      decoded += ch === "\\" || ch === ";" || ch === "#" ? ch : `\\${ch}`;
      escaped = false;
    } else if (ch === ";" || ch === "#") {
      break;
    } else if (ch === "\\") {
      escaped = true;
    } else {
      decoded += ch;
    }
  }
  if (escaped) {
    decoded += "\\";
  }
  return decoded.trim();
}

const NAME_END_CHARS = new Set(["$", "{", "}", "?"]);

/**
 * Expand `${NAME}` and `${NAME?}` in a text as npm does. A name is the text
 * up to the closing brace, without `$`, `{`, `}` or `?`, and has no length
 * limit. A variable that is not set stays as written, or becomes empty when
 * written `${NAME?}`. An odd number of backslashes before `${` keeps the
 * variable as written, and each pair of backslashes becomes one.
 *
 * @param {string} text Text to expand
 * @param {Object|function(string): (string|undefined)} [env] Environment, or
 *   a function that returns the value of a variable. It defaults to the
 *   process environment.
 * @returns {string} The expanded text
 */
export function expandNpmrcVariables(text, env = undefined) {
  const lookup =
    typeof env === "function"
      ? env
      : env
        ? (name) => env[name]
        : (name) => readEnvironmentVariable(name);
  let out = "";
  let i = 0;
  while (i < text.length) {
    const open = text.indexOf("${", i);
    if (open === -1) {
      break;
    }
    // The variable name runs up to a closing brace.
    let end = open + 2;
    while (end < text.length && !NAME_END_CHARS.has(text[end])) {
      end++;
    }
    const nameEnd = end;
    if (text[end] === "?") {
      end++;
    }
    if (nameEnd === open + 2 || text[end] !== "}") {
      out += text.slice(i, open + 2);
      i = open + 2;
      continue;
    }
    const optional = nameEnd !== end;
    const name = text.slice(open + 2, nameEnd);
    let slashes = 0;
    while (open - slashes - 1 >= i && text[open - slashes - 1] === "\\") {
      slashes++;
    }
    out += text.slice(i, open - slashes) + "\\".repeat(Math.floor(slashes / 2));
    if (slashes % 2 === 1) {
      out += text.slice(open, end + 1);
    } else {
      const value = lookup(name);
      out +=
        value !== undefined
          ? value
          : optional
            ? ""
            : "$".concat("{", name, "}");
    }
    i = end + 1;
  }
  return out + text.slice(i);
}

/**
 * Characters that a decoded key never holds. A key that still has one after
 * decoding is written in a way that cdxgen does not follow as npm does, so it
 * cannot be judged.
 */
const UNDECODED_KEY_CHARS = new Set(['"', "'", "[", "]", "\\", ";", "#"]);

function isUndecodedKey(name) {
  for (const ch of name) {
    if (UNDECODED_KEY_CHARS.has(ch) || ch.trim() === "") {
      return true;
    }
  }
  return false;
}

/**
 * Decode a .npmrc key as ini and npm do, up to the point where variables are
 * expanded: unquote and strip comments, then take a trailing `[]` as the array
 * marker of the key before it.
 *
 * @param {string} rawKey Key as written before the `=`
 * @returns {{key: string|undefined, isArray: boolean}} The key, undefined when
 *   it does not decode to a string
 */
function decodeNpmrcKeyText(rawKey) {
  const decoded = decodeNpmrcText(rawKey);
  if (decoded === undefined) {
    return { key: undefined, isArray: false };
  }
  if (decoded.length > 2 && decoded.endsWith("[]")) {
    return { key: decoded.slice(0, -2), isArray: true };
  }
  return { key: decoded, isArray: false };
}

/**
 * The names npm may read a .npmrc key as, and whether cdxgen can tell. npm
 * decodes a key as decodeNpmrcText describes, takes a trailing `[]` as the
 * marker of an array setting, and expands `${NAME}` and `${NAME?}` from the
 * environment, so the text before `=` is not always the key that applies.
 * A `${NAME}` is expanded both as npm does and to nothing, because an unset
 * optional variable is empty.
 *
 * A key is `undecodable` when, after decoding, it still holds a quote, a
 * bracket, a backslash, a `;`, a `#` or white space, or when it is not text.
 * npm applies such a key in ways that are not worth following, so callers
 * treat it as blocked. A `${NAME}` that no variable resolves stays in the key
 * as written, as it does for npm, and names no setting.
 *
 * @param {string} rawKey Key as written before the `=`
 * @param {Object} [env] Environment used to expand variables, defaulting to
 *   the process environment
 * @returns {{names: string[], undecodable: boolean}} Candidate key names, the
 *   raw key first, and whether the key must be refused
 */
export function decodeNpmrcKey(rawKey, env = undefined) {
  const names = new Set([rawKey]);
  const { key } = decodeNpmrcKeyText(rawKey);
  if (key === undefined) {
    return { names: [...names], undecodable: true };
  }
  names.add(key);
  const expanded = expandNpmrcVariables(key, env);
  names.add(expanded);
  const undecodable = isUndecodedKey(expanded);
  if (key.includes("${")) {
    names.add(expandNpmrcVariables(key, () => ""));
  }
  return { names: [...names], undecodable };
}

/**
 * The names npm may read a .npmrc key as: the names of decodeNpmrcKey, without
 * its `undecodable` flag. A caller that must refuse a key it cannot judge uses
 * decodeNpmrcKey or isBlockedNpmrcKey instead.
 *
 * @param {string} rawKey Key as written before the `=`
 * @param {Object} [env] Environment used to expand variables, defaulting to
 *   the process environment
 * @returns {string[]} Candidate key names, the raw key first
 */
export function npmrcKeyCandidates(rawKey, env = undefined) {
  return decodeNpmrcKey(rawKey, env).names;
}

/**
 * The setting name of a registry (`//host/path/:name`) or scope (`@scope:name`)
 * prefixed key, or the key itself when it has no prefix.
 *
 * @param {string} key Candidate key name
 * @returns {string} Key without its prefix
 */
function npmrcBaseKey(key) {
  if (key.startsWith("//")) {
    const index = key.lastIndexOf("/:");
    return index === -1 ? key : key.slice(index + 2);
  }
  if (key.startsWith("@")) {
    const index = key.indexOf(":");
    return index === -1 ? key : key.slice(index + 1);
  }
  return key;
}

/**
 * Whether a .npmrc key names a setting on DEFAULT_NPMRC_BLOCKLIST under any
 * spelling npm accepts. A registry or scope prefix before the key is ignored.
 *
 * The keys on OPERATOR_NPMRC_KEYS are blocked too, unless
 * `options.operatorKeysReplaced` says the caller replaces them for the install.
 * Even then a registry or scope prefixed spelling stays blocked, because the
 * replacement covers only the plain setting.
 *
 * @param {string} key Key as returned by parseNpmrc
 * @param {Object} [options] Options
 * @param {boolean} [options.operatorKeysReplaced] The caller replaces the
 *   plain OPERATOR_NPMRC_KEYS settings for the install
 * @param {string[]} [options.exemptOperatorKeys] Plain OPERATOR_NPMRC_KEYS
 *   settings that are not blocked even when the caller does not replace them
 * @returns {boolean} true when npm may read the key as a blocked setting
 */
export function isBlockedNpmrcKey(key, options = {}) {
  const decoded = decodeNpmrcKey(key);
  if (decoded.undecodable) {
    return true;
  }
  for (const candidate of decoded.names) {
    const baseKey = npmrcBaseKey(candidate);
    if (
      DEFAULT_NPMRC_BLOCKLIST.has(baseKey) ||
      DEFAULT_NPMRC_BLOCKLIST.has(candidate)
    ) {
      return true;
    }
    if (
      OPERATOR_NPMRC_KEYS.has(baseKey) &&
      !(
        baseKey === candidate &&
        (options.operatorKeysReplaced ||
          options.exemptOperatorKeys?.includes(baseKey))
      )
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Whether a .npmrc key is one of the OPERATOR_NPMRC_KEYS settings (proxy and
 * TLS), in any spelling npm accepts and with or without a registry or scope
 * prefix, and no key on DEFAULT_NPMRC_BLOCKLIST.
 *
 * @param {string} key Key as returned by parseNpmrc
 * @returns {boolean} true when the key only changes the network settings
 */
export function isOperatorNetworkKey(key) {
  const decoded = decodeNpmrcKey(key);
  if (decoded.undecodable) {
    return false;
  }
  let network = false;
  for (const candidate of decoded.names) {
    const baseKey = npmrcBaseKey(candidate);
    if (
      DEFAULT_NPMRC_BLOCKLIST.has(baseKey) ||
      DEFAULT_NPMRC_BLOCKLIST.has(candidate)
    ) {
      return false;
    }
    if (OPERATOR_NPMRC_KEYS.has(baseKey)) {
      network = true;
    }
  }
  return network;
}

/**
 * The OPERATOR_NPMRC_KEYS and OPERATOR_NPMRC_POLICY_KEYS settings a .npmrc key
 * can be read as, under any spelling npm accepts.
 *
 * @param {string} key Key as returned by parseNpmrc
 * @returns {string[]} Plain setting names, empty for any other key
 */
export function operatorNpmrcKeys(key) {
  const found = new Set();
  for (const candidate of npmrcKeyCandidates(key)) {
    if (
      OPERATOR_NPMRC_KEYS.has(candidate) ||
      OPERATOR_NPMRC_POLICY_KEYS.has(candidate)
    ) {
      found.add(candidate);
    }
  }
  return [...found];
}

/**
 * Environment variables that make npm use the operator's proxy and TLS
 * settings instead of the ones in a project .npmrc.
 *
 * npm reads `npm_config_*` variables above every .npmrc, and a command-line
 * option above the variables. A variable set to an empty string is ignored,
 * and `ca` cannot be reset to its default by any value. So for each setting
 * the project .npmrc names:
 *
 * - A variable the operator already exports is left alone.
 * - Otherwise the value from the operator's user .npmrc is exported.
 * - Otherwise the npm default is exported: `null` for `proxy`, `https-proxy`
 *   and `noproxy`, `true` for `strict-ssl`.
 * - The OPERATOR_NPMRC_POLICY_KEYS have no default that is safe to export, so
 *   only a value the operator has set in the user .npmrc is exported.
 * - `ca` and `cafile` are handled together, because npm lets a non-empty
 *   `cafile` replace `ca`. The operator's `cafile` is used when there is one.
 *   When the operator has set only `ca`, `cafile` becomes `options.nullDevice`,
 *   an empty file that npm reads as no certificates. When the operator has set
 *   neither, `cafile` is the file that `options.defaultCaFile()` returns, which
 *   holds the certificate authorities Node.js trusts by default.
 *
 * @param {string[]} keys Settings named by the project .npmrc, from
 *   operatorNpmrcKeys
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment, defaulting to the process one
 * @param {Object} [options.userConfig] Parsed user .npmrc of the operator
 * @param {string} [options.nullDevice] Path npm reads as an empty file
 * @param {() => string} [options.defaultCaFile] Returns the path of a
 *   PEM file with the default certificate authorities
 * @returns {Object} Variables to merge into the environment of npm
 */
export function npmOperatorConfigEnv(keys, options = {}) {
  const env = options.env ?? process.env;
  const userConfig = options.userConfig ?? {};
  const overrides = {};
  const operatorEnv = new Set();
  for (const [name, value] of Object.entries(env)) {
    if (/^npm_config_/i.test(name) && value !== "" && value !== undefined) {
      operatorEnv.add(
        name.slice("npm_config_".length).replace(/_/g, "-").toLowerCase(),
      );
    }
  }
  const userValue = (key) => {
    const value = userConfig[key];
    if (Array.isArray(value)) {
      return value.join("\n\n");
    }
    return value === undefined || value === "" ? undefined : String(value);
  };
  const joined = (key, separator) => {
    const value = userConfig[key];
    return Array.isArray(value) && value.length
      ? value.join(separator)
      : undefined;
  };
  const variable = (key) => `npm_config_${key.replace(/-/g, "_")}`;
  const pin = (key, defaultValue) => {
    if (operatorEnv.has(key)) {
      return;
    }
    overrides[variable(key)] = userValue(key) ?? defaultValue;
  };
  const wanted = new Set(keys);
  if (wanted.has("proxy")) {
    pin("proxy", "null");
  }
  if (wanted.has("https-proxy")) {
    pin("https-proxy", "null");
  }
  if (wanted.has("strict-ssl")) {
    pin("strict-ssl", "true");
  }
  if (wanted.has("noproxy")) {
    if (!operatorEnv.has("noproxy")) {
      overrides[variable("noproxy")] =
        joined("noproxy", ",") ?? userValue("noproxy") ?? "null";
    }
  }
  for (const key of OPERATOR_NPMRC_POLICY_KEYS) {
    if (!wanted.has(key) || operatorEnv.has(key)) {
      continue;
    }
    const value = joined(key, ",") ?? userValue(key);
    if (value !== undefined) {
      overrides[variable(key)] = value;
    }
  }
  if (wanted.has("ca") || wanted.has("cafile")) {
    const operatorHasCa =
      operatorEnv.has("ca") || userValue("ca") !== undefined;
    if (userValue("ca") !== undefined) {
      pin("ca");
    }
    if (!operatorEnv.has("cafile")) {
      if (userValue("cafile") !== undefined) {
        pin("cafile");
      } else if (operatorHasCa) {
        overrides[variable("cafile")] = options.nullDevice;
      } else if (options.defaultCaFile) {
        overrides[variable("cafile")] = options.defaultCaFile();
      }
    }
  }
  return overrides;
}

/**
 * Keys that collide with JavaScript object internals. They are never assigned
 * on the result object, because `result.__proto__` reads or replaces
 * Object.prototype instead of creating an own property.
 *
 * @type {Set<string>}
 */
const UNSAFE_NPMRC_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Parse .npmrc content into a plain key-value object.
 *
 * Keys that collide with JavaScript object internals are skipped, because
 * assigning them on a plain object would change Object.prototype semantics.
 *
 * @param {string} content - Raw .npmrc file content
 * @returns {Object} Parsed key-value pairs
 */
export function parseNpmrc(content) {
  const result = {};
  const lines = content.split(/\r\n|\r|\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) {
      continue;
    }
    // A section header names no setting.
    if (line.startsWith("[") && line.endsWith("]") && !line.includes("=")) {
      continue;
    }
    const eqIndex = line.indexOf("=");
    const rawKey = (eqIndex === -1 ? line : line.substring(0, eqIndex)).trim();
    if (!rawKey) continue;
    // A line without `=` sets its key to true.
    const rawValue = eqIndex === -1 ? undefined : line.substring(eqIndex + 1);
    const { key, isArray } = decodeNpmrcKeyText(rawKey);
    // A key that is not followed as npm decodes it stays as written, so that
    // isBlockedNpmrcKey sees the same text and refuses it.
    const stored = decodeNpmrcKey(rawKey).undecodable ? rawKey : key;
    if (UNSAFE_NPMRC_KEYS.has(stored)) {
      continue;
    }
    let value = "true";
    if (rawValue !== undefined) {
      value = decodeNpmrcText(rawValue) ?? rawValue.trim();
    }
    if (isArray && stored === key) {
      if (!Array.isArray(result[stored])) result[stored] = [];
      result[stored].push(value);
    } else {
      result[stored] = value;
    }
  }
  return result;
}

/**
 * Extract npm/pnpm configuration values from environment variables.
 * See https://docs.npmjs.com/cli/v11/using-npm/config
 *
 * npm uses the NPM_CONFIG_ prefix for env var config:
 * - Dashes become underscores: --allow-same-version → npm_config_allow_same_version
 * - Case-insensitive prefix matching: NPM_CONFIG_FOO = npm_config_foo
 * - Simple keys are lowercased; scoped/URI keys preserve case
 * - Boolean flags without values are treated as true
 *
 * pnpm v11+ uses the PNPM_CONFIG_ prefix instead of NPM_CONFIG_ for pnpm-specific settings.
 *   Both prefixes are supported; pnpm_config_* takes precedence over npm_config_* for the same key.
 *   See https://pnpm.io/next/npmrc
 * @param {Object} env - Environment variables object (defaults to process.env)
 * @returns {Object} Parsed npm config key-value pairs
 */
export function parseNpmrcFromEnv(env = process.env) {
  const result = {};
  const NPM_PREFIX = "npm_config_";
  const PNPM_PREFIX = "pnpm_config_";
  for (const prefix of [NPM_PREFIX, PNPM_PREFIX]) {
    for (const [fullKey, value] of Object.entries(env)) {
      if (!fullKey.toLowerCase().startsWith(prefix)) {
        continue;
      }
      let configKey = fullKey.slice(prefix.length);
      if (!configKey) continue;
      if (!configKey.startsWith("//") && !configKey.startsWith("@")) {
        configKey = configKey.toLowerCase();
      }
      result[configKey] = value === "" || value === undefined ? "true" : value;
    }
  }
  return result;
}

/**
 * The certificate authorities Node.js trusts for this process, as PEM
 * strings, for use as the `cafile` of an npm that must not read the project's
 * `ca` settings. `tls.getCACertificates("default")` holds the bundled roots
 * and the file named by NODE_EXTRA_CA_CERTS; the system store is added when
 * the operator enabled it with `--use-system-ca` or NODE_USE_SYSTEM_CA=1.
 * Runtimes without getCACertificates (Bun, Deno) get `tls.rootCertificates`
 * plus the NODE_EXTRA_CA_CERTS file.
 *
 * @param {Object} [options] Options
 * @param {Object} [options.env] Environment, defaulting to the process one
 * @param {Object} [options.tlsModule] Module with the `node:tls` API
 * @returns {string[]} Certificates without duplicates
 */
export function defaultCaCertificates(options = {}) {
  const env = options.env ?? process.env;
  const tlsModule = options.tlsModule ?? tls;
  const certificates = [];
  if (typeof tlsModule.getCACertificates === "function") {
    certificates.push(...tlsModule.getCACertificates("default"));
    const useSystem =
      /(?:^|\s)--use-system-ca(?:\s|$)/u.test(env.NODE_OPTIONS ?? "") ||
      env.NODE_USE_SYSTEM_CA === "1";
    if (useSystem) {
      certificates.push(...tlsModule.getCACertificates("system"));
    }
  } else {
    certificates.push(...(tlsModule.rootCertificates ?? []));
    const extra = env.NODE_EXTRA_CA_CERTS;
    if (extra) {
      try {
        const pem = readFileSync(extra, "utf-8");
        const delimiter = "-----END CERTIFICATE-----";
        for (const section of pem.split(delimiter)) {
          if (section.trim()) {
            certificates.push(`${section.trim()}\n${delimiter}\n`);
          }
        }
      } catch (_err) {
        // An unreadable extra file adds nothing, as it does for Node.js.
      }
    }
  }
  return [...new Set(certificates)];
}
