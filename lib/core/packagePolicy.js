/**
 * The internal package policy: which package names belong to the organization,
 * which hosts may be told about them, and what a run did to keep them in.
 *
 * One policy is built per run from the operator's options and environment,
 * pattern files, project configuration, server requests and detection. It
 * lives in an AsyncLocalStorage store (`withPackagePolicy`), so concurrent
 * runs in one process never see each other's patterns, and nothing is ever
 * written to `process.env`. Code outside a run gets a policy built from the
 * environment (`currentPackagePolicy`).
 *
 * Patterns and trusted hosts stay in memory. Everything this module reports
 * (`summary()`, errors and warnings) carries counts, ecosystems, source kinds
 * and positions, never the text of a pattern or a package name.
 *
 * `activity.js` and `fs.js` import this module, so it must import neither.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";

import {
  compilePurlPatterns,
  matchesPurlPattern,
  parse,
  toGoPrivateGlobs,
} from "@cdxgen/cdx-purl";

import { matchesGoPrivateGlob } from "./goGlobs.js";
import { dirNameStr } from "./paths.js";
import { registerRunReset } from "./runState.js";

/** Policy levels, from the loosest to the strictest. */
export const PACKAGE_POLICY_LEVELS = Object.freeze([
  "metadata-only",
  "safe",
  "strict",
]);

const DEFAULT_LEVEL = "safe";

/** Error code of a request refused because it names an internal package. */
export const INTERNAL_PACKAGE_ERROR_CODE = "CDXGEN_INTERNAL_PACKAGE";

/** Error code of an invalid pattern, level or trusted host. */
export const INTERNAL_PATTERN_ERROR_CODE = "CDXGEN_INTERNAL_PATTERN";

/** Most patterns a project configuration or a server request may list. */
export const UNTRUSTED_PATTERN_LIMIT = 200;

/** Longest pattern a project configuration or a server request may list. */
export const UNTRUSTED_PATTERN_LENGTH_LIMIT = 256;

/** Source kinds whose patterns are written by someone, so mistakes are fatal. */
const EXPLICIT_KINDS = ["operator", "project-config", "server-request"];

/** Source kinds that are not the operator's, and are bounded. */
const UNTRUSTED_KINDS = new Set(["project-config", "server-request"]);

const GO_PRIVACY_VARIABLES = ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"];

const GO_TOOLS = new Set(["go", "golang", "golem"]);

/** Variables that hold the base URL of a registry cdxgen reads. */
const REGISTRY_URL_VARIABLES = [
  "NPM_URL",
  "PYPI_URL",
  "MAVEN_CENTRAL_URL",
  "MAVEN_CENTRAL_MIRROR",
  "NUGET_URL",
  "RUST_CRATES_URL",
  "RUBYGEMS_V1_URL",
  "RUBYGEMS_V1_VERSIONS_URL",
  "RUBYGEMS_V2_URL",
  "PUB_DEV_URL",
  "GO_PKG_URL",
  "PACKAGIST_URL",
  "JSR_API_URL",
  "ELM_PACKAGE_URL",
  "CDXGEN_TF_REGISTRY_URL",
  "CDXGEN_TOFU_DOCS_URL",
  "GITHUB_API_URL",
];

const ENVIRONMENT_VARIABLES = [
  "CDXGEN_INTERNAL_PACKAGE_PREFIX",
  "CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE",
  "CDXGEN_INTERNAL_REGISTRY",
  "CDXGEN_INTERNAL_PACKAGE_POLICY",
  "CDXGEN_INTERNAL_PACKAGE_DETECT",
  "CDXGEN_INTERNAL_REGISTRY_ONLY",
  "CDXGEN_SECURE_MODE",
  "CDXGEN_SERVER",
  "NODE_OPTIONS",
  ...GO_PRIVACY_VARIABLES,
  ...REGISTRY_URL_VARIABLES,
];

/** CycloneDX component types, which a component's `type` holds instead of a purl type. */
const COMPONENT_TYPES = new Set([
  "application",
  "framework",
  "library",
  "container",
  "platform",
  "operating-system",
  "device",
  "device-driver",
  "firmware",
  "file",
  "machine-learning-model",
  "data",
  "cryptographic-asset",
]);

/**
 * Public registry and metadata hosts, `{ host, ecosystem, decoder }`. None of
 * them is trusted unless the operator names it with `--internal-registry`.
 */
export const PUBLIC_REGISTRY_HOSTS = Object.freeze(
  JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "public-registry-hosts.json"),
      "utf-8",
    ),
  ).map((entry) => Object.freeze(entry)),
);

const PUBLIC_HOSTS = new Map(
  PUBLIC_REGISTRY_HOSTS.map((entry) => [entry.host, entry]),
);

/**
 * The public registry entry of a host.
 *
 * @param {string} hostname Host name, without a port
 * @returns {{host: string, ecosystem: string, decoder: string}|undefined}
 */
export function findPublicRegistry(hostname) {
  return PUBLIC_HOSTS.get(normalizeHostname(hostname));
}

function normalizeHostname(hostname) {
  const lower = String(hostname ?? "").toLowerCase();
  return lower.endsWith(".") ? lower.slice(0, -1) : lower;
}

/**
 * Read the host and port of a URL or a bare host.
 *
 * @param {string|URL} hostOrUrl URL, `host` or `host:port`
 * @returns {{hostname: string, port: string, hasPort: boolean}|undefined} The
 *   port a request goes to, and whether it was written out
 */
function readHost(hostOrUrl) {
  const text = String(hostOrUrl ?? "").trim();
  if (!text) {
    return undefined;
  }
  try {
    const url = new URL(text.includes("://") ? text : `https://${text}`);
    const hostname = normalizeHostname(url.hostname);
    if (!hostname || hostname.includes("*")) {
      return undefined;
    }
    const authority = text.replace(/^[^/]*:\/\//, "").split(/[/?#]/)[0];
    return {
      hostname,
      // `url.port` is empty for the default port even when it was given.
      port: url.port || (url.protocol === "http:" ? "80" : "443"),
      hasPort: /:\d+$/.test(authority),
    };
  } catch {
    return undefined;
  }
}

/**
 * The error a request that names an internal package is refused with. It
 * carries the host and the ecosystem, never the URL.
 *
 * @param {string} host Host the request was for
 * @param {string} [ecosystem] Ecosystem of the package
 * @returns {Error}
 */
export function createInternalPackageError(host, ecosystem = "unknown") {
  const error = new Error(
    `Refused a request to ${host} that may name an internal ${ecosystem} package.`,
  );
  error.name = "InternalPackageError";
  error.code = INTERNAL_PACKAGE_ERROR_CODE;
  error.host = host;
  error.ecosystem = ecosystem;
  return error;
}

function policyError(message, problems) {
  const error = new Error(message);
  error.name = "InternalPackagePolicyError";
  error.code = INTERNAL_PATTERN_ERROR_CODE;
  if (problems) {
    error.problems = problems;
  }
  return error;
}

function asList(value) {
  if (value === undefined || value === null) {
    return [];
  }
  return Array.isArray(value) ? value : [value];
}

/** Split an environment value, where blank lines and an empty value are nothing. */
function splitEnvironmentValue(value) {
  return String(value ?? "")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .flatMap((line) => line.split(",").map((entry) => entry.trim()));
}

/**
 * The patterns of an option value. A value that lists several, separated by
 * commas or newlines, is split, since no package name has either. A single
 * pattern is passed on as written, so that the matcher reports stray
 * whitespace and an empty value.
 */
function splitOptionValue(value) {
  if (typeof value !== "string" || !/[,\n]/.test(value)) {
    return [value];
  }
  return value
    .split("\n")
    .filter((line) => line.trim() !== "")
    .flatMap((line) => line.split(",").map((entry) => entry.trim()));
}

function readPatternFile(path, readFile) {
  let content;
  try {
    content = String(readFile(path, "utf-8"));
  } catch (err) {
    throw policyError(
      `Unable to read the internal package pattern file '${path}' (${err?.code || "read error"}).`,
    );
  }
  const entries = [];
  const lines = content.replace(/^\uFEFF/, "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const pattern = lines[i].trim();
    if (pattern === "" || pattern.startsWith("#")) {
      continue;
    }
    entries.push({ pattern, origin: `pattern file '${path}' line ${i + 1}` });
  }
  return entries;
}

function fromValues(values, label) {
  return values.map((pattern, i) => ({
    pattern,
    origin: `${label} entry ${i + 1}`,
  }));
}

/** The matcher's problem code for one pattern, or undefined when it compiles. */
function compileOne(pattern) {
  try {
    const compiled = compilePurlPatterns([pattern]);
    return { warnings: compiled.warnings.map((warning) => warning.code) };
  } catch (err) {
    return { problem: err?.problems?.[0]?.code || "E_PATTERN_INVALID" };
  }
}

function assertLevel(level, label) {
  if (!PACKAGE_POLICY_LEVELS.includes(level)) {
    throw policyError(
      `The internal package policy of ${label} must be one of ${PACKAGE_POLICY_LEVELS.join(", ")}.`,
    );
  }
  return level;
}

function strictest(levels) {
  return PACKAGE_POLICY_LEVELS[
    Math.max(...levels.map((level) => PACKAGE_POLICY_LEVELS.indexOf(level)))
  ];
}

/**
 * Turn a GOPRIVATE glob into a pattern that matches at least as much. A glob
 * matches leading path elements, so it becomes a prefix.
 *
 * @param {string} glob One comma-separated entry of GOPRIVATE
 * @returns {string|undefined} A golang pattern, or undefined for an empty entry
 */
function goGlobToPattern(glob) {
  let text = glob.trim();
  while (text.endsWith("/")) {
    text = text.slice(0, -1);
  }
  if (!text) {
    return undefined;
  }
  let pattern = "";
  for (let i = 0; i < text.length; i++) {
    const character = text[i];
    const classEnd = character === "[" ? text.indexOf("]", i + 2) : -1;
    if (character === "\\" && i + 1 < text.length) {
      pattern += text[++i];
    } else if (character === "*" || character === "?" || classEnd > 0) {
      pattern += pattern.endsWith("*") ? "" : "*";
      i = classEnd > 0 ? classEnd : i;
    } else {
      pattern += character;
    }
  }
  if (pattern.includes("*") && !pattern.endsWith("*")) {
    pattern += "*";
  }
  return `pkg:golang/${pattern}`;
}

/**
 * Read a purl string without validating it, for a string cdx-purl refuses.
 */
function readLoosePurl(purl) {
  let text = purl.slice("pkg:".length);
  for (const separator of ["#", "?"]) {
    const at = text.indexOf(separator);
    if (at >= 0) {
      text = text.slice(0, at);
    }
  }
  const version = text.lastIndexOf("@");
  if (version > 0 && version > text.lastIndexOf("/") + 1) {
    text = text.slice(0, version);
  }
  const segments = text.split("/").filter(Boolean).map(decodeSegment);
  if (segments.length < 2) {
    return undefined;
  }
  return {
    type: segments[0].toLowerCase(),
    namespace: segments.slice(1, -1).join("/"),
    name: segments.at(-1),
  };
}

function decodeSegment(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function readPurl(purl) {
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return undefined;
  }
  try {
    const parsed = parse(purl);
    return {
      type: parsed.type,
      namespace: parsed.namespace || "",
      name: parsed.name,
      qualifiers: parsed.qualifiers,
    };
  } catch {
    return readLoosePurl(purl);
  }
}

/**
 * Every way an identifier or a component names its package: its purl, and its
 * own namespace and name.
 */
function namesOf(identifier) {
  if (typeof identifier === "string") {
    const parsed = identifier.startsWith("pkg:")
      ? readPurl(identifier)
      : { type: "generic", namespace: "", name: identifier };
    return parsed?.name ? [parsed] : [];
  }
  const fromPurl = readPurl(identifier?.purl);
  const names = fromPurl?.name ? [fromPurl] : [];
  if (identifier?.name) {
    const type =
      identifier.type && !COMPONENT_TYPES.has(identifier.type)
        ? identifier.type
        : fromPurl?.type;
    names.push({
      type: type ? String(type) : undefined,
      namespace: String(identifier.namespace || identifier.group || ""),
      name: String(identifier.name),
      registry: identifier.registry ? String(identifier.registry) : "",
      qualifiers: identifier.qualifiers || fromPurl?.qualifiers,
    });
  }
  return names;
}

function fullNameOf({ namespace, name }) {
  return namespace ? `${namespace}/${name}` : name;
}

function isMarkedInternal(identifier) {
  return (
    Array.isArray(identifier?.properties) &&
    identifier.properties.some(
      (property) =>
        property?.name === "cdx:pkg:internal" &&
        String(property.value) === "true",
    )
  );
}

function increment(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

function countsOf(map) {
  return Object.fromEntries(map);
}

/** Fold the literal text of a pattern the way the matcher folds its type. */
function foldLiteral(type, text) {
  let folded = text;
  if (type) {
    folded = decodeSegment(folded);
  }
  folded = folded.toLowerCase();
  if (type === "pypi") {
    return folded.replace(/[-_.]+/g, "-");
  }
  if (type === "cargo") {
    return folded.replaceAll("_", "-");
  }
  if (type === "golang") {
    return folded.replaceAll("!", "");
  }
  if (type === "maven") {
    return folded.replaceAll(":", "/");
  }
  if (type === "pub") {
    return folded.replace(/[^a-z0-9]/g, "_");
  }
  if (type === "hackage") {
    return folded.replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  }
  return folded;
}

/** Split a pattern into its type, if it has one, and its `*`-separated text. */
function readPatternParts(pattern) {
  if (!/^pkg:/i.test(pattern)) {
    return { type: undefined, parts: pattern.toLowerCase().split("*") };
  }
  const path = pattern.slice("pkg:".length).replace(/^\/+/, "");
  const typeEnd = path.includes("/") ? path.indexOf("/") : path.length;
  const type = path.slice(0, typeEnd).toLowerCase();
  const text = path.slice(typeEnd).replace(/^\/+/, "");
  return {
    type,
    parts: text.split("*").map((part) => foldLiteral(type, part)),
  };
}

/**
 * The types whose names treat several separators as one, with the spellings a
 * URL may use. cdxrs compares a token with the URL as it is written, so each
 * spelling needs its own token. A name that mixes them is left to the fetch
 * layer's own check.
 */
const SEPARATOR_SPELLINGS = Object.freeze({
  cargo: ["-", "_"],
  hackage: ["-", "_", "."],
  pub: ["_", "-", "."],
  pypi: ["-", "_", "."],
});

function separatorSpellings(type, folded) {
  const separator = type === "pub" ? "_" : "-";
  const pieces = folded.split(separator);
  return [
    ...new Set(SEPARATOR_SPELLINGS[type].map((each) => pieces.join(each))),
  ];
}

/** The hosts a typed pattern can be asked about. */
function hostsForType(type) {
  if (type === "hackage") {
    return ["hackage.haskell.org"];
  }
  const ecosystems =
    type === "golang"
      ? ["golang", "github", "gitlab", "bitbucket"]
      : type === "docker" || type === "oci"
        ? ["docker", "oci"]
        : type === "npm"
          ? ["npm", "jsr"]
          : [type];
  return PUBLIC_REGISTRY_HOSTS.filter((entry) =>
    ecosystems.includes(entry.ecosystem),
  ).map((entry) => entry.host);
}

/**
 * The tokens cdxrs matches for one pattern, or undefined when the pattern
 * cannot be written as tokens without matching more than it does.
 */
function tokensForPattern(pattern) {
  const { type, parts } = readPatternParts(pattern);
  let text;
  let anchored;
  if (parts.length === 1 || (parts.length === 2 && parts[1] === "")) {
    text = parts[0];
    anchored = true;
  } else if (parts.length === 3 && parts[0] === "" && parts[2] === "") {
    text = parts[1];
    anchored = false;
  }
  if (!text) {
    return undefined;
  }
  const hosts = type ? hostsForType(type) : undefined;
  if (hosts && !hosts.length) {
    return undefined;
  }
  const token = (value, tokenHosts) => ({
    text: value,
    anchored,
    ...(tokenHosts ? { hosts: tokenHosts } : {}),
  });
  // Maven repositories write a group as a path.
  const mavenPath = () => {
    const slash = text.indexOf("/");
    const group = slash < 0 ? text : text.slice(0, slash);
    return `${group.replaceAll(".", "/")}${slash < 0 ? "" : text.slice(slash)}`;
  };
  if (type === "maven") {
    return [token(mavenPath(), hosts)];
  }
  if (SEPARATOR_SPELLINGS[type]) {
    return separatorSpellings(type, text).map((each) => token(each, hosts));
  }
  const tokens = [token(text, hosts)];
  // An untyped pattern also names packages of the types that fold separators.
  if (!type && /^[a-z0-9._-]+$/.test(text)) {
    for (const each of Object.keys(SEPARATOR_SPELLINGS)) {
      for (const spelling of separatorSpellings(
        each,
        foldLiteral(each, text),
      )) {
        if (spelling && spelling !== text) {
          tokens.push(token(spelling, hostsForType(each)));
        }
      }
    }
  }
  if (!type && text.includes(".") && mavenPath() !== text) {
    tokens.push(token(mavenPath(), hostsForType("maven")));
  }
  if (anchored && (!type || type === "npm") && !text.startsWith("@")) {
    tokens.push(token(`@${text}`, hostsForType("npm")));
  }
  return tokens;
}

/**
 * Types whose names are also the address of the thing itself, such as an
 * image on its own registry. A host that is not a public registry is not
 * judged by them.
 */
const ADDRESS_TYPES = new Set([
  "bitbucket",
  "docker",
  "github",
  "gitlab",
  "golang",
  "oci",
  "swift",
]);

/** The path of a URL and its query values, decoded and in lower case. */
function readableParts(url) {
  const { pathname, search } = new URL(url);
  return [
    pathname,
    ...search
      .slice(1)
      .split("&")
      .map((item) => `/${item.slice(item.indexOf("=") + 1)}`),
  ].map((part) =>
    part
      .split("/")
      .map(decodeSegment)
      .join("/")
      .toLowerCase()
      .replace(/\/{2,}/g, "/"),
  );
}

/** Whether the operator asked for package tools to be confined. */
function isRegistryOnly(options, env) {
  return (
    options.internalRegistryOnly === true ||
    ["true", "1"].includes(
      String(env.CDXGEN_INTERNAL_REGISTRY_ONLY ?? "")
        .trim()
        .toLowerCase(),
    )
  );
}

/**
 * Build the policy of one run.
 *
 * @param {Object} [input]
 * @param {Object} [input.options] `internalPackagePrefix`,
 *   `internalPackagePrefixFile`, `internalRegistry`, `internalPackagePolicy`
 *   and `internalPackageDetect` are the operator's.
 *   `projectInternalPackagePrefix` and `projectInternalPackagePolicy` come from
 *   a project configuration file. `serverMode` (or `server`) and `secureMode`
 *   stop hosts that only the project names from being trusted.
 * @param {Object} [input.env] Environment variables, `process.env` by default
 * @param {Array<{patterns: string|string[], sourceKind: string, level?: string}>} [input.extraPatterns]
 *   Further sources, such as a server request with kind `server-request`
 * @param {Function} [input.readFile] Reads a pattern file
 * @returns {Object} The policy
 * @throws {Error} For an invalid pattern, level or trusted host of the
 *   operator, a project configuration or a request. The message names the
 *   position and a reason code, never the text.
 */
export function createPackagePolicy({
  options = {},
  env = process.env,
  extraPatterns = [],
  readFile = readFileSync,
} = {}) {
  /** @type {Map<string, {patterns: string[], compiled: Object}>} */
  const sources = new Map();
  /** Entries of GOPRIVATE and its siblings, as written. */
  const goPrivateGlobs = new Set();
  /** What the operator typed to be scanned, by the host that serves it. */
  const scanTargets = new Map();
  const trusted = new Map();
  /** The trusted hosts the operator named, and no project or configuration. */
  const operatorTrusted = new Map();
  const registryOnly = isRegistryOnly(options, env);
  const warnings = [];
  let invalidDetected = 0;
  let literalTokens;

  const detect =
    options.internalPackageDetect !== false &&
    !["false", "0"].includes(
      String(env.CDXGEN_INTERNAL_PACKAGE_DETECT ?? "")
        .trim()
        .toLowerCase(),
    );
  const restrictProjectHosts = Boolean(
    options.serverMode ||
      options.server ||
      options.secureMode ||
      ["true", "1"].includes(env.CDXGEN_SERVER) ||
      ["true", "1"].includes(env.CDXGEN_SECURE_MODE) ||
      env.NODE_OPTIONS?.includes("--permission") ||
      process.permission,
  );

  const addSource = (sourceKind, patterns) => {
    if (!patterns.length) {
      return;
    }
    const known = sources.get(sourceKind)?.patterns || [];
    const all = [...new Set([...known, ...patterns])];
    sources.set(sourceKind, {
      patterns: all,
      compiled: compilePurlPatterns(all),
    });
    literalTokens = undefined;
  };

  const addExplicit = (sourceKind, entries) => {
    const untrusted = UNTRUSTED_KINDS.has(sourceKind);
    if (untrusted && entries.length > UNTRUSTED_PATTERN_LIMIT) {
      throw policyError(
        `The ${sourceKind} internal package patterns number more than ${UNTRUSTED_PATTERN_LIMIT} (E_PATTERN_TOO_MANY).`,
      );
    }
    const problems = [];
    for (const { pattern, origin } of entries) {
      const result =
        untrusted && String(pattern).length > UNTRUSTED_PATTERN_LENGTH_LIMIT
          ? { problem: "E_PATTERN_TOO_LONG" }
          : compileOne(pattern);
      if (result.problem) {
        problems.push({ origin, code: result.problem });
        continue;
      }
      if (pattern === "*") {
        warnings.push({ origin, code: "W_PATTERN_EVERYTHING" });
      } else {
        for (const code of result.warnings) {
          warnings.push({ origin, code });
        }
      }
    }
    if (problems.length) {
      const shown = problems
        .slice(0, 10)
        .map(({ origin, code }) => `${origin}: ${code}`)
        .join("; ");
      throw policyError(`Invalid internal package pattern. ${shown}`, problems);
    }
    addSource(
      sourceKind,
      entries.map((entry) => entry.pattern),
    );
  };

  addExplicit("operator", [
    ...fromValues(
      asList(options.internalPackagePrefix).flatMap(splitOptionValue),
      "--internal-package-prefix",
    ),
    ...fromValues(
      splitEnvironmentValue(env.CDXGEN_INTERNAL_PACKAGE_PREFIX),
      "CDXGEN_INTERNAL_PACKAGE_PREFIX",
    ),
    ...[
      ...asList(options.internalPackagePrefixFile),
      ...splitEnvironmentValue(env.CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE),
    ].flatMap((path) => readPatternFile(String(path), readFile)),
  ]);
  addExplicit(
    "project-config",
    fromValues(
      asList(options.projectInternalPackagePrefix).flatMap(splitOptionValue),
      "project configuration",
    ),
  );
  for (const extra of extraPatterns) {
    addExplicit(
      extra.sourceKind,
      fromValues(
        asList(extra.patterns).flatMap(splitOptionValue),
        extra.sourceKind,
      ),
    );
  }

  // Levels: the operator's own, or `safe`, and nothing lowers it.
  const operatorLevels = [
    [options.internalPackagePolicy, "--internal-package-policy"],
    [env.CDXGEN_INTERNAL_PACKAGE_POLICY, "CDXGEN_INTERNAL_PACKAGE_POLICY"],
  ]
    .filter(([level]) => level !== undefined && level !== null && level !== "")
    .map(([level, label]) => assertLevel(level, label));
  let level = operatorLevels.length ? strictest(operatorLevels) : DEFAULT_LEVEL;
  const projectLevel = options.projectInternalPackagePolicy;
  if (PACKAGE_POLICY_LEVELS.includes(projectLevel)) {
    level = strictest([level, projectLevel]);
  } else if (projectLevel !== undefined && projectLevel !== "") {
    console.warn(
      "The project configuration names an unknown internal package policy. Ignoring it.",
    );
  }
  for (const extra of extraPatterns) {
    if (extra.level !== undefined && extra.level !== "") {
      level = strictest([level, assertLevel(extra.level, extra.sourceKind)]);
    }
  }

  const addHost = (map, { hostname, port, hasPort }) => {
    const ports = map.get(hostname) || new Set();
    ports.add(hasPort ? port : "");
    map.set(hostname, ports);
  };
  const trust = (host) => addHost(trusted, host);
  for (const value of [
    ...asList(options.internalRegistry).flatMap(splitOptionValue),
    ...splitEnvironmentValue(env.CDXGEN_INTERNAL_REGISTRY),
  ]) {
    const host = readHost(value);
    if (!host) {
      throw policyError(
        "A value of --internal-registry or CDXGEN_INTERNAL_REGISTRY is not a URL or a host name (E_HOST_INVALID).",
      );
    }
    trust(host);
    addHost(operatorTrusted, host);
  }
  const trustUnlessPublic = (value) => {
    const host = readHost(value);
    if (host && !PUBLIC_HOSTS.has(host.hostname)) {
      trust(host);
    }
  };
  for (const name of REGISTRY_URL_VARIABLES) {
    // Some of these also take a switch such as `true`, which names no host.
    if (String(env[name] ?? "").includes("://")) {
      trustUnlessPublic(env[name]);
      const host = readHost(env[name]);
      if (host && !PUBLIC_HOSTS.has(host.hostname)) {
        addHost(operatorTrusted, host);
      }
    }
  }

  const goPatterns = [];
  for (const name of GO_PRIVACY_VARIABLES) {
    for (const glob of String(env[name] ?? "").split(",")) {
      const pattern = goGlobToPattern(glob);
      if (!pattern) {
        continue;
      }
      if (compileOne(pattern).problem) {
        invalidDetected++;
      } else {
        goPatterns.push(pattern);
        goPrivateGlobs.add(glob.trim());
      }
    }
  }
  addSource("goprivate", goPatterns);

  for (const { origin, code } of warnings) {
    const advice =
      code === "W_PATTERN_EVERYTHING"
        ? "matches every package, so public metadata lookups are off"
        : code === "W_PATTERN_ALL_GO_MODULES"
          ? "makes every Go module private to the Go tools"
          : "has fewer than three characters and may match many packages";
    console.warn(`Internal package pattern, ${origin}: it ${advice}.`);
  }

  const suppressed = new Map();
  const suppressedReasons = new Map();
  const refusedHosts = new Map();
  const refusedEcosystems = new Map();
  const tools = new Map();
  const requests = new Map();
  let goGlobs;

  const isActive = () => sources.size > 0;

  const kindsInOrder = () => [
    ...EXPLICIT_KINDS.filter((kind) => sources.has(kind)),
    ...[...sources.keys()].filter((kind) => !EXPLICIT_KINDS.includes(kind)),
  ];

  const matchName = (name) => {
    let types = [name.type];
    if (!name.type) {
      // A component without a purl could be of any type a pattern names.
      types = new Set(["generic"]);
      for (const { patterns } of sources.values()) {
        for (const pattern of patterns) {
          const { type } = readPatternParts(pattern);
          if (type) {
            types.add(type);
          }
        }
      }
    }
    return kindsInOrder().find((kind) => {
      if (kind === "goprivate") {
        // The compiled pattern of a glob covers more than the glob does.
        const module = fullNameOf(name);
        return (
          [...types].includes("golang") &&
          [...goPrivateGlobs].some((glob) => matchesGoPrivateGlob(glob, module))
        );
      }
      return [...types].some((type) =>
        matchesPurlPattern(sources.get(kind).compiled, { ...name, type }),
      );
    });
  };

  const policy = {
    get level() {
      return level;
    },
    get active() {
      return isActive();
    },
    detect,
    /** True under `--internal-registry-only`. */
    registryOnly,

    /**
     * The hosts a confined package tool may reach. Hosts that only the
     * scanned project or a registry configuration names are left out.
     *
     * @returns {{hostname: string, port: string}[]} An empty port means any
     */
    confinementHosts() {
      return [...operatorTrusted].flatMap(([hostname, ports]) =>
        [...ports].map((port) => ({ hostname, port })),
      );
    },

    /**
     * @param {Object|string} identifier `{type, namespace|group, name, purl,
     *   properties, registry, qualifiers}` or a purl string
     * @returns {string|undefined} The source kind that makes it internal
     */
    isInternal(identifier) {
      try {
        if (isActive()) {
          for (const name of namesOf(identifier)) {
            const kind = matchName(name);
            if (kind) {
              return kind;
            }
          }
        }
        return isMarkedInternal(identifier) ? "bom-input" : undefined;
      } catch {
        // Unsure means internal.
        return kindsInOrder()[0];
      }
    },

    /**
     * @param {string|URL} hostOrUrl URL, `host` or `host:port`
     * @returns {boolean} True when internal names may be sent there
     */
    isTrustedHost(hostOrUrl) {
      const host = readHost(hostOrUrl);
      const ports = host && trusted.get(host.hostname);
      // An entry without a port trusts every port of its host.
      return Boolean(ports && (ports.has("") || ports.has(host.port)));
    },

    /**
     * Let hosts hear about one thing the operator asked to have scanned, such
     * as an image reference or a repository URL. Nothing else is allowed.
     *
     * @param {string} fullName Its name on those hosts, such as `acme/app`
     * @param {string|string[]} hosts The hosts that serve it
     */
    addScanTarget(fullName, hosts) {
      const name = String(fullName ?? "").toLowerCase();
      for (const host of asList(hosts)) {
        const hostname = readHost(host)?.hostname;
        if (hostname && name) {
          scanTargets.set(
            hostname,
            (scanTargets.get(hostname) || new Set()).add(name),
          );
        }
      }
    },

    /**
     * @param {string|URL} url Request URL
     * @param {Object} identifier What the request names
     * @returns {boolean} True when that is a scan target on its own host
     */
    isScanTarget(url, identifier) {
      const hostname = scanTargets.size && readHost(url)?.hostname;
      const names = hostname && scanTargets.get(hostname);
      return Boolean(
        names && identifier && names.has(fullNameOf(identifier).toLowerCase()),
      );
    },

    /**
     * Whether a URL of a host that is not a known registry holds the text of
     * a pattern where a name would start. The layout of such a host is not
     * known, so this may find a name where there is none.
     *
     * @param {string|URL} url Request URL
     * @returns {boolean}
     */
    holdsInternalText(url) {
      literalTokens ??= [...sources.values()]
        .flatMap((source) => source.patterns)
        .filter((pattern) => !ADDRESS_TYPES.has(readPatternParts(pattern).type))
        .flatMap((pattern) => tokensForPattern(pattern) || []);
      if (!literalTokens.length) {
        return false;
      }
      let parts = readableParts(url);
      const targets = scanTargets.get(readHost(url)?.hostname);
      if (targets) {
        parts = parts.map((part) =>
          [...targets].reduce(
            (text, target) =>
              `${text}/`.replaceAll(`/${target}/`, "/").replace(/\/$/, ""),
            part,
          ),
        );
      }
      return literalTokens.some(({ text, anchored }) =>
        parts.some((part) => part.includes(anchored ? `/${text}` : text)),
      );
    },

    /**
     * Whether a component may be looked up at a registry. Records a suppressed
     * lookup when it may not.
     *
     * @param {Object|string} identifier As for `isInternal`
     * @param {string} [registryUrl] The registry to ask; absent means public
     * @returns {boolean}
     */
    mayLookup(identifier, registryUrl) {
      if (
        !policy.isInternal(identifier) ||
        (registryUrl && policy.isTrustedHost(registryUrl))
      ) {
        return true;
      }
      policy.recordSuppressed(
        namesOf(identifier)[0]?.type || "unknown",
        "untrusted-registry",
      );
      return false;
    },

    /**
     * Add detected patterns. Nothing is ever removed, and a pattern that does
     * not compile is skipped and counted.
     *
     * @param {string|string[]} patterns Patterns found
     * @param {string} sourceKind Where they were found, such as `npmrc-scope`
     * @param {Object} [details]
     * @param {string[]} [details.trustedHosts] Hosts the same configuration
     *   routes them to
     * @param {boolean} [details.fromProject] The configuration is the scanned
     *   project's, so its hosts are not trusted in secure or server mode
     * @param {string[]} [details.goGlobs] For the kind `goprivate`, the globs
     *   the patterns were made from
     */
    addDetected(
      patterns,
      sourceKind,
      { trustedHosts = [], fromProject = false, goGlobs: globs = [] } = {},
    ) {
      if (!(fromProject && restrictProjectHosts)) {
        asList(trustedHosts).forEach(trustUnlessPublic);
      }
      if (!detect) {
        return;
      }
      const usable = [];
      for (const pattern of asList(patterns)) {
        if (compileOne(pattern).problem) {
          invalidDetected++;
        } else {
          usable.push(pattern);
        }
      }
      addSource(sourceKind, usable);
      for (const glob of globs) {
        goPrivateGlobs.add(glob);
      }
      goGlobs = undefined;
    },

    /**
     * The environment for a package tool. `baseEnv` is not changed. For Go
     * tools the golang patterns are appended to GOPRIVATE, GONOPROXY and
     * GONOSUMDB, after the values already in force. A value set only in the
     * file that `go env -w` writes has to be in `baseEnv`, or the variable
     * added here overrides it.
     *
     * @param {Object} [baseEnv] Environment of the child, `process.env` by default
     * @param {string} [tool] Tool name, such as `go`
     * @returns {Object} A new object
     */
    childEnv(baseEnv = process.env, tool = "") {
      const childEnvironment = { ...baseEnv };
      if (!isActive() || !GO_TOOLS.has(tool)) {
        return childEnvironment;
      }
      const current = (name) => baseEnv[name] || env[name];
      if (!goGlobs) {
        const inForce = new Set(
          GO_PRIVACY_VARIABLES.flatMap((name) =>
            String(env[name] ?? "").split(","),
          ).map((glob) => glob.trim()),
        );
        goGlobs = [
          ...toGoPrivateGlobs(
            compilePurlPatterns(
              [...sources]
                .filter(([kind]) => kind !== "goprivate")
                .flatMap(([, source]) => source.patterns),
            ),
          ),
          ...[...goPrivateGlobs].filter((glob) => !inForce.has(glob)),
        ];
      }
      if (!goGlobs.length) {
        return childEnvironment;
      }
      // GONOPROXY and GONOSUMDB default to GOPRIVATE, and setting them would
      // drop that default.
      const goPrivate = current("GOPRIVATE");
      for (const name of GO_PRIVACY_VARIABLES) {
        const existing = current(name) || goPrivate;
        childEnvironment[name] = [
          ...new Set([...(existing ? existing.split(",") : []), ...goGlobs]),
        ].join(",");
      }
      return childEnvironment;
    },

    /**
     * Descriptors of the patterns that can name a package of a type, for
     * pre-flight checks. They hold pattern text: keep them in memory.
     *
     * @param {string} type purl type
     * @returns {Array<{kind: string, scope?: string, literalPrefix: string, wildcard: boolean}>}
     */
    internalPatternsFor(type) {
      const descriptors = [];
      for (const kind of kindsInOrder()) {
        for (const pattern of sources.get(kind).patterns) {
          const { type: patternType, parts } = readPatternParts(pattern);
          if (patternType && patternType !== type) {
            continue;
          }
          const literalPrefix = patternType
            ? parts[0]
            : foldLiteral(type, parts[0]);
          const slash = literalPrefix.indexOf("/");
          descriptors.push({
            kind,
            ...(type === "npm" && literalPrefix.startsWith("@") && slash > 0
              ? { scope: literalPrefix.slice(0, slash) }
              : {}),
            literalPrefix,
            wildcard: parts.length > 1,
          });
        }
      }
      return descriptors;
    },

    /**
     * What cdxrs needs to apply the policy to the requests it makes. It holds
     * pattern text and goes to cdxrs over stdin only. `complete` is false when
     * some pattern has no token.
     *
     * @returns {{trustedHosts: string[], internalTokens: Object[], complete: boolean}|undefined}
     *   Undefined when there are no patterns
     */
    fetchPolicy() {
      if (!isActive()) {
        return undefined;
      }
      const tokens = new Map();
      let complete = true;
      for (const { patterns } of sources.values()) {
        for (const pattern of patterns) {
          const found = tokensForPattern(pattern);
          if (!found) {
            complete = false;
            continue;
          }
          for (const token of found) {
            tokens.set(JSON.stringify(token), token);
          }
        }
      }
      return {
        trustedHosts: [...trusted].flatMap(([hostname, ports]) =>
          ports.has("")
            ? [hostname]
            : [...ports].map((port) => `${hostname}:${port}`),
        ),
        internalTokens: [...tokens.values()],
        complete,
      };
    },

    recordSuppressed(ecosystem = "unknown", reason = "internal-name") {
      increment(suppressed, ecosystem);
      increment(suppressedReasons, reason);
    },
    recordRefused(host, ecosystem = "unknown") {
      increment(refusedHosts, host);
      increment(refusedEcosystems, ecosystem);
    },
    recordTool(tool, verdict, remediationId, reason) {
      const key = JSON.stringify([tool, verdict, remediationId, reason]);
      increment(tools, key);
    },
    recordRequest(host) {
      increment(requests, host);
    },

    /**
     * @returns {Object} Counts for the egress report and the BOM metadata
     */
    summary() {
      const total = (map) =>
        [...map.values()].reduce((sum, count) => sum + count, 0);
      return {
        level,
        active: isActive(),
        detect,
        patternCounts: Object.fromEntries(
          kindsInOrder().map((kind) => [
            kind,
            sources.get(kind).patterns.length,
          ]),
        ),
        invalidDetectedPatterns: invalidDetected,
        trustedHostCount: trusted.size,
        ...(registryOnly ? { registryOnly } : {}),
        suppressed: {
          total: total(suppressed),
          byEcosystem: countsOf(suppressed),
          byReason: countsOf(suppressedReasons),
        },
        refused: {
          total: total(refusedHosts),
          byHost: countsOf(refusedHosts),
          byEcosystem: countsOf(refusedEcosystems),
        },
        tools: [...tools].map(([key, count]) => {
          const [tool, verdict, remediationId, reason] = JSON.parse(key);
          return {
            tool,
            verdict,
            remediationId,
            ...(reason ? { reason } : {}),
            count,
          };
        }),
        requests: countsOf(requests),
      };
    },
  };
  return Object.freeze(policy);
}

const policyStore = new AsyncLocalStorage();

let environmentPolicy;
let environmentSignature;

registerRunReset("package-policy:environment", () => {
  environmentPolicy = undefined;
});

/**
 * Run a function, and everything it starts, under a policy.
 *
 * @template T
 * @param {Object} policy A policy from `createPackagePolicy`
 * @param {() => T} fn Function to run
 * @returns {T} What `fn` returns
 */
export function withPackagePolicy(policy, fn) {
  return policyStore.run(policy, fn);
}

/**
 * The policy of the current run, or one built from the environment for code
 * that runs outside of any. The latter is rebuilt when the variables it reads
 * change.
 *
 * The variables are read from `process.env` directly: this is asked on every
 * request and spawn, and recording the reads would add entries to the activity
 * report of a run that declares nothing.
 *
 * @returns {Object}
 * @throws {Error} When the environment holds an invalid pattern, level or host
 */
export function currentPackagePolicy() {
  const policy = policyStore.getStore();
  if (policy) {
    return policy;
  }
  const signature = JSON.stringify(
    ENVIRONMENT_VARIABLES.map((name) => process.env[name]),
  );
  if (!environmentPolicy || signature !== environmentSignature) {
    environmentPolicy = createPackagePolicy({ env: process.env });
    environmentSignature = signature;
  }
  return environmentPolicy;
}
