/**
 * Exclusive routes: configuration that sends a set of package names to one
 * registry and nowhere else. A name routed only to a non-public registry is
 * internal, so it is added to the internal package policy.
 *
 * A mirror of everything, a fallback or extra index and a route to a public
 * host prove nothing, and are not routes here.
 *
 * The `read*` functions are synchronous and free of side effects: they take
 * the text of one configuration file and return
 * `{ defaultRegistry, registries, routes }`, where `routes` lists every
 * exclusive route, public ones included, so that a pre-flight check can ask
 * which registry a name goes to (`registriesFor`). `detectInternalRoutes`
 * reads the files of a scan root and of the operator, and keeps the routes to
 * non-public registries.
 *
 * Project files are untrusted. They are read in bounded sizes and numbers,
 * without following symbolic links, and a file that cannot be read or parsed
 * yields nothing. Detection only adds to the policy. Registry URLs and names
 * are never logged, and no environment reference in a project file is
 * expanded into anything that leaves this module.
 */

import "../core/directoryOrder.js";

import { readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import process from "node:process";

import {
  DEBUG_MODE,
  readEnvironmentVariable,
  recordSensitiveFileRead,
} from "../core/activity.js";
import { readRegularTextFile, readUserFileText } from "../core/boundedFile.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import {
  currentPackagePolicy,
  findPublicRegistry,
} from "../core/packagePolicy.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { parseToml } from "../core/toml.js";
import { parse as parseYaml } from "../core/yaml.js";
import { expandNpmrcVariables, parseNpmrc } from "./npmrc.js";
import { xml2js } from "./xml.js";

const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
// The YAML parser is slow on large hostile documents.
const MAX_YAML_LENGTH = 256 * 1024;
const MAX_DIRECTORIES = 20000;
const MAX_DEPTH = 8;
const MAX_FILES = 2000;
const MAX_LINE_LENGTH = 4096;
const MAX_PATTERNS_PER_KIND = 500;

const SKIPPED_DIRECTORIES = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "bower_components",
  "vendor",
  "target",
  "build",
  "dist",
  "out",
  "bin",
  "obj",
  "Pods",
  ".venv",
  "venv",
  "__pycache__",
  ".gradle",
  ".build",
]);

/**
 * Public registries that the public registry list does not name, such as
 * vendor and framework indexes. A route to one of them makes nothing internal.
 */
const OTHER_PUBLIC_HOSTS = new Set([
  "asset-packagist.org",
  "data.pyg.org",
  "download.pytorch.org",
  "download-r2.pytorch.org",
  "gems.contribsys.com",
  "maven.repository.redhat.com",
  "mirrors.aliyun.com",
  "mirrors.cloud.tencent.com",
  "npm.fontawesome.com",
  "npm.greensock.com",
  "packages.confluent.io",
  "packages.drupal.org",
  "plugins-artifacts.gradle.org",
  "pypi.nvidia.com",
  "pypi.tuna.tsinghua.edu.cn",
  "repo.akka.io",
  "repo.gradle.org",
  "repo.magento.com",
  "repo.spring.io",
  "repository.jboss.org",
  "wpackagist.org",
]);

/**
 * Namespaces and name families that are public. A detected pattern that is one
 * of them, or covers one, would switch off the lookups of many public packages.
 */
const PUBLIC_NAMESPACES = {
  npm: [
    "@angular/",
    "@aws-sdk/",
    "@azure/",
    "@babel/",
    "@cdxgen/",
    "@appthreat/",
    "@cyclonedx/",
    "@emotion/",
    "@esbuild/",
    "@eslint/",
    "@google-cloud/",
    "@jest/",
    "@jridgewell/",
    "@microsoft/",
    "@mui/",
    "@nestjs/",
    "@npmcli/",
    "@octokit/",
    "@react-native/",
    "@rollup/",
    "@sentry/",
    "@smithy/",
    "@storybook/",
    "@swc/",
    "@tanstack/",
    "@testing-library/",
    "@types/",
    "@typescript-eslint/",
    "@vitejs/",
    "@vue/",
  ],
  maven: [
    "androidx",
    "ch.qos",
    "com.amazonaws",
    "com.android",
    "com.fasterxml",
    "com.github",
    "com.google",
    "com.squareup",
    "commons-io",
    "io.github",
    "io.micrometer",
    "io.netty",
    "io.quarkus",
    "junit",
    "org.apache",
    "org.codehaus",
    "org.eclipse",
    "org.hibernate",
    "org.jetbrains",
    "org.junit",
    "org.scala-lang",
    "org.slf4j",
    "org.springframework",
    "software.amazon",
  ],
  nuget: [
    "automapper",
    "aws",
    "awssdk",
    "azure",
    "castle",
    "coverlet",
    "fluent",
    "google",
    "grpc",
    "mediatr",
    "microsoft",
    "netstandard",
    "newtonsoft",
    "nuget",
    "nunit",
    "opentelemetry",
    "polly",
    "runtime",
    "serilog",
    "swashbuckle",
    "system",
    "xunit",
  ],
  golang: [
    "bitbucket.org",
    "cloud.google.com",
    "github.com",
    "gitlab.com",
    "go.uber.org",
    "golang.org/x",
    "google.golang.org",
    "gopkg.in",
    "k8s.io",
  ],
  pypi: ["aws", "azure-", "boto", "django", "flask", "google-", "types-"],
  cargo: ["serde", "tokio"],
  gem: ["active", "rails", "rspec", "rubocop"],
  composer: [
    "doctrine/",
    "guzzlehttp/",
    "illuminate/",
    "laravel/",
    "monolog/",
    "phpunit/",
    "psr/",
    "symfony/",
  ],
  cocoapods: ["firebase", "google"],
};

/** Namespaces whose sub-namespaces are public as well. */
const PUBLIC_SUBTREES = {
  maven: new Set(
    PUBLIC_NAMESPACES.maven.filter(
      (namespace) => !["com.github", "io.github"].includes(namespace),
    ),
  ),
  nuget: new Set(PUBLIC_NAMESPACES.nuget),
  golang: new Set(["golang.org/x", "go.uber.org", "k8s.io"]),
};

const NAME_SHAPE = /^[@A-Za-z0-9._~/[\]-]{1,214}$/;

// ---------------------------------------------------------------------------
// Registry URLs and patterns
// ---------------------------------------------------------------------------

function hasReference(value) {
  return /\$\{|\$\(|\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_()]*%/.test(value);
}

/**
 * What a registry setting points at.
 *
 * @param {string} value URL, sparse index URL or local path
 * @returns {{kind: "public"|"private"|"local"|"unknown", host?: string}}
 *   `host` is set for a private registry and for a public one
 */
export function classifyRegistry(value) {
  const text = String(value ?? "")
    .trim()
    .replace(/^(sparse|registry)\+/, "");
  if (!text || hasReference(text)) {
    return { kind: "unknown" };
  }
  if (/^file:/i.test(text) || /^(\.{0,2}[\\/]|~|[A-Za-z]:[\\/])/.test(text)) {
    return { kind: "local" };
  }
  let url;
  try {
    url = new URL(text.startsWith("//") ? `https:${text}` : text);
  } catch {
    // A relative folder, as a NuGet source may be.
    return /^[\w.-]+([\\/][\w.-]+)*[\\/]?$/.test(text)
      ? { kind: "local" }
      : { kind: "unknown" };
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) {
    return { kind: "unknown" };
  }
  const host = url.port ? `${hostname}:${url.port}` : hostname;
  // The package registry of a GitLab project or group serves private packages.
  if (
    hostname === "gitlab.com" &&
    /^\/api\/v4\/.*packages\//.test(url.pathname)
  ) {
    return { kind: "private", host };
  }
  const known =
    findPublicRegistry(hostname) || OTHER_PUBLIC_HOSTS.has(hostname);
  return { kind: known ? "public" : "private", host };
}

/** The literal text of a typed pattern before its first `*`. */
function patternParts(pattern) {
  const match = /^pkg:([a-z]+)\/(.*)$/s.exec(pattern);
  if (!match) {
    return undefined;
  }
  const [, type, text] = match;
  return { type, text: text.toLowerCase() };
}

/**
 * Whether a detected pattern is narrow enough to be added. `*`, a bare
 * prefix of fewer than three letters or digits, and a public namespace or
 * name family are not. A namespace closed by `/`, such as `@hp/`, may be
 * short, since it matches nothing outside itself.
 *
 * @param {string} pattern A typed pattern such as `pkg:npm/@acme/`
 * @returns {boolean}
 */
export function isAcceptableRoutePattern(pattern) {
  const parts = patternParts(String(pattern));
  if (!parts) {
    return false;
  }
  const { type, text } = parts;
  let literal = foldName(type, text.split("*")[0]);
  if (!literal) {
    // Go privacy globs often start with a wildcard: `*.corp.example.com`.
    const suffix = text.replace(/\*+$/, "").replace(/^\*+/, "");
    return (
      type === "golang" &&
      !suffix.includes("*") &&
      /^\.[a-z0-9-]{2,}\.[a-z0-9-]{2,}/.test(suffix)
    );
  }
  const closed = literal.endsWith("/") && literal.length > 1;
  if (!closed && literal.replace(/[^a-z0-9]/g, "").length < 3) {
    return false;
  }
  if (closed) {
    literal = literal.slice(0, -1);
  }
  const subtrees = PUBLIC_SUBTREES[type];
  return !(PUBLIC_NAMESPACES[type] || []).some((entry) => {
    const namespace = entry.replace(/\/$/, "");
    if (literal === namespace) {
      return true;
    }
    // An open prefix that covers the whole namespace.
    if (!closed && namespace.startsWith(literal)) {
      return true;
    }
    return Boolean(
      subtrees?.has(entry) &&
        (literal.startsWith(`${namespace}.`) ||
          literal.startsWith(`${namespace}/`)),
    );
  });
}

function foldName(type, value) {
  const lower = String(value).toLowerCase();
  if (type === "pypi") {
    return lower.replace(/\[.*$/, "").replace(/[-_.]+/g, "-");
  }
  return type === "cargo" ? lower.replaceAll("_", "-") : lower;
}

function fullName({ type, namespace, group, name }) {
  const prefix = namespace || group;
  return foldName(type, prefix ? `${prefix}/${name}` : name);
}

/**
 * The registries a name goes to, according to what one `read*` function
 * returned. The most specific route wins, as NuGet decides it, and a name
 * without a route goes to the default registry.
 *
 * @param {{defaultRegistry?: string, routes: Object[]}} config
 * @param {{type: string, namespace?: string, group?: string, name: string}} identifier
 * @returns {{registries: string[], exclusive: boolean}}
 */
export function registriesFor(config, identifier) {
  const name = fullName(identifier);
  let best;
  let bestLength = -1;
  for (const route of config?.routes || []) {
    for (const pattern of route.patterns) {
      const parts = patternParts(pattern);
      if (!parts || parts.type !== identifier.type) {
        continue;
      }
      const literal = foldName(parts.type, parts.text.split("*")[0]);
      const exact = route.exact && !parts.text.includes("*");
      const matches = exact ? name === literal : name.startsWith(literal);
      const length = literal.length + (exact ? 1 : 0);
      if (matches && length > bestLength) {
        best = route;
        bestLength = length;
      }
    }
  }
  if (best) {
    return { registries: best.registries, exclusive: true };
  }
  return {
    registries: config?.defaultRegistry ? [config.defaultRegistry] : [],
    exclusive: false,
  };
}

// ---------------------------------------------------------------------------
// Readers
// ---------------------------------------------------------------------------

function emptyConfig() {
  return { defaultRegistry: undefined, registries: [], routes: [] };
}

function lines(text) {
  return String(text ?? "")
    .replace(/^\uFEFF/, "")
    .split(/\r\n|\r|\n/)
    .filter((line) => line.length <= MAX_LINE_LENGTH);
}

function parsed(parser, text) {
  try {
    const value = parser(String(text ?? "").replace(/^\uFEFF/, ""));
    return value && typeof value === "object" ? value : {};
  } catch {
    return {};
  }
}

const parseJson = (text) => parsed(JSON.parse, text);
const tomlTable = (text) => parsed(parseToml, text);
const yamlMap = (text) =>
  String(text ?? "").length > MAX_YAML_LENGTH ? {} : parsed(parseYaml, text);

function asArray(value) {
  if (value === undefined || value === null) {
    return [];
  }
  return Array.isArray(value) ? value : [value];
}

function entriesOf(value) {
  return value && typeof value === "object" && !Array.isArray(value)
    ? Object.entries(value)
    : [];
}

function addRegistry(config, url, isDefault = false) {
  if (typeof url !== "string" || !url.trim()) {
    return undefined;
  }
  config.registries.push(url.trim());
  if (isDefault) {
    config.defaultRegistry = url.trim();
  }
  return url.trim();
}

function addRoute(config, patterns, registries, exact = false) {
  if (patterns.length) {
    config.routes.push({ patterns, registries, ...(exact ? { exact } : {}) });
  }
}

function scopePattern(scope) {
  const name = String(scope).startsWith("@") ? String(scope) : `@${scope}`;
  return /^@[A-Za-z0-9._~-]+$/.test(name) ? `pkg:npm/${name}/` : undefined;
}

function addScopeRoute(config, scope, url) {
  const pattern = scopePattern(scope);
  const registry = addRegistry(config, url);
  if (pattern && registry) {
    addRoute(config, [pattern], [registry]);
  }
}

function packagePattern(type, name) {
  return typeof name === "string" &&
    NAME_SHAPE.test(name) &&
    !name.includes("//")
    ? `pkg:${type}/${name}`
    : undefined;
}

/**
 * `@scope:registry=` of a `.npmrc`, which npm, pnpm, Yarn 1, bun and Deno
 * read.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readNpmrcRoutes(text) {
  const config = emptyConfig();
  for (const [key, value] of Object.entries(
    parseNpmrc(lines(text).join("\n")),
  )) {
    const url = [value].flat().at(-1);
    if (key === "registry") {
      addRegistry(config, url, true);
    } else if (key.startsWith("@") && key.endsWith(":registry")) {
      addScopeRoute(config, key.slice(0, -":registry".length), url);
    }
  }
  return config;
}

/**
 * Scoped registries named by `npm_config_*` and `pnpm_config_*` variables.
 *
 * @param {Object} env Environment variables
 * @returns {Object} Routes
 */
export function readNpmEnvRoutes(env) {
  const config = emptyConfig();
  for (const [key, value] of Object.entries(env || {})) {
    const match = /^p?npm_config_(registry|@[^:]+:registry)$/i.exec(key);
    if (!match) {
      continue;
    }
    if (match[1].toLowerCase() === "registry") {
      addRegistry(config, value, true);
    } else {
      addScopeRoute(config, match[1].slice(0, -":registry".length), value);
    }
  }
  return config;
}

/**
 * The `registries` of a `pnpm-workspace.yaml`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readPnpmWorkspaceRoutes(text) {
  const config = emptyConfig();
  for (const [key, url] of entriesOf(yamlMap(text).registries)) {
    if (key === "default") {
      addRegistry(config, url, true);
    } else {
      addScopeRoute(config, key, url);
    }
  }
  return config;
}

/**
 * `npmScopes` of a `.yarnrc.yml` (Yarn 2 and later).
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readYarnrcYmlRoutes(text) {
  const config = emptyConfig();
  const settings = yamlMap(text);
  addRegistry(config, settings.npmRegistryServer, true);
  for (const [scope, value] of entriesOf(settings.npmScopes)) {
    addScopeRoute(config, scope, value?.npmRegistryServer);
  }
  return config;
}

/**
 * The registries of a Yarn 1 `.yarnrc`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readYarnrcRoutes(text) {
  const config = emptyConfig();
  for (const line of lines(text)) {
    const [first, second] = line.trim().split(/\s+/u);
    if (!second || first.startsWith("#")) {
      continue;
    }
    const key = first.replace(/["']/g, "").replace(/:$/, "");
    const url = second.replace(/["']/g, "");
    if (key === "registry") {
      addRegistry(config, url, true);
    } else if (key.startsWith("@") && key.endsWith(":registry")) {
      addScopeRoute(config, key.slice(0, -":registry".length), url);
    }
  }
  return config;
}

/**
 * `[install.scopes]` of a `bunfig.toml`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readBunfigRoutes(text) {
  const config = emptyConfig();
  const install = tomlTable(text).install;
  const urlOf = (value) => (typeof value === "string" ? value : value?.url);
  addRegistry(config, urlOf(install?.registry), true);
  for (const [scope, value] of entriesOf(install?.scopes)) {
    addScopeRoute(config, scope, urlOf(value));
  }
  return config;
}

function xmlElements(node, name) {
  return (node?.elements || []).filter(
    (child) =>
      child.type === "element" &&
      (!name || child.name.toLowerCase() === name.toLowerCase()),
  );
}

function xmlRoot(text, name) {
  const document = parsed(
    (source) => xml2js(source, { ignoreComment: true, ignoreDoctype: true }),
    text,
  );
  return xmlElements(document, name)[0];
}

function xmlText(node, name) {
  return xmlElements(node, name)[0]
    ?.elements?.map((child) => child.text ?? child.cdata ?? "")
    .join("")
    .trim();
}

/**
 * The package sources and the source mapping of a `nuget.config`.
 *
 * @param {string} text The file
 * @returns {{sources: Map<string, string>, mapping: Map<string, string[]>,
 *   clearSources: boolean, clearMapping: boolean}} Source URLs by key, and
 *   package patterns by source key
 */
export function readNugetConfig(text) {
  const result = {
    sources: new Map(),
    mapping: new Map(),
    clearSources: false,
    clearMapping: false,
  };
  const root = xmlRoot(text, "configuration");
  for (const section of xmlElements(root, "packageSources")) {
    result.clearSources ||= xmlElements(section, "clear").length > 0;
    for (const add of xmlElements(section, "add")) {
      const { key, value } = add.attributes || {};
      if (key && value) {
        result.sources.set(String(key).toLowerCase(), String(value));
      }
    }
  }
  for (const section of xmlElements(root, "packageSourceMapping")) {
    result.clearMapping ||= xmlElements(section, "clear").length > 0;
    for (const source of xmlElements(section, "packageSource")) {
      const key = String(source.attributes?.key || "").toLowerCase();
      const patterns = xmlElements(source, "package")
        .map((entry) => String(entry.attributes?.pattern || "").trim())
        .filter(Boolean);
      if (key && patterns.length) {
        result.mapping.set(key, patterns);
      }
    }
  }
  return result;
}

function mergeNugetConfig(base, own, origin) {
  const sources = new Map(own.clearSources ? [] : base.sources);
  for (const [key, url] of own.sources) {
    sources.set(key, { url, origin });
  }
  const mapping = new Map(own.clearMapping ? [] : base.mapping);
  for (const [key, patterns] of own.mapping) {
    mapping.set(key, { patterns, origin });
  }
  return { sources, mapping };
}

/**
 * The routes of a source mapping: each mapped pattern with every source that
 * lists it. A source that is not defined anywhere is unknown, except
 * `nuget.org`, which NuGet defines by itself.
 */
function nugetRoutes({ sources, mapping }) {
  const byPattern = new Map();
  for (const [key, { patterns, origin }] of mapping) {
    const source =
      sources.get(key) ||
      (key === "nuget.org"
        ? { url: "https://api.nuget.org/v3/index.json" }
        : { url: "" });
    for (const pattern of patterns) {
      const known = byPattern.get(pattern.toLowerCase()) || {
        pattern,
        sources: [],
        origins: new Set(),
      };
      known.sources.push(source);
      known.origins.add(origin);
      byPattern.set(pattern.toLowerCase(), known);
    }
  }
  return [...byPattern.values()].flatMap(({ pattern, sources, origins }) => {
    const star = pattern.indexOf("*");
    // NuGet allows one `*`, at the end.
    if (star >= 0 && star !== pattern.length - 1) {
      return [];
    }
    const name = star < 0 ? pattern : pattern.slice(0, -1);
    if (name && !NAME_SHAPE.test(name)) {
      return [];
    }
    return [
      {
        patterns: [`pkg:nuget/${name || "*"}`],
        registries: sources.map((source) => source.url),
        ...(star < 0 ? { exact: true } : {}),
        sources,
        fromProject: origins.has("project"),
      },
    ];
  });
}

/**
 * The routes of one `nuget.config` on its own.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readNugetRoutes(text) {
  const own = readNugetConfig(text);
  const merged = mergeNugetConfig(
    { sources: new Map(), mapping: new Map() },
    own,
    "project",
  );
  return {
    defaultRegistry: undefined,
    registries: [...own.sources.values()],
    routes: nugetRoutes(merged).map(({ patterns, registries, exact }) => ({
      patterns,
      registries,
      ...(exact ? { exact } : {}),
    })),
  };
}

/**
 * The registries of a `.cargo/config.toml`. `replace-with` is a mirror, not a
 * route.
 *
 * @param {string} text The file
 * @returns {{registries: string[], named: Map<string, string>, routes: Object[]}}
 */
export function readCargoConfig(text) {
  const table = tomlTable(text);
  const config = { ...emptyConfig(), named: new Map() };
  for (const [name, value] of entriesOf(table.registries)) {
    const url = addRegistry(config, value?.index);
    if (url) {
      config.named.set(name, url);
    }
  }
  for (const [, value] of entriesOf(table.source)) {
    addRegistry(config, value?.registry);
  }
  return config;
}

/**
 * The dependencies of a `Cargo.toml` that name a registry.
 *
 * @param {string} text The file
 * @param {Map<string, string>} [named] Registry URLs from the Cargo
 *   configuration
 * @returns {Object} Routes; a registry that is not configured has the URL ""
 */
export function readCargoManifestRoutes(text, named = new Map()) {
  const table = tomlTable(text);
  const config = emptyConfig();
  const tables = [table, table.workspace, ...Object.values(table.target || {})];
  for (const section of tables) {
    for (const key of [
      "dependencies",
      "dev-dependencies",
      "build-dependencies",
      "dev_dependencies",
      "build_dependencies",
    ]) {
      for (const [alias, value] of entriesOf(section?.[key])) {
        const registry = value?.registry;
        const index = value?.["registry-index"];
        if (!(registry || index) || registry === "crates-io") {
          continue;
        }
        const pattern = packagePattern("cargo", value.package || alias);
        if (pattern) {
          addRoute(
            config,
            [pattern],
            [index || named.get(registry) || ""],
            true,
          );
        }
      }
    }
  }
  return config;
}

/**
 * The crates a `Cargo.lock` took from a registry other than crates.io. A
 * `replace-with` mirror does not change the source a lock records.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readCargoLockRoutes(text) {
  const config = emptyConfig();
  const bySource = new Map();
  for (const entry of asArray(tomlTable(text).package)) {
    const source = typeof entry?.source === "string" ? entry.source : "";
    const pattern = packagePattern("cargo", entry?.name);
    if (
      !pattern ||
      !/^(registry|sparse)\+/.test(source) ||
      /github\.com\/rust-lang\/crates\.io-index|index\.crates\.io/.test(source)
    ) {
      continue;
    }
    const patterns = bySource.get(source) || [];
    patterns.push(pattern);
    bySource.set(source, patterns);
  }
  for (const [source, patterns] of bySource) {
    addRoute(config, patterns, [source], true);
  }
  return config;
}

/**
 * The mirrors and repositories of a Maven `settings.xml` or `pom.xml`, by id.
 * None of them is a route: Maven asks every repository for every artifact.
 *
 * @param {string} text The file
 * @returns {{registries: string[], named: Map<string, string>, routes: Object[]}}
 */
export function readMavenRepositories(text) {
  const config = { ...emptyConfig(), named: new Map() };
  const visit = (node, depth) => {
    if (depth > 12) {
      return;
    }
    for (const child of xmlElements(node)) {
      if (
        ["mirror", "repository", "pluginRepository"].includes(child.name) &&
        xmlText(child, "url")
      ) {
        const url = addRegistry(config, xmlText(child, "url"));
        config.named.set(xmlText(child, "id") || "", url);
      } else {
        visit(child, depth + 1);
      }
    }
  };
  visit(
    parsed((source) => xml2js(source, { ignoreComment: true }), text),
    0,
  );
  return config;
}

/**
 * The groups of a Maven repository filter file,
 * `.mvn/rrf/groupId-<repository id>.txt`.
 *
 * @param {string} text The file
 * @returns {string[]} Group ids
 */
export function readMavenGroupFilter(text) {
  return lines(text)
    .map((line) => line.trim())
    .filter((line) => /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(line));
}

/**
 * Remove the comments of Groovy or Kotlin source, keeping its strings. One
 * pass, so that no input makes it slow.
 */
function stripCodeComments(text) {
  let out = "";
  let quote = "";
  let kept = 0;
  for (let i = 0; i < text.length; i++) {
    const character = text[i];
    if (quote) {
      if (character === "\\") {
        i++;
      } else if (character === quote || character === "\n") {
        quote = "";
      }
    } else if (character === '"' || character === "'") {
      quote = character;
    } else if (character === "/" && "/*".includes(text[i + 1] || "-")) {
      const block = text[i + 1] === "*";
      const found = text.indexOf(block ? "*/" : "\n", i + 2);
      const end = found < 0 ? text.length : found + (block ? 2 : 0);
      out += `${text.slice(kept, i)} `;
      kept = end;
      i = end - 1;
    }
  }
  return out + text.slice(kept);
}

/** The blocks `name { ... }` of a source text, braces in strings ignored. */
function codeBlocks(text, name, limit = 100) {
  const blocks = [];
  const opening = new RegExp(
    `\\b${name}\\b[ \\t]{0,20}(?:\\([^()\\n]{0,200}\\))?\\s{0,80}\\{`,
    "g",
  );
  let match = opening.exec(text);
  while (match && blocks.length < limit) {
    const start = opening.lastIndex;
    let depth = 1;
    let quote = "";
    let i = start;
    for (; i < text.length && depth > 0; i++) {
      const character = text[i];
      if (quote) {
        if (character === "\\") {
          i++;
        } else if (character === quote || character === "\n") {
          quote = "";
        }
      } else if (character === '"' || character === "'") {
        quote = character;
      } else if (character === "{") {
        depth++;
      } else if (character === "}") {
        depth--;
      }
    }
    // A block that is never closed ends the search.
    if (depth !== 0) {
      break;
    }
    blocks.push({ body: text.slice(start, i - 1) });
    opening.lastIndex = i;
    match = opening.exec(text);
  }
  return blocks;
}

const PUBLIC_GRADLE_REPOSITORIES =
  /\b(mavenCentral|google|gradlePluginPortal|jcenter)\s*\(/;

/** The prefix a simple group regex such as `com\\.acme(\\..*)?` stands for. */
function groupRegexPatterns(source) {
  const text = source.replace(/\\\\/g, "\\");
  const match =
    /^\^?((?:[A-Za-z0-9_-]|\\\.)+?)(\(\\\.\.\*\)\?|\\\.\.\*|\.\*)\$?$/.exec(
      text,
    );
  if (!match) {
    return [];
  }
  const group = match[1].replaceAll("\\.", ".");
  if (match[2] === ".*") {
    return [`pkg:maven/${group}`];
  }
  if (match[2] === "\\..*") {
    return [`pkg:maven/${group}.`];
  }
  return [`pkg:maven/${group}/`, `pkg:maven/${group}.`];
}

function gradleFilterPatterns(body) {
  const patterns = [];
  const call =
    /\binclude(Group|GroupAndSubgroups|GroupByRegex|Module|Version)[ \t]{0,20}\(?\s{0,80}(["'])([^"'\n]{1,200})\2(?:[ \t]{0,20},\s{0,80}(["'])([^"'\n]{1,200})\4)?/g;
  for (const match of body.matchAll(call)) {
    const [, kind, , first, , second] = match;
    if (kind === "GroupByRegex") {
      patterns.push(...groupRegexPatterns(first));
      continue;
    }
    if (!/^[A-Za-z0-9_.-]+$/.test(first)) {
      continue;
    }
    if (kind === "Group") {
      patterns.push(`pkg:maven/${first}/`);
    } else if (kind === "GroupAndSubgroups") {
      patterns.push(`pkg:maven/${first}/`, `pkg:maven/${first}.`);
    } else if (second && /^[A-Za-z0-9_.-]+$/.test(second)) {
      patterns.push(`pkg:maven/${first}/${second}`);
    }
  }
  return patterns;
}

/**
 * The `exclusiveContent` filters of a Gradle settings, build or init script.
 * `content { }` without it only narrows one repository and is not a route.
 *
 * @param {string} text The script
 * @returns {Object} Routes; a repository URL that is not written as a literal
 *   is ""
 */
export function readGradleRoutes(text) {
  const config = emptyConfig();
  const source = stripCodeComments(lines(text).join("\n"));
  for (const block of codeBlocks(source, "exclusiveContent")) {
    const repositories = [
      ...codeBlocks(block.body, "forRepository"),
      ...codeBlocks(block.body, "forRepositories"),
    ]
      .map((entry) => entry.body)
      .concat(
        block.body.match(
          /\bforRepositor(?:y|ies)[ \t]{0,20}\([^\n]{0,500}\)/g,
        ) || [],
      )
      .join("\n");
    const urls = [...repositories.matchAll(/(["'])([a-z]+:\/\/[^"'\n]*)\1/gi)]
      .map((match) => match[2])
      .map((url) => addRegistry(config, url));
    if (PUBLIC_GRADLE_REPOSITORIES.test(repositories)) {
      urls.push(addRegistry(config, "https://repo.maven.apache.org/maven2/"));
    }
    const patterns = codeBlocks(block.body, "filter").flatMap((entry) =>
      gradleFilterPatterns(entry.body),
    );
    addRoute(config, patterns, urls.length ? urls : [""], true);
  }
  const declared =
    /\b(?:url|setUrl|maven)[ \t]{0,20}[=(]?[ \t]{0,20}(?:uri[ \t]{0,20}\([ \t]{0,20})?(["'])(https?:\/\/[^"'\n]{1,500})\1/g;
  for (const match of source.matchAll(declared)) {
    addRegistry(config, match[2]);
  }
  return config;
}

function uvIndexes(table) {
  const indexes = new Map();
  for (const index of asArray(table?.index)) {
    if (index?.name && typeof index.url === "string") {
      indexes.set(index.name, index);
    }
  }
  return indexes;
}

/**
 * The indexes of a `uv.toml`.
 *
 * @param {string} text The file
 * @returns {{registries: string[], indexes: Map<string, Object>, routes: Object[]}}
 */
export function readUvConfig(text) {
  const table = tomlTable(text);
  const config = { ...emptyConfig(), indexes: uvIndexes(table) };
  addRegistry(config, table["index-url"], true);
  asArray(table["extra-index-url"]).forEach((url) => {
    addRegistry(config, url);
  });
  for (const index of config.indexes.values()) {
    addRegistry(config, index.url, index.default === true);
  }
  return config;
}

function poetryDependencies(poetry) {
  return [
    poetry?.dependencies,
    poetry?.["dev-dependencies"],
    ...Object.values(poetry?.group || {}).map((group) => group?.dependencies),
  ].flatMap(entriesOf);
}

/** Turn a pdm `include_packages` glob into a pattern. */
function pdmPattern(glob) {
  const text = String(glob).trim().toLowerCase();
  const wildcard = text.search(/[*?[]/);
  if (wildcard < 0) {
    return packagePattern("pypi", text);
  }
  const prefix = text.slice(0, wildcard);
  return prefix && NAME_SHAPE.test(prefix)
    ? `pkg:pypi/${prefix}`
    : "pkg:pypi/*";
}

/**
 * The uv, Poetry and pdm routes of a `pyproject.toml`.
 *
 * - uv: `tool.uv.sources` that name an `explicit = true` index, on every
 *   platform (a source with a marker leaves other platforms to PyPI).
 * - Poetry: dependencies whose `source` has priority `explicit`.
 * - pdm: the `include_packages` of `[[tool.pdm.source]]`.
 *
 * @param {string} text The file
 * @param {Object} [options]
 * @param {Map<string, Object>} [options.indexes] uv indexes defined elsewhere
 * @returns {{registries: string[], indexes: Map<string, Object>, routes: Object[]}}
 *   Each route names its tool in `tool`
 */
export function readPyprojectRoutes(text, { indexes = new Map() } = {}) {
  const tool = tomlTable(text).tool || {};
  const own = uvIndexes(tool.uv);
  const config = {
    ...emptyConfig(),
    indexes: new Map([...indexes, ...own]),
  };
  const route = (toolName, pattern, urls, exact) => {
    if (pattern) {
      config.routes.push({
        patterns: [pattern],
        registries: urls,
        tool: toolName,
        ...(exact ? { exact } : {}),
      });
    }
  };

  for (const index of own.values()) {
    addRegistry(config, index.url, index.default === true);
  }
  for (const [name, value] of entriesOf(tool.uv?.sources)) {
    const entries = asArray(value);
    const urls = entries.map((entry) => {
      const index = config.indexes.get(entry?.index);
      return index?.explicit === true && !entry.marker ? index.url : undefined;
    });
    if (urls.length && urls.every((url) => url !== undefined)) {
      route("uv", packagePattern("pypi", name), urls, true);
    }
  }

  const poetrySources = new Map();
  for (const source of asArray(tool.poetry?.source)) {
    if (source?.name) {
      poetrySources.set(source.name, source);
      addRegistry(config, source.url);
    }
  }
  for (const [name, value] of poetryDependencies(tool.poetry)) {
    const sources = asArray(value).map((entry) =>
      poetrySources.get(entry?.source),
    );
    if (
      sources.length &&
      sources.every(
        (source) =>
          source?.priority === "explicit" && typeof source.url === "string",
      )
    ) {
      const urls = sources.map((source) => source.url);
      route("poetry", packagePattern("pypi", name), urls, true);
    }
  }

  const included = new Map();
  for (const source of asArray(tool.pdm?.source)) {
    const url = addRegistry(config, source?.url) || "";
    for (const glob of asArray(source?.include_packages)) {
      const pattern = pdmPattern(glob);
      if (pattern) {
        const known = included.get(pattern) || {
          urls: [],
          exact: !/[*?[]/.test(glob),
        };
        known.urls.push(url);
        included.set(pattern, known);
      }
    }
  }
  for (const [pattern, { urls, exact }] of included) {
    // Two sources may include a package; a public one makes it public.
    route("pdm", pattern, urls, exact);
  }
  return config;
}

/**
 * The packages of a `Pipfile` that name their own index. The first source is
 * the default, which pipenv writes on packages that have no special route, so
 * naming it says nothing.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readPipfileRoutes(text) {
  const table = tomlTable(text);
  const config = emptyConfig();
  const sources = new Map();
  asArray(table.source).forEach((source, position) => {
    const url = addRegistry(config, source?.url, position === 0);
    if (url && source.name && position > 0) {
      sources.set(source.name, url);
    }
  });
  for (const section of ["packages", "dev-packages"]) {
    for (const [name, value] of entriesOf(table[section])) {
      const url = sources.get(value?.index);
      const pattern = packagePattern("pypi", name);
      if (url && pattern) {
        addRoute(config, [pattern], [url], true);
      }
    }
  }
  return config;
}

/**
 * The indexes of a `pip.conf`. pip has no exclusive route.
 *
 * @param {string} text The file
 * @returns {Object} Registries
 */
export function readPipConfig(text) {
  const config = emptyConfig();
  let key = "";
  for (const line of lines(text)) {
    const continuation = /^\s+\S/.test(line) && !line.includes("=");
    const assignment = /^\s*([A-Za-z0-9_.-]+)\s*[=:]\s*(.*)$/.exec(line);
    if (assignment && !continuation) {
      key = assignment[1].toLowerCase().replaceAll("_", "-");
    } else if (!continuation) {
      key = "";
      continue;
    }
    if (key === "index-url" || key === "extra-index-url") {
      for (const url of (assignment && !continuation ? assignment[2] : line)
        .trim()
        .split(/\s+/)) {
        addRegistry(config, url, key === "index-url");
      }
    }
  }
  return config;
}

/**
 * Composer repositories that are canonical and limited by `only`.
 *
 * @param {string} text A `composer.json` or a Composer `config.json`
 * @returns {Object} Routes
 */
export function readComposerRoutes(text) {
  const config = emptyConfig();
  const repositories = parseJson(text).repositories;
  for (const repository of Object.values(repositories || {})) {
    if (repository?.type !== "composer") {
      continue;
    }
    const url = addRegistry(config, repository.url);
    if (!url || repository.canonical === false) {
      continue;
    }
    const patterns = [];
    for (const only of asArray(repository.only)) {
      const name = String(only).toLowerCase();
      const wildcard = name.indexOf("*");
      const prefix = wildcard < 0 ? name : name.slice(0, wildcard);
      if (!prefix) {
        patterns.push("pkg:composer/*");
      } else if (/^[a-z0-9_.-]+(\/[a-z0-9_.-]*)?$/.test(prefix)) {
        patterns.push(`pkg:composer/${prefix}`);
      }
    }
    addRoute(config, patterns, [url]);
  }
  return config;
}

/**
 * `source "url" do ... end` blocks and `gem "x", source: "url"` of a Gemfile.
 *
 * @param {string} text The file
 * @returns {{defaults: string[], registries: string[], routes: Object[]}} A
 *   source written as Ruby code is ""
 */
export function readGemfileRoutes(text) {
  const config = { ...emptyConfig(), defaults: [] };
  const stack = [];
  const sourceOf = (rest) => /^\s*\(?\s*(["'])([^"'\n]*)\1/.exec(rest)?.[2];
  for (const raw of lines(text)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const opens = /\bdo(\s*\|[^|]*\|)?\s*(#.*)?$/.test(line);
    const source = /^source\b(.*)$/.exec(line);
    if (source) {
      const url = addRegistry(config, sourceOf(source[1])) || "";
      if (opens) {
        stack.push({ url });
      } else {
        config.defaults.push(url);
        config.defaultRegistry = url || undefined;
      }
      continue;
    }
    if (opens || /^(if|unless|case|def|begin|while)\b/.test(line)) {
      stack.push({});
      continue;
    }
    if (/^end\b/.test(line)) {
      stack.pop();
      continue;
    }
    const gem = /^gem\s*\(?\s*(["'])([^"'\n]+)\1(.*)$/.exec(line);
    if (!gem) {
      continue;
    }
    const own = /(?:\bsource:|:source\s*=>)\s*(["'])([^"'\n]*)\1/.exec(gem[3]);
    const block = stack.findLast((frame) => frame.url !== undefined);
    const url = own ? addRegistry(config, own[2]) : block?.url;
    const pattern = packagePattern("gem", gem[2]);
    if (url !== undefined && pattern) {
      addRoute(config, [pattern], [url], true);
    }
  }
  // A block that names a default source routes nothing away from it.
  config.routes = config.routes.filter(
    (route) => !config.defaults.includes(route.registries[0]),
  );
  return config;
}

/**
 * The gems a `Gemfile.lock` took from a private source next to rubygems.org.
 * A lock with one private source may be a mirror of everything.
 *
 * @param {string} text The file
 * @param {Object} [options]
 * @param {string[]} [options.defaults] Default sources of the Gemfile
 * @returns {Object} Routes
 */
export function readGemfileLockRoutes(text, { defaults = [] } = {}) {
  const config = emptyConfig();
  const sections = [];
  let section;
  for (const line of lines(text)) {
    if (/^\S/.test(line)) {
      section = line.trim() === "GEM" ? { remotes: [], names: [] } : undefined;
      if (section) {
        sections.push(section);
      }
    } else if (section) {
      const remote = /^ {2}remote:\s*(\S+)/.exec(line);
      const gem = /^ {4}([A-Za-z0-9_.-]+) \(/.exec(line);
      if (remote) {
        section.remotes.push(addRegistry(config, remote[1]));
      } else if (gem) {
        section.names.push(`pkg:gem/${gem[1]}`);
      }
    }
  }
  const trimmed = (url) => stripTrailingSlashes(String(url));
  const defaultSources = new Set(defaults.map(trimmed));
  const isPublic = (url) => classifyRegistry(url).kind === "public";
  if (!sections.some((entry) => entry.remotes.some(isPublic))) {
    return config;
  }
  for (const { remotes, names } of sections) {
    if (remotes.length === 1 && !defaultSources.has(trimmed(remotes[0]))) {
      addRoute(config, names, remotes, true);
    }
  }
  return config;
}

/**
 * The scoped registries of a SwiftPM `registries.json`.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readSwiftRegistries(text) {
  const config = emptyConfig();
  for (const [scope, value] of entriesOf(parseJson(text).registries)) {
    const url = addRegistry(config, value?.url, scope === "[default]");
    if (url && /^[A-Za-z0-9-]+$/.test(scope)) {
      addRoute(config, [`pkg:swift/${scope}.`, `pkg:swift/${scope}/`], [url]);
    }
  }
  return config;
}

/**
 * Pods of a Podfile with their own `:source`. Global `source` lines are
 * searched in order and route nothing.
 *
 * @param {string} text The file
 * @returns {Object} Routes
 */
export function readPodfileRoutes(text) {
  const config = emptyConfig();
  for (const raw of lines(text)) {
    const line = raw.trim();
    const global = /^source\s+(["'])([^"'\n]+)\1/.exec(line);
    if (global) {
      addRegistry(config, global[2]);
      continue;
    }
    const pod = /^pod\s*\(?\s*(["'])([^"'\n/]+)(?:\/[^"'\n]*)?\1(.*)$/.exec(
      line,
    );
    const own =
      pod && /(?:\bsource:|:source\s*=>)\s*(["'])([^"'\n]*)\1/.exec(pod[3]);
    const pattern = own && packagePattern("cocoapods", pod[2]);
    if (pattern) {
      const url = addRegistry(config, own[2]);
      addRoute(config, [pattern], [url || ""], true);
    }
  }
  return config;
}

/** Turn a GOPRIVATE glob, which matches leading path elements, into a pattern. */
function goPattern(glob) {
  let text = stripTrailingSlashes(glob.trim());
  if (!text) {
    return undefined;
  }
  text = text
    .replace(/\\(.)/g, "$1")
    .replace(/\[[^\]]*\]|\?/g, "*")
    .replace(/\*+/g, "*");
  if (text.includes("*") && !text.endsWith("*")) {
    text += "*";
  }
  return `pkg:golang/${text}`;
}

/**
 * The privacy settings and the proxies of the file `go env -w` writes.
 *
 * @param {string} text The file
 * @returns {{variables: Object, registries: string[], routes: Object[], globs: string[]}}
 */
export function readGoEnvFile(text) {
  const config = { ...emptyConfig(), variables: {} };
  for (const line of lines(text)) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (match) {
      config.variables[match[1]] = match[2];
    }
  }
  for (const url of String(config.variables.GOPROXY || "").split(/[,|]/)) {
    if (url !== "direct" && url !== "off") {
      addRegistry(config, url);
    }
  }
  config.globs = ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"].flatMap((name) =>
    String(config.variables[name] || "")
      .split(",")
      .map((glob) => glob.trim())
      .filter((glob) => goPattern(glob)),
  );
  addRoute(config, [...new Set(config.globs.map(goPattern))], ["direct"]);
  return config;
}

/**
 * Where `go env -w` writes.
 *
 * @param {Object} env Environment variables
 * @param {string} home Home directory
 * @param {string} [platform] `process.platform`
 * @returns {string|undefined} The file, undefined when `GOENV` is `off`
 */
export function goEnvFilePath(env, home, platform = process.platform) {
  if (env.GOENV) {
    return env.GOENV === "off" ? undefined : env.GOENV;
  }
  if (platform === "win32") {
    return join(env.APPDATA || join(home, "AppData", "Roaming"), "go", "env");
  }
  if (platform === "darwin") {
    return join(home, "Library", "Application Support", "go", "env");
  }
  return join(env.XDG_CONFIG_HOME || join(home, ".config"), "go", "env");
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/** What the files of one run add to the policy. */
function createCollector() {
  const kinds = new Map();
  const counts = { rejected: 0, files: 0, bytes: 0, truncated: false };
  const bucket = (sourceKind, fromProject) => {
    const key = `${sourceKind}\n${fromProject}`;
    let entry = kinds.get(key);
    if (!entry) {
      entry = {
        sourceKind,
        fromProject,
        patterns: new Set(),
        trustedHosts: new Set(),
        goGlobs: new Set(),
      };
      kinds.set(key, entry);
    }
    return entry;
  };
  return {
    counts,
    kinds,
    /** The globs behind the accepted `goprivate` patterns. */
    goGlobs(globs) {
      const { patterns, goGlobs } = bucket("goprivate", false);
      for (const glob of globs) {
        if (patterns.has(goPattern(glob))) {
          goGlobs.add(glob);
        }
      }
    },
    /** A registry of the operator's own configuration may be told. */
    trust(sourceKind, urls) {
      for (const url of urls) {
        const { kind, host } = classifyRegistry(url);
        if (kind === "private") {
          bucket(sourceKind, false).trustedHosts.add(host);
        }
      }
    },
    /**
     * Keep the routes that reach no public registry. A route to a registry
     * that cannot be read counts, since it was set apart from the default,
     * but trusts no host.
     */
    routes(sourceKind, routes, fromProject) {
      for (const route of routes) {
        const targets = route.registries.map(classifyRegistry);
        if (!targets.length || targets.some(({ kind }) => kind === "public")) {
          continue;
        }
        const entry = bucket(sourceKind, fromProject);
        let accepted = false;
        for (const pattern of route.patterns) {
          if (!isAcceptableRoutePattern(pattern)) {
            counts.rejected++;
          } else if (entry.patterns.size >= MAX_PATTERNS_PER_KIND) {
            counts.truncated = true;
          } else {
            entry.patterns.add(pattern);
            accepted = true;
          }
        }
        if (accepted) {
          for (const { host } of targets) {
            if (host) {
              entry.trustedHosts.add(host);
            }
          }
        }
      }
    },
  };
}

function debugSource(file) {
  if (DEBUG_MODE) {
    console.log(`Reading package routes from ${file}`);
  }
}

/** Read one of the operator's files, unless it belongs to the scanned tree. */
function readOperatorText(run, file) {
  if (!file) {
    return undefined;
  }
  try {
    const path = resolve(file);
    if (run.roots.some((root) => isPathInsideProject(path, root))) {
      return undefined;
    }
    const text = readUserFileText(path, MAX_CONFIG_BYTES);
    if (text !== undefined) {
      recordSensitiveFileRead(path, { label: "registry user configuration" });
      debugSource(path);
    }
    return text;
  } catch {
    return undefined;
  }
}

function listNames(directory) {
  try {
    return readdirSync(directory, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
  } catch {
    return [];
  }
}

function detectOperatorRoutes(run) {
  const { env, home, platform, collector, lookup } = run;
  const read = (...parts) =>
    parts.every(Boolean) ? readOperatorText(run, join(...parts)) : undefined;
  const config = env.XDG_CONFIG_HOME || join(home, ".config");
  const appData =
    platform === "win32"
      ? env.APPDATA || join(home, "AppData", "Roaming")
      : undefined;
  const use = (sourceKind, result) => {
    if (result) {
      collector.trust(sourceKind, result.registries);
      collector.routes(sourceKind, result.routes, false);
    }
  };
  const apply = (sourceKind, reader, text) =>
    text === undefined ? undefined : use(sourceKind, reader(text));

  const prefix =
    env.npm_config_prefix ||
    env.NPM_CONFIG_PREFIX ||
    (appData ? join(appData, "npm") : run.nodePrefix);
  const npmrcFiles = new Set([
    join(home, ".npmrc"),
    env.npm_config_userconfig || env.NPM_CONFIG_USERCONFIG,
    env.npm_config_globalconfig ||
      env.NPM_CONFIG_GLOBALCONFIG ||
      (prefix && join(prefix, "etc", "npmrc")),
  ]);
  for (const file of npmrcFiles) {
    const text = readOperatorText(run, file);
    if (text !== undefined) {
      // The operator may name a registry through a variable of their own.
      const result = readNpmrcRoutes(text);
      const expand = (url) => expandNpmrcVariables(url, lookup);
      use("npmrc-scope", {
        registries: result.registries.map(expand),
        routes: result.routes.map((route) => ({
          ...route,
          registries: route.registries.map(expand),
        })),
      });
    }
  }
  use("npmrc-scope", readNpmEnvRoutes(env));

  apply("yarnrc-scope", readYarnrcYmlRoutes, read(home, ".yarnrc.yml"));
  apply("yarnrc-scope", readYarnrcRoutes, read(home, ".yarnrc"));
  for (const directory of new Set([env.XDG_CONFIG_HOME, home])) {
    apply("bunfig-scope", readBunfigRoutes, read(directory, ".bunfig.toml"));
  }

  const nugetFiles = appData
    ? [join(appData, "NuGet", "NuGet.Config")]
    : [
        join(home, ".nuget", "NuGet", "NuGet.Config"),
        join(config, "NuGet", "NuGet.Config"),
      ];
  for (const file of nugetFiles) {
    const text = readOperatorText(run, file);
    if (text !== undefined) {
      const own = readNugetConfig(text);
      collector.trust("nuget-source-mapping", own.sources.values());
      run.nuget = mergeNugetConfig(run.nuget, own, "user");
    }
  }
  collectNuget(collector, run.nuget);

  const cargoHome = env.CARGO_HOME || join(home, ".cargo");
  for (const name of ["config.toml", "config"]) {
    const text = read(cargoHome, name);
    if (text !== undefined) {
      const result = readCargoConfig(text);
      use("cargo-registry", result);
      run.cargo = new Map([...run.cargo, ...result.named]);
    }
  }

  apply(
    "maven-repository-filter",
    (text) => {
      const result = readMavenRepositories(text);
      run.maven = result.named;
      return result;
    },
    read(home, ".m2", "settings.xml"),
  );

  const gradleHome = env.GRADLE_USER_HOME || join(home, ".gradle");
  const initDirectory = join(gradleHome, "init.d");
  const initScripts = listNames(initDirectory)
    .map((entry) => entry.name)
    .filter((name) => /\.gradle(\.kts)?$/.test(name))
    .slice(0, 50)
    .map((name) => join(initDirectory, name));
  for (const file of [
    join(gradleHome, "init.gradle"),
    join(gradleHome, "init.gradle.kts"),
    ...initScripts,
  ]) {
    apply(
      "gradle-content-filter",
      readGradleRoutes,
      readOperatorText(run, file),
    );
  }

  const uvFiles = [
    env.UV_CONFIG_FILE,
    appData ? join(appData, "uv", "uv.toml") : join(config, "uv", "uv.toml"),
  ];
  for (const file of uvFiles) {
    const text = readOperatorText(run, file);
    if (text !== undefined) {
      const result = readUvConfig(text);
      use("uv-index", result);
      run.uv = new Map([...run.uv, ...result.indexes]);
    }
  }
  const pipFiles = new Set([
    env.PIP_CONFIG_FILE,
    join(home, ".pip", "pip.conf"),
    join(config, "pip", "pip.conf"),
    platform === "darwin"
      ? join(home, "Library", "Application Support", "pip", "pip.conf")
      : undefined,
    appData ? join(appData, "pip", "pip.ini") : undefined,
    appData ? join(home, "pip", "pip.ini") : undefined,
  ]);
  for (const file of pipFiles) {
    apply("uv-index", readPipConfig, readOperatorText(run, file));
  }

  const composerHomes = env.COMPOSER_HOME
    ? [env.COMPOSER_HOME]
    : [
        join(home, ".composer"),
        join(config, "composer"),
        appData && join(appData, "Composer"),
      ];
  for (const directory of composerHomes) {
    apply(
      "composer-repository",
      readComposerRoutes,
      read(directory, "config.json"),
    );
  }

  const bundle = read(home, ".bundle", "config");
  if (bundle !== undefined) {
    collector.trust(
      "gemfile-source",
      Object.entries(yamlMap(bundle))
        .filter(([key]) => key.startsWith("BUNDLE_MIRROR__"))
        .map(([, value]) => String(value)),
    );
  }

  apply(
    "swift-registry",
    readSwiftRegistries,
    read(home, ".swiftpm", "configuration", "registries.json"),
  );

  const goFile = readOperatorText(run, goEnvFilePath(env, home, platform));
  const go = readGoEnvFile(goFile || "");
  // A variable of the environment replaces the one in the file.
  const fileOnly = Object.entries(go.variables).filter(([name]) => !env[name]);
  const goInForce = readGoEnvFile(
    fileOnly.map(([name, value]) => `${name}=${value}`).join("\n"),
  );
  for (const route of goInForce.routes) {
    // `direct` names no registry, so there is no host to trust.
    collector.routes("goprivate", [{ ...route, registries: [""] }], false);
    collector.goGlobs(goInForce.globs);
  }
  collector.trust(
    "goprivate",
    env.GOPROXY
      ? readGoEnvFile(`GOPROXY=${env.GOPROXY}`).registries
      : go.registries,
  );
}

function collectNuget(collector, config) {
  for (const route of nugetRoutes(config)) {
    // A host is the operator's only when the operator's files name both the
    // source and the mapping.
    const fromProject =
      route.fromProject ||
      route.sources.some((source) => source.origin === "project");
    collector.routes("nuget-source-mapping", [route], fromProject);
  }
}

/**
 * The files of one project directory. `inherited` holds what the directories
 * above it configure, and the result is what its sub-directories inherit.
 */
function detectDirectoryRoutes(run, directory, names, inherited) {
  const { collector } = run;
  const next = { ...inherited };
  const read = (name, maxBytes = MAX_CONFIG_BYTES, base = directory) => {
    const { counts } = collector;
    if (counts.files >= MAX_FILES || counts.bytes >= MAX_TOTAL_BYTES) {
      counts.truncated = true;
      return undefined;
    }
    const file = join(base, name);
    const text = readRegularTextFile(file, maxBytes, run.root, run.root);
    if (text !== undefined) {
      counts.files++;
      counts.bytes += text.length;
      debugSource(relative(run.root, file));
    }
    return text;
  };
  const apply = (name, sourceKind, reader, maxBytes) => {
    if (!names.files.has(name)) {
      return undefined;
    }
    const text = read(name, maxBytes);
    if (text === undefined) {
      return undefined;
    }
    const result = reader(text);
    collector.routes(sourceKind, result.routes, true);
    return result;
  };

  apply(".npmrc", "npmrc-scope", readNpmrcRoutes);
  apply("pnpm-workspace.yaml", "npmrc-scope", readPnpmWorkspaceRoutes);
  apply(".yarnrc.yml", "yarnrc-scope", readYarnrcYmlRoutes);
  apply(".yarnrc", "yarnrc-scope", readYarnrcRoutes);
  apply("bunfig.toml", "bunfig-scope", readBunfigRoutes);
  apply(".bunfig.toml", "bunfig-scope", readBunfigRoutes);

  const nugetName = [...names.files].find(
    (name) => name.toLowerCase() === "nuget.config",
  );
  const nugetText = nugetName ? read(nugetName) : undefined;
  if (nugetText !== undefined) {
    next.nuget = mergeNugetConfig(
      inherited.nuget,
      readNugetConfig(nugetText),
      "project",
    );
    collectNuget(collector, next.nuget);
  }

  if (names.directories.has(".cargo")) {
    for (const name of ["config.toml", "config"]) {
      const text = read(join(".cargo", name));
      if (text !== undefined) {
        next.cargo = new Map([...next.cargo, ...readCargoConfig(text).named]);
      }
    }
  }
  apply("Cargo.toml", "cargo-registry", (text) =>
    readCargoManifestRoutes(text, next.cargo),
  );
  apply("Cargo.lock", "cargo-registry", readCargoLockRoutes, MAX_LOCK_BYTES);

  if (names.files.has("uv.toml")) {
    const text = read("uv.toml");
    if (text !== undefined) {
      next.uv = new Map([...next.uv, ...readUvConfig(text).indexes]);
    }
  }
  if (names.files.has("pyproject.toml")) {
    const text = read("pyproject.toml");
    if (text !== undefined) {
      const result = readPyprojectRoutes(text, { indexes: next.uv });
      next.uv = result.indexes;
      for (const route of result.routes) {
        collector.routes(
          { uv: "uv-index", poetry: "poetry-source", pdm: "pdm-source" }[
            route.tool
          ],
          [route],
          true,
        );
      }
    }
  }
  apply("Pipfile", "pipfile-index", readPipfileRoutes);
  apply("composer.json", "composer-repository", readComposerRoutes);

  const gemfile = apply("Gemfile", "gemfile-source", readGemfileRoutes);
  apply(
    "Gemfile.lock",
    "gemfile-source",
    (text) =>
      readGemfileLockRoutes(text, { defaults: gemfile?.defaults || [] }),
    MAX_LOCK_BYTES,
  );
  apply("Podfile", "cocoapods-source", readPodfileRoutes);

  if (names.directories.has(".swiftpm")) {
    const text = read(join(".swiftpm", "configuration", "registries.json"));
    if (text !== undefined) {
      collector.routes(
        "swift-registry",
        readSwiftRegistries(text).routes,
        true,
      );
    }
  }

  for (const name of [
    "settings.gradle",
    "settings.gradle.kts",
    "build.gradle",
    "build.gradle.kts",
  ]) {
    apply(name, "gradle-content-filter", readGradleRoutes);
  }

  if (names.files.has("pom.xml")) {
    const text = read("pom.xml");
    if (text !== undefined) {
      next.maven = new Map([
        ...next.maven,
        ...readMavenRepositories(text).named,
      ]);
    }
  }
  if (names.directories.has(".mvn")) {
    detectMavenFilters(run, join(directory, ".mvn"), next.maven, read);
  }
  return next;
}

/**
 * A group listed for a private repository and left out of Central's own filter
 * is asked for only there. Without a filter file for Central, Maven still asks
 * Central for every group.
 */
function detectMavenFilters(run, mvnDirectory, repositories, read) {
  // Only a real directory is listed, never one a link leads to.
  if (
    !listNames(mvnDirectory).some(
      (entry) => entry.name === "rrf" && entry.isDirectory(),
    )
  ) {
    return;
  }
  const directory = join(mvnDirectory, "rrf");
  const filters = new Map();
  for (const entry of listNames(directory).slice(0, 50)) {
    const match = /^groupId-(.+)\.txt$/.exec(entry.name);
    if (match && entry.isFile()) {
      const text = read(entry.name, MAX_CONFIG_BYTES, directory);
      if (text !== undefined) {
        filters.set(match[1], new Set(readMavenGroupFilter(text)));
      }
    }
  }
  const central = filters.get("central");
  if (!central) {
    return;
  }
  for (const [id, groups] of filters) {
    const url = repositories.get(id);
    if (id === "central" || !url) {
      continue;
    }
    run.collector.routes(
      "maven-repository-filter",
      [
        {
          patterns: [...groups]
            .filter((group) => !central.has(group))
            .map((group) => `pkg:maven/${group}/`),
          registries: [url],
        },
      ],
      true,
    );
  }
}

/** Walk the scan root, shallow directories first, never through a link. */
function detectProjectRoutes(run) {
  const queue = [
    {
      directory: run.root,
      depth: 0,
      inherited: {
        nuget: run.nuget,
        cargo: run.cargo,
        uv: run.uv,
        maven: run.maven,
      },
    },
  ];
  for (let index = 0; index < queue.length; index++) {
    const { directory, depth, inherited } = queue[index];
    const names = { files: new Set(), directories: new Set() };
    const children = [];
    for (const entry of listNames(directory)) {
      if (entry.isFile()) {
        names.files.add(entry.name);
      } else if (entry.isDirectory()) {
        names.directories.add(entry.name);
        if (
          !SKIPPED_DIRECTORIES.has(entry.name) &&
          !entry.name.startsWith(".")
        ) {
          children.push(entry.name);
        }
      }
    }
    let next = inherited;
    try {
      next = detectDirectoryRoutes(run, directory, names, inherited);
    } catch {
      // A file that cannot be followed adds nothing.
    }
    for (const name of children) {
      if (depth >= MAX_DEPTH || queue.length >= MAX_DIRECTORIES) {
        run.collector.counts.truncated = true;
        break;
      }
      queue.push({
        directory: join(directory, name),
        depth: depth + 1,
        inherited: next,
      });
    }
  }
}

function defaultEnvironment() {
  const env = {};
  for (const name of Object.keys(process.env)) {
    if (
      /^(p?npm_config_|HOME$|USERPROFILE$|APPDATA$|XDG_CONFIG_HOME$|CARGO_HOME$|GRADLE_USER_HOME$|UV_CONFIG_FILE$|PIP_CONFIG_FILE$|COMPOSER_HOME$|GOENV$|GOPRIVATE$|GONOPROXY$|GONOSUMDB$|GOPROXY$)/i.test(
        name,
      )
    ) {
      env[name] = readEnvironmentVariable(name);
    }
  }
  return env;
}

/**
 * Read the package managers' configuration of a scan root and of the operator,
 * and add the names that are routed only to non-public registries to the
 * policy.
 *
 * Call it once per scan root, inside the policy of the run, before the first
 * lookup and the first package tool: at the start of `createBom`, so that the
 * server, cdx-audit, evinse and the REPL get it too. It does nothing when
 * `policy.detect` is false.
 *
 * Operator files may name registries that are told about internal names, a
 * mirror of everything included. Hosts from project files are passed with
 * `fromProject: true`, which the policy does not trust in secure or server
 * mode. Files above the scan root are not read.
 *
 * @param {Object} [input]
 * @param {string|string[]} [input.projectPath] Scan root or roots; a path that
 *   is not a directory has no project files
 * @param {Object} [input.policy] The policy of the run
 * @param {Object} [input.env] Environment variables of the operator
 * @param {string} [input.homeDir] The operator's home directory
 * @param {string} [input.nodePrefix] Where npm's global `etc/npmrc` is
 * @param {string} [input.platform] `process.platform`
 * @returns {{sourceKinds: Object<string, number>, rejected: number,
 *   truncated: boolean}|undefined} Counts, or undefined when detection is off
 */
export function detectInternalRoutes({
  projectPath,
  policy = currentPackagePolicy(),
  env,
  homeDir,
  nodePrefix = dirname(dirname(process.execPath)),
  platform = process.platform,
} = {}) {
  if (!policy.detect) {
    return undefined;
  }
  const collector = createCollector();
  const environment = env || defaultEnvironment();
  const operator = {
    env: environment,
    lookup: env ? (name) => env[name] : (name) => readEnvironmentVariable(name),
    home: homeDir || environment.HOME || environment.USERPROFILE || homedir(),
    platform,
    nodePrefix,
    collector,
    nuget: { sources: new Map(), mapping: new Map() },
    cargo: new Map(),
    uv: new Map(),
    maven: new Map(),
  };
  const roots = [];
  for (const projectRoot of asArray(projectPath).filter(Boolean)) {
    try {
      if (statSync(projectRoot).isDirectory()) {
        roots.push(resolve(String(projectRoot)));
      }
    } catch {
      // A path that cannot be read has no project files.
    }
  }
  // An operator file inside a scanned tree is the project's.
  operator.roots = roots;
  try {
    detectOperatorRoutes(operator);
  } catch {
    // What was read stays.
  }
  for (const root of roots) {
    detectProjectRoutes({ ...operator, root });
  }
  const sourceKinds = {};
  for (const {
    sourceKind,
    fromProject,
    patterns,
    trustedHosts,
    goGlobs,
  } of collector.kinds.values()) {
    if (patterns.size || trustedHosts.size) {
      policy.addDetected([...patterns], sourceKind, {
        trustedHosts: [...trustedHosts],
        fromProject,
        ...(goGlobs.size ? { goGlobs: [...goGlobs] } : {}),
      });
    }
    if (patterns.size) {
      sourceKinds[sourceKind] = (sourceKinds[sourceKind] || 0) + patterns.size;
    }
  }
  const { rejected, truncated } = collector.counts;
  return { sourceKinds, rejected, truncated };
}
