/**
 * Pre-flight checks of the JavaScript package managers. Each reads the
 * configuration its tool would use for this invocation and shows that internal
 * names go only to trusted registries.
 *
 * npm registries are chosen by scope. An internal scope needs its own registry,
 * or the default one, to be trusted. An unscoped internal name needs the
 * default registry to be trusted. Lockfiles and manifests may also name a
 * download URL directly.
 */

import { dirname, join, relative, resolve, sep } from "node:path";
import process from "node:process";

import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import { parse as parseYaml } from "../../core/yaml.js";
import {
  decodeNpmrcKey,
  expandNpmrcVariables,
  parseNpmrc,
} from "../../parsers/npmrc.js";
import { isKnownPnpmLockVersion } from "../pnpmLock.js";
import {
  ancestors,
  asPreflight,
  checkDirectReference,
  childEnvironment,
  envValue,
  findExecutable,
  findFiles,
  findUp,
  flagValue,
  homeDirectory,
  isTrusted,
  passed,
  pathExists,
  pinned,
  readFlags,
  readJson,
  readText,
  readToml,
  readYaml,
  requireTrusted,
  shellChanges,
  unverified,
  xdgConfigHome,
} from "./shared-js-python.js";

/** A port nothing listens on, on this machine. */
const NOWHERE = "http://127.0.0.1:9/";

/** What an npm registry must satisfy for the patterns of this run. */
function npmNeeds(policy) {
  const scopes = new Set();
  const prefixes = [];
  let needDefault = false;
  for (const { scope, literalPrefix } of policy.internalPatternsFor("npm")) {
    if (scope) {
      scopes.add(scope);
    } else {
      // Also the scopes a pattern without one can match.
      needDefault = true;
      prefixes.push(
        literalPrefix.startsWith("@") ? literalPrefix : `@${literalPrefix}`,
      );
    }
  }
  return { scopes, prefixes, needDefault };
}

/**
 * Check the registries an install would use.
 *
 * @param {Object} policy The run's package policy
 * @param {Object} routes
 * @param {string|undefined} routes.fallback Default registry
 * @param {Map<string, string>} routes.scoped Registry of each configured
 *   scope, keyed by the scope in lower case with its `@`
 * @returns {void}
 */
function checkRoutes(policy, { fallback, scoped }) {
  const { scopes, prefixes, needDefault } = npmNeeds(policy);
  if (needDefault) {
    requireTrusted(policy, fallback, "the default npm registry");
  }
  for (const scope of scopes) {
    requireTrusted(
      policy,
      scoped.get(scope) ?? fallback,
      "the registry of an internal scope",
    );
  }
  for (const [scope, url] of scoped) {
    if (prefixes.some((prefix) => scope.startsWith(prefix))) {
      requireTrusted(policy, url, "the registry of an internal scope");
    }
  }
}

/** Whether a segment list matches a workspace glob. */
function matchesGlob(pattern, segments) {
  if (!pattern.length) {
    return !segments.length;
  }
  const [head, ...rest] = pattern;
  if (head === "**") {
    return (
      matchesGlob(rest, segments) ||
      (segments.length > 0 && matchesGlob(pattern, segments.slice(1)))
    );
  }
  if (!segments.length) {
    return false;
  }
  const parts = head.split("*");
  const [segment] = segments;
  const matches =
    parts.length === 1
      ? head === segment
      : segment.startsWith(parts[0]) && segment.endsWith(parts.at(-1));
  return matches && matchesGlob(rest, segments.slice(1));
}

/**
 * The directory whose files configure a package: the workspace root above it
 * that lists it, or else the package directory.
 */
function projectDirectory(start) {
  const own = findUp(start, ["package.json", "node_modules"]) || resolve(start);
  for (const dir of ancestors(own).slice(1)) {
    const manifest = readJson(join(dir, "package.json"));
    const listed = manifest?.workspaces?.packages ?? manifest?.workspaces;
    if (Array.isArray(listed)) {
      const path = relative(dir, own).split(sep);
      const matching = listed.filter((glob) =>
        matchesGlob(
          String(glob)
            .replace(/^!/, "")
            .replace(/^\.\/|\/$/g, "")
            .split("/"),
          path,
        ),
      );
      if (matching.some((glob) => !String(glob).startsWith("!"))) {
        return dir;
      }
    }
  }
  return own;
}

/** Read an .npmrc as npm does, with variables expanded. */
function readNpmrc(path, env) {
  const text = readText(path);
  const config = new Map();
  if (text === undefined) {
    return config;
  }
  // npm puts the keys after a section header into the section, where they set
  // nothing, so a file with one reads differently from what it says.
  if (text.split(/[\r\n]+/).some((line) => /^\[[^\]]*\]\s*$/.test(line))) {
    unverified("an .npmrc file has a section");
  }
  const expand = (value) =>
    expandNpmrcVariables(String(value), (name) => env[name]);
  for (const [key, value] of Object.entries(parseNpmrc(text))) {
    if (decodeNpmrcKey(key, env).undecodable) {
      unverified("an .npmrc file has a setting that cannot be read");
    }
    config.set(
      expand(key),
      expand(Array.isArray(value) ? value.at(-1) : value),
    );
  }
  return config;
}

/** `npm_config_*` variables, or those of another prefix, by setting name. */
function environmentConfig(env, prefix) {
  const config = new Map();
  for (const [name, value] of Object.entries(env)) {
    if (!name.toLowerCase().startsWith(prefix) || !value) {
      continue;
    }
    let key = name.slice(prefix.length);
    if (!key.startsWith("//")) {
      key = key.replace(/(?!^)_/g, "-").toLowerCase();
    }
    config.set(key, value);
  }
  return config;
}

/** The first of several configuration layers that sets a key. */
function lookup(layers, key) {
  return layers.find((layer) => layer.has(key))?.get(key);
}

/** The scope registries that layers configure, the earlier layer winning. */
function scopeRegistries(layers) {
  const scoped = new Map();
  for (const layer of layers) {
    for (const [key, value] of layer) {
      if (key.startsWith("@") && key.endsWith(":registry")) {
        const scope = key.slice(0, -":registry".length).toLowerCase();
        if (!scoped.has(scope)) {
          scoped.set(scope, value);
        }
      }
    }
  }
  return scoped;
}

const NPM_KEYS_THAT_ROUTE = [
  "audit",
  "audit-registry",
  "globalconfig",
  "https-proxy",
  "location",
  "prefix",
  "proxy",
  "registry",
  "replace-registry-host",
  "userconfig",
];

const NPM_VALUE_FLAGS = new Set([...NPM_KEYS_THAT_ROUTE, "workspace"]);

/** The flags of an npm command, as a configuration layer. */
function npmFlags(args) {
  const { flags, words } = readFlags(args, {
    takesValue: (name) =>
      (NPM_VALUE_FLAGS.has(name) && name !== "audit") ||
      name.endsWith(":registry"),
    short: { "-C": "prefix", "-g": "global" },
  });
  const config = new Map();
  for (const [name, values] of flags) {
    const value = values.at(-1);
    const negated = name.startsWith("no-");
    const key = negated ? name.slice(3) : name;
    // npm accepts any unambiguous shortening of a flag.
    if (
      key.length > 1 &&
      !NPM_KEYS_THAT_ROUTE.includes(key) &&
      key !== "global" &&
      NPM_KEYS_THAT_ROUTE.some((full) => full.startsWith(key))
    ) {
      unverified("a shortened npm flag cannot be followed");
    }
    config.set(key, negated ? "false" : value);
  }
  return { config, words };
}

/** Where npm's own and global configuration files are. */
function npmInstallationFiles(env, prefix) {
  const node = findExecutable(env, "node");
  const windows = process.platform === "win32";
  const nodePrefix = node
    ? windows
      ? dirname(node)
      : dirname(dirname(node))
    : undefined;
  const builtin = nodePrefix
    ? join(
        nodePrefix,
        ...(windows ? [] : ["lib"]),
        "node_modules",
        "npm",
        "npmrc",
      )
    : undefined;
  return {
    builtin,
    global: (config) => {
      const root = prefix ?? config?.get("prefix") ?? nodePrefix;
      return root ? join(root, "etc", "npmrc") : undefined;
    },
  };
}

/** The effective npm configuration of an invocation, in order of precedence. */
function npmConfiguration(context) {
  const env = childEnvironment(context);
  const { config: cli, words } = npmFlags(context.toolArgs);
  const environment = environmentConfig(env, "npm_config_");
  const given = [cli, environment];
  const start = resolve(context.cwd, lookup(given, "prefix") || ".");
  const root = projectDirectory(start);
  const isGlobal =
    lookup(given, "global") === "true" ||
    lookup(given, "location") === "global";
  const project = isGlobal ? new Map() : readNpmrc(join(root, ".npmrc"), env);
  const userFile =
    lookup([cli, environment, project], "userconfig") ||
    join(homeDirectory(env), ".npmrc");
  const user = readNpmrc(resolve(context.cwd, userFile), env);
  const installation = npmInstallationFiles(env, lookup(given, "prefix"));
  const builtin = installation.builtin
    ? readNpmrc(installation.builtin, env)
    : new Map();
  const globalFile =
    lookup([cli, environment, project, user, builtin], "globalconfig") ||
    installation.global(
      new Map([["prefix", lookup([user, builtin], "prefix")].filter((e) => e)]),
    );
  const global = globalFile ? readNpmrc(globalFile, env) : new Map();
  return {
    env,
    root,
    words,
    layers: [cli, environment, project, user, global, builtin],
    cli,
    environment,
    project,
  };
}

/** Every spelling of a proxy setting that some package manager reads. */
const PROXY_KEYS = [
  "proxy",
  "http-proxy",
  "https-proxy",
  "httpProxy",
  "httpsProxy",
];

/** A proxy the project names would see the requests sent through it. */
function checkProjectProxy(policy, config, above) {
  for (const key of PROXY_KEYS) {
    const value = config.get(key);
    if (
      value &&
      !["null", "false"].includes(value) &&
      !above.some((layer) => layer.has(key)) &&
      !isTrusted(policy, value)
    ) {
      unverified("the project configures a proxy that is not trusted");
    }
  }
}

const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
  "overrides",
  "resolutions",
];

/** A package name split into namespace and name. */
function splitName(text) {
  const at = text.startsWith("@") ? text.indexOf("/") : -1;
  return at < 0
    ? { namespace: "", name: text }
    : { namespace: text.slice(0, at), name: text.slice(at + 1) };
}

const FORGE_PROTOCOLS = {
  bitbucket: "https://bitbucket.org/",
  github: "https://github.com/",
  gitlab: "https://gitlab.com/",
  gist: "https://gist.github.com/",
};

/** Check one dependency specifier of a manifest. */
function checkSpecifier(policy, key, specifier, scoped) {
  const name = splitName(key);
  const spec = specifier.trim();
  const colon = spec.indexOf(":");
  const protocol = colon > 0 ? spec.slice(0, colon).toLowerCase() : "";
  if (["file", "link", "portal", "workspace", "patch"].includes(protocol)) {
    return;
  }
  // `user@host:path` is a git location to npm.
  const scp = /^([\w.-]+@[\w.-]+):(.*)$/.exec(spec);
  if (scp) {
    checkDirectReference(
      policy,
      "npm",
      name,
      `ssh://${scp[1]}/${scp[2].split("#")[0]}`,
    );
    return;
  }
  if (protocol === "npm" || protocol === "catalog") {
    return;
  }
  if (protocol === "jsr") {
    if (policy.isInternal({ type: "jsr", ...name })) {
      requireTrusted(
        policy,
        scoped.get("@jsr"),
        "the registry of JSR dependencies",
      );
    }
    return;
  }
  if (FORGE_PROTOCOLS[protocol]) {
    checkDirectReference(
      policy,
      "npm",
      name,
      `${FORGE_PROTOCOLS[protocol]}${spec.slice(colon + 1).split("#")[0]}`,
    );
    return;
  }
  if (spec.includes("://")) {
    checkDirectReference(policy, "npm", name, spec.split("#")[0]);
    return;
  }
  if (protocol) {
    // A named registry or a protocol of a plugin.
    if (policy.isInternal({ type: "npm", ...name })) {
      unverified("an internal dependency uses a protocol that is not followed");
    }
    return;
  }
  const path = spec.split("#")[0];
  if (/^[\w-][\w.-]*\/[\w.-]+$/.test(path)) {
    checkDirectReference(policy, "npm", name, `https://github.com/${path}`);
  }
}

/**
 * The package a key names. An override may select it through its parents, as
 * in `a>b` or `a/**\/b`, and with a version.
 */
function selectedName(key) {
  const last = key.split(">").at(-1).trim();
  const match = /(?:@[^/@]+\/)?[^/]+$/.exec(last);
  return descriptorName(match ? match[0] : last);
}

/** The places of a manifest or settings file that name what to fetch. */
function declaredDependencies(document) {
  return [
    ...DEPENDENCY_FIELDS.map((field) => document?.[field]),
    document?.catalog,
    document?.catalogs,
    document?.packageExtensions,
    document?.pnpm?.overrides,
    document?.pnpm?.packageExtensions,
    document?.workspaces?.catalog,
    document?.workspaces?.catalogs,
    // rush's common/config/rush/pnpm-config.json
    document?.globalOverrides,
    document?.globalPackageExtensions,
    document?.globalCatalogs,
  ];
}

/**
 * Check the references every manifest of a project makes directly, including
 * those of local packages outside it and of catalogs and overrides.
 */
function checkManifests(policy, root, scoped, documents = []) {
  const files = findFiles(root, "package.json");
  const seen = new Set(files);
  let base = root;
  const visit = (key, value) => {
    if (typeof value === "string") {
      const [, afterProtocol, path] =
        /^(?:(?:file|link|portal):(.*)|((?:\.\.?)?\/.*|\.\.?))$/.exec(
          value.trim(),
        ) || [];
      const local = afterProtocol ?? path;
      if (local !== undefined) {
        const manifest = join(resolve(base, local), "package.json");
        if (!seen.has(manifest) && pathExists(manifest)) {
          seen.add(manifest);
          files.push(manifest);
        }
        return;
      }
      checkSpecifier(policy, selectedName(key), value, scoped);
    } else if (value && typeof value === "object") {
      for (const [name, nested] of Object.entries(value)) {
        visit(name === "." ? key : name, nested);
      }
    }
  };
  const check = (document) => {
    for (const dependencies of declaredDependencies(document)) {
      for (const [name, value] of Object.entries(dependencies || {})) {
        visit(name, value);
      }
    }
  };
  check(readYaml(join(root, "pnpm-workspace.yaml")));
  check(readYaml(join(root, ".yarnrc.yml")));
  documents.forEach(check);
  // The list grows while it is read.
  for (const file of files) {
    let manifest;
    try {
      manifest = JSON.parse(readText(file) ?? "{}");
    } catch {
      // A manifest that does not parse, such as a fixture, installs nothing.
      if (dirname(file) === root) {
        unverified("a package.json cannot be parsed");
      }
      continue;
    }
    base = dirname(file);
    check(manifest);
  }
}

function packageLockEntries(path) {
  const lock = readJson(path);
  const entries = [];
  for (const [location, entry] of Object.entries(lock?.packages || {})) {
    const at = location.lastIndexOf("node_modules/");
    const name =
      entry?.name ||
      (at < 0 ? "" : location.slice(at + "node_modules/".length));
    if (name && entry?.resolved) {
      entries.push({ name, url: entry.resolved });
    }
  }
  const visit = (dependencies) => {
    for (const [name, entry] of Object.entries(dependencies || {})) {
      if (entry?.resolved) {
        entries.push({ name, url: entry.resolved });
      }
      visit(entry?.dependencies);
    }
  };
  visit(lock?.dependencies);
  return entries;
}

/** The name in a `name@range` descriptor. */
function descriptorName(descriptor) {
  const at = descriptor.indexOf("@", 1);
  return at < 0 ? descriptor : descriptor.slice(0, at);
}

function yarnLockEntries(path) {
  const text = readText(path);
  if (text === undefined) {
    return [];
  }
  if (text.includes("\n__metadata:")) {
    return Object.values(readYaml(path)).flatMap((entry) => {
      const resolution = String(entry?.resolution || "");
      const archive = resolution.split("__archiveUrl=")[1];
      const protocol = resolution.indexOf("@http");
      const url = archive
        ? decodeURIComponent(archive.split("&")[0])
        : protocol > 0
          ? resolution.slice(protocol + 1)
          : undefined;
      return url ? [{ name: descriptorName(resolution), url }] : [];
    });
  }
  const entries = [];
  let name;
  for (const line of text.split("\n")) {
    if (line && !line.startsWith(" ") && !line.startsWith("#")) {
      name = descriptorName(line.split(",")[0].replace(/["']|:\s*$/g, ""));
    } else if (name && line.trimStart().startsWith("resolved ")) {
      entries.push({
        name,
        url: line.trim().slice("resolved ".length).replace(/"/g, ""),
      });
    }
  }
  return entries;
}

/**
 * The URLs a package of a pnpm lockfile is fetched from. A tarball, a git
 * repository and a prebuilt binary are recorded under a field each, a binary
 * for several platforms has a resolution per platform, and the key of a
 * package that no registry serves holds its URL too.
 */
function pnpmPackageUrls(key, resolution) {
  const repo = String(resolution?.repo ?? "");
  // git also takes `user@host:path`
  const scp = /^(?:[\w.-]+@)?[\w.-]{2,}:(?!\/\/)/.test(repo);
  return [
    key.includes("://") ? key.slice(key.indexOf("@", 1) + 1) : undefined,
    resolution?.tarball,
    resolution?.url,
    scp ? `ssh://${repo.replace(":", "/")}` : repo,
    ...(Array.isArray(resolution?.variants) ? resolution.variants : []).flatMap(
      (variant) => pnpmPackageUrls("", variant?.resolution),
    ),
  ].flatMap((url) => (url ? [String(url).trim()] : []));
}

function pnpmLockEntries(path) {
  const text = readText(path);
  if (text === undefined) {
    return [];
  }
  let documents;
  try {
    // pnpm 11 and later may write two documents.
    documents = text.split(/^---$/m).map((part) => parseYaml(part));
  } catch {
    unverified("a lockfile cannot be parsed");
  }
  if (
    documents.some(
      (lock) =>
        !isKnownPnpmLockVersion(Number.parseFloat(lock?.lockfileVersion)),
    )
  ) {
    unverified("a lockfile has a format that is not known");
  }
  return documents.flatMap((lock) =>
    Object.entries(lock?.packages || {}).flatMap(([lockKey, entry]) => {
      const key = lockKey.replace(/^\//, "");
      const names = new Set([
        descriptorName(key),
        // Lockfiles before version 6 write `/@scope/name/1.0.0`
        key
          .split("/")
          .slice(0, key.startsWith("@") ? 2 : 1)
          .join("/"),
        // and those before version 9 key a tarball by its URL alone
        String(entry?.name ?? ""),
      ]);
      return pnpmPackageUrls(key, entry?.resolution).flatMap((url) =>
        [...names].map((name) => ({ name, url })),
      );
    }),
  );
}

function bunLockEntries(path) {
  const text = readText(path);
  if (text === undefined) {
    return [];
  }
  let lock;
  try {
    // bun.lock is JSON with trailing commas.
    lock = JSON.parse(text.replace(/,(\s*[}\]])/g, "$1"));
  } catch {
    unverified("a lockfile cannot be parsed");
  }
  return Object.values(lock?.packages || {}).flatMap((entry) =>
    Array.isArray(entry) && String(entry[1]).includes("://")
      ? [{ name: descriptorName(entry[0]), url: entry[1] }]
      : [],
  );
}

const LOCKFILES = {
  "package-lock.json": packageLockEntries,
  "npm-shrinkwrap.json": packageLockEntries,
  "node_modules/.package-lock.json": packageLockEntries,
  "yarn.lock": yarnLockEntries,
  "pnpm-lock.yaml": pnpmLockEntries,
  "bun.lock": bunLockEntries,
};

/**
 * Check that no internal package of a lockfile is downloaded from an untrusted
 * URL.
 *
 * @param {Object} policy The run's package policy
 * @param {string[]} dirs Directories that may hold a lockfile
 * @param {(url: string) => string} [rewrite] What the tool fetches in place
 *   of a recorded URL
 * @returns {void}
 */
function checkLockfiles(policy, dirs, rewrite = (url) => url) {
  for (const dir of new Set(dirs)) {
    for (const [file, entriesOf] of Object.entries(LOCKFILES)) {
      for (const { name, url } of entriesOf(join(dir, file))) {
        if (
          /^(https?|git|ssh|git\+\w+):\/\//i.test(url) &&
          policy.isInternal({ type: "npm", ...splitName(name) }) &&
          !isTrusted(policy, rewrite(url.split("#")[0]))
        ) {
          unverified("a lockfile downloads an internal package elsewhere");
        }
      }
    }
  }
}

/** Commands that run whatever a project's scripts say. */
const SCRIPT_COMMANDS = new Set([
  "restart",
  "run",
  "run-script",
  "start",
  "stop",
  "test",
]);

function refuseScripts(words) {
  if (SCRIPT_COMMANDS.has(words[0])) {
    unverified("it runs the scripts of the project");
  }
}

/** npm and npx. */
function checkNpm(context) {
  const shell = shellChanges(context);
  const config = npmConfiguration(context);
  const { env, root, words, layers, cli, environment, project } = config;
  const { policy } = context;
  if (context.tool === "npm") {
    refuseScripts(words);
  }
  checkProjectProxy(policy, project, [cli, environment]);
  const fallback = lookup(layers, "registry");
  const scoped = scopeRegistries(layers);
  checkRoutes(policy, { fallback, scoped });
  checkManifests(policy, root, scoped);
  for (const word of words.slice(1)) {
    if (word.includes("://")) {
      checkDirectReference(policy, "npm", undefined, word);
    }
  }
  const replace = lookup(layers, "replace-registry-host") || "npmjs";
  checkLockfiles(policy, [root], (url) => {
    let host;
    try {
      host = new URL(url).hostname;
    } catch {
      return url;
    }
    const replaced =
      replace === "always" ||
      replace === host ||
      (replace === "npmjs" && host === "registry.npmjs.org");
    return replaced && fallback ? fallback : url;
  });
  // The audit sends every name in the tree to one registry.
  const auditTrusted = isTrusted(
    policy,
    lookup(layers, "audit-registry") ?? fallback,
  );
  if (words[0] === "audit") {
    if (!auditTrusted) {
      unverified("an audit would send every name to an untrusted registry");
    }
    return passed({}, shell);
  }
  if (auditTrusted) {
    return passed({}, shell);
  }
  if (cli.has("audit") && cli.get("audit") !== "false") {
    unverified("a flag turns the npm audit on");
  }
  return passed(
    {
      ...pinned(env, "npm_config_audit", "false"),
      ...pinned(env, "npm_config_fund", "false"),
      ...pinned(env, "npm_config_update_notifier", "false"),
    },
    shell,
  );
}

/** The directory of pnpm's own configuration files. */
function pnpmConfigDirectories(env) {
  const home = homeDirectory(env);
  return [
    join(xdgConfigHome(env), "pnpm"),
    join(home, "Library", "Preferences", "pnpm"),
    ...(envValue(env, "LOCALAPPDATA")
      ? [join(envValue(env, "LOCALAPPDATA"), "pnpm", "config")]
      : []),
  ];
}

/** Registry settings of a pnpm YAML configuration, by npm key name. */
function pnpmYamlConfig(path, env) {
  const document = readYaml(path);
  const config = new Map();
  const expand = (value) =>
    expandNpmrcVariables(String(value), (name) => env[name]);
  if (document?.registry) {
    config.set("registry", expand(document.registry));
  }
  const route = (scope, url) =>
    config.set(
      scope === "default" || scope === "@" ? "registry" : `${scope}:registry`,
      expand(url),
    );
  for (const [key, value] of Object.entries(document?.registries || {})) {
    // Either scope to URL, or URL to what is known of that registry.
    if (value && typeof value === "object") {
      for (const scope of value.scopes || []) {
        route(String(scope), key);
      }
    } else {
      route(key, value);
    }
  }
  for (const key of PROXY_KEYS) {
    if (document?.[key]) {
      config.set(key, expand(document[key]));
    }
  }
  return { config, document };
}

/**
 * pnpm and pnpx, and the pnpm that rush runs.
 *
 * pnpm releases disagree about which variables and files they read, so every
 * registry any of them sets must be trusted, and the default is set in the
 * environment in both spellings.
 */
function checkPnpmRoutes(context, { root, npmrcDirs }) {
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags } = readFlags(context.toolArgs, {
    takesValue: (name) =>
      name === "dir" || name === "registry" || name.endsWith("registry"),
    short: { "-C": "dir" },
  });
  const cli = new Map();
  for (const [name, values] of flags) {
    cli.set(name.replace(/^config\./, ""), values.at(-1));
  }
  const project = npmrcDirs.map((dir) => readNpmrc(join(dir, ".npmrc"), env));
  const configDirs = pnpmConfigDirectories(env);
  const user = [
    envValue(env, "npm_config_userconfig") ||
      join(homeDirectory(env), ".npmrc"),
    ...configDirs.flatMap((dir) => [join(dir, "auth.ini"), join(dir, "rc")]),
  ].map((path) => readNpmrc(resolve(context.cwd, path), env));
  const workspace = pnpmYamlConfig(join(root, "pnpm-workspace.yaml"), env);
  const others = [
    environmentConfig(env, "pnpm_config_"),
    workspace.config,
    ...configDirs.map(
      (dir) => pnpmYamlConfig(join(dir, "config.yaml"), env).config,
    ),
    environmentConfig(env, "npm_config_"),
  ];
  const operator = [
    cli,
    environmentConfig(env, "pnpm_config_"),
    environmentConfig(env, "npm_config_"),
  ];
  for (const layer of [...project, workspace.config]) {
    checkProjectProxy(policy, layer, operator);
  }
  const npmrc = [...project, ...user];
  const relevant = npmNeeds(policy);
  for (const layer of others) {
    for (const [key, url] of layer) {
      const scope = key.endsWith(":registry")
        ? key.slice(0, -":registry".length).toLowerCase()
        : undefined;
      const applies = scope
        ? (relevant.scopes.has(scope) ||
            relevant.prefixes.some((prefix) => scope.startsWith(prefix))) &&
          !cli.has(key)
        : key === "registry" && relevant.needDefault && !cli.has("registry");
      if (applies) {
        requireTrusted(policy, url, "a configured npm registry");
      }
    }
  }
  const fallback =
    cli.get("registry") ??
    lookup(others, "registry") ??
    lookup(npmrc, "registry");
  const scoped = scopeRegistries([cli, ...npmrc]);
  checkRoutes(policy, { fallback, scoped });
  return { env, cli, fallback, scoped, others, workspace, project };
}

function checkPnpm(context) {
  const shell = shellChanges(context);
  const { policy } = context;
  const { flags, words } = readFlags(context.toolArgs, {
    takesValue: (name) => name === "dir" || name === "registry",
    short: { "-C": "dir" },
  });
  refuseScripts(words);
  const start = resolve(context.cwd, flagValue(flags, "dir") || ".");
  const packageRoot = projectDirectory(start);
  const workspaceRoot = findUp(start, ["pnpm-workspace.yaml"]);
  const root = workspaceRoot || packageRoot;
  const routes = checkPnpmRoutes(context, {
    root,
    npmrcDirs: [...new Set([packageRoot, root])],
  });
  const { env, cli, fallback, scoped, others, workspace } = routes;
  const hookSettings = [workspace.config, ...routes.project];
  const hooksIgnored =
    flags.has("ignore-pnpmfile") ||
    envValue(env, "pnpm_config_ignore_pnpmfile");
  if (
    !hooksIgnored &&
    (workspace.document?.pnpmfile ||
      workspace.document?.configDependencies ||
      flags.has("pnpmfile") ||
      flags.has("global-pnpmfile") ||
      hookSettings.some(
        (layer) => layer.has("pnpmfile") || layer.has("global-pnpmfile"),
      ) ||
      [".pnpmfile.cjs", ".pnpmfile.mjs"].some((name) =>
        pathExists(join(root, name)),
      ))
  ) {
    unverified("a pnpmfile of the project can change what is installed");
  }
  checkManifests(policy, root, scoped);
  checkLockfiles(policy, [packageRoot, root]);
  if (words[0] === "audit") {
    requireTrusted(policy, fallback, "the registry an audit would use");
    return passed({}, shell);
  }
  // Releases differ in the variables and files they read, so a default that
  // does not come from an .npmrc alone is set for all of them.
  const fromNpmrc = !others.some((layer) => layer.has("registry"));
  if (fromNpmrc || cli.has("registry") || !npmNeeds(policy).needDefault) {
    return passed({}, shell);
  }
  return passed(
    {
      ...pinned(env, "npm_config_registry", fallback),
      ...pinned(env, "pnpm_config_registry", fallback),
    },
    shell,
  );
}

/** The registry settings of a `.yarnrc` of Yarn 1. */
function readYarnrc(path) {
  const config = new Map();
  for (const line of (readText(path) ?? "").split(/\r?\n/)) {
    const words = [
      ...line.trim().matchAll(/"((?:[^"\\]|\\.)*)"|([^\s"]+)/g),
    ].map((match) => match[1] ?? match[2]);
    if (words.length && !words[0].startsWith("#")) {
      // Yarn also reads `key: value`, and lines of command line flags such as
      // `--install.registry "url"`.
      const key = words[0]
        .replace(/(?<!:registry):$/, "")
        .replace(/^--(?:[a-z-]+\.)?/, "");
      const [name, inline] = key.startsWith("@") ? [key] : key.split("=");
      if (["use-yarnrc", "no-default-rc"].includes(name)) {
        unverified("a .yarnrc file changes which files Yarn reads");
      }
      config.set(name, inline ?? words[1] ?? "true");
    }
  }
  return config;
}

/**
 * Every registry Yarn 1 could use must be trusted. It reads the files of every
 * directory above the project, and prefers a registry of an .npmrc to one of a
 * .yarnrc.
 */
function checkYarnClassic(context, start, cli) {
  const env = childEnvironment(context);
  const { policy } = context;
  const home = homeDirectory(env);
  const dirs = ancestors(start);
  const node = findExecutable(env, "node");
  const prefix =
    envValue(env, "PREFIX") ??
    (node &&
      (process.platform === "win32" ? dirname(node) : dirname(dirname(node))));
  const project = [
    ...dirs
      .filter((dir) => dir !== resolve(home))
      .flatMap((dir) => [
        readYarnrc(join(dir, ".yarnrc")),
        readNpmrc(join(dir, ".npmrc"), env),
      ]),
  ];
  const userConfig = envValue(env, "npm_config_userconfig");
  const operator = [
    environmentConfig(env, "yarn_"),
    environmentConfig(env, "npm_config_"),
  ];
  const layers = [
    ...operator,
    ...project,
    readYarnrc(join(home, ".yarnrc")),
    readNpmrc(join(home, ".npmrc"), env),
    ...(userConfig ? [readNpmrc(resolve(context.cwd, userConfig), env)] : []),
    ...(prefix
      ? [
          readYarnrc(join(prefix, "etc", "yarnrc")),
          readNpmrc(join(prefix, "etc", "npmrc"), env),
        ]
      : []),
  ];
  for (const layer of project) {
    checkProjectProxy(policy, layer, operator);
  }
  const needs = npmNeeds(policy);
  const scoped = new Map();
  const defaults = [];
  for (const layer of layers) {
    for (const [key, url] of layer) {
      const scope = key.endsWith(":registry")
        ? key.slice(0, -":registry".length).toLowerCase()
        : undefined;
      if (scope?.startsWith("@")) {
        if (!scoped.has(scope) || !isTrusted(policy, url)) {
          scoped.set(scope, url);
        }
      } else if (key === "registry") {
        defaults.push(url);
      }
    }
  }
  // Which default wins depends on the files, so all of them must be trusted
  // when a name can go to it.
  const usesDefault =
    needs.needDefault || [...needs.scopes].some((scope) => !scoped.has(scope));
  if (!cli && usesDefault) {
    for (const url of defaults) {
      requireTrusted(policy, url, "a configured npm registry");
    }
  }
  return { fallback: cli ?? defaults[0], scoped };
}

/** Expand `${NAME}`, `${NAME-default}` and `${NAME:-default}` as Yarn does. */
function expandYarnValue(value, env) {
  return String(value).replace(
    /\$\{([A-Za-z_]\w*)(:?-([^}]*))?\}/g,
    (whole, name, withDefault, fallback) => {
      const set = withDefault?.startsWith(":")
        ? env[name]
        : (env[name] ?? null);
      return set || (withDefault ? fallback : set === "" ? "" : whole);
    },
  );
}

/** Settings of Yarn 2 and later, the nearest file winning. */
function checkYarnBerry(context, start, command) {
  const env = childEnvironment(context);
  const { policy } = context;
  const rcName = envValue(env, "YARN_RC_FILENAME") || ".yarnrc.yml";
  const files = [...new Set([...ancestors(start), homeDirectory(env)])]
    .map((dir) => ({ dir, rc: readYaml(join(dir, rcName)) }))
    .filter(({ rc }) => rc);
  const home = homeDirectory(env);
  for (const { dir, rc } of files) {
    if (rc.plugins?.length) {
      unverified("Yarn plugins of the project run their own code");
    }
    for (const settings of [rc, ...Object.values(rc.networkSettings || {})]) {
      for (const key of ["httpProxy", "httpsProxy"]) {
        if (
          dir !== home &&
          settings?.[key] &&
          !isTrusted(policy, settings[key])
        ) {
          unverified("the project configures a proxy that is not trusted");
        }
      }
    }
  }
  const setting = (read) =>
    files.map(({ rc }) => read(rc)).find((value) => value !== undefined);
  // Yarn also takes variables from .env files.
  const envFiles =
    setting((rc) => rc.injectEnvironmentFiles) !== undefined ||
    ancestors(start).some((dir) => pathExists(join(dir, ".env.yarn")));
  const expanded = (value) => {
    if (value === undefined) {
      return undefined;
    }
    const names = String(value).matchAll(/\$\{([A-Za-z_]\w*)/g);
    if (envFiles && [...names].some(([, name]) => env[name] === undefined)) {
      unverified("a Yarn setting takes a variable from an .env file");
    }
    return expandYarnValue(value, env);
  };
  const fallback =
    envValue(env, "YARN_NPM_REGISTRY_SERVER") ??
    expanded(setting((rc) => rc.npmRegistryServer));
  const scoped = new Map();
  for (const { rc } of files) {
    for (const [name, value] of Object.entries(rc.npmScopes || {})) {
      const scope = `@${name.replace(/^@/, "")}`.toLowerCase();
      if (!scoped.has(scope) && value?.npmRegistryServer) {
        scoped.set(scope, expanded(value.npmRegistryServer));
      }
    }
  }
  if (command === "npm") {
    requireTrusted(
      policy,
      envValue(env, "YARN_NPM_AUDIT_REGISTRY") ??
        expanded(setting((rc) => rc.npmAuditRegistry)) ??
        fallback,
      "the registry an audit would use",
    );
  }
  return { fallback, scoped };
}

/**
 * Give each generation of Yarn the trusted registries that only the other one
 * is configured with. Only gaps are filled: a registry that the files of a
 * generation name is checked as it is.
 *
 * @returns {Object} Variables for the child, also applied to the routes
 */
function fillYarnGaps(policy, env, classic, berry) {
  const changes = {};
  const set = (name, url) => Object.assign(changes, pinned(env, name, url));
  if (classic.fallback === undefined && isTrusted(policy, berry.fallback)) {
    classic.fallback = berry.fallback;
    set("npm_config_registry", berry.fallback);
  }
  for (const [scope, url] of berry.scoped) {
    // Yarn 1 reads `_` in the name of a variable as `-`.
    if (
      !classic.scoped.has(scope) &&
      !scope.includes("_") &&
      isTrusted(policy, url)
    ) {
      classic.scoped.set(scope, url);
      set(`npm_config_${scope}:registry`, url);
    }
  }
  // Yarn 2 and later has no variable for the registry of a scope, so all it
  // asks goes to a registry of a scope when Yarn 1 has no trusted default.
  const registry = [classic.fallback, ...classic.scoped.values()].find((url) =>
    isTrusted(policy, url),
  );
  if (berry.fallback === undefined && registry) {
    berry.fallback = registry;
    set("YARN_NPM_REGISTRY_SERVER", registry);
  }
  return changes;
}

function checkYarn(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words } = readFlags(context.toolArgs, {
    takesValue: (name) => name === "registry" || name === "cwd",
  });
  refuseScripts(words);
  if (words[0] === "exec") {
    unverified("it runs a command of the project");
  }
  if (flags.has("use-yarnrc") || flags.has("no-default-rc")) {
    unverified("a flag changes which files Yarn reads");
  }
  const start = resolve(context.cwd, flagValue(flags, "cwd") || ".");
  const root = projectDirectory(start);
  // The `packageManager` field does not say which generation runs: cdxgen has
  // Corepack ignore it, and a Yarn that is installed directly never reads it.
  // Both generations must be safe.
  const classic = checkYarnClassic(
    context,
    start,
    flagValue(flags, "registry"),
  );
  if (words[0] === "audit") {
    requireTrusted(
      policy,
      flagValue(flags, "registry"),
      "the registry an audit would use",
    );
  }
  const berry = checkYarnBerry(context, start, words[0]);
  const filled = fillYarnGaps(policy, env, classic, berry);
  for (const routes of [classic, berry]) {
    checkRoutes(policy, routes);
    checkManifests(policy, root, routes.scoped);
  }
  checkLockfiles(policy, [root]);
  // A yarnPath setting starts a Yarn that the project brought with it.
  const ownYarn = ancestors(start).some(
    (dir) =>
      readYaml(join(dir, ".yarnrc.yml"))?.yarnPath ||
      readYarnrc(join(dir, ".yarnrc")).has("yarn-path"),
  );
  return passed(
    {
      ...filled,
      ...(ownYarn && envValue(env, "YARN_IGNORE_PATH") !== "1"
        ? pinned(env, "YARN_IGNORE_PATH", "1")
        : {}),
    },
    shell,
  );
}

const BUN_ENV_FILES = [
  ".env",
  ".env.local",
  ".env.development",
  ".env.development.local",
  ".env.production",
  ".env.production.local",
  ".env.test",
  ".env.test.local",
];

/** bun reads these in this order. */
const BUN_REGISTRY_VARIABLES = [
  "BUN_CONFIG_REGISTRY",
  "NPM_CONFIG_REGISTRY",
  "npm_config_registry",
];

/** The lines of the .env files of a directory that are not comments. */
function dotEnvLines(dir) {
  return BUN_ENV_FILES.flatMap((file) =>
    (readText(join(dir, file)) ?? "")
      .split(/[\r\n]+/)
      .filter((line) => !/^\s*#/.test(line)),
  );
}

/** The registry variables .env lines set, as far as they can be read. */
function dotEnvRegistries(lines) {
  return lines.flatMap((line) => {
    // bun also reads `NAME: value`.
    const match = /^\s*(?:export\s+)?([A-Za-z_]\w*)(?:\s*=|:\s)\s*(.*)$/.exec(
      line,
    );
    return match && BUN_REGISTRY_VARIABLES.includes(match[1])
      ? [match[2].trim().replace(/^(["'`])(.*)\1$/, "$2")]
      : [];
  });
}

/** Registries of a bunfig.toml. */
function bunfigRoutes(path, env) {
  const document = readToml(path);
  const install = document?.install;
  if (install?.security?.scanner) {
    unverified("a bun security scanner runs its own code");
  }
  const expand = (value) => {
    const url = typeof value === "string" ? value : value?.url;
    return url === undefined
      ? undefined
      : String(url).replace(
          /\$\{?([A-Za-z_]\w*)\}?/g,
          (whole, name) => env[name] || whole,
        );
  };
  const config = new Map();
  if (expand(install?.registry) !== undefined) {
    config.set("registry", expand(install.registry));
  }
  for (const [name, value] of Object.entries(install?.scopes || {})) {
    const url = expand(value);
    if (url !== undefined) {
      config.set(`@${name.replace(/^@/, "")}:registry`, url);
    }
  }
  return config;
}

function checkBun(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  // bun reads BUN_OPTIONS as further arguments.
  const options = String(envValue(env, "BUN_OPTIONS") ?? "")
    .split(/\s+/)
    .filter(Boolean);
  const { flags, words } = readFlags([...options, ...context.toolArgs], {
    takesValue: (name) => ["config", "cwd", "registry"].includes(name),
    short: { "-c": "config", "-g": "global" },
  });
  if (context.tool === "bun") {
    refuseScripts(words);
    if (words[0] === "exec") {
      unverified("it runs a command of the project");
    }
  }
  const start = resolve(context.cwd, flagValue(flags, "cwd") || ".");
  const root = projectDirectory(start);
  const home = homeDirectory(env);
  const configHome = envValue(env, "XDG_CONFIG_HOME") || home;
  const explicit = flagValue(flags, "config");
  const bunfigs = [
    ...(explicit ? [resolve(context.cwd, explicit)] : []),
    ...[...new Set([start, root])].map((dir) => join(dir, "bunfig.toml")),
    join(configHome, ".bunfig.toml"),
  ].map((path) => bunfigRoutes(path, env));
  const npmrcs = [
    ...[...new Set([start, root, home])].map((dir) =>
      readNpmrc(join(dir, ".npmrc"), env),
    ),
  ];
  const lines = [...new Set([start, root])].flatMap(dotEnvLines);
  // Any mention counts, since bun reads more forms of a line than this does.
  const connects =
    /\b(https?_proxy|all_proxy|node_tls_reject_unauthorized|node_extra_ca_certs)\b/gi;
  if (
    lines.some((line) =>
      [...line.matchAll(connects)].some(
        ([name]) => envValue(env, name) === undefined,
      ),
    )
  ) {
    unverified("an .env file of the project changes how bun connects");
  }
  const mentioned = lines.some((line) =>
    /\b(bun_config_registry|npm_config_registry)\b/i.test(line),
  );
  const fromDotEnv = dotEnvRegistries(lines);
  const fromProcess = BUN_REGISTRY_VARIABLES.map((name) =>
    envValue(env, name),
  ).find((value) => value !== undefined);
  const flag = flagValue(flags, "registry");
  const files = [...bunfigs, ...npmrcs];
  const fallback =
    flag ??
    fromProcess ??
    lookup(files, "registry") ??
    fromDotEnv.find((value) => !isTrusted(policy, value)) ??
    fromDotEnv[0];
  const scoped = scopeRegistries(files);
  checkRoutes(policy, { fallback, scoped });
  checkManifests(policy, root, scoped);
  checkLockfiles(policy, [root]);
  if (
    pathExists(join(root, "bun.lockb")) &&
    !pathExists(join(root, "bun.lock"))
  ) {
    unverified("a binary bun lockfile cannot be read");
  }
  if (words[0] === "audit") {
    requireTrusted(policy, fallback, "the registry an audit would use");
  }
  // The process environment is above the .env files.
  const overridden =
    mentioned &&
    flag === undefined &&
    envValue(env, "BUN_CONFIG_REGISTRY") === undefined &&
    isTrusted(policy, fallback);
  return passed(overridden ? { BUN_CONFIG_REGISTRY: fallback } : {}, shell);
}

/** A JSON file that may have comments and trailing commas. */
function readCommentedJson(path) {
  const text = readText(path);
  if (text === undefined) {
    return undefined;
  }
  try {
    return JSON.parse(
      text
        .replace(
          /("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g,
          (_match, quoted) => quoted || "",
        )
        .replace(/,(\s*[}\]])/g, "$1"),
    );
  } catch {
    return unverified("a configuration file cannot be parsed");
  }
}

/** Check the remote imports a Deno project declares. */
function checkRemoteImports(policy, root) {
  const urls = [];
  const collect = (value) => {
    if (typeof value === "string") {
      urls.push(value);
    } else if (value && typeof value === "object") {
      Object.values(value).forEach(collect);
    }
  };
  for (const name of ["deno.json", "deno.jsonc", "import_map.json"]) {
    const document = readCommentedJson(join(root, name));
    if (!document) {
      continue;
    }
    collect(document.imports);
    collect(document.scopes);
  }
  const lock = readJson(join(root, "deno.lock"));
  urls.push(...Object.keys(lock?.remote || {}));
  urls.push(...Object.values(lock?.redirects || {}));
  for (const entry of Object.values(lock?.npm || {})) {
    urls.push(entry?.tarball);
  }
  for (const url of urls) {
    if (/^https?:\/\//.test(url)) {
      checkDirectReference(policy, "npm", undefined, url);
    }
  }
}

function checkDeno(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words } = readFlags(context.toolArgs, {
    takesValue: (name) => name === "config",
    short: { "-c": "config" },
  });
  if (words[0] === "task") {
    unverified("it runs the tasks of the project");
  }
  if (flags.has("env-file") || flags.has("env")) {
    unverified("an environment file given by a flag is not followed");
  }
  const config = flagValue(flags, "config");
  const start = config
    ? dirname(resolve(context.cwd, config))
    : resolve(context.cwd);
  const found = findUp(start, ["deno.json", "deno.jsonc", "package.json"]);
  const root = found ? projectDirectory(found) : start;
  const npmrcs = [
    ...new Set([start, found || start, root, homeDirectory(env)]),
  ].map((dir) => readNpmrc(join(dir, ".npmrc"), env));
  // Deno reads only the upper case name.
  const fallback =
    envValue(env, "NPM_CONFIG_REGISTRY") ?? lookup(npmrcs, "registry");
  const scoped = scopeRegistries(npmrcs);
  checkRoutes(policy, { fallback, scoped });
  checkManifests(policy, root, scoped);
  checkRemoteImports(policy, root);
  checkLockfiles(policy, [root]);
  if (words[0] === "audit") {
    requireTrusted(policy, fallback, "the registry an audit would use");
  }
  const jsr = envValue(env, "JSR_URL");
  // JSR has no per-scope routing. Without a trusted one, `jsr:` imports are
  // sent to a port on this machine.
  const jsrNeeded =
    policy.internalPatternsFor("jsr").length && !isTrusted(policy, jsr);
  return passed(jsrNeeded ? { JSR_URL: NOWHERE } : {}, shell);
}

/** The configuration directories of a rush repository. */
function rushConfigDirectories(root) {
  const common = join(root, "common", "config");
  const subspaces = readJson(join(common, "rush", "subspaces.json"));
  return [
    join(common, "rush"),
    ...(subspaces?.subspaceNames || []).map((name) =>
      join(common, "subspaces", String(name)),
    ),
  ];
}

function checkRush(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const words = context.toolArgs.filter((arg) => !arg.startsWith("-"));
  if (!["install", "update", "add", "upgrade", "check"].includes(words[0])) {
    unverified("only rush install and update can be checked");
  }
  if (
    context.toolArgs.some((arg) => arg.startsWith("--variant")) ||
    envValue(env, "RUSH_VARIANT")
  ) {
    unverified("a rush variant has configuration of its own");
  }
  const root = findUp(context.cwd, ["rush.json"]) || resolve(context.cwd);
  const dirs = rushConfigDirectories(root);
  const rush = readCommentedJson(join(root, "rush.json"));
  if (rush?.npmVersion || rush?.yarnVersion) {
    unverified("only rush with pnpm can be checked");
  }
  if (Object.values(rush?.eventHooks || {}).some((hook) => hook?.length)) {
    unverified("rush event hooks run commands of the project");
  }
  let routes;
  const settings = [];
  for (const dir of dirs) {
    if (
      [".pnpmfile.cjs", "global-pnpmfile.cjs"].some((name) =>
        pathExists(join(dir, name)),
      )
    ) {
      unverified("a pnpmfile of the project can change what is installed");
    }
    if (readJson(join(dir, "rush-plugins.json"))?.plugins?.length) {
      unverified("rush plugins of the project run their own code");
    }
    routes = checkPnpmRoutes(
      { ...context, toolArgs: [] },
      { root: dir, npmrcDirs: [dir] },
    );
    checkLockfiles(policy, [dir]);
    // Its catalogs and overrides are read like those of a manifest.
    settings.push(readCommentedJson(join(dir, "pnpm-config.json")));
  }
  checkManifests(policy, root, routes.scoped, settings);
  const fallback = routes.fallback;
  return passed(
    npmNeeds(policy).needDefault
      ? {
          ...pinned(env, "npm_config_registry", fallback),
          ...pinned(env, "pnpm_config_registry", fallback),
          ...pinned(env, "npm_config_audit", "false"),
        }
      : pinned(env, "npm_config_audit", "false"),
    shell,
  );
}

const CHECKS = {
  npm: checkNpm,
  npx: checkNpm,
  pnpm: checkPnpm,
  pnpx: checkPnpm,
  yarn: checkYarn,
  bun: checkBun,
  bunx: checkBun,
  deno: checkDeno,
  rush: checkRush,
};

for (const tool of PACKAGE_TOOL_FAMILIES.js) {
  registerPreflight(tool, asPreflight(CHECKS[tool]));
}
