/**
 * Pre-flight checks of the Python and conda package tools. Each reads the
 * configuration its tool would use for this invocation and shows that internal
 * names go only to trusted indexes and channels.
 *
 * pip asks every index it knows about every name, so one untrusted index is
 * enough to leak. uv asks its indexes in order until one has the package.
 * Poetry, pdm and pipenv have their own source lists.
 */

import "../../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import { stripTrailingSlashes } from "../../core/paths.js";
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
  flagValues,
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
  requireTrustedOrLocal,
  shellChanges,
  unverified,
  xdgConfigHome,
} from "./shared-js-python.js";

const PYPI = "https://pypi.org/simple";
const INDEX = "the package index it would use";
const EXTRA = "an extra package index";
const LINKS = "a find-links location";

const windows = () => process.platform === "win32";

const isSet = (value) =>
  value !== undefined &&
  !["", "0", "false", "no", "off"].includes(String(value).toLowerCase());

const words = (value) =>
  String(value ?? "")
    .split(/\s+/)
    .filter(Boolean);

/** A name compared as PyPI compares it. */
const normalize = (name) =>
  String(name)
    .toLowerCase()
    .replace(/[-_.]+/g, "-");

const isInternalName = (policy, name) =>
  Boolean(policy.isInternal({ type: "pypi", name: String(name) }));

/** The name and URL of a requirement, such as `name[x] @ https://...`. */
function parseRequirement(text) {
  const line = String(text).split(/\s;/)[0].trim();
  const name = /^[A-Za-z0-9][\w.-]*/.exec(line)?.[0];
  const at = line.indexOf("@");
  if (name && at > 0 && !line.slice(0, at).includes("/")) {
    return { name, url: line.slice(at + 1).trim() };
  }
  if (line.includes("://")) {
    const egg = /[#&]egg=([\w.-]+)/.exec(line)?.[1];
    return { name: egg, url: line };
  }
  return { name, url: undefined };
}

/** Require the direct reference of a requirement to be acceptable. */
function checkRequirement(policy, text) {
  const { name, url } = parseRequirement(text);
  if (url?.includes("://")) {
    checkDirectReference(
      policy,
      "pypi",
      name ? { name } : undefined,
      url.split("#")[0].replace(/^\w+\+/, ""),
    );
  }
}

/** The requirement strings a pyproject.toml declares. */
function projectRequirements(pyproject) {
  const project = pyproject?.project;
  const uv = pyproject?.tool?.uv;
  return [
    ...(project?.dependencies || []),
    ...Object.values(project?.["optional-dependencies"] || {}).flat(),
    ...Object.values(pyproject?.["dependency-groups"] || {}).flat(),
    ...(pyproject?.["build-system"]?.requires || []),
    ...(uv?.["dev-dependencies"] || []),
    ...(uv?.["constraint-dependencies"] || []),
    ...(uv?.["override-dependencies"] || []),
    ...(uv?.["build-constraint-dependencies"] || []),
    ...Object.values(pyproject?.tool?.pdm?.["dev-dependencies"] || {}).flat(),
  ].filter((entry) => typeof entry === "string");
}

/** The directory a requirement names on this machine, if it names one. */
function localDirectory(base, requirement) {
  const { url } = parseRequirement(requirement);
  let path = (url ?? String(requirement).split(/\s;/)[0])
    .replace(/#.*$/, "")
    .replace(/\[[^\]]*\]$/, "")
    .trim();
  if (path.startsWith("file:")) {
    try {
      path = fileURLToPath(path);
    } catch {
      path = path.slice("file:".length);
    }
  } else if (path.includes("://") || !/^\.|[\\/]/.test(path)) {
    return undefined;
  }
  const dir = resolve(base, path);
  return ["pyproject.toml", "setup.py", "setup.cfg"].some((name) =>
    pathExists(join(dir, name)),
  )
    ? dir
    : undefined;
}

/** A direct reference written in a setup.py or a setup.cfg. */
const SETUP_REFERENCE =
  /(?<![\w.-])[A-Za-z0-9][\w.-]*[ \t]*(\[[^\]\n]*\])?[ \t]*@[ \t]*(\w+\+)?(https?|git|ssh):\/\/[^\s"']+/g;

/**
 * Check the direct references of a project on this machine, and of the local
 * projects it takes by path.
 */
function checkProjectReferences(policy, dir, seen = new Set()) {
  if (seen.has(dir)) {
    return;
  }
  seen.add(dir);
  const pyproject = readToml(join(dir, "pyproject.toml"));
  const sources = Object.values(pyproject?.tool?.uv?.sources || {}).flat();
  for (const requirement of projectRequirements(pyproject)) {
    checkRequirement(policy, requirement);
    const nested = localDirectory(dir, requirement);
    if (nested) {
      checkProjectReferences(policy, nested, seen);
    }
  }
  for (const { path } of sources) {
    if (path) {
      checkProjectReferences(policy, resolve(dir, path), seen);
    }
  }
  for (const name of ["setup.py", "setup.cfg"]) {
    for (const [requirement] of (readText(join(dir, name)) ?? "").matchAll(
      SETUP_REFERENCE,
    )) {
      checkRequirement(policy, requirement);
    }
  }
}

/** The options pip reads from a command line or a requirements file. */
const PIP_INDEX_FLAGS = [
  "build-constraint",
  "constraint",
  "extra-index-url",
  "find-links",
  "index-url",
  "no-index",
  "pypi-url",
  "requirement",
];

/**
 * The index settings of pip flags, accepting the shortened spellings pip
 * accepts.
 */
function pipFlags(args) {
  const {
    flags,
    words: positional,
    rest,
  } = readFlags(args, {
    takesValue: (name) =>
      name !== "no-index" &&
      PIP_INDEX_FLAGS.some((full) => full.startsWith(name)),
    short: {
      "-i": "index-url",
      "-f": "find-links",
      "-r": "requirement",
      "-c": "constraint",
      "-e": "editable",
    },
  });
  const settings = new Map();
  for (const [name, values] of flags) {
    const full = PIP_INDEX_FLAGS.filter((each) => each.startsWith(name));
    if (!PIP_INDEX_FLAGS.includes(name) && full.length > 1) {
      unverified("a shortened pip option cannot be followed");
    }
    const key = PIP_INDEX_FLAGS.includes(name) ? name : (full[0] ?? name);
    settings.set(key, [...(settings.get(key) || []), ...values]);
  }
  return { flags: settings, words: [...positional, ...rest] };
}

/** An option value of a configuration file, `name = a\n  b`. */
function readIni(path) {
  const sections = {};
  const text = readText(path);
  if (text === undefined) {
    return undefined;
  }
  let section;
  let key;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) {
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.slice(1, -1).trim().toLowerCase();
      sections[section] ??= {};
      key = undefined;
    } else if (/^\s/.test(line) && key) {
      sections[section][key] += `\n${trimmed}`;
    } else {
      const at = trimmed.search(/[=:]/);
      if (!section || at < 0) {
        unverified("a pip configuration file cannot be parsed");
      }
      key = trimmed
        .slice(0, at)
        .trim()
        .toLowerCase()
        .replace(/^--/, "")
        .replaceAll("_", "-");
      sections[section][key] = trimmed.slice(at + 1).trim();
    }
  }
  return sections;
}

/** The prefix of the interpreter or virtual environment pip runs in. */
function interpreterPrefixes(context, env) {
  const prefixes = [];
  if (envValue(env, "VIRTUAL_ENV")) {
    prefixes.push(envValue(env, "VIRTUAL_ENV"));
  }
  const command = String(context.command);
  for (const name of [command, "python3", "python"]) {
    const path = /[\\/]/.test(name)
      ? resolve(context.cwd, name)
      : findExecutable(env, name);
    if (path) {
      prefixes.push(windows() ? dirname(path) : dirname(dirname(path)));
    }
  }
  return prefixes;
}

/** pip's configuration files, the one that wins last. */
function pipConfigFiles(context, env) {
  const explicit = envValue(env, "PIP_CONFIG_FILE");
  if (explicit === "/dev/null" || explicit?.toLowerCase() === "nul") {
    return [];
  }
  const home = homeDirectory(env);
  const file = windows() ? "pip.ini" : "pip.conf";
  const appData = envValue(env, "APPDATA");
  const macUser = join(home, "Library", "Application Support", "pip");
  const global = windows()
    ? [envValue(env, "PROGRAMDATA")].filter(Boolean).map((d) => join(d, "pip"))
    : [
        ...String(envValue(env, "XDG_CONFIG_DIRS") || "/etc/xdg")
          .split(":")
          .map((dir) => join(dir, "pip")),
        "/etc",
        "/Library/Application Support/pip",
      ];
  const user = windows()
    ? [join(home, "pip"), ...(appData ? [join(appData, "pip")] : [])]
    : [
        join(home, ".pip"),
        process.platform === "darwin" && pathExists(macUser)
          ? macUser
          : join(xdgConfigHome(env), "pip"),
      ];
  return [
    ...[...global, ...user, ...interpreterPrefixes(context, env)].map((dir) =>
      join(dir, file),
    ),
    ...(explicit ? [resolve(context.cwd, explicit)] : []),
  ];
}

/** Every word a key has in any section of pip's files, `[DEFAULT]` too. */
function pipFileWords(files, key) {
  return files.flatMap((file) =>
    Object.values(file || {}).flatMap((section) => words(section[key])),
  );
}

/** The values a key has in pip's files; a command section beats `[global]`. */
function pipFileSetting(files, key) {
  let value;
  for (const section of ["global", "install", "download", "wheel"]) {
    for (const file of files) {
      value = file?.[section]?.[key] ?? value;
    }
  }
  return value;
}

const MAX_REQUIREMENT_FILES = 64;

/**
 * The lines of a requirements file as pip joins them: a backslash continues a
 * line, except on a comment.
 */
function joinedLines(text) {
  const lines = [];
  let pending = "";
  for (const line of text.split(/\r\n|[\n\r\v\f\x85\u2028\u2029]/)) {
    const comment = /^\s*#/.test(line);
    if (line.endsWith("\\") && !comment) {
      pending += line.replace(/^\\+|\\+$/g, "");
    } else {
      lines.push(pending ? pending + (comment ? ` ${line}` : line) : line);
      pending = "";
    }
  }
  if (pending) {
    lines.push(pending);
  }
  return lines;
}

/** The index settings and direct references of requirements files. */
function readRequirements(context, env, files) {
  const found = {
    "index-url": [],
    "extra-index-url": [],
    "find-links": [],
    "no-index": false,
    requirements: [],
  };
  const seen = new Set();
  const visit = (path) => {
    if (seen.has(path)) {
      return;
    }
    if (seen.size >= MAX_REQUIREMENT_FILES) {
      unverified("there are too many requirements files to check");
    }
    seen.add(path);
    const text = readText(path);
    if (text === undefined) {
      unverified("a requirements file is missing");
    }
    // pip decodes a file by its byte order mark or coding line. Only UTF-8 is
    // read here.
    const coding = /^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/m.exec(
      text.split("\n", 2).join("\n"),
    )?.[1];
    // The separators \x1c to \x1e also end a line for pip.
    const unread = ["\0", "\uFFFD", "\x1c", "\x1d", "\x1e"];
    if (
      unread.some((character) => text.includes(character)) ||
      (coding && !/^utf-?8$/i.test(coding))
    ) {
      unverified("a requirements file is not plain UTF-8");
    }
    for (const raw of joinedLines(text)) {
      const line = raw
        .replace(/(^|\s)#.*$/, "")
        .replace(/\$\{([A-Z0-9_]+)\}/g, (whole, name) => env[name] || whole)
        .trim();
      if (!line) {
        continue;
      }
      const start = line.search(/(^|\s)-/);
      const requirement = start < 0 ? line : line.slice(0, start).trim();
      if (requirement) {
        found.requirements.push(requirement);
      }
      if (start < 0) {
        continue;
      }
      const { flags } = pipFlags(
        line.slice(start).trim().replace(/["']/g, "").split(/\s+/),
      );
      for (const key of ["index-url", "extra-index-url", "find-links"]) {
        found[key].push(...flagValues(flags, key));
      }
      found["index-url"].push(...flagValues(flags, "pypi-url"));
      found["no-index"] ||= flags.has("no-index");
      found.requirements.push(...flagValues(flags, "editable"));
      for (const include of flagValues(
        flags,
        "requirement",
        "constraint",
        "build-constraint",
      )) {
        if (/^(https?|file):/i.test(include)) {
          unverified("a requirements file includes a remote file");
        }
        visit(resolve(dirname(path), include));
      }
    }
  };
  for (const file of files) {
    visit(resolve(context.cwd, file));
  }
  return found;
}

/**
 * Check every index pip would use.
 *
 * @param {Object} context Pre-flight context
 * @param {Object} [input]
 * @param {string[]} [input.args] pip arguments
 * @param {string[]} [input.requirements] Further requirements files
 * @returns {Object} Variables that keep files cdxgen may not know from adding
 *   an index
 */
function checkPip(
  context,
  { args = context.toolArgs, requirements = [] } = {},
) {
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words: positional } = pipFlags(args);
  const isolated = flags.has("isolated");
  const variable = (name) => (isolated ? undefined : envValue(env, name));
  const files = pipConfigFiles(context, env).map(readIni);
  if (isolated) {
    // The user's files are not read, so only the flags can be relied on.
    if (!flags.has("index-url") && !flags.has("no-index")) {
      unverified("an isolated pip run uses the public index");
    }
  }
  const all = [
    ...flagValues(flags, "requirement", "constraint", "build-constraint"),
    ...requirements,
    ...words(variable("PIP_REQUIREMENT")),
    ...words(variable("PIP_CONSTRAINT")),
    ...words(variable("PIP_BUILD_CONSTRAINT")),
    ...pipFileWords(files, "requirement"),
    ...pipFileWords(files, "constraint"),
    ...pipFileWords(files, "build-constraint"),
  ];
  if (all.some((file) => /^(https?|file):/i.test(file))) {
    unverified("a requirements file is remote");
  }
  const listed = readRequirements(context, env, all);
  const seen = new Set();
  for (const requirement of [
    ...listed.requirements,
    ...positional,
    ...flagValues(flags, "editable"),
  ]) {
    checkRequirement(policy, requirement);
    const local = localDirectory(context.cwd, requirement);
    if (local) {
      checkProjectReferences(policy, local, seen);
    }
  }
  const noIndex =
    flags.has("no-index") ||
    listed["no-index"] ||
    isSet(variable("PIP_NO_INDEX") ?? pipFileSetting(files, "no-index"));
  const links = [
    ...flagValues(flags, "find-links"),
    ...listed["find-links"],
    ...(words(variable("PIP_FIND_LINKS")).length
      ? words(variable("PIP_FIND_LINKS"))
      : pipFileWords(files, "find-links")),
  ];
  for (const link of links) {
    requireTrustedOrLocal(policy, link, LINKS);
  }
  if (noIndex) {
    return pinned(env, "PIP_NO_INDEX", "1");
  }
  const given =
    flagValue(flags, "index-url", "pypi-url") ??
    variable("PIP_INDEX_URL") ??
    variable("PIP_PYPI_URL") ??
    pipFileSetting(files, "index-url");
  // An index named in a requirements file replaces the others.
  const fromRequirements = listed["index-url"];
  for (const url of fromRequirements) {
    requireTrustedOrLocal(policy, url, INDEX);
  }
  const index = fromRequirements.at(-1) ?? given;
  requireTrustedOrLocal(policy, index ?? PYPI, INDEX);
  const extras = words(
    variable("PIP_EXTRA_INDEX_URL") ?? pipFileSetting(files, "extra-index-url"),
  );
  for (const url of [
    ...extras,
    ...flagValues(flags, "extra-index-url"),
    ...listed["extra-index-url"],
  ]) {
    requireTrustedOrLocal(policy, url, EXTRA);
  }
  return isolated
    ? {}
    : {
        ...pinned(env, "PIP_INDEX_URL", index),
        // Set, so that no other file can add one.
        ...pinned(env, "PIP_EXTRA_INDEX_URL", extras.join(" ") || index),
      };
}

/** Subcommands of pip that ask no index. */
const PIP_LOCAL = new Set(["cache", "completion", "hash", "help", "uninstall"]);

function pipCheck(context) {
  const shell = shellChanges(context);
  if (context.args?.includes("pip_audit")) {
    unverified("an audit sends every name to a public advisory service");
  }
  if (PIP_LOCAL.has(context.toolArgs.find((arg) => !arg.startsWith("-")))) {
    return passed({}, shell);
  }
  const env = checkPip(context);
  checkProjectReferences(context.policy, context.cwd);
  return passed(env, shell);
}

/** pip-tools reads its own settings and then pip's. */
function pipCompileCheck(context) {
  const shell = shellChanges(context);
  const { policy } = context;
  const { flags, words: positional } = pipFlags(context.toolArgs);
  const extraArgs = flagValues(flags, "pip-args").flatMap(words);
  const config = flagValue(flags, "config");
  const settings = [
    readToml(resolve(context.cwd, config || ".pip-tools.toml")),
    readToml(join(context.cwd, "pyproject.toml")),
  ].flatMap((document) => {
    const table = document?.tool?.["pip-tools"];
    return table ? [table, ...Object.values(table)] : [];
  });
  for (const table of settings) {
    if (!table || typeof table !== "object") {
      continue;
    }
    for (const [key, value] of Object.entries(table)) {
      const name = key.replaceAll("_", "-");
      if (["index-url", "extra-index-url", "find-links"].includes(name)) {
        for (const url of [value].flat()) {
          requireTrustedOrLocal(policy, url, "a pip-tools index");
        }
      } else if (name === "pip-args") {
        extraArgs.push(...[value].flat().flatMap(words));
      }
    }
  }
  const inputs = positional.filter((arg) => /\.(in|txt)$/.test(arg));
  const fallback = join(context.cwd, "requirements.in");
  if (!inputs.length && pathExists(fallback)) {
    inputs.push(fallback);
  }
  checkProjectReferences(policy, context.cwd);
  return passed(
    checkPip(context, {
      args: [
        ...context.toolArgs.filter((arg) => arg.startsWith("-")),
        ...extraArgs,
      ],
      requirements: inputs,
    }),
    shell,
  );
}

/** The directory uv and similar tools treat as the project. */
function toolDirectory(context, flags) {
  return resolve(
    context.cwd,
    flagValue(flags, "directory") || ".",
    flagValue(flags, "project") || ".",
  );
}

/** uv's settings from one configuration document. */
function uvTables(document, pipMode) {
  if (!document) {
    return [];
  }
  return pipMode && document.pip ? [document.pip, document] : [document];
}

const UV_VALUE_FLAGS = new Set([
  "config-file",
  "default-index",
  "directory",
  "extra-index-url",
  "find-links",
  "index",
  "index-strategy",
  "index-url",
  "project",
  "requirement",
  "requirements",
  "constraint",
  "with",
  "with-requirements",
  "from",
  "allow-insecure-host",
  "build-constraints",
  "cache-dir",
  "color",
  "override",
  "overrides",
  "python",
  "with-editable",
]);

/** The files of uv's configuration, the one that wins first. */
function uvConfiguration(context, env, flags, { userOnly, pipMode }) {
  const explicit =
    flagValue(flags, "config-file") ?? envValue(env, "UV_CONFIG_FILE");
  const start = toolDirectory(context, flags);
  const noConfig =
    flags.has("no-config") || isSet(envValue(env, "UV_NO_CONFIG"));
  const documents = [];
  if (explicit) {
    documents.push(readToml(resolve(context.cwd, explicit)));
  } else if (!noConfig) {
    if (!userOnly) {
      for (const dir of ancestors(start)) {
        documents.push(
          readToml(join(dir, "uv.toml")) ??
            readToml(join(dir, "pyproject.toml"))?.tool?.uv,
        );
      }
    }
    const userHome = windows()
      ? envValue(env, "APPDATA") || xdgConfigHome(env)
      : xdgConfigHome(env);
    const system = windows()
      ? [envValue(env, "PROGRAMDATA")].filter(Boolean)
      : [
          ...String(envValue(env, "XDG_CONFIG_DIRS") || "").split(":"),
          "/etc",
        ].filter(Boolean);
    documents.push(
      ...[userHome, ...system].map((dir) =>
        readToml(join(dir, "uv", "uv.toml")),
      ),
    );
  }
  return {
    start,
    tables: documents.flatMap((document) => uvTables(document, pipMode)),
  };
}

/** A location given to uv, which may be `name=url`. */
function uvLocation(value) {
  const text = String(value);
  const equals = text.indexOf("=");
  const scheme = text.indexOf("://");
  return equals > 0 && (scheme < 0 || equals < scheme)
    ? text.slice(equals + 1)
    : text;
}

/**
 * Check every index uv would ask. A name is asked of each index in turn until
 * one has it, so every index that is not explicit must be trusted.
 *
 * @returns {{env: Object, tables: Object[], start: string, explicit: Map}}
 */
function checkUvIndexes(context, flags, { userOnly = false, pipMode = false }) {
  const env = childEnvironment(context);
  const { policy } = context;
  const { tables, start } = uvConfiguration(context, env, flags, {
    userOnly,
    pipMode,
  });
  const check = (value, what) =>
    requireTrustedOrLocal(policy, uvLocation(value), what);
  const indexes = tables.flatMap((table) => table.index || []);
  const explicit = new Map(
    indexes.filter((each) => each.name).map((each) => [each.name, each.url]),
  );
  const links = [
    ...flagValues(flags, "find-links"),
    ...words(envValue(env, "UV_FIND_LINKS")),
    ...tables.flatMap((table) => table["find-links"] || []),
  ];
  for (const link of links) {
    check(link, LINKS);
  }
  const noIndex =
    flags.has("no-index") ||
    isSet(envValue(env, "UV_NO_INDEX")) ||
    tables.some((table) => table["no-index"]);
  if (noIndex) {
    return { env: pinned(env, "UV_NO_INDEX", "1"), tables, start, explicit };
  }
  const extras = [
    ...flagValues(flags, "index", "extra-index-url"),
    ...words(envValue(env, "UV_INDEX")),
    ...words(envValue(env, "UV_EXTRA_INDEX_URL")),
    ...tables.flatMap((table) => table["extra-index-url"] || []),
    ...indexes
      .filter((each) => !each.explicit && !each.default)
      .map((each) => each.url),
  ];
  for (const url of extras) {
    // A flag may name a configured index.
    check(explicit.get(url) ?? url, EXTRA);
  }
  for (const value of [
    envValue(env, "UV_INDEX_URL"),
    ...tables.map((table) => table["index-url"]),
  ]) {
    if (value !== undefined) {
      check(value, INDEX);
    }
  }
  const given =
    flagValue(flags, "default-index", "index-url") ??
    envValue(env, "UV_DEFAULT_INDEX");
  const configured = indexes.find((each) => each.default);
  const fallback =
    given ??
    (configured?.name
      ? `${configured.name}=${configured.url}`
      : configured?.url) ??
    envValue(env, "UV_INDEX_URL") ??
    tables.find((table) => table["index-url"])?.["index-url"];
  check(fallback ?? PYPI, INDEX);
  return {
    env: given === undefined ? pinned(env, "UV_DEFAULT_INDEX", fallback) : {},
    tables,
    start,
    explicit,
  };
}

/** The URL a `tool.uv.sources` entry takes a package from, if remote. */
function uvSourceUrls(source, explicit) {
  return [source].flat().flatMap((entry) => {
    if (entry?.index) {
      return [explicit.get(entry.index) ?? entry.index];
    }
    return [entry?.url, entry?.git].filter(Boolean);
  });
}

/** The pyproject.toml of the project, of its workspace and of those above. */
function pyprojects(start) {
  const read = (dir) => {
    const document = readToml(join(dir, "pyproject.toml"));
    return document ? [{ dir, document }] : [];
  };
  const above = ancestors(start).flatMap(read);
  const workspace = above.find(({ document }) => document.tool?.uv?.workspace);
  const members = workspace
    ? findFiles(workspace.dir, "pyproject.toml")
        .map((file) => dirname(file))
        .filter((dir) => !above.some((each) => each.dir === dir))
        .flatMap(read)
    : [];
  return [...above, ...members];
}

/** An internal package pinned to a source must have a trusted one. */
function checkUvSources(policy, start, explicit) {
  for (const { document } of pyprojects(start)) {
    const indexes = new Map([
      ...explicit,
      ...(document.tool?.uv?.index || []).map((each) => [each.name, each.url]),
    ]);
    for (const [name, source] of Object.entries(
      document.tool?.uv?.sources || {},
    )) {
      if (isInternalName(policy, name)) {
        for (const url of uvSourceUrls(source, indexes)) {
          requireTrustedOrLocal(
            policy,
            url,
            "the source of an internal package",
          );
        }
      }
    }
  }
}

/** The nearest uv.lock, with the URLs each internal package comes from. */
function uvLock(policy, start) {
  const dir = findUp(start, ["uv.lock"]);
  if (!dir) {
    return undefined;
  }
  const untrusted = (readToml(join(dir, "uv.lock"))?.package || []).some(
    (entry) => {
      if (!isInternalName(policy, entry.name)) {
        return false;
      }
      const { registry, url, git } = entry.source || {};
      const locations = [
        registry,
        url,
        git,
        entry.sdist?.url,
        ...(entry.wheels || []).map((wheel) => wheel.url),
      ];
      return locations.some(
        (location) =>
          String(location ?? "").includes("://") &&
          !isTrusted(policy, location),
      );
    },
  );
  return { dir, untrusted };
}

/** uv subcommands that ask no index about a package. */
const UV_LOCAL = new Set([
  "cache",
  "config",
  "python",
  "self",
  "venv",
  "version",
]);

/** What a `uv sync` from a lockfile alone may not be given. */
const UV_RESOLVES = [
  "locked",
  "upgrade",
  "upgrade-package",
  "refresh",
  "reinstall-package",
  "no-cache",
];

function uvCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy, tool } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) => UV_VALUE_FLAGS.has(name),
    short: {
      "-i": "index-url",
      "-f": "find-links",
      "-r": "requirement",
      "-c": "constraint",
    },
  });
  const [command, sub] = positional;
  const isTool = tool === "uvx" || command === "tool";
  const pipMode = !isTool && command === "pip";
  if (!isTool) {
    if (UV_LOCAL.has(command)) {
      return passed({}, shell);
    }
    if (
      pipMode &&
      ["check", "freeze", "list", "show", "tree", "uninstall"].includes(sub)
    ) {
      return passed({}, shell);
    }
    if (command === "audit") {
      unverified("an audit sends every name to a public advisory service");
    }
    if (command === "run") {
      unverified("it runs a command of the project");
    }
    if (flags.has("script") || positional.some((arg) => arg.endsWith(".py"))) {
      unverified("a script declares its own indexes");
    }
  }
  // uv takes these directories from variables too.
  for (const [flag, variable] of [
    ["directory", "UV_WORKING_DIR"],
    ["project", "UV_PROJECT"],
  ]) {
    if (!flags.has(flag) && envValue(env, variable)) {
      flags.set(flag, [envValue(env, variable)]);
    }
  }
  const start = toolDirectory(context, flags);
  const lock = isTool || pipMode ? undefined : uvLock(policy, start);
  if (lock?.untrusted) {
    unverified("the lockfile takes an internal package from elsewhere");
  }
  let indexes;
  try {
    indexes = checkUvIndexes(context, flags, { userOnly: isTool, pipMode });
  } catch (err) {
    // A sync from a lockfile fetches what the lockfile lists and no more.
    const listed =
      lock &&
      ["sync", "export"].includes(command) &&
      !UV_RESOLVES.some((name) => flags.has(name));
    if (!listed) {
      throw err;
    }
    checkUvSources(policy, start, new Map());
    for (const { document } of pyprojects(start)) {
      for (const requirement of document["build-system"]?.requires || []) {
        const { name } = parseRequirement(requirement);
        if (name && isInternalName(policy, name)) {
          throw err;
        }
      }
    }
    return passed(
      {
        ...pinned(env, "UV_FROZEN", "1"),
        ...pinned(env, "UV_NO_BUILD", "1"),
      },
      shell,
    );
  }
  if (!isTool) {
    checkUvSources(policy, start, indexes.explicit);
    const seen = new Set();
    for (const { dir } of [{ dir: start }, ...pyprojects(start)]) {
      checkProjectReferences(policy, dir, seen);
    }
  }
  const requirements = [
    ...flagValues(
      flags,
      "requirement",
      "constraint",
      "with-requirements",
      "override",
      "overrides",
      "build-constraints",
    ),
    ...words(envValue(env, "UV_CONSTRAINT")),
    ...words(envValue(env, "UV_OVERRIDE")),
    ...words(envValue(env, "UV_BUILD_CONSTRAINT")),
  ].filter((file) => !file.endsWith(".toml"));
  const listedInFiles = readRequirements(context, env, requirements);
  for (const url of [
    ...listedInFiles["index-url"],
    ...listedInFiles["extra-index-url"],
    ...listedInFiles["find-links"],
  ]) {
    requireTrustedOrLocal(policy, url, "an index of a requirements file");
  }
  for (const requirement of [
    ...listedInFiles.requirements,
    ...flagValues(flags, "with", "from", "with-editable"),
    ...positional.slice(1),
  ]) {
    checkRequirement(policy, requirement);
    const local = localDirectory(context.cwd, requirement);
    if (local) {
      checkProjectReferences(policy, local);
    }
  }
  return passed(indexes.env, shell);
}

/** pipx installs with pip or with uv, so both must be safe. */
function pipxCheck(context) {
  const shell = shellChanges(context);
  const { flags } = readFlags(context.toolArgs, {
    takesValue: (name) =>
      ["index-url", "pip-args", "spec", "backend"].includes(name),
    short: { "-i": "index-url" },
  });
  const index = flagValue(flags, "index-url");
  const args = [
    ...(index ? ["--index-url", index] : []),
    ...flagValues(flags, "pip-args").flatMap(words),
  ];
  const pipEnv = checkPip(context, { args });
  const uv = readFlags(args, {
    takesValue: (name) => UV_VALUE_FLAGS.has(name),
  });
  const uvEnv = checkUvIndexes(context, uv.flags, { userOnly: true }).env;
  const specs = context.toolArgs.filter((arg) => !arg.startsWith("-"));
  for (const spec of [...flagValues(flags, "spec"), ...specs.slice(1)]) {
    checkRequirement(context.policy, spec);
  }
  return passed({ ...pipEnv, ...uvEnv }, shell);
}

/** Poetry's source priorities that are asked about every package. */
function poetryCheck(context) {
  const shell = shellChanges(context);
  const { policy } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) => ["directory", "project", "source"].includes(name),
    short: { "-C": "directory", "-P": "project" },
  });
  // cdxgen passes `env info` as one argument.
  const [command] = String(positional[0] ?? "").split(" ");
  if (["about", "check", "config", "env", "show", "source"].includes(command)) {
    return passed({}, shell);
  }
  if (command === "run" || command === "shell") {
    unverified("it runs a command of the project");
  }
  const start = toolDirectory(context, flags);
  const dir = findUp(start, ["pyproject.toml"]) || start;
  const document = readToml(join(dir, "pyproject.toml"));
  const poetry = document?.tool?.poetry;
  const sources = (poetry?.source || []).map((source) => ({
    name: String(source.name),
    url:
      String(source.name).toLowerCase() === "pypi" ? PYPI : String(source.url),
    // A source without a priority is a primary one.
    priority: source.default
      ? "default"
      : source.secondary
        ? "secondary"
        : (source.priority ?? "primary"),
  }));
  // Without an explicit primary, some releases also ask PyPI.
  if (
    !sources.some(({ priority }) => ["primary", "default"].includes(priority))
  ) {
    unverified("PyPI is a source, because no primary source replaces it");
  }
  for (const { url, priority } of sources) {
    if (priority !== "explicit") {
      requireTrusted(policy, url, "a Poetry source");
    }
  }
  const byName = new Map(sources.map((source) => [source.name, source.url]));
  const groups = [
    poetry?.dependencies,
    poetry?.["dev-dependencies"],
    ...Object.values(poetry?.group || {}).map((group) => group.dependencies),
  ];
  for (const dependencies of groups) {
    for (const [name, entry] of Object.entries(dependencies || {})) {
      for (const each of [entry].flat()) {
        if (each?.source && isInternalName(policy, name)) {
          requireTrusted(
            policy,
            byName.get(each.source),
            "the source of an internal package",
          );
        }
        const url = each?.git ?? each?.url;
        if (url) {
          checkDirectReference(policy, "pypi", { name }, url);
        }
      }
    }
  }
  checkProjectReferences(policy, dir);
  for (const name of Object.keys(poetry?.["requires-plugins"] || {})) {
    if (isInternalName(policy, name)) {
      unverified("an internal plugin of the project is resolved from PyPI");
    }
  }
  for (const requirement of document?.["build-system"]?.requires || []) {
    const { name } = parseRequirement(requirement);
    if (name && isInternalName(policy, name)) {
      unverified("an internal build requirement is resolved from PyPI");
    }
  }
  for (const entry of readToml(join(dir, "poetry.lock"))?.package || []) {
    if (!isInternalName(policy, entry.name)) {
      continue;
    }
    const { type, url } = entry.source || {};
    if (!["directory", "file"].includes(type) && !isTrusted(policy, url)) {
      unverified("the lockfile takes an internal package from elsewhere");
    }
  }
  return passed({}, shell);
}

/** pdm's own configuration files, the one that wins first. */
function pdmConfigs(context, env, dir) {
  const home = homeDirectory(env);
  return [
    join(dir, "pdm.toml"),
    envValue(env, "PDM_CONFIG_FILE") ??
      join(xdgConfigHome(env), "pdm", "config.toml"),
    join(home, "Library", "Application Support", "pdm", "config.toml"),
    ...(envValue(env, "LOCALAPPDATA")
      ? [join(envValue(env, "LOCALAPPDATA"), "pdm", "pdm", "config.toml")]
      : []),
    "/etc/xdg/pdm/config.toml",
    "/Library/Application Support/pdm/config.toml",
  ].map((path) => readToml(resolve(context.cwd, path)));
}

/** Whether a source's `exclude_packages` keep every internal name from it. */
function excludesInternal(policy, source) {
  const globs = (source.exclude_packages || []).map(String);
  const patterns = policy.internalPatternsFor("pypi");
  return (
    globs.length > 0 &&
    patterns.every(({ literalPrefix }) =>
      globs.some(
        (glob) =>
          glob === "*" ||
          (glob.endsWith("*") &&
            !/[*?[]/.test(glob.slice(0, -1)) &&
            literalPrefix.startsWith(normalize(glob.slice(0, -1)))),
      ),
    )
  );
}

function pdmCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) => name === "project",
    short: { "-p": "project" },
  });
  if (positional[0] === "run") {
    unverified("it runs a command of the project");
  }
  const start = toolDirectory(context, flags);
  const dir = findUp(start, ["pyproject.toml"]) || start;
  const document = readToml(join(dir, "pyproject.toml"));
  const configs = pdmConfigs(context, env, dir);
  const projectSources = document?.tool?.pdm?.source || [];
  const stored = new Map();
  let fallback = envValue(env, "PDM_PYPI_URL");
  let ignoreStored = isSet(envValue(env, "PDM_IGNORE_STORED_INDEX"));
  for (const config of configs) {
    fallback ??= config?.pypi?.url;
    ignoreStored ||= isSet(config?.pypi?.ignore_stored_index);
    for (const [name, value] of Object.entries(config?.pypi || {})) {
      if (
        value &&
        typeof value === "object" &&
        value.url &&
        !stored.has(name)
      ) {
        stored.set(name, { name, ...value });
      }
    }
  }
  const sources = [...projectSources];
  if (!projectSources.some((source) => source.name === "pypi")) {
    if (!ignoreStored) {
      sources.push({ name: "pypi", url: fallback ?? PYPI });
    }
  }
  if (!ignoreStored) {
    sources.push(...stored.values());
  }
  for (const source of sources) {
    const url = String(
      source.url ?? (source.name === "pypi" ? PYPI : ""),
    ).replace(/\$\{(\w+)\}/g, (whole, name) => env[name] || whole);
    if (source.type === "find_links") {
      requireTrustedOrLocal(policy, url, LINKS);
    } else if (!excludesInternal(policy, source)) {
      requireTrusted(policy, url, "a pdm source");
    }
  }
  // pdm may hand the work to uv, which has variables of its own.
  for (const name of [
    "UV_INDEX",
    "UV_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
  ]) {
    for (const url of words(envValue(env, name))) {
      requireTrusted(policy, uvLocation(url), EXTRA);
    }
  }
  checkProjectReferences(policy, dir);
  for (const entry of readToml(join(dir, "pdm.lock"))?.package || []) {
    const urls = [entry.url, ...(entry.files || []).map((file) => file.url)];
    if (
      isInternalName(policy, entry.name) &&
      urls.some((url) => url?.includes("://") && !isTrusted(policy, url))
    ) {
      unverified("the lockfile takes an internal package from elsewhere");
    }
  }
  return passed({}, shell);
}

function pipenvCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) => ["pypi-mirror", "python"].includes(name),
  });
  if (positional[0] === "run" || positional[0] === "shell") {
    unverified("it runs a command of the project");
  }
  if (positional[0] === "check" || positional[0] === "audit") {
    unverified("an audit sends every name to a public advisory service");
  }
  const named = envValue(env, "PIPENV_PIPFILE");
  const dir = named
    ? dirname(resolve(context.cwd, named))
    : findUp(context.cwd, ["Pipfile"]) || context.cwd;
  const pipfile = readToml(
    named ? resolve(context.cwd, named) : join(dir, "Pipfile"),
  );
  const lock = readJson(join(dir, "Pipfile.lock"));
  const mirror =
    flagValue(flags, "pypi-mirror") ?? envValue(env, "PIPENV_PYPI_MIRROR");
  const expand = (value) => {
    const url = String(value ?? "").replace(
      /\$\{(\w+)\}|\$(\w+)/g,
      (whole, braced, plain) => env[braced || plain] || whole,
    );
    return mirror && /^https:\/\/pypi\.(org|python\.org)\//.test(url)
      ? mirror
      : url;
  };
  const sources = [
    ...(pipfile?.source?.length ? pipfile.source : [{ url: PYPI }]),
    ...(lock?._meta?.sources || []),
  ].map((source) => expand(source.url));
  for (const url of sources) {
    requireTrusted(policy, url, "a pipenv source");
  }
  for (const group of [
    pipfile?.packages,
    pipfile?.["dev-packages"],
    lock?.default,
    lock?.develop,
  ]) {
    for (const [name, entry] of Object.entries(group || {})) {
      const url = entry?.git ?? entry?.file;
      if (url?.includes("://")) {
        checkDirectReference(policy, "pypi", { name }, url);
      }
    }
  }
  // pipenv runs pip, whose own settings can add an index.
  const requirements = join(dir, "requirements.txt");
  const pipEnv = checkPip(context, {
    args: ["--index-url", sources[0]],
    requirements: !pipfile && pathExists(requirements) ? [requirements] : [],
  });
  delete pipEnv.PIP_INDEX_URL;
  // A .env file of the project can set a mirror or an index.
  const dotEnv = pathExists(join(dir, ".env"))
    ? pinned(env, "PIPENV_DONT_LOAD_ENV", "1")
    : {};
  return passed({ ...pipEnv, ...dotEnv }, shell);
}

/** A conda or pixi channel as a URL. */
function channelUrl(name, alias = "https://conda.anaconda.org") {
  const text = String(name);
  return text.includes("://") || text.startsWith("/")
    ? text
    : `${stripTrailingSlashes(alias)}/${text}`;
}

/** Every value of a key anywhere in a manifest. */
function collect(document, key, found = []) {
  for (const [name, value] of Object.entries(document || {})) {
    if (name === key) {
      found.push(value);
    } else if (value && typeof value === "object" && !Array.isArray(value)) {
      collect(value, key, found);
    }
  }
  return found;
}

function pixiCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) => ["manifest-path", "channel"].includes(name),
    short: { "-c": "channel" },
  });
  if (["config", "info", "list"].includes(positional[0])) {
    return passed({}, shell);
  }
  if (["run", "shell", "exec", "global", "task"].includes(positional[0])) {
    unverified("only commands that work on the project manifest are checked");
  }
  const given = flagValue(flags, "manifest-path");
  const manifestPath = given
    ? resolve(context.cwd, given)
    : ancestors(context.cwd)
        .flatMap((dir) =>
          ["pixi.toml", "pyproject.toml"].map((name) => join(dir, name)),
        )
        .find(pathExists);
  if (!manifestPath) {
    unverified("there is no pixi manifest to read");
  }
  const dir = dirname(manifestPath);
  const document = readToml(manifestPath);
  const isPyproject = manifestPath.endsWith("pyproject.toml");
  const manifest = isPyproject ? document?.tool?.pixi : document;
  const home = homeDirectory(env);
  const configs = [
    join(dir, ".pixi", "config.toml"),
    join(home, ".pixi", "config.toml"),
    ...(envValue(env, "PIXI_HOME")
      ? [join(envValue(env, "PIXI_HOME"), "config.toml")]
      : []),
    join(xdgConfigHome(env), "pixi", "config.toml"),
    join(home, ".config", "pixi", "config.toml"),
    ...(envValue(env, "RATTLER_HOME")
      ? [join(envValue(env, "RATTLER_HOME"), "config.toml")]
      : []),
    join(xdgConfigHome(env), "rattler", "config.toml"),
    join(home, ".config", "rattler", "config.toml"),
    join(home, "Library", "Application Support", "pixi", "config.toml"),
    join(home, "Library", "Application Support", "rattler", "config.toml"),
    "/etc/pixi/config.toml",
    "/etc/rattler/config.toml",
    ...(envValue(env, "PIXI_CONFIG_FILE")
      ? [resolve(context.cwd, envValue(env, "PIXI_CONFIG_FILE"))]
      : []),
  ].flatMap((path) => readToml(path) || []);
  for (const config of configs) {
    for (const targets of Object.values(config.mirrors || {})) {
      for (const url of [targets].flat()) {
        requireTrusted(policy, url, "a channel mirror");
      }
    }
  }
  const channels = [
    ...collect(manifest, "channels").flat(),
    ...collect(manifest, "channel"),
    ...flagValues(flags, "channel"),
  ].map((entry) => entry?.channel ?? entry);
  if (!channels.length) {
    unverified("no channel is configured, so a public one is used");
  }
  for (const channel of channels) {
    requireTrustedOrLocal(policy, channelUrl(channel), "a conda channel");
  }
  const pypiGroups = collect(manifest, "pypi-dependencies");
  for (const group of pypiGroups) {
    for (const [name, entry] of Object.entries(group || {})) {
      const url = entry?.git ?? entry?.url;
      if (url) {
        checkDirectReference(policy, "pypi", { name }, url);
      }
    }
  }
  const usesPypi =
    pypiGroups.length > 0 ||
    (isPyproject && projectRequirements(document).length > 0);
  if (usesPypi) {
    // The `pypi-config` of a configuration file is only written into new
    // manifests, so it does not say which index this one uses.
    const settings = collect(manifest, "pypi-options");
    const index = settings.map((each) => each["index-url"]).find(Boolean);
    requireTrusted(policy, index ?? PYPI, INDEX);
    for (const each of settings) {
      for (const url of [
        each["index-url"],
        ...(each["extra-index-urls"] || []),
      ].filter(Boolean)) {
        requireTrusted(policy, url, EXTRA);
      }
      for (const link of each["find-links"] || []) {
        requireTrustedOrLocal(policy, link.url ?? link.path, LINKS);
      }
    }
  }
  const lock = readYaml(join(dir, "pixi.lock"));
  for (const entry of lock?.packages || []) {
    const url = entry.pypi ?? entry.conda;
    const name =
      entry.name ??
      String(url).split("/").at(-1)?.split("-").slice(0, -2).join("-");
    const type = entry.pypi ? "pypi" : "conda";
    if (
      String(url).includes("://") &&
      policy.isInternal({ type, name }) &&
      !isTrusted(policy, url)
    ) {
      unverified("the lockfile takes an internal package from elsewhere");
    }
  }
  return passed({}, shell);
}

/** The files of a condarc.d directory. */
function condarcFragments(directory) {
  try {
    return readdirSync(directory)
      .filter((name) => /\.ya?ml$/.test(name))
      .sort()
      .map((name) => join(directory, name));
  } catch (err) {
    if (["ENOENT", "ENOTDIR"].includes(err?.code)) {
      return [];
    }
    return unverified("a configuration file cannot be read");
  }
}

/** conda and mamba read every channel any of their files names. */
function condaCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const { flags, words: positional } = readFlags(context.toolArgs, {
    takesValue: (name) =>
      ["channel", "file", "name", "prefix", "solver"].includes(name),
    short: { "-c": "channel", "-f": "file", "-n": "name", "-p": "prefix" },
  });
  const [command, sub] = positional;
  if (
    ["config", "info", "list", "remove", "uninstall", "clean"].includes(
      command,
    ) ||
    (command === "env" && ["list", "export", "remove", "config"].includes(sub))
  ) {
    return passed({}, shell);
  }
  if (command === "run") {
    unverified("it runs a command in an environment");
  }
  const home = homeDirectory(env);
  const roots = [
    envValue(env, "CONDA_PREFIX"),
    envValue(env, "CONDA_ROOT"),
    envValue(env, "MAMBA_ROOT_PREFIX"),
  ].filter(Boolean);
  const executable = findExecutable(env, context.tool);
  if (executable) {
    roots.push(dirname(dirname(executable)));
  }
  const directories = [
    "/etc/conda",
    "/var/lib/conda",
    ...(windows() ? ["C:/ProgramData/conda"] : []),
    ...roots,
    join(xdgConfigHome(env), "conda"),
    join(home, ".config", "conda"),
    join(home, ".conda"),
  ];
  const rcFiles = [
    ...directories.flatMap((directory) => [
      join(directory, ".condarc"),
      join(directory, "condarc"),
      ...condarcFragments(join(directory, "condarc.d")),
    ]),
    join(home, ".condarc"),
    join(home, ".mambarc"),
    ...[envValue(env, "CONDARC"), envValue(env, "MAMBARC")].filter(Boolean),
  ];
  const configs = rcFiles.map((path) => readYaml(path)).filter(Boolean);
  // A variable overrides every file.
  const alias =
    envValue(env, "CONDA_CHANNEL_ALIAS") ??
    configs.map((rc) => rc.channel_alias).findLast(Boolean);
  const override = flags.has("override-channels");
  const listed = (value) => words(value?.replace(/,/g, " "));
  const configured = override
    ? []
    : [
        ...listed(envValue(env, "CONDA_CHANNELS")),
        ...configs.flatMap((rc) => rc.channels || []),
      ];
  let channels = [...flagValues(flags, "channel"), ...configured];
  let file = flagValue(flags, "file");
  if (!file && command === "env" && ["create", "update"].includes(sub)) {
    file = "environment.yml";
  }
  let pipSection;
  let fileDirectory = context.cwd;
  let noDefaults = false;
  if (file && /\.ya?ml$/.test(file)) {
    const path = resolve(context.cwd, file);
    const environment = readYaml(path);
    if (!environment) {
      unverified("the environment file is missing");
    }
    fileDirectory = dirname(path);
    noDefaults = (environment.channels || []).includes("nodefaults");
    channels.push(...(environment.channels || []));
    pipSection = (environment.dependencies || []).find(
      (entry) => entry?.pip,
    )?.pip;
  }
  channels = channels.map(String).filter((channel) => channel !== "nodefaults");
  if (!channels.length) {
    unverified("no channel is configured, so the default channels are used");
  }
  // Without a configured list, conda searches the default channels as well.
  // mamba 2 and micromamba have none of their own.
  if (
    context.tool === "conda" &&
    !configured.length &&
    !override &&
    !noDefaults
  ) {
    channels.push("defaults");
  }
  const defaults = envValue(env, "CONDA_DEFAULT_CHANNELS")
    ? listed(envValue(env, "CONDA_DEFAULT_CHANNELS"))
    : configs.map((rc) => rc.default_channels).findLast(Boolean);
  const custom = new Set(
    configs.flatMap((rc) => [
      ...Object.keys(rc.custom_channels || {}),
      ...Object.keys(rc.custom_multichannels || {}),
    ]),
  );
  for (const channel of channels) {
    if (custom.has(channel.split("/")[0])) {
      unverified("a custom conda channel is not followed");
    }
    for (const each of channel === "defaults"
      ? (defaults ?? ["https://repo.anaconda.com/pkgs/main"])
      : [channel]) {
      requireTrustedOrLocal(policy, channelUrl(each, alias), "a conda channel");
    }
  }
  if (!pipSection) {
    return passed({}, shell);
  }
  const options = pipSection.filter((line) => String(line).startsWith("-"));
  for (const line of pipSection.filter(
    (line) => !String(line).startsWith("-"),
  )) {
    checkRequirement(policy, line);
  }
  // conda runs pip in the directory of the environment file.
  const beside = { ...context, cwd: fileDirectory };
  return passed(checkPip(beside, { args: options.flatMap(words) }), shell);
}

function ryeCheck(context) {
  const shell = shellChanges(context);
  const env = childEnvironment(context);
  const { policy } = context;
  const [command] = context.toolArgs.filter((arg) => !arg.startsWith("-"));
  if (["config", "list", "show", "version"].includes(command)) {
    return passed({}, shell);
  }
  if (command === "run") {
    unverified("it runs the scripts of the project");
  }
  const dir = findUp(context.cwd, ["pyproject.toml"]) || context.cwd;
  const document = readToml(join(dir, "pyproject.toml"));
  const home = envValue(env, "RYE_HOME") || join(homeDirectory(env), ".rye");
  const sources = [
    ...(document?.tool?.rye?.sources || document?.tool?.rye?.source || []),
    ...(readToml(join(home, "config.toml"))?.sources || []),
  ];
  if (!sources.some((source) => source.name === "default")) {
    unverified("PyPI is the default source");
  }
  for (const source of sources) {
    if (source.type === "find-links") {
      requireTrustedOrLocal(policy, source.url, LINKS);
    } else {
      requireTrusted(policy, source.url, "a rye source");
    }
  }
  // rye installs with uv.
  const fallback = sources.find((source) => source.name === "default").url;
  for (const name of [
    "UV_INDEX",
    "UV_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
  ]) {
    for (const url of words(envValue(env, name))) {
      requireTrusted(policy, uvLocation(url), EXTRA);
    }
  }
  checkProjectReferences(policy, dir);
  return passed(pinned(env, "UV_DEFAULT_INDEX", fallback), shell);
}

/** hatch builds environments with pip or uv. */
function hatchCheck(context) {
  const shell = shellChanges(context);
  const { policy } = context;
  const positional = context.toolArgs.filter((arg) => !arg.startsWith("-"));
  if (["config", "version", "status"].includes(positional[0])) {
    return passed({}, shell);
  }
  if (positional[0] !== "env" && positional[0] !== "dep") {
    unverified("it runs scripts and build hooks of the project");
  }
  const dir =
    findUp(context.cwd, ["hatch.toml", "pyproject.toml"]) || context.cwd;
  const hatch = readToml(join(dir, "pyproject.toml"))?.tool?.hatch;
  for (const document of [hatch, readToml(join(dir, "hatch.toml"))]) {
    for (const environment of Object.values(document?.envs || {})) {
      for (const name of Object.keys(environment["env-vars"] || {})) {
        if (/^(PIP|UV)_/i.test(name)) {
          unverified("the project sets index variables for its environments");
        }
      }
      if (
        environment["pre-install-commands"]?.length ||
        environment["post-install-commands"]?.length
      ) {
        unverified("the project runs commands when it creates an environment");
      }
      for (const requirement of [
        ...(environment.dependencies || []),
        ...(environment["extra-dependencies"] || []),
      ]) {
        checkRequirement(policy, requirement);
      }
    }
  }
  const pipEnv = checkPip(context, { args: [] });
  const uvEnv = checkUvIndexes(context, new Map(), {}).env;
  checkProjectReferences(policy, dir);
  return passed({ ...pipEnv, ...uvEnv }, shell);
}

const CHECKS = {
  pip: pipCheck,
  "pip-compile": pipCompileCheck,
  pipx: pipxCheck,
  uv: uvCheck,
  uvx: uvCheck,
  poetry: poetryCheck,
  pdm: pdmCheck,
  pipenv: pipenvCheck,
  pixi: pixiCheck,
  conda: condaCheck,
  mamba: condaCheck,
  rye: ryeCheck,
  hatch: hatchCheck,
};

for (const tool of PACKAGE_TOOL_FAMILIES.python) {
  registerPreflight(tool, asPreflight(CHECKS[tool]));
}
