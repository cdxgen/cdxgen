/**
 * Pre-flight of `dotnet`, `nuget` and `msbuild` restores.
 *
 * NuGet asks every enabled source about every package, unless
 * `packageSourceMapping` routes the name. Restore is safe when each source an
 * internal name could be asked of is trusted or local. The configuration is
 * the one NuGet reads for the directory of the project or solution: the
 * machine's, the user's, then every nuget.config from the filesystem root
 * down, where `<clear />` drops what came before.
 *
 * Commands that restore nothing still evaluate the project, and MSBuild then
 * downloads the SDKs it names by version. An internal SDK is held to the same
 * sources.
 *
 * `--ignore-failed-sources` is removed, so that a trusted feed that fails is
 * an error rather than a smaller list of sources.
 */

import { basename, dirname, join, resolve } from "node:path";
import process from "node:process";

import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import { xml2js } from "../../parsers/xml.js";
import {
  ancestors,
  childBase,
  flagValues,
  homeDir,
  isDirectory,
  isTrustedLocation,
  listDirectory,
  madeSafe,
  readConfig,
  safe,
  settle,
  Unshowable,
  unsafe,
} from "./nativeShared.js";

const PUBLIC_SOURCE = "https://api.nuget.org/v3/index.json";

const CONFIG_NAMES = ["nuget.config", "NuGet.config", "NuGet.Config"];

const PROJECT_FILE = /\.(csproj|fsproj|vbproj|proj|sfproj|vcxproj)$/i;

const MSBUILD_FILE = /\.(csproj|fsproj|vbproj|proj|vcxproj|props|targets)$/i;

/** MSBuild properties that change where packages come from. */
const SOURCE_PROPERTIES = [
  "RestoreSources",
  "RestoreAdditionalProjectSources",
  "RestoreConfigFile",
];

const SOURCE_ELEMENT = new RegExp(
  `<\\s*(${SOURCE_PROPERTIES.join("|")})\\b`,
  "i",
);

const SOURCE_SWITCH = new RegExp(SOURCE_PROPERTIES.join("|"), "i");

const MAX_PROJECT_FILES = 3000;

const RESTORING = new Set([
  "add",
  "build",
  "msbuild",
  "pack",
  "publish",
  "restore",
  "run",
  "test",
  "watch",
]);

const elements = (node, name) =>
  (node?.elements ?? []).filter(
    (child) =>
      child.type === "element" &&
      (!name || child.name.toLowerCase() === name.toLowerCase()),
  );

const attribute = (node, name) =>
  Object.entries(node.attributes ?? {}).find(
    ([key]) => key.toLowerCase() === name,
  )?.[1];

/** Apply one NuGet configuration file over what came before it. */
function applyConfig(state, path) {
  const text = readConfig(path);
  if (text === undefined) {
    return false;
  }
  let root;
  try {
    root = elements(xml2js(text, { compact: false }), "configuration")[0];
  } catch {
    throw new Unshowable("a NuGet configuration file cannot be parsed");
  }
  if (!root) {
    throw new Unshowable("a NuGet configuration file cannot be parsed");
  }
  for (const [section, target] of [
    ["packageSources", state.sources],
    ["disabledPackageSources", state.disabled],
    ["packageSourceMapping", state.mapping],
  ]) {
    for (const child of elements(elements(root, section)[0])) {
      const kind = child.name.toLowerCase();
      const key = attribute(child, "key")?.toLowerCase();
      if (kind === "clear") {
        target.clear();
      } else if (kind === "remove") {
        target.delete(key);
      } else if (kind === "add") {
        target.set(key, attribute(child, "value"));
      } else if (kind === "packagesource") {
        target.set(
          key,
          elements(child, "package").map((each) =>
            String(attribute(each, "pattern") ?? "").toLowerCase(),
          ),
        );
      }
    }
  }
  return true;
}

function firstConfig(state, dir) {
  return CONFIG_NAMES.some((name) => applyConfig(state, join(dir, name)));
}

/**
 * The user directories the tool may read its configuration from, one at a
 * time: dotnet reads `.nuget` under its CLI home, and nuget.exe on Mono reads
 * `.config` as well.
 */
function userDirectories(tool, env) {
  if (process.platform === "win32" && env.APPDATA) {
    return [join(env.APPDATA, "NuGet")];
  }
  const home = (tool !== "nuget" && env.DOTNET_CLI_HOME) || homeDir(env);
  const found = [join(home, ".nuget", "NuGet")];
  if (tool === "nuget") {
    found.push(join(home, ".config", "NuGet"));
  }
  return found;
}

function machineDirectories(env) {
  const bases =
    process.platform === "win32"
      ? [env["ProgramFiles(x86)"]]
      : [
          env.NUGET_COMMON_APPLICATION_DATA,
          "/etc/opt",
          "/usr/local/share",
          "/Library/Application Support",
        ];
  return bases.filter(Boolean).map((base) => join(base, "NuGet", "Config"));
}

function defaultsDirectories(env) {
  const bases =
    process.platform === "win32"
      ? [env["ProgramFiles(x86)"] && join(env["ProgramFiles(x86)"], "NuGet")]
      : [
          env.XDG_DATA_HOME || join(homeDir(env), ".local", "share"),
          "/usr/local/share",
        ];
  return bases.filter(Boolean);
}

/** The sources, disabled sources and mapping in effect for a directory. */
function readNuGetConfig(dir, env, configFile, user) {
  const state = {
    sources: new Map(),
    disabled: new Map(),
    mapping: new Map(),
  };
  if (configFile) {
    if (!applyConfig(state, configFile)) {
      throw new Unshowable("the named NuGet configuration file is missing");
    }
    return state;
  }
  const applyAll = (directory) => {
    for (const entry of listDirectory(directory)) {
      if (/\.config$/i.test(entry.name)) {
        applyConfig(state, join(directory, entry.name));
      }
    }
  };
  // An administrator's defaults file only adds sources.
  for (const base of defaultsDirectories(env)) {
    applyConfig(state, join(base, "NuGetDefaults.Config"));
  }
  machineDirectories(env).forEach(applyAll);
  if (!firstConfig(state, user)) {
    // NuGet writes a user file that names nuget.org when there is none.
    state.sources.set("nuget.org", PUBLIC_SOURCE);
  }
  applyAll(join(user, "config"));
  for (const each of ancestors(dir).reverse()) {
    firstConfig(state, each);
  }
  return state;
}

function expand(value, env) {
  return String(value ?? "").replace(
    /%([^%]+)%/g,
    (whole, name) => env[name] ?? whole,
  );
}

/**
 * The names of the sources an internal pattern could be asked of, given a
 * source mapping. NuGet picks the most specific mapping pattern of a package,
 * and asks nobody about a package no pattern matches.
 */
function mappedSources(mapping, descriptor) {
  const prefix = descriptor.literalPrefix;
  const rules = [...mapping].flatMap(([source, patterns]) =>
    patterns.map((pattern) => ({
      source,
      wildcard: pattern.endsWith("*"),
      text: pattern.replace(/\*$/, ""),
    })),
  );
  // Patterns that cover every name under the prefix, of which the longest
  // applies, and patterns that are more specific than the prefix.
  const covering = rules.filter(
    (rule) => rule.wildcard && prefix.startsWith(rule.text),
  );
  const longest = Math.max(-1, ...covering.map((rule) => rule.text.length));
  return [
    ...covering.filter((rule) => rule.text.length === longest),
    ...rules.filter(
      (rule) => rule.text.startsWith(prefix) && !covering.includes(rule),
    ),
  ].map((rule) => rule.source);
}

function isExposed(state, env, policy) {
  const enabled = [...state.sources].filter(
    ([key]) => String(state.disabled.get(key)).toLowerCase() !== "true",
  );
  const untrusted = new Set(
    enabled
      .filter(([, value]) => !isTrustedLocation(policy, expand(value, env)))
      .map(([key]) => key),
  );
  if (!untrusted.size) {
    return false;
  }
  if (![...state.mapping.values()].some((patterns) => patterns.length)) {
    return true;
  }
  return policy
    .internalPatternsFor("nuget")
    .some((descriptor) =>
      mappedSources(state.mapping, descriptor).some((source) =>
        untrusted.has(source),
      ),
    );
}

/** The SDKs an MSBuild file names, which are packages when not built in. */
function sdkNames(text) {
  const names = [];
  for (const [, list] of text.matchAll(
    /<(?:(?:Project|Import)\b[^>]*?\bSdk|Sdk\b[^>]*?\bName)\s*=\s*["']([^"']+)["']/gi,
  )) {
    names.push(...list.split(";").map((each) => each.split("/")[0].trim()));
  }
  return names;
}

/** The SDKs `msbuild-sdks` of a global.json names. It may hold comments. */
function globalJsonSdks(text) {
  const block = text.match(/"msbuild-sdks"\s*:\s*\{([^}]*)\}/)?.[1] ?? "";
  return [...block.matchAll(/"([^"]+)"\s*:/g)].map((found) => found[1]);
}

/**
 * Read the MSBuild files of a project directory and of its parents.
 *
 * @returns {{sdks: string[], configured: string[]}} The SDKs they name, and
 *   the directories below `dir` that hold a nuget.config
 * @throws {Unshowable} When a restore would take its sources from one of them
 */
function scanProject(dir, restoring) {
  const sdks = [];
  const configured = [];
  const check = (file, pattern) => {
    const text = readConfig(file) ?? "";
    if (restoring && pattern.test(text)) {
      throw new Unshowable("an MSBuild file chooses the package sources");
    }
    sdks.push(...sdkNames(text));
  };
  for (const each of ancestors(dir)) {
    for (const name of [
      "Directory.Build.props",
      "Directory.Build.targets",
      "Directory.Packages.props",
    ]) {
      check(join(each, name), SOURCE_ELEMENT);
    }
    check(join(each, "Directory.Build.rsp"), SOURCE_SWITCH);
    sdks.push(...globalJsonSdks(readConfig(join(each, "global.json")) ?? ""));
  }
  const queue = [dir];
  let count = 0;
  while (queue.length) {
    const current = queue.shift();
    for (const entry of listDirectory(current)) {
      if (++count > MAX_PROJECT_FILES * 10) {
        throw new Unshowable("it has too many files to check");
      }
      const path = join(current, entry.name);
      if (entry.isDirectory()) {
        if (!["bin", "obj", "node_modules", ".git"].includes(entry.name)) {
          queue.push(path);
        }
      } else if (MSBUILD_FILE.test(entry.name)) {
        check(path, SOURCE_ELEMENT);
      } else if (/\.rsp$/i.test(entry.name)) {
        check(path, SOURCE_SWITCH);
      } else if (entry.name.toLowerCase() === "nuget.config") {
        configured.push(current);
      }
    }
  }
  return { sdks, configured };
}

/** The directories of the target and of the projects it names. */
function restoreDirectories(target) {
  const found = new Set();
  const queue = [];
  if (isDirectory(target)) {
    found.add(target);
    queue.push(
      ...listDirectory(target)
        .filter((entry) => /\.(slnx?|[a-z]*proj)$/i.test(entry.name))
        .map((entry) => join(target, entry.name)),
    );
  } else {
    found.add(dirname(target));
    queue.push(target);
  }
  const seen = new Set();
  while (queue.length) {
    const file = queue.shift();
    if (seen.has(file)) {
      continue;
    }
    seen.add(file);
    if (seen.size > MAX_PROJECT_FILES) {
      throw new Unshowable("it has too many projects to check");
    }
    found.add(dirname(file));
    const text = readConfig(file) ?? "";
    const references = /\.slnx?$/i.test(file)
      ? text.matchAll(/"([^"\n]+\.[a-z]*proj)"/gi)
      : text.matchAll(/<ProjectReference[^>]*?\bInclude\s*=\s*["']([^"']+)/gi);
    for (const [, reference] of references) {
      for (const each of reference.split(";")) {
        queue.push(resolve(dirname(file), each.replaceAll("\\", "/").trim()));
      }
    }
  }
  return [...found];
}

/** Flags whose value is a directory or a file that is not what is restored. */
const PATH_FLAGS = new Set([
  "-o",
  "--output",
  "-s",
  "--source",
  "-source",
  "--packages",
  "--configfile",
  "-configfile",
  "-packagesdirectory",
  "-outputdirectory",
  "-solutiondirectory",
  "--artifacts-path",
  "--results-directory",
  "--lock-file-path",
]);

/** The project, solution or directory the command restores. */
function restoreTarget(toolArgs, cwd) {
  const named = toolArgs.find(
    (arg, at) =>
      !arg.startsWith("-") &&
      !PATH_FLAGS.has(toolArgs[at - 1]?.toLowerCase()) &&
      (/\.slnx?$|packages\.config$/i.test(arg) ||
        PROJECT_FILE.test(basename(arg)) ||
        isDirectory(resolve(cwd, arg))),
  );
  return named ? resolve(cwd, named) : cwd;
}

/** Whether the command restores packages, or cannot be told apart. */
function restoreKind(tool, toolArgs) {
  const words = toolArgs.filter((arg) => !arg.startsWith("-"));
  const versionOnly =
    toolArgs.some((arg) => /^[-/]{1,2}version$/i.test(arg)) &&
    words.length <= 1;
  const restores = toolArgs.some((arg) =>
    /^[-/]{1,2}(restore|t:.*restore|target:.*restore)/i.test(arg),
  );
  if (tool === "msbuild") {
    return restores ? "restore" : versionOnly ? "none" : "unknown";
  }
  if (tool === "nuget") {
    return words[0] === "restore" ? "restore" : "unknown";
  }
  const [subcommand] = words;
  if (subcommand === "msbuild") {
    return restores ? "restore" : "none";
  }
  if (RESTORING.has(subcommand)) {
    return toolArgs.includes("--no-restore") ? "none" : "restore";
  }
  if (["clean", "sln", "reference", "help"].includes(subcommand)) {
    return "none";
  }
  if (
    subcommand === "list" &&
    !toolArgs.some((arg) => /^--(outdated|deprecated|vulnerable)$/.test(arg))
  ) {
    return "none";
  }
  return "unknown";
}

function checkDotnet({ tool, toolArgs, args, cwd, options, policy }) {
  const kind = restoreKind(tool, toolArgs);
  const words = toolArgs.filter((arg) => !arg.startsWith("-"));
  if (
    kind === "none" &&
    (words[0] === "help" ||
      (words.length <= 1 &&
        toolArgs.some((arg) => /^[-/]{1,2}version$/i.test(arg))))
  ) {
    return safe();
  }
  if (kind === "unknown" || !policy.internalPatternsFor("nuget").length) {
    return unsafe("this command cannot be checked");
  }
  const env = childBase(options);
  const overrides = SOURCE_PROPERTIES.map((name) => name.toLowerCase());
  const restoring = kind !== "none";
  if (
    restoring &&
    (Object.entries(env).some(
      ([name, value]) => value && overrides.includes(name.toLowerCase()),
    ) ||
      toolArgs.some((arg) => SOURCE_SWITCH.test(arg)))
  ) {
    return unsafe("the package sources are set by an MSBuild property");
  }
  const target = restoreTarget(toolArgs, cwd);
  const directories = restoreDirectories(target);
  const scans = directories.map((dir) => scanProject(dir, restoring));
  const internalSdk = scans
    .flatMap((scan) => scan.sdks)
    .some((name) => policy.isInternal({ type: "nuget", name }));
  if (!restoring && !internalSdk) {
    return safe();
  }
  if (isDirectory(target)) {
    directories.push(...scans.flatMap((scan) => scan.configured));
  }
  // `-s` names a source for dotnet restore, and the settings file for
  // dotnet test. `-Source` is the flag of nuget.
  const sources = flagValues(
    toolArgs,
    "--source",
    "-Source",
    ...(["restore", "build", "add", "publish", "pack"].includes(words[0])
      ? ["-s"]
      : []),
  );
  const configFile = flagValues(toolArgs, "--configfile", "-ConfigFile")[0];
  if (sources.length) {
    if (!sources.every((source) => isTrustedLocation(policy, source))) {
      return unsafe("an untrusted package source is given on the command line");
    }
  } else {
    const roots = [...directories];
    if (tool === "nuget") {
      roots.push(join(directories[0], ".nuget"));
    }
    const named = configFile && resolve(cwd, configFile);
    const exposed = roots.some((dir) =>
      userDirectories(tool, env).some((user) =>
        isExposed(readNuGetConfig(dir, env, named, user), env, policy),
      ),
    );
    if (exposed) {
      return unsafe(
        "a NuGet source that is not trusted could be asked about an internal package, map the internal ids to a trusted source",
      );
    }
  }
  const kept = args?.filter((arg) => arg !== "--ignore-failed-sources");
  return kept && kept.length !== args.length
    ? madeSafe({ args: kept })
    : safe();
}

registerPreflight(PACKAGE_TOOL_FAMILIES.dotnet, settle(checkDotnet));
