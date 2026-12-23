/**
 * The pre-flight check of Maven, its wrapper and the Maven daemon.
 *
 * Maven asks every repository it knows about an artifact: the ones of the
 * settings, of the POM, of its parents, of active profiles and of the POMs of
 * dependencies. Only a mirror in the settings reaches all of them, so a run is
 * safe when the effective settings send every repository to a trusted host and
 * no mirror sends any to another one. When they do not, and
 * `MAVEN_CENTRAL_MIRROR` or `MAVEN_CENTRAL_URL` names a repository on a
 * trusted host, the run gets a temporary copy of the user's settings with a
 * mirror of everything added. Anything else is unsafe.
 *
 * Remote repository filtering of Maven Resolver is not used. Its group filter
 * compares group ids case-sensitively and by whole segments, while a pattern
 * ignores case and may end inside a segment, and it takes one file per
 * repository id, so a repository that only a dependency's POM declares would
 * not be filtered.
 *
 * What this cannot cover: build extensions, plugins and the wrapper script are
 * programs, and one that opens its own connections is not bound by the
 * settings.
 */

import "../../core/directoryOrder.js";

import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { userInfo } from "node:os";
import { basename, delimiter, dirname, join, resolve } from "node:path";
import process from "node:process";

import { readEnvironmentVariable } from "../../core/activity.js";
import { parseMavenArgs } from "../../core/env.js";
import {
  getTmpDir,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeWriteSync,
} from "../../core/fs.js";
import {
  PACKAGE_TOOL_FAMILIES,
  registerPreflight,
} from "../../core/packageTools.js";
import { xml2js } from "../../parsers/xml.js";

const MIRROR_ID = "cdxgen-internal-mirror";

/** Options that name a settings file, and the file each one replaces. */
const SETTINGS_FLAGS = new Map([
  ["-s", "user"],
  ["--settings", "user"],
  ["-gs", "global"],
  ["--global-settings", "global"],
  ["-is", "global"],
  ["--install-settings", "global"],
  ["-ps", "project"],
  ["--project-settings", "project"],
]);

/** System properties that move the settings or the route of requests. */
const ROUTE_PROPERTIES = [
  "user.home",
  "maven.conf",
  "maven.home",
  "maven.user.",
  "maven.installation.",
  "maven.project.",
  "maven.settings",
  "http.",
  "https.",
  "socks",
  "java.net.",
  "javax.net.",
  "aether.offline.",
  "aether.connector.http.",
  "aether.transport.",
];

/**
 * Read a variable of the child process a check is for.
 *
 * @param {Object} [options] Spawn options
 * @returns {(name: string) => string|undefined}
 */
export function childVariables(options) {
  return (name) =>
    options?.env ? options.env[name] : readEnvironmentVariable(name);
}

/**
 * The home directory Java reports as `user.home`, which on Unix comes from the
 * password database rather than from `HOME`.
 *
 * @param {(name: string) => string|undefined} variable Child environment
 * @param {Map<string, string>} [properties] System properties of the operator
 * @returns {string}
 */
export function javaUserHome(variable, properties) {
  const chosen = properties?.get("user.home");
  if (chosen) {
    return chosen;
  }
  if (process.platform === "win32") {
    return variable("USERPROFILE") || "";
  }
  let home;
  try {
    home = userInfo().homedir;
  } catch {
    home = undefined;
  }
  return home && home !== "/" ? home : variable("HOME") || "";
}

/**
 * The `-D` system properties among some arguments; the last value wins.
 *
 * @param {string[]} args Arguments
 * @returns {Map<string, string>}
 */
export function systemProperties(args) {
  const properties = new Map();
  for (let i = 0; i < args.length; i++) {
    let text;
    if (args[i] === "-D" || args[i] === "--define") {
      text = args[++i] || "";
    } else if (args[i].startsWith("-D")) {
      text = args[i].slice(2);
    } else if (args[i].startsWith("--define=")) {
      text = args[i].slice("--define=".length);
    } else {
      continue;
    }
    const at = text.indexOf("=");
    properties.set(
      at < 0 ? text : text.slice(0, at),
      at < 0 ? "true" : text.slice(at + 1),
    );
  }
  return properties;
}

/**
 * Whether JVM options that a scanned project supplies only size or tune the
 * JVM. Agents, class paths, argument files and route properties are not.
 *
 * @param {string[]} tokens Options
 * @param {(key: string) => boolean} forbidden Property names that are refused
 * @returns {boolean}
 */
export function isHarmlessJvmOptions(tokens, forbidden) {
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (/^--(add-opens|add-exports|add-reads|add-modules)$/.test(token)) {
      i++;
    } else if (token.startsWith("-D")) {
      const key = token.slice(2).split("=")[0];
      if (forbidden(key)) {
        return false;
      }
    } else if (
      !/^(-X(mx|ms|ss|mn)|-XX:|-Xshare|-Xverify|-server$|-ea$|-enableassertions$|--add-|--enable-|--illegal-access|-verbose)/.test(
        token,
      ) ||
      /^-XX:(\+?Flags|VMOptionsFile|OnError|OnOutOfMemoryError|SharedArchiveFile)/.test(
        token,
      )
    ) {
      return false;
    }
  }
  return true;
}

function isRouteProperty(key) {
  return ROUTE_PROPERTIES.some((prefix) => key.startsWith(prefix));
}

/** Read a file that may be absent; an unreadable one throws. */
export function readOptionalFile(path) {
  if (!safeExistsSync(path)) {
    return undefined;
  }
  return readFileSync(path, "utf-8");
}

/**
 * The settings files some arguments name. `ambiguous` is set for a spelling
 * that Maven may accept and this does not follow.
 */
function readSettingsArgs(args) {
  const files = {};
  const rest = [];
  let ambiguous = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const equals = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const flag = equals < 0 ? arg : arg.slice(0, equals);
    const kind = SETTINGS_FLAGS.get(flag);
    if (kind) {
      const value = equals < 0 ? args[++i] : arg.slice(equals + 1);
      if (!value || value.includes("${")) {
        ambiguous = true;
      } else if (files[kind] === undefined) {
        // Maven takes the first of a repeated option.
        files[kind] = { value, at: rest.length };
      }
      continue;
    }
    // Attached values and abbreviated long options.
    if (
      /^-(s|gs|ps|is)./.test(arg) ||
      /^-(settings|global-settings)/.test(arg) ||
      (flag.startsWith("--") &&
        flag.length > 4 &&
        [
          "--settings",
          "--global-settings",
          "--project-settings",
          "--install-settings",
        ].some((long) => long.startsWith(flag)))
    ) {
      ambiguous = true;
    }
    rest.push(arg);
  }
  return { files, ambiguous };
}

function elements(node, name) {
  const found = node?.[name];
  if (!found) {
    return [];
  }
  return Array.isArray(found) ? found : [found];
}

function textOf(node, name) {
  const element = elements(node, name)[0];
  return String(element?._text ?? element?._cdata ?? "").trim();
}

/**
 * Whether an element could mean something else to Maven than to this reader: a
 * prefixed name, or a value that a comment or a CDATA section splits, which
 * Maven joins.
 */
function isAmbiguousElement(node) {
  if (Array.isArray(node)) {
    return node.some(isAmbiguousElement);
  }
  if (!node || typeof node !== "object") {
    return false;
  }
  const texts = [node._text, node._cdata].flat().filter((t) => t !== undefined);
  return (
    texts.length > 1 ||
    Object.entries(node).some(
      ([name, child]) =>
        !name.startsWith("_") &&
        (name.includes(":") || isAmbiguousElement(child)),
    )
  );
}

/**
 * The mirrors and proxies of a settings file. `${env.NAME}` is expanded only
 * in files that are not the scanned project's.
 */
function parseSettings(content, variable, fromProject) {
  if (content.includes("<!DOCTYPE")) {
    return undefined;
  }
  let document;
  try {
    document = xml2js(content, { compact: true });
  } catch {
    return undefined;
  }
  const root = document.settings;
  if (!root || isAmbiguousElement(root)) {
    return undefined;
  }
  const expand = (value) => {
    if (!value.includes("${")) {
      return value;
    }
    if (fromProject) {
      return undefined;
    }
    let missing = false;
    const expanded = value.replace(/\$\{env\.([^}]+)\}/g, (_all, name) => {
      const found = variable(name);
      missing ||= found === undefined;
      return found ?? "";
    });
    return missing || expanded.includes("${") ? undefined : expanded;
  };
  const mirrors = elements(root, "mirrors")
    .flatMap((list) => elements(list, "mirror"))
    .map((mirror) => ({
      id: textOf(mirror, "id"),
      url: expand(textOf(mirror, "url")),
      mirrorOf: textOf(mirror, "mirrorOf")
        .split(",")
        .map((token) => token.trim())
        .filter(Boolean),
      blocked: textOf(mirror, "blocked") === "true",
      layouts: textOf(mirror, "mirrorOfLayouts"),
    }));
  const proxies = elements(root, "proxies")
    .flatMap((list) => elements(list, "proxy"))
    .filter((proxy) => textOf(proxy, "active") !== "false")
    .map((proxy) => expand(textOf(proxy, "host")));
  return { mirrors, proxies };
}

/** Whether a `file:` URL stays on this disk; with a host it is a share. */
export function isLocalFileUrl(url) {
  return !/^file:(\/\/(?!\/)|\/{4})/i.test(url);
}

/** Whether a repository URL stays on this machine's disk or a trusted host. */
function isAllowedUrl(url, policy) {
  if (!url) {
    return false;
  }
  if (url.startsWith("file:")) {
    return isLocalFileUrl(url);
  }
  return /^https?:\/\//i.test(url) && policy.isTrustedHost(url);
}

/** Whether a POM of the project declares a repository on the loopback. */
function declaresLoopbackRepository(root) {
  const queue = [root];
  let seen = 0;
  while (queue.length) {
    const dir = queue.shift();
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (++seen > 20000) {
        return true;
      }
      if (entry.isDirectory()) {
        if (!["node_modules", "target", ".git"].includes(entry.name)) {
          queue.push(join(dir, entry.name));
        }
      } else if (
        (entry.name === "pom.xml" || entry.name.endsWith(".pom")) &&
        /<url>\s*https?:\/\/(localhost|127\.|\[::1\]|0\.0\.0\.0)/i.test(
          readFileSync(join(dir, entry.name), "utf-8"),
        )
      ) {
        return true;
      }
    }
  }
  return false;
}

/** Whether the mirrors reach every repository there could be. */
function mirrorsCoverEverything(mirrors, projectRoot) {
  const usable = mirrors.filter(
    (mirror) =>
      !mirror.layouts || ["*", "default,legacy"].includes(mirror.layouts),
  );
  return usable.some((mirror) => {
    const everything = mirror.mirrorOf.includes("*");
    if (!everything && !mirror.mirrorOf.includes("external:*")) {
      return false;
    }
    const excluded = mirror.mirrorOf
      .filter((token) => token.startsWith("!"))
      .map((token) => token.slice(1));
    const covered = excluded.every((id) =>
      usable.some((other) => other.mirrorOf.includes(id)),
    );
    // `external:*` leaves repositories on the loopback alone.
    return covered && (everything || !declaresLoopbackRepository(projectRoot));
  });
}

/** The installation settings of the Maven a command runs. */
function installationSettings(command, variable, cwd) {
  const words = String(command).trim();
  let executable;
  if (/[\\/]/.test(words)) {
    executable = resolve(cwd, words);
  } else {
    for (const dir of String(variable("PATH") || "").split(delimiter)) {
      const candidate = join(dir, words);
      if (dir && safeExistsSync(candidate)) {
        executable = candidate;
        break;
      }
    }
  }
  if (!executable || !safeExistsSync(executable)) {
    return undefined;
  }
  const bin = dirname(realpathSync(executable));
  return [
    join(bin, "..", "libexec", "conf", "settings.xml"),
    join(bin, "..", "conf", "settings.xml"),
  ].find((path) => safeExistsSync(path));
}

function isInside(path, root) {
  return path === root || path.startsWith(join(root, "/"));
}

/** What one reading of the command line comes to. */
function analyze(args, run) {
  const { policy, variable, cwd, projectRoot } = run;
  const cli = readSettingsArgs(args);
  const config = readSettingsArgs(run.configArgs);
  if (cli.ambiguous || config.ambiguous) {
    return { problem: "its settings options cannot be followed" };
  }
  const named = (kind) => {
    const file = cli.files[kind] || config.files[kind];
    return file ? resolve(cwd, file.value) : undefined;
  };
  const operatorFile = (path) => ({ path, required: false });
  const userFile = named("user");
  const globalFile = named("global");
  const projectFile = named("project");
  const globalPath = globalFile || run.installationSettings;
  // In the order Maven lets one file's mirror replace another's of the same id.
  const files = [
    userFile
      ? { path: userFile, required: true }
      : operatorFile(join(run.home, ".m2", "settings.xml")),
    ...[
      projectFile,
      safeExistsSync(join(projectRoot, ".mvn", "settings.xml"))
        ? join(projectRoot, ".mvn", "settings.xml")
        : undefined,
    ]
      .filter(Boolean)
      .map((path) => ({ path, required: true, onlyHarm: true })),
    globalFile
      ? { path: globalFile, required: true }
      : operatorFile(globalPath),
  ];
  const mirrors = [];
  const ids = new Set();
  const all = [];
  const projectIds = new Set();
  for (const { path, required, onlyHarm } of files) {
    if (!path) {
      continue;
    }
    const content = readOptionalFile(path);
    if (content === undefined) {
      if (required) {
        return { problem: "a settings file it is given cannot be read" };
      }
      continue;
    }
    const fromProject = isInside(path, projectRoot) || isInside(path, cwd);
    const settings = parseSettings(content, variable, fromProject);
    if (!settings) {
      return { problem: "a settings file of it cannot be understood" };
    }
    all.push(...settings.mirrors);
    for (const mirror of settings.mirrors) {
      if (onlyHarm) {
        projectIds.add(mirror.id);
      } else if (!mirror.id || !ids.has(mirror.id)) {
        mirrors.push({ ...mirror, global: path === globalPath });
        ids.add(mirror.id);
      }
    }
    if (
      fromProject &&
      settings.proxies.some((host) => !host || !policy.isTrustedHost(host))
    ) {
      return { problem: "a settings file of the project sets a proxy" };
    }
  }
  if (
    all.some((mirror) => !mirror.blocked && !isAllowedUrl(mirror.url, policy))
  ) {
    return { problem: "a mirror in its settings points at an untrusted host" };
  }
  // In Maven 4 a mirror of the project settings replaces the global one of the
  // same id, and Maven 3 does not read them, so both have to be covered.
  const unshadowed = mirrors.filter(
    (mirror) => !(mirror.global && projectIds.has(mirror.id)),
  );
  if (!mirrorsCoverEverything(unshadowed, projectRoot)) {
    return {
      problem: "no mirror on a trusted host covers every repository",
    };
  }
  return {};
}

/** The nearest directory with `.mvn`, which Maven takes as the root. */
function mavenRoot(start) {
  for (let dir = start; ; dir = dirname(dir)) {
    if (safeExistsSync(join(dir, ".mvn"))) {
      return dir;
    }
    if (dirname(dir) === dir) {
      return start;
    }
  }
}

/**
 * Where Maven's script starts to look for `.mvn`. It knows `-f` and `--file`
 * only as words of their own.
 */
function startDirectory(args, cwd) {
  const at = args.findIndex((arg) => arg === "-f" || arg === "--file");
  const value = at < 0 ? undefined : args[at + 1];
  if (!value) {
    return cwd;
  }
  const target = resolve(cwd, value);
  return safeExistsSync(target) && statSync(target).isDirectory()
    ? target
    : dirname(target);
}

/**
 * The arguments of `.mvn/maven.config`. Maven 3.9 and later take each line as
 * one argument, earlier versions split it, so a settings option that does not
 * start its line cannot be followed.
 */
function readMavenConfig(projectRoot) {
  const lines = (
    readOptionalFile(join(projectRoot, ".mvn", "maven.config")) || ""
  )
    .split("\n")
    .filter((line) => !line.trim().startsWith("#"))
    .map((line) => parseMavenArgs(line.trim()));
  return {
    args: lines.flat(),
    ambiguous: lines.some((words) =>
      words.slice(1).some((word) => SETTINGS_FLAGS.has(word.split("=")[0])),
    ),
  };
}

/** Arguments without the global settings cdxgen itself added. */
function withoutAddedGlobalSettings(args, run) {
  const kept = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "-gs" && args[i + 1]) {
      const path = resolve(run.cwd, args[i + 1]);
      if (
        basename(dirname(path)).startsWith("cdxgen-maven-mirror-") ||
        isInside(path, run.projectRoot) ||
        isInside(path, run.cwd)
      ) {
        i++;
        continue;
      }
    }
    kept.push(args[i]);
  }
  return kept;
}

function withoutUserSettings(args) {
  const kept = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "-s" || args[i] === "--settings") {
      i++;
    } else if (!args[i].startsWith("--settings=")) {
      kept.push(args[i]);
    }
  }
  return kept;
}

/** The repository on a trusted host that may stand for every repository. */
function trustedRepository(run) {
  return [
    run.variable("MAVEN_CENTRAL_MIRROR"),
    run.variable("MAVEN_CENTRAL_URL"),
  ].find(
    (url) =>
      /^https?:\/\/[^<>&\s]+$/.test(url || "") && run.policy.isTrustedHost(url),
  );
}

/** The user's settings with a mirror of everything added. */
function mirrorEverything(content, url) {
  const mirror = `<mirror><id>${MIRROR_ID}</id><url>${url}</url><mirrorOf>*</mirrorOf></mirror>`;
  if (content === undefined) {
    return `<?xml version="1.0" encoding="UTF-8"?>\n<settings><mirrors>${mirror}</mirrors></settings>\n`;
  }
  // Comments go, so that the mirror is not written inside one.
  let text = "";
  for (let at = 0; at < content.length; ) {
    const start = content.indexOf("<!--", at);
    const end = start < 0 ? -1 : content.indexOf("-->", start);
    if (end < 0) {
      text += content.slice(at);
      break;
    }
    text += content.slice(at, start);
    at = end + 3;
  }
  for (const [mark, replacement] of [
    ["</mirrors>", `${mirror}</mirrors>`],
    ["<mirrors/>", `<mirrors>${mirror}</mirrors>`],
    ["</settings>", `<mirrors>${mirror}</mirrors></settings>`],
  ]) {
    if (text.includes(mark)) {
      return text.replace(mark, () => replacement);
    }
  }
  return undefined;
}

function samePrefix(toolArgs, args) {
  const all = (args || []).map(String);
  return (
    all.length === toolArgs.length && all.every((arg, i) => arg === toolArgs[i])
  );
}

/**
 * The pre-flight check of `mvn`, `mvnw` and `mvnd`.
 *
 * @param {Object} context What `registerPreflight` hands to a check
 * @returns {{verdict: string, args?: string[], cleanup?: Function, reason?: string}}
 */
export function mavenPreflight({
  command,
  args,
  options,
  cwd,
  policy,
  toolArgs,
}) {
  // Stopping or listing the daemons resolves nothing.
  if (
    toolArgs.length &&
    toolArgs.every((arg) => ["--stop", "--status"].includes(arg))
  ) {
    return { verdict: "safe" };
  }
  const unsafe = (reason) => ({ verdict: "unsafe", reason });
  const variable = childVariables(options);
  const workingDir = resolve(cwd);
  const wrapper = /mvnw(\.cmd|\.bat)?["']?$/i.test(String(command).trim());
  const basedir = variable("MAVEN_BASEDIR");
  const projectRoot = basedir
    ? resolve(workingDir, basedir)
    : mavenRoot(startDirectory(toolArgs, workingDir));
  const config = readMavenConfig(projectRoot);
  if (config.ambiguous) {
    return unsafe("its settings options cannot be followed");
  }
  const configArgs = config.args;
  if ([...systemProperties(configArgs).keys()].some(isRouteProperty)) {
    return unsafe("its project configuration changes how requests are routed");
  }
  const jvmConfig = readOptionalFile(join(projectRoot, ".mvn", "jvm.config"));
  if (
    jvmConfig &&
    !isHarmlessJvmOptions(
      jvmConfig
        .split("\n")
        .filter((line) => !line.trim().startsWith("#"))
        .flatMap((line) => parseMavenArgs(line.trim())),
      isRouteProperty,
    )
  ) {
    return unsafe("its project gives the JVM options that cannot be checked");
  }
  for (const name of ["maven-user.properties", "maven-system.properties"]) {
    if (safeExistsSync(join(projectRoot, ".mvn", name))) {
      return unsafe("its project sets Maven properties that cannot be checked");
    }
  }
  const mavenArgs = parseMavenArgs(variable("MAVEN_ARGS"));
  const operatorProperties = systemProperties([
    ...parseMavenArgs(variable("JAVA_TOOL_OPTIONS")),
    ...parseMavenArgs(variable("JDK_JAVA_OPTIONS")),
    ...parseMavenArgs(variable("MAVEN_OPTS")),
    ...mavenArgs,
    ...toolArgs,
  ]);
  const home = javaUserHome(variable, operatorProperties);
  if (!variable("MAVEN_SKIP_RC")) {
    for (const path of [
      "/etc/mavenrc",
      join(variable("HOME") || "", ".mavenrc"),
    ]) {
      if (
        /^[^#\n]*(MAVEN_ARGS|MAVEN_CONFIG|-Duser\.home|-Dmaven\.(conf|home|user|installation))/m.test(
          readOptionalFile(path) || "",
        )
      ) {
        return unsafe("a mavenrc file changes its arguments");
      }
    }
  }
  const run = {
    policy,
    variable,
    cwd: workingDir,
    projectRoot,
    configArgs,
    home,
    installationSettings: wrapper
      ? undefined
      : installationSettings(command, variable, workingDir),
  };
  // MAVEN_ARGS is read from Maven 3.9 on, and MAVEN_CONFIG by older wrappers,
  // so the run has to hold with and without them.
  const extras = [
    mavenArgs,
    wrapper ? parseMavenArgs(variable("MAVEN_CONFIG")) : [],
  ].filter((extra) => extra.length);
  const check = (candidate) => {
    for (const extra of [[], ...extras]) {
      const { problem } = analyze([...extra, ...candidate], run);
      if (problem) {
        return problem;
      }
    }
    return undefined;
  };
  const problem = check(toolArgs);
  if (!problem) {
    return { verdict: "safe" };
  }
  // A wrapped or shell command line cannot be rewritten.
  if (!samePrefix(toolArgs, args)) {
    return unsafe(problem);
  }
  const stripped = withoutAddedGlobalSettings(toolArgs, run);
  if (stripped.length !== toolArgs.length && !check(stripped)) {
    return { verdict: "made-safe", args: stripped };
  }
  const url = trustedRepository(run);
  if (!url) {
    return unsafe(problem);
  }
  const chosen = readSettingsArgs(stripped).files.user?.value;
  const base = chosen
    ? resolve(workingDir, chosen)
    : join(home, ".m2", "settings.xml");
  const content = mirrorEverything(
    isInside(base, projectRoot) || isInside(base, workingDir)
      ? undefined
      : readOptionalFile(base),
    url,
  );
  if (content === undefined) {
    return unsafe(problem);
  }
  // It holds the user's server credentials, in a directory only they can read.
  const directory = safeMkdtempSync(join(getTmpDir(), "cdxgen-mvn-internal-"));
  const cleanup = () => safeRmSync(directory, { recursive: true, force: true });
  const settingsFile = join(directory, "settings.xml");
  safeWriteSync(settingsFile, content, { mode: 0o600 });
  const shellSafe =
    options?.shell && /\s/.test(settingsFile)
      ? `"${settingsFile}"`
      : settingsFile;
  const rewritten = [...withoutUserSettings(stripped), "-s", shellSafe];
  // The check reads the path without the quotes a shell takes off.
  const remaining = check([...rewritten.slice(0, -1), settingsFile]);
  if (remaining) {
    cleanup();
    return unsafe(remaining);
  }
  return { verdict: "made-safe", args: rewritten, cleanup };
}

registerPreflight(PACKAGE_TOOL_FAMILIES.maven, mavenPreflight);
