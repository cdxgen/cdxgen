/**
 * Helpers of the JavaScript and Python pre-flight checks: reading the
 * configuration files a tool reads, its flags and variables, and deciding
 * whether a configured location is trusted.
 */

import "../../core/directoryOrder.js";

import { readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, delimiter, dirname, join, resolve } from "node:path";
import process from "node:process";

import { parse as parseToml } from "smol-toml";

import { parse as parseYaml } from "../../core/yaml.js";

/** A configuration that cannot be shown safe. The message is printed. */
export class Unverified extends Error {}

/**
 * Stop the check.
 *
 * @param {string} reason Words that name no pattern, host or package
 * @returns {never}
 */
export function unverified(reason) {
  throw new Unverified(reason);
}

/**
 * Turn a check that throws `Unverified` into a pre-flight.
 *
 * @param {(context: Object) => Object} check
 * @returns {(context: Object) => Object}
 */
export function asPreflight(check) {
  return (context) => {
    try {
      return check(context);
    } catch (err) {
      if (err instanceof Unverified) {
        return { verdict: "unsafe", reason: err.message };
      }
      throw err;
    }
  };
}

const MAX_CONFIG_BYTES = 32 * 1024 * 1024;

/**
 * Read a file a tool would read.
 *
 * @param {string} path File path
 * @returns {string|undefined} The text, or undefined when there is no file
 * @throws {Unverified} When the file exists and cannot be read
 */
export function readText(path) {
  try {
    const stats = statSync(path);
    if (!stats.isFile()) {
      return undefined;
    }
    if (stats.size > MAX_CONFIG_BYTES) {
      unverified("a configuration file is too large to read");
    }
    return readFileSync(path, "utf-8").replace(/^\uFEFF/, "");
  } catch (err) {
    if (err instanceof Unverified) {
      throw err;
    }
    if (["ENOENT", "ENOTDIR"].includes(err?.code)) {
      return undefined;
    }
    return unverified("a configuration file cannot be read");
  }
}

/** Whether a regular file or a directory is there. */
export function pathExists(path) {
  try {
    statSync(path);
    return true;
  } catch (err) {
    if (["ENOENT", "ENOTDIR"].includes(err?.code)) {
      return false;
    }
    return unverified("a configuration file cannot be read");
  }
}

function parsed(path, parser) {
  const text = readText(path);
  if (text === undefined) {
    return undefined;
  }
  try {
    return parser(text) ?? {};
  } catch {
    return unverified("a configuration file cannot be parsed");
  }
}

export const readToml = (path) => parsed(path, parseToml);
export const readYaml = (path) => parsed(path, parseYaml);
export const readJson = (path) => parsed(path, JSON.parse);

/**
 * A variable of the child's environment. Windows ignores the case of names.
 *
 * @param {Object} env Environment of the child
 * @param {string} name Variable name
 * @returns {string|undefined} Undefined also for an empty value
 */
export function envValue(env, name) {
  let value = env[name];
  if (value === undefined && process.platform === "win32") {
    const upper = name.toUpperCase();
    const key = Object.keys(env).find((each) => each.toUpperCase() === upper);
    value = key ? env[key] : undefined;
  }
  return value === "" ? undefined : value;
}

/** The environment the child is given. */
export function childEnvironment(context) {
  return context.options?.env || process.env;
}

/** The home directory the child reads its user files from. */
export function homeDirectory(env) {
  const name = process.platform === "win32" ? "USERPROFILE" : "HOME";
  return envValue(env, name) || homedir();
}

/** `$XDG_CONFIG_HOME`, or its default. */
export function xdgConfigHome(env) {
  return (
    envValue(env, "XDG_CONFIG_HOME") || join(homeDirectory(env), ".config")
  );
}

/** The first file of a name on the child's PATH. */
export function findExecutable(env, name) {
  const names =
    process.platform === "win32"
      ? [`${name}.exe`, `${name}.cmd`, `${name}.bat`]
      : [name];
  for (const dir of String(envValue(env, "PATH") || "").split(delimiter)) {
    for (const each of names) {
      const candidate = join(dir, each);
      try {
        if (dir && statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // Not in this directory.
      }
    }
  }
  return undefined;
}

/**
 * The directory itself and every directory above it.
 *
 * @param {string} start Directory
 * @returns {string[]} Nearest first
 */
export function ancestors(start) {
  const found = [];
  let current = resolve(start);
  for (;;) {
    found.push(current);
    const parent = dirname(current);
    if (parent === current) {
      return found;
    }
    current = parent;
  }
}

/** The nearest directory, from `start` up, that holds one of the names. */
export function findUp(start, names) {
  return ancestors(start).find((dir) =>
    names.some((name) => pathExists(join(dir, name))),
  );
}

const SKIPPED_DIRECTORIES = new Set([
  ".git",
  ".venv",
  "node_modules",
  "target",
  "vendor",
  "venv",
]);
const MAX_WALKED_ENTRIES = 50000;

/**
 * The files of a name in a project, outside installed dependencies.
 *
 * @param {string} root Project directory
 * @param {string} name File name
 * @returns {string[]} Paths
 * @throws {Unverified} When the project is too large or cannot be listed
 */
export function findFiles(root, name) {
  const found = [];
  const queue = [root];
  let seen = 0;
  while (queue.length) {
    const dir = queue.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      if (err?.code === "ENOENT") {
        continue;
      }
      unverified("a project directory cannot be listed");
    }
    seen += entries.length;
    if (seen > MAX_WALKED_ENTRIES) {
      unverified("the project is too large to check for direct references");
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRECTORIES.has(entry.name)) {
          queue.push(join(dir, entry.name));
        }
      } else if (entry.name === name) {
        found.push(join(dir, entry.name));
      }
    }
  }
  return found;
}

/**
 * Whether a value is a place on this machine, which sends no name anywhere.
 */
export function isLocalLocation(value) {
  const text = String(value);
  if (text.toLowerCase().startsWith("file:")) {
    return true;
  }
  return !text.includes("://") && /^([./~\\]|[a-zA-Z]:[\\/])/.test(text);
}

/**
 * Whether internal names may be sent to a configured URL. Anything that is not
 * a URL, such as an unexpanded variable, is not trusted.
 *
 * @param {Object} policy The run's package policy
 * @param {unknown} url Configured URL
 * @returns {boolean}
 */
export function isTrusted(policy, url) {
  return (
    typeof url === "string" &&
    url.includes("://") &&
    !url.includes("${") &&
    policy.isTrustedHost(url)
  );
}

/** Require a configured URL to be trusted. */
export function requireTrusted(policy, url, what) {
  if (!isTrusted(policy, url)) {
    unverified(`${what} is not trusted`);
  }
}

/** Require a configured URL to be trusted or to be on this machine. */
export function requireTrustedOrLocal(policy, url, what) {
  if (url !== undefined && !isLocalLocation(url)) {
    requireTrusted(policy, url, what);
  }
}

/**
 * Read the flags of a command line.
 *
 * @param {string[]} args Arguments of the tool
 * @param {Object} [spec]
 * @param {(name: string) => boolean} [spec.takesValue] Whether a flag, given
 *   without `=`, consumes the next word
 * @param {Object} [spec.short] Short flag to long name
 * @returns {{flags: Map<string, string[]>, words: string[], rest: string[]}}
 *   `flags` holds the values of each flag by its long name without dashes, a
 *   flag without a value having `"true"`. `rest` is what follows `--`.
 */
export function readFlags(args, { takesValue = () => false, short = {} } = {}) {
  const flags = new Map();
  const words = [];
  const add = (name, value) =>
    flags.set(name, [...(flags.get(name) || []), value]);
  let index = 0;
  for (; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--") {
      index++;
      break;
    }
    if (!arg.startsWith("-") || arg === "-") {
      words.push(arg);
      continue;
    }
    let name;
    let value;
    const equals = arg.indexOf("=");
    if (arg.startsWith("--")) {
      name = equals < 0 ? arg.slice(2) : arg.slice(2, equals);
      value = equals < 0 ? undefined : arg.slice(equals + 1);
    } else if (short[arg.slice(0, 2)]) {
      name = short[arg.slice(0, 2)];
      value = arg.length > 2 ? arg.slice(2).replace(/^=/, "") : undefined;
    } else {
      name = equals < 0 ? arg.slice(1) : arg.slice(1, equals);
      value = equals < 0 ? undefined : arg.slice(equals + 1);
    }
    if (value === undefined) {
      const next = args[index + 1];
      if (
        next !== undefined &&
        (takesValue(name)
          ? next === "-" || !next.startsWith("-")
          : next === "true" || next === "false")
      ) {
        value = next;
        index++;
      }
    }
    add(name, value ?? "true");
  }
  return { flags, words, rest: args.slice(index) };
}

/** The last value given for a flag. */
export function flagValue(flags, ...names) {
  for (const name of names) {
    const values = flags.get(name);
    if (values) {
      return values.at(-1);
    }
  }
  return undefined;
}

/** Every value given for some flags. */
export function flagValues(flags, ...names) {
  return names.flatMap((name) => flags.get(name) || []);
}

const SHELLS = new Set(["bash", "dash", "sh", "zsh"]);

const LINE_OVERRIDES =
  /(^|[\s;&|(])(cd|pushd|set|source|eval)\s|(^|[;&|(])\s*\.\s|(^|[\s;&|("'])(HOME|USERPROFILE|APPDATA|XDG_\w+|VIRTUAL_ENV|PATH|PREFIX|(https?|all|no)_proxy|(npm|pnpm|yarn|bun|deno|jsr|pip|pipx|uv|poetry|pdm|pipenv|pixi|conda|mamba|rye|rush|hatch)_[^\s=;]*)=/i;

/**
 * What a command line that goes through a shell changes about the check. A
 * line that moves to another directory or sets configuration variables is not
 * followed. An interactive or login shell reads start-up files that may set
 * them too, so it is started without.
 *
 * @param {Object} context Pre-flight context
 * @returns {{args?: string[], env?: Object}} Changes to the spawn
 */
export function shellChanges(context) {
  const args = (context.args || []).map(String);
  const command = String(context.command ?? "");
  const shell = basename(command.replaceAll("\\", "/"))
    .toLowerCase()
    .replace(/\.exe$/, "");
  const at = SHELLS.has(shell)
    ? args.findIndex((arg) => /^-[a-z]*c$/i.test(arg))
    : -1;
  const line =
    at >= 0
      ? args.slice(at + 1).join(" ")
      : context.options?.shell && /[\s;&|]/.test(command)
        ? [command, ...args].join(" ")
        : undefined;
  if (line === undefined) {
    return {};
  }
  if (LINE_OVERRIDES.test(line)) {
    unverified("the shell line changes the directory or the configuration");
  }
  if (at < 0) {
    return {};
  }
  const flags = args.slice(0, at + 1);
  const kept = flags
    .filter((arg) => !["-i", "-l", "--login"].includes(arg))
    .map((arg) => (/^-[a-z]+$/i.test(arg) ? arg.replace(/[il]/g, "") : arg));
  if (kept.join(" ") === flags.join(" ")) {
    return {};
  }
  return {
    args: [...(shell === "zsh" ? ["-f"] : []), ...kept, ...args.slice(at + 1)],
    env: { BASH_ENV: undefined, ENV: undefined },
  };
}

/**
 * The result of a check that passed.
 *
 * @param {Object} [env] Variables to set, or unset with undefined
 * @param {Object} [shell] Changes from `shellChanges`
 * @returns {Object} `safe`, or `made-safe` when something has to change
 */
export function passed(env = {}, shell = {}) {
  const merged = { ...env, ...shell.env };
  if (!Object.keys(merged).length && !shell.args) {
    return { verdict: "safe" };
  }
  return { verdict: "made-safe", env: merged, args: shell.args };
}

/**
 * The variables that set one value, removing other spellings of the name that
 * the tool would read too.
 *
 * @param {Object} env Environment of the child
 * @param {string} name Variable to set
 * @param {string} value Its value
 * @returns {Object}
 */
export function pinned(env, name, value) {
  const changes = {};
  const lower = name.toLowerCase();
  for (const key of Object.keys(env)) {
    if (key !== name && key.toLowerCase() === lower) {
      changes[key] = undefined;
    }
  }
  changes[name] = value;
  return changes;
}

/**
 * Require a direct reference to an internal package, such as a git or archive
 * URL, to point at a trusted host.
 *
 * @param {Object} policy The run's package policy
 * @param {string} type purl type of the name
 * @param {{namespace?: string, name?: string}} name Package name, if known
 * @param {string} url Referenced URL
 * @returns {void}
 */
export function checkDirectReference(policy, type, name, url) {
  if (isLocalLocation(url) || isTrusted(policy, url)) {
    return;
  }
  const internal =
    (name?.name && policy.isInternal({ type, ...name })) ||
    isInternalRepository(policy, url) ||
    policy.holdsInternalText(url);
  if (internal) {
    unverified("an internal dependency is referenced at an untrusted location");
  }
}

/** Whether a forge URL names a repository that is itself internal. */
function isInternalRepository(policy, url) {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    return false;
  }
  const type = {
    "github.com": "github",
    "bitbucket.org": "bitbucket",
  }[parsedUrl.hostname];
  const [namespace, repository] = parsedUrl.pathname.split("/").filter(Boolean);
  if (!type || !repository) {
    return false;
  }
  const name = repository.split("@")[0].replace(/\.git$/, "");
  return Boolean(policy.isInternal({ type, namespace, name }));
}
