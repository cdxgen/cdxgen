/**
 * What the pre-flight checks of the Go, Rust, .NET, Ruby, PHP, Swift,
 * CocoaPods, container and other tools share: verdicts, the child
 * environment, and reading configuration files.
 *
 * A file that is absent is nothing. A file that is there and cannot be read or
 * parsed raises `Unshowable`, which makes the check answer `unsafe`.
 */

import "../../core/directoryOrder.js";

import { readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";

import { stripTrailingSlashes } from "../../core/paths.js";
import { parseToml } from "../../core/toml.js";

/** Largest configuration or manifest file a check reads. */
const MAX_FILE_BYTES = 4 * 1024 * 1024;

/** Configuration that cannot be shown. The message is printed as the reason. */
export class Unshowable extends Error {}

export const safe = () => ({ verdict: "safe" });

export const unsafe = (reason) => ({ verdict: "unsafe", reason });

export const madeSafe = (changes) => ({ verdict: "made-safe", ...changes });

/**
 * Wrap a check, so that configuration it cannot show is an `unsafe` verdict
 * that says so.
 *
 * @param {Function} check The check
 * @returns {Function} The check as registered
 */
export function settle(check) {
  return (context) => {
    try {
      return check(context);
    } catch (err) {
      if (err instanceof Unshowable) {
        return unsafe(err.message);
      }
      throw err;
    }
  };
}

/**
 * Whether the tool's arguments are the last of the spawn's arguments, so that
 * changing the spawn's arguments changes what the tool is given. It is not so
 * for a shell line.
 */
export function endsWithToolArgs(args, toolArgs) {
  const offset = (args?.length ?? -1) - toolArgs.length;
  return offset >= 0 && toolArgs.every((arg, i) => args[offset + i] === arg);
}

/** The environment the child would get. It is only read. */
export function childBase(options) {
  return options?.env || process.env;
}

export function homeDir(env) {
  return env.HOME || env.USERPROFILE || homedir();
}

/**
 * @param {string} path File to read
 * @returns {string|undefined} Its text, or undefined when there is no file
 * @throws {Unshowable} When it cannot be read
 */
export function readConfig(path) {
  let stats;
  try {
    stats = statSync(path);
  } catch (err) {
    if (err.code === "ENOENT" || err.code === "ENOTDIR") {
      return undefined;
    }
    throw new Unshowable("a configuration file cannot be read");
  }
  if (!stats.isFile() || stats.size > MAX_FILE_BYTES) {
    throw new Unshowable("a configuration file cannot be read");
  }
  try {
    return readFileSync(path, "utf-8").replace(/^\uFEFF/, "");
  } catch {
    throw new Unshowable("a configuration file cannot be read");
  }
}

function parsed(path, parser) {
  const text = readConfig(path);
  if (text === undefined) {
    return undefined;
  }
  try {
    return parser(text) ?? {};
  } catch {
    throw new Unshowable("a configuration file cannot be parsed");
  }
}

export const readTomlConfig = (path) => parsed(path, parseToml);

export const readJsonConfig = (path) => parsed(path, JSON.parse);

export function isFile(path) {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export function isDirectory(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Names in a directory, or none when there is no directory. */
export function listDirectory(path) {
  try {
    return readdirSync(path, { withFileTypes: true });
  } catch (err) {
    if (err.code === "ENOENT" || err.code === "ENOTDIR") {
      return [];
    }
    throw new Unshowable("a configuration directory cannot be read");
  }
}

/** A directory and its parents, nearest first. */
export function ancestors(dir) {
  const found = [resolve(dir)];
  while (dirname(found.at(-1)) !== found.at(-1)) {
    found.push(dirname(found.at(-1)));
  }
  return found;
}

/** The nearest directory from `dir` upwards that holds one of `names`. */
export function findUp(dir, names) {
  for (const each of ancestors(dir)) {
    const name = names.find((candidate) => isFile(join(each, candidate)));
    if (name) {
      return join(each, name);
    }
  }
  return undefined;
}

/**
 * The value of a command line flag, written as `--flag value` or
 * `--flag=value`.
 *
 * @returns {string[]} Every value given
 */
export function flagValues(args, ...names) {
  const values = [];
  for (let i = 0; i < args.length; i++) {
    const at = args[i].indexOf("=");
    const name = at < 0 ? args[i] : args[i].slice(0, at);
    if (names.includes(name)) {
      const value = at < 0 ? args[i + 1] : args[i].slice(at + 1);
      if (value !== undefined) {
        values.push(value);
      }
    }
  }
  return values;
}

/**
 * Whether what a configuration names as a registry may be told internal
 * names: a place on this machine, or a trusted host.
 *
 * @param {Object} policy Package policy
 * @param {string} location URL or path
 * @returns {boolean}
 */
export function isTrustedLocation(policy, location) {
  const text = String(location ?? "")
    .trim()
    .replace(/^(sparse|registry|git)\+/i, "");
  if (!text) {
    return false;
  }
  if (/^file:/i.test(text)) {
    // A file URL with a host names a share on another machine.
    return /^file:\/\/(localhost)?\//i.test(text);
  }
  if (text.includes("://")) {
    return policy.isTrustedHost(text);
  }
  // A path, unless it is a network share or the `user@host:path` of ssh.
  if (/^(\\\\|\/\/)/.test(text)) {
    return false;
  }
  const scp = text.match(/^[^/\\]+@([^/\\:]+):/);
  return scp ? policy.isTrustedHost(scp[1]) : true;
}

/** Whether a git address is one of the organization's repositories. */
export function isOrganizationRepository(policy, git) {
  if (isTrustedLocation(policy, git) && /:\/\/|@/.test(git)) {
    return true;
  }
  const [name, namespace] = stripTrailingSlashes(String(git))
    .replace(/\.git$/, "")
    .split(/[/:]/)
    .reverse();
  return Boolean(
    policy.isInternal({ type: "github", namespace, name }) ||
      policy.holdsInternalText(
        String(git).includes("://") ? git : `https://${git}`,
      ),
  );
}

/**
 * Whether some name that starts with the text of a pattern could also start
 * with `prefix`.
 */
export function overlapsPrefix(descriptor, prefix) {
  return (
    descriptor.literalPrefix.startsWith(prefix) ||
    prefix.startsWith(descriptor.literalPrefix)
  );
}
