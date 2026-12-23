/**
 * Pre-flight of `pod`.
 *
 * CocoaPods searches the sources of the Podfile, or the public trunk when it
 * names none, and the `:source` a pod names. An install is safe when every source is trusted, when no
 * declared pod could be or depend on an internal one, or when the lock file
 * lists every pod, a trusted source comes first and its local copy holds each
 * internal one.
 */

import { createHash } from "node:crypto";
import { join, resolve } from "node:path";

import { registerPreflight } from "../../core/packageTools.js";
import { stripTrailingSlashes } from "../../core/paths.js";
import { parse as parseYaml } from "../../core/yaml.js";
import {
  childBase,
  flagValues,
  homeDir,
  isDirectory,
  isFile,
  isTrustedLocation,
  listDirectory,
  readConfig,
  safe,
  settle,
  Unshowable,
  unsafe,
} from "./nativeShared.js";

const TRUNK = "https://cdn.cocoapods.org/";

const PUBLIC_SOURCES = new Set([
  "https://cdn.cocoapods.org",
  "https://github.com/cocoapods/specs",
  "https://github.com/cocoapods/specs.git",
]);

const normalize = (url) =>
  stripTrailingSlashes(String(url).trim().toLowerCase());

/** The names CocoaPods reads a Podfile from, the first that exists. */
const PODFILE_NAMES = [
  "CocoaPods.podfile.yaml",
  "CocoaPods.podfile",
  "Podfile",
  "Podfile.rb",
];

/** The lines of a Ruby file without comments, continued lines joined. */
function statements(text) {
  const lines = [];
  let pending = [];
  for (const raw of text.split("\n")) {
    const line = raw.replace(/(^|\s)#(?!\{).*$/, "").trim();
    if (!line) {
      continue;
    }
    pending.push(line);
    if (!line.endsWith(",")) {
      lines.push(pending.join(" "));
      pending = [];
    }
  }
  return pending.length ? [...lines, pending.join(" ")] : lines;
}

/**
 * The sources and pods a Podfile declares. Hooks and helper methods are
 * common, so other lines pass, but every `source` and `pod` call must be
 * written out.
 */
function readPodfile(path) {
  const text = readConfig(path);
  if (text === undefined) {
    throw new Unshowable("no Podfile was found");
  }
  const found = { sources: [], pods: [] };
  for (const line of statements(text)) {
    if (
      /^(plugin|require|require_relative|load|eval|instance_eval)\b/.test(
        line,
      ) ||
      /\b(eval|send|public_send)\s*\(/.test(line)
    ) {
      throw new Unshowable("its Podfile loads code that may add sources");
    }
    for (const [, method, rest] of line.matchAll(
      /(?:^|;|\bdo\b|\{)\s*(source|pod)\b(?!\s*=[^=])\s*\(?\s*(.*)$/g,
    )) {
      const value = rest.match(/^(["'])((?:(?!\1|#\{).)*)\1\s*(.*)$/);
      if (!value) {
        throw new Unshowable("its Podfile names a source or a pod in code");
      }
      if (method === "source") {
        found.sources.push(value[2]);
      } else {
        const source = value[3].match(
          /(?::source\s*=>|\bsource:)\s*(?:(["'])((?:(?!\1|#\{).)*)\1)?/,
        );
        if (source && source[2] === undefined) {
          throw new Unshowable("its Podfile names a source or a pod in code");
        }
        found.pods.push({
          name: value[2].split("/")[0],
          source: source?.[2],
          external: /(:path|:git|:podspec|\b(path|git|podspec):)/.test(
            value[3],
          ),
        });
      }
    }
  }
  return found;
}

/** The local spec repositories, by the address each was cloned from. */
function localRepositories(env) {
  const root =
    env.CP_REPOS_DIR ||
    join(env.CP_HOME_DIR || join(homeDir(env), ".cocoapods"), "repos");
  return listDirectory(root)
    .map((entry) => join(root, entry.name))
    .filter(isDirectory)
    .map((dir) => ({
      dir,
      url:
        readConfig(join(dir, ".url")) ??
        readConfig(join(dir, ".git", "config"))?.match(
          /\[remote "origin"\][^[]*?\burl\s*=\s*(\S+)/,
        )?.[1],
    }))
    .filter((repo) => repo.url);
}

function holds(repository, name) {
  if (!/^[\w.+-]+$/.test(name)) {
    return false;
  }
  const shard = createHash("md5").update(name).digest("hex");
  return [
    ["Specs", shard[0], shard[1], shard[2], name],
    ["Specs", name],
    [name],
  ].some((parts) => isDirectory(join(repository.dir, ...parts)));
}

const EXPOSED_REASON =
  "an internal pod could be asked of an untrusted source, put a trusted spec repository first and keep a Podfile.lock";

function checkPod({ toolArgs, cwd, options, policy }) {
  const [subcommand, second] = toolArgs.filter((arg) => !arg.startsWith("-"));
  if (
    ["ipc", "env", "list", "cache"].includes(subcommand) ||
    (subcommand === "spec" && ["which", "cat"].includes(second)) ||
    (subcommand === "repo" && second !== "push")
  ) {
    // These read local files or fetch a repository by its own address.
    return safe();
  }
  if (!["install", "update"].includes(subcommand)) {
    return unsafe("this pod command cannot be checked");
  }
  const dir = resolve(
    cwd,
    flagValues(toolArgs, "--project-directory")[0] ?? ".",
  );
  const env = childBase(options);
  const file = PODFILE_NAMES.find((name) => isFile(join(dir, name)));
  if (file?.endsWith(".yaml")) {
    return unsafe("its Podfile is written in YAML");
  }
  const { sources, pods } = readPodfile(join(dir, file ?? "Podfile"));
  const own = pods.flatMap((pod) => (pod.source ? [pod.source] : []));
  // Trunk is left out when every pod names its source.
  const general = sources.length
    ? sources
    : pods.length && own.length === pods.length
      ? []
      : [TRUNK];
  const effective = [...general, ...own];
  const trusted = (url) => isTrustedLocation(policy, url);
  if (effective.every(trusted)) {
    return safe();
  }
  const internal = (name) =>
    Boolean(policy.isInternal({ type: "cocoapods", name }));
  const lockText = readConfig(join(dir, "Podfile.lock"));
  if (lockText === undefined) {
    // Public pods depend only on public pods.
    return effective.every((url) => PUBLIC_SOURCES.has(normalize(url))) &&
      pods.every((pod) => !pod.external && !internal(pod.name))
      ? safe()
      : unsafe(EXPOSED_REASON);
  }
  let lock;
  try {
    lock = parseYaml(lockText) ?? {};
  } catch {
    return unsafe("its Podfile.lock cannot be parsed");
  }
  const external = new Set([
    ...Object.keys(lock["EXTERNAL SOURCES"] ?? {}),
    ...pods.filter((pod) => pod.external).map((pod) => pod.name),
  ]);
  const names = [
    ...pods.map((pod) => pod.name),
    ...(lock.PODS ?? []).map(
      (entry) =>
        String(typeof entry === "string" ? entry : Object.keys(entry)[0])
          .split(" ")[0]
          .split("/")[0],
    ),
  ];
  const needed = names.filter((name) => internal(name) && !external.has(name));
  if (!needed.length) {
    return safe();
  }
  const trustedUrls = new Set(effective.filter(trusted).map(normalize));
  const repositories = localRepositories(env).filter((repo) =>
    trustedUrls.has(normalize(repo.url)),
  );
  return effective[0] !== undefined &&
    trusted(effective[0]) &&
    own.every(trusted) &&
    needed.every((name) => repositories.some((repo) => holds(repo, name)))
    ? safe()
    : unsafe(EXPOSED_REASON);
}

registerPreflight("pod", settle(checkPod));
