/**
 * Pre-flight of `bundle` and `gem`.
 *
 * Bundler asks its global source about a gem outside a `source` block, and
 * about what a path gem or the project's gemspec depends on. A gem inside a
 * block, and its dependencies, are looked up in that block's source first, and
 * a dependency that source does not have is asked of the global one. A lock
 * file that lists every declared gem leaves nothing to look up. A mirror
 * redirects a source, and the application's `.bundle/config` wins over the
 * environment.
 *
 * A Gemfile is a Ruby program. It is read only in its static form, and
 * anything else cannot be shown, unless every source is mirrored to a trusted
 * host.
 */

import { dirname, join, resolve } from "node:path";

import { registerPreflight } from "../../core/packageTools.js";
import { stripTrailingSlashes } from "../../core/paths.js";
import { parse as parseYaml } from "../../core/yaml.js";
import {
  childBase,
  findUp,
  flagValues,
  homeDir,
  isDirectory,
  isFile,
  isOrganizationRepository,
  isTrustedLocation,
  listDirectory,
  madeSafe,
  readConfig,
  safe,
  settle,
  Unshowable,
  unsafe,
} from "./nativeShared.js";

const PUBLIC_SOURCE = "https://rubygems.org";

const ADDRESS_OPTIONS = [
  "path",
  "git",
  "github",
  "gist",
  "bitbucket",
  "gitlab",
  "codeberg",
];

function readYamlConfig(path) {
  const text = readConfig(path);
  if (text === undefined) {
    return {};
  }
  try {
    return parseYaml(text) ?? {};
  } catch {
    throw new Unshowable("a Ruby configuration file cannot be parsed");
  }
}

/** Bundler settings by key: the application's, the environment, the user's. */
function bundlerSettings(root, env) {
  const user =
    env.BUNDLE_USER_CONFIG ||
    join(env.BUNDLE_USER_HOME || join(homeDir(env), ".bundle"), "config");
  const local = env.BUNDLE_APP_CONFIG
    ? join(resolve(root, env.BUNDLE_APP_CONFIG), "config")
    : join(root, ".bundle", "config");
  const environment = Object.fromEntries(
    Object.entries(env).filter(([name]) => name.startsWith("BUNDLE_")),
  );
  const files = env.BUNDLE_IGNORE_CONFIG ? [{}, {}] : [user, local];
  const [userFile, localFile] = files.map((file) =>
    typeof file === "string" ? readYamlConfig(file) : file,
  );
  return {
    all: { ...userFile, ...environment, ...localFile },
    local: localFile,
  };
}

const withSlash = (url) =>
  `${stripTrailingSlashes(String(url).toLowerCase())}/`;

/** The mirrors of the settings, as `all` or by the source they replace. */
function mirrorsOf(settings) {
  const mirrors = new Map();
  for (const [key, value] of Object.entries(settings)) {
    if (!key.startsWith("BUNDLE_MIRROR__")) {
      continue;
    }
    const name = key
      .slice("BUNDLE_MIRROR__".length)
      .replaceAll("___", "-")
      .replaceAll("__", ".")
      .toLowerCase();
    if (/fallback_timeout/.test(name)) {
      // Bundler goes back to the source when the mirror does not answer.
      throw new Unshowable("a mirror may fall back to its source");
    }
    const source = name.replace(/\/$/, "");
    mirrors.set(source === "all" ? "all" : withSlash(source), String(value));
  }
  return mirrors;
}

const throughMirror = (mirrors, source) =>
  mirrors.get(withSlash(source)) ?? mirrors.get("all") ?? source;

/** Ruby source without its comments, with continued lines joined. */
function statements(text) {
  const lines = [];
  let pending = [];
  for (const raw of text.split("\n")) {
    const code = raw
      .replace(/^((?:[^"'#]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')*)#.*$/, "$1")
      .trim();
    if (!code) {
      continue;
    }
    pending.push(code);
    if (!code.endsWith(",")) {
      lines.push(pending.join(" "));
      pending = [];
    }
  }
  return pending.length ? [...lines, pending.join(" ")] : lines;
}

/**
 * One token of a literal: space, punctuation, a string without interpolation,
 * a word list, a symbol, a number, or a word, which is a key when a colon
 * follows it. No two kinds start alike, so a text has one reading only.
 */
const LITERAL_TOKEN =
  /\s+|,|=>|[()[\]{}]|"(?:[^"\\#]|\\.|#(?!\{))*"|'(?:[^'\\]|\\.)*'|%[iw]\[[^\]#]*\]|:[a-z_]+|-?\d+(?:\.\d+)?|([a-z_]+)(:(?!:))?/iy;

const LITERAL_WORDS = new Set(["true", "false", "nil"]);

/** Whether Ruby arguments are literals only, read token by token. */
function isLiteral(text) {
  LITERAL_TOKEN.lastIndex = 0;
  while (LITERAL_TOKEN.lastIndex < text.length) {
    const token = LITERAL_TOKEN.exec(text);
    if (!token) {
      return false;
    }
    const [, word, colon] = token;
    if (word && !colon && !LITERAL_WORDS.has(word)) {
      return false;
    }
  }
  return true;
}

const firstString = (text) => text.match(/^\s*\(?\s*["']([^"']*)["']/)?.[1];

function optionValue(text, name) {
  return text.match(
    new RegExp(`(?:\\b${name}:|:${name}\\s*=>)\\s*["']([^"']*)["']`),
  )?.[1];
}

/**
 * The declarations of a Gemfile in its static form.
 *
 * @throws {Unshowable} For any line that is more than a declaration
 */
function readGemfile(path) {
  const text = readConfig(path);
  if (text === undefined) {
    return undefined;
  }
  const found = { globals: [], blocks: [], gems: [], gemspecs: [] };
  const stack = [];
  const current = (kind) => stack.findLast((each) => each[kind])?.[kind];
  const repository = (rest) =>
    optionValue(rest, "git") ??
    (optionValue(rest, "github") &&
      `https://github.com/${optionValue(rest, "github")}`);
  let inGitSource = 0;
  for (const line of statements(text)) {
    if (inGitSource) {
      inGitSource = line === "end" ? 0 : inGitSource;
      if (line !== "end" && !/^["'].*["']$/.test(line)) {
        throw new Unshowable("its Gemfile is more than declarations");
      }
      continue;
    }
    if (line === "end" && stack.length) {
      stack.pop();
      continue;
    }
    if (/^git_source\(\s*:\w+\s*\)\s*(\{.*\}|do\s*\|\w+\|)$/.test(line)) {
      inGitSource = line.endsWith("|") ? 1 : 0;
      continue;
    }
    if (/^ruby[\s(]/.test(line)) {
      const argument = line
        .slice(4)
        .replace(/File\.read\([^)]*\)(\.\w+)*/, "1");
      if (isLiteral(argument)) {
        continue;
      }
    }
    const block = line.endsWith(" do");
    const [, method, rest = ""] =
      (block ? line.slice(0, -3) : line).match(/^(\w+)\b\s*(.*)$/) ?? [];
    if (!method || !isLiteral(rest)) {
      throw new Unshowable("its Gemfile is more than declarations");
    }
    if (method === "source") {
      const url = firstString(rest);
      if (url === undefined) {
        throw new Unshowable("its Gemfile is more than declarations");
      }
      (block ? found.blocks : found.globals).push(url);
      if (block) {
        stack.push({ source: url });
      }
    } else if (method === "gem") {
      const name = firstString(rest);
      if (name === undefined || block) {
        throw new Unshowable("its Gemfile is more than declarations");
      }
      const address = ADDRESS_OPTIONS.find(
        (option) => optionValue(rest, option) !== undefined,
      );
      const source = optionValue(rest, "source") ?? current("source");
      if (optionValue(rest, "source")) {
        found.blocks.push(source);
      }
      found.gems.push({
        name,
        source,
        git: address ? address !== "path" : Boolean(current("git")),
        url: repository(rest) ?? current("url"),
        path: optionValue(rest, "path"),
        address: Boolean(address || current("git") || current("path")),
      });
      if (optionValue(rest, "path") !== undefined) {
        found.gemspecs.push({ dir: optionValue(rest, "path"), deep: true });
      }
    } else if (method === "gemspec") {
      found.gemspecs.push({ dir: optionValue(rest, "path") ?? "." });
    } else if (["group", "platforms", "platform"].includes(method) && block) {
      stack.push({});
    } else if (["path", "git", "github"].includes(method) && block) {
      stack.push(
        method === "path"
          ? { path: true }
          : {
              git: true,
              url:
                method === "github"
                  ? `https://github.com/${firstString(rest)}`
                  : firstString(rest),
            },
      );
      if (method === "path" && firstString(rest) !== undefined) {
        found.gemspecs.push({ dir: firstString(rest), deep: true });
      }
    } else {
      throw new Unshowable("its Gemfile is more than declarations");
    }
  }
  return found;
}

/**
 * What the gemspecs of a directory depend on. A path source also reads the
 * gemspecs one and two directories down.
 */
function gemspecDependencies(dir, depth) {
  return listDirectory(dir).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (depth && isDirectory(path)) {
      return gemspecDependencies(path, depth - 1);
    }
    if (!entry.name.endsWith(".gemspec")) {
      return [];
    }
    return statements(readConfig(path) ?? "")
      .filter((line) => /\badd_(\w+_)?dependency\b/.test(line))
      .map((line) => {
        const name = line.match(
          /\badd_(?:\w+_)?dependency[\s(]+["']([^"'#]+)["']/,
        )?.[1];
        if (!name) {
          throw new Unshowable("a gemspec names a dependency in code");
        }
        return name;
      });
  });
}

/** Whether a lock file lists every gem, so that nothing is to be resolved. */
function lockLists(path, gems) {
  const text = readConfig(path) ?? "";
  const section = text.split(/^DEPENDENCIES\s*$/m)[1]?.split(/^\S/m)[0] ?? "";
  const listed = new Set(
    [...section.matchAll(/^ {2}([^\s!(]+)/gm)].map((found) => found[1]),
  );
  return gems.every((gem) => listed.has(gem.name));
}

/** The internal gems a lock file takes from an untrusted source. */
function lockExposes(path, trusted, internal) {
  let section;
  let remotes = [];
  for (const line of (readConfig(path) ?? "").split("\n")) {
    if (/^\S/.test(line)) {
      section = line.trim();
      remotes = [];
    } else if (section === "GEM") {
      const remote = line.match(/^ {2}remote: (.+)$/);
      const spec = line.match(/^ {4}(\S+) \(/);
      if (remote) {
        remotes.push(remote[1].trim());
      } else if (spec && internal(spec[1]) && !remotes.every(trusted)) {
        return true;
      }
    }
  }
  return false;
}

const EXPOSED_REASON =
  "an internal gem could be looked up in an untrusted source, mirror the source to a trusted host, or route the gem to one and keep a Gemfile.lock";

function checkBundle({ toolArgs, cwd, options, policy }) {
  const env = childBase(options);
  const named =
    flagValues(toolArgs, "--gemfile")[0] ?? (env.BUNDLE_GEMFILE || undefined);
  let gemfile = named
    ? resolve(cwd, named)
    : findUp(cwd, ["Gemfile", "gems.rb"]);
  const root = gemfile ? dirname(gemfile) : cwd;
  const settings = bundlerSettings(root, env);
  if (!named && settings.all.BUNDLE_GEMFILE) {
    gemfile = resolve(root, String(settings.all.BUNDLE_GEMFILE));
  }
  const [subcommand = "install"] = toolArgs.filter(
    (arg) => !arg.startsWith("-"),
  );
  if (subcommand === "exec") {
    // `bundle exec ruby -e` runs code, and installs gems only when told to.
    const words = toolArgs.slice(toolArgs.indexOf("exec") + 1);
    if (words[0] !== "ruby" || words[1] !== "-e") {
      return unsafe("the command it runs cannot be checked");
    }
    const auto = String(settings.all.BUNDLE_AUTO_INSTALL ?? "false");
    if (auto === "false") {
      return safe();
    }
    return settings.local.BUNDLE_AUTO_INSTALL === undefined
      ? madeSafe({ env: { BUNDLE_AUTO_INSTALL: "false" } })
      : unsafe("bundler is set to install missing gems by itself");
  }
  const mirrors = mirrorsOf(settings.all);
  const trusted = (source) =>
    isTrustedLocation(policy, throughMirror(mirrors, source));
  if (
    mirrors.has("all") &&
    [...mirrors.values()].every((url) => isTrustedLocation(policy, url))
  ) {
    return safe();
  }
  if (!gemfile || !isFile(gemfile)) {
    return unsafe("no Gemfile was found");
  }
  const declared = readGemfile(gemfile);
  if (subcommand === "add") {
    return [
      ...declared.globals,
      ...declared.blocks,
      ...flagValues(toolArgs, "--source", "-s"),
    ].every(trusted)
      ? safe()
      : unsafe("this command cannot be checked");
  }
  const internal = (name) => Boolean(policy.isInternal({ type: "gem", name }));
  const lock = /gems\.rb$/.test(gemfile)
    ? gemfile.replace(/rb$/, "locked")
    : `${gemfile}.lock`;
  if (lockExposes(lock, trusted, internal)) {
    return unsafe(EXPOSED_REASON);
  }
  const sources = [...declared.globals, ...declared.blocks];
  if (sources.every(trusted)) {
    return safe();
  }
  if (new Set(declared.globals.map(withSlash)).size > 1) {
    return unsafe("its Gemfile has several global sources");
  }
  const globalTrusted = declared.globals.every(trusted);
  const routed = new Set(
    declared.gems
      .filter((gem) => gem.address || (gem.source && trusted(gem.source)))
      .map((gem) => gem.name),
  );
  for (const gem of declared.gems) {
    if (!internal(gem.name)) {
      continue;
    }
    if (!gem.address && !(gem.source ? trusted(gem.source) : globalTrusted)) {
      return unsafe(EXPOSED_REASON);
    }
  }
  if (!globalTrusted) {
    // What a git gem depends on is only known from a lock file.
    const unknown = declared.gems.some(
      (gem) =>
        gem.git &&
        !isFile(lock) &&
        (internal(gem.name) ||
          (gem.url && isOrganizationRepository(policy, gem.url))),
    );
    // A dependency of an internal gem that its trusted source does not have is
    // asked of the global source.
    const resolves =
      subcommand === "update" ||
      toolArgs.some((arg) => arg.startsWith("--update")) ||
      !lockLists(lock, declared.gems);
    const fallsBack =
      resolves &&
      declared.gems.some(
        (gem) => !gem.address && gem.source && internal(gem.name),
      );
    if (unknown || fallsBack) {
      return unsafe(EXPOSED_REASON);
    }
    for (const { dir, deep } of declared.gemspecs) {
      const needed = gemspecDependencies(
        resolve(dirname(gemfile), dir),
        deep ? 2 : 0,
      );
      if (needed.some((name) => internal(name) && !routed.has(name))) {
        return unsafe(EXPOSED_REASON);
      }
    }
  }
  return safe();
}

/** The sources `gem` would ask, from its arguments and configuration. */
function gemSources(toolArgs, env) {
  const home = homeDir(env);
  const own = join(home, ".gemrc");
  const files = [
    "/etc/gemrc",
    isFile(own)
      ? own
      : join(env.XDG_CONFIG_HOME || join(home, ".config"), "gem", "gemrc"),
    ...String(env.GEMRC ?? "")
      .split(process.platform === "win32" ? ";" : ":")
      .filter(Boolean),
  ];
  const settings = Object.assign({}, ...files.map(readYamlConfig));
  // A gemrc can give every command, or one, further arguments.
  const given = [
    toolArgs,
    ...["gem", "install", "fetch", "update"].map((key) =>
      [settings[key] ?? []].flat().join(" ").split(/\s+/),
    ),
  ];
  const sources = given.flatMap((args) =>
    flagValues(args, "--source", "-s", "--add-source"),
  );
  if (given.some((args) => args.includes("--clear-sources"))) {
    return sources;
  }
  return [
    ...sources,
    ...[settings[":sources"] ?? PUBLIC_SOURCE].flat().map(String),
  ];
}

const GEM_VALUE_FLAGS = new Set([
  "-v",
  "--version",
  "-i",
  "--install-dir",
  "-n",
  "--bindir",
  "-s",
  "--source",
  "-P",
  "--trust-policy",
  "--platform",
]);

function checkGem({ toolArgs, options, policy }) {
  const env = childBase(options);
  if (toolArgs.some((arg) => arg.startsWith("--config-file"))) {
    return unsafe("its configuration is named on the command line");
  }
  if (
    gemSources(toolArgs, env).every((source) =>
      isTrustedLocation(policy, source),
    )
  ) {
    return safe();
  }
  const words = toolArgs.filter(
    (arg, at) =>
      !arg.startsWith("-") && !GEM_VALUE_FLAGS.has(toolArgs[at - 1] ?? ""),
  );
  const [subcommand, ...names] = words;
  // Bundler depends on no gem, so installing it asks about no other name.
  if (
    ["install", "i"].includes(subcommand) &&
    names.length &&
    names.every(
      (name) =>
        (name === "bundler" || toolArgs.includes("--ignore-dependencies")) &&
        /^[\w.-]+$/.test(name) &&
        !name.endsWith(".gem") &&
        !policy.isInternal({ type: "gem", name }),
    )
  ) {
    return safe();
  }
  return unsafe("an internal gem could be looked up in an untrusted source");
}

registerPreflight("bundle", settle(checkBundle));
registerPreflight("gem", settle(checkGem));
