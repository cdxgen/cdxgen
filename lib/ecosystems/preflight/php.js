/**
 * Pre-flight of `composer`.
 *
 * A composer repository is asked about every package, unless its `only` and
 * `exclude` lists rule the name out. A canonical repository with `only` does
 * not keep a name from the repositories after it: composer asks them when the
 * canonical one does not have the package. Repositories of other types are
 * asked about their own package alone.
 *
 * The security audit and the dependency policies of composer send every
 * package name to each repository that offers them, so they are off whenever
 * an untrusted repository is configured. Plugins can add repositories and
 * scripts can start composer again, so neither runs.
 */

import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import process from "node:process";

import { registerPreflight } from "../../core/packageTools.js";
import {
  childBase,
  endsWithToolArgs,
  flagValues,
  homeDir,
  isDirectory,
  isTrustedLocation,
  madeSafe,
  readJsonConfig,
  safe,
  settle,
  unsafe,
} from "./nativeShared.js";

const PACKAGIST_NAMES = new Set(["packagist.org", "packagist"]);

const PACKAGIST = "https://repo.packagist.org";

const OWN_NAME_TYPES = new Set([
  "artifact",
  "bitbucket",
  "forgejo",
  "fossil",
  "git",
  "git-bitbucket",
  "github",
  "gitlab",
  "hg",
  "package",
  "path",
  "perforce",
  "svn",
  "vcs",
]);

const AUDIT_OFF = Object.freeze({
  COMPOSER_NO_AUDIT: "1",
  COMPOSER_NO_BLOCKING: "1",
  COMPOSER_NO_SECURITY_BLOCKING: "1",
  COMPOSER_POLICY: "0",
});

/** The directory composer reads its global configuration from. */
function composerHome(env) {
  if (env.COMPOSER_HOME) {
    return env.COMPOSER_HOME;
  }
  if (process.platform === "win32") {
    return join(env.APPDATA || homeDir(env), "Composer");
  }
  const directories = [join(homeDir(env), ".composer")];
  if (
    Object.keys(env).some((name) => name.startsWith("XDG_")) ||
    isDirectory("/etc/xdg")
  ) {
    const config = env.XDG_CONFIG_HOME || join(homeDir(env), ".config");
    directories.unshift(join(config, "composer"));
  }
  return directories.find(isDirectory) ?? directories[0];
}

/** The repositories of one file, and whether it turns packagist off. */
function repositoriesOf(document) {
  const listed = document?.repositories ?? [];
  const entries = Array.isArray(listed)
    ? listed.map((repo) => [repo?.name, repo])
    : Object.entries(listed);
  const repositories = [];
  let packagistOff = false;
  const packagistEntries = new Set();
  for (const [name, repo] of entries) {
    const disabled =
      (PACKAGIST_NAMES.has(name) && repo === false) ||
      Object.entries(repo ?? {}).some(
        ([key, value]) => PACKAGIST_NAMES.has(key) && value === false,
      );
    if (disabled) {
      packagistOff = true;
    } else if (repo) {
      if (PACKAGIST_NAMES.has(name)) {
        packagistOff = true;
        packagistEntries.add(repo);
      }
      repositories.push(repo);
    }
  }
  return { repositories, packagistOff, packagistEntries };
}

const nameList = (value) =>
  Array.isArray(value)
    ? value.map((each) => String(each).toLowerCase())
    : undefined;

/** Whether a glob matches every name that starts with the pattern's text. */
function covers(glob, descriptor) {
  const parts = glob.split("*");
  return (
    parts.length === 2 &&
    parts[1] === "" &&
    descriptor.literalPrefix.startsWith(parts[0])
  );
}

/** Whether a glob matches no name that starts with the pattern's text. */
function excludesAll(glob, descriptor) {
  const prefix = descriptor.literalPrefix;
  const star = glob.indexOf("*");
  if (star < 0) {
    return !glob.startsWith(prefix);
  }
  const head = glob.slice(0, star);
  return !head.startsWith(prefix) && !prefix.startsWith(head);
}

/** The address composer asks: without a scheme, a directory or an HTTP host. */
function addressOf(repo, dir) {
  const url = String(repo.url ?? "");
  return !url || url.includes("://") || existsSync(resolve(dir, url))
    ? url
    : `http://${url}`;
}

/** Whether some of the repositories could be asked about an internal name. */
function isExposed(untrusted, policy) {
  return policy.internalPatternsFor("composer").some((descriptor) =>
    untrusted.some((repo) => {
      const only = nameList(repo.only);
      const exclude = nameList(repo.exclude);
      return (
        !only?.every((glob) => excludesAll(glob, descriptor)) &&
        !exclude?.some((glob) => covers(glob, descriptor))
      );
    }),
  );
}

function checkComposer({ toolArgs, args, cwd, options, policy }) {
  const env = childBase(options);
  // PHP reads "0" as false.
  if (env.COMPOSER_DISABLE_NETWORK && env.COMPOSER_DISABLE_NETWORK !== "0") {
    return safe();
  }
  const [subcommand] = toolArgs.filter((arg) => !arg.startsWith("-"));
  const local = ["validate", "dump-autoload", "dumpautoload"];
  if (
    !local.includes(subcommand) &&
    !["install", "update", "require", "remove"].includes(subcommand)
  ) {
    return unsafe("this composer command cannot be checked");
  }
  if (!endsWithToolArgs(args, toolArgs) || toolArgs.includes("--")) {
    return unsafe("its plugins cannot be turned off for this command line");
  }
  const contained = {
    args: [...args, "--no-plugins", "--no-scripts"],
  };
  if (local.includes(subcommand)) {
    return madeSafe(contained);
  }
  const dir = resolve(
    cwd,
    flagValues(toolArgs, "--working-dir", "-d")[0] ?? ".",
  );
  const project = readJsonConfig(resolve(dir, env.COMPOSER || "composer.json"));
  if (!project) {
    return unsafe("no composer.json was found");
  }
  const own = repositoriesOf(project);
  const global = repositoriesOf(
    readJsonConfig(join(composerHome(env), "config.json")),
  );
  // The project's packagist.org entry, or its removal, replaces the user's.
  const repositories = [
    ...own.repositories,
    ...global.repositories.filter(
      (repo) => !own.packagistOff || !global.packagistEntries.has(repo),
    ),
  ];
  if (!own.packagistOff && !global.packagistOff) {
    repositories.push({ type: "composer", url: PACKAGIST });
  }
  // A version control, path or inline package repository is asked about no
  // name but its own.
  const asked = repositories.filter((repo) => !OWN_NAME_TYPES.has(repo.type));
  const untrusted = asked.filter(
    (repo) => !isTrustedLocation(policy, addressOf(repo, dir)),
  );
  if (!untrusted.length) {
    return madeSafe(contained);
  }
  return isExposed(untrusted, policy)
    ? unsafe(
        "an untrusted composer repository could be asked about an internal package, exclude the internal names from it, packagist.org included, or disable it",
      )
    : madeSafe({ ...contained, env: { ...AUDIT_OFF } });
}

registerPreflight("composer", settle(checkComposer));
