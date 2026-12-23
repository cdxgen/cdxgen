/**
 * Remote repository filtering of Maven Resolver 2, for runs that have no mirror
 * on a trusted host.
 *
 * The group filter of the resolver reads one rule file per repository, and can
 * be told to ask nothing of a repository without one. A run therefore gets a
 * temporary directory in which every repository of the settings and of the
 * project's POMs has a file, keyed by id and URL: a trusted repository takes
 * every group, any other one every group but the internal ones. A repository
 * that only a dependency's POM declares has no file and is not asked, even when
 * it borrows the id of a trusted one.
 *
 * The rules compare group ids case-sensitively and by whole segments, so each
 * spelling of an internal group is listed, and only patterns that end at a
 * segment can be written at all.
 *
 * Only versions in which this was seen to hold are accepted. Maven 3.8 ignores
 * the properties, and the filter of Maven 3.9 has no deny rules and asks every
 * repository without a file about everything.
 */

import "../../core/directoryOrder.js";

import { createHash } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";

/** Maven versions the filter was verified with, patch releases of 3.10 too. */
const SUPPORTED_MAVEN = /^(3\.10\.\d+|4\.0\.0-rc-7)$/;

const CENTRAL_URL = "https://repo.maven.apache.org/maven2";

/** Properties that can switch the filter off or change the names of its files. */
export const FILTER_PROPERTY =
  /aether\.(remoteRepositoryFilter|system\.[A-Za-z]*RepositoryKeyFunction)/;

/** Characters a shell or Maven may rewrite before a property is read. */
const REWRITABLE = /["'$\\`]/;

/** Spellings of one group that are listed before a pattern is given up. */
const MAX_LETTERS = 16;
const MAX_RULES = 200000;

/**
 * The version of the Maven a launcher script belongs to, read from its
 * libraries.
 *
 * @param {string} bin Directory of the `mvn` script, symlinks resolved
 * @returns {string|undefined}
 */
export function mavenVersion(bin) {
  for (const lib of [
    join(bin, "..", "libexec", "lib"),
    join(bin, "..", "lib"),
  ]) {
    let names;
    try {
      names = readdirSync(lib);
    } catch {
      continue;
    }
    for (const name of names) {
      const found = /^maven-core-(\d[\w.-]*)\.jar$/.exec(name);
      if (found) {
        return found[1];
      }
    }
  }
  return undefined;
}

export function isSupportedMaven(version) {
  return SUPPORTED_MAVEN.test(version || "") && process.platform !== "win32";
}

/**
 * Whether a file or variable could turn the filter off. Text that is rewritten
 * before Maven reads it counts when it comes from the scanned project.
 *
 * @param {string|undefined} text Content to look at
 * @param {boolean} [fromProject] Whether the scanned project supplied it
 * @returns {boolean}
 */
export function touchesFilter(text, fromProject = false) {
  return Boolean(
    text &&
      (FILTER_PROPERTY.test(text) || (fromProject && REWRITABLE.test(text))),
  );
}

function spellings(text) {
  let found = [""];
  for (const character of text) {
    const upper = character.toUpperCase();
    found = found.flatMap((start) =>
      upper === character
        ? [start + character]
        : [start + character, start + upper],
    );
  }
  return found;
}

/**
 * Deny rules that leave out at least every group the patterns name.
 *
 * @param {Array<{literalPrefix: string}>} descriptors Maven pattern descriptors
 * @returns {string[]|undefined} Undefined when a pattern does not end at a
 *   segment of the group, or has too many spellings
 */
export function internalGroupRules(descriptors) {
  // Group to whether only that group is left out, not the ones below it.
  const groups = new Map();
  for (const { literalPrefix } of descriptors) {
    // A group id never starts with `@`, so such a pattern names none.
    if (literalPrefix.startsWith("@")) {
      continue;
    }
    const slash = literalPrefix.indexOf("/");
    let group;
    if (slash >= 0) {
      group = literalPrefix.slice(0, slash);
    } else if (literalPrefix.endsWith(".")) {
      group = literalPrefix.slice(0, -1);
    }
    if (
      !group ||
      !/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(group) ||
      group.replace(/[^a-z]/g, "").length > MAX_LETTERS
    ) {
      return undefined;
    }
    // One node holds one rule, so the wider one has to stay.
    groups.set(group, slash >= 0 && groups.get(group) !== false);
  }
  const rules = [];
  for (const [group, exact] of groups) {
    for (const spelling of spellings(group)) {
      rules.push(`!${exact ? "=" : ""}${spelling}`);
    }
    if (rules.length > MAX_RULES) {
      return undefined;
    }
  }
  return rules;
}

/** The central repository that Maven's own POM declares. */
export function centralRepository(version, variable) {
  return {
    id: "central",
    url:
      (version.startsWith("4.") && variable("MAVEN_REPO_CENTRAL")) ||
      CENTRAL_URL,
  };
}

/**
 * The rule files of a run, by file name.
 *
 * @param {Object} input
 * @param {Array<{id: string, url: string}>} input.repositories Every repository
 *   and mirror that is declared
 * @param {string[]} input.rules Deny rules of the internal groups
 * @param {(url: string) => boolean} input.isTrusted
 * @returns {Map<string, string>}
 */
export function filterFiles({ repositories, rules, isTrusted }) {
  const files = new Map();
  const denying = `${["*", ...rules].join("\n")}\n`;
  for (const { id, url } of repositories) {
    // Another id or URL is left without a file, so it is not asked.
    if (!/^[A-Za-z0-9._-]+$/.test(id) || !url || url.includes("${")) {
      continue;
    }
    const hash = createHash("sha1").update(url, "utf-8").digest("hex");
    files.set(`groupId-${id}-${hash}.txt`, isTrusted(url) ? "*\n" : denying);
  }
  return files;
}

/** The arguments that turn the filter on over a directory of rule files. */
export function filterArgs(directory) {
  return [
    "-Daether.remoteRepositoryFilter.groupId=true",
    `-Daether.remoteRepositoryFilter.groupId.basedir=${directory}`,
    "-Daether.remoteRepositoryFilter.groupId.noInputOutcome=false",
    "-Daether.system.repositoryKeyFunction=nid_hurl",
    "-Daether.system.trackingRepositoryKeyFunction=nid_hurl",
  ];
}

/** Whether a local repository holds group filter files of the user's own. */
export function hasOwnFilterFiles(localRepository) {
  try {
    return readdirSync(join(localRepository, ".remoteRepositoryFilters")).some(
      (name) => name.startsWith("groupId-"),
    );
  } catch (error) {
    return error.code !== "ENOENT";
  }
}
