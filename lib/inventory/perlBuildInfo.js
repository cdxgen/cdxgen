// The version of a Perl that no package manager installed, such as the one that
// the Docker Official image builds below /usr/local. Perl writes the settings of
// its build to Config.pm, and its headers state the version as well. Both are
// read as text, with limits, and nothing in the image is run.
// https://github.com/Perl/perl5/blob/v5.44.0/configpm

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { basename, join } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";

const MAX_CONFIG_BYTES = 512 * 1024;
const MAX_LISTED = 256;
const VERSION = /^5\.\d{1,3}\.\d{1,3}$/;
const CONFIG_VERSION = /^ {0,8}version => '(5\.\d{1,3}\.\d{1,3})',?\r?$/m;

const directoriesIn = (directory) => {
  try {
    return readdirSync(directory, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .slice(0, MAX_LISTED)
      .map((entry) => entry.name);
  } catch {
    return [];
  }
};

// The version that the library directory of one release states
function readLibraryVersion(libDir, rootDir) {
  for (const directory of [
    ...directoriesIn(libDir).map((name) => join(libDir, name)),
    libDir,
  ]) {
    const config = readRegularTextFile(
      join(directory, "Config.pm"),
      MAX_CONFIG_BYTES,
      rootDir,
    );
    const version = config && CONFIG_VERSION.exec(config)?.[1];
    if (version) {
      return { version, source: "Config.pm" };
    }
    const header = readRegularTextFile(
      join(directory, "CORE", "patchlevel.h"),
      MAX_CONFIG_BYTES,
      rootDir,
    );
    const numbers = ["REVISION", "VERSION", "SUBVERSION"].map(
      (name) =>
        new RegExp(
          `^#define[ \\t]{1,8}PERL_${name}[ \\t]{1,8}(\\d{1,3})\\b`,
          "m",
        ).exec(header || "")?.[1],
    );
    if (VERSION.test(numbers.join("."))) {
      return { version: numbers.join("."), source: "patchlevel.h" };
    }
  }
  return undefined;
}

/**
 * Read the version of an installed Perl from the library directory that belongs
 * to its executable: `lib/perl5/<version>` below the same prefix, or
 * `lib/<version>` when the prefix itself is named after Perl.
 *
 * With several releases below one prefix, only an executable that is named
 * after its release, such as `perl5.44.0`, tells which is its own.
 *
 * @param {string} perlPath Absolute path of the executable
 * @param {string} [rootDir] Root filesystem the files must be in
 * @returns {{version: string, source: string}|undefined}
 */
export function readPerlBuildVersion(perlPath, rootDir) {
  const named = /^perl(5\.\d{1,3}\.\d{1,3})(?:\.exe)?$/.exec(
    basename(perlPath),
  )?.[1];
  const prefix = join(perlPath, "..", "..");
  const found = new Map();
  for (const parent of [join(prefix, "lib", "perl5"), join(prefix, "lib")]) {
    for (const name of directoriesIn(parent)) {
      if (VERSION.test(name) && (!named || named === name)) {
        const build = readLibraryVersion(join(parent, name), rootDir);
        if (build?.version === name) {
          found.set(name, build);
        }
      }
    }
  }
  return found.size === 1 ? [...found.values()][0] : undefined;
}
