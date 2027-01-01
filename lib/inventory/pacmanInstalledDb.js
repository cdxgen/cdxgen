// Bounded, read-only reader of the local database of pacman, the package
// manager of Arch Linux and the distributions built on it.
//
// The database is the directory `local` below /var/lib/pacman, or below the
// DBPath of /etc/pacman.conf, which SteamOS and image-based systems set. Each
// package has a directory `<name>-<version>-<release>` with the files `desc`
// and `files`. Both consist of sections: a line such as `%DEPENDS%`, one value
// on each line, and an empty line.
//
// Nothing here is trusted: every count and length has a limit, and a file is
// opened only when it lies inside the root filesystem.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { join } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { osPackageLicenses } from "./evidenceUtils.js";
import { buildPackageInventory, distroToken } from "./openwrtPackages.js";
import { parseOpkgFileList } from "./opkgInstalledDb.js";
import { getDistroInfo, readOsRelease } from "./osinfo.js";
import { buildOsPackagePurl } from "./osPackagePurl.js";
import { OS_PACKAGE_LICENSE_COLUMNS } from "./osqueryTransform.js";

const DEFAULT_DB_PATH = "/var/lib/pacman";

const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_DESC_BYTES = 1024 * 1024;
const MAX_FILES_BYTES = 64 * 1024 * 1024;
const MAX_DATABASE_BYTES = 1024 * 1024 * 1024;
const MAX_PACKAGES = 50000;
const MAX_FILES = 1000000;
const MAX_VALUES = 4096;
const MAX_VALUE_LENGTH = 4096;

// What makepkg writes when PACKAGER is not set.
const UNKNOWN_PACKAGER = "Unknown Packager";

/**
 * Parse a `desc` file. Of a section that is repeated, the first counts.
 *
 * @param {string} text Text of the file
 * @returns {Object<string, string[]>} Values of each section, by its name
 *   without the percent signs
 */
export function parsePacmanDesc(text) {
  const sections = Object.create(null);
  let values;
  let position = 0;
  while (position < text.length) {
    let end = text.indexOf("\n", position);
    if (end === -1) {
      end = text.length;
    }
    const line = text
      .slice(position, Math.min(end, position + MAX_VALUE_LENGTH))
      .trim();
    position = end + 1;
    if (!line) {
      values = undefined;
    } else if (values) {
      if (values.length < MAX_VALUES) {
        values.push(line);
      }
    } else if (/^%[A-Z0-9_]{1,64}%$/.test(line)) {
      values = [];
      sections[line.slice(1, -1)] ??= values;
    }
  }
  return sections;
}

/**
 * The files in a `files` file. pacman writes them relative to the root, and a
 * directory ends with a slash.
 *
 * @param {string} text Text of the file
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths, without the directories
 */
export function parsePacmanFiles(text, maxFiles = MAX_FILES) {
  const header = "%FILES%\n";
  const start = text.startsWith(header)
    ? 0
    : text.indexOf(`\n${header}`) + 1 || -1;
  if (start === -1) {
    return [];
  }
  // The section ends at an empty line; %BACKUP% comes after it.
  const end = text.indexOf("\n\n", start);
  const paths = [];
  let position = start + header.length;
  const limit = end === -1 ? text.length : end;
  while (position < limit && paths.length < maxFiles) {
    let lineEnd = text.indexOf("\n", position);
    if (lineEnd === -1 || lineEnd > limit) {
      lineEnd = limit;
    }
    const line = text.slice(position, lineEnd).replace(/^\/+/, "");
    const [path] = parseOpkgFileList(`/${line}`, 1);
    if (path && !path.endsWith("/")) {
      paths.push(path);
    }
    position = lineEnd + 1;
  }
  return paths;
}

// The name becomes part of a purl. pacman allows these characters.
function isPackageName(name) {
  return /^[A-Za-z0-9@_+][A-Za-z0-9@._+-]{0,254}$/.test(name || "");
}

// `[epoch:]version-release`, without blanks and slashes.
function isPackageVersion(version) {
  return /^[^\s/-]{1,200}-[0-9][0-9.]{0,31}$/.test(version || "");
}

// pacman reads the name and the version of a package from its directory, whose
// last two hyphens separate them.
function splitEntryName(entry) {
  const release = entry.lastIndexOf("-");
  const version = release > 0 ? entry.lastIndexOf("-", release - 1) : -1;
  return version > 0
    ? { name: entry.slice(0, version), version: entry.slice(version + 1) }
    : {};
}

// The name of a dependency or of something provided: `glibc>=2.38`,
// `libcurl.so=4-64` and `sh`. An entry with `=` also counts with its version,
// which tells libcrypto.so=3-64 from libcrypto.so=3-32.
function relationNames(text) {
  const name = text.split(/[<>=]/, 1)[0];
  return text[name.length] === "=" ? [text, name] : [name];
}

/**
 * Where the local database of pacman is.
 *
 * @param {string} rootDir Root filesystem
 * @returns {string|undefined} Path below the root, or undefined when there is
 *   no database
 */
function findDatabase(rootDir) {
  const config =
    readRegularTextFile(
      rootfsReadPath(rootDir, "etc/pacman.conf"),
      MAX_CONFIG_BYTES,
      rootDir,
    ) || "";
  let configured;
  for (const line of config.split("\n")) {
    const separator = line.indexOf("=");
    if (separator > 0 && line.slice(0, separator).trim() === "DBPath") {
      configured = line.slice(separator + 1).trim();
      break;
    }
  }
  for (const path of [configured, DEFAULT_DB_PATH]) {
    if (!path?.startsWith("/") || path.length > MAX_VALUE_LENGTH) {
      continue;
    }
    const directory = `${path.replace(/\/+$/, "")}/local`;
    if (listEntries(rootDir, directory).length) {
      return directory;
    }
  }
  return undefined;
}

function listEntries(rootDir, directory) {
  try {
    return readdirSync(rootfsReadPath(rootDir, directory), {
      withFileTypes: true,
    })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
      .slice(0, MAX_PACKAGES);
  } catch {
    return [];
  }
}

function readDatabase(rootDir, directory) {
  const databaseDir = rootfsReadPath(rootDir, directory);
  const records = [];
  const seen = new Set();
  let skipped = 0;
  let fileBudget = MAX_FILES;
  let byteBudget = MAX_DATABASE_BYTES;
  const read = (entry, file, maxBytes) => {
    const text =
      readRegularTextFile(
        join(databaseDir, entry, file),
        Math.min(maxBytes, byteBudget),
        rootDir,
      ) || "";
    byteBudget -= text.length;
    return text;
  };
  for (const entry of listEntries(rootDir, directory)) {
    const sections = parsePacmanDesc(read(entry, "desc", MAX_DESC_BYTES));
    const first = (section) => sections[section]?.[0];
    const fromEntry = splitEntryName(entry);
    const name = [first("NAME"), fromEntry.name].find(isPackageName);
    const version = [first("VERSION"), fromEntry.version].find(
      isPackageVersion,
    );
    const key = `${name}@${version}`;
    if (!name || !version || seen.has(key)) {
      skipped++;
      continue;
    }
    seen.add(key);
    const files = parsePacmanFiles(
      read(entry, "files", MAX_FILES_BYTES),
      fileBudget,
    );
    fileBudget -= files.length;
    const packager = first("PACKAGER");
    records.push({
      name,
      version,
      arch: first("ARCH"),
      base: first("BASE"),
      buildTime: first("BUILDDATE"),
      depends: (sections.DEPENDS || []).map(relationNames),
      description: first("DESC"),
      files,
      groups: sections.GROUPS?.join(","),
      // pacman writes no reason for a package that was asked for by name.
      installReason: sections.NAME
        ? first("REASON") === "1"
          ? "dependency"
          : "explicit"
        : undefined,
      license: sections.LICENSE?.join(","),
      maintainer: packager === UNKNOWN_PACKAGER ? undefined : packager,
      provides: (sections.PROVIDES || [])
        .flatMap(relationNames)
        .map((provided) => [provided]),
      size: first("SIZE"),
      url: first("URL"),
      validation: sections.VALIDATION?.join(","),
    });
  }
  if (skipped) {
    thoughtLog(
      `${skipped} entries of the pacman database ${directory} have no usable name or version, or repeat a package, and were left out.`,
    );
  }
  return records;
}

// The vendor in the purl, as in an OBOM of the same system. A root without a
// release file belongs to no derivative that is known, so it is Arch Linux.
function packageVendor(rootDir) {
  const { ID, ID_LIKE } = readOsRelease(rootDir);
  const vendor =
    ID || ID_LIKE ? distroToken(getDistroInfo(rootDir).namespace) : undefined;
  return vendor || "arch";
}

/**
 * Read the packages that pacman installed in a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and packager of every package.
 */
export function readPacmanInstalledDb(rootDir) {
  const directory = findDatabase(rootDir);
  if (!directory) {
    return { components: [], dependencies: [], entries: [] };
  }
  const namespace = packageVendor(rootDir);
  return buildPackageInventory(readDatabase(rootDir, directory), {
    database: directory,
    namespace,
    purlOf: ({ name, version, arch }) =>
      buildOsPackagePurl({ type: "alpm", name, version, arch }, { namespace }),
    licensesOf: ({ license }) =>
      osPackageLicenses(license, OS_PACKAGE_LICENSE_COLUMNS.alpm.separator),
    // Arch corrects flaws without a new upstream version, and the other
    // distributions that are recognised get no CPE for their packages either.
    cpeOf: () => undefined,
    // Apart from the package base, these are the names that an OBOM uses for
    // the columns of osquery's pacman_packages table.
    propertiesOf: (record) => [
      { name: "cdx:alpm:pkgbase", value: record.base },
      { name: "install_reason", value: record.installReason },
      { name: "build_time", value: record.buildTime },
      { name: "size", value: record.size },
      { name: "validation", value: record.validation },
      { name: "groups", value: record.groups },
    ],
  });
}
