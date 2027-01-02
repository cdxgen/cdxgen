// Bounded, read-only reader of the opkg database.
//
// OpenWrt keeps it in /usr/lib/opkg and Yocto images with IPK packages in
// /var/lib/opkg. The `status` file has one paragraph for each package, with its
// state, version and dependencies. `info/<name>.control` adds the licence, the
// maintainer and the source, and `info/<name>.list` names the installed files.
//
// Nothing here is trusted: paragraphs and fields are read line by line with a
// limit on every count and length, and a file is opened only when it lies
// inside the root filesystem.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";

import { readRegularTextFile } from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import {
  buildPackageInventory,
  isRootfsFile,
  parseOpkgDepends,
  readRootfsIdentity,
} from "./openwrtPackages.js";
import { readOsRelease } from "./osinfo.js";
import { buildOpkgPackagePurl } from "./osPackagePurl.js";

/** Where opkg keeps its database, relative to the root. */
export const OPKG_DB_PATHS = ["usr/lib/opkg", "var/lib/opkg"];

const MAX_STATUS_BYTES = 64 * 1024 * 1024;
const MAX_CONTROL_BYTES = 256 * 1024;
const MAX_LIST_BYTES = 16 * 1024 * 1024;
const MAX_PACKAGES = 50000;
const MAX_FILES = 1000000;
const MAX_FIELD_LENGTH = 16 * 1024;
const MAX_PATH_LENGTH = 4096;

const WANTED_FIELDS = new Set([
  "abiversion",
  "architecture",
  "auto-installed",
  "depends",
  "description",
  "installed-time",
  "license",
  "maintainer",
  "package",
  "pre-depends",
  "provides",
  "section",
  "source",
  "sourcename",
  "status",
  "url",
  "homepage",
  "version",
]);

/**
 * Parse a status or control file. A line that is neither a field nor the
 * continuation of one is skipped, and a field that a paragraph repeats keeps
 * its first value.
 *
 * @param {string} text Text of the file
 * @param {number} [maxParagraphs] Paragraphs read before the rest is left out
 * @returns {Object<string, string>[]} Fields of each paragraph, with names in
 *   lower case
 */
export function parseOpkgParagraphs(text, maxParagraphs = MAX_PACKAGES) {
  const paragraphs = [];
  let fields = Object.create(null);
  let current;
  let position = 0;
  while (position < text.length && paragraphs.length < maxParagraphs) {
    let end = text.indexOf("\n", position);
    if (end === -1) {
      end = text.length;
    }
    // The part of an overlong line past the limit is not needed.
    let line = text.slice(position, Math.min(end, position + MAX_FIELD_LENGTH));
    position = end + 1;
    if (line.endsWith("\r")) {
      line = line.slice(0, -1);
    }
    if (!line.trim()) {
      if (Object.keys(fields).length) {
        paragraphs.push(fields);
      }
      fields = Object.create(null);
      current = undefined;
      continue;
    }
    if (line[0] === " " || line[0] === "\t") {
      if (current && fields[current].length < MAX_FIELD_LENGTH) {
        fields[current] += ` ${line.trim()}`;
      }
      continue;
    }
    const colon = line.indexOf(":");
    const name = line.slice(0, Math.max(colon, 0)).trim().toLowerCase();
    current = undefined;
    if (WANTED_FIELDS.has(name) && fields[name] === undefined) {
      fields[name] = line.slice(colon + 1).trim();
      current = name;
    }
  }
  if (Object.keys(fields).length && paragraphs.length < maxParagraphs) {
    paragraphs.push(fields);
  }
  return paragraphs;
}

// The name becomes part of a file name, so it cannot hold a separator.
function isPackageName(name) {
  return /^[A-Za-z0-9][A-Za-z0-9+._-]{0,254}$/.test(name || "");
}

// `install ok installed`: what is wanted, a flag, and the state. Yocto leaves
// packages `unpacked` when their scripts run at the first start of the device.
// A paragraph without a status comes from a control file alone.
function isInstalled(status) {
  if (!status) {
    return true;
  }
  const words = status.toLowerCase().split(/\s+/);
  return words[2] === "installed" || words[2] === "unpacked";
}

function readRootText(rootDir, location, maxBytes) {
  return readRegularTextFile(
    rootfsReadPath(rootDir, location),
    maxBytes,
    rootDir,
  );
}

/**
 * Parse the list of installed files. OpenWrt writes one path on each line, and
 * Yocto adds the mode and the target of a link after tabs.
 *
 * @param {string} text Text of a `.list` file
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths
 */
export function parseOpkgFileList(text, maxFiles = MAX_FILES) {
  const files = [];
  let position = 0;
  while (position < text.length && files.length < maxFiles) {
    let end = text.indexOf("\n", position);
    if (end === -1) {
      end = text.length;
    }
    const path = text
      .slice(position, Math.min(end, position + MAX_PATH_LENGTH + 1))
      .split("\t", 1)[0]
      .trimEnd();
    position = end + 1;
    if (
      path.length > 1 &&
      path.length <= MAX_PATH_LENGTH &&
      path[0] === "/" &&
      !path.split("/").includes("..") &&
      // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what this rejects
      !/[\u0000-\u001f\u007f]/.test(path)
    ) {
      files.push(path);
    }
  }
  return files;
}

// Names of the packages that only have a control file, for a database whose
// status file is missing.
function controlNames(rootDir, directory) {
  try {
    return readdirSync(rootfsReadPath(rootDir, `${directory}/info`))
      .filter((name) => name.endsWith(".control"))
      .map((name) => name.slice(0, -".control".length))
      .sort()
      .slice(0, MAX_PACKAGES);
  } catch {
    return [];
  }
}

/**
 * Decide which packages came with the image. The read-only root of a running
 * device is at `/rom`, and its status file lists exactly these. In an image
 * they all have the time of the build, which `os-release` states and the
 * `base-files` package shares. A package with a later time was added on the
 * device.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} directory Path of the database
 * @param {Object[]} records Packages found
 * @returns {(record: Object) => string|undefined} `rom`, `overlay` or undefined
 */
function installOrigin(rootDir, directory, records) {
  const romText = readRootText(
    rootDir,
    `rom/${directory}/status`,
    MAX_STATUS_BYTES,
  );
  if (romText) {
    const rom = new Set(
      parseOpkgParagraphs(romText).map(
        (fields) => `${fields.package}@${fields.version}`,
      ),
    );
    return (record) =>
      rom.has(`${record.name}@${record.version}`) ? "rom" : "overlay";
  }
  const isTime = (value) => /^\d{1,15}$/.test(value || "");
  const built = [
    readOsRelease(rootDir).OPENWRT_BUILD_DATE,
    records.find(({ name }) => name === "base-files")?.installedTime,
  ].find(isTime);
  return ({ installedTime }) => {
    if (!built || !isTime(installedTime)) {
      return undefined;
    }
    const difference = Number(installedTime) - Number(built);
    return difference === 0 ? "rom" : difference > 0 ? "overlay" : undefined;
  };
}

function readDatabase(rootDir, directory) {
  const records = [];
  const status = readRootText(rootDir, `${directory}/status`, MAX_STATUS_BYTES);
  const paragraphs =
    status === undefined
      ? controlNames(rootDir, directory).map((name) => ({ package: name }))
      : parseOpkgParagraphs(status);
  const seen = new Set();
  let skipped = 0;
  let fileBudget = MAX_FILES;
  for (const entry of paragraphs) {
    const name = entry.package;
    if (!isPackageName(name)) {
      skipped++;
      continue;
    }
    if (!isInstalled(entry.status)) {
      continue;
    }
    const base = `${directory}/info/${name}`;
    const [control = {}] = parseOpkgParagraphs(
      readRootText(rootDir, `${base}.control`, MAX_CONTROL_BYTES) || "",
      1,
    );
    // A control file of another version was left behind by an upgrade.
    const isCurrent =
      control.package === name &&
      (!entry.version || control.version === entry.version);
    const fields = isCurrent ? { ...control, ...entry } : entry;
    const key = `${name}@${fields.version}`;
    if (!fields.version || seen.has(key)) {
      skipped++;
      continue;
    }
    seen.add(key);
    const files = parseOpkgFileList(
      readRootText(rootDir, `${base}.list`, MAX_LIST_BYTES) || "",
      fileBudget,
    );
    fileBudget -= files.length;
    records.push({
      name,
      version: fields.version,
      arch: fields.architecture,
      license: fields.license,
      maintainer: fields.maintainer,
      url: fields.url || fields.homepage,
      description: fields.description,
      source: fields.source,
      sourceName: fields.sourcename,
      section: fields.section,
      abiVersion: fields.abiversion,
      depends: [
        ...parseOpkgDepends(fields["pre-depends"]),
        ...parseOpkgDepends(fields.depends),
      ],
      provides: parseOpkgDepends(fields.provides),
      isAutoInstalled: fields["auto-installed"]?.toLowerCase() === "yes",
      installedTime: fields["installed-time"],
      files,
    });
  }
  if (skipped) {
    thoughtLog(
      `${skipped} paragraph(s) of the opkg database /${directory} have no usable name or version, or repeat a package, and were left out.`,
    );
  }
  return records;
}

/**
 * Read the packages that opkg installed in a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {Object} [options] Read options
 * @param {{id?: string, version?: string}} [options.distro] Distribution, when
 *   the caller knows it better than the release files of the filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and maintainer of every package.
 */
export function readOpkgInstalledDb(rootDir, { distro } = {}) {
  const directory =
    OPKG_DB_PATHS.find((path) => isRootfsFile(rootDir, `${path}/status`)) ||
    OPKG_DB_PATHS.find((path) => controlNames(rootDir, path).length);
  if (!directory) {
    return { components: [], dependencies: [], entries: [] };
  }
  const records = readDatabase(rootDir, directory);
  const { id, version } = distro || readRootfsIdentity(rootDir);
  // A database without a release file next to it is named by its place: only
  // OpenWrt keeps the status file below /usr/lib.
  const namespace =
    id || (directory === OPKG_DB_PATHS[0] ? "openwrt" : undefined);
  const originOf = installOrigin(rootDir, directory, records);
  return buildPackageInventory(records, {
    database: `/${directory}/status`,
    namespace,
    purlOf: (record) => buildOpkgPackagePurl(record, namespace),
    propertiesOf: (record) => [
      { name: "cdx:purl:proposedType", value: "opkg" },
      { name: "cdx:opkg:architecture", value: record.arch },
      {
        name: "cdx:opkg:distro",
        value: namespace && version ? `${namespace}-${version}` : namespace,
      },
      { name: "cdx:opkg:source", value: record.source },
      { name: "cdx:opkg:sourceName", value: record.sourceName },
      { name: "cdx:opkg:section", value: record.section },
      { name: "cdx:opkg:abiVersion", value: record.abiVersion },
      { name: "cdx:opkg:installOrigin", value: originOf(record) },
      {
        name: "cdx:opkg:autoInstalled",
        value: record.isAutoInstalled ? "true" : undefined,
      },
    ],
  });
}
