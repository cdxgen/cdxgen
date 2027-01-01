// Bounded, read-only reader of the database of xbps, the package manager of
// Void Linux.
//
// The database is the property list /var/db/xbps/pkgdb-<format>.plist, a
// dictionary with one entry for each package. The installed files of a package
// are in `.<name>-files.plist` next to it.
//
// Nothing here is trusted: the property lists are read with limits and without
// entities of their own, and a file is opened only when it lies inside the
// root filesystem.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { posix } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { parsePropertyList } from "../parsers/propertyList.js";
import { osPackageLicenses } from "./evidenceUtils.js";
import {
  buildPackageInventory,
  readRootfsIdentity,
} from "./openwrtPackages.js";
import { parseOpkgFileList } from "./opkgInstalledDb.js";
import { tryBuildPurl } from "./purl.js";

const DB_PATH = "var/db/xbps";

const MAX_PKGDB_BYTES = 128 * 1024 * 1024;
const MAX_FILES_BYTES = 64 * 1024 * 1024;
const MAX_DATABASE_BYTES = 1024 * 1024 * 1024;
const MAX_PACKAGES = 50000;
const MAX_FILES = 1000000;
const MAX_RELATIONS = 4096;

// The maintainer that Void gives a package nobody maintains.
const ORPHAN_ADDRESS = "<orphan@voidlinux.org>";

const isText = (value) => typeof value === "string" && value !== "";
const textOf = (value) => (isText(value) ? value : undefined);
const listOf = (value) => (Array.isArray(value) ? value : []);
const isDictionary = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

// A version ends with an underscore and the revision of the package.
const VERSION = /^[^\s/_]{1,200}(?:_[^\s/_]{1,64}){0,8}_\d{1,9}$/;

function splitVersion(text) {
  const hyphen = text.lastIndexOf("-");
  const version = text.slice(hyphen + 1);
  return hyphen > 0 && VERSION.test(version)
    ? { name: text.slice(0, hyphen), version }
    : undefined;
}

/**
 * Split a `<name>-<version>_<revision>`, which xbps calls a pkgver.
 *
 * @param {string|undefined} pkgver Name and version
 * @returns {{name: string, version: string}|undefined} Its parts, or undefined
 *   when it is none
 */
export function splitPkgver(pkgver) {
  const parts = splitVersion(pkgver ?? "");
  // The name becomes part of a file name, so it cannot hold a separator.
  return /^[A-Za-z0-9_][A-Za-z0-9+._-]{0,254}$/.test(parts?.name || "")
    ? parts
    : undefined;
}

/**
 * The package name in a dependency: `glibc>=2.41_1`, `foo-1.0_1`, `foo<2` or
 * the shell pattern `foo-[0-9]*`.
 *
 * @param {string} dependency Entry of `run_depends`
 * @returns {string} Package name, possibly empty
 */
export function xbpsDependencyName(dependency) {
  const text = dependency.replace(/^virtual\?/, "");
  const comparison = text.search(/[<>=]/);
  if (comparison !== -1) {
    return text.slice(0, comparison);
  }
  const exact = splitVersion(text);
  if (exact) {
    return exact.name;
  }
  const pattern = text.search(/[*?[{]/);
  if (pattern === -1) {
    return text;
  }
  const literal = text.slice(0, pattern);
  const hyphen = literal.lastIndexOf("-");
  return hyphen === -1 ? literal : literal.slice(0, hyphen);
}

// The links of the alternatives that a package is chosen for, such as
// /usr/bin/sh of dash. The first package of a group is the chosen one, and an
// entry has the form `<link>:<target>`, with the link next to the target when
// it is no absolute path.
function alternativeLinks(name, fields, groups) {
  const links = [];
  if (!isDictionary(fields.alternatives) || !isDictionary(groups)) {
    return links;
  }
  for (const [group, entries] of Object.entries(fields.alternatives)) {
    if (listOf(groups[group])[0] !== name) {
      continue;
    }
    for (const entry of listOf(entries).filter(isText)) {
      const separator = entry.indexOf(":");
      const link = entry.slice(0, Math.max(separator, 0));
      const target = entry.slice(separator + 1);
      if (link && target.startsWith("/")) {
        links.push(
          link.startsWith("/") ? link : `${posix.dirname(target)}/${link}`,
        );
      }
    }
  }
  return links;
}

/**
 * The paths in a `.<name>-files.plist`: files, links and configuration files.
 *
 * @param {string} text Text of the property list
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths, without the directories
 */
export function parseXbpsFiles(text, maxFiles = MAX_FILES) {
  const { value } = parsePropertyList(text);
  const paths = new Set();
  for (const section of ["files", "conf_files", "links"]) {
    for (const entry of listOf(value?.[section])) {
      if (paths.size >= maxFiles) {
        return [...paths];
      }
      const [path] = parseOpkgFileList(textOf(entry?.file) || "", 1);
      if (path) {
        paths.add(path);
      }
    }
  }
  return [...paths];
}

// The databases of a root, the newest format first.
function listDatabases(rootDir) {
  try {
    return readdirSync(rootfsReadPath(rootDir, DB_PATH))
      .filter((name) => /^pkgdb-\d{1,9}(?:\.\d{1,9}){0,4}\.plist$/.test(name))
      .sort((a, b) => b.localeCompare(a, "en", { numeric: true }))
      .map((name) => `${DB_PATH}/${name}`);
  } catch {
    return [];
  }
}

function readDatabase(rootDir, database) {
  let byteBudget = MAX_DATABASE_BYTES;
  const read = (location, maxBytes) => {
    const text =
      readRegularTextFile(
        rootfsReadPath(rootDir, location),
        Math.min(maxBytes, byteBudget),
        rootDir,
      ) || "";
    byteBudget -= text.length;
    return text;
  };
  const { value, isComplete } = parsePropertyList(
    read(database, MAX_PKGDB_BYTES),
  );
  const records = [];
  if (!isComplete) {
    thoughtLog(
      `The xbps database /${database} is damaged or too large. Only the packages before the damage are listed.`,
    );
  }
  if (!isDictionary(value)) {
    return records;
  }
  const seen = new Set();
  let skipped = 0;
  let fileBudget = MAX_FILES;
  // xbps keeps its own entries, such as _XBPS_ALTERNATIVES_, next to them.
  const packages = Object.entries(value)
    .filter(([key]) => !key.startsWith("_XBPS_"))
    .slice(0, MAX_PACKAGES);
  for (const [, fields] of packages) {
    const identity = isDictionary(fields)
      ? splitPkgver(textOf(fields.pkgver))
      : undefined;
    if (!identity || seen.has(identity.name)) {
      skipped++;
      continue;
    }
    // Yet to be unpacked or already removed in part: not installed.
    if (!["installed", "unpacked", undefined].includes(textOf(fields.state))) {
      continue;
    }
    seen.add(identity.name);
    const { name, version } = identity;
    const files = [
      ...new Set([
        ...parseXbpsFiles(
          read(`${DB_PATH}/.${name}-files.plist`, MAX_FILES_BYTES),
          fileBudget,
        ),
        ...parseOpkgFileList(
          alternativeLinks(name, fields, value._XBPS_ALTERNATIVES_).join("\n"),
        ),
      ]),
    ];
    fileBudget = Math.max(0, fileBudget - files.length);
    const relations = (list) =>
      listOf(list).filter(isText).slice(0, MAX_RELATIONS);
    const sha256 = textOf(fields["filename-sha256"])?.toLowerCase();
    const maintainer = textOf(fields.maintainer);
    records.push({
      name,
      version,
      arch: textOf(fields.architecture),
      depends: relations(fields.run_depends)
        .map((dependency) => [xbpsDependencyName(dependency)])
        .filter(([dependency]) => dependency),
      description: textOf(fields.short_desc),
      files,
      hashes: /^[0-9a-f]{64}$/.test(sha256 || "")
        ? [{ alg: "SHA-256", content: sha256 }]
        : undefined,
      isAutoInstalled: fields["automatic-install"] === true,
      license: textOf(fields.license),
      maintainer: maintainer?.endsWith(ORPHAN_ADDRESS) ? undefined : maintainer,
      provides: relations(fields.provides).map((provided) => [
        splitVersion(provided)?.name || provided,
      ]),
      size: textOf(fields.installed_size),
      sourcePackage: textOf(fields.sourcepkg),
      sourceRevisions: textOf(fields["source-revisions"]),
      url: textOf(fields.homepage),
    });
  }
  if (skipped) {
    thoughtLog(
      `${skipped} entries of the xbps database /${database} have no usable name or version, or repeat a package, and were left out.`,
    );
  }
  return records;
}

/**
 * Read the packages that xbps installed in a root filesystem.
 *
 * The purl specification has no `xbps` type, and no proposal for one. A
 * package is therefore named with the registered `generic` type and the
 * distribution as the namespace, as the packages of opkg are, and carries
 * `cdx:purl:proposedType=xbps`. The generic type permits neither `arch` nor
 * `distro` as a qualifier, so both are properties.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and maintainer of every package.
 */
export function readXbpsInstalledDb(rootDir) {
  for (const database of listDatabases(rootDir)) {
    const records = readDatabase(rootDir, database);
    if (!records.length) {
      continue;
    }
    const { id, version: release } = readRootfsIdentity(rootDir);
    const namespace = id || "void";
    return buildPackageInventory(records, {
      database: `/${database}`,
      namespace,
      purlOf: ({ name, version }) =>
        tryBuildPurl({ type: "generic", namespace, name, version }),
      licensesOf: ({ license }) => osPackageLicenses(license, ","),
      // Void corrects flaws in a new revision of the same upstream version.
      cpeOf: () => undefined,
      propertiesOf: (record) => [
        { name: "cdx:purl:proposedType", value: "xbps" },
        { name: "cdx:xbps:architecture", value: record.arch },
        {
          name: "cdx:xbps:distro",
          value: release ? `${namespace}-${release}` : namespace,
        },
        { name: "cdx:xbps:sourceName", value: record.sourcePackage },
        { name: "cdx:xbps:sourceRevisions", value: record.sourceRevisions },
        { name: "cdx:xbps:installedSize", value: record.size },
        {
          name: "cdx:xbps:autoInstalled",
          value: record.isAutoInstalled ? "true" : undefined,
        },
      ],
    });
  }
  return { components: [], dependencies: [], entries: [] };
}
