// Reader of the Composer packages inside PHP archives. Composer, PHPUnit and
// PHPStan, for example, are distributed as one `.phar` file that holds the
// program and the packages it uses. The archive comes from a scanned image: its
// table of contents and a few files that describe the packages are read, with
// limits, and no PHP is run.
// https://www.php.net/manual/en/phar.fileformat.php

import { closeSync, readSync } from "node:fs";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";

import { openRegularFile } from "../core/boundedFile.js";
import { closeZip, openZip } from "../core/streamZip.js";
import { ui } from "../core/ui.js";
import { readZipEntryBounded } from "../inventory/deps.js";
import { parsePhpArrayFile } from "../parsers/phpData.js";
import { MAX_COMPOSER_INSTALLED_BYTES } from "./composerVendor.js";
import { parseComposerEntries } from "./parsers-misc.js";

const MAX_ARCHIVES = 256;
// PHPUnit loads its classes in the stub, which takes 417 KB.
const MAX_STUB_BYTES = 8 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 64 * 1024 * 1024;
const MAX_TAR_ENTRIES = 100_000;
// An archive has few files that describe its packages, and each can unpack to
// the largest size that is read.
const MAX_DESCRIPTIONS = 16;
const STUB_END = "__HALT_COMPILER();";
const ENTRY_COMPRESSION = 0xf000;
const ENTRY_DEFLATED = 0x1000;
const INSTALLED_FILE = /^(?:(.*)\/)?composer\/installed\.(?:json|php)$/;
const PACKAGE_NAME = /^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i;
const RELEASE = /^v?\d[0-9A-Za-z.+-]{0,127}$/;

function readAt(fd, offset, length) {
  const buffer = Buffer.alloc(length);
  let filled = 0;
  while (filled < length) {
    const count = readSync(
      fd,
      buffer,
      filled,
      length - filled,
      offset + filled,
    );
    if (!count) {
      break;
    }
    filled += count;
  }
  return buffer.subarray(0, filled);
}

/**
 * Where the files of an archive in the phar format are. The manifest after the
 * stub lists them in the order of their contents.
 *
 * @param {number} fd Open archive
 * @param {number} size Size of the archive
 * @returns {Map<string, {offset: number, stored: number, flags: number}>|undefined}
 *   undefined when the file is no such archive
 */
function pharEntries(fd, size) {
  let stub = readAt(fd, 0, Math.min(size, 64 * 1024));
  let end = stub.indexOf(STUB_END);
  if (end === -1 && size > stub.length) {
    stub = readAt(fd, 0, Math.min(size, MAX_STUB_BYTES));
    end = stub.indexOf(STUB_END);
  }
  if (end === -1) {
    return undefined;
  }
  end += STUB_END.length;
  const closing = /^[ \n]?\?>(?:\r\n|\n)?/.exec(
    stub.toString("latin1", end, end + 8),
  );
  const start = end + (closing ? closing[0].length : 0);
  const head = readAt(fd, start, 4);
  const length = head.length === 4 ? head.readUInt32LE(0) : 0;
  if (length < 18 || length > MAX_MANIFEST_BYTES || start + length > size) {
    return undefined;
  }
  const manifest = readAt(fd, start + 4, length);
  const entries = new Map();
  let offset = start + 4 + length;
  try {
    let position = 10;
    // The alias and the metadata of the archive
    for (let i = 0; i < 2; i++) {
      position += 4 + manifest.readUInt32LE(position);
    }
    for (let left = manifest.readUInt32LE(0); left > 0; left--) {
      const nameEnd = position + 4 + manifest.readUInt32LE(position);
      const name = manifest.toString("utf8", position + 4, nameEnd);
      const stored = manifest.readUInt32LE(nameEnd + 8);
      entries.set(name.replace(/^\/+/, ""), {
        offset,
        stored,
        flags: manifest.readUInt32LE(nameEnd + 16),
      });
      offset += stored;
      position = nameEnd + 24 + manifest.readUInt32LE(nameEnd + 20);
    }
  } catch {
    // The manifest ends early
    return undefined;
  }
  return entries;
}

// The files of an archive in the tar format, which PHP does not compress one by
// one.
function tarEntries(fd, size) {
  const entries = new Map();
  let offset = 0;
  for (let i = 0; i < MAX_TAR_ENTRIES && offset + 512 <= size; i++) {
    const header = readAt(fd, offset, 512);
    const field = (from, to) =>
      header.toString("utf8", from, to).replace(/\0.*$/s, "");
    const name = field(0, 100);
    const stored = Number.parseInt(field(124, 136).trim(), 8);
    if (!name || !(stored >= 0)) {
      break;
    }
    const prefix = field(345, 500);
    entries.set(
      (prefix ? `${prefix}/${name}` : name).replace(/^(?:\.?\/)+/, ""),
      { offset: offset + 512, stored, flags: 0 },
    );
    offset += 512 + Math.ceil(stored / 512) * 512;
  }
  return entries;
}

function readEntry(fd, { offset, stored, flags }) {
  const compression = flags & ENTRY_COMPRESSION;
  if (
    stored > MAX_COMPOSER_INSTALLED_BYTES ||
    (compression && compression !== ENTRY_DEFLATED)
  ) {
    return undefined;
  }
  const data = readAt(fd, offset, stored);
  try {
    return (
      compression
        ? inflateRawSync(data, {
            maxOutputLength: MAX_COMPOSER_INSTALLED_BYTES,
          })
        : data
    ).toString("utf8");
  } catch {
    return undefined;
  }
}

/**
 * Open an archive.
 *
 * @param {string} path Absolute path of the archive
 * @param {string} rootDir Root file system
 * @returns {Promise<{names: string[], texts: Map<string, string>}|undefined>}
 *   The names of its files, and the text of those that describe packages. undefined when the file is no archive
 */
async function readArchive(path, rootDir) {
  const opened = openRegularFile(path, rootDir);
  if (!opened) {
    return undefined;
  }
  const texts = new Map();
  try {
    const head = readAt(opened.fd, 0, 512);
    if (head.toString("latin1", 0, 4) !== "PK\x03\x04") {
      const entries =
        head.toString("latin1", 257, 262) === "ustar"
          ? tarEntries(opened.fd, opened.size)
          : pharEntries(opened.fd, opened.size);
      if (!entries) {
        return undefined;
      }
      const names = [...entries.keys()];
      for (const name of names
        .filter(isDescription)
        .slice(0, MAX_DESCRIPTIONS)) {
        const text = readEntry(opened.fd, entries.get(name));
        if (text !== undefined) {
          texts.set(name, text);
        }
      }
      return { names, texts };
    }
  } finally {
    closeSync(opened.fd);
  }
  let zip;
  try {
    zip = await openZip(path);
    const names = Object.values(await zip.entries())
      .filter((entry) => !entry.isDirectory)
      .map((entry) => entry.name);
    for (const name of names.filter(isDescription).slice(0, MAX_DESCRIPTIONS)) {
      const data = await readZipEntryBounded(
        zip,
        name,
        MAX_COMPOSER_INSTALLED_BYTES,
      );
      if (data) {
        texts.set(name, data.toString("utf8"));
      }
    }
    return { names, texts };
  } catch {
    return undefined;
  } finally {
    await closeZip(zip);
  }
}

// The vendor directory of the program itself is never below another one, where
// a package can bring the record of its own development.
const isDescription = (name) =>
  name === "composer.lock" ||
  name === "manifest.txt" ||
  (INSTALLED_FILE.test(name) && name.split("/").length <= 4);

const jsonOf = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

const textOrNone = (value) => (typeof value === "string" ? value : undefined);

/**
 * The packages an archive describes, and the program it holds.
 *
 * Composer records what is installed in `installed.json`. Tools that shrink an
 * archive can leave only `installed.php`, which has no licences and no
 * requirements. PHPUnit ships neither, but its composer.lock, whose development
 * packages are not in the archive, and a list with its own version.
 *
 * @param {{names: string[], texts: Map<string, string>}} archive Archive
 * @returns {{packages: Object[], devPackageNames: string[], program: (Object|undefined)}|undefined}
 *   undefined when nothing describes the packages
 */
function describe({ names, texts }) {
  const [installedFile] = [...texts.keys()]
    .filter((name) => INSTALLED_FILE.test(name))
    .sort((a, b) => a.length - b.length);
  let program;
  let packages;
  let devPackageNames = [];
  if (installedFile) {
    const vendorDir = INSTALLED_FILE.exec(installedFile)[1];
    const base = installedFile.slice(0, installedFile.lastIndexOf("."));
    const php = parsePhpArrayFile(texts.get(`${base}.php`) || "");
    const json = jsonOf(texts.get(`${base}.json`));
    program = {
      name: textOrNone(php?.root?.name),
      version: textOrNone(php?.root?.pretty_version),
    };
    packages = Array.isArray(json) ? json : json?.packages;
    devPackageNames = json?.["dev-package-names"];
    if (!Array.isArray(packages)) {
      packages = [];
      devPackageNames = [];
      for (const [name, record] of Object.entries(php?.versions || {})) {
        if (name !== program.name && record?.pretty_version) {
          packages.push({ name, version: record.pretty_version });
          if (record.dev_requirement) {
            devPackageNames.push(name);
          }
        }
      }
    }
    // A record can name a package whose files were not put in the archive.
    const prefix = vendorDir === undefined ? "" : `${vendorDir}/`;
    const directories = new Set(
      names
        .filter((name) => name.startsWith(prefix))
        .map((name) =>
          name.slice(prefix.length).split("/", 2).join("/").toLowerCase(),
        ),
    );
    packages = packages.filter(
      (pkg) =>
        typeof pkg?.name === "string" &&
        directories.has(pkg.name.toLowerCase()),
    );
  } else if (texts.has("composer.lock")) {
    packages = jsonOf(texts.get("composer.lock"))?.packages;
    const [name, version] = (texts.get("manifest.txt") || "")
      .slice(0, 256)
      .split("\n", 1)[0]
      .split(": ");
    program = { name, version: version?.trim() };
  }
  if (!Array.isArray(packages)) {
    return undefined;
  }
  return {
    packages,
    devPackageNames: Array.isArray(devPackageNames) ? devPackageNames : [],
    program:
      PACKAGE_NAME.test(program?.name ?? "") &&
      RELEASE.test(program?.version ?? "")
        ? program
        : undefined,
  };
}

// A program is often installed without the extension, as /usr/bin/composer.
function isArchiveName(rootDir, file) {
  if (file.endsWith(".phar")) {
    return true;
  }
  if (!/(?:^|\/)s?bin\/[^/.]+$/.test(file)) {
    return false;
  }
  const opened = openRegularFile(join(rootDir, file), rootDir);
  if (!opened) {
    return false;
  }
  try {
    return /^(?:#![^\n]{0,100}php[^\n]{0,20}\n)?<\?php/.test(
      readAt(opened.fd, 0, 160).toString("latin1"),
    );
  } finally {
    closeSync(opened.fd);
  }
}

/**
 * List the Composer packages in the PHP archives of a root file system, and the
 * programs the archives hold.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {Promise<{components: Object[], dependencies: Object[]}>} Components,
 *   and a dependency entry for each
 */
export async function collectPharPackages(rootDir, files) {
  const components = new Map();
  const edges = new Map();
  const archives = files.filter((file) => isArchiveName(rootDir, file));
  for (const file of archives.slice(0, MAX_ARCHIVES)) {
    const location = `/${file}`;
    const archive = await readArchive(join(rootDir, file), rootDir);
    const described = archive && describe(archive);
    if (!described) {
      if (file.endsWith(".phar")) {
        ui.log.debug(
          `The packages of ${location.replace(/\p{C}/gu, "?")} are not listed, because nothing in the archive that cdxgen can read names them.`,
        );
      }
      continue;
    }
    const { packages, devPackageNames, program } = described;
    const { pkgList, dependenciesList } = parseComposerEntries(
      program ? [...packages, program] : packages,
      devPackageNames,
      location,
    );
    if (program) {
      // Everything in the archive is there for the program, so it requires each
      // package that no other one does.
      const own = pkgList.find(
        ({ group, name }) => `${group}/${name}` === program.name,
      );
      const required = new Set(
        dependenciesList.flatMap((row) => row.dependsOn),
      );
      const row = dependenciesList.find(({ ref }) => ref === own?.purl);
      if (row) {
        own.type = "application";
        row.dependsOn = pkgList
          .map(({ purl }) => purl)
          .filter((purl) => purl !== own.purl && !required.has(purl))
          .sort();
      }
    }
    for (const component of pkgList) {
      const known = components.get(component.purl);
      if (known) {
        known.evidence.occurrences.push({ location });
      } else {
        component.evidence = {
          identity: [component.evidence.identity],
          occurrences: [{ location }],
        };
        components.set(component.purl, component);
      }
    }
    for (const { ref, dependsOn } of dependenciesList) {
      edges.set(ref, new Set([...(edges.get(ref) || []), ...dependsOn]));
    }
  }
  return {
    components: [...components.values()],
    dependencies: [...edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  };
}
