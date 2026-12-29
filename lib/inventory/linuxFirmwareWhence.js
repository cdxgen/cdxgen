// Reader of WHENCE, the file in which the linux-firmware project states the
// driver, the licence and often the version of every firmware file it ships.
//
// Fedora installs it below /usr/share/licenses and Yocto next to the firmware.
// Debian ships only the part of the AMD microcode, and Ubuntu 24.04, Alpine and
// OpenWrt ship none.

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { constants, gunzipSync, zstdDecompressSync } from "node:zlib";

import { readRegularFile } from "../core/boundedFile.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { firmwareText } from "./firmwareModel.js";

const MAX_WHENCE_BYTES = 16 * 1024 * 1024;
const MAX_WHENCE_FILES = 16;
const MAX_DIRECTORIES = 20000;
const MAX_ENTRIES = 5000;
const MAX_ENTRY_FILES = 20000;
const MAX_ENTRY_LICENSES = 4;

/**
 * Take the quotes and backslashes from a path of a WHENCE file.
 *
 * @param {string} text Path as written
 * @returns {string|undefined} Relative path, or undefined for one that leads
 *   out of the firmware directory
 */
function whencePath(text) {
  let path = text.trim();
  if (path.length > 1 && path.startsWith('"') && path.endsWith('"')) {
    path = path.slice(1, -1);
  }
  path = path.replaceAll("\\", "");
  return !path ||
    path.length > 1024 ||
    path.startsWith("/") ||
    path.split("/").includes("..")
    ? undefined
    : path;
}

// `iwlwifi - Intel Wireless Wifi`, with one or two hyphens. The name of a
// driver has no blanks, but a few entries list several drivers.
function driverName(text) {
  const separator = / --? /.exec(text);
  return separator
    ? {
        driver: text.slice(0, separator.index).trim(),
        description: text.slice(separator.index + separator[0].length).trim(),
      }
    : { driver: text, description: undefined };
}

/**
 * Parse the text of a WHENCE file.
 *
 * @param {string} text Text of the file
 * @returns {{driver: string, description?: string, licenses: string[],
 *   files: Map<string, string|undefined>}[]} The driver entries that name
 *   files, each with the version of every file that has one
 */
export function parseWhence(text) {
  const entries = [];
  let entry;
  let lastFile;
  // An entry gives its licence as a sentence and newer ones add an SPDX line.
  let isLicenseOpen = false;
  let position = 0;
  while (position < text.length) {
    let end = text.indexOf("\n", position);
    if (end === -1) {
      end = text.length;
    }
    const line = text.slice(position, Math.min(end, position + 4096)).trimEnd();
    position = end + 1;
    if (line.startsWith("-----")) {
      entry = undefined;
      continue;
    }
    if (line.startsWith("Driver:")) {
      if (entries.length >= MAX_ENTRIES) {
        break;
      }
      const name = firmwareText(line.slice("Driver:".length), 512);
      entry = name
        ? { ...driverName(name), licenses: [], spdx: [], files: new Map() }
        : undefined;
      if (entry) {
        entries.push(entry);
      }
      lastFile = undefined;
      isLicenseOpen = false;
      continue;
    }
    if (!entry || !line) {
      continue;
    }
    const colon = line.indexOf(":");
    const field = line.slice(0, Math.max(colon, 0));
    const value = line.slice(colon + 1).trim();
    if (field === "File" || field === "RawFile") {
      lastFile = whencePath(value);
      if (lastFile && entry.files.size < MAX_ENTRY_FILES) {
        entry.files.set(lastFile, entry.files.get(lastFile));
      }
    } else if (field === "Version") {
      if (lastFile && entry.files.has(lastFile)) {
        entry.files.set(lastFile, firmwareText(value, 128) || undefined);
      }
    } else if (field === "Licence" || field === "License") {
      isLicenseOpen = !value;
      if (value) {
        entry.licenses.push(firmwareText(value, 256));
      }
    } else if (field === "SPDX-License-Identifier") {
      entry.spdx.push(firmwareText(value, 256));
    } else if (isLicenseOpen) {
      entry.licenses.push(firmwareText(line, 256));
      isLicenseOpen = false;
    }
  }
  return entries
    .filter(({ files }) => files.size)
    .map(({ spdx, licenses, ...rest }) => ({
      ...rest,
      licenses: [...new Set(spdx.length ? spdx : licenses)]
        .filter(Boolean)
        .slice(0, MAX_ENTRY_LICENSES),
    }));
}

function decompress(content, name) {
  const limit = { maxOutputLength: MAX_WHENCE_BYTES };
  try {
    if (name.endsWith(".gz")) {
      return gunzipSync(content, limit);
    }
    if (name.endsWith(".zst")) {
      return zstdDecompressSync(content, {
        ...limit,
        params: { [constants.ZSTD_d_windowLogMax]: 27 },
      });
    }
  } catch {
    return undefined;
  }
  // Node.js has no decoder for xz.
  return name.endsWith(".xz") ? undefined : content;
}

function listDirectory(rootDir, location, isWanted) {
  try {
    return readdirSync(rootfsReadPath(rootDir, location))
      .slice(0, MAX_DIRECTORIES)
      .filter(isWanted)
      .sort();
  } catch {
    return [];
  }
}

const isWhence = (name) =>
  /^WHENCE(?:\.[a-z0-9_-]{1,32})?(?:\.(?:gz|xz|zst))?$/i.test(name);

/**
 * Read every WHENCE file of a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {string[]} firmwareDirs Firmware directories below the root
 * @returns {{entries: Object[], unread: string[]}} The driver entries, each
 *   with the `source` it was read from, and the files that could not be read
 */
export function readWhenceFiles(rootDir, firmwareDirs) {
  const directories = [...firmwareDirs];
  for (const parent of ["usr/share/doc", "usr/share/licenses"]) {
    directories.push(
      ...listDirectory(rootDir, parent, (name) =>
        /firmware|microcode|ucode/i.test(name),
      ).map((name) => `${parent}/${name}`),
    );
  }
  const entries = [];
  const unread = [];
  let read = 0;
  for (const directory of directories) {
    for (const name of listDirectory(rootDir, directory, isWhence)) {
      if (read >= MAX_WHENCE_FILES) {
        return { entries, unread };
      }
      read++;
      const source = `/${directory}/${name}`;
      const content = readRegularFile(
        rootfsReadPath(rootDir, source),
        MAX_WHENCE_BYTES,
        rootDir,
      );
      const text = content && decompress(content, name)?.toString("utf8");
      if (text === undefined) {
        unread.push(source);
        continue;
      }
      for (const entry of parseWhence(text)) {
        entries.push({ ...entry, source });
      }
    }
  }
  return { entries, unread };
}
