import { createHash } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  readSync,
  realpathSync,
  statSync,
  symlinkSync,
} from "node:fs";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { DEBUG_MODE, isDryRun, recordActivity } from "../core/activity.js";
import { openRegularFile, realPathWithin } from "../core/boundedFile.js";
import {
  followsExternalSymlinks,
  getTmpDir,
  readScanFile,
  safeCopyFileSync,
  safeExtractArchive,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeWriteSync,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { sanitizeBomPropertyValue } from "../core/propertySanitizer.js";
import {
  analyzeJsCapabilitiesSource,
  analyzeSuspiciousJsSource,
} from "../inventory/analyzer.js";
import { tryBuildPurl } from "../inventory/purl.js";
import { isAllowedPath, isAllowedRealPath } from "../inventory/source.js";
import { xml2js } from "../parsers/xml.js";
import { npmManifestVersion, resolveNpmLicense } from "./npmutils.js";

const ASAR_JS_ANALYSIS_EXTENSIONS = new Set([
  ".cjs",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".mts",
  ".ts",
  ".tsx",
]);
const ASAR_LOCKFILE_NAMES = new Set([
  "npm-shrinkwrap.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
]);
const ASAR_LIFECYCLE_SCRIPT_NAMES = new Set([
  "install",
  "postinstall",
  "preinstall",
  "prepare",
  "prepublish",
]);
// Formats whose content is compressed or already encrypted by design, by the
// bytes they start with. An entry that begins with one of these explains its
// own entropy.
const COMPRESSED_FORMAT_MAGICS = [
  "1f8b", // gzip
  "28b52ffd", // zstd
  "425a68", // bzip2
  "fd377a585a00", // xz
  "377abcaf271c", // 7z
  "504b0304", // zip
  "52617221", // rar
  "04224d18", // lz4 frame
  "89504e47", // png
  "ffd8ff", // jpeg
  "47494638", // gif
  "52494646", // riff: webp, wav, avi
  "4f676753", // ogg
  "664c6143", // flac
  "494433", // mp3 with id3
  "1a45dfa3", // matroska, webm
  "774f4646", // woff
  "774f4632", // woff2
  "25504446", // pdf
  "69636e73", // icns
  "00000100", // ico
].map((magic) => Buffer.from(magic, "hex"));
// Compressed formats without a signature at the start of the file.
const COMPRESSED_EXTENSIONS_WITHOUT_MAGIC = new Set([
  ".aac",
  ".avif",
  ".br",
  ".heic",
  ".lzma",
  ".m4a",
  ".mov",
  ".mp3",
  ".mp4",
  ".zz",
]);
const MIN_OPAQUE_ENTRY_BYTES = 4096;
const OPAQUE_ENTROPY_SAMPLE_BYTES = 4 * 1024 * 1024;
// 4096 random bytes measure about 7.95 bits per byte.
const OPAQUE_ENTROPY_THRESHOLD = 7.9;
// A 12-byte nonce and a 16-byte tag, the least an authenticated cipher adds.
const MIN_SEALED_RECORD_BYTES = 28;
const MAX_SEALED_RECORDS = 4096;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/i;
const PICKLE_UINT32_SIZE = 4;
const PICKLE_SIZE_PICKLE_BYTES = 8;
const MAX_ASAR_HEADER_BYTES = 64 * 1024 * 1024;
const MAX_ASAR_ENTRY_BYTES = 256 * 1024 * 1024;
/**
 * Bytes read from the `.asar.unpacked` directory of one archive, when it is
 * cataloged and again when it is extracted, together with the archives nested
 * in it. Links and hard links let many entries name one large file, so the
 * size of the directory does not bound the work.
 *
 * @type {number}
 */
export const MAX_ASAR_UNPACKED_BYTES = 4 * 1024 * 1024 * 1024;
const MAX_ASAR_OFFSET = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_ASAR_HEADER_DEPTH = 256;
// Largest Info.plist read when looking for the ElectronAsarIntegrity table
const MAX_ASAR_PLIST_BYTES = 16 * 1024 * 1024;
// A header names a directory once, but every entry below it is listed with its
// full path. The summed length of those paths is capped relative to the header
// length, so a small header cannot expand into gigabytes of path text. The
// floor leaves room for small archives with deep trees.
const MAX_ASAR_PATH_EXPANSION_FACTOR = 16;
const MIN_ASAR_PATH_BUDGET = 256 * 1024;
// Smallest allowance for entries that repeat the bytes of another entry
const MIN_ASAR_REPEATED_BYTES = 64 * 1024 * 1024;
const MAX_ELECTRON_APP_BUNDLE_SEARCH_DEPTH = 20;

function addSanitizedProperty(properties, name, value) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  properties.push({
    name,
    value: String(sanitizedValue),
  });
}

function toArchiveOccurrence(archivePath, entryPath) {
  return `${archivePath}#/${entryPath.replaceAll("\\", "/")}`;
}

function normalizeArchiveRelativePath(entryPath) {
  return String(entryPath || "")
    .replaceAll("\\", "/")
    .replace(/^\/+/, "");
}

function isPathWithin(baseDir, candidatePath) {
  const relativePath = relative(resolve(baseDir), resolve(candidatePath));
  // On Windows, relative() returns an absolute path for a candidate on
  // another drive.
  if (isAbsolute(relativePath)) {
    return false;
  }
  const normalizedRelativePath = relativePath
    .replaceAll("\\", "/")
    .replace(/^\/+/, "");
  return (
    normalizedRelativePath === "" ||
    (!normalizedRelativePath.startsWith("..") &&
      !normalizedRelativePath.split("/").includes(".."))
  );
}

function parseScopedPackageName(packageName) {
  if (!packageName || typeof packageName !== "string") {
    return { group: "", name: "" };
  }
  if (packageName.startsWith("@")) {
    const [group, ...nameParts] = packageName.slice(1).split("/");
    return {
      group,
      name: nameParts.join("/"),
    };
  }
  return { group: "", name: packageName };
}

function createAsarPackagePurl(packageName, version) {
  const parsedName = parseScopedPackageName(packageName);
  if (!parsedName.name) {
    return undefined;
  }
  // Names come from an untrusted archive header, so a single unrepresentable
  // one must not abort the scan.
  return tryBuildPurl({
    type: "npm",
    namespace: parsedName.group || null,
    name: parsedName.name,
    version: version || null,
  });
}

function createGenericArchivePurl(archivePath, version) {
  // `generic` allows only checksum/download_url/repository_url/vcs_url as
  // qualifiers, so the old `?type=asar` made cdx-purl throw and aborted the
  // whole ASAR scan. The archive kind is already recorded as the
  // `cdx:file:kind=asar-archive` property, so nothing is lost by dropping it.
  return tryBuildPurl({
    type: "generic",
    name: basename(archivePath, ".asar"),
    version: version || null,
  });
}

function parseAsarJson(headerString) {
  return JSON.parse(headerString, (_key, value) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return value;
    }
    const nullPrototypeObject = Object.create(null);
    for (const [entryKey, entryValue] of Object.entries(value)) {
      nullPrototypeObject[entryKey] = entryValue;
    }
    return nullPrototypeObject;
  });
}

function validateHeaderEntry(entry, entryPath, depth, dataBudget, pathBudget) {
  if (depth > MAX_ASAR_HEADER_DEPTH) {
    throw new Error(
      `ASAR header nesting exceeds ${MAX_ASAR_HEADER_DEPTH} levels at ${entryPath || "/"}`,
    );
  }
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    throw new Error(`Invalid ASAR entry at ${entryPath}`);
  }
  const hasFiles = Object.hasOwn(entry, "files");
  const hasLink = Object.hasOwn(entry, "link");
  const hasOffset = Object.hasOwn(entry, "offset");
  const hasSize = Object.hasOwn(entry, "size");
  if (hasLink) {
    if (
      typeof entry.link !== "string" ||
      !entry.link ||
      hasFiles ||
      hasOffset ||
      hasSize
    ) {
      throw new Error(`Invalid ASAR symlink entry at ${entryPath}`);
    }
    return;
  }
  if (hasFiles) {
    if (
      !entry.files ||
      typeof entry.files !== "object" ||
      Array.isArray(entry.files) ||
      hasOffset ||
      hasSize
    ) {
      throw new Error(`Invalid ASAR directory entry at ${entryPath}`);
    }
    for (const [name, child] of Object.entries(entry.files)) {
      if (
        !name ||
        name === "." ||
        name === ".." ||
        name === "__proto__" ||
        name === "constructor" ||
        name === "prototype" ||
        name.includes("/") ||
        name.includes("\\") ||
        // Node.js writes every lone surrogate as U+FFFD, so two such names
        // would name the same file on disk.
        !name.isWellFormed()
      ) {
        throw new Error(`Invalid ASAR child name "${name}" at ${entryPath}`);
      }
      const childPath = `${entryPath}/${name}`;
      pathBudget.remaining -= childPath.length;
      if (pathBudget.remaining < 0) {
        throw new Error(
          `ASAR header entry paths exceed the maximum supported total length of ${pathBudget.total} characters`,
        );
      }
      validateHeaderEntry(child, childPath, depth + 1, dataBudget, pathBudget);
    }
    return;
  }
  if (entry.unpacked === true) {
    if (
      hasOffset ||
      typeof entry.size !== "number" ||
      !Number.isSafeInteger(entry.size) ||
      entry.size < 0 ||
      entry.size > MAX_ASAR_ENTRY_BYTES
    ) {
      throw new Error(`Invalid ASAR unpacked file entry at ${entryPath}`);
    }
    return;
  }
  if (
    typeof entry.offset !== "string" ||
    !/^\d+$/.test(entry.offset) ||
    typeof entry.size !== "number" ||
    !Number.isSafeInteger(entry.size) ||
    entry.size < 0 ||
    entry.size > MAX_ASAR_ENTRY_BYTES
  ) {
    throw new Error(`Invalid ASAR file entry at ${entryPath}`);
  }
  // A packer stores a file once and may point identical files at the same
  // bytes. The distinct ranges together can never claim more than the archive
  // holds after its header, and the repeated ones have an allowance of their
  // own. Without these bounds, entries aliasing the same bytes multiply the
  // work of every reader.
  const range = `${entry.offset}:${entry.size}`;
  if (dataBudget.ranges.has(range)) {
    dataBudget.repeatedBytes -= entry.size;
  } else {
    dataBudget.ranges.add(range);
    dataBudget.remainingBytes -= entry.size;
  }
  if (dataBudget.remainingBytes < 0 || dataBudget.repeatedBytes < 0) {
    throw new Error(
      `ASAR file entries up to ${entryPath} claim more data than the archive holds`,
    );
  }
}

/**
 * Open an archive that is a regular file. A FIFO or a device is refused
 * before it is opened, because opening or reading one may never return.
 *
 * @param {string} archivePath Path to the archive, which may be a link
 * @returns {number} File descriptor the caller closes
 * @throws {Error} When the path is missing or not a readable regular file
 */
function openAsarArchive(archivePath) {
  const opened = openRegularFile(realpathSync(archivePath));
  if (!opened) {
    throw new Error(`${archivePath} is not a readable regular file`);
  }
  return opened.fd;
}

function parseAsarHeaderString(headerBuffer) {
  if (headerBuffer.length < PICKLE_UINT32_SIZE * 2) {
    throw new Error("ASAR header pickle is too small.");
  }
  const payloadSize = headerBuffer.readUInt32LE(0);
  if (payloadSize > headerBuffer.length - PICKLE_UINT32_SIZE) {
    throw new Error("ASAR header payload exceeds archive header size.");
  }
  const stringLength = headerBuffer.readInt32LE(PICKLE_UINT32_SIZE);
  if (stringLength < 0 || stringLength > payloadSize - PICKLE_UINT32_SIZE) {
    throw new Error("ASAR header string length is invalid.");
  }
  return headerBuffer.toString(
    "utf8",
    PICKLE_UINT32_SIZE * 2,
    PICKLE_UINT32_SIZE * 2 + stringLength,
  );
}

/**
 * Synchronously checks if a file is a valid Electron ASAR archive by sniffing its header.
 *
 * @param {string} archivePath - Path to the file to check
 * @returns {boolean} True if the file has a valid ASAR header, false otherwise
 */
export function isAsarArchiveSync(archivePath) {
  try {
    const fd = openAsarArchive(archivePath);
    try {
      const sizeBuffer = Buffer.alloc(PICKLE_SIZE_PICKLE_BYTES);
      const sizeRead = readSync(fd, sizeBuffer, 0, PICKLE_SIZE_PICKLE_BYTES, 0);
      if (sizeRead !== PICKLE_SIZE_PICKLE_BYTES) {
        return false;
      }
      const firstUInt = sizeBuffer.readUInt32LE(0);
      if (firstUInt !== 4) {
        return false;
      }
      const headerPickleSize = sizeBuffer.readUInt32LE(PICKLE_UINT32_SIZE);
      if (
        headerPickleSize < PICKLE_UINT32_SIZE * 2 ||
        headerPickleSize > MAX_ASAR_HEADER_BYTES
      ) {
        return false;
      }
      return true;
    } finally {
      closeSync(fd);
    }
  } catch (_err) {
    return false;
  }
}

/**
 * Synchronously reads and parses the header of an Electron ASAR archive.
 *
 * @param {string} archivePath - Path to the ASAR archive
 * @returns {Object} Object containing archiveDataOffset, header files node, headerSize, and headerString
 * @throws {Error} If the archive is invalid or header cannot be parsed
 */
export function readAsarArchiveHeaderSync(archivePath) {
  const fd = openAsarArchive(archivePath);
  try {
    const sizeBuffer = Buffer.alloc(PICKLE_SIZE_PICKLE_BYTES);
    const sizeRead = readSync(fd, sizeBuffer, 0, PICKLE_SIZE_PICKLE_BYTES, 0);
    if (sizeRead !== PICKLE_SIZE_PICKLE_BYTES) {
      throw new Error(
        `Unable to read ASAR header size from ${archivePath}: expected ${PICKLE_SIZE_PICKLE_BYTES} bytes, got ${sizeRead}`,
      );
    }
    const firstUInt = sizeBuffer.readUInt32LE(0);
    if (firstUInt !== 4) {
      throw new Error(
        `Invalid ASAR header size check (expected 4, got ${firstUInt}) for ${archivePath}`,
      );
    }
    const headerPickleSize = sizeBuffer.readUInt32LE(PICKLE_UINT32_SIZE);
    if (
      headerPickleSize < PICKLE_UINT32_SIZE * 2 ||
      headerPickleSize > MAX_ASAR_HEADER_BYTES
    ) {
      throw new Error(
        `Unsupported ASAR header size ${headerPickleSize} for ${archivePath}`,
      );
    }
    const headerBuffer = Buffer.alloc(headerPickleSize);
    const headerRead = readSync(
      fd,
      headerBuffer,
      0,
      headerPickleSize,
      PICKLE_SIZE_PICKLE_BYTES,
    );
    if (headerRead !== headerPickleSize) {
      throw new Error(
        `Unable to read ASAR header from ${archivePath}: expected ${headerPickleSize} bytes, got ${headerRead}`,
      );
    }
    const headerString = parseAsarHeaderString(headerBuffer);
    const header = parseAsarJson(headerString);
    if (!header?.files || typeof header.files !== "object") {
      throw new Error(`Invalid ASAR header root for ${archivePath}`);
    }
    const pathBudgetTotal = Math.max(
      MIN_ASAR_PATH_BUDGET,
      headerString.length * MAX_ASAR_PATH_EXPANSION_FACTOR,
    );
    const dataBytes =
      fstatSync(fd).size - PICKLE_SIZE_PICKLE_BYTES - headerPickleSize;
    validateHeaderEntry(
      header,
      "",
      0,
      {
        ranges: new Set(),
        remainingBytes: dataBytes,
        repeatedBytes: Math.max(dataBytes, MIN_ASAR_REPEATED_BYTES),
      },
      { remaining: pathBudgetTotal, total: pathBudgetTotal },
    );
    return {
      archiveDataOffset: BigInt(PICKLE_SIZE_PICKLE_BYTES + headerPickleSize),
      header,
      headerSize: headerPickleSize,
      headerString,
    };
  } finally {
    closeSync(fd);
  }
}

/**
 * Synchronously lists all entries (files, directories, symlinks) in an Electron ASAR archive.
 *
 * @param {string} archivePath - Path to the ASAR archive
 * @returns {Object} Object containing the archive header info and list of entries
 * @throws {Error} If the archive is invalid or header parsing fails
 */
export function listAsarEntries(archivePath) {
  const parsedHeader = readAsarArchiveHeaderSync(archivePath);
  const entries = [];
  const visitEntries = (filesNode, currentPath = "") => {
    for (const [name, child] of Object.entries(filesNode || {})) {
      const childPath = currentPath ? `${currentPath}/${name}` : name;
      if (child?.files) {
        entries.push({
          path: childPath,
          type: "directory",
          unpacked: child.unpacked === true,
        });
        visitEntries(child.files, childPath);
        continue;
      }
      if (child?.link) {
        entries.push({
          link: child.link,
          path: childPath,
          type: "link",
          unpacked: child.unpacked === true,
        });
        continue;
      }
      entries.push({
        executable: child?.executable === true,
        integrity: child?.integrity,
        offset: child?.offset,
        path: childPath,
        size: Number(child?.size || 0),
        type: "file",
        unpacked: child?.unpacked === true,
      });
    }
  };
  visitEntries(parsedHeader.header.files);
  return {
    ...parsedHeader,
    entries: entries.sort((left, right) => left.path.localeCompare(right.path)),
  };
}

function resolveUnpackedEntryPath(archivePath, entryPath) {
  const unpackedBaseDir = `${archivePath}.unpacked`;
  const normalizedEntryPath = normalizeArchiveRelativePath(entryPath);
  const resolvedEntryPath = resolve(
    unpackedBaseDir,
    ...normalizedEntryPath.split("/"),
  );
  if (!isPathWithin(unpackedBaseDir, resolvedEntryPath)) {
    throw new Error(
      `Unpacked ASAR entry path escapes archive root: ${normalizedEntryPath}`,
    );
  }
  return resolvedEntryPath;
}

function resolveArchiveLinkPath(entryPath, linkTarget) {
  if (!linkTarget || typeof linkTarget !== "string") {
    throw new Error(`Invalid ASAR symlink target for ${entryPath}`);
  }
  const normalizedEntryPath = normalizeArchiveRelativePath(entryPath);
  const archiveRoot = "/__asar_root__";
  const resolvedLinkPath = resolve(
    archiveRoot,
    dirname(normalizedEntryPath),
    linkTarget,
  );
  if (!isPathWithin(archiveRoot, resolvedLinkPath)) {
    throw new Error(
      `ASAR symlink ${entryPath} target escapes archive root: ${linkTarget}`,
    );
  }
  const archiveRelativeLinkPath = normalizeArchiveRelativePath(
    relative(archiveRoot, resolvedLinkPath),
  );
  if (!archiveRelativeLinkPath || archiveRelativeLinkPath.startsWith("..")) {
    throw new Error(
      `ASAR symlink ${entryPath} target escapes archive root: ${linkTarget}`,
    );
  }
  return archiveRelativeLinkPath;
}

function validateArchiveSymlinkEntries(entries) {
  const symlinkTargets = new Map();
  for (const entry of entries) {
    if (entry.type !== "link") {
      continue;
    }
    symlinkTargets.set(
      normalizeArchiveRelativePath(entry.path),
      resolveArchiveLinkPath(entry.path, entry.link),
    );
  }
  const visitedPaths = new Set();
  const visitingPaths = new Set();
  const detectCycle = (entryPath) => {
    if (visitedPaths.has(entryPath)) {
      return;
    }
    if (visitingPaths.has(entryPath)) {
      throw new Error(`Circular ASAR symlink chain detected at ${entryPath}`);
    }
    const linkTarget = symlinkTargets.get(entryPath);
    if (!linkTarget) {
      return;
    }
    visitingPaths.add(entryPath);
    detectCycle(linkTarget);
    visitingPaths.delete(entryPath);
    visitedPaths.add(entryPath);
  };
  for (const entryPath of symlinkTargets.keys()) {
    detectCycle(entryPath);
  }
  return symlinkTargets;
}

function readPackedEntryBuffer(archivePath, archiveDataOffset, entry, fd) {
  const archiveFd = fd ?? openAsarArchive(archivePath);
  try {
    if (!Number.isSafeInteger(entry.size) || entry.size < 0) {
      throw new Error(
        `Invalid packed ASAR entry size ${entry.size} for ${entry.path}`,
      );
    }
    if (entry.size > MAX_ASAR_ENTRY_BYTES) {
      throw new Error(
        `ASAR entry ${entry.path} exceeds the maximum supported size of ${MAX_ASAR_ENTRY_BYTES} bytes`,
      );
    }
    const absoluteOffset =
      archiveDataOffset + BigInt(String(entry.offset || "0"));
    if (absoluteOffset > MAX_ASAR_OFFSET) {
      throw new Error(
        `ASAR entry ${entry.path} offset exceeds the safe read limit`,
      );
    }
    const buffer = Buffer.alloc(entry.size);
    const bytesRead = readSync(
      archiveFd,
      buffer,
      0,
      entry.size,
      Number(absoluteOffset),
    );
    if (bytesRead !== entry.size) {
      throw new Error(
        `Unable to read complete ASAR entry ${entry.path} from ${archivePath}: expected ${entry.size} bytes, got ${bytesRead}`,
      );
    }
    return buffer;
  } finally {
    if (fd === undefined) {
      closeSync(archiveFd);
    }
  }
}

function lstatOrUndefined(filePath) {
  try {
    return lstatSync(filePath);
  } catch {
    return undefined;
  }
}

/**
 * Settle which directory the unpacked entries of an archive are read from and
 * how much may be read. The directory has to be a real one inside the scan
 * root. A link to another directory is refused even when it stays in the scan
 * root, since the content there does not belong to the archive.
 *
 * @param {string} archivePath Path to the archive
 * @param {Object} options Options of parseAsarArchive
 * @returns {{baseDir?: string, budget: {remainingBytes: number}, unreadableReason?: string}}
 *   The directory, or the reason no unpacked entry can be read
 */
function createUnpackedContext(archivePath, options) {
  const budget = options?.asarUnpackedBudget ?? {
    remainingBytes: MAX_ASAR_UNPACKED_BYTES,
  };
  const unpackedDir = `${resolve(archivePath)}.unpacked`;
  const stats = lstatOrUndefined(unpackedDir);
  if (!stats) {
    return { budget, unreadableReason: "missing" };
  }
  if (followsExternalSymlinks()) {
    return { baseDir: unpackedDir, budget };
  }
  const baseDir = stats.isDirectory()
    ? realPathWithin(unpackedDir, options?.scanRoot || dirname(unpackedDir))
    : undefined;
  return baseDir
    ? { baseDir, budget }
    : { budget, unreadableReason: "refused" };
}

/**
 * Why an unpacked entry could not be read. "missing" is only said of a path
 * that ends in the unpacked directory itself. A link that is not followed is
 * "refused" whether or not its target exists, so the BOM does not tell what
 * exists on the host.
 *
 * @param {string} baseDir Real path of the unpacked directory
 * @param {string} filePath Path of the entry below it
 * @param {number} maxBytes Largest size that could be read
 * @returns {string} "missing", "refused" or "too-large"
 */
function describeUnreadableEntry(baseDir, filePath, maxBytes) {
  const realFile = realPathWithin(filePath, baseDir);
  if (realFile) {
    const stats = lstatOrUndefined(realFile);
    return stats?.isFile() && stats.size > maxBytes ? "too-large" : "refused";
  }
  let currentPath = baseDir;
  for (const segment of relative(baseDir, filePath).split(sep)) {
    currentPath = join(currentPath, segment);
    const stats = lstatOrUndefined(currentPath);
    if (!stats) {
      return "missing";
    }
    if (stats.isSymbolicLink()) {
      break;
    }
  }
  return "refused";
}

function readUnpackedEntryBuffer(archivePath, entry, unpackedContext) {
  const { baseDir, budget, unreadableReason } = unpackedContext;
  const entryPath = resolveUnpackedEntryPath(archivePath, entry.path);
  if (!baseDir) {
    return { unreadableReason };
  }
  const filePath = join(
    baseDir,
    relative(`${resolve(archivePath)}.unpacked`, entryPath),
  );
  const maxBytes = Math.min(MAX_ASAR_ENTRY_BYTES, budget.remainingBytes);
  const buffer = readScanFile(filePath, maxBytes, baseDir);
  if (!buffer) {
    return {
      unreadableReason: describeUnreadableEntry(baseDir, filePath, maxBytes),
    };
  }
  budget.remainingBytes -= buffer.length;
  return { buffer };
}

/**
 * Read the content of a file entry. A packed entry that cannot be read throws.
 * An unpacked one is a separate file that may be missing or refused, which
 * says nothing about the other entries, so the reason is returned instead.
 *
 * @returns {{buffer?: Buffer, unreadableReason?: string}} The content, or why
 *   there is none
 */
function readAsarEntryBufferSync(
  archivePath,
  archiveDataOffset,
  entry,
  fd,
  unpackedContext,
) {
  if (entry.unpacked) {
    return readUnpackedEntryBuffer(archivePath, entry, unpackedContext);
  }
  return {
    buffer: readPackedEntryBuffer(archivePath, archiveDataOffset, entry, fd),
  };
}

function sha256Buffer(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

function shannonEntropy(buffer) {
  const counts = new Uint32Array(256);
  for (const byte of buffer) {
    counts[byte] += 1;
  }
  let entropy = 0;
  for (const count of counts) {
    if (count) {
      const probability = count / buffer.length;
      entropy -= probability * Math.log2(probability);
    }
  }
  return entropy;
}

/**
 * Count the records of a file made only of length-prefixed records.
 *
 * Every record is a 32-bit big-endian length and that many bytes. The chain
 * must end exactly at the end of the file, which random data does not do.
 *
 * @param {Buffer} buffer File content
 * @returns {number} Number of records, or 0 when the file is not such a chain
 */
function countLengthPrefixedRecords(buffer) {
  let offset = 0;
  let records = 0;
  while (offset + PICKLE_UINT32_SIZE <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    if (length < MIN_SEALED_RECORD_BYTES || records >= MAX_SEALED_RECORDS) {
      return 0;
    }
    offset += PICKLE_UINT32_SIZE + length;
    records += 1;
  }
  return offset === buffer.length ? records : 0;
}

/**
 * Describe an entry whose bytes look random and match no known format.
 *
 * Such content is encrypted, or compressed without a header. Either way
 * nobody reading the archive can tell what it holds.
 *
 * @param {string} entryPath Archive-relative path of the entry
 * @param {Buffer} buffer Entry content
 * @returns {{entropy: string, sealedRecordCount: number}|undefined} Facts about
 * the opaque content, or undefined when the entry is not opaque
 */
function describeOpaqueEntry(entryPath, buffer) {
  if (
    buffer.length < MIN_OPAQUE_ENTRY_BYTES ||
    COMPRESSED_EXTENSIONS_WITHOUT_MAGIC.has(extname(entryPath).toLowerCase()) ||
    COMPRESSED_FORMAT_MAGICS.some((magic) =>
      buffer.subarray(0, magic.length).equals(magic),
    )
  ) {
    return undefined;
  }
  const entropy = shannonEntropy(
    buffer.subarray(0, OPAQUE_ENTROPY_SAMPLE_BYTES),
  );
  if (entropy < OPAQUE_ENTROPY_THRESHOLD) {
    return undefined;
  }
  return {
    entropy: entropy.toFixed(2),
    sealedRecordCount: countLengthPrefixedRecords(buffer),
  };
}

function readXmlText(node) {
  return (node?.elements || [])
    .filter((child) => ["text", "cdata"].includes(child?.type))
    .map((child) => child.text || child.cdata || "")
    .join("");
}

function parsePlistElement(node) {
  if (node?.type !== "element") {
    return undefined;
  }
  switch (node.name) {
    case "array":
      return (node.elements || [])
        .filter((child) => child?.type === "element")
        .map((child) => parsePlistElement(child));
    case "data":
    case "date":
    case "string":
      return readXmlText(node);
    case "dict": {
      const plistObject = Object.create(null);
      const childElements = (node.elements || []).filter(
        (child) => child?.type === "element",
      );
      for (let index = 0; index < childElements.length - 1; index += 2) {
        const keyElement = childElements[index];
        const valueElement = childElements[index + 1];
        if (keyElement?.name !== "key" || !valueElement) {
          continue;
        }
        const keyName = readXmlText(keyElement);
        if (!keyName) {
          continue;
        }
        plistObject[keyName] = parsePlistElement(valueElement);
      }
      return plistObject;
    }
    case "false":
      return false;
    case "integer":
      return Number.parseInt(readXmlText(node), 10);
    case "true":
      return true;
    default:
      return readXmlText(node);
  }
}

function parsePlistXml(plistXml) {
  const plistJson = xml2js(plistXml, {
    compact: false,
    ignoreCdata: false,
    ignoreComment: true,
    ignoreDoctype: true,
    ignoreInstruction: true,
    trim: true,
  });
  const plistElement = plistJson?.elements?.find(
    (element) => element?.type === "element" && element?.name === "plist",
  );
  const rootElement = plistElement?.elements?.find(
    (element) => element?.type === "element",
  );
  return parsePlistElement(rootElement);
}

/**
 * Whether the Info.plist of an application directory around an archive may be
 * read. Inside the scan root it may. A scan of an archive or of a directory
 * inside an application bundle finds the bundle's own Info.plist above the
 * scan root, where the allowed paths decide.
 */
function isReadableAppDir(appDir, infoPlistPath, scanRoot) {
  return (
    isPathWithin(scanRoot, appDir) ||
    (isAllowedPath(infoPlistPath) && isAllowedRealPath(infoPlistPath))
  );
}

function findEnclosingElectronInfoPlist(archivePath, scanRoot) {
  let currentDir = dirname(resolve(archivePath));
  let currentDepth = 0;
  while (currentDir && currentDir !== dirname(currentDir)) {
    if (currentDepth >= MAX_ELECTRON_APP_BUNDLE_SEARCH_DEPTH) {
      thoughtLog(
        "Stopping Electron app bundle search after",
        MAX_ELECTRON_APP_BUNDLE_SEARCH_DEPTH,
        "levels for",
        archivePath,
      );
      return undefined;
    }
    if (basename(currentDir).endsWith(".app")) {
      const infoPlistPath = join(currentDir, "Contents", "Info.plist");
      if (
        isReadableAppDir(currentDir, infoPlistPath, scanRoot) &&
        lstatOrUndefined(infoPlistPath)
      ) {
        return {
          appDir: currentDir,
          infoPlistPath,
        };
      }
    }
    currentDepth += 1;
    currentDir = dirname(currentDir);
  }
  return undefined;
}

function collectAsarSigningInfo(archivePath, headerString, options) {
  const plistCache =
    options?.asarPlistCache instanceof Map ? options.asarPlistCache : undefined;
  const bundleInfo = findEnclosingElectronInfoPlist(
    archivePath,
    options?.scanRoot || dirname(archivePath),
  );
  if (!bundleInfo?.infoPlistPath) {
    return undefined;
  }
  const archiveRelativePath = relative(
    join(bundleInfo.appDir, "Contents"),
    resolve(archivePath),
  ).replaceAll("\\", "/");
  if (!archiveRelativePath || archiveRelativePath.startsWith("..")) {
    return undefined;
  }
  // Every archive of a bundle shares its Info.plist. Parse it once per scan
  // when the caller hands over a cache, remembering failures too, and keep
  // only the integrity table.
  let integrityTable = plistCache?.get(bundleInfo.infoPlistPath);
  if (integrityTable === undefined) {
    integrityTable = null;
    try {
      const plistBuffer = readScanFile(
        bundleInfo.infoPlistPath,
        MAX_ASAR_PLIST_BYTES,
        bundleInfo.appDir,
      );
      const integrity =
        plistBuffer &&
        parsePlistXml(plistBuffer.toString("utf8"))?.ElectronAsarIntegrity;
      if (integrity && typeof integrity === "object") {
        integrityTable = integrity;
      }
    } catch {
      // An unreadable or malformed plist carries no integrity table
    }
    plistCache?.set(bundleInfo.infoPlistPath, integrityTable);
  }
  if (!integrityTable) {
    return undefined;
  }
  const asarIntegrityRecord = integrityTable[archiveRelativePath];
  if (!asarIntegrityRecord || typeof asarIntegrityRecord !== "object") {
    return undefined;
  }
  const computedHash = sha256Buffer(Buffer.from(headerString, "utf8"));
  const algorithm = String(asarIntegrityRecord.algorithm || "").toUpperCase();
  const declaredHash = String(asarIntegrityRecord.hash || "").toLowerCase();
  return {
    algorithm,
    archiveRelativePath,
    computedHash,
    declaredHash,
    infoPlistPath: bundleInfo.infoPlistPath,
    scope: "header-only",
    source: "electron-info-plist",
    verified:
      algorithm === "SHA256" &&
      SHA256_HEX_PATTERN.test(declaredHash) &&
      declaredHash === computedHash,
  };
}

function createAsarSigningComponent(archivePath, signingInfo, options = {}) {
  const specVersionNumber = Number(options.specVersion || 0);
  const componentType =
    specVersionNumber > 0 && specVersionNumber < 1.6
      ? "data"
      : "cryptographic-asset";
  // The declared hash is free text of the plist. Only a SHA-256 digest may name
  // the record; any other text is kept in cdx:asar:signingDeclaredHash.
  const recordHash = SHA256_HEX_PATTERN.test(signingInfo.declaredHash)
    ? signingInfo.declaredHash
    : signingInfo.computedHash;
  const properties = [{ name: "internal:SrcFile", value: archivePath }];
  addSanitizedProperty(
    properties,
    "cdx:asar:signingAlgorithm",
    signingInfo.algorithm,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:signingDeclaredHash",
    signingInfo.declaredHash,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:headerHash",
    signingInfo.computedHash,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:signingSource",
    signingInfo.source,
  );
  addSanitizedProperty(properties, "cdx:asar:signingScope", signingInfo.scope);
  addSanitizedProperty(
    properties,
    "cdx:asar:signingVerified",
    String(signingInfo.verified),
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:signingArchivePath",
    signingInfo.archiveRelativePath,
  );
  const component = {
    "bom-ref": `crypto/asar-signature/${encodeURIComponent(archivePath)}@sha256:${recordHash}`,
    hashes: [
      {
        alg: "SHA-256",
        content: recordHash,
      },
    ],
    name: `${basename(archivePath)} asar integrity record`,
    properties,
    type: componentType,
    version: recordHash,
  };
  if (componentType === "cryptographic-asset") {
    component.cryptoProperties = {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "digest",
        value: recordHash,
      },
    };
  }
  return component;
}

function toFileComponentRef(archivePath, entryPath) {
  return `file:${archivePath}#/${normalizeArchiveRelativePath(entryPath)}`;
}

function inferPrimaryPackagePath(entries) {
  const packageEntries = entries
    .filter(
      (entry) =>
        entry.type === "file" &&
        basename(entry.path) === "package.json" &&
        !entry.path.includes("/node_modules/"),
    )
    .sort((left, right) => left.path.length - right.path.length);
  return packageEntries[0]?.path;
}

function inferMainEntryFlags(packageJson) {
  const properties = [];
  addSanitizedProperty(properties, "cdx:asar:main", packageJson?.main);
  addSanitizedProperty(properties, "cdx:asar:module", packageJson?.module);
  addSanitizedProperty(properties, "cdx:asar:browser", packageJson?.browser);
  addSanitizedProperty(
    properties,
    "cdx:asar:productName",
    packageJson?.productName,
  );
  const lifecycleScripts = Object.keys(packageJson?.scripts || {}).filter(
    (name) => ASAR_LIFECYCLE_SCRIPT_NAMES.has(name),
  );
  if (lifecycleScripts.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:lifecycleScripts",
      lifecycleScripts.join(", "),
    );
  }
  return properties;
}

function toArchiveVirtualPath(extractedDir, archivePath, candidatePath) {
  if (!candidatePath || typeof candidatePath !== "string") {
    return candidatePath;
  }
  const normalizedExtractedDir = resolve(extractedDir);
  const normalizedCandidate = resolve(candidatePath);
  if (!isPathWithin(normalizedExtractedDir, normalizedCandidate)) {
    return candidatePath;
  }
  const relativePath = relative(normalizedExtractedDir, normalizedCandidate);
  return `${archivePath}#/${relativePath.replaceAll("\\", "/")}`;
}

/**
 * Recursively rewrites paths within component properties and evidence of an extracted archive
 * to use virtual archive paths instead of local temporary extraction paths.
 *
 * @param {Object|Array} subject - The component, array of components, or component graph to rewrite
 * @param {string} extractedDir - The temporary path where the archive was extracted
 * @param {string} archivePath - The original path of the archive
 * @returns {Object|Array} The updated subject with paths rewritten
 */
export function rewriteExtractedArchivePaths(
  subject,
  extractedDir,
  archivePath,
) {
  if (!subject || typeof subject !== "object") {
    return subject;
  }
  if (Array.isArray(subject)) {
    subject.forEach((entry) => {
      rewriteExtractedArchivePaths(entry, extractedDir, archivePath);
    });
    return subject;
  }
  if (subject.properties?.length) {
    subject.properties.forEach((property) => {
      if (typeof property?.value === "string") {
        property.value = toArchiveVirtualPath(
          extractedDir,
          archivePath,
          property.value,
        );
      }
    });
  }
  // CycloneDX 1.6 and later hold a list of identities, earlier versions one.
  for (const identity of [subject.evidence?.identity ?? []].flat()) {
    if (typeof identity.concludedValue === "string") {
      identity.concludedValue = toArchiveVirtualPath(
        extractedDir,
        archivePath,
        identity.concludedValue,
      );
    }
    identity.methods?.forEach((method) => {
      if (typeof method?.value === "string") {
        method.value = toArchiveVirtualPath(
          extractedDir,
          archivePath,
          method.value,
        );
      }
    });
  }
  if (subject.evidence?.occurrences?.length) {
    subject.evidence.occurrences.forEach((occurrence) => {
      if (typeof occurrence?.location === "string") {
        occurrence.location = toArchiveVirtualPath(
          extractedDir,
          archivePath,
          occurrence.location,
        );
      }
    });
  }
  if (subject.components?.length) {
    rewriteExtractedArchivePaths(subject.components, extractedDir, archivePath);
  }
  return subject;
}

function collectArchiveSummaryProperties(
  archivePath,
  summary,
  primaryPackageJson,
  primaryPackagePath,
) {
  const properties = [{ name: "internal:SrcFile", value: archivePath }];
  addSanitizedProperty(properties, "cdx:file:kind", "asar-archive");
  addSanitizedProperty(
    properties,
    "cdx:asar:entryCount",
    `${summary.entryCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:fileCount",
    `${summary.fileCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:directoryCount",
    `${summary.directoryCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:symlinkCount",
    `${summary.symlinkCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:jsFileCount",
    `${summary.jsFileCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:packageJsonCount",
    `${summary.packageJsonCount}`,
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:lockfileCount",
    `${summary.lockfileCount}`,
  );
  if (summary.nestedArchiveCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasNestedArchives", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:nestedArchiveCount",
      `${summary.nestedArchiveCount}`,
    );
  }
  if (summary.unpackedFileCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasUnpackedEntries", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:unpackedFileCount",
      `${summary.unpackedFileCount}`,
    );
  }
  if (summary.unreadableEntryCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasUnreadableEntries", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:unreadableEntryCount",
      `${summary.unreadableEntryCount}`,
    );
  }
  if (summary.nativeAddonCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasNativeAddons", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:nativeAddonCount",
      `${summary.nativeAddonCount}`,
    );
  }
  if (summary.opaqueEntryCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasOpaqueEntries", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:opaqueEntryCount",
      `${summary.opaqueEntryCount}`,
    );
  }
  if (summary.integrityMismatchCount > 0) {
    addSanitizedProperty(properties, "cdx:asar:hasIntegrityMismatch", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:integrityMismatchCount",
      `${summary.integrityMismatchCount}`,
    );
  }
  if (summary.capabilities.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:capabilities",
      summary.capabilities.join(", "),
    );
    summary.capabilities.forEach((capability) => {
      addSanitizedProperty(
        properties,
        `cdx:asar:capability:${capability}`,
        "true",
      );
    });
  }
  if (summary.executionIndicators.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:executionIndicators",
      summary.executionIndicators.join(", "),
    );
  }
  if (summary.networkIndicators.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:networkIndicators",
      summary.networkIndicators.join(", "),
    );
  }
  if (summary.obfuscationIndicators.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:obfuscationIndicators",
      summary.obfuscationIndicators.join(", "),
    );
  }
  if (summary.hasEval) {
    addSanitizedProperty(properties, "cdx:asar:hasEval", "true");
  }
  if (summary.hasDynamicFetch) {
    addSanitizedProperty(properties, "cdx:asar:hasDynamicFetch", "true");
  }
  if (summary.hasDynamicImport) {
    addSanitizedProperty(properties, "cdx:asar:hasDynamicImport", "true");
  }
  if (summary.headerHash) {
    addSanitizedProperty(properties, "cdx:asar:headerHash", summary.headerHash);
  }
  if (summary.signingInfo) {
    addSanitizedProperty(properties, "cdx:asar:hasSigningMetadata", "true");
    addSanitizedProperty(
      properties,
      "cdx:asar:signingAlgorithm",
      summary.signingInfo.algorithm,
    );
    addSanitizedProperty(
      properties,
      "cdx:asar:signingDeclaredHash",
      summary.signingInfo.declaredHash,
    );
    addSanitizedProperty(
      properties,
      "cdx:asar:signingSource",
      summary.signingInfo.source,
    );
    addSanitizedProperty(
      properties,
      "cdx:asar:signingScope",
      summary.signingInfo.scope,
    );
    addSanitizedProperty(
      properties,
      "cdx:asar:signingVerified",
      String(summary.signingInfo.verified),
    );
  }
  if (primaryPackagePath) {
    addSanitizedProperty(
      properties,
      "cdx:asar:primaryManifest",
      `${archivePath}#/${primaryPackagePath}`,
    );
  }
  if (primaryPackageJson) {
    inferMainEntryFlags(primaryPackageJson).forEach((property) => {
      properties.push(property);
    });
  }
  return properties;
}

function createArchiveParentComponent(
  archivePath,
  summary,
  primaryPackageJson,
  primaryPackagePath,
) {
  const version = npmManifestVersion(primaryPackageJson);
  const archivePurl =
    createAsarPackagePurl(primaryPackageJson?.name, version) ||
    createGenericArchivePurl(archivePath, version);
  const component = {
    "bom-ref": decodeURIComponent(archivePurl),
    description:
      primaryPackageJson?.description ||
      `Electron ASAR archive ${basename(archivePath)}`,
    name:
      primaryPackageJson?.productName ||
      primaryPackageJson?.name ||
      basename(archivePath, ".asar"),
    purl: archivePurl,
    type: "application",
    version: version || "",
  };
  const parsedName = parseScopedPackageName(primaryPackageJson?.name);
  if (parsedName.group) {
    component.group = parsedName.group;
  }
  if (primaryPackageJson?.author) {
    component.author =
      typeof primaryPackageJson.author === "string"
        ? primaryPackageJson.author
        : primaryPackageJson.author?.name || "";
  }
  const license = resolveNpmLicense(primaryPackageJson);
  if (license) {
    component.license = license;
  }
  if (primaryPackageJson?.repository) {
    const repositoryUrl =
      typeof primaryPackageJson.repository === "string"
        ? primaryPackageJson.repository
        : primaryPackageJson.repository?.url;
    if (repositoryUrl) {
      component.externalReferences = component.externalReferences || [];
      component.externalReferences.push({
        type: "vcs",
        url: repositoryUrl,
      });
    }
  }
  if (primaryPackageJson?.homepage) {
    component.externalReferences = component.externalReferences || [];
    component.externalReferences.push({
      type: "website",
      url: primaryPackageJson.homepage,
    });
  }
  component.properties = collectArchiveSummaryProperties(
    archivePath,
    summary,
    primaryPackageJson,
    primaryPackagePath,
  );
  component.evidence = {
    identity: {
      confidence: 1,
      field: "purl",
      methods: [
        {
          confidence: 1,
          technique: primaryPackagePath ? "manifest-analysis" : "filename",
          value: primaryPackagePath
            ? `${archivePath}#/${primaryPackagePath}`
            : archivePath,
        },
      ],
    },
  };
  return component;
}

function createArchiveEntryComponent(
  archivePath,
  entry,
  computedHash,
  jsAnalysis,
  suspiciousAnalysis,
  refArchivePath = archivePath,
  unreadableReason = undefined,
  opaqueContent = undefined,
) {
  const archiveLocation = toArchiveOccurrence(archivePath, entry.path);
  const properties = [{ name: "internal:SrcFile", value: archivePath }];
  addSanitizedProperty(properties, "cdx:file:kind", "asar-entry");
  addSanitizedProperty(properties, "cdx:asar:path", entry.path);
  addSanitizedProperty(properties, "cdx:asar:size", `${entry.size || 0}`);
  addSanitizedProperty(
    properties,
    "cdx:asar:unpacked",
    String(entry.unpacked === true),
  );
  addSanitizedProperty(
    properties,
    "cdx:asar:unreadableReason",
    unreadableReason,
  );
  if (opaqueContent) {
    addSanitizedProperty(properties, "cdx:asar:opaque", "true");
    addSanitizedProperty(properties, "cdx:asar:entropy", opaqueContent.entropy);
    if (opaqueContent.sealedRecordCount > 0) {
      addSanitizedProperty(
        properties,
        "cdx:asar:sealedRecordCount",
        `${opaqueContent.sealedRecordCount}`,
      );
    }
  }
  if (entry.offset !== undefined) {
    addSanitizedProperty(properties, "cdx:asar:offset", entry.offset);
  }
  if (entry.executable) {
    addSanitizedProperty(properties, "cdx:asar:executable", "true");
  }
  if (entry.link) {
    addSanitizedProperty(properties, "cdx:asar:linkTarget", entry.link);
  }
  if (entry.integrity?.algorithm) {
    addSanitizedProperty(
      properties,
      "cdx:asar:integrityAlgorithm",
      entry.integrity.algorithm,
    );
  }
  if (entry.integrity?.hash) {
    addSanitizedProperty(
      properties,
      "cdx:asar:declaredIntegrityHash",
      entry.integrity.hash,
    );
  }
  if (entry.integrity?.blockSize) {
    addSanitizedProperty(
      properties,
      "cdx:asar:integrityBlockSize",
      `${entry.integrity.blockSize}`,
    );
  }
  if (Array.isArray(entry.integrity?.blocks)) {
    addSanitizedProperty(
      properties,
      "cdx:asar:integrityBlockCount",
      `${entry.integrity.blocks.length}`,
    );
  }
  if (computedHash && entry.integrity?.hash) {
    addSanitizedProperty(
      properties,
      "cdx:asar:integrityVerified",
      String(computedHash === String(entry.integrity.hash).toLowerCase()),
    );
  }
  if (jsAnalysis?.capabilities?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:capabilities",
      jsAnalysis.capabilities.join(", "),
    );
    jsAnalysis.capabilities.forEach((capability) => {
      addSanitizedProperty(
        properties,
        `cdx:asar:js:capability:${capability}`,
        "true",
      );
    });
  }
  if (jsAnalysis?.hasEval) {
    addSanitizedProperty(properties, "cdx:asar:js:hasEval", "true");
  }
  if (jsAnalysis?.hasDynamicFetch) {
    addSanitizedProperty(properties, "cdx:asar:js:hasDynamicFetch", "true");
  }
  if (jsAnalysis?.hasDynamicImport) {
    addSanitizedProperty(properties, "cdx:asar:js:hasDynamicImport", "true");
  }
  if (jsAnalysis?.indicatorMap?.fileAccess?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:fileAccessIndicators",
      jsAnalysis.indicatorMap.fileAccess.join(", "),
    );
  }
  if (jsAnalysis?.indicatorMap?.network?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:networkIndicators",
      jsAnalysis.indicatorMap.network.join(", "),
    );
  }
  if (jsAnalysis?.indicatorMap?.hardware?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:hardwareIndicators",
      jsAnalysis.indicatorMap.hardware.join(", "),
    );
  }
  if (suspiciousAnalysis?.executionIndicators?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:executionIndicators",
      suspiciousAnalysis.executionIndicators.join(", "),
    );
  }
  if (suspiciousAnalysis?.obfuscationIndicators?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:js:obfuscationIndicators",
      suspiciousAnalysis.obfuscationIndicators.join(", "),
    );
  }
  return {
    "bom-ref": toFileComponentRef(refArchivePath, entry.path),
    evidence: {
      identity: {
        confidence: 1,
        field: "name",
        methods: [
          {
            confidence: 1,
            technique: "filename",
            value: archiveLocation,
          },
        ],
      },
      occurrences: [{ location: archiveLocation }],
    },
    hashes: computedHash
      ? [{ alg: "SHA-256", content: computedHash }]
      : undefined,
    name: basename(entry.path),
    properties,
    type: "file",
    version: computedHash || undefined,
  };
}

/**
 * Parse an Electron ASAR archive and emit inventory, metadata, and optional
 * signing information.
 *
 * @param {string} archivePath Absolute or relative path to an ASAR archive
 * @param {Object} [options={}] Parse options
 * @param {string} [options.asarVirtualPath] Virtual archive identity to use in
 * BOM references and evidence, such as a path relative to the scanned
 * directory or a chained identity for nested ASAR recursion. Defaults to the
 * archive file name, so the host directory never becomes part of the BOM
 * @param {number} [options.specVersion] CycloneDX spec version used to choose
 * compatible component types
 * @param {Map<string, Object|null>} [options.asarPlistCache] Per-scan cache of
 * the ElectronAsarIntegrity table of each Electron Info.plist, keyed by path, shared across the archives
 * of one bundle
 * @param {string} [options.scanRoot] Directory being scanned. The unpacked
 * entries are read from a real directory inside it, and an Info.plist above it
 * only within the allowed paths. Defaults to the directory of the archive
 * @param {{remainingBytes: number}} [options.asarUnpackedBudget] Bytes that may
 * still be read from unpacked directories, shared by an archive and those
 * nested in it, and lowered by every read. Defaults to
 * MAX_ASAR_UNPACKED_BYTES for this call
 * @returns {Promise<Object>} Parsed archive analysis result
 */
export async function parseAsarArchive(archivePath, options = {}) {
  const resolvedArchivePath = resolve(archivePath);
  const parsedArchive = listAsarEntries(resolvedArchivePath);
  const archiveIdentityPath =
    typeof options?.asarVirtualPath === "string" && options.asarVirtualPath
      ? options.asarVirtualPath
      : basename(resolvedArchivePath);
  const signingInfo = collectAsarSigningInfo(
    resolvedArchivePath,
    parsedArchive.headerString,
    options,
  );
  const unpackedContext = createUnpackedContext(resolvedArchivePath, options);
  const summary = {
    capabilities: new Set(),
    directoryCount: 0,
    entryCount: parsedArchive.entries.length,
    executionIndicators: new Set(),
    fileCount: 0,
    headerHash: sha256Buffer(Buffer.from(parsedArchive.headerString, "utf8")),
    hasDynamicFetch: false,
    hasDynamicImport: false,
    hasEval: false,
    integrityMismatchCount: 0,
    jsFileCount: 0,
    lockfileCount: 0,
    nativeAddonCount: 0,
    nestedArchiveCount: 0,
    networkIndicators: new Set(),
    obfuscationIndicators: new Set(),
    opaqueEntryCount: 0,
    packageJsonCount: 0,
    signingInfo,
    symlinkCount: 0,
    unpackedFileCount: 0,
    unreadableEntryCount: 0,
  };
  // Two archives at the same path below different scan roots have different
  // headers, so the digest keeps the bom-refs of their entries apart.
  const refArchivePath = `${archiveIdentityPath}@${summary.headerHash.slice(0, 12)}`;
  const components = [];
  const dependencies = [];
  const packageManifestPaths = [];
  let primaryPackageJson;
  const primaryPackagePath = inferPrimaryPackagePath(parsedArchive.entries);
  let archiveFd;
  try {
    for (const entry of parsedArchive.entries) {
      if (entry.type === "directory") {
        summary.directoryCount += 1;
        continue;
      }
      if (entry.type === "link") {
        summary.symlinkCount += 1;
        components.push(
          createArchiveEntryComponent(
            archiveIdentityPath,
            entry,
            undefined,
            undefined,
            undefined,
            refArchivePath,
          ),
        );
        continue;
      }
      summary.fileCount += 1;
      if (entry.unpacked) {
        summary.unpackedFileCount += 1;
      }
      if (basename(entry.path) === "package.json") {
        summary.packageJsonCount += 1;
        packageManifestPaths.push(entry.path);
      }
      if (ASAR_LOCKFILE_NAMES.has(basename(entry.path))) {
        summary.lockfileCount += 1;
      }
      if (extname(entry.path) === ".asar") {
        summary.nestedArchiveCount += 1;
      }
      if (extname(entry.path) === ".node") {
        summary.nativeAddonCount += 1;
      }
      let computedHash;
      let fileBuffer;
      let opaqueContent;
      let unreadableReason;
      let jsAnalysis;
      let suspiciousAnalysis;
      try {
        if (!entry.unpacked && archiveFd === undefined) {
          archiveFd = openAsarArchive(resolvedArchivePath);
        }
        ({ buffer: fileBuffer, unreadableReason } = readAsarEntryBufferSync(
          resolvedArchivePath,
          parsedArchive.archiveDataOffset,
          entry,
          archiveFd,
          unpackedContext,
        ));
        if (fileBuffer) {
          computedHash = sha256Buffer(fileBuffer);
          opaqueContent = describeOpaqueEntry(entry.path, fileBuffer);
          if (opaqueContent) {
            summary.opaqueEntryCount += 1;
          }
        } else {
          summary.unreadableEntryCount += 1;
          thoughtLog(
            `The unpacked file of ASAR entry ${entry.path} is ${unreadableReason}, so it has no computed hash.`,
          );
        }
        if (
          computedHash &&
          entry.integrity?.hash &&
          computedHash !== String(entry.integrity.hash).toLowerCase()
        ) {
          summary.integrityMismatchCount += 1;
        }
        if (
          fileBuffer &&
          entry.path === primaryPackagePath &&
          basename(entry.path) === "package.json"
        ) {
          try {
            primaryPackageJson = JSON.parse(fileBuffer.toString("utf8"));
          } catch {
            // Ignore malformed package metadata and fall back to archive name.
          }
        }
      } catch (error) {
        thoughtLog("Error reading ASAR entry", entry.path, error.message);
        throw error;
      }
      if (ASAR_JS_ANALYSIS_EXTENSIONS.has(extname(entry.path))) {
        summary.jsFileCount += 1;
        if (fileBuffer) {
          const sourceText = fileBuffer.toString("utf8");
          jsAnalysis = analyzeJsCapabilitiesSource(sourceText);
          suspiciousAnalysis = analyzeSuspiciousJsSource(sourceText);
        }
      }
      jsAnalysis?.capabilities?.forEach((capability) => {
        summary.capabilities.add(capability);
      });
      suspiciousAnalysis?.executionIndicators?.forEach((indicator) => {
        summary.executionIndicators.add(indicator);
        if (indicator === "eval") {
          summary.hasEval = true;
        }
      });
      suspiciousAnalysis?.networkIndicators?.forEach((indicator) => {
        summary.networkIndicators.add(indicator);
      });
      suspiciousAnalysis?.obfuscationIndicators?.forEach((indicator) => {
        summary.obfuscationIndicators.add(indicator);
      });
      if (jsAnalysis?.hasDynamicFetch) {
        summary.hasDynamicFetch = true;
      }
      if (jsAnalysis?.hasDynamicImport) {
        summary.hasDynamicImport = true;
      }
      components.push(
        createArchiveEntryComponent(
          archiveIdentityPath,
          entry,
          computedHash,
          jsAnalysis,
          suspiciousAnalysis,
          refArchivePath,
          unreadableReason,
          opaqueContent,
        ),
      );
    }
  } finally {
    if (archiveFd !== undefined) {
      closeSync(archiveFd);
    }
  }
  const normalizedSummary = {
    ...summary,
    capabilities: Array.from(summary.capabilities).sort(),
    executionIndicators: Array.from(summary.executionIndicators).sort(),
    networkIndicators: Array.from(summary.networkIndicators).sort(),
    obfuscationIndicators: Array.from(summary.obfuscationIndicators).sort(),
  };
  const parentComponent = createArchiveParentComponent(
    archiveIdentityPath,
    normalizedSummary,
    primaryPackageJson,
    primaryPackagePath,
  );
  if (signingInfo) {
    const signingComponent = createAsarSigningComponent(
      archiveIdentityPath,
      signingInfo,
      options,
    );
    components.push(signingComponent);
    if (parentComponent?.["bom-ref"] && signingComponent?.["bom-ref"]) {
      dependencies.push({
        ref: parentComponent["bom-ref"],
        dependsOn: [signingComponent["bom-ref"]],
      });
    }
  }
  recordActivity({
    capability: "archive-analysis",
    kind: "read",
    reason: `Cataloged ${normalizedSummary.fileCount} ASAR file entr${normalizedSummary.fileCount === 1 ? "y" : "ies"} from ${resolvedArchivePath}.`,
    status: "completed",
    target: resolvedArchivePath,
  });
  return {
    components,
    dependencies,
    entries: parsedArchive.entries,
    packageManifestPaths,
    parentComponent,
    primaryPackageJson,
    primaryPackagePath,
    summary: normalizedSummary,
  };
}

/**
 * Creates the directories named by `segments` below `rootDir`, one level at a
 * time, and returns the deepest one. Every level must be a real directory: a
 * symbolic link or a file there was put in place by an earlier entry whose
 * name is the same on disk (case folding, Unicode normalization), and going
 * through it could leave `rootDir`.
 *
 * @param {string} rootDir Extraction root
 * @param {string[]} segments Path segments below the root
 * @param {Set<string>} realDirs Directories already known to be real
 * @returns {string|undefined} The directory, or undefined when a level is not
 *   a real directory
 */
function ensureExtractionDirectory(rootDir, segments, realDirs) {
  let currentDir = rootDir;
  for (const segment of segments) {
    currentDir = join(currentDir, segment);
    if (realDirs.has(currentDir)) {
      continue;
    }
    let stats = lstatOrUndefined(currentDir);
    if (!stats) {
      safeMkdirSync(currentDir);
      stats = lstatOrUndefined(currentDir);
    }
    if (!stats?.isDirectory()) {
      return undefined;
    }
    realDirs.add(currentDir);
  }
  return currentDir;
}

/**
 * Extracts an ASAR archive into an empty directory.
 *
 * Nothing is written through an existing path. Each entry is placed in a
 * directory whose every level below `targetDir` is a real directory, and an
 * entry whose path already exists on disk is skipped. Recreated symbolic links
 * point at their target relative to where the entry is, so with the parent
 * chain made of real directories they resolve inside `targetDir` as well.
 *
 * @param {string} archivePath Path to the ASAR archive
 * @param {string} targetDir Empty directory to extract into
 * @param {Object} options Options of extractAsarToTempDir
 */
function extractAsarArchive(archivePath, targetDir, options) {
  const parsedArchive = listAsarEntries(archivePath);
  const unpackedContext = createUnpackedContext(archivePath, options);
  const validatedSymlinkTargets = validateArchiveSymlinkEntries(
    parsedArchive.entries,
  );
  safeMkdirSync(targetDir, { recursive: true });
  const realDirs = new Set();
  const skipEntry = (entry, reason) => {
    thoughtLog(`Skipping ASAR entry ${entry.path}: ${reason}`);
  };
  let archiveFd;
  try {
    for (const entry of parsedArchive.entries) {
      const segments = normalizeArchiveRelativePath(entry.path).split("/");
      const destinationPath = join(targetDir, ...segments);
      if (
        segments.some(
          (segment) => !segment || segment === "." || segment === "..",
        ) ||
        !isPathWithin(targetDir, destinationPath)
      ) {
        throw new Error(
          `Refusing to extract ASAR entry outside target dir: ${entry.path}`,
        );
      }
      if (entry.type === "directory") {
        if (!ensureExtractionDirectory(targetDir, segments, realDirs)) {
          skipEntry(entry, "its path is taken by a link or a file.");
        }
        continue;
      }
      if (
        !ensureExtractionDirectory(targetDir, segments.slice(0, -1), realDirs)
      ) {
        skipEntry(entry, "a parent directory is a link or a file.");
        continue;
      }
      if (lstatOrUndefined(destinationPath)) {
        skipEntry(entry, "another entry has the same name on disk.");
        continue;
      }
      if (entry.type === "link") {
        const validatedLinkTarget = validatedSymlinkTargets.get(
          normalizeArchiveRelativePath(entry.path),
        );
        const resolvedLinkTargetPath = join(
          targetDir,
          ...validatedLinkTarget.split("/"),
        );
        if (!isPathWithin(targetDir, resolvedLinkTargetPath)) {
          throw new Error(
            `ASAR symlink ${entry.path} target escapes extraction root: ${validatedLinkTarget}`,
          );
        }
        const relativeLinkTarget = relative(
          dirname(destinationPath),
          resolvedLinkTargetPath,
        );
        try {
          symlinkSync(relativeLinkTarget, destinationPath);
        } catch (error) {
          if (process.platform === "win32") {
            thoughtLog(
              "Unable to recreate ASAR symlink on Windows; falling back",
              entry.path,
              error.message,
            );
            try {
              const linkTargetStats = statSync(resolvedLinkTargetPath);
              if (linkTargetStats.isDirectory()) {
                safeMkdirSync(destinationPath);
              } else if (
                linkTargetStats.isFile() &&
                linkTargetStats.size <= unpackedContext.budget.remainingBytes
              ) {
                unpackedContext.budget.remainingBytes -= linkTargetStats.size;
                safeCopyFileSync(
                  resolvedLinkTargetPath,
                  destinationPath,
                  fsConstants.COPYFILE_EXCL,
                );
              }
              continue;
            } catch {
              continue;
            }
          }
          throw new Error(
            `Failed to recreate ASAR symlink ${entry.path} -> ${validatedLinkTarget} at ${destinationPath}: ${error.message}`,
          );
        }
        continue;
      }
      if (!entry.unpacked && archiveFd === undefined) {
        archiveFd = openAsarArchive(archivePath);
      }
      const { buffer: fileBuffer, unreadableReason } = readAsarEntryBufferSync(
        archivePath,
        parsedArchive.archiveDataOffset,
        entry,
        archiveFd,
        unpackedContext,
      );
      if (!fileBuffer) {
        skipEntry(entry, `its unpacked file is ${unreadableReason}.`);
        continue;
      }
      // The path was free when checked above; "wx" never truncates a file.
      safeWriteSync(destinationPath, fileBuffer, { flag: "wx" });
      if (entry.executable && process.platform !== "win32") {
        try {
          chmodSync(destinationPath, 0o755);
        } catch (error) {
          throw new Error(
            `Failed to mark extracted ASAR entry ${entry.path} executable at ${destinationPath}: ${error.message}`,
          );
        }
      }
    }
  } finally {
    if (archiveFd !== undefined) {
      closeSync(archiveFd);
    }
  }
}

/**
 * Synchronously extracts an Electron ASAR archive to a temporary directory.
 *
 * An unpacked entry that may not be read is left out.
 *
 * @param {string} archivePath - Path to the ASAR archive to extract
 * @param {Object} [options={}] The `scanRoot` and `asarUnpackedBudget` options
 * of parseAsarArchive
 * @returns {Promise<string|undefined>} Resolves to the path of the temporary directory, or undefined if extraction fails
 */
export async function extractAsarToTempDir(archivePath, options = {}) {
  let tempDir;
  try {
    tempDir = safeMkdtempSync(join(getTmpDir(), "asar-deps-"));
    const extracted = await safeExtractArchive(
      archivePath,
      tempDir,
      async () => {
        extractAsarArchive(archivePath, tempDir, options);
      },
      "asar",
      {
        metadata: { archivePath },
      },
    );
    if (!extracted) {
      return undefined;
    }
    return tempDir;
  } catch (error) {
    if (DEBUG_MODE) {
      console.log(
        "Error extracting ASAR archive %s:",
        archivePath,
        error.message,
      );
    }
    cleanupAsarTempDir(tempDir);
    return undefined;
  }
}

/**
 * Cleans up a temporary directory that was used for ASAR extraction.
 *
 * @param {string} tempDir - Path to the temporary directory to remove
 */
export function cleanupAsarTempDir(tempDir) {
  if (!tempDir) {
    return;
  }
  const resolvedDir = resolve(tempDir);
  const expectedBase = resolve(getTmpDir());
  if (
    basename(resolvedDir).startsWith("asar-deps-") &&
    resolve(resolvedDir, "..") === expectedBase
  ) {
    safeRmSync(resolvedDir, { force: true, recursive: true });
  }
}

/**
 * Builds BOM properties summarizing the extraction status and manifest counts of an ASAR archive.
 *
 * @param {Object} archiveAnalysis - The parsed archive analysis result
 * @param {boolean} extractionPerformed - Whether the extraction was actually executed
 * @returns {Array<Object>} List of CycloneDX component properties
 */
export function buildAsarExtractionSummary(
  archiveAnalysis,
  extractionPerformed,
) {
  const properties = [];
  if (archiveAnalysis?.packageManifestPaths?.length) {
    addSanitizedProperty(
      properties,
      "cdx:asar:embeddedManifests",
      archiveAnalysis.packageManifestPaths
        .map((manifestPath) =>
          toArchiveOccurrence("", manifestPath).replace(/^#/, ""),
        )
        .join(", "),
    );
  }
  if (archiveAnalysis?.summary?.packageJsonCount) {
    addSanitizedProperty(
      properties,
      "cdx:asar:manifestInventoryComplete",
      String(!isDryRun || extractionPerformed),
    );
  }
  return properties;
}
