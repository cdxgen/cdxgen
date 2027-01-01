// Reader for the deps.json inside a single-file .NET application.
//
// `dotnet publish -p:PublishSingleFile=true` appends the files of an
// application to its host executable, followed by a header and a manifest that
// lists them. Every host holds a fixed 32-byte marker, and the 8 bytes before
// it hold the offset of the header, or zero when the host is not a bundle.
// https://github.com/dotnet/designs/blob/main/accepted/2020/single-file/bundler.md
// https://github.com/dotnet/runtime/blob/main/src/native/corehost/bundle/header.h
//
// The marker is a variable of the host, so it lies in the initialised writable
// data that the ELF, PE or Mach-O headers describe. Only those bytes are
// searched, which keeps the cost small for every other executable of an image,
// and leaves out assemblies that hold the marker as a constant.

import { Buffer } from "node:buffer";
import { closeSync, constants, openSync, readSync } from "node:fs";
import { inflateRawSync } from "node:zlib";

import { openRegularFile } from "../core/boundedFile.js";

/** The largest deps.json read, loose or inside a bundle. */
export const MAX_DEPS_JSON_BYTES = 8 * 1024 * 1024;
/**
 * The smallest file that can be a bundle. The smallest host known, the one of
 * .NET 11 for 32-bit ARM, has about 20 KB before the files of the application.
 */
export const MIN_BUNDLE_BYTES = 16 * 1024;
const BUNDLE_MARKER = Buffer.from(
  "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae",
  "hex",
);
const HEADER_OFFSET_BYTES = 8;
// The program headers, section table or load commands of a host fit in the
// first of these two sizes. The second bounds a table that lies elsewhere.
const EXECUTABLE_HEADER_BYTES = 8 * 1024;
const MAX_SEGMENT_TABLE_BYTES = 64 * 1024;
const MAX_DATA_BYTES = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
// A bundle has one header. A file with more markers than this was made to be
// slow to read.
const MAX_HEADER_OFFSETS = 8;
const READ_CHUNK_BYTES = 1024 * 1024;
// Major version, minor version and number of files.
const HEADER_FIXED_BYTES = 12;
// Offset and size of deps.json, the same of runtimeconfig.json, and flags.
const HEADER_V2_BYTES = 40;

/**
 * An executable being read.
 *
 * @typedef {Object} OpenedFile
 * @property {number} fd open file
 * @property {number} size size of the file
 * @property {{left: number}} budget bytes the caller lets this module read
 */

// Read up to `length` bytes at a position. The result is shorter at the end of
// the file.
function readAt(file, position, length) {
  const buffer = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const read = readSync(
      file.fd,
      buffer,
      total,
      length - total,
      position + total,
    );
    if (read <= 0) {
      break;
    }
    total += read;
  }
  file.budget.left -= total;
  return buffer.subarray(0, total);
}

// A 64-bit value as a number, or -1 when it is negative or larger than limit.
function readBounded64(buffer, at, limit) {
  const value = buffer.readBigInt64LE(at);
  return value >= 0n && value <= BigInt(limit) ? Number(value) : -1;
}

function executableFormat(head) {
  const signature = head.readUInt32BE(0);
  if (signature === 0x7f454c46) {
    return "elf";
  }
  if (signature === 0xcffaedfe) {
    return "macho";
  }
  return signature >>> 16 === 0x4d5a ? "pe" : undefined;
}

// Whether a file starts like an executable. Most files of an image do not, and
// this costs less than the checks of openRegularFile, which follow every
// directory name of the path.
function startsLikeExecutable(absPath) {
  let fd;
  try {
    fd = openSync(
      absPath,
      constants.O_RDONLY |
        (constants.O_NOFOLLOW || 0) |
        (constants.O_NONBLOCK || 0),
    );
    const magic = Buffer.alloc(4);
    return (
      readSync(fd, magic, 0, 4, 0) === 4 &&
      executableFormat(magic) !== undefined
    );
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

function elfDataRanges(file, head) {
  const { size } = file;
  // Little-endian only: .NET writes the bundle header in that order.
  if (head[5] !== 1 || (head[4] !== 1 && head[4] !== 2)) {
    return [];
  }
  const is64 = head[4] === 2;
  const tableAt = is64 ? readBounded64(head, 32, size) : head.readUInt32LE(28);
  const entrySize = head.readUInt16LE(is64 ? 54 : 42);
  const count = head.readUInt16LE(is64 ? 56 : 44);
  const minEntrySize = is64 ? 56 : 32;
  const ranges = [];
  if (tableAt < 0 || entrySize < minEntrySize) {
    return ranges;
  }
  // A tool such as patchelf can move the table to the end of the file.
  const table = readAt(
    file,
    tableAt,
    Math.min(count * entrySize, MAX_SEGMENT_TABLE_BYTES),
  );
  for (let i = 0; i < count; i++) {
    const at = i * entrySize;
    if (at + minEntrySize > table.length) {
      break;
    }
    const isLoaded = table.readUInt32LE(at) === 1;
    const isWritable = table.readUInt32LE(at + (is64 ? 4 : 24)) & 2;
    if (isLoaded && isWritable) {
      ranges.push(
        is64
          ? {
              start: readBounded64(table, at + 8, size),
              length: readBounded64(table, at + 32, size),
            }
          : {
              start: table.readUInt32LE(at + 4),
              length: table.readUInt32LE(at + 16),
            },
      );
    }
  }
  return ranges;
}

function peDataRanges(head) {
  const peAt = head.readUInt32LE(60);
  if (peAt + 24 > head.length || head.readUInt32LE(peAt) !== 0x4550) {
    return [];
  }
  const count = head.readUInt16LE(peAt + 6);
  const tableAt = peAt + 24 + head.readUInt16LE(peAt + 20);
  const ranges = [];
  for (let i = 0; i < count; i++) {
    const at = tableAt + i * 40;
    if (at + 40 > head.length) {
      break;
    }
    // IMAGE_SCN_MEM_WRITE is the top bit of the characteristics.
    if (head[at + 39] & 0x80) {
      ranges.push({
        start: head.readUInt32LE(at + 20),
        length: head.readUInt32LE(at + 16),
      });
    }
  }
  return ranges;
}

function machoDataRanges(head, size) {
  const count = head.readUInt32LE(16);
  const ranges = [];
  let at = 32;
  for (let i = 0; i < count && at + 8 <= head.length; i++) {
    const command = head.readUInt32LE(at);
    const commandSize = head.readUInt32LE(at + 4);
    if (commandSize < 8) {
      break;
    }
    // LC_SEGMENT_64 with VM_PROT_WRITE in its initial protection.
    if (
      command === 0x19 &&
      at + 72 <= head.length &&
      head.readUInt32LE(at + 60) & 2
    ) {
      ranges.push({
        start: readBounded64(head, at + 40, size),
        length: readBounded64(head, at + 48, size),
      });
    }
    at += commandSize;
  }
  return ranges;
}

/**
 * The parts of an executable that hold its initialised writable data.
 *
 * @param {OpenedFile} file executable
 * @returns {{start: number, length: number}[]} ranges, empty when the file is
 *   not an ELF, PE or 64-bit Mach-O file
 */
function dataRanges(file) {
  const head = readAt(file, 0, EXECUTABLE_HEADER_BYTES);
  if (head.length < 64) {
    return [];
  }
  switch (executableFormat(head)) {
    case "elf":
      return elfDataRanges(file, head);
    case "pe":
      return peDataRanges(head);
    case "macho":
      return machoDataRanges(head, file.size);
    default:
      return [];
  }
}

/**
 * The ranges to search, inside the file, in order and without overlap. The
 * headers of a hostile file can name the same bytes any number of times.
 *
 * @param {OpenedFile} file executable
 * @returns {{start: number, end: number}[]} at most MAX_DATA_BYTES together
 */
function searchRanges(file) {
  const ranges = [];
  let left = MAX_DATA_BYTES;
  const named = dataRanges(file)
    .filter(
      ({ start, length }) => start >= 0 && length > 0 && start < file.size,
    )
    .sort((a, b) => a.start - b.start);
  for (const { start, length } of named) {
    const last = ranges.at(-1);
    const joins = last && start <= last.end;
    const from = joins ? last.end : start;
    const end = Math.min(start + length, from + left, file.size);
    if (end <= from) {
      continue;
    }
    left -= end - from;
    if (joins) {
      last.end = end;
    } else {
      ranges.push({ start, end });
    }
  }
  return ranges;
}

/**
 * Find the header offsets written before the markers of an executable.
 *
 * @param {OpenedFile} file executable
 * @yields {number} each distinct offset once, and at most MAX_HEADER_OFFSETS of
 *   them for the whole file. The zero of a host that is not a bundle is left
 *   out, and an offset outside the file is -1
 */
function* headerOffsets(file) {
  const seen = new Set();
  // Consecutive reads share enough bytes for an offset and its marker, so one
  // that crosses a boundary is whole in the next read.
  const overlap = HEADER_OFFSET_BYTES + BUNDLE_MARKER.length - 1;
  for (const { start, end } of searchRanges(file)) {
    for (let position = start; position < end; position += READ_CHUNK_BYTES) {
      const chunk = readAt(
        file,
        position,
        Math.min(READ_CHUNK_BYTES + overlap, end - position),
      );
      for (
        let at = chunk.indexOf(BUNDLE_MARKER);
        at !== -1;
        at = chunk.indexOf(BUNDLE_MARKER, at + BUNDLE_MARKER.length)
      ) {
        const offset =
          at < HEADER_OFFSET_BYTES
            ? 0
            : readBounded64(chunk, at - HEADER_OFFSET_BYTES, file.size);
        if (offset === 0 || seen.has(offset)) {
          continue;
        }
        if (seen.size === MAX_HEADER_OFFSETS) {
          return;
        }
        seen.add(offset);
        yield offset;
      }
    }
  }
}

// A string with its length before it, in one byte or in two when the high bit
// of the first is set. The .NET host accepts no longer length and no empty
// string.
function readString(buffer, at) {
  if (at + 2 > buffer.length) {
    return undefined;
  }
  let length = buffer[at];
  let start = at + 1;
  if (length & 0x80) {
    if (buffer[start] & 0x80) {
      return undefined;
    }
    length = (length & 0x7f) | (buffer[start] << 7);
    start += 1;
  }
  const end = start + length;
  if (!length || end > buffer.length) {
    return undefined;
  }
  return { text: buffer.toString("utf8", start, end), end };
}

/**
 * One file of a bundle.
 *
 * @typedef {Object} BundledFile
 * @property {string} path path relative to the application
 * @property {number} offset where the file starts in the executable
 * @property {number} size size of the file
 * @property {number} compressedSize bytes it takes in the executable, or 0
 *   when it is not compressed. A number out of range is -1 in each of these
 */

/**
 * What a bundle holds.
 *
 * @typedef {Object} DotnetBundle
 * @property {Object} [depsJson] parsed deps.json
 * @property {BundledFile[]} files files the manifest lists
 * @property {string} [problem] why there is no depsJson, to follow the name of
 *   the executable and a colon
 */

/**
 * Read the entries of a bundle manifest, up to the first malformed one.
 *
 * @param {Buffer} buffer bytes of the header and the manifest
 * @param {number} start position of the first entry
 * @param {number} count number of entries the header names
 * @param {number} major major version of the bundle
 * @param {number} size size of the file
 * @returns {BundledFile[]} entries
 */
function readManifest(buffer, start, count, major, size) {
  // Offset, size, the compressed size from version 6 on, and the type.
  const fixedBytes = major >= 6 ? 25 : 17;
  const entries = [];
  let at = start;
  while (entries.length < count && at + fixedBytes < buffer.length) {
    const path = readString(buffer, at + fixedBytes);
    if (!path) {
      break;
    }
    entries.push({
      path: path.text,
      offset: readBounded64(buffer, at, size),
      // A compressed file can be larger than the bundle that holds it.
      size: readBounded64(buffer, at + 8, Number.MAX_SAFE_INTEGER),
      compressedSize: major >= 6 ? readBounded64(buffer, at + 16, size) : 0,
    });
    at = path.end;
  }
  return entries;
}

// The header of version 1 (.NET Core 3) does not say where deps.json is, and
// the type of an entry depends on the SDK that wrote it. The bundle can also
// hold the deps.json of class libraries. The application's is the one with a
// runtimeconfig.json of the same name.
function findDepsJsonEntry(entries) {
  const found = entries.filter(
    ({ path }) => path.endsWith(".deps.json") && !path.includes("/"),
  );
  const paths = new Set(entries.map(({ path }) => path));
  return (
    found.find(({ path }) =>
      paths.has(path.replace(/\.deps\.json$/, ".runtimeconfig.json")),
    ) ?? (found.length === 1 ? found[0] : undefined)
  );
}

/**
 * Read the bundle whose header starts at an offset.
 *
 * @param {OpenedFile} file executable
 * @param {number} headerOffset offset of the header, or -1
 * @returns {DotnetBundle} the bundle, without files when it has no valid header
 */
function readBundle(file, headerOffset) {
  const { size } = file;
  const invalid = { files: [], problem: "the bundle header is not valid" };
  if (headerOffset < 0) {
    return invalid;
  }
  const buffer = readAt(
    file,
    headerOffset,
    Math.min(MAX_MANIFEST_BYTES, size - headerOffset),
  );
  if (buffer.length < HEADER_FIXED_BYTES) {
    return invalid;
  }
  const major = buffer.readUInt32LE(0);
  const count = buffer.readInt32LE(8);
  const bundleId = readString(buffer, HEADER_FIXED_BYTES);
  if (major < 1 || count <= 0 || !bundleId) {
    return invalid;
  }
  const hasLocations = major >= 2;
  const manifestAt = bundleId.end + (hasLocations ? HEADER_V2_BYTES : 0);
  if (manifestAt > buffer.length) {
    return invalid;
  }
  const files = readManifest(buffer, manifestAt, count, major, size);
  const location = hasLocations
    ? {
        offset: readBounded64(buffer, bundleId.end, size),
        size: readBounded64(buffer, bundleId.end + 8, size),
      }
    : findDepsJsonEntry(files);
  if (!location || location.offset === 0) {
    return { files, problem: "the bundle names no deps.json" };
  }
  if (
    location.offset < 0 ||
    location.size <= 0 ||
    location.offset + location.size > size
  ) {
    return { files, problem: "deps.json lies outside the file" };
  }
  if (location.size > MAX_DEPS_JSON_BYTES) {
    return { files, problem: "deps.json is too large" };
  }
  const depsJson = parseDepsJson(readAt(file, location.offset, location.size));
  return depsJson
    ? { files, depsJson }
    : { files, problem: "deps.json is not valid JSON" };
}

/**
 * Parse the bytes of a deps.json, which may start with a byte order mark.
 *
 * @param {Buffer} buffer bytes of the file
 * @returns {Object|undefined} parsed document
 */
export function parseDepsJson(buffer) {
  try {
    const depsJson = JSON.parse(buffer.toString("utf8").replace(/^\uFEFF/, ""));
    return depsJson && typeof depsJson === "object" ? depsJson : undefined;
  } catch {
    return undefined;
  }
}

// Open an executable, hand it to `read`, and close it. Undefined when it cannot
// be read.
function withOpenedFile(absPath, rootDir, budget, read) {
  const opened = startsLikeExecutable(absPath)
    ? openRegularFile(absPath, rootDir)
    : undefined;
  if (!opened) {
    return undefined;
  }
  try {
    return read({ ...opened, budget });
  } catch {
    // The file changed or cannot be read.
    return undefined;
  } finally {
    try {
      closeSync(opened.fd);
    } catch {
      // already closed
    }
  }
}

/**
 * Read the deps.json of a single-file .NET application.
 *
 * The file is untrusted and never run. An executable that is not such an
 * application costs a read of its headers and of its writable data.
 *
 * @param {string} absPath absolute path of the executable
 * @param {string} rootDir extracted root the file must stay under
 * @param {{left: number}} [budget] reduced by the number of bytes read
 * @returns {DotnetBundle|undefined} undefined when the file is not a bundle
 */
export function readDotnetBundle(
  absPath,
  rootDir,
  budget = { left: Number.POSITIVE_INFINITY },
) {
  return withOpenedFile(absPath, rootDir, budget, (file) => {
    let unreadable;
    for (const offset of headerOffsets(file)) {
      const bundle = readBundle(file, offset);
      if (bundle.depsJson) {
        return bundle;
      }
      if (!unreadable?.files.length) {
        unreadable = bundle;
      }
    }
    return unreadable;
  });
}

/**
 * Read one file out of a single-file .NET application.
 *
 * @param {string} absPath absolute path of the executable
 * @param {string} rootDir extracted root the executable must stay under
 * @param {BundledFile} entry entry of the file in the bundle
 * @param {number} maxBytes largest file returned
 * @returns {Buffer|undefined} the content, or undefined when it is larger or
 *   does not match the entry
 */
export function readBundledFile(absPath, rootDir, entry, maxBytes) {
  const { offset, size, compressedSize } = entry;
  if (offset <= 0 || size <= 0 || size > maxBytes || compressedSize < 0) {
    return undefined;
  }
  const budget = { left: Number.POSITIVE_INFINITY };
  return withOpenedFile(absPath, rootDir, budget, (file) => {
    const stored = compressedSize || size;
    if (stored > maxBytes || offset + stored > file.size) {
      return undefined;
    }
    const bytes = readAt(file, offset, stored);
    const content = compressedSize
      ? inflateRawSync(bytes, { maxOutputLength: size })
      : bytes;
    return content.length === size ? content : undefined;
  });
}
