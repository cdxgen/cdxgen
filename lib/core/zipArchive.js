// Reader for a few small files of an untrusted zip archive, such as a wheel of a
// scanned image or an Erlang escript. Nothing is extracted: the names of the
// entries are only compared, never used as paths of this machine. The directory
// of the archive, each entry and all entries together are read up to a limit.
// https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT

import { closeSync, readSync } from "node:fs";
import { crc32, inflateRawSync } from "node:zlib";

import { openRegularFile } from "./boundedFile.js";

// The jar of Metabase has 328,865 files, whose list takes 42 MB.
const MAX_DIRECTORY_BYTES = 64 * 1024 * 1024;
const MAX_COMMENT_BYTES = 0xffff;
const END_BYTES = 22;
const ENTRY_BYTES = 46;
const LOCAL_BYTES = 30;
const END_SIGNATURE = Buffer.from("PK\x05\x06", "latin1");
const END64_BYTES = 56;
const LOCATOR64_BYTES = 20;
const END64_SIGNATURE = 0x06064b50;
const LOCATOR64_SIGNATURE = 0x07064b50;
const ZIP64_FIELD = 1;
const MAX_UINT32 = 0xffffffff;
const ENTRY_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const STORED = 0;
const DEFLATED = 8;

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
 * Read the second end record that an archive has when a number does not fit into
 * the first, such as a wheel of more than 2 GB. It is right in front of it.
 *
 * @param {number} fd Open file
 * @param {number} end Offset of the first end record
 * @returns {{end: number, count: number, length: number, offset: number}|undefined}
 */
function readEnd64(fd, end) {
  const start = end - LOCATOR64_BYTES - END64_BYTES;
  if (start < 0) {
    return undefined;
  }
  const record = readAt(fd, start, END64_BYTES + LOCATOR64_BYTES);
  return record.length === END64_BYTES + LOCATOR64_BYTES &&
    record.readUInt32LE(0) === END64_SIGNATURE &&
    record.readUInt32LE(END64_BYTES) === LOCATOR64_SIGNATURE
    ? {
        end: start,
        count: Number(record.readBigUInt64LE(32)),
        length: Number(record.readBigUInt64LE(40)),
        offset: Number(record.readBigUInt64LE(48)),
      }
    : undefined;
}

/**
 * The size, stored size and offset of an entry. Those that do not fit into 32
 * bits are in an extra field, in this order.
 */
function numbersOf(values, extra) {
  if (!values.includes(MAX_UINT32)) {
    return values;
  }
  let at = 0;
  while (at + 4 <= extra.length && extra.readUInt16LE(at) !== ZIP64_FIELD) {
    at += 4 + extra.readUInt16LE(at + 2);
  }
  at += 4;
  return values.map((value) => {
    if (value !== MAX_UINT32 || at + 8 > extra.length) {
      return value;
    }
    at += 8;
    return Number(extra.readBigUInt64LE(at - 8));
  });
}

/**
 * Read the directory at the end of an archive. The offsets in it count from the
 * start of the archive, and a program can be in front of that.
 *
 * @param {number} fd Open file
 * @param {number} size Size of the file
 * @param {string} path Path of the file, for the message
 * @returns {Map<string, {offset: number, method: number, encrypted: boolean,
 *   stored: number, size: number, crc: number}>|undefined} The files of the
 *   archive by name, or undefined when this is no archive that can be read
 */
function readDirectory(fd, size, path) {
  const tailLength = Math.min(size, END_BYTES + MAX_COMMENT_BYTES);
  const tail = readAt(fd, size - tailLength, tailLength);
  let position = tail.lastIndexOf(END_SIGNATURE);
  while (
    position > 0 &&
    (position + END_BYTES > tail.length ||
      position + END_BYTES + tail.readUInt16LE(position + 20) > tail.length)
  ) {
    position = tail.lastIndexOf(END_SIGNATURE, position - 1);
  }
  if (position < 0 || position + END_BYTES > tail.length) {
    return undefined;
  }
  const end = size - tailLength + position;
  const {
    end: directoryEnd,
    count,
    length,
    offset: statedOffset,
  } = readEnd64(fd, end) ?? {
    end,
    count: tail.readUInt16LE(position + 10),
    length: tail.readUInt32LE(position + 12),
    offset: tail.readUInt32LE(position + 16),
  };
  const directoryOffset = directoryEnd - length;
  const start = directoryOffset - statedOffset;
  if (directoryOffset < 0 || start < 0) {
    return undefined;
  }
  if (length > MAX_DIRECTORY_BYTES) {
    console.log(
      `The archive ${path} names too many files (limit ${MAX_DIRECTORY_BYTES / 1024 / 1024} MB), so packages inside it may be missing.`,
    );
    return undefined;
  }
  const directory = readAt(fd, directoryOffset, length);
  const entries = new Map();
  let offset = 0;
  for (let i = 0; i < count; i++) {
    if (
      offset + ENTRY_BYTES > directory.length ||
      directory.readUInt32LE(offset) !== ENTRY_SIGNATURE
    ) {
      return undefined;
    }
    const nameEnd = offset + ENTRY_BYTES + directory.readUInt16LE(offset + 28);
    if (nameEnd > directory.length) {
      return undefined;
    }
    const name = directory.toString("utf8", offset + ENTRY_BYTES, nameEnd);
    const extraEnd = nameEnd + directory.readUInt16LE(offset + 30);
    const [fileSize, stored, localOffset] = numbersOf(
      [24, 20, 42].map((field) => directory.readUInt32LE(offset + field)),
      directory.subarray(nameEnd, extraEnd),
    );
    if (!name.endsWith("/")) {
      entries.set(name, {
        offset: start + localOffset,
        method: directory.readUInt16LE(offset + 10),
        encrypted: (directory.readUInt16LE(offset + 8) & 1) === 1,
        crc: directory.readUInt32LE(offset + 16),
        stored,
        size: fileSize,
      });
    }
    offset = extraEnd + directory.readUInt16LE(offset + 32);
  }
  return entries;
}

// The sizes an entry states are its own claim: the inflater stops at the limit.
function readEntry(fd, fileSize, entry, maxBytes) {
  if (
    entry.encrypted ||
    entry.size > maxBytes ||
    entry.stored > maxBytes + 1024 ||
    (entry.method !== STORED && entry.method !== DEFLATED)
  ) {
    return undefined;
  }
  const local = readAt(fd, entry.offset, LOCAL_BYTES);
  if (local.length < LOCAL_BYTES || local.readUInt32LE(0) !== LOCAL_SIGNATURE) {
    return undefined;
  }
  const start =
    entry.offset +
    LOCAL_BYTES +
    local.readUInt16LE(26) +
    local.readUInt16LE(28);
  if (start + entry.stored > fileSize) {
    return undefined;
  }
  const stored = readAt(fd, start, entry.stored);
  const data =
    entry.method === DEFLATED && entry.size
      ? inflateRawSync(stored, { maxOutputLength: entry.size })
      : stored;
  return data.length === entry.size && crc32(data) === entry.crc
    ? data.toString("utf8")
    : undefined;
}

/**
 * Open a zip archive, which can have a program in front of it.
 *
 * @param {string} path Absolute path of the archive
 * @param {string} rootDir Directory that the file must be in
 * @param {number} maxTotalBytes Largest size of all the files read from it
 * @returns {{names: string[], read: (name: string, maxBytes: number) =>
 *   (string|undefined), close: () => void}|undefined} The names of its files, a
 *   reader that gives undefined for a file that is damaged or too large, and
 *   the function to call at the end. undefined when this is no such archive
 */
export function openZipArchive(path, rootDir, maxTotalBytes) {
  const opened = openRegularFile(path, rootDir);
  if (!opened) {
    return undefined;
  }
  let entries;
  try {
    entries = readDirectory(opened.fd, opened.size, path);
  } catch {
    // Reading failed
  }
  if (!entries) {
    closeSync(opened.fd);
    return undefined;
  }
  let left = maxTotalBytes;
  return {
    names: [...entries.keys()],
    read(name, maxBytes) {
      const entry = entries.get(name);
      if (!entry || entry.size > left) {
        return undefined;
      }
      // A damaged file costs as much as a good one.
      left -= entry.size;
      try {
        return readEntry(opened.fd, opened.size, entry, maxBytes);
      } catch {
        return undefined;
      }
    },
    close: () => closeSync(opened.fd),
  };
}
