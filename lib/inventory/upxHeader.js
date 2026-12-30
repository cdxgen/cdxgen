// Recognition of programs packed with UPX.
//
// UPX compresses a program and puts a small loader before it. The sections that
// name the toolchain and the modules of the program are compressed with the
// rest, so nothing can be said about its contents. Only the headers that UPX
// writes are read here, and nothing is unpacked.
//
// The headers are recognised by their structure, since a program that merely
// contains the text `UPX!` is not packed. The pack header states its own
// checksum. In ELF and Mach-O files it stands at the end, and it states the
// place of a second header behind the loader at the start, which has to be
// there and agree with it. In a PE file it follows the section table.
// https://github.com/upx/upx/blob/devel/src/packhead.cpp
// https://github.com/upx/upx/blob/devel/src/stub/src/include/linux.h

import { readFileRange } from "./executableSections.js";

const MAGIC = Buffer.from("UPX!");
const PACK_HEADER_BYTES = 32;
// Both the header behind the loader and the pack header of a PE file are in
// the first page.
const START_BYTES = 4096;
// A Mach-O file is padded to a page after the pack header.
const END_BYTES = 64 * 1024;
// Formats from here on belong to big-endian machines and state numbers so.
const FIRST_BIG_ENDIAN_FORMAT = 128;

function readPackHeader(buffer, at) {
  if (
    at + PACK_HEADER_BYTES > buffer.length ||
    !buffer.subarray(at, at + MAGIC.length).equals(MAGIC)
  ) {
    return undefined;
  }
  let sum = 0;
  for (let i = at + MAGIC.length; i < at + PACK_HEADER_BYTES - 1; i++) {
    sum += buffer[i];
  }
  if (sum % 251 !== buffer[at + PACK_HEADER_BYTES - 1]) {
    return undefined;
  }
  const isBigEndian = buffer[at + 5] >= FIRST_BIG_ENDIAN_FORMAT;
  const readNumber = (position) =>
    isBigEndian ? buffer.readUInt32BE(position) : buffer.readUInt32LE(position);
  return {
    version: buffer[at + 4],
    format: buffer[at + 5],
    unpackedLength: readNumber(at + 16),
    packedLength: readNumber(at + 20),
    fileSize: readNumber(at + 24),
    readNumber,
  };
}

function isPackedPe(start, size) {
  for (
    let at = start.indexOf(MAGIC);
    at !== -1;
    at = start.indexOf(MAGIC, at + 1)
  ) {
    const header = readPackHeader(start, at);
    if (
      header &&
      header.packedLength > 0 &&
      header.packedLength < size &&
      header.unpackedLength > 0 &&
      header.fileSize > 0 &&
      // The version of UPX stands before the header, as in `5.31`.
      /^\d\.\d\d\0$/.test(start.toString("latin1", Math.max(0, at - 5), at))
    ) {
      return true;
    }
  }
  return false;
}

function isPackedUnixProgram(start, end) {
  for (
    let at = end.lastIndexOf(MAGIC);
    at !== -1;
    at = at > 0 ? end.lastIndexOf(MAGIC, at - 1) : -1
  ) {
    const header = readPackHeader(end, at);
    if (!header || at + PACK_HEADER_BYTES + 4 > end.length) {
      continue;
    }
    // The place behind the 12 bytes of the first header, whose last eight are
    // the magic bytes, the size of the loader, the version and the format.
    // The size of the original file follows after four more bytes.
    const behind = header.readNumber(at + PACK_HEADER_BYTES);
    if (
      behind >= 12 &&
      behind + 8 <= start.length &&
      start.subarray(behind - 8, behind - 4).equals(MAGIC) &&
      start[behind - 2] === header.version &&
      start[behind - 1] === header.format &&
      header.fileSize > 0
    ) {
      const fileSize =
        header.format >= FIRST_BIG_ENDIAN_FORMAT
          ? start.readUInt32BE(behind + 4)
          : start.readUInt32LE(behind + 4);
      if (fileSize === header.fileSize) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Whether a program was packed with UPX.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {string} format Container format from executableFormat
 * @returns {boolean} False as well when more than 64 KB of other data were
 *   appended to a packed ELF or Mach-O file
 */
export function isUpxPacked(file, format) {
  const start = readFileRange(file, 0, Math.min(START_BYTES, file.size));
  if (!start?.includes(MAGIC)) {
    return false;
  }
  if (format === "pe") {
    return isPackedPe(start, file.size);
  }
  const length = Math.min(END_BYTES, file.size);
  const end = readFileRange(file, file.size - length, length);
  return !!end && isPackedUnixProgram(start, end);
}
