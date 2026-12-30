// Bounded reader of the section tables of ELF, Mach-O and PE files.
//
// Compilers leave facts about a build in a small section of the program: Go its
// build information, cargo-auditable its dependency list, .NET the place of an
// application bundle. Only the headers and the section table are read here, so
// a caller can go straight to the bytes it needs in a file of any size.
//
// The files are untrusted. Every offset is checked against the size of the
// file before it is read, every table has a largest size, and a header that
// does not hold together yields no sections.
//
// ELF: https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html
// PE: https://learn.microsoft.com/windows/win32/debug/pe-format
// Mach-O: mach-o/loader.h and mach-o/fat.h of the macOS SDK

import { readSync } from "node:fs";

const MAX_SECTIONS = 4096;
const MAX_SEGMENTS = 512;
const MAX_NAME_TABLE_BYTES = 1024 * 1024;
const MAX_LOAD_COMMANDS_BYTES = 1024 * 1024;
// A fat Mach-O holds one image for each architecture. Java class files share
// its magic number, and there the next field is the class file version, which
// is 45 or higher.
const MAX_FAT_IMAGES = 16;

const LC_SEGMENT = 0x1;
const LC_SEGMENT_64 = 0x19;
const ELF_PT_LOAD = 1;
const ELF_PF_X = 1;
const ELF_PF_W = 2;
const ELF_SHT_NOBITS = 8;

/**
 * Read bytes at a position of an open file.
 *
 * @param {{fd: number, size: number, budget?: {left: number}}} file Open file
 *   and its size. `budget` bounds the bytes all reads of the file may add up
 *   to, because a small file can name the same bytes as many sections.
 * @param {number} offset Position of the first byte
 * @param {number} length Number of bytes
 * @returns {Buffer|undefined} The bytes, or undefined when the file does not
 *   hold all of them or its budget is used up
 */
export function readFileRange(file, offset, length) {
  if (
    !Number.isSafeInteger(offset) ||
    !Number.isSafeInteger(length) ||
    offset < 0 ||
    length <= 0 ||
    offset + length > file.size
  ) {
    return undefined;
  }
  if (file.budget) {
    file.budget.left -= length;
    if (file.budget.left < 0) {
      return undefined;
    }
  }
  const buffer = Buffer.alloc(length);
  let total = 0;
  while (total < length) {
    const read = readSync(
      file.fd,
      buffer,
      total,
      length - total,
      offset + total,
    );
    if (read <= 0) {
      return undefined;
    }
    total += read;
  }
  return buffer;
}

/**
 * Leave out the ranges that overlap an earlier one. The sections of a program
 * share no bytes, so an overlap is found in a malformed file only.
 *
 * @param {{offset: number, size: number}[]} ranges Ranges of one file
 * @returns {{offset: number, size: number}[]} Ranges in the order of the file
 */
export function distinctRanges(ranges) {
  let end = 0;
  return [...ranges]
    .sort((a, b) => a.offset - b.offset)
    .filter(({ offset, size }) => {
      if (offset < end) {
        return false;
      }
      end = offset + size;
      return true;
    });
}

/**
 * Whether the first bytes of a file are those of an ELF, Mach-O or PE file.
 *
 * @param {Buffer} head First eight bytes of the file
 * @returns {"elf"|"macho"|"fat"|"pe"|undefined} The container format
 */
export function executableFormat(head) {
  if (!head || head.length < 8) {
    return undefined;
  }
  const magic = head.readUInt32BE(0);
  if (magic === 0x7f454c46) {
    return "elf";
  }
  if (magic === 0xcffaedfe || magic === 0xcefaedfe) {
    return "macho";
  }
  if (magic === 0xcafebabe || magic === 0xcafebabf) {
    const count = head.readUInt32BE(4);
    return count > 0 && count <= MAX_FAT_IMAGES ? "fat" : undefined;
  }
  return head[0] === 0x4d && head[1] === 0x5a ? "pe" : undefined;
}

function cString(buffer, start, limit) {
  if (start < 0 || start >= buffer.length) {
    return "";
  }
  const end = Math.min(buffer.length, start + limit);
  const zero = buffer.indexOf(0, start);
  return buffer.toString(
    "latin1",
    start,
    zero === -1 || zero > end ? end : zero,
  );
}

// Keep a section only when all its bytes are inside the file.
function addSection(sections, file, section) {
  if (
    section.name &&
    section.offset > 0 &&
    section.size > 0 &&
    section.offset + section.size <= file.size
  ) {
    sections.push(section);
  }
}

function elfSections(file) {
  const ident = readFileRange(file, 0, 52);
  if (!ident) {
    return undefined;
  }
  const is64 = ident[4] === 2;
  const little = ident[5] === 1;
  if ((!is64 && ident[4] !== 1) || (!little && ident[5] !== 2)) {
    return undefined;
  }
  const header = is64 ? readFileRange(file, 0, 64) : ident;
  if (!header) {
    return undefined;
  }
  const u16 = (buffer, at) =>
    little ? buffer.readUInt16LE(at) : buffer.readUInt16BE(at);
  const u32 = (buffer, at) =>
    little ? buffer.readUInt32LE(at) : buffer.readUInt32BE(at);
  const word = (buffer, at) =>
    is64
      ? Number(little ? buffer.readBigUInt64LE(at) : buffer.readBigUInt64BE(at))
      : u32(buffer, at);
  const image = { sections: [], writableSegments: [] };

  const phoff = word(header, is64 ? 32 : 28);
  const phentsize = u16(header, is64 ? 54 : 42);
  const phnum = u16(header, is64 ? 56 : 44);
  if (phentsize === (is64 ? 56 : 32) && phnum > 0 && phnum <= MAX_SEGMENTS) {
    const table = readFileRange(file, phoff, phentsize * phnum);
    for (let i = 0; table && i < phnum; i++) {
      const at = i * phentsize;
      const flags = u32(table, at + (is64 ? 4 : 24));
      if (
        u32(table, at) === ELF_PT_LOAD &&
        (flags & (ELF_PF_X | ELF_PF_W)) === ELF_PF_W
      ) {
        addSection(image.writableSegments, file, {
          name: "PT_LOAD",
          offset: word(table, at + (is64 ? 8 : 4)),
          size: word(table, at + (is64 ? 32 : 16)),
        });
      }
    }
  }

  const shoff = word(header, is64 ? 40 : 32);
  const shentsize = u16(header, is64 ? 58 : 46);
  const shnum = u16(header, is64 ? 60 : 48);
  const shstrndx = u16(header, is64 ? 62 : 50);
  if (
    shentsize !== (is64 ? 64 : 40) ||
    !shnum ||
    shnum > MAX_SECTIONS ||
    shstrndx >= shnum
  ) {
    return image;
  }
  const table = readFileRange(file, shoff, shentsize * shnum);
  if (!table) {
    return image;
  }
  const offsetOf = (i) => word(table, i * shentsize + (is64 ? 24 : 16));
  const sizeOf = (i) => word(table, i * shentsize + (is64 ? 32 : 20));
  if (sizeOf(shstrndx) > MAX_NAME_TABLE_BYTES) {
    return image;
  }
  const names = readFileRange(file, offsetOf(shstrndx), sizeOf(shstrndx));
  for (let i = 0; names && i < shnum; i++) {
    if (u32(table, i * shentsize + 4) !== ELF_SHT_NOBITS) {
      addSection(image.sections, file, {
        name: cString(names, u32(table, i * shentsize), 64),
        offset: offsetOf(i),
        size: sizeOf(i),
      });
    }
  }
  return image;
}

// One Mach-O image, which starts at `base` in a fat file. Only the
// little-endian images of current architectures are read.
function machoSections(file, base) {
  const header = readFileRange(file, base, 32);
  if (!header) {
    return undefined;
  }
  const magic = header.readUInt32LE(0);
  const is64 = magic === 0xfeedfacf;
  if (!is64 && magic !== 0xfeedface) {
    return undefined;
  }
  const commandCount = header.readUInt32LE(16);
  const commandBytes = header.readUInt32LE(20);
  const image = { sections: [], writableSegments: [] };
  if (commandBytes > MAX_LOAD_COMMANDS_BYTES) {
    return image;
  }
  const commands = readFileRange(file, base + (is64 ? 32 : 28), commandBytes);
  if (!commands) {
    return image;
  }
  const segmentBytes = is64 ? 72 : 56;
  const sectionBytes = is64 ? 80 : 68;
  let at = 0;
  for (let i = 0; i < commandCount && at + 8 <= commands.length; i++) {
    const command = commands.readUInt32LE(at);
    const commandSize = commands.readUInt32LE(at + 4);
    if (commandSize < 8 || at + commandSize > commands.length) {
      break;
    }
    if (
      command === (is64 ? LC_SEGMENT_64 : LC_SEGMENT) &&
      commandSize >= segmentBytes
    ) {
      const count = Math.min(
        commands.readUInt32LE(at + (is64 ? 64 : 48)),
        Math.floor((commandSize - segmentBytes) / sectionBytes),
      );
      for (let j = 0; j < count; j++) {
        if (image.sections.length >= MAX_SECTIONS) {
          return image;
        }
        const section = at + segmentBytes + j * sectionBytes;
        const offset = commands.readUInt32LE(section + (is64 ? 48 : 40));
        // A section without bytes in the file has the offset zero.
        if (offset > 0) {
          addSection(image.sections, file, {
            name: cString(commands, section, 16),
            offset: base + offset,
            size: is64
              ? Number(commands.readBigUInt64LE(section + 40))
              : commands.readUInt32LE(section + 36),
          });
        }
      }
    }
    at += commandSize;
  }
  return image;
}

function fatImages(file) {
  const header = readFileRange(file, 0, 8);
  const is64 = header.readUInt32BE(0) === 0xcafebabf;
  const count = header.readUInt32BE(4);
  const entryBytes = is64 ? 32 : 20;
  const table = readFileRange(file, 8, entryBytes * count);
  const images = [];
  const seen = new Set();
  for (let i = 0; table && i < count; i++) {
    const at = i * entryBytes + 8;
    const base = is64
      ? Number(table.readBigUInt64BE(at))
      : table.readUInt32BE(at);
    if (!seen.has(base)) {
      seen.add(base);
      images.push(machoSections(file, base));
    }
  }
  return images;
}

function peSections(file) {
  const dosHeader = readFileRange(file, 0, 64);
  const start = dosHeader?.readUInt32LE(0x3c);
  const header = dosHeader && readFileRange(file, start, 24);
  if (header?.readUInt32LE(0) !== 0x4550) {
    return undefined;
  }
  const count = header.readUInt16LE(6);
  const image = { sections: [], writableSegments: [] };
  if (!count || count > MAX_SECTIONS) {
    return image;
  }
  const table = readFileRange(
    file,
    start + 24 + header.readUInt16LE(20),
    40 * count,
  );
  for (let i = 0; table && i < count; i++) {
    addSection(image.sections, file, {
      name: cString(table, i * 40, 8),
      offset: table.readUInt32LE(i * 40 + 20),
      size: table.readUInt32LE(i * 40 + 16),
    });
  }
  return image;
}

/**
 * List the sections of an ELF, Mach-O or PE file.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @returns {{format: string, sections: {name: string, offset: number, size: number}[], writableSegments: {name: string, offset: number, size: number}[]}[]}
 *   one entry for each image, which is one except for a fat Mach-O. Offsets
 *   count from the start of the file, and every range lies inside it.
 *   `writableSegments` is filled for ELF only, whose section table can be
 *   stripped. A file of another format, or a malformed one, gives none.
 */
export function readExecutableImages(file) {
  try {
    const format = executableFormat(readFileRange(file, 0, 8));
    let images = [];
    if (format === "elf") {
      images = [elfSections(file)];
    } else if (format === "macho") {
      images = [machoSections(file, 0)];
    } else if (format === "fat") {
      images = fatImages(file);
    } else if (format === "pe") {
      images = [peSections(file)];
    }
    return images.filter(Boolean).map((image) => ({
      format: format === "fat" ? "macho" : format,
      ...image,
    }));
  } catch {
    return [];
  }
}
