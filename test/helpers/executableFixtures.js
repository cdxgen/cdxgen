// Builders of very small ELF, Mach-O and PE files, .NET bundles and zip
// archives. They hold headers and data only, and none of them can run.

import { createHash } from "node:crypto";
import { crc32 } from "node:zlib";

/**
 * Build a little-endian 64-bit ELF file.
 *
 * @param {{name: string, data: Buffer}[]} sections Sections to write
 * @param {Object} [options] Options
 * @param {boolean} [options.stripped] Leave the section table out and describe
 *   the data by a writable segment only
 * @returns {Buffer}
 */
export function buildElf(sections, { stripped = false } = {}) {
  const parts = [];
  let offset = 64 + 56;
  const placed = sections.map(({ name, data }) => {
    parts.push(data);
    offset += data.length;
    return { name, offset: offset - data.length, size: data.length };
  });
  const dataSize = offset - 120;
  const names = Buffer.from(
    `\0${placed.map((s) => `${s.name}\0`).join("")}.shstrtab\0`,
  );
  const all = [...placed, { name: ".shstrtab", offset, size: names.length }];
  parts.push(names);
  offset += names.length;
  const header = Buffer.alloc(120);
  header.write("\x7fELF", 0, "latin1");
  header[4] = 2;
  header[5] = 1;
  header.writeBigUInt64LE(64n, 32);
  header.writeUInt16LE(56, 54);
  header.writeUInt16LE(1, 56);
  header.writeUInt16LE(64, 58);
  header.writeUInt32LE(1, 64);
  header.writeUInt32LE(6, 68);
  header.writeBigUInt64LE(120n, 72);
  header.writeBigUInt64LE(BigInt(dataSize), 96);
  if (stripped) {
    return Buffer.concat([header, ...parts]);
  }
  header.writeBigUInt64LE(BigInt(offset), 40);
  header.writeUInt16LE(all.length + 1, 60);
  header.writeUInt16LE(all.length, 62);
  const table = Buffer.alloc(64 * (all.length + 1));
  all.forEach((section, i) => {
    const at = 64 * (i + 1);
    table.writeUInt32LE(names.indexOf(`\0${section.name}\0`) + 1, at);
    table.writeUInt32LE(1, at + 4);
    table.writeBigUInt64LE(BigInt(section.offset), at + 24);
    table.writeBigUInt64LE(BigInt(section.size), at + 32);
  });
  return Buffer.concat([header, ...parts, table]);
}

/**
 * Build a 64-bit Mach-O file for arm64.
 *
 * @param {{name: string, data: Buffer}[]} sections Sections of `__DATA`
 * @returns {Buffer}
 */
export function buildMachO(sections) {
  const commandSize = 72 + 80 * sections.length;
  const header = Buffer.alloc(32 + commandSize);
  header.writeUInt32LE(0xfeedfacf, 0);
  header.writeUInt32LE(1, 16);
  header.writeUInt32LE(commandSize, 20);
  header.writeUInt32LE(0x19, 32);
  header.writeUInt32LE(commandSize, 36);
  header.write("__DATA", 40);
  header.writeUInt32LE(sections.length, 32 + 64);
  let offset = header.length;
  sections.forEach(({ name, data }, i) => {
    const at = 32 + 72 + 80 * i;
    header.write(name, at, 16);
    header.writeBigUInt64LE(BigInt(data.length), at + 40);
    header.writeUInt32LE(offset, at + 48);
    offset += data.length;
  });
  return Buffer.concat([header, ...sections.map((s) => s.data)]);
}

/**
 * Put several Mach-O files into a fat one.
 *
 * @param {Buffer[]} images Mach-O files
 * @returns {Buffer}
 */
export function buildFat(images) {
  const header = Buffer.alloc(8 + 20 * images.length);
  header.writeUInt32BE(0xcafebabe, 0);
  header.writeUInt32BE(images.length, 4);
  let offset = header.length;
  images.forEach((image, i) => {
    header.writeUInt32BE(offset, 8 + 20 * i + 8);
    header.writeUInt32BE(image.length, 8 + 20 * i + 12);
    offset += image.length;
  });
  return Buffer.concat([header, ...images]);
}

/**
 * Build a PE file.
 *
 * @param {{name: string, data: Buffer}[]} sections Sections to write
 * @returns {Buffer}
 */
export function buildPe(sections) {
  const header = Buffer.alloc(64 + 24 + 40 * sections.length);
  header.write("MZ", 0);
  header.writeUInt32LE(64, 0x3c);
  header.write("PE\0\0", 64);
  header.writeUInt16LE(sections.length, 70);
  let offset = header.length;
  sections.forEach(({ name, data }, i) => {
    const at = 88 + 40 * i;
    header.write(name, at, 8);
    header.writeUInt32LE(data.length, at + 16);
    header.writeUInt32LE(offset, at + 20);
    offset += data.length;
  });
  return Buffer.concat([header, ...sections.map((s) => s.data)]);
}

function uvarint(value) {
  const bytes = [];
  let rest = value;
  while (rest >= 0x80) {
    bytes.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  return Buffer.from([...bytes, rest]);
}

/**
 * Build the build information Go 1.18 and later write into a program.
 *
 * @param {string} version Toolchain version, such as `go1.25.11`
 * @param {string[][]} lines Fields of each module line, such as
 *   `["dep", "golang.org/x/crypto", "v0.39.0", "h1:..."]`
 * @returns {Buffer}
 */
export function buildGoInfo(version, lines) {
  const header = Buffer.alloc(32);
  header.write("\xff Go buildinf:", 0, "latin1");
  header[14] = 8;
  header[15] = 2;
  const text = Buffer.from(lines.map((line) => `${line.join("\t")}\n`).join(""));
  const moduleInfo = Buffer.concat([
    Buffer.from("3077af0c9274080241e1c107e6d618e6", "hex"),
    text,
    Buffer.from("f932433186182072008242104116d8f2", "hex"),
  ]);
  return Buffer.concat([
    header,
    uvarint(version.length),
    Buffer.from(version),
    uvarint(moduleInfo.length),
    moduleInfo,
  ]);
}

/**
 * Append a .NET bundle that holds a deps.json to an ELF file.
 *
 * @param {Object} depsJson Content of the deps.json
 * @param {Object} [options] Options
 * @param {number} [options.major] Major version of the bundle format
 * @param {bigint} [options.headerOffset] Position to state instead of the one
 *   where the header is
 * @returns {Buffer}
 */
export function buildDotnetBundle(depsJson, { major = 6, headerOffset } = {}) {
  const signature = createHash("sha256").update(".net core bundle\n").digest();
  const marker = Buffer.alloc(8);
  const text = Buffer.from(JSON.stringify(depsJson));
  const depsOffset = buildElf([
    { name: ".data", data: Buffer.concat([marker, signature]) },
  ]).length;
  marker.writeBigInt64LE(headerOffset ?? BigInt(depsOffset + text.length));
  const place = Buffer.alloc(16);
  place.writeBigInt64LE(BigInt(depsOffset), 0);
  place.writeBigInt64LE(BigInt(text.length), 8);
  const header = Buffer.alloc(12);
  header.writeUInt32LE(major, 0);
  header.writeInt32LE(1, 8);
  const name = Buffer.from("app.deps.json");
  return Buffer.concat([
    buildElf([{ name: ".data", data: Buffer.concat([marker, signature]) }]),
    text,
    header,
    Buffer.from([4]),
    Buffer.from("abcd"),
    place,
    ...(major >= 2
      ? [Buffer.alloc(24)]
      : [Buffer.from([3, name.length]), name]),
  ]);
}

/**
 * Build a zip archive of stored entries.
 *
 * @param {Object<string, string|Buffer>} files Content of each entry by name
 * @returns {Buffer}
 */
export function buildZip(files) {
  const locals = [];
  const directory = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const fields = Buffer.alloc(26);
    fields.writeUInt16LE(20, 0);
    fields.writeUInt32LE(crc32(data), 10);
    fields.writeUInt32LE(data.length, 14);
    fields.writeUInt32LE(data.length, 18);
    fields.writeUInt16LE(Buffer.byteLength(name), 22);
    const local = Buffer.concat([
      Buffer.from("PK\x03\x04", "latin1"),
      fields,
      Buffer.from(name),
      data,
    ]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(
      Buffer.from("PK\x01\x02\x14\x00", "latin1"),
      fields,
      tail,
      Buffer.from(name),
    );
    locals.push(local);
    offset += local.length;
  }
  const index = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", 0, "latin1");
  end.writeUInt16LE(locals.length, 8);
  end.writeUInt16LE(locals.length, 10);
  end.writeUInt32LE(index.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, index, end]);
}

/**
 * Build a file with the headers UPX gives to a packed program. The packed data
 * is left out.
 *
 * @param {"elf"|"macho"|"pe"} format Container format
 * @param {Object} [options] Options
 * @param {boolean} [options.isBigEndian] Write the numbers for a big-endian
 *   machine
 * @returns {Buffer}
 */
export function buildUpxPacked(format, { isBigEndian = false } = {}) {
  const u32 = (value) => {
    const bytes = Buffer.alloc(4);
    isBigEndian ? bytes.writeUInt32BE(value) : bytes.writeUInt32LE(value);
    return bytes;
  };
  const FILE_SIZE = 1_519_776;
  const version = 14;
  const type = isBigEndian ? 137 : 22;
  const packHeader = Buffer.concat([
    Buffer.from("UPX!"),
    Buffer.from([version, type, 8, 7]),
    u32(0x57c0d007),
    u32(0x82d3b0a1),
    u32(FILE_SIZE),
    u32(100),
    u32(FILE_SIZE),
    Buffer.from([0x49, 0x0b, 0, 0]),
  ]);
  packHeader[31] =
    packHeader.subarray(4, 31).reduce((sum, byte) => sum + byte, 0) % 251;
  if (format === "pe") {
    return Buffer.concat([
      buildPe([{ name: "UPX0", data: Buffer.from("x") }]),
      Buffer.from("5.31\0"),
      packHeader,
      Buffer.alloc(200),
    ]);
  }
  const program =
    format === "elf"
      ? buildElf([{ name: ".x", data: Buffer.from("x") }], { stripped: true })
      : buildMachO([]);
  return Buffer.concat([
    program,
    u32(0),
    Buffer.from("UPX!"),
    Buffer.from([0x18, 0x0d, version, type]),
    u32(0),
    u32(FILE_SIZE),
    u32(FILE_SIZE),
    Buffer.alloc(100),
    packHeader,
    u32(program.length + 12),
    // A Mach-O file is filled up to a page.
    Buffer.alloc(format === "macho" ? 3000 : 0),
  ]);
}

/**
 * Build a small ELF file with many sections of one name that all cover the
 * same bytes.
 *
 * @param {string} name Section name
 * @param {number} count Number of sections
 * @param {Buffer} data Bytes each of them covers
 * @returns {Buffer}
 */
export function buildElfWithOverlaps(name, count, data) {
  const names = Buffer.from(`\0${name}\0`);
  const header = Buffer.alloc(64);
  header.write("\x7fELF", 0, "latin1");
  header[4] = 2;
  header[5] = 1;
  header.writeBigUInt64LE(BigInt(64 + data.length + names.length), 40);
  header.writeUInt16LE(64, 58);
  header.writeUInt16LE(count + 1, 60);
  const table = Buffer.alloc(64 * (count + 1));
  table.writeUInt32LE(3, 4);
  table.writeBigUInt64LE(BigInt(64 + data.length), 24);
  table.writeBigUInt64LE(BigInt(names.length), 32);
  for (let at = 64; at < table.length; at += 64) {
    table.writeUInt32LE(1, at);
    table.writeUInt32LE(1, at + 4);
    table.writeBigUInt64LE(64n, at + 24);
    table.writeBigUInt64LE(BigInt(data.length), at + 32);
  }
  return Buffer.concat([header, data, names, table]);
}
