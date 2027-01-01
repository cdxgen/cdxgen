import { Buffer } from "node:buffer";
import { deflateRawSync } from "node:zlib";

/** The bytes that mark a .NET host executable. */
export const MARKER = Buffer.from(
  "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae",
  "hex",
);
export const HOST_BYTES = 20 * 1024;
export const DATA_AT = 16 * 1024;

export function int64(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigInt64LE(BigInt(value));
  return buffer;
}

function int32(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeInt32LE(value);
  return buffer;
}

function lengthPrefixed(text) {
  const bytes = Buffer.from(text);
  const length =
    bytes.length < 0x80
      ? [bytes.length]
      : [(bytes.length & 0x7f) | 0x80, bytes.length >> 7];
  return Buffer.concat([Buffer.from(length), bytes]);
}

function writeHostHeaders(host, format, dataBytes) {
  if (format === "elf64") {
    host.set([0x7f, 0x45, 0x4c, 0x46, 2, 1]);
    host.writeBigInt64LE(64n, 32);
    host.writeUInt16LE(56, 54);
    host.writeUInt16LE(2, 56);
    // A read-only segment, then the writable one
    host.writeUInt32LE(1, 64);
    host.writeUInt32LE(5, 68);
    host.writeBigInt64LE(BigInt(DATA_AT), 96);
    host.writeUInt32LE(1, 120);
    host.writeUInt32LE(6, 124);
    host.writeBigInt64LE(BigInt(DATA_AT), 128);
    host.writeBigInt64LE(BigInt(dataBytes), 152);
  } else if (format === "elf32") {
    host.set([0x7f, 0x45, 0x4c, 0x46, 1, 1]);
    host.writeUInt32LE(52, 28);
    host.writeUInt16LE(32, 42);
    host.writeUInt16LE(1, 44);
    host.writeUInt32LE(1, 52);
    host.writeUInt32LE(DATA_AT, 56);
    host.writeUInt32LE(dataBytes, 68);
    host.writeUInt32LE(6, 76);
  } else if (format === "pe") {
    host.write("MZ");
    host.writeUInt32LE(128, 60);
    host.write("PE\0\0", 128);
    host.writeUInt16LE(1, 134);
    host.writeUInt16LE(240, 148);
    const section = 128 + 24 + 240;
    host.write(".data", section);
    host.writeUInt32LE(dataBytes, section + 16);
    host.writeUInt32LE(DATA_AT, section + 20);
    host.writeUInt32LE(0xc0000040, section + 36);
  } else if (format === "macho") {
    host.writeUInt32LE(0xfeedfacf, 0);
    host.writeUInt32LE(2, 16);
    // Another load command, then LC_SEGMENT_64
    host.writeUInt32LE(0x1b, 32);
    host.writeUInt32LE(24, 36);
    host.writeUInt32LE(0x19, 56);
    host.writeUInt32LE(72, 60);
    host.writeBigInt64LE(BigInt(DATA_AT), 96);
    host.writeBigInt64LE(BigInt(dataBytes), 104);
    host.writeUInt32LE(3, 116);
  }
}

/**
 * Build a single-file .NET application the way Microsoft.NET.HostModel lays it
 * out. `compressed` names the files to compress, and `location` replaces the
 * offset and size the header gives for deps.json.
 *
 * @param {Object} [options] Parts of the bundle
 * @returns {Buffer}
 */
export function buildDotnetBundle({
  format = "elf64",
  major = 6,
  files = {},
  compressed = [],
  app = "App",
  bundleId = "AbCdEfGhIjKl",
  location,
  headerOffset,
  count,
  markerAt = 100,
  dataBytes = HOST_BYTES - DATA_AT,
  trailer = Buffer.alloc(0),
} = {}) {
  const host = Buffer.alloc(DATA_AT + dataBytes);
  writeHostHeaders(host, format, dataBytes);
  const parts = [host];
  let position = host.length;
  const entries = [];
  for (const [path, content] of Object.entries(files)) {
    const plain = Buffer.from(content);
    const isCompressed = compressed.includes(path);
    const bytes = isCompressed ? deflateRawSync(plain) : plain;
    entries.push({
      path,
      offset: position,
      size: plain.length,
      compressedSize: isCompressed ? bytes.length : 0,
    });
    parts.push(bytes);
    position += bytes.length;
  }
  const deps = location ??
    entries.find(({ path }) => path === `${app}.deps.json`) ?? {
      offset: 0,
      size: 0,
    };
  const manifest = [
    int32(major),
    int32(0),
    int32(count ?? entries.length),
    lengthPrefixed(bundleId),
  ];
  if (major >= 2) {
    manifest.push(int64(deps.offset), int64(deps.size), Buffer.alloc(24));
  }
  for (const entry of entries) {
    manifest.push(int64(entry.offset), int64(entry.size));
    if (major >= 6) {
      manifest.push(int64(entry.compressedSize));
    }
    manifest.push(Buffer.from([0]), lengthPrefixed(entry.path));
  }
  parts.push(...manifest, trailer);
  int64(headerOffset ?? position).copy(host, DATA_AT + markerAt);
  MARKER.copy(host, DATA_AT + markerAt + 8);
  return Buffer.concat(parts);
}

/**
 * Build a deps.json from the files of each package.
 *
 * @param {Object<string, string[]>} packages Files by `name/version`
 * @param {Object<string, string>} [types] Library types other than `package`
 * @returns {string}
 */
export function buildDepsJson(packages, types = {}) {
  return JSON.stringify({
    runtimeTarget: { name: "net8.0" },
    targets: {
      "net8.0": Object.fromEntries(
        Object.entries(packages).map(([key, files]) => [
          key,
          { runtime: Object.fromEntries(files.map((file) => [file, {}])) },
        ]),
      ),
    },
    libraries: Object.fromEntries(
      Object.keys(packages).map((key) => [
        key,
        { type: types[key] ?? "package" },
      ]),
    ),
  });
}

