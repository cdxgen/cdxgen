/**
 * Recognizes firmware images by content. romi reads the images. This is what a
 * directory scan uses to find them, and what names the format of an image when
 * romi is not installed.
 */

import { closeSync, readSync } from "node:fs";
import { gunzipSync, constants as zlibConstants } from "node:zlib";

import { openRegularFile, scanFileMarkers } from "../core/boundedFile.js";

const KIB = 1024;
const HEAD_BYTES = 64 * KIB;
const COMPRESSED_HEAD_BYTES = 32 * KIB;
const DECOMPRESSED_HEAD_BYTES = 40 * KIB * KIB;

/** Largest file that is searched past its start. */
const MAX_SEARCH_BYTES = 512 * KIB * KIB;

const ascii = (text) => Buffer.from(text, "latin1");
const bytes = (hex) => Buffer.from(hex, "hex");

/** A GUID as EFI stores it: the first three groups are little-endian. */
function efiGuid(guid) {
  const [a, b, c, d, e] = guid.split("-");
  return Buffer.concat([
    bytes(a).reverse(),
    bytes(b).reverse(),
    bytes(c).reverse(),
    bytes(d + e),
  ]);
}

const CAPSULE_GUIDS = [
  "6DCBD5ED-E82D-4C44-BDA1-7194199AD92A",
  "3B6686BD-0D76-4030-B70E-B5519E2FC5A0",
  "539182B9-ABB5-4391-B69A-E3A943F72FCC",
  "E20BAFD3-9914-4F4F-9537-3129E090EB3C",
  "25B5FE76-8243-4A5C-A9BD-7EE3246198B5",
  "4A3CA68B-7723-48FB-803D-578CC1FEC44D",
  "14EEBB90-890A-43DB-AED1-5D3C4588A418",
  "3BE07062-1D51-45D2-832B-F093257ED461",
].map(efiGuid);

/** Whether the buffer holds these bytes at this offset. */
const at = (data, offset, expected) =>
  offset >= 0 &&
  data.length >= offset + expected.length &&
  data.compare(
    expected,
    0,
    expected.length,
    offset,
    offset + expected.length,
  ) === 0;

function sumOfWords(data, start, length, width) {
  let sum = 0;
  for (let offset = start; offset < start + length; offset += width) {
    sum += width === 2 ? data.readUInt16LE(offset) : data.readUInt32LE(offset);
  }
  return width === 2 ? sum & 0xffff : sum % 0x1_0000_0000;
}

/** The checksum of JFFS2 and of uImage. `seed` tells the two apart. */
function crc32(data, seed) {
  let crc = seed;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return crc >>> 0;
}

/** `_FVH` is at offset 40 of a header whose 16-bit words add up to zero. */
function isUefiVolume(data, start) {
  if (start < 0 || !at(data, start + 40, ascii("_FVH"))) {
    return false;
  }
  const headerLength =
    data.length >= start + 56 ? data.readUInt16LE(start + 48) : 0;
  return (
    headerLength >= 56 &&
    headerLength <= 4 * KIB &&
    headerLength % 2 === 0 &&
    data.length >= start + headerLength &&
    sumOfWords(data, start, headerLength, 2) === 0
  );
}

function isFlashMap(data, start) {
  // 8 bytes signature, version 1.x, base, size, a name and at least one area.
  if (data.length < start + 56 || !at(data, start, ascii("__FMAP__"))) {
    return false;
  }
  const areas = data.readUInt16LE(start + 54);
  return data[start + 8] === 1 && areas > 0 && areas <= 1024;
}

function isCbfsFile(data, start) {
  if (data.length < start + 24 || !at(data, start, ascii("LARCHIVE"))) {
    return false;
  }
  const type = data.readUInt32BE(start + 12);
  const dataOffset = data.readUInt32BE(start + 20);
  return (
    (type <= 0xffff || type === 0xffffffff) &&
    dataOffset >= 24 &&
    dataOffset <= 64 * KIB
  );
}

function isSquashfs(data, start) {
  const little = at(data, start, ascii("hsqs"));
  if (data.length < start + 96 || !(little || at(data, start, ascii("sqsh")))) {
    return false;
  }
  if (!little) {
    return data.readUInt16BE(start + 28) === 4;
  }
  const blockSize = data.readUInt32LE(start + 12);
  return (
    data.readUInt16LE(start + 28) === 4 &&
    blockSize === 2 ** data.readUInt16LE(start + 22) &&
    data.readBigUInt64LE(start + 40) > 96n
  );
}

function isUimage(data, start) {
  if (data.length < start + 64 || !at(data, start, bytes("27051956"))) {
    return false;
  }
  const header = Buffer.from(data.subarray(start, start + 64));
  const stated = header.readUInt32BE(4);
  header.writeUInt32BE(0, 4);
  return (crc32(header, 0xffffffff) ^ 0xffffffff) >>> 0 === stated;
}

function isIntelMicrocode(data) {
  if (data.length < 48) {
    return false;
  }
  const dataSize = data.readUInt32LE(28) || 2000;
  const totalSize = data.readUInt32LE(32) || 2048;
  // The date is in packed decimal: 0xMMDDYYYY.
  const year = data.readUInt16LE(8);
  return (
    data.readUInt32LE(0) === 1 &&
    data.readUInt32LE(20) === 1 &&
    year >= 0x1993 &&
    year <= 0x2100 &&
    data[11] >= 1 &&
    data[11] <= 0x12 &&
    dataSize % 4 === 0 &&
    totalSize % KIB === 0 &&
    totalSize >= dataSize + 48 &&
    (data.length < totalSize || sumOfWords(data, 0, totalSize, 4) === 0)
  );
}

function isAmdMicrocode(data) {
  return (
    data.length >= 28 &&
    at(data, 0, bytes("444d4100")) &&
    data.readUInt32LE(4) === 0 &&
    data.readUInt32LE(8) >= 16 &&
    data.readUInt32LE(8) <= 64 * KIB
  );
}

function isOptionRom(data) {
  if (data.length < 512 || !at(data, 0, bytes("55aa"))) {
    return false;
  }
  const pcir = data.readUInt16LE(24);
  return pcir >= 26 && at(data, pcir, ascii("PCIR"));
}

function isFlattenedTree(data, withImages) {
  if (data.length < 40 || !at(data, 0, bytes("d00dfeed"))) {
    return false;
  }
  const version = data.readUInt32BE(20);
  if (
    version < 16 ||
    version > 17 ||
    data.readUInt32BE(8) >= data.readUInt32BE(4)
  ) {
    return false;
  }
  return !withImages || data.includes(bytes("00000001696d6167657300"));
}

function isJffs2(data) {
  if (data.length < 12) {
    return false;
  }
  const little = at(data, 0, bytes("8519"));
  if (!little && !at(data, 0, bytes("1985"))) {
    return false;
  }
  const stated = little ? data.readUInt32LE(8) : data.readUInt32BE(8);
  return crc32(data.subarray(0, 8), 0) === stated;
}

function isExt(data) {
  const start = KIB;
  return (
    data.length >= start + 264 &&
    data.readUInt16LE(start + 56) === 0xef53 &&
    data.readUInt32LE(start) > 0 &&
    data.readUInt32LE(start + 24) <= 6 &&
    data.readUInt32LE(start + 76) <= 1 &&
    data.readUInt32LE(start + 32) > 0
  );
}

function isMbr(data) {
  if (data.length < 512 || !at(data, 510, bytes("55aa"))) {
    return false;
  }
  let used = 0;
  for (let entry = 446; entry < 510; entry += 16) {
    if (data[entry] !== 0 && data[entry] !== 0x80) {
      return false;
    }
    if (data[entry + 4]) {
      if (!data.readUInt32LE(entry + 8) || !data.readUInt32LE(entry + 12)) {
        return false;
      }
      used++;
    }
  }
  return used > 0;
}

/**
 * Formats that make a file a firmware image, by what it starts with. The names
 * are those of romi.
 */
const IMAGE_HEADS = [
  ["uefi-capsule", (data) => CAPSULE_GUIDS.some((guid) => at(data, 0, guid))],
  [
    "intel-flash",
    (data) => at(data, 16, bytes("5aa5f00f")) || at(data, 0, bytes("5aa5f00f")),
  ],
  ["uefi-volume", (data) => isUefiVolume(data, 0)],
  ["fmap", (data) => isFlashMap(data, 0)],
  ["cbfs", (data) => isCbfsFile(data, 0)],
  ["option-rom", isOptionRom],
  ["intel-microcode", isIntelMicrocode],
  ["amd-microcode", isAmdMicrocode],
  ["fit", (data) => isFlattenedTree(data, true)],
  ["uimage", (data) => isUimage(data, 0)],
  ["trx", (data) => at(data, 0, ascii("HDR0")) && data.length >= 28],
  ["fip", (data) => at(data, 0, bytes("010064aa"))],
  [
    "android-boot",
    (data) => at(data, 0, ascii("ANDROID!")) || at(data, 0, ascii("VNDRBOOT")),
  ],
  ["android-sparse", (data) => at(data, 0, bytes("3aff26ed01000000"))],
  ["squashfs", (data) => isSquashfs(data, 0)],
  ["ubi", (data) => at(data, 0, ascii("UBI#\u0001"))],
  ["ubifs", (data) => at(data, 0, bytes("31181006"))],
  ["jffs2", isJffs2],
  [
    "cramfs",
    (data) =>
      at(data, 16, ascii("Compressed ROMFS")) &&
      (at(data, 0, bytes("453dcd28")) || at(data, 0, bytes("28cd3d45"))),
  ],
  ["romfs", (data) => at(data, 0, ascii("-rom1fs-"))],
  ["erofs", (data) => at(data, KIB, bytes("e2e1f5e0"))],
  ["gpt", (data) => at(data, 512, ascii("EFI PART"))],
  ["mbr", isMbr],
  ["ext", isExt],
  // The update archive of an OpenWrt device.
  [
    "tar",
    (data) =>
      at(data, 0, ascii("sysupgrade-")) && at(data, 257, ascii("ustar")),
  ],
];

/**
 * Files that are not firmware in a directory scan, although some of them can
 * carry it. The search past the start of a file leaves them out as well: a
 * program that embeds an image is a program.
 */
const OTHER_HEADS = [
  ["elf", (data) => at(data, 0, bytes("7f454c46"))],
  ["pe", (data) => at(data, 0, ascii("MZ"))],
  ["zip", (data) => at(data, 0, bytes("504b0304"))],
  ["cab", (data) => at(data, 0, bytes("4d53434600000000"))],
  ["gzip", (data) => at(data, 0, bytes("1f8b08"))],
  ["xz", (data) => at(data, 0, bytes("fd377a585a00"))],
  ["zstd", (data) => at(data, 0, bytes("28b52ffd"))],
  ["bzip2", (data) => at(data, 0, ascii("BZh"))],
  ["7z", (data) => at(data, 0, bytes("377abcaf271c"))],
  ["iso9660", (data) => at(data, 32769, ascii("CD001"))],
  ["tar", (data) => at(data, 257, ascii("ustar"))],
  ["cpio", (data) => at(data, 0, ascii("07070"))],
  ["ar", (data) => at(data, 0, ascii("!<arch>"))],
  ["rpm", (data) => at(data, 0, bytes("edabeedb"))],
  ["qcow2", (data) => at(data, 0, bytes("514649fb"))],
  ["vmdk", (data) => at(data, 0, ascii("KDMV"))],
  ["pdf", (data) => at(data, 0, ascii("%PDF-"))],
  ["sqlite", (data) => at(data, 0, ascii("SQLite format 3"))],
  [
    "mach-o",
    (data) =>
      ["cffaedfe", "cefaedfe", "cafebabe"].some((magic) =>
        at(data, 0, bytes(magic)),
      ),
  ],
  ["device-tree", (data) => isFlattenedTree(data, false)],
];

/**
 * Parts that make a file an image wherever they are. Vendors put headers of
 * their own in front of them. `before` is how much of the header precedes the
 * marker.
 */
const INNER_MARKERS = [
  { marker: ascii("_FVH"), before: 40, test: isUefiVolume },
  { marker: ascii("__FMAP__"), before: 0, test: isFlashMap },
  { marker: ascii("LARCHIVE"), before: 0, test: isCbfsFile },
  { marker: ascii("hsqs"), before: 0, test: isSquashfs },
  { marker: bytes("27051956"), before: 0, test: isUimage },
];

function readHead(file, rootDir) {
  const opened = openRegularFile(file, rootDir);
  if (!opened) {
    return undefined;
  }
  try {
    const data = Buffer.alloc(Math.min(HEAD_BYTES, opened.size));
    let total = 0;
    while (total < data.length) {
      const read = readSync(opened.fd, data, total, data.length - total, total);
      if (read <= 0) {
        break;
      }
      total += read;
    }
    return { data: data.subarray(0, total), size: opened.size };
  } catch {
    return undefined;
  } finally {
    closeSync(opened.fd);
  }
}

const nameOf = (heads, data) => heads.find(([, test]) => test(data))?.[0];

/** The start of the data in a gzip file, or an empty buffer. */
function gunzippedHead(data) {
  try {
    return gunzipSync(data.subarray(0, COMPRESSED_HEAD_BYTES), {
      finishFlush: zlibConstants.Z_SYNC_FLUSH,
      maxOutputLength: DECOMPRESSED_HEAD_BYTES,
    });
  } catch {
    return Buffer.alloc(0);
  }
}

/**
 * Name the format of a file from its content.
 *
 * @param {string} file Path of a regular file. A link is not followed.
 * @param {{rootDir?: string}} [options] Directory that the file must stay in
 * @returns {{format: string, image: boolean, size: number}|undefined} The
 *   format, named as romi names it, whether the file is a firmware image, and
 *   its size. Undefined when the file cannot be read.
 */
export function detectFirmwareFormat(file, { rootDir } = {}) {
  const head = readHead(file, rootDir);
  if (!head) {
    return undefined;
  }
  const { data, size } = head;
  // A hybrid disc image has a partition table, and an installer is no firmware.
  const disc = nameOf(OTHER_HEADS, data) === "iso9660";
  const image = disc ? undefined : nameOf(IMAGE_HEADS, data);
  if (image) {
    return { format: image, image: true, size };
  }
  const other = nameOf(OTHER_HEADS, data);
  if (other === "gzip") {
    const inner = gunzippedHead(data);
    return { format: "gzip", image: !!nameOf(IMAGE_HEADS, inner), size };
  }
  if (other) {
    return { format: other, image: false, size };
  }
  const found = scanFileMarkers(
    file,
    rootDir,
    INNER_MARKERS.map(({ marker }) => marker),
    {
      maxBytes: MAX_SEARCH_BYTES,
      beforeBytes: 40,
      contextBytes: 4 * KIB,
      maxHits: 64,
    },
  );
  for (const [index, hits] of (found?.hits || []).entries()) {
    const { marker, before, test } = INNER_MARKERS[index];
    for (const hit of hits) {
      const start = hit.before.length - before;
      if (test(Buffer.concat([hit.before, marker, hit.after]), start)) {
        return { format: "composite", image: true, size };
      }
    }
  }
  return { format: "unknown", image: false, size };
}

/**
 * Whether a Windows program carries an archive, as a self-extracting vendor
 * update does.
 *
 * @param {string} file Path of a program
 * @param {string} [rootDir] Directory that the file must stay in
 * @returns {boolean} Whether an archive or an installer was found in it
 */
export function carriesArchive(file, rootDir) {
  const found = scanFileMarkers(
    file,
    rootDir,
    [
      bytes("4d53434600000000"),
      bytes("377abcaf271c"),
      bytes("504b030414"),
      ascii("Nullsoft.NSIS"),
      ascii("Inno Setup"),
    ],
    { maxBytes: MAX_SEARCH_BYTES, contextBytes: 1, maxHits: 1 },
  );
  return (found?.hits || []).some((hits) => hits.length > 0);
}
