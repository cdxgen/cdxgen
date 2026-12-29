import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { carriesArchive, detectFirmwareFormat } from "./firmwareDetect.js";

/** Bytes that look random and are the same in every run. */
function noise(length) {
  const blocks = [];
  for (let index = 0; index * 32 < length; index++) {
    blocks.push(createHash("sha256").update(`${index}`).digest());
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function uefiVolume() {
  const data = Buffer.alloc(4096, 0xff);
  data.fill(0, 0, 72);
  data.writeBigUInt64LE(4096n, 32);
  data.write("_FVH", 40, "latin1");
  data.writeUInt16LE(72, 48);
  data[55] = 2;
  let sum = 0;
  for (let offset = 0; offset < 72; offset += 2) {
    sum += data.readUInt16LE(offset);
  }
  data.writeUInt16LE(-sum & 0xffff, 50);
  return data;
}

function optionRom() {
  const data = Buffer.alloc(512);
  data.writeUInt16LE(0xaa55, 0);
  data.writeUInt16LE(64, 24);
  data.write("PCIR", 64, "latin1");
  return data;
}

function squashfs() {
  const data = Buffer.alloc(4096);
  data.write("hsqs", 0, "latin1");
  data.writeUInt32LE(131072, 12);
  data.writeUInt16LE(17, 22);
  data.writeUInt16LE(4, 28);
  data.writeBigUInt64LE(4000n, 40);
  return data;
}

function flashMap() {
  const data = Buffer.alloc(200);
  data.write("__FMAP__", 0, "latin1");
  data[8] = 1;
  data.writeUInt16LE(2, 54);
  return data;
}

const text = (value, length = 1024) =>
  Buffer.concat([Buffer.from(value, "latin1"), Buffer.alloc(length)]);
const hex = (value) => Buffer.concat([Buffer.from(value, "hex"), noise(2048)]);

function withFiles(files, check) {
  const directory = mkdtempSync(join(tmpdir(), "firmware-detect-"));
  try {
    for (const [name, data] of Object.entries(files)) {
      writeFileSync(join(directory, name), data);
    }
    return check(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

describe("detectFirmwareFormat", () => {
  it("names firmware images by content", () => {
    const capsule = Buffer.from("edd5cb6d2de8444cbda17194199ad92a", "hex");
    const cases = {
      "uefi-volume": uefiVolume(),
      "uefi-capsule": Buffer.concat([capsule, Buffer.alloc(64)]),
      "option-rom": optionRom(),
      squashfs: squashfs(),
      fmap: flashMap(),
      "intel-flash": Buffer.concat([
        Buffer.alloc(16, 0xff),
        Buffer.from("5aa5f00f", "hex"),
        Buffer.alloc(64),
      ]),
      "android-boot": text("ANDROID!"),
      trx: text("HDR0"),
      ubi: text("UBI#\u0001"),
      romfs: text("-rom1fs-"),
    };
    withFiles(cases, (directory) => {
      for (const name of Object.keys(cases)) {
        const found = detectFirmwareFormat(join(directory, name));
        assert.deepStrictEqual([found.format, found.image], [name, true], name);
      }
    });
  });

  it("finds a volume behind a vendor's own header", () => {
    for (const inner of [uefiVolume(), squashfs(), flashMap()]) {
      withFiles(
        { image: Buffer.concat([noise(70_000), inner, noise(5000)]) },
        (directory) => {
          assert.deepStrictEqual(
            detectFirmwareFormat(join(directory, "image")).format,
            "composite",
          );
        },
      );
    }
  });

  it("looks into gzip", () => {
    withFiles(
      { image: gzipSync(squashfs()), other: gzipSync("hello world") },
      (directory) => {
        const image = detectFirmwareFormat(join(directory, "image"));
        assert.deepStrictEqual([image.format, image.image], ["gzip", true]);
        const other = detectFirmwareFormat(join(directory, "other"));
        assert.deepStrictEqual([other.format, other.image], ["gzip", false]);
      },
    );
  });

  it("does not take other files for firmware", () => {
    const damaged = uefiVolume();
    damaged[60] ^= 1;
    const cases = {
      elf: Buffer.concat([hex("7f454c46"), uefiVolume()]),
      pe: Buffer.concat([hex("4d5a9000"), uefiVolume()]),
      zip: Buffer.concat([hex("504b0304"), uefiVolume()]),
      cab: hex("4d53434600000000"),
      random: noise(200_000),
      empty: Buffer.alloc(0),
      short: Buffer.from([0x55, 0xaa]),
      words: text("_FVH __FMAP__ LARCHIVE hsqs are signatures"),
      damaged,
      zeros: Buffer.alloc(100_000),
      erased: Buffer.alloc(100_000, 0xff),
      "boot-sector": Buffer.concat([
        Buffer.alloc(510),
        Buffer.from([0x55, 0xaa]),
        Buffer.alloc(100),
      ]),
    };
    withFiles(cases, (directory) => {
      for (const name of Object.keys(cases)) {
        const found = detectFirmwareFormat(join(directory, name));
        assert.strictEqual(found.image, false, name);
      }
    });
  });

  it("follows no link and leaves its directory for none", () => {
    withFiles({ "image.fd": uefiVolume() }, (directory) => {
      const inner = join(directory, "inner");
      mkdirSync(inner);
      assert.strictEqual(
        detectFirmwareFormat(join(directory, "image.fd"), { rootDir: inner }),
        undefined,
      );
      assert.strictEqual(detectFirmwareFormat(inner), undefined);
      try {
        symlinkSync(join(directory, "image.fd"), join(inner, "link.fd"));
      } catch {
        // Windows allows links to some users only.
        return;
      }
      assert.strictEqual(
        detectFirmwareFormat(join(inner, "link.fd")),
        undefined,
      );
    });
  });
});

describe("carriesArchive", () => {
  it("tells a self-extracting program from another one", () => {
    withFiles(
      {
        "setup.exe": Buffer.concat([
          hex("4d5a9000"),
          Buffer.from("504b030414", "hex"),
          noise(100),
        ]),
        "tool.exe": hex("4d5a9000"),
      },
      (directory) => {
        assert.strictEqual(carriesArchive(join(directory, "setup.exe")), true);
        assert.strictEqual(carriesArchive(join(directory, "tool.exe")), false);
      },
    );
  });
});
