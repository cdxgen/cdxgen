import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { deflateRawSync } from "node:zlib";

import { assert, describe, it } from "poku";

import { zipOf } from "../../test/helpers/zipFixture.js";
import { openZipArchive } from "./zipArchive.js";

const END = 22;

function withArchive(content, run, maxTotalBytes = 1024) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-zip-"));
  try {
    const path = join(dir, "a.zip");
    writeFileSync(path, content);
    const archive = openZipArchive(path, dir, maxTotalBytes);
    try {
      return run(archive, path, dir);
    } finally {
      archive?.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** An archive with one deflated entry that states the given size. */
function deflated(data, size = data.length) {
  const stored = deflateRawSync(data);
  const zip = zipOf({ a: stored });
  const directory = zip.length - END - 47;
  // The checksum is that of the unpacked data.
  const crc = zipOf({ a: data }).readUInt32LE(14);
  for (const fields of [4, directory + 6]) {
    zip.writeUInt16LE(8, fields + 4);
    zip.writeUInt32LE(crc, fields + 10);
    zip.writeUInt32LE(size, fields + 18);
  }
  return zip;
}

/**
 * The archive with one entry whose numbers are all in the fields for large
 * archives, as the offsets in a wheel of more than 2 GB are.
 */
function withLargeNumbers(text) {
  const zip = zipOf({ a: text });
  const directory = zip.length - END - 47;
  const entry = Buffer.from(zip.subarray(directory, directory + 47));
  const other = Buffer.from([9, 0, 2, 0, 0, 0]);
  const numbers = Buffer.alloc(28);
  numbers.writeUInt16LE(1, 0);
  numbers.writeUInt16LE(24, 2);
  numbers.writeBigUInt64LE(BigInt(text.length), 4);
  numbers.writeBigUInt64LE(BigInt(text.length), 12);
  for (const field of [20, 24, 42]) {
    entry.writeUInt32LE(0xffffffff, field);
  }
  entry.writeUInt16LE(other.length + numbers.length, 30);
  const end64 = Buffer.alloc(56);
  end64.writeUInt32LE(0x06064b50, 0);
  end64.writeBigUInt64LE(1n, 32);
  end64.writeBigUInt64LE(BigInt(47 + other.length + numbers.length), 40);
  end64.writeBigUInt64LE(BigInt(directory), 48);
  const locator = Buffer.alloc(20);
  locator.writeUInt32LE(0x07064b50, 0);
  const end = Buffer.from(zip.subarray(-END));
  end.fill(0xff, 8, 20);
  return Buffer.concat([
    zip.subarray(0, directory),
    entry,
    other,
    numbers,
    end64,
    locator,
    end,
  ]);
}

describe("openZipArchive()", () => {
  it("reads the numbers of a large archive", () => {
    const zip = withLargeNumbers("one");
    for (const content of [zip, Buffer.concat([Buffer.from("#!x\n"), zip])]) {
      withArchive(content, (archive) =>
        assert.strictEqual(archive.read("a", 3), "one"),
      );
    }
    // A cut field, and numbers that are far too large
    const cut = Buffer.from(zip);
    cut.writeUInt16LE(7, zip.length - END - 20 - 56 - 34 - 17);
    withArchive(cut, (archive) =>
      assert.strictEqual(archive?.read("a", 3), undefined),
    );
    const large = Buffer.from(zip);
    large.fill(0xff, zip.length - END - 20 - 24, zip.length - END - 20);
    withArchive(large, (archive) => assert.strictEqual(archive, undefined));
  });

  it("reads the files of an archive", () =>
    withArchive(zipOf({ "a/b.txt": "one", "a/": "", c: "" }), (archive) => {
      assert.deepStrictEqual(archive.names, ["a/b.txt", "c"]);
      assert.strictEqual(archive.read("a/b.txt", 3), "one");
      assert.strictEqual(archive.read("c", 3), "");
      assert.strictEqual(archive.read("d", 3), undefined);
      assert.strictEqual(archive.read("a/b.txt", 2), undefined);
    }));

  it("reads an archive behind a program and before a comment", () => {
    const zip = zipOf({ a: "one" });
    zip.writeUInt16LE(6, zip.length - 2);
    withArchive(
      Buffer.concat([
        Buffer.from("#!/usr/bin/env escript\n"),
        zip,
        Buffer.from("PK\x05\x06ab", "latin1"),
      ]),
      (archive) => assert.strictEqual(archive.read("a", 3), "one"),
    );
  });

  it("inflates no more than the size an entry states", () => {
    const data = Buffer.alloc(1_000_000, "a");
    withArchive(deflated(Buffer.from("text")), (archive) =>
      assert.strictEqual(archive.read("a", 100), "text"),
    );
    withArchive(deflated(data), (archive) =>
      assert.strictEqual(archive.read("a", 100), undefined),
    );
    withArchive(deflated(data, 100), (archive) =>
      assert.strictEqual(archive.read("a", 1000), undefined),
    );
  });

  it("stops at the largest size of all files", () =>
    withArchive(
      zipOf({ a: "one", b: "two", c: "three" }),
      (archive) => {
        assert.strictEqual(archive.read("a", 9), "one");
        assert.strictEqual(archive.read("c", 9), undefined);
        assert.strictEqual(archive.read("b", 9), "two");
        assert.strictEqual(archive.read("a", 9), undefined);
      },
      6,
    ));

  it("reads nothing out of a damaged archive", () => {
    const zip = zipOf({ a: "one", b: "two" });
    const change = (offset, value) => {
      const copy = Buffer.from(zip);
      copy.writeUInt32LE(value, offset);
      return copy;
    };
    for (const content of [
      "",
      "PK",
      "no archive",
      Buffer.from("PK\x05\x06", "latin1"),
      Buffer.from("PK\x05\x06".repeat(50_000), "latin1"),
      zip.subarray(0, zip.length - 1),
      zip.subarray(40),
      change(zip.length - 10, 0xffffffff),
      change(zip.length - 10, 50),
      change(zip.length - 6, 0xffffffff),
      change(zip.length - END - 94, 0),
    ]) {
      withArchive(content, (archive) => assert.strictEqual(archive, undefined));
    }
    const wrongData = Buffer.from(zip);
    wrongData.write("0ne", 31);
    withArchive(wrongData, (archive) => {
      assert.strictEqual(archive.read("a", 9), undefined);
      assert.strictEqual(archive.read("b", 9), "two");
    });
    withArchive(change(zip.length - END - 94 + 42, 0xfffffff0), (archive) =>
      assert.strictEqual(archive.read("a", 9), undefined),
    );
  });

  it("reads a long list of files, up to a limit", () => {
    /** An archive whose list of files has this many entries of 64 KB. */
    const listOf = (count) => {
      const entry = Buffer.alloc(46 + 4 + 0xffff);
      entry.writeUInt32LE(0x02014b50, 0);
      entry.writeUInt16LE(4, 28);
      entry.writeUInt16LE(0xffff, 32);
      const list = Buffer.concat(
        Array.from({ length: count }, (_, i) => {
          entry.write(`${i}`.padStart(4, "0"), 46);
          return Buffer.from(entry);
        }),
      );
      const end = Buffer.from(zipOf({}).subarray(-END));
      end.writeUInt16LE(count, 8);
      end.writeUInt16LE(count, 10);
      end.writeUInt32LE(list.length, 12);
      end.writeUInt32LE(0, 16);
      return Buffer.concat([list, end]);
    };
    withArchive(listOf(300), (archive) => {
      assert.strictEqual(archive.names.length, 300);
      assert.strictEqual(archive.names.at(-1), "0299");
    });
    withArchive(listOf(1100), (archive) => {
      assert.strictEqual(archive, undefined);
    });
  });

  it("does not follow a link out of the directory", () => {
    if (process.platform === "win32") {
      return;
    }
    withArchive(zipOf({ a: "one" }), (_archive, path, dir) => {
      const link = join(dir, "link.zip");
      symlinkSync(path, link);
      assert.strictEqual(openZipArchive(link, dir, 9), undefined);
      assert.strictEqual(openZipArchive(path, join(dir, "x"), 9), undefined);
    });
  });
});
