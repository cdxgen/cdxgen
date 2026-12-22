import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  hashRegularFile,
  isReachedWithoutLinks,
  isRunningAsRoot,
  openRegularFile,
  readRegularTextFile,
  readScanFileHead,
  readScanFileText,
  readUserFileText,
  realPathWithin,
  scanFileMarkers,
} from "./boundedFile.js";

const CHUNK = 1024 * 1024;

function withWork(fn) {
  const work = mkdtempSync(join(tmpdir(), "cdxgen-boundedfile-"));
  try {
    return fn(work);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

describe("openRegularFile()", () => {
  it("opens a regular file inside the root and refuses everything else", () => {
    withWork((work) => {
      const root = join(work, "root");
      mkdirSync(root);
      writeFileSync(join(root, "inside"), "data");
      writeFileSync(join(work, "outside"), "secret");
      const opened = openRegularFile(join(root, "inside"), root);
      assert.ok(opened, "a regular file inside the root opens");
      assert.strictEqual(opened.size, 4);
      closeSync(opened.fd);
      assert.strictEqual(
        openRegularFile(join(root, "missing"), root),
        undefined,
      );
      assert.strictEqual(openRegularFile(root, root), undefined, "directory");
      assert.strictEqual(openRegularFile("", root), undefined);
      try {
        symlinkSync(join(work, "outside"), join(root, "escape"));
        assert.strictEqual(
          openRegularFile(join(root, "escape"), root),
          undefined,
          "a symlink is never followed",
        );
      } catch (err) {
        if (err.code !== "EPERM") {
          throw err;
        }
      }
    });
  });

  it("does not open a FIFO", () => {
    if (process.platform === "win32") {
      return;
    }
    withWork((work) => {
      execFileSync("mkfifo", [join(work, "fifo")]);
      assert.strictEqual(openRegularFile(join(work, "fifo"), work), undefined);
    });
  });
});

describe("scanFileMarkers()", () => {
  it("finds a marker split across the read boundary, with its context", () => {
    withWork((work) => {
      const file = join(work, "big.bin");
      const buffer = Buffer.alloc(CHUNK * 2 + 100, 0x41);
      // MARKER straddles the first 1 MiB window edge.
      buffer.write("\0MARKER:1.2.3\0", CHUNK - 4, "latin1");
      writeFileSync(file, buffer);
      const {
        hits: [hits],
      } = scanFileMarkers(file, work, [Buffer.from("MARKER:")], {
        beforeBytes: 4,
        contextBytes: 5,
      });
      assert.strictEqual(hits.length, 1, "seen once, not once per window");
      assert.strictEqual(hits[0].offset, CHUNK - 3);
      assert.strictEqual(hits[0].after.toString("latin1"), "1.2.3");
      assert.deepStrictEqual(
        [...hits[0].before],
        [0x41, 0x41, 0x41, 0x00],
        "the bytes before come from the previous window",
      );
    });
  });

  it("keeps the bytes before a hit that starts a new window", () => {
    withWork((work) => {
      const file = join(work, "edge.bin");
      const buffer = Buffer.alloc(CHUNK + 64, 0x42);
      buffer.write("ab", CHUNK - 2, "latin1");
      buffer.write("TOKEN", CHUNK, "latin1");
      writeFileSync(file, buffer);
      const {
        hits: [hits],
      } = scanFileMarkers(file, work, [Buffer.from("TOKEN")], {
        beforeBytes: 2,
      });
      assert.strictEqual(hits.length, 1);
      assert.strictEqual(hits[0].before.toString("latin1"), "ab");
    });
  });

  it("returns empty hits for an empty file and nothing over the cap", () => {
    withWork((work) => {
      writeFileSync(join(work, "empty"), "");
      writeFileSync(join(work, "small"), "xxMARKERyy");
      assert.deepStrictEqual(
        scanFileMarkers(join(work, "empty"), work, [Buffer.from("MARKER")]),
        { hits: [[]], size: 0 },
      );
      assert.deepStrictEqual(
        scanFileMarkers(join(work, "small"), work, [Buffer.from("MARKER")], {
          maxBytes: 4,
        }),
        { hits: [[]], size: 10, skipped: "too-large" },
        "a file over the cap is skipped whole, never read in part",
      );
      assert.strictEqual(
        scanFileMarkers(join(work, "small"), work, []),
        undefined,
      );
    });
  });

  it("caps the hits kept per marker", () => {
    withWork((work) => {
      writeFileSync(join(work, "many"), "M,".repeat(100));
      const {
        hits: [hits],
      } = scanFileMarkers(join(work, "many"), work, [Buffer.from("M")], {
        maxHits: 3,
      });
      assert.strictEqual(hits.length, 3);
    });
  });
});

describe("readRegularTextFile()", () => {
  it("reads a small regular file and nothing else", () => {
    withWork((work) => {
      writeFileSync(join(work, "vcpkg.json"), '{"name":"x"}');
      assert.strictEqual(
        readRegularTextFile(join(work, "vcpkg.json"), 1024, work),
        '{"name":"x"}',
      );
      assert.strictEqual(
        readRegularTextFile(join(work, "vcpkg.json"), 4, work),
        undefined,
        "over the cap",
      );
      assert.strictEqual(readRegularTextFile(work, 1024), undefined);
      if (process.platform !== "win32") {
        execFileSync("mkfifo", [join(work, "fifo.wrap")]);
        assert.strictEqual(
          readRegularTextFile(join(work, "fifo.wrap"), 1024, work),
          undefined,
          "a FIFO is never opened, so the read cannot block",
        );
      }
    });
  });
});

describe("hashRegularFile()", () => {
  it("hashes a regular file in chunks and refuses what it must not read", () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-hash-"));
    try {
      const file = join(dir, "a.js");
      const data = Buffer.alloc(3 * 1024 * 1024 + 7, 97);
      writeFileSync(file, data);
      assert.strictEqual(
        hashRegularFile(file, 16 * 1024 * 1024),
        createHash("sha256").update(data).digest("hex"),
      );
      assert.strictEqual(hashRegularFile(file, 1024), undefined);
      const empty = join(dir, "empty.js");
      writeFileSync(empty, "");
      assert.strictEqual(
        hashRegularFile(empty, 10),
        createHash("sha256").update("").digest("hex"),
      );
      assert.strictEqual(hashRegularFile(dir, 10), undefined);
      if (process.platform !== "win32") {
        const outside = join(dir, "outside.txt");
        writeFileSync(outside, "x");
        const root = join(dir, "root");
        mkdirSync(root);
        symlinkSync(dir, join(root, "up"), "dir");
        assert.strictEqual(
          hashRegularFile(join(root, "up", "outside.txt"), 10, root),
          undefined,
        );
      }
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

describe("readUserFileText()", () => {
  it("follows a dotfile symlink to a regular file unless the scan runs as root", () => {
    if (process.platform === "win32") {
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-userfile-"));
    try {
      const target = join(dir, "dotfiles-claude.json");
      writeFileSync(target, '{"mcpServers":{}}');
      const link = join(dir, ".claude.json");
      symlinkSync(target, link);
      assert.strictEqual(
        readUserFileText(link, 1024),
        isRunningAsRoot() ? undefined : '{"mcpServers":{}}',
      );
      symlinkSync("/dev/zero", join(dir, "zero.json"));
      assert.strictEqual(
        readUserFileText(join(dir, "zero.json"), 1024),
        undefined,
      );
      execFileSync("mkfifo", [join(dir, "fifo.json")]);
      assert.strictEqual(
        readUserFileText(join(dir, "fifo.json"), 1024),
        undefined,
      );
    } finally {
      rmSync(dir, { force: true, recursive: true });
    }
  });
});

describe("isReachedWithoutLinks()", () => {
  it("refuses a path that goes through a link below the base", () => {
    withWork((work) => {
      const home = join(work, "home", "u");
      mkdirSync(join(home, "real"), { recursive: true });
      writeFileSync(join(home, "real", "file"), "mine");
      mkdirSync(join(work, "private"));
      writeFileSync(join(work, "private", "file"), "secret");
      assert.ok(isReachedWithoutLinks(home, join(home, "real", "file")));
      assert.strictEqual(
        isReachedWithoutLinks(home, join(home, "missing")),
        false,
      );
      try {
        symlinkSync(join(work, "private"), join(home, "linked"));
        // Leaves the base and comes back to the same directory
        symlinkSync(
          join(work, "private", "..", "home", "u", "real"),
          join(home, "back"),
        );
        symlinkSync(join(work, "home"), join(work, "homes"));
      } catch (err) {
        if (err.code === "EPERM") {
          return;
        }
        throw err;
      }
      assert.strictEqual(
        isReachedWithoutLinks(home, join(home, "linked", "file")),
        false,
      );
      assert.strictEqual(
        isReachedWithoutLinks(home, join(home, "back", "file")),
        false,
      );
      // A link above the base is the base's own business
      const linkedHome = join(work, "homes", "u");
      assert.ok(
        isReachedWithoutLinks(linkedHome, join(linkedHome, "real", "file")),
      );
      // The readers check the file they opened
      assert.strictEqual(
        readRegularTextFile(join(home, "linked", "file"), 64),
        "secret",
      );
      assert.strictEqual(
        readRegularTextFile(join(home, "linked", "file"), 64, undefined, home),
        undefined,
      );
      assert.strictEqual(
        readRegularTextFile(
          join(linkedHome, "real", "file"),
          64,
          undefined,
          linkedHome,
        ),
        "mine",
      );
      assert.strictEqual(
        scanFileMarkers(
          join(home, "back", "file"),
          undefined,
          [Buffer.from("mine")],
          { linkFreeBase: home },
        ),
        undefined,
      );
      assert.strictEqual(
        scanFileMarkers(
          join(home, "real", "file"),
          undefined,
          [Buffer.from("mine")],
          { linkFreeBase: home },
        ).hits[0].length,
        1,
      );
    });
  });
});

describe("readScanFileText()", () => {
  it("follows links that stay inside the scan root and refuses the rest", () => {
    if (process.platform === "win32") {
      return;
    }
    withWork((work) => {
      const root = join(work, "repo");
      mkdirSync(join(root, "sub"), { recursive: true });
      writeFileSync(join(root, "AGENTS.md"), "inside");
      writeFileSync(join(work, "secret.txt"), "outside");
      symlinkSync(join(root, "AGENTS.md"), join(root, "sub", "CLAUDE.md"));
      symlinkSync(join(work, "secret.txt"), join(root, "leak.md"));
      symlinkSync(work, join(root, "up"), "dir");
      assert.strictEqual(
        readScanFileText(join(root, "sub", "CLAUDE.md"), 1024, root),
        "inside",
      );
      assert.strictEqual(
        readScanFileText(join(root, "leak.md"), 1024, root),
        undefined,
      );
      assert.strictEqual(
        readScanFileText(join(root, "up", "secret.txt"), 1024, root),
        undefined,
      );
      assert.strictEqual(
        readScanFileText(join(root, "AGENTS.md"), 2, root),
        undefined,
      );
      assert.strictEqual(
        realPathWithin(join(root, "up", "secret.txt"), root),
        undefined,
      );
      assert.ok(realPathWithin(join(root, "sub", "CLAUDE.md"), root));
      // Without a root only a link to a sibling is followed.
      assert.strictEqual(
        readScanFileText(join(root, "sub", "CLAUDE.md"), 1024),
        undefined,
      );
    });
  });

  it("never looks a link target up outside the root", () => {
    if (process.platform === "win32") {
      return;
    }
    withWork((work) => {
      const root = join(work, "repo");
      mkdirSync(join(root, "include"), { recursive: true });
      mkdirSync(join(work, "exists"));
      writeFileSync(join(root, "real.h"), "inside");
      // Both targets end inside the root, but only through a directory
      // outside it; whether that directory exists must make no difference.
      // join() would fold the `..`, so the targets are written out.
      symlinkSync(
        `${work}/exists/../repo/real.h`,
        join(root, "include", "a.h"),
      );
      symlinkSync(
        `${work}/missing/../repo/real.h`,
        join(root, "include", "b.h"),
      );
      symlinkSync("../real.h", join(root, "include", "c.h"));
      symlinkSync(join(root, "real.h"), join(root, "include", "d.h"));
      assert.strictEqual(
        realPathWithin(join(root, "include", "a.h"), root),
        undefined,
      );
      assert.strictEqual(
        realPathWithin(join(root, "include", "b.h"), root),
        undefined,
      );
      assert.ok(realPathWithin(join(root, "include", "c.h"), root));
      assert.ok(realPathWithin(join(root, "include", "d.h"), root));
      assert.strictEqual(
        realPathWithin(join(root, "include", "..", "..", "exists"), root),
        undefined,
      );
      // A loop of links ends the walk.
      symlinkSync("loop2", join(root, "loop1"));
      symlinkSync("loop1", join(root, "loop2"));
      assert.strictEqual(realPathWithin(join(root, "loop1"), root), undefined);
    });
  });

  it("refuses a link to a device", () => {
    if (process.platform === "win32") {
      return;
    }
    withWork((work) => {
      symlinkSync("/dev/zero", join(work, "zero.json"));
      assert.strictEqual(
        readScanFileText(join(work, "zero.json"), 1024, work),
        undefined,
      );
    });
  });
});

describe("readScanFileHead()", () => {
  it("reads the start of a file of any size, under the scan root rules", () => {
    withWork((work) => {
      const root = join(work, "root");
      mkdirSync(root);
      writeFileSync(join(root, "big"), "headtail");
      writeFileSync(join(work, "outside"), "secret");
      assert.strictEqual(readScanFileHead(join(root, "big"), 4, root), "head");
      assert.strictEqual(
        readScanFileHead(join(root, "big"), 64, root),
        "headtail",
      );
      assert.strictEqual(
        readScanFileHead(join(work, "outside"), 4, root),
        undefined,
      );
      assert.strictEqual(readScanFileHead(root, 4, root), undefined);
    });
  });
});
