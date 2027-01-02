import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import { isWin } from "./paths.js";
import { listRootfsFiles } from "./rootfsFiles.js";
import {
  createRootfsFileLookup,
  resolveInRootfs,
  rootfsEntryPath,
} from "./rootfsLinks.js";

function withRoot(run) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-rootfs-")));
  try {
    for (const file of [
      "usr/lib/b",
      "usr/lib/.a",
      "app/c",
      "dev/null",
      "proc/1",
      "sys/x",
    ]) {
      mkdirSync(dirname(join(root, file)), { recursive: true });
      writeFileSync(join(root, file), "");
    }
    run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("listRootfsFiles()", () => {
  it("lists every file once, with forward slashes", () =>
    withRoot((root) => {
      assert.deepStrictEqual(listRootfsFiles(root), [
        "app/c",
        "usr/lib/.a",
        "usr/lib/b",
      ]);
      assert.deepStrictEqual(listRootfsFiles(join(root, "missing")), []);
      assert.deepStrictEqual(listRootfsFiles(undefined), []);
    }));
});

describe("createRootfsFileLookup()", () => {
  it("stays below the root when the path has backslashes", () =>
    withRoot((root) => {
      const outside = `usr\\..\\..\\${basename(root)}\\app\\c`;
      assert.strictEqual(createRootfsFileLookup(root)(outside).path, undefined);
    }));

  it("gives what the single lookups give", () => {
    if (isWin) {
      return;
    }
    withRoot((root) => {
      symlinkSync("/usr/lib", join(root, "lib"));
      symlinkSync("b", join(root, "usr/lib/link"));
      symlinkSync("../../../../../../etc/passwd", join(root, "usr/lib/out"));
      symlinkSync("loop", join(root, "usr/lib/loop"));
      const lookup = createRootfsFileLookup(root);
      for (const file of [
        "usr/lib/b",
        "/usr/lib/b",
        "lib/b",
        "lib/link",
        "lib/out",
        "lib/loop",
        "lib/missing",
        "missing/b",
        "usr/lib/..",
      ]) {
        const { path, entryPath } = lookup(file);
        const entry = rootfsEntryPath(root, file);
        assert.strictEqual(path, resolveInRootfs(root, file), file);
        if (path) {
          assert.strictEqual(entryPath, entry, file);
        }
      }
      assert.strictEqual(lookup("lib/b").isLink, false);
      assert.strictEqual(lookup("lib/link").isLink, true);
      assert.strictEqual(
        lookup("lib/link").entryPath,
        join(root, "usr/lib/link"),
      );
    });
  });
});
