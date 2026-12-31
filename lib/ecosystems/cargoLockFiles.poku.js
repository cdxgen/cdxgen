import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import { rememberCargoLockFiles } from "./cargoLockFiles.js";

function inWorkspace(check) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-cargo-lock-"));
  const member = join(root, "crates", "member");
  mkdirSync(member, { recursive: true });
  writeFileSync(join(root, "Cargo.toml"), "");
  writeFileSync(join(member, "Cargo.toml"), "");
  try {
    check(root, join(member, "Cargo.toml"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("rememberCargoLockFiles()", () => {
  it("puts back the workspace lock file above a scanned member", () => {
    inWorkspace((root, manifest) => {
      const lockFile = join(root, "Cargo.lock");
      writeFileSync(lockFile, "before");
      const lockFiles = rememberCargoLockFiles([manifest]);
      writeFileSync(lockFile, "after");
      lockFiles.restore();
      assert.strictEqual(readFileSync(lockFile, "utf-8"), "before");
      unlinkSync(lockFile);
      lockFiles.restore();
      assert.strictEqual(readFileSync(lockFile, "utf-8"), "before");
    });
  });

  it("does not write a lock file that did not change", () => {
    inWorkspace((root, manifest) => {
      const lockFile = join(root, "Cargo.lock");
      writeFileSync(lockFile, "before");
      const { mtimeMs } = lstatSync(lockFile);
      rememberCargoLockFiles([manifest]).restore({ removeCreated: true });
      assert.strictEqual(lstatSync(lockFile).mtimeMs, mtimeMs);
    });
  });

  it("removes a lock file cargo created only when asked to", () => {
    inWorkspace((root, manifest) => {
      const lockFile = join(root, "Cargo.lock");
      const lockFiles = rememberCargoLockFiles([manifest]);
      writeFileSync(lockFile, "created");
      lockFiles.restore();
      assert.ok(existsSync(lockFile));
      lockFiles.restore({ removeCreated: true });
      assert.ok(!existsSync(lockFile));
    });
  });

  const posixIt = process.platform === "win32" ? it.skip : it;
  posixIt("keeps a lock file that is a symbolic link", () => {
    inWorkspace((root, manifest) => {
      const target = join(root, "shared.lock");
      const lockFile = join(root, "Cargo.lock");
      writeFileSync(target, "before");
      symlinkSync(target, lockFile);
      const lockFiles = rememberCargoLockFiles([manifest]);
      writeFileSync(lockFile, "after");
      lockFiles.restore();
      assert.ok(lstatSync(lockFile).isSymbolicLink());
      assert.strictEqual(readFileSync(target, "utf-8"), "before");
    });
  });
});
