import { realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import {
  safeExistsSync,
  safeReadFileSync,
  safeUnlinkSync,
  safeWriteSync,
} from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import { printErrorDetail } from "../core/toolOutput.js";

/**
 * Remember the Cargo.lock files that cargo can write to while it works on the
 * given manifests, so that a scan leaves the project's lock files as they were.
 *
 * `cargo check` and `cargo metadata` rewrite a lock file that is out of date
 * with its manifest and create one that is missing. `--locked` prevents that by
 * refusing to run, which would cost the scan what the compiler and the resolver
 * report. The scan therefore reads what cargo resolved, and the files are put
 * back when it is done.
 *
 * The lock file belongs to the workspace root, which can be any directory above
 * a manifest, also above the scanned directory.
 *
 * @param {string[]} cargoFiles Cargo.toml paths of the scan
 *
 * @returns {{restore: (options?: {removeCreated?: boolean}) => void}} The
 *   function that puts the files back. With `removeCreated`, lock files that did
 *   not exist before are removed.
 */
export function rememberCargoLockFiles(cargoFiles) {
  const contents = new Map();
  const absent = [];
  const visited = new Set();
  for (const cargoFile of cargoFiles) {
    let directory = dirname(resolve(cargoFile));
    while (!visited.has(directory)) {
      visited.add(directory);
      const lockFile = join(directory, "Cargo.lock");
      if (safeExistsSync(lockFile)) {
        const content = safeReadFileSync(lockFile, null);
        if (content) {
          contents.set(lockFile, content);
        }
      } else if (safeExistsSync(join(directory, "Cargo.toml"))) {
        absent.push(lockFile);
      }
      directory = dirname(directory);
    }
  }
  const attempt = (lockFile, action) => {
    try {
      action();
    } catch (err) {
      reportMessage(
        "CDX1919",
        { file: lockFile },
        { ecosystem: "rust", subject: lockFile },
      );
      printErrorDetail(err);
    }
  };
  return {
    restore({ removeCreated = false } = {}) {
      for (const [lockFile, content] of contents) {
        const current = safeReadFileSync(lockFile, null);
        if (!current || !content.equals(current)) {
          // A lock file can be a symbolic link. The file it points to is
          // written, so that the link stays.
          attempt(lockFile, () =>
            safeWriteSync(current ? realpathSync(lockFile) : lockFile, content),
          );
        }
      }
      if (!removeCreated) {
        return;
      }
      for (const lockFile of absent) {
        if (safeExistsSync(lockFile)) {
          attempt(lockFile, () => safeUnlinkSync(lockFile));
        }
      }
    },
  };
}
