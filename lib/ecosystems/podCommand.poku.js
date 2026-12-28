// Where executePodCommand starts `pod` when the caller names no directory.
// `pod` is a Ruby program, often started through a version manager shim that
// picks the Ruby from files in its working directory, and cdxgen's own working
// directory is often the scanned project.
//
// A stand-in pod prints its working directory. On Windows it is a .cmd script,
// which cmd.exe finds through PATHEXT.
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { isWin } from "../../test/helpers/standInTool.js";

// Without the ^ of the real lookups, which cdxgen refuses to pass to cmd.exe.
const PARAMETERS = ["spec", "which", "Alamofire", "--version=5.6.0"];

/**
 * The canonical form of a directory, after resolving symlinks (/var on macOS)
 * and Windows short names.
 *
 * @param {string} dir Directory
 * @returns {string}
 */
function canonical(dir) {
  const real = realpathSync.native(dir);
  return isWin ? real.toLowerCase() : real;
}

await it("pod starts outside the project unless project tooling is allowed", async () => {
  const envNames = [
    "PATH",
    "POD_CMD",
    "CDXGEN_TEMP_DIR",
    "CDXGEN_SECURE_MODE",
    "CDXGEN_INTROSPECT",
    "CDXGEN_ALLOWED_COMMANDS",
  ];
  const saved = Object.fromEntries(envNames.map((n) => [n, process.env[n]]));
  const originalCwd = process.cwd();
  const root = mkdtempSync(join(tmpdir(), "cdxgen-pod-cwd-"));
  try {
    const project = join(root, "project");
    const elsewhere = join(root, "elsewhere");
    const tmp = join(root, "tmp");
    const binDir = join(root, "bin");
    for (const dir of [project, elsewhere, tmp, binDir]) {
      mkdirSync(dir);
    }
    if (isWin) {
      writeFileSync(join(binDir, "pod.cmd"), "@echo off\r\necho %CD%\r\n");
    } else {
      writeFileSync(join(binDir, "pod"), "#!/bin/sh\npwd -P\n");
      chmodSync(join(binDir, "pod"), 0o755);
    }
    for (const name of envNames.slice(1)) {
      delete process.env[name];
    }
    process.env.PATH = [binDir, saved.PATH].filter(Boolean).join(delimiter);
    process.env.CDXGEN_TEMP_DIR = tmp;
    process.chdir(project);

    const { executePodCommand } = await import("./parsers-misc.js");
    const startedIn = (path, options) => {
      const result = executePodCommand(PARAMETERS, path, options);
      assert.strictEqual(result.status, 0, "the stand-in pod runs");
      return canonical(result.stdout.trim());
    };

    assert.strictEqual(
      startedIn(undefined, { installDeps: false }),
      canonical(tmp),
      "with installs off, pod starts in the temporary directory",
    );
    assert.strictEqual(
      startedIn(undefined, { installDeps: true }),
      canonical(project),
      "with installs on, pod keeps the process working directory",
    );
    assert.strictEqual(
      startedIn(elsewhere, { installDeps: false }),
      canonical(elsewhere),
      "a path given by the caller is used as it is",
    );
  } finally {
    process.chdir(originalCwd);
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
    rmSync(root, { force: true, recursive: true });
  }
});
