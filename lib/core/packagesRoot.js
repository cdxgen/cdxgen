/**
 * Where installed packages and native tools are on disk.
 *
 * `dirNameStr` of `paths.js` is where `data/` and `package.json` are read. In
 * a Bun executable that is the embedded file system, which no other program can
 * see, so packages and tools have to be looked for elsewhere. This module is
 * separate from `paths.js` because it reads the environment through
 * `activity.js`, which itself depends on `paths.js`.
 */

import process from "node:process";

import { readEnvironmentVariable } from "./activity.js";
import { dirNameStr, isWin, resolveCaxaAppDir } from "./paths.js";

/** True in a Bun standalone executable. */
export const isStandaloneExecutable =
  globalThis.Bun?.isStandaloneExecutable === true;

const caxaAppDir = isStandaloneExecutable
  ? resolveCaxaAppDir({
      isStandalone: true,
      appDir: readEnvironmentVariable("CAXA_APP_DIR"),
      caxaExecutable: readEnvironmentVariable("CAXA_EXECUTABLE"),
      execPath: process.execPath,
      isWindows: isWin,
    })
  : undefined;

/**
 * Path of the caxa binary that started this executable, when caxa did.
 * A child process inherits the variable, so it counts only together with a
 * trusted `CAXA_APP_DIR`.
 */
export const caxaExecutable = caxaAppDir
  ? readEnvironmentVariable("CAXA_EXECUTABLE")
  : undefined;

/**
 * Root that holds `node_modules/` and `plugins/`: the cdxgen root, or the
 * directory caxa extracted when this is an executable it started. In any other
 * executable it names the embedded file system, where no tool can be run from,
 * so the tools are reported as absent.
 */
export const packagesRoot = caxaAppDir || dirNameStr;
