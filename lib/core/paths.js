/**
 * Repo-root resolution, shared by every helper that loads a file from `data/`.
 *
 * This lives in its own leaf module — importing nothing from `utils.js` — because
 * the value is consumed at *module-evaluation* time (`JSON.parse(readFileSync(
 * join(dirNameStr, "data", …)))`). A module in a cycle with `utils.js` that reads
 * `dirNameStr` while `utils.js` is still evaluating gets the binding in its
 * temporal dead zone and throws `ReferenceError: Cannot access 'dirNameStr'
 * before initialization`. Keeping the definition in a leaf guarantees it is
 * initialized before any consumer runs.
 *
 * The `file://` normalization below is load-bearing, not defensive noise:
 * `jsr.json` publishes `lib/cli/index.js` to JSR, so `import.meta.url` can be an
 * `https://` URL, and `fileURLToPath` throws `ERR_INVALID_URL_SCHEME` on those.
 */

import { realpathSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, posix, win32 } from "node:path";
import { fileURLToPath } from "node:url";

let url = import.meta?.url;
if (url && !url.startsWith("file://")) {
  url = new URL(`file://${import.meta.url}`).toString();
}
/**
 * The directory that `data/` and `package.json` are read from.
 *
 * It is normally the repository root, three levels above this module. A Bun
 * standalone executable that bundles its modules reports one
 * `import.meta.url`, that of the executable, for all of them, so the depth of
 * this file says nothing there and the root of the embedded file system is
 * used instead. An executable compiled ahead of time keeps the source layout
 * in `import.meta.url`, and the root is derived from it as usual.
 *
 * @param {string|undefined} moduleUrl `file://` URL of this module, or
 *   undefined in a CommonJS build
 * @param {boolean} isStandalone Whether this runs in a Bun standalone
 *   executable
 * @param {boolean} isWindows Whether the platform is Windows
 * @returns {string} Absolute path of the root directory
 */
export function resolveRootDir(moduleUrl, isStandalone, isWindows) {
  if (isStandalone && !moduleUrl?.endsWith("/lib/core/paths.js")) {
    return isWindows ? "B:\\~BUN\\root" : "/$bunfs/root";
  }
  return moduleUrl
    ? dirname(dirname(dirname(fileURLToPath(moduleUrl))))
    : __dirname;
}

/** Absolute path to the cdxgen root, where `data/` and `package.json` are. */
export const dirNameStr = resolveRootDir(
  url,
  globalThis.Bun?.isStandaloneExecutable === true,
  platform() === "win32",
);

// The long-path forms Windows may report for the same file.
const withoutLongPathPrefix = (filePath) => {
  if (filePath.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${filePath.slice(8)}`;
  }
  return filePath.startsWith("\\\\?\\") ? filePath.slice(4) : filePath;
};

/**
 * The directory caxa extracted the application to, when `CAXA_APP_DIR` can be
 * believed.
 *
 * The directory decides which programs cdxgen starts, and an environment
 * variable alone is anyone's to set, so it counts only when the running Bun
 * executable is inside it: caxa extracts the executable there and names the
 * directory together with `CAXA_EXECUTABLE`. Both paths are compared after
 * symbolic links are resolved, a whole segment at a time.
 *
 * @param {Object} facts What is known about this process
 * @param {boolean} facts.isStandalone Whether this is a Bun standalone
 *   executable
 * @param {string} [facts.appDir] Value of `CAXA_APP_DIR`
 * @param {string} [facts.caxaExecutable] Value of `CAXA_EXECUTABLE`
 * @param {string} facts.execPath Path of the running executable
 * @param {boolean} facts.isWindows Whether the platform is Windows
 * @param {(filePath: string) => string} [facts.realpath] Link resolver
 * @returns {string|undefined} The resolved directory, or undefined
 */
export function resolveCaxaAppDir({
  isStandalone,
  appDir,
  caxaExecutable,
  execPath,
  isWindows,
  realpath = realpathSync.native,
}) {
  const paths = isWindows ? win32 : posix;
  if (
    !isStandalone ||
    !caxaExecutable ||
    !appDir ||
    !paths.isAbsolute(appDir)
  ) {
    return undefined;
  }
  let root;
  let executable;
  try {
    root = withoutLongPathPrefix(realpath(appDir));
    executable = withoutLongPathPrefix(realpath(execPath));
  } catch {
    return undefined;
  }
  // A file system root contains every executable, so it says nothing.
  if (paths.parse(root).root === root) {
    return undefined;
  }
  const inside = paths.relative(root, executable);
  return inside &&
    inside !== ".." &&
    !inside.startsWith(`..${paths.sep}`) &&
    !paths.isAbsolute(inside)
    ? root
    : undefined;
}

/** True when running on Windows. */
export const isWin = platform() === "win32";
/** True when running on macOS. */
export const isMac = platform() === "darwin";

/**
 * Validate that a string is a Windows drive root such as `C:\`.
 *
 * @param {string} root Candidate drive root string.
 * @returns {boolean} True when the string is a valid Windows drive root.
 */
export function isValidDriveRoot(root) {
  if (root.length > 3) {
    return false;
  }
  const driveLetter = root.charAt(0);
  const colon = root.charAt(1);
  const backslash = root.charAt(2);
  const charCode = driveLetter.charCodeAt(0);
  const isAsciiLetter =
    (charCode >= 65 && charCode <= 90) || (charCode >= 97 && charCode <= 122);
  if (!isAsciiLetter) {
    return false;
  }
  if (colon.charCodeAt(0) !== 0x3a) {
    return false;
  }
  return !(backslash && backslash.charCodeAt(0) !== 0x5c);
}

/**
 * Convert a kebab-case string to camelCase.
 *
 * @param {string} str Kebab-case input string.
 * @returns {string} camelCase representation of the input.
 */
export function toCamel(str) {
  return str.replace(/-([a-z])/g, (_, g) => g.toUpperCase());
}

/**
 * Remove every trailing `/` from a path, glob pattern or URL.
 *
 * This is a loop and not `replace(/\/+$/, "")` because the regular expression
 * is retried from every slash of a run that does not end the string, so its
 * time grows with the square of the length of that run.
 *
 * @param {string} value Text that may end with one or more slashes
 * @returns {string} The text without its trailing slashes
 */
export function stripTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 0x2f) {
    end -= 1;
  }
  return value.slice(0, end);
}

/**
 * Rewrite an absolute path under the user's home directory to a `~`-relative
 * form so the emitted BOM does not carry the local username.
 *
 * @param {string} filePath Absolute path
 * @param {string} [home] Home directory, defaulting to the current user's
 * @returns {string} Home-relative path when applicable, else the input
 */
export function redactHomePath(filePath, home = homedir()) {
  const value = String(filePath || "");
  if (!home || !value.startsWith(home)) {
    return value;
  }
  // Require a path boundary so a sibling home such as /Users/alice-backup is
  // not rewritten as if it sat under /Users/alice.
  const remainder = value.slice(home.length);
  if (remainder && !/^[/\\]/u.test(remainder)) {
    return value;
  }
  const rest = remainder.replace(/^[/\\]/u, "");
  return rest ? `~/${rest.replaceAll("\\", "/")}` : "~";
}
