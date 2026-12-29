/**
 * How paths are shown on a terminal: relative to the current directory where
 * that is shorter, as the reader would type them.
 *
 * Layer 0 and pure.
 */

import { isAbsolute, relative, sep } from "node:path";

// What may stand before a path inside a sentence.
const BEFORE_PATH = /[\s'"(=:]/u;

/**
 * A path relative to the current directory when the file is below it, and as
 * given otherwise.
 *
 * @param {string} path Path
 * @param {string} [cwd] Current directory
 * @returns {string} Path to show
 */
export function displayPath(path, cwd) {
  if (!cwd || !isAbsolute(path)) {
    return path;
  }
  const below = relative(cwd, path);
  return below && !below.startsWith("..") && !isAbsolute(below) ? below : path;
}

/**
 * A sentence with the paths below the current directory made relative to it.
 *
 * @param {string} text Sentence
 * @param {string} [cwd] Current directory
 * @returns {string} Sentence to show
 */
export function displayPathsIn(text, cwd) {
  if (!cwd) {
    return text;
  }
  const prefix = cwd.endsWith(sep) ? cwd : `${cwd}${sep}`;
  // The root directory is the start of every absolute path.
  if (prefix.length < 4) {
    return text;
  }
  const parts = text.split(prefix);
  return parts.reduce((shown, part, index) =>
    !parts[index - 1] || BEFORE_PATH.test(parts[index - 1].at(-1))
      ? shown + part
      : shown + prefix + part,
  );
}
