/**
 * Reading of the JSON files that ship in `data/`.
 *
 * A shipped file that cannot be read is a broken installation. Carrying on with
 * an empty table would produce a different BOM from the same input, so every
 * failure here is an error that names the file.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";

import { dirNameStr } from "./paths.js";

/** Error raised for a shipped data file that is missing or unusable. */
export class DataFileError extends Error {
  /**
   * @param {string} filePath Path of the file or directory
   * @param {string} reason What is wrong with it
   * @param {Error} [cause] Underlying error
   */
  constructor(filePath, reason, cause) {
    super(`cdxgen data file ${filePath} ${reason}`, { cause });
    this.name = "DataFileError";
    this.filePath = filePath;
  }
}

const isFilledObject = (value) =>
  value !== null &&
  typeof value === "object" &&
  !Array.isArray(value) &&
  Object.keys(value).length > 0;

/**
 * Read and parse one JSON file of `data/`, which may be gzip-compressed. The content must be an object with
 * at least one entry, and each of the `tables` in it must be one too.
 *
 * @param {string} fileName Name of the file inside `data/`
 * @param {string[]} [tables] Keys that have to hold a table
 * @param {string} [rootDir] Directory that holds `data/`
 * @returns {Object} The parsed content
 * @throws {DataFileError} When the file is unreadable or malformed
 */
export function readDataJson(fileName, tables = [], rootDir = dirNameStr) {
  const filePath = join(rootDir, "data", fileName);
  let content;
  try {
    content = fileName.endsWith(".gz")
      ? gunzipSync(readFileSync(filePath)).toString("utf-8")
      : readFileSync(filePath, "utf-8");
  } catch (err) {
    throw new DataFileError(filePath, `could not be read: ${err.message}`, err);
  }
  let data;
  try {
    data = JSON.parse(content);
  } catch (err) {
    throw new DataFileError(filePath, `is not valid JSON: ${err.message}`, err);
  }
  if (
    !isFilledObject(data) ||
    !tables.every((table) => isFilledObject(data[table]))
  ) {
    throw new DataFileError(filePath, "does not have the expected content");
  }
  return data;
}
