import { DEBUG_MODE } from "./activity.js";
import { recordDegradation } from "./buildLedger.js";
import { registerRunReset } from "./runState.js";

// A project file can be read more than once in a scan, for instance to look
// for its modules first and its dependencies later. It is reported once.
const reportedFiles = new Set();

registerRunReset("core:unparseable-file", () => reportedFiles.clear());

/**
 * Report that a manifest or a lock file of the project could not be parsed, or
 * that some of its entries are not in the shape the format defines. The scan
 * goes on with the other files, and the run is marked as degraded because the
 * BOM lacks what the file lists.
 *
 * @param {string|undefined} file File that could not be parsed. Nothing is
 *   reported when the caller read the text from somewhere else.
 * @param {string} ecosystem Ecosystem of the file
 * @param {Error|string} [error] Parse error, or what is wrong with the entries
 * @returns {void}
 */
export function reportUnparseableFile(file, ecosystem, error) {
  if (!file || reportedFiles.has(file)) {
    return;
  }
  reportedFiles.add(file);
  recordDegradation("manifest.file-unparseable", {
    ecosystem,
    impact: "components",
    path: file,
    detail:
      typeof error === "string"
        ? error
        : "The file could not be parsed, so what it lists is missing from the BOM.",
  });
  console.warn(
    `WARNING: ${file} could not be read in full, so some of what it lists is missing from the BOM.`,
  );
  if (DEBUG_MODE && error) {
    console.log(error);
  }
}

/**
 * Keep the entries of a parsed list or map that are objects, and report the
 * file when it holds any other value in their place.
 *
 * @param {unknown} entries Array or plain object of entries. Anything else
 *   other than a missing value is reported and read as empty.
 * @param {string|undefined} file File the entries were read from
 * @param {string} ecosystem Ecosystem of the file
 * @returns {Array<[string, Object]>} Key and value of each entry that is an object
 */
export function readableEntries(entries, file, ecosystem) {
  if (entries === undefined || entries === null) {
    return [];
  }
  const pairs = typeof entries === "object" ? Object.entries(entries) : [];
  const readable = pairs.filter(
    ([, value]) => value !== null && typeof value === "object",
  );
  if (typeof entries !== "object" || readable.length < pairs.length) {
    reportUnparseableFile(
      file,
      ecosystem,
      "Some entries of the file are not in the expected shape, so what they describe is missing from the BOM.",
    );
  }
  return readable;
}
