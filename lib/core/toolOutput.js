/**
 * The output of an external tool that failed. The coded message of a failure
 * is always reported; the text of the tool is printed only when the reader
 * asked for detail.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import { DEBUG_MODE } from "./activity.js";
import { redactPackageManagerOutput } from "./outputRedaction.js";
import { ui } from "./ui.js";

const VERBOSE_LEVEL = 2;

/**
 * Whether the output of a failed tool is printed: in debug mode, with
 * `--verbose`, and in a `--fail-on-error` run, which ends at the failure.
 *
 * @param {Object} [options] CLI options
 * @returns {boolean} True when the output is wanted
 */
export function wantsToolOutput(options) {
  return DEBUG_MODE || ui.level >= VERBOSE_LEVEL || !!options?.failOnError;
}

/**
 * Print the redacted output of a failed tool, when it is wanted.
 *
 * @param {Object|undefined} options CLI options
 * @param {...*} chunks Standard output, standard error or an error; empty ones
 *   are left out
 * @returns {void}
 */
export function printToolOutput(options, ...chunks) {
  if (!wantsToolOutput(options)) {
    return;
  }
  for (const chunk of chunks) {
    const text = chunk ? `${redactPackageManagerOutput(chunk) ?? ""}` : "";
    if (text.trim()) {
      ui.log.info(text.trimEnd());
    }
  }
}

/**
 * Print the detail of a caught error when it is wanted: its message, and the
 * stack trace in debug mode only.
 *
 * @param {Error|string} error Caught value
 * @param {Object} [options] CLI options
 * @returns {void}
 */
export function printErrorDetail(error, options) {
  if (error) {
    printToolOutput(
      options,
      (DEBUG_MODE && error.stack) || error.message || error,
    );
  }
}
