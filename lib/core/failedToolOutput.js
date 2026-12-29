/**
 * The output of a build tool that failed. It is long and seldom needed, so it
 * prints only when the user asks for detail; the coded message of the failure
 * says how to ask.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import { DEBUG_MODE } from "./activity.js";
import { redactPackageManagerOutput } from "./outputRedaction.js";
import { ui } from "./ui.js";

const LEVEL_VERBOSE = 2;

/**
 * Whether the output of a failed tool is printed: with `--verbose`, at debug
 * level and on a `--fail-on-error` run, where it is the last thing seen.
 *
 * @param {Object} [options] CLI options
 * @returns {boolean} True when the output is printed
 */
export function showsToolOutput(options) {
  return (
    DEBUG_MODE || ui.level >= LEVEL_VERBOSE || Boolean(options?.failOnError)
  );
}

/**
 * Print what a failed command wrote, with credentials removed. A command that
 * could not start has no output, so its error is printed instead.
 *
 * @param {Object} result Result of `safeSpawnSync`
 * @param {Object} [options] CLI options
 * @returns {void}
 */
export function printToolOutput(result, options) {
  if (!showsToolOutput(options)) {
    return;
  }
  for (const output of [result?.stdout, result?.stderr]) {
    if (output?.length) {
      console.error(redactPackageManagerOutput(output));
    }
  }
  if (!result?.stderr?.length && result?.error?.message) {
    console.error(redactPackageManagerOutput(result.error.message));
  }
}

/**
 * Print the detail of a caught error: its message when detail was asked for,
 * and the stack trace at debug level only.
 *
 * @param {Error|string} error Caught value
 * @param {Object} [options] CLI options
 * @returns {void}
 */
export function printErrorDetail(error, options) {
  if (!error || !showsToolOutput(options)) {
    return;
  }
  const text = (DEBUG_MODE && error.stack) || error.message || `${error}`;
  console.error(redactPackageManagerOutput(text));
}
