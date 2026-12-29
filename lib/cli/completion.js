/**
 * Shell completion of the arguments.
 */
import process from "node:process";

import { knownProjectTypeNames } from "../core/projectConfig.js";

/** Options whose value is a project type. */
const TYPE_OPTIONS = new Set(["-t", "--type", "--exclude-type"]);

/**
 * Offer project types after an option that takes one, and what yargs offers
 * elsewhere (option names and choices). The signature is the one yargs calls a
 * custom completion function with.
 *
 * @param {string} current Word being completed
 * @param {object} _argv Parsed arguments
 * @param {() => void} completionFilter Offer the default completions
 * @param {(completions: string[]) => void} done Offer the given completions
 */
export function completeArguments(current, _argv, completionFilter, done) {
  // The shell passes the words of the line, the one being completed last.
  if (TYPE_OPTIONS.has(process.argv.at(-2))) {
    done(
      [...knownProjectTypeNames()]
        .filter((type) => type.startsWith(current))
        .sort(),
    );
    return;
  }
  completionFilter();
}
