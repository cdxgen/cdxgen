/**
 * The start and the end of a command, shared by every command of the package:
 * how it sets up its console, and how it reports its result.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import process from "node:process";

import {
  renderPlainSummary,
  renderRunSummary,
  summaryRecord,
} from "./runSummary.js";
import { installConsoleShim, restoreConsole, ui } from "./ui.js";

const LEVEL_NORMAL = 1;
const LEVEL_VERBOSE = 2;
const COLOR_BY_FLAG = { always: true, never: false };

/**
 * Set up the console of a command from its parsed options. The environment
 * variables win over the options, and a missing option leaves the default.
 *
 * @param {Object} [args] Parsed options
 * @param {boolean} [args.quiet] Errors only
 * @param {number|boolean} [args.verbose] Once for more detail, twice for debug output
 * @param {boolean} [args.progress] False for no animation
 * @param {boolean} [args.plain] One line per event and nothing redrawn
 * @param {("always"|"never"|"auto")} [args.color] When to use colour
 * @param {("text"|"json")} [args.logFormat] Format of the diagnostic log
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {Object} The controller
 */
export function setupCommandUi(args = {}, controller = ui) {
  let level;
  if (args.quiet) {
    level = 0;
  } else if (Number(args.verbose) >= 2) {
    level = 3;
  } else if (Number(args.verbose) >= 1) {
    level = LEVEL_VERBOSE;
  }
  controller.configure({
    level,
    format: args.logFormat,
    noProgress: args.progress === false,
    plain: args.plain,
    color: COLOR_BY_FLAG[args.color],
  });
  installConsoleShim(controller);
  // Output written while the process ends uses the real streams.
  process.once("exit", restoreConsole);
  return controller;
}

/**
 * Report the result of a command as its last lines on the diagnostic stream:
 * drawn on a terminal, plain lines elsewhere, one `run.summary` record in the
 * JSON log, and nothing in quiet mode.
 *
 * @param {Object} facts What happened, as `renderRunSummary` describes it
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {void}
 */
export function reportRun(facts, controller = ui) {
  if (controller.level < LEVEL_NORMAL) {
    return;
  }
  if (controller.format === "json") {
    const record = summaryRecord(facts);
    controller.writeRecord("info", record.headline, {
      event: "run.summary",
      ...record,
    });
    return;
  }
  const lines = controller.interactive
    ? [
        "",
        ...renderRunSummary(facts, {
          theme: controller.theme,
          columns: controller.columns(),
          features: controller.features,
          cwd: process.cwd(),
          verbose: controller.level >= LEVEL_VERBOSE,
        }),
      ]
    : renderPlainSummary(facts);
  controller.print(lines.join("\n"));
}
