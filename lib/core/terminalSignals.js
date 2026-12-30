/**
 * The signals that end or suspend a run, for a display that has to restore the
 * terminal first.
 *
 * Node.js runs a signal listener on the event loop, and a synchronous child
 * process blocks the event loop. While a listener is registered, the signal no
 * longer has its default effect, so a listener that stays on during a build
 * holds the signal back until the build has ended.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */

import { constants } from "node:os";
import process from "node:process";

const isWindows = process.platform === "win32";
const isDeno = globalThis.Deno?.version?.deno !== undefined;

/** Ctrl-Z. Windows has no such signal. */
export const SUSPEND_SIGNAL = "SIGTSTP";

/**
 * Signals to listen for even while a child process blocks the event loop. The
 * terminal sends Ctrl-C to the child as well, which ends the wait. Deno starts
 * a child that has a time limit in a process group of its own, which Ctrl-C
 * does not reach, so there is nothing to wait for.
 */
export const INTERRUPT_SIGNALS = Object.freeze(isDeno ? [] : ["SIGINT"]);

/**
 * Signals to listen for only while the event loop runs. They can reach this
 * process alone, so that the child would go on for as long as it likes.
 */
export const PROMPT_SIGNALS = Object.freeze([
  ...(isDeno ? ["SIGINT"] : []),
  "SIGTERM",
  ...(isWindows ? ["SIGBREAK"] : ["SIGHUP", "SIGQUIT"]),
  // On Deno the call that raises a signal returns before the process stops, so
  // the display would come back too early and catch the signal again.
  ...(isWindows || isDeno ? [] : [SUSPEND_SIGNAL]),
]);

// What a program returns when Ctrl-C ended it: 128 + SIGINT by the convention
// of shells, which Java follows, and STATUS_CONTROL_C_EXIT on Windows.
const INTERRUPTED_STATUS = isWindows ? 0xc000013a : 130;

/**
 * Whether Ctrl-C ended a child process.
 *
 * @param {{signal?: string|null, status?: number|null}} [result] Result of spawnSync
 * @returns {boolean} True when the child was interrupted
 */
export function wasInterrupted(result) {
  // Some runtimes report a Windows status as a signed number.
  return (
    result?.signal === "SIGINT" || result?.status >>> 0 === INTERRUPTED_STATUS
  );
}

/**
 * Let a signal do what it does without a listener. The caller has removed its
 * own listener.
 *
 * @param {NodeJS.Signals} signal Signal to pass on
 */
export function passOnSignal(signal) {
  // The first process of a container is not ended by a signal it sends itself,
  // and Windows cannot send SIGBREAK.
  const canRaise = process.pid !== 1 && signal !== "SIGBREAK";
  if (canRaise) {
    process.kill(process.pid, signal);
  } else if (signal !== SUSPEND_SIGNAL) {
    process.exit(128 + constants.signals[signal]);
  }
}
