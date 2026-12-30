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
/** Ctrl-Z. Windows has no such signal. */
export declare const SUSPEND_SIGNAL = "SIGTSTP";
/**
 * Signals to listen for even while a child process blocks the event loop. The
 * terminal sends Ctrl-C to the child as well, which ends the wait. Deno starts
 * a child that has a time limit in a process group of its own, which Ctrl-C
 * does not reach, so there is nothing to wait for.
 */
export declare const INTERRUPT_SIGNALS: readonly string[];
/**
 * Signals to listen for only while the event loop runs. They can reach this
 * process alone, so that the child would go on for as long as it likes.
 */
export declare const PROMPT_SIGNALS: readonly string[];
/**
 * Whether Ctrl-C ended a child process.
 *
 * @param {{signal?: string|null, status?: number|null}} [result] Result of spawnSync
 * @returns {boolean} True when the child was interrupted
 */
export declare function wasInterrupted(result?: {
    signal?: string | null;
    status?: number | null;
}): boolean;
/**
 * Let a signal do what it does without a listener. The caller has removed its
 * own listener.
 *
 * @param {NodeJS.Signals} signal Signal to pass on
 */
export declare function passOnSignal(signal: NodeJS.Signals): void;
//# sourceMappingURL=terminalSignals.d.ts.map