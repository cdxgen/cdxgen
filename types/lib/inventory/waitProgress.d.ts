/**
 * Progress for one long wait: a download, a batch of lookups or a single slow
 * program. A wait is a row in the live region and a stream of `step.updated`
 * events, both limited however often the caller reports.
 */
/** Milliseconds between two updates of a row: at most ten a second. */
export declare const UPDATE_INTERVAL_MS = 100;
/** Milliseconds between two `step.updated` events of one wait. */
export declare const EVENT_INTERVAL_MS = 1000;
/** How long a wait runs before its hint is shown. */
export declare const HINT_AFTER_MS = 30000;
/**
 * A byte count in the unit that keeps it short, such as `12.3 MB`.
 *
 * @param {number} bytes Number of bytes
 * @returns {string} Size
 */
export declare function formatBytes(bytes: number): string;
/**
 * Start a wait.
 *
 * @param {Object} wait Description
 * @param {string} wait.id Identifier of the `step.updated` events
 * @param {string} wait.label Text of the row
 * @param {string} [wait.hint] How to skip or limit the wait, shown once after `hintAfterMs`
 * @param {number} [wait.hintAfterMs] When to show the hint
 * @param {boolean} [wait.elapsed] Show the time the wait has run
 * @param {boolean} [wait.always] Keep the row without a terminal too, for a
 *   phase that already prints its outcome there
 * @param {Object} [wait.controller] UI controller, the process default when omitted
 * @param {() => number} [wait.now] Clock, injectable for tests
 * @returns {{update: (state: Object) => void, finish: (summary?: string) => void}} Handle
 */
export declare function startWait({ id, label, hint, hintAfterMs, elapsed, always, controller, now, }: {
    id: string;
    label: string;
    hint?: string;
    hintAfterMs?: number;
    elapsed?: boolean;
    always?: boolean;
    controller?: Object;
    now?: () => number;
}): {
    update: (state: Object) => void;
    finish: (summary?: string) => void;
};
//# sourceMappingURL=waitProgress.d.ts.map