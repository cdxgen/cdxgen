/**
 * Drawing of the live region, shared by the main thread and a worker thread.
 *
 * A timer on the main thread cannot fire while a synchronous child process
 * runs, so a worker animates the region meanwhile. Both sides build frames
 * with the functions here, and a word of shared memory says which of the two
 * may write:
 *
 * - The main thread owns the terminal at start. It writes only while it holds
 *   the word as MAIN_BUSY, and posts every state of the region to the worker.
 * - The worker takes ownership on a timer tick once it runs. A worker that
 *   fails to start never does, and the main thread simply keeps drawing.
 * - While the worker owns the terminal, the main thread posts its permanent
 *   lines and waits for the worker to acknowledge each one.
 * - The main thread takes ownership back with {@link reclaim}, which raises the
 *   epoch. The worker only writes for a state or line of the current epoch, so
 *   nothing queued before can be drawn afterwards. The next posted state
 *   carries the new epoch and hands the terminal to the worker again.
 *
 * The height of the region on screen is in the shared memory too, so either
 * side can redraw or clear what the other drew.
 *
 * Layer 0: imports nothing outside `lib/core`. In the worker it must stay free
 * of modules that open log files.
 */
/** Milliseconds between two frames. */
export declare const REFRESH_MS = 80;
/** Indices into the shared control words. */
export declare const CONTROL: Readonly<{
    owner: 0;
    epoch: 1;
    height: 2;
    ack: 3;
    tab: 4;
    broken: 5;
    size: 6;
}>;
/**
 * Take the terminal for one write from the main thread.
 *
 * @param {Int32Array} control Shared control words
 * @returns {boolean} False while the worker owns the terminal
 */
export declare function acquireMain(control: Int32Array): boolean;
/**
 * End a write started with {@link acquireMain}.
 *
 * @param {Int32Array} control Shared control words
 */
export declare function releaseMain(control: Int32Array): void;
/**
 * Take the terminal back from the worker, waiting for a write in progress. A
 * worker that does not finish in time loses it regardless.
 *
 * @param {Int32Array} control Shared control words
 */
export declare function reclaim(control: Int32Array): void;
/**
 * Wait until the worker has written the line with a sequence number.
 *
 * @param {Int32Array} control Shared control words
 * @param {number} seq Sequence number of the line
 * @returns {boolean} False when the worker gave up or did not answer in time
 */
export declare function awaitAck(control: Int32Array, seq: number): boolean;
/**
 * The lines of the live region. They never exceed the height or width of the
 * terminal: a region that scrolls or wraps cannot be rewound.
 *
 * @param {object} state Region snapshot: phases, board, columns, rows, theme inputs
 * @param {number} now Current timestamp
 * @returns {string[]} Lines
 */
export declare function buildFrame(state: object, now: number): string[];
/**
 * One write that replaces the region on screen: rewind over it, print a
 * permanent line if there is one, and draw the new frame.
 *
 * @param {object} state Region snapshot
 * @param {object} options Inputs
 * @param {number} options.height Lines of the region on screen
 * @param {string} [options.line] Permanent line to print above the region
 * @param {number} options.now Current timestamp
 * @returns {{text: string, height: number, tab: boolean}} Bytes to write, the new height, and whether tab progress was set
 */
export declare function composeWrite(state: object, { height, line, now }: {
    height: number;
    line?: string;
    now: number;
}): {
    text: string;
    height: number;
    tab: boolean;
};
//# sourceMappingURL=uiWorker.d.ts.map