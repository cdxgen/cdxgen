/**
 * Optional terminal escape sequences (tab progress, hyperlinks, synchronized
 * output) and the point at which a child process takes over the terminal.
 *
 * A sequence is sent only to a terminal whose own documentation says it
 * understands it; an unknown terminal receives none. The table in
 * docs/ADVANCED.md cites those documents.
 *
 * Layer 0 leaf: imports nothing, so that the drawing worker and the process
 * spawning code can both load it.
 */
/** Environment variables {@link detectTerminalFeatures} looks at. */
export declare const TERMINAL_FEATURE_VARIABLES: readonly string[];
/**
 * Decide which sequences the terminal behind a stream understands.
 *
 * Everything is off without a terminal, inside tmux or screen (they do not pass
 * these sequences through by default), and when CDXGEN_TERMINAL_FEATURES is
 * `false` or `0`.
 *
 * @param {object} [options] Inputs
 * @param {Record<string, string|undefined>} [options.env] The variables listed in {@link TERMINAL_FEATURE_VARIABLES}
 * @param {{isTTY?: boolean}} [options.stream] Stream that would receive the sequences
 * @returns {{tabProgress: boolean, links: boolean, syncOutput: boolean}} Features
 */
export declare function detectTerminalFeatures({ env, stream }?: {
    env?: Record<string, string | undefined>;
    stream?: {
        isTTY?: boolean;
    };
}): {
    tabProgress: boolean;
    links: boolean;
    syncOutput: boolean;
};
/**
 * Turn text into a hyperlink. Only call this with addresses cdxgen made itself
 * (a file it wrote, a documentation page), never with text from a scanned
 * project. Addresses other than `file:`, `http:` and `https:`, or with
 * credentials, are not linked.
 *
 * @param {{links: boolean}} features Terminal features
 * @param {string} url Absolute URL
 * @param {string} text Text to show
 * @returns {string} The linked text, or the text alone
 */
export declare function link(features: {
    links: boolean;
}, url: string, text: string): string;
/**
 * Sanitize a line while keeping the hyperlinks made by {@link link} in this
 * process. Any other OSC sequence is left to the sanitizer.
 *
 * @param {string} text Line, possibly holding links
 * @param {(value: string) => string} sanitize Sanitizer for the rest
 * @returns {string} Sanitized line
 */
export declare function sanitizeKeepingLinks(text: string, sanitize: (value: string) => string): string;
/**
 * The OSC 9;4 sequence that shows progress on the tab or taskbar.
 *
 * @param {{tabProgress: boolean}} features Terminal features
 * @param {"none"|"normal"|"error"|"indeterminate"} state State; "none" clears
 * @param {number} [percent] Percentage for "normal" and "error"
 * @returns {string} Sequence, or "" when off
 */
export declare function tabProgress(features: {
    tabProgress: boolean;
}, state: "none" | "normal" | "error" | "indeterminate", percent?: number): string;
/**
 * Start of a synchronized update (DEC private mode 2026).
 *
 * @param {{syncOutput: boolean}} features Terminal features
 * @returns {string} Sequence, or "" when off
 */
export declare function beginSync(features: {
    syncOutput: boolean;
}): string;
/**
 * End of a synchronized update.
 *
 * @param {{syncOutput: boolean}} features Terminal features
 * @returns {string} Sequence, or "" when off
 */
export declare function endSync(features: {
    syncOutput: boolean;
}): string;
/**
 * Be told about each synchronous child process before it starts.
 *
 * @param {(sharesTerminal: boolean, child?: {command: string, args?: string[]}) => (void|((result?: {status?: number|null, signal?: string|null}) => void))} listener Receives true when the child writes to the terminal itself, and what is started; a returned function runs after the child and receives the result of spawnSync, or undefined when that threw
 * @param {Object} [placement] Where the listener goes
 * @param {boolean} [placement.first] Tell this listener before those already there, so that what it reports is known to them
 * @returns {() => void} Removes the listener
 */
export declare function onChildProcess(listener: (sharesTerminal: boolean, child?: {
    command: string;
    args?: string[];
}) => (void | ((result?: {
    status?: number | null;
    signal?: string | null;
}) => void)), { first }?: {
    first?: boolean;
}): () => void;
/**
 * Whether spawn options hand the child cdxgen's stdout or stderr.
 *
 * @param {{stdio?: unknown}} [options] spawnSync options
 * @returns {boolean} True when the child writes to the terminal itself
 */
export declare function sharesTerminal(options?: {
    stdio?: unknown;
}): boolean;
/**
 * Run a blocking child process, telling the listeners before and after.
 *
 * @template T
 * @param {{stdio?: unknown}} options spawnSync options
 * @param {() => T} run Starts the child and returns when it has ended
 * @param {{command: string, args?: string[]}} [child] What is started
 * @returns {T} Result of `run`
 */
export declare function runChildProcess<T>(options: {
    stdio?: unknown;
}, run: () => T, child?: {
    command: string;
    args?: string[];
}): T;
//# sourceMappingURL=terminalFeatures.d.ts.map