/**
 * Scan progress events.
 *
 * One small set of events describes a run: what was planned, which step is
 * running, what each step found, the notes recorded on the way and the BOM that
 * was written. The terminal, `--log-format json` and library callers all read
 * these events. They are documented in docs/PROGRESS_EVENTS.md.
 *
 * Every field is allow-listed, sanitised and bounded before a listener sees it.
 *
 * Layer 0: imports nothing outside `lib/core`.
 */
/**
 * Receive every event of this process from now on.
 *
 * A listener that throws, or returns a rejected promise, never fails a scan.
 *
 * @param {(event: Object) => void} listener Called synchronously with each event
 * @returns {() => void} Removes the listener
 */
export declare function onProgress(listener: (event: Object) => void): () => void;
/**
 * Publish one event. Unknown types, and events without their required fields,
 * are dropped.
 *
 * @param {Object} event Event with a `type` and the fields of that type
 * @returns {Object|null} The event the listeners received, or null when dropped
 */
export declare function emitProgress(event: Object): Object | null;
/**
 * The finished steps of this run, with the components and time of every path
 * added up under one step id.
 *
 * @returns {{id: string, name: string, components: number, elapsedMs: number, failed: boolean}[]} One entry per step id, in the order first finished
 */
export declare function getStepTotals(): {
    id: string;
    name: string;
    components: number;
    elapsedMs: number;
    failed: boolean;
}[];
/**
 * Forget the steps of the previous run. Listeners stay subscribed.
 *
 * @returns {void}
 */
export declare function resetProgress(): void;
/**
 * Run one step of a scan and report its start and its end. The step is failed
 * when `fn` throws, when an error note for this ecosystem was recorded while
 * it ran, or when `failure` names a reason. It is empty when it counted no components.
 *
 * @param {Object} step Step description
 * @param {string} step.id Stable identifier, such as `js`
 * @param {string} [step.name] Display name
 * @param {string} [step.subject] Path being scanned
 * @param {(result: any) => number} [step.count] Number of components in the result of `fn`
 * @param {() => (string|undefined)} [step.failure] Read after `fn`; a reason it returns fails the step
 * @param {() => any} fn The work of the step
 * @returns {Promise<any>} The result of `fn`
 */
export declare function withStep({ id, name, subject, count: counter, failure: reported }: {
    id: string;
    name?: string;
    subject?: string;
    count?: (result: any) => number;
    failure?: () => (string | undefined);
}, fn: () => any): Promise<any>;
/**
 * The name of a running build tool, for example "gradle dependencies": the
 * executable and the first argument that is a known subcommand.
 *
 * @param {string} command Executable name or path
 * @param {string[]} [args] Arguments
 * @returns {string} Display name, empty when there is no command
 */
export declare function toolDisplayName(command: string, args?: string[]): string;
/**
 * A short readable sentence for an event, used as the `msg` of its log record.
 *
 * @param {Object} event Event from {@link emitProgress}
 * @returns {string} Sentence
 */
export declare function describeEvent(event: Object): string;
/**
 * Write an event as one NDJSON record when the log format is JSON. Under
 * `--quiet` only error notes are written.
 *
 * @param {Object} event Event from {@link emitProgress}
 * @param {Object} [controller] UI controller, the process default when omitted
 * @returns {void}
 */
export declare function writeEventRecord(event: Object, controller?: Object): void;
//# sourceMappingURL=progress.d.ts.map