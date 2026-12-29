/**
 * Build a human-readable label for an audit target.
 *
 * @param {object} target audit target
 * @returns {string} formatted target label
 */
export declare function formatTargetLabel(target: object): string;
/**
 * Decide if interactive progress should be shown.
 *
 * @param {object} [options] progress options
 * @returns {boolean} true when spinner-style progress is appropriate
 */
export declare function shouldRenderProgress(options?: object): boolean;
/**
 * Turn the events of an audit into shared progress events and into the region
 * and lines of the shared console.
 *
 * Progress is written to the diagnostic stream, so reports on standard output
 * stay clean. A terminal shows one phase with a bar over the packages, and a
 * line for each package with a finding or an error; elsewhere every package
 * gets one plain line.
 *
 * @param {object} [options] progress options
 * @param {object} [options.stream] Stream of a console of its own, instead of the shared one
 * @param {boolean} [options.enabled] False for no animation
 * @returns {{ onProgress: Function, stop: Function }} progress controller
 */
export declare function createProgressTracker(options?: {
    stream?: object;
    enabled?: boolean;
}): {
    onProgress: Function;
    stop: Function;
};
//# sourceMappingURL=progress.d.ts.map