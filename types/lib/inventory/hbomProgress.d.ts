/**
 * Progress of the hardware collectors.
 *
 * The collector package reports a command only after it has finished, as an
 * entry of the trace it is given, and does not say which one comes next. A
 * single row therefore runs for the whole collection and names the command
 * that last answered, and each answered command is a finished step of its
 * area.
 */
/**
 * Follow a collection through its trace.
 *
 * @param {Object} [controller] UI controller, the process default when omitted
 * @param {() => number} [now] Clock, injectable for tests
 * @returns {{trace: {activities: Object[]}, finish: () => void}} `trace` is
 *   handed to the collector and `finish` is called after it returns
 */
export declare function followCollectors(controller?: Object, now?: () => number): {
    trace: {
        activities: Object[];
    };
    finish: () => void;
};
//# sourceMappingURL=hbomProgress.d.ts.map