/**
 * How many registry lookups are done and still to do. Batches that run at the
 * same time share one row.
 */
/**
 * Count a batch of lookups.
 *
 * @param {number} count Lookups in the batch
 * @param {Object} [options] Forwarded to `startWait`
 * @returns {{done: (count?: number) => void, close: () => void}} `done` counts
 *   answered lookups, `close` ends the batch and counts what is left of it
 */
export declare function trackLookups(count: number, options?: Object): {
    done: (count?: number) => void;
    close: () => void;
};
//# sourceMappingURL=lookupProgress.d.ts.map