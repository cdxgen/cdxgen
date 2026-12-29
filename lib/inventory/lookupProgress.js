/**
 * How many registry lookups are done and still to do. Batches that run at the
 * same time share one row.
 */

import { formatCount } from "../core/theme.js";
import { startWait } from "./waitProgress.js";

// A handful of lookups is over before a row could be read.
const MIN_LOOKUPS = 5;

let current = null;

function show() {
  const { wait, done, total } = current;
  wait?.update({
    done,
    total,
    unit: "lookups",
    countText: `${formatCount(done)} of ${formatCount(total)}`,
  });
}

/**
 * Count a batch of lookups.
 *
 * @param {number} count Lookups in the batch
 * @param {Object} [options] Forwarded to `startWait`
 * @returns {{done: (count?: number) => void, close: () => void}} `done` counts
 *   answered lookups, `close` ends the batch and counts what is left of it
 */
export function trackLookups(count, options = {}) {
  current ??= { wait: undefined, done: 0, total: 0, batches: 0 };
  const run = current;
  run.total += count;
  run.batches += 1;
  if (run.total >= MIN_LOOKUPS) {
    run.wait ??= startWait({
      id: "registry-lookups",
      label: "Looking up package metadata",
      hint: "Still looking up packages. Licence lookups are part of these; leave FETCH_LICENSE unset to skip them.",
      ...options,
    });
    show();
  }
  let left = count;
  let open = true;
  const done = (answered = 1) => {
    const counted = Math.min(answered, left);
    left -= counted;
    run.done += counted;
    show();
  };
  return {
    done,
    close() {
      if (!open) {
        return;
      }
      open = false;
      done(left);
      run.batches -= 1;
      if (run.batches === 0) {
        run.wait?.finish();
        if (current === run) {
          current = null;
        }
      }
    },
  };
}
