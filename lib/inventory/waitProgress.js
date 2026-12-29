/**
 * Progress for one long wait: a download, a batch of lookups or a single slow
 * program. A wait is a row in the live region and a stream of `step.updated`
 * events, both limited however often the caller reports.
 */

import { emitProgress } from "../core/progress.js";
import { ui } from "../core/ui.js";

/** Milliseconds between two updates of a row: at most ten a second. */
export const UPDATE_INTERVAL_MS = 100;
/** Milliseconds between two `step.updated` events of one wait. */
export const EVENT_INTERVAL_MS = 1000;
/** How long a wait runs before its hint is shown. */
export const HINT_AFTER_MS = 30_000;

const SIZE_UNITS = ["B", "kB", "MB", "GB", "TB"];

/**
 * A byte count in the unit that keeps it short, such as `12.3 MB`.
 *
 * @param {number} bytes Number of bytes
 * @returns {string} Size
 */
export function formatBytes(bytes) {
  let value = Math.max(0, Number(bytes) || 0);
  let unit = 0;
  while (value >= 1000 && unit < SIZE_UNITS.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = unit === 0 || value >= 100 ? 0 : 1;
  return `${value.toFixed(digits)} ${SIZE_UNITS[unit]}`;
}

// Without a terminal nothing is added to the lines a run prints today.
function drawsRows(controller) {
  return (
    controller.format !== "json" && (controller.interactive || controller.plain)
  );
}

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
export function startWait({
  id,
  label,
  hint,
  hintAfterMs = HINT_AFTER_MS,
  elapsed = true,
  always = false,
  controller = ui,
  now = Date.now,
}) {
  const rows = always || drawsRows(controller);
  const phase = rows
    ? controller.phase(label, {
        elapsed,
        hint: hint ? { afterMs: hintAfterMs, text: hint } : undefined,
      })
    : undefined;
  let pending = null;
  let timer = null;
  let drawnAt = Number.NEGATIVE_INFINITY;
  let sentAt = Number.NEGATIVE_INFINITY;
  let unsent = null;
  let done = false;
  // A plain run redraws nothing, so its hint is a line of its own.
  const hintTimer =
    hint && phase && controller.plain
      ? setTimeout(() => controller.log.info(hint), hintAfterMs)
      : undefined;
  hintTimer?.unref?.();

  function send() {
    if (unsent) {
      emitProgress({ type: "step.updated", id, ...unsent });
      unsent = null;
      sentAt = now();
    }
  }

  function draw() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (!pending) {
      return;
    }
    const state = pending;
    pending = null;
    drawnAt = now();
    if (state.total > 0 || state.countText) {
      phase?.progress(state.done, state.total, state.countText);
    }
    if (state.detail !== undefined) {
      phase?.detail(state.detail);
    }
  }

  return {
    update(state) {
      if (done) {
        return;
      }
      pending = { ...pending, ...state };
      const { countText: _countText, ...event } = state;
      unsent = { ...unsent, ...event };
      if (now() - sentAt >= EVENT_INTERVAL_MS) {
        send();
      }
      const wait = drawnAt + UPDATE_INTERVAL_MS - now();
      if (wait <= 0) {
        draw();
      } else if (!timer && phase) {
        timer = setTimeout(draw, wait);
        timer.unref?.();
      }
    },
    finish(summary) {
      if (done) {
        return;
      }
      done = true;
      clearTimeout(hintTimer);
      send();
      draw();
      if (summary !== undefined) {
        phase?.succeed(summary);
      } else if (always) {
        phase?.succeed();
      } else {
        phase?.dismiss();
      }
    },
  };
}
