/**
 * Progress of the hardware collectors.
 *
 * The collector package reports a command only after it has finished, as an
 * entry of the trace it is given, and does not say which one comes next. A
 * single row therefore runs for the whole collection and names the command
 * that last answered, and each answered command is a finished step of its
 * area.
 */

import { basename } from "node:path";

import { emitProgress } from "../core/progress.js";
import { ui } from "../core/ui.js";

/**
 * Follow a collection through its trace.
 *
 * @param {Object} [controller] UI controller, the process default when omitted
 * @param {() => number} [now] Clock, injectable for tests
 * @returns {{trace: {activities: Object[]}, finish: () => void}} `trace` is
 *   handed to the collector and `finish` is called after it returns
 */
export function followCollectors(controller = ui, now = Date.now) {
  const announced = new Set();
  let answeredAt = now();
  let answered = 0;
  // A plain run prints its lines from the steps below.
  const phase =
    controller.format !== "json" && controller.interactive
      ? controller.phase("Reading the hardware", { elapsed: true })
      : undefined;

  function step(entry) {
    const area = `${entry.category || "other"}`;
    const tool = basename(`${entry.command}`);
    const id = `hbom-${area}`;
    const at = now();
    answered += 1;
    emitProgress({ type: "step.started", id, name: area, tool });
    emitProgress({
      type: "step.finished",
      id,
      name: area,
      outcome: entry.status === "completed" ? "ok" : "failed",
      elapsedMs: at - answeredAt,
    });
    answeredAt = at;
    if (phase) {
      phase.detail(
        `${answered} command${answered === 1 ? "" : "s"}, last ${tool} (${area})`,
      );
      // The collector blocks this thread until the next command returns.
      controller.flush?.();
    } else if (
      controller.plain &&
      controller.format !== "json" &&
      !announced.has(area)
    ) {
      announced.add(area);
      controller.log.info(`Read ${area}`);
    }
  }

  class Activities extends Array {
    push(...entries) {
      const length = super.push(...entries);
      for (const entry of entries) {
        if (entry?.kind === "command") {
          step(entry);
        }
      }
      return length;
    }
  }

  return {
    trace: { activities: new Activities() },
    finish() {
      phase?.dismiss();
    },
  };
}
