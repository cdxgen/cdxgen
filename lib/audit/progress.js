import process from "node:process";

import { readEnvironmentVariable } from "../core/activity.js";
import { emitProgress, onProgress } from "../core/progress.js";
import { escapeControlCharacters } from "../core/text.js";
import { createUi, ui } from "../core/ui.js";

const AUDIT_STEP = "audit";
// The id runAudit gives a round of registry or repository lookups.
const LOOKUP_STEP = "lookup";

/**
 * Build a human-readable label for an audit target.
 *
 * @param {object} target audit target
 * @returns {string} formatted target label
 */
export function formatTargetLabel(target) {
  const namespacePrefix = target?.namespace ? `${target.namespace}/` : "";
  const versionSuffix = target?.version ? `@${target.version}` : "";
  // Names come from the BOM, so control characters are written as escapes.
  return escapeControlCharacters(
    `${target?.type || "pkg"}:${namespacePrefix}${target?.name || "unknown"}${versionSuffix}`,
  );
}

/**
 * Decide if interactive progress should be shown.
 *
 * @param {object} [options] progress options
 * @returns {boolean} true when spinner-style progress is appropriate
 */
export function shouldRenderProgress(options = {}) {
  if (options.enabled === false) {
    return false;
  }
  const stream = options.stream || process.stderr;
  if (!stream?.isTTY) {
    return false;
  }
  return readEnvironmentVariable("CI") !== "true";
}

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
export function createProgressTracker(options = {}) {
  const own = options.stream
    ? createUi({
        stream: options.stream,
        interactive: shouldRenderProgress(options),
        level: 1,
      })
    : undefined;
  const controller = own || ui;
  let phase = null;
  let lookup = null;
  let startedAt = 0;
  let done = 0;
  const unsubscribe = onProgress((event) => {
    if (event.id !== LOOKUP_STEP) {
      return;
    }
    if (event.type === "step.started") {
      lookup = controller.phase(event.name);
    } else if (event.type === "step.finished") {
      lookup?.succeed();
      lookup = null;
    }
  });

  const say = (message) => {
    if (controller.level >= 1) {
      controller.log.info(message);
    }
  };

  function finishAudit(outcome, note) {
    emitProgress({
      type: "step.finished",
      id: AUDIT_STEP,
      name: "Auditing packages",
      outcome,
      components: done,
      elapsedMs: Date.now() - startedAt,
    });
    if (outcome === "failed") {
      phase?.fail(note);
    } else {
      phase?.succeed(note);
    }
    phase = null;
  }

  return {
    onProgress(event) {
      const total = event?.total || event?.summary?.totalTargets || 0;
      if (event?.type === "run:info") {
        say(event.message);
        return;
      }
      if (event?.type === "run:start") {
        startedAt = Date.now();
        done = 0;
        // The announcement is a log line in every mode; the phase carries the
        // per-target detail, which only a live region can show.
        say(`Preparing predictive audit for ${total} package(s)...`);
        emitProgress({
          type: "scan.planned",
          total,
          steps: [{ id: AUDIT_STEP, name: "Auditing packages" }],
        });
        emitProgress({
          type: "step.started",
          id: AUDIT_STEP,
          name: "Auditing packages",
        });
        phase = controller.phase(`Auditing ${total} package(s)`);
        return;
      }
      if (event?.type === "target:start") {
        phase?.detail(
          `[${event.index}/${event.total}] ${event.label}: resolving source`,
        );
        return;
      }
      if (event?.type === "target:stage") {
        phase?.detail(
          `[${event.index}/${event.total}] ${event.label}: ${event.stage}`,
        );
        return;
      }
      if (event?.type === "target:finish") {
        const severity = event?.result?.assessment?.severity || "none";
        const audited = event?.result?.status === "audited";
        const status = audited
          ? severity.toUpperCase()
          : event?.result?.status?.toUpperCase() || "DONE";
        done = event.index;
        phase?.progress(event.index, event.total);
        emitProgress({
          type: "step.updated",
          id: AUDIT_STEP,
          done: event.index,
          total: event.total,
          unit: "packages",
        });
        const quiet = audited && severity === "none";
        if (!controller.interactive || controller.level > 1 || !quiet) {
          say(`[${event.index}/${event.total}] done ${event.label}: ${status}`);
        }
        return;
      }
      if (event?.type === "run:finish") {
        const summary = event.summary || {};
        done = summary.scannedTargets || 0;
        // Commit the phase first so the run summary is the last line standing.
        finishAudit("ok", `${done} audited`);
        // On a terminal the verdict that follows has the same figures.
        if (!controller.interactive) {
          say(
            `Completed predictive audit: ${done}/${summary.totalTargets || 0} scanned, ${summary.erroredTargets || 0} errored, ${summary.skippedTargets || 0} skipped.`,
          );
        }
      }
    },
    stop() {
      unsubscribe();
      lookup?.fail("interrupted");
      lookup = null;
      if (phase) {
        finishAudit("failed", "interrupted");
      }
      own?.stop();
    },
  };
}
