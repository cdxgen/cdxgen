/**
 * The steps of an evidence analysis, reported as shared progress events.
 *
 * Only a run that asks for them with `options.reportSteps` reports them, as
 * evinse does. The evidence phase of a BOM run has steps of its own.
 */

import { emitProgress } from "../core/progress.js";

/**
 * Run one step of an evidence analysis and report its start and its end.
 *
 * @param {Object} options Options of the analysis
 * @param {Object} step
 * @param {string} step.id Identifier of the step
 * @param {string} step.name Display name, naming the tool that runs
 * @param {(result: any) => ("ok"|"empty"|"failed")} [step.outcome] Judge the result
 * @param {() => any} fn Work of the step
 * @returns {Promise<any>} Result of `fn`
 */
export async function evidenceStep(options, { id, name, outcome }, fn) {
  if (!options?.reportSteps) {
    return fn();
  }
  const startedAt = Date.now();
  const finished = (result, reason) =>
    emitProgress({
      type: "step.finished",
      id,
      name,
      outcome: result,
      elapsedMs: Date.now() - startedAt,
      reason,
    });
  emitProgress({ type: "step.started", id, name });
  try {
    const value = await fn();
    finished(outcome ? outcome(value) : "ok");
    return value;
  } catch (error) {
    finished("failed", error?.message);
    throw error;
  }
}
