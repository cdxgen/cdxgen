/**
 * What an evidence analysis achieved: how many components have evidence of
 * where the code uses them, and why when none has.
 */

import { statSync } from "node:fs";

import { safeExistsSync } from "../core/fs.js";

// A slices file this small holds an empty list or object and nothing else.
const EMPTY_SLICES_BYTES = 64;

/**
 * Count the packages of a BOM that have evidence of use: occurrences or a call
 * stack. Cryptographic assets are not packages and are left out.
 *
 * @param {Object} bomJson BOM in the 1.x shape
 * @returns {{total: number, withEvidence: number}} Counts
 */
export function countEvidence(bomJson) {
  let total = 0;
  let withEvidence = 0;
  for (const component of bomJson?.components || []) {
    if (component.type === "cryptographic-asset") {
      continue;
    }
    total += 1;
    const evidence = component.evidence;
    if (
      evidence?.occurrences?.length ||
      evidence?.callstack?.frames?.length ||
      evidence?.callstack?.length
    ) {
      withEvidence += 1;
    }
  }
  return { total, withEvidence };
}

function slicesAreEmpty(sliceArtefacts) {
  const files = [
    sliceArtefacts?.usagesSlicesFile,
    sliceArtefacts?.dataFlowSlicesFile,
    sliceArtefacts?.reachablesSlicesFile,
  ].filter((file) => file && safeExistsSync(file));
  return (
    files.length > 0 &&
    files.every((file) => statSync(file).size <= EMPTY_SLICES_BYTES)
  );
}

function noEvidenceReason(sliceArtefacts, { total, tool }) {
  if (total === 0) {
    return "the input BOM lists no component";
  }
  if (slicesAreEmpty(sliceArtefacts)) {
    return `the result of ${tool} is empty`;
  }
  return `nothing ${tool} reported matches a component of the BOM`;
}

/**
 * The facts of the closing summary of an evidence analysis.
 *
 * @param {Object} run
 * @param {Object} run.bomJson Enriched BOM in the 1.x shape
 * @param {Object} run.sliceArtefacts Result of `analyzeProject`
 * @param {string} run.tool Name of the analysis tool
 * @param {number} run.toolMs Time the tool ran
 * @param {number} run.elapsedMs Time of the whole run
 * @param {string} run.output Path of the enriched BOM
 * @returns {Object} Facts for `reportRun`
 */
export function evidenceFacts({
  bomJson,
  sliceArtefacts,
  tool,
  toolMs,
  elapsedMs,
  output,
}) {
  const { total, withEvidence } = countEvidence(bomJson);
  const failures = sliceArtefacts?.atomFailures || {};
  const failed = Object.keys(failures).join(", ");
  const without = Object.values(failures).includes("no-evidence");
  const share = total ? Math.round((withEvidence / total) * 100) : 0;
  const components = total === 1 ? "component" : "components";
  const took = `${tool} ran for ${(toolMs / 1000).toFixed(1)}s`;
  const gaps = [];
  let outcome = "ok";
  let headline = `Evidence of use for ${withEvidence} of ${total} ${components} (${share}%), ${took}`;
  let reason;
  if (failed) {
    reason = without
      ? `${tool} failed to analyse the sources for ${failed}`
      : `${tool} failed for ${failed}, and slices of an earlier run were used`;
    outcome = withEvidence ? "partial" : "failed";
    if (withEvidence) {
      gaps.push(reason);
    } else {
      headline = `No evidence of use: ${reason}`;
    }
  } else if (withEvidence === 0) {
    reason = noEvidenceReason(sliceArtefacts, { total, tool });
    outcome = "empty";
    headline = `No evidence of use for ${total} ${components}: ${reason}`;
  }
  return {
    command: "evinse",
    outcome,
    headline,
    reason,
    figures: withEvidence
      ? [
          { label: "with evidence", value: withEvidence },
          { label: "without evidence", value: total - withEvidence },
        ]
      : [],
    unit: "components",
    elapsedMs,
    gaps,
    outputs: output ? [{ label: "BOM", path: output }] : [],
  };
}
