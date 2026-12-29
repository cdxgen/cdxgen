/**
 * The verdict of a cdx-audit report and the findings behind it, grouped by
 * rule, for the terminal. Reports for machines and files are rendered by
 * `reporters.js` and are not affected.
 */

import {
  groupFindings,
  renderJudgement,
  severityFigures,
  verdictLine,
} from "../validator/reporters/verdict.js";
import { severityMeetsThreshold } from "./scoring.js";

const LICENSE_SEVERITY = { error: "high", warning: "medium" };

function targetName(result) {
  if (result?.grouping?.label) {
    return result.grouping.label;
  }
  const target = result?.target;
  return target?.purl || target?.name || result?.source || "BOM";
}

// One entry per finding of a direct audit, and one per target of a predictive
// audit, which the exit status judges by the severity of the target.
function auditedItems(report, minSeverity) {
  const items = [];
  if (report?.auditMode === "direct") {
    for (const result of report.results || []) {
      for (const finding of result.findings || []) {
        items.push({
          rule: finding.ruleId,
          severity: finding.severity || "low",
          message: finding.name || finding.message,
          names: [
            finding.location?.purl ||
              finding.location?.bomRef ||
              finding.location?.file,
          ],
        });
      }
    }
  } else {
    const results = report?.groupedResults?.length
      ? report.groupedResults
      : report?.results || [];
    for (const result of results) {
      const severity = result?.assessment?.severity || "none";
      if (result?.error || severity === "none") {
        continue;
      }
      const finding = result.findings?.[0];
      items.push({
        rule: finding?.ruleId || "assessment",
        severity,
        message: finding?.message || result.assessment?.reasons?.[0],
        names: [targetName(result)],
      });
    }
  }
  for (const violation of report?.licenseViolations || []) {
    items.push({
      rule: `license-${violation.alert}`,
      severity: LICENSE_SEVERITY[violation.alert] || "info",
      message: "License policy violation",
      names: [violation.ref],
    });
  }
  return items.filter((item) =>
    severityMeetsThreshold(item.severity, minSeverity),
  );
}

function plural(count, word) {
  return `${count} ${count === 1 ? word : `${word}s`}`;
}

/**
 * Judge an audit report in words.
 *
 * @param {Object} report Aggregate report of `runAudit`
 * @param {Object} options
 * @param {number} options.exitCode Exit status the report leads to
 * @param {string} [options.failSeverity="high"] Threshold of a failure
 * @param {string} [options.minSeverity="low"] Lowest severity shown
 * @returns {{verdict: {ok: boolean, text: string, reason: string}, outcome: "ok"|"partial"|"failed", items: Object[], figures: {label: string, value: number}[], facts: string[], unit: string}}
 *   Verdict, what it rests on, and the figures of the severity bar
 */
export function judgeAuditReport(
  report,
  { exitCode, failSeverity = "high", minSeverity = "low" },
) {
  const direct = report?.auditMode === "direct";
  const summary = report?.summary || {};
  const items = auditedItems(report, minSeverity);
  const groups = groupFindings(items);
  const unit = direct ? "findings" : "packages";
  const errored = summary.erroredTargets || 0;
  const skipped = summary.skippedTargets || 0;
  const facts = [];
  if (direct) {
    facts.push(
      `${plural(summary.inputBomCount || 0, "BOM")} audited, ${plural(summary.totalFindings || 0, "finding")}`,
    );
  } else {
    facts.push(
      `${plural(summary.totalTargets || 0, "package")} selected, ${summary.scannedTargets || 0} scanned, ${errored} errored, ${skipped} skipped`,
    );
    if (summary.predictiveDryRun) {
      facts.push("Dry run: targets were planned and not analysed");
    }
  }
  let verdict;
  let outcome = "ok";
  if (exitCode) {
    outcome = "failed";
    const licenses = (report?.licenseViolations || []).filter(
      (violation) => violation.alert === "error",
    ).length;
    const failing = items.filter((item) =>
      severityMeetsThreshold(item.severity, failSeverity),
    ).length;
    const reasons = [];
    const worst = groups.find((group) =>
      severityMeetsThreshold(group.severity, failSeverity),
    );
    if (failing - licenses > 0) {
      reasons.push(
        `${plural(failing - licenses, direct ? "finding" : "package")} at ${failSeverity} or above, first ${worst?.rule}`,
      );
    }
    if (licenses) {
      reasons.push(plural(licenses, "prohibited license"));
    }
    verdict = { ok: false, text: "Failed", reason: reasons.join(" and ") };
  } else if (errored || skipped) {
    outcome = "partial";
    const nothing = !direct && !summary.scannedTargets;
    verdict = {
      ok: true,
      partial: true,
      text: nothing ? "Nothing was audited" : "Passed for what was audited",
      reason: `${plural(errored + skipped, "package")} could not be analysed`,
    };
  } else {
    verdict = {
      ok: true,
      text: "Passed",
      reason: `nothing at or above ${failSeverity} severity`,
    };
  }
  return {
    verdict,
    outcome,
    items,
    figures: severityFigures(items),
    facts,
    unit,
  };
}

/**
 * The console report of an audit that fits on one screen.
 *
 * @param {ReturnType<typeof judgeAuditReport>} judged Judgement of the report
 * @param {Object} view Drawing context of `renderJudgement`
 * @returns {string} Report text ending in a newline
 */
export function renderAuditJudgement(judged, view) {
  const hint =
    judged.items.length > 0
      ? "--verbose shows the full tables, -o <file> writes the whole report"
      : undefined;
  return `${renderJudgement(
    {
      verdict: judged.verdict,
      facts: judged.facts,
      groups: groupFindings(judged.items),
      unit: judged.unit === "packages" ? "packages" : "components",
      hint,
    },
    view,
  )}\n`;
}

/**
 * The full console report below the verdict, for `--verbose` on a terminal.
 *
 * @param {ReturnType<typeof judgeAuditReport>} judged Judgement of the report
 * @param {string} report Text of the console report
 * @param {Object} theme Theme from `resolveTheme`
 * @returns {string} Report text
 */
export function withVerdict(judged, report, theme) {
  return `${verdictLine(theme, judged.verdict)}\n${report}`;
}
